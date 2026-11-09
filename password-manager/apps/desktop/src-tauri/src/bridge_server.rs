//! Desktop side of the browser bridge (Linux and Windows).
//!
//! Listens **only while the vault is unlocked and browser access is enabled**:
//! * Linux: Unix socket `$XDG_RUNTIME_DIR/aegis-vault/bridge.sock` (0600 in a
//!   0700 directory owned by the user);
//! * Windows: named pipe `\\.\pipe\aegis-vault-bridge-<user SID>` whose ACL
//!   grants access to the current user only, remote clients rejected, and
//!   created as the first instance so another process cannot squat the name.
//!
//! Every connection must pass, in order:
//! 1. same OS user (Linux: kernel `SO_PEERCRED`; Windows: the pipe ACL);
//! 2. the peer executable must be our own `aegis-native-host` binary next to
//!    this app (Linux: `/proc/<pid>/exe`; Windows: the pipe client's process
//!    image). This stops casual scripts, but it is **not** a boundary against
//!    malware running as the same user: such code can load itself into a
//!    host process it starts (`LD_PRELOAD`, `ptrace`, DLL injection) and the
//!    path still matches (BUG-040, see known-limitations.md). The real
//!    protection is the user's approval in step 5;
//! 3. a global rate limit and a connection cap;
//! 4. strict request parsing (closed enum, `deny_unknown_fields`, size cap,
//!    5 s to deliver the request);
//! 5. explicit approval by the user in the desktop window, valid until the
//!    vault locks: per site to list its logins and copy usernames, and
//!    separately **per login** to copy its password or 2FA code (BUG-026);
//! 6. exact origin matching of the requested credential.
//!
//! Secrets are never written to the bridge: copy requests are fulfilled by
//! placing the value on the OS clipboard (history-excluded, auto-cleared).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::state::lock;

/// Handle to the (optional) running bridge listener.
#[derive(Default)]
pub struct BridgeServer {
    running: Mutex<Option<Running>>,
}

struct Running {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    /// Unblocks a listener waiting for a connection (Windows).
    wake: Box<dyn Fn() + Send>,
    /// Removes listener artefacts after the thread ended (Linux socket file).
    cleanup: Box<dyn Fn() + Send>,
}

impl BridgeServer {
    /// Whether the platform supports the bridge.
    pub fn supported() -> bool {
        imp::supported()
    }

    /// True while listening.
    pub fn is_running(&self) -> bool {
        lock(&self.running).is_some()
    }

    /// Starts listening if not already running.
    pub fn ensure_running(&self, app: &tauri::AppHandle) {
        let mut running = lock(&self.running);
        if running.is_some() || !Self::supported() {
            return;
        }
        if let Ok(r) = imp::start(app.clone()) {
            *running = Some(r);
        }
    }

    /// Stops listening. Never blocks for long: the auto-lock monitor calls
    /// this, and a stuck listener must not delay locking.
    pub fn stop(&self) {
        let taken = lock(&self.running).take();
        if let Some(mut r) = taken {
            r.stop.store(true, Ordering::SeqCst);
            (r.wake)();
            if let Some(h) = r.handle.take() {
                let deadline = Instant::now() + Duration::from_secs(1);
                while !h.is_finished() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(20));
                }
                if h.is_finished() {
                    let _ = h.join();
                }
                // Otherwise the thread is detached; it exits at its next
                // wake-up because the stop flag is set, and serves nothing.
            }
            (r.cleanup)();
        }
    }
}

/// Transport-independent part: limits, parsing, approval and dispatch.
#[cfg(any(target_os = "linux", windows))]
mod common {
    use std::collections::VecDeque;
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use aegis_core::CoreError;
    use aegis_ipc::bridge::{
        native_host_file_name, BridgeEnvelope, BridgeErrorCode, BridgeResponse, BridgeResult, CopyField,
        ExtensionRequest, MAX_REQUEST_BYTES, PROTOCOL_VERSION,
    };
    use aegis_ipc::origin::Origin;
    use tauri::{AppHandle, Manager};

    use crate::state::{lock, AppState};

    const MAX_CONNECTIONS: usize = 4;
    const RATE_WINDOW: Duration = Duration::from_secs(10);
    const RATE_MAX: usize = 30;
    /// Time a client has to deliver its request line.
    pub(super) const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

    pub(super) struct Shared {
        pub(super) app: AppHandle,
        /// Canonical path of the only program allowed to connect.
        pub(super) expected_peer: Option<PathBuf>,
        connections: AtomicUsize,
        recent: Mutex<VecDeque<Instant>>,
    }

    impl Shared {
        pub(super) fn new(app: AppHandle) -> Arc<Self> {
            let expected_peer = std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(|d| d.join(native_host_file_name())))
                .and_then(|p| p.canonicalize().ok());
            Arc::new(Self { app, expected_peer, connections: AtomicUsize::new(0), recent: Mutex::new(VecDeque::new()) })
        }
    }

    /// Runs `handler` on its own thread unless the connection cap is reached
    /// (then the connection is dropped by returning).
    pub(super) fn spawn_connection<T: Send + 'static>(
        shared: &Arc<Shared>,
        conn: T,
        handler: fn(T, &Shared) -> io::Result<()>,
    ) {
        if shared.connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            shared.connections.fetch_sub(1, Ordering::SeqCst);
            return; // dropped: too many concurrent connections
        }
        let s = Arc::clone(shared);
        let spawned = thread::Builder::new().name("aegis-bridge-conn".into()).spawn(move || {
            let _ = handler(conn, &s);
            s.connections.fetch_sub(1, Ordering::SeqCst);
        });
        if spawned.is_err() {
            shared.connections.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Serves one request from an already authenticated peer. `on_request`
    /// is called once the request has been read (ends the read timeout).
    pub(super) fn serve<S>(stream: &S, shared: &Shared, on_request: impl FnOnce()) -> io::Result<()>
    where
        for<'a> &'a S: Read + Write,
    {
        if rate_limited(shared) {
            return send(stream, &BridgeResponse::error(BridgeErrorCode::RateLimited));
        }
        let mut reader = BufReader::new(stream.take(MAX_REQUEST_BYTES as u64 + 1));
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line)?;
        on_request();
        if line.last() != Some(&b'\n') {
            return send(stream, &BridgeResponse::error(BridgeErrorCode::Invalid));
        }
        line.pop();
        let envelope = match serde_json::from_slice::<BridgeEnvelope>(&line) {
            Ok(e) if e.v == PROTOCOL_VERSION && e.request.validate().is_ok() => e,
            _ => return send(stream, &BridgeResponse::error(BridgeErrorCode::Invalid)),
        };
        let response = dispatch(&shared.app, envelope.request);
        send(stream, &response)
    }

    fn rate_limited(shared: &Shared) -> bool {
        let mut recent = lock(&shared.recent);
        let now = Instant::now();
        while recent.front().is_some_and(|t| now.duration_since(*t) > RATE_WINDOW) {
            recent.pop_front();
        }
        if recent.len() >= RATE_MAX {
            return true;
        }
        recent.push_back(now);
        false
    }

    pub(super) fn send<S>(stream: &S, response: &BridgeResponse) -> io::Result<()>
    where
        for<'a> &'a S: Write,
    {
        let mut out = serde_json::to_vec(response).map_err(|_| io::Error::other("encode"))?;
        out.push(b'\n');
        let mut w = stream;
        w.write_all(&out)?;
        w.flush()
    }

    fn map_err(e: CoreError) -> BridgeErrorCode {
        match e {
            CoreError::Locked => BridgeErrorCode::Locked,
            CoreError::BridgeDisabled => BridgeErrorCode::Disabled,
            CoreError::NotApproved => BridgeErrorCode::Denied,
            CoreError::NotFound => BridgeErrorCode::NotFound,
            CoreError::Invalid(_) => BridgeErrorCode::Invalid,
            _ => BridgeErrorCode::Internal,
        }
    }

    fn ensure_approved(
        app: &AppHandle,
        state: &AppState,
        origin: &Origin,
        action: &str,
        title: Option<String>,
    ) -> Result<(), BridgeErrorCode> {
        if state.service.bridge_is_approved(origin).map_err(map_err)? {
            return Ok(());
        }
        if !state.approvals.request(app, origin.serialize(), action, title) {
            return Err(BridgeErrorCode::Denied);
        }
        state.service.bridge_approve(origin).map_err(map_err)
    }

    /// Per-login approval for copying a password or 2FA code.
    fn ensure_secret_approved(
        app: &AppHandle,
        state: &AppState,
        origin: &Origin,
        id: &str,
        action: &str,
        title: String,
    ) -> Result<(), BridgeErrorCode> {
        if state.service.bridge_secret_is_approved(origin, id).map_err(map_err)? {
            return Ok(());
        }
        if !state.approvals.request(app, origin.serialize(), action, Some(title)) {
            return Err(BridgeErrorCode::Denied);
        }
        state.service.bridge_approve_secret(origin, id).map_err(map_err)
    }

    fn dispatch(app: &AppHandle, request: ExtensionRequest) -> BridgeResponse {
        let state = app.state::<AppState>();
        let result = (|| -> Result<BridgeResult, BridgeErrorCode> {
            match request {
                ExtensionRequest::Ping {} => Ok(BridgeResult::Pong { version: PROTOCOL_VERSION }),
                ExtensionRequest::Status {} => Ok(BridgeResult::Status { locked: !state.service.is_unlocked() }),
                ExtensionRequest::Lock {} => {
                    state.lock_vault(app, "browser");
                    Ok(BridgeResult::Locked)
                }
                ExtensionRequest::ListMatches { origin } => {
                    let origin = Origin::parse(&origin).map_err(|_| BridgeErrorCode::Invalid)?;
                    if !state.service.bridge_enabled().map_err(map_err)? {
                        return Err(BridgeErrorCode::Disabled);
                    }
                    ensure_approved(app, &state, &origin, "see the logins saved for this site", None)?;
                    let matches = state.service.bridge_matches(&origin).map_err(map_err)?;
                    Ok(BridgeResult::Matches { matches })
                }
                ExtensionRequest::CopyField { origin, id, field } => {
                    let origin = Origin::parse(&origin).map_err(|_| BridgeErrorCode::Invalid)?;
                    let title = state.service.bridge_credential_title(&origin, &id).map_err(map_err)?;
                    match field {
                        CopyField::Username => {
                            ensure_approved(app, &state, &origin, "copy a username", Some(title))?;
                        }
                        CopyField::Password | CopyField::Totp => {
                            let action = "copy the password and two-factor codes of this login";
                            ensure_secret_approved(app, &state, &origin, &id, action, title)?;
                        }
                    }
                    let secret = state.service.bridge_secret(&origin, &id, field).map_err(map_err)?;
                    let secs = state
                        .service
                        .current_settings()
                        .map(|s| s.clipboard_clear_secs)
                        .ok_or(BridgeErrorCode::Locked)?;
                    let clipboard = state.clipboard.as_ref().ok_or(BridgeErrorCode::Internal)?;
                    let app2 = app.clone();
                    clipboard
                        .copy(secret.expose(), Duration::from_secs(u64::from(secs)), move || {
                            let _ = tauri::Emitter::emit(&app2, "clipboard-cleared", ());
                        })
                        .map_err(|_| BridgeErrorCode::Internal)?;
                    Ok(BridgeResult::Copied { clears_in_secs: secs })
                }
            }
        })();
        match result {
            Ok(result) => BridgeResponse::Ok { result },
            Err(code) => BridgeResponse::error(code),
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::fs;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use aegis_ipc::bridge::{socket_path, BridgeErrorCode, BridgeResponse};
    use tauri::AppHandle;

    use super::common::{self, Shared, REQUEST_TIMEOUT};
    use super::Running;
    use crate::platform;

    pub(super) fn supported() -> bool {
        socket_path().is_some()
    }

    fn prepare_dir(dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.uid() != platform::current_uid() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "unsafe socket directory"));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
    }

    pub(super) fn start(app: AppHandle) -> io::Result<Running> {
        let path = socket_path().ok_or_else(|| io::Error::other("no runtime dir"))?;
        let dir = path.parent().ok_or_else(|| io::Error::other("bad path"))?;
        prepare_dir(dir)?;
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_socket() && meta.uid() == platform::current_uid() {
                fs::remove_file(&path)?;
            } else {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "unexpected file at socket path"));
            }
        }
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let shared = Shared::new(app);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("aegis-bridge".into())
            .spawn(move || accept_loop(&listener, &stop_flag, &shared))?;
        let socket: PathBuf = path;
        Ok(Running {
            stop,
            handle: Some(handle),
            wake: Box::new(|| {}), // the accept loop polls the stop flag
            cleanup: Box::new(move || {
                let _ = fs::remove_file(&socket);
            }),
        })
    }

    fn accept_loop(listener: &UnixListener, stop: &AtomicBool, shared: &Arc<Shared>) {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => common::spawn_connection(shared, stream, handle_connection),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(100)),
                Err(_) => thread::sleep(Duration::from_millis(250)),
            }
        }
    }

    fn peer_is_trusted(stream: &UnixStream, expected: Option<&PathBuf>) -> bool {
        let Some((pid, uid)) = platform::peer_credentials(stream.as_raw_fd()) else {
            return false;
        };
        if uid != platform::current_uid() {
            return false;
        }
        let Some(expected) = expected else {
            return false;
        };
        fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .and_then(|p| p.canonicalize().ok())
            .is_some_and(|exe| &exe == expected)
    }

    fn handle_connection(stream: UnixStream, shared: &Shared) -> io::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
        stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
        if !peer_is_trusted(&stream, shared.expected_peer.as_ref()) {
            return common::send(&stream, &BridgeResponse::error(BridgeErrorCode::Denied));
        }
        common::serve(&stream, shared, || {})
    }
}

#[cfg(windows)]
mod imp {
    use std::fs::File;
    use std::io;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use aegis_ipc::bridge::{pipe_name, BridgeErrorCode, BridgeResponse};
    use aegis_winsys::PipeListener;
    use tauri::AppHandle;

    use super::common::{self, Shared, REQUEST_TIMEOUT};
    use super::Running;

    fn own_pipe() -> Option<(String, String)> {
        let sid = aegis_winsys::current_user_sid()?;
        let name = pipe_name(&sid)?;
        Some((sid, name))
    }

    pub(super) fn supported() -> bool {
        own_pipe().is_some()
    }

    pub(super) fn start(app: AppHandle) -> io::Result<Running> {
        let (sid, name) = own_pipe().ok_or_else(|| io::Error::other("no user SID"))?;
        let listener = PipeListener::bind(&name, &sid)?;
        let shared = Shared::new(app);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("aegis-bridge".into())
            .spawn(move || accept_loop(&listener, &stop_flag, &shared))?;
        Ok(Running {
            stop,
            handle: Some(handle),
            // ConnectNamedPipe blocks; connecting once lets the loop see the
            // stop flag. Retried briefly in case an instance is busy.
            wake: Box::new(move || {
                for _ in 0..10 {
                    if aegis_winsys::open_pipe_client(&name).is_ok() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(30));
                }
            }),
            cleanup: Box::new(|| {}), // pipe instances close with the listener
        })
    }

    fn accept_loop(listener: &PipeListener, stop: &AtomicBool, shared: &Arc<Shared>) {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok(pipe) => {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    common::spawn_connection(shared, pipe, handle_connection);
                }
                Err(_) => thread::sleep(Duration::from_millis(250)),
            }
        }
    }

    fn peer_is_trusted(pipe: &File, expected: Option<&PathBuf>) -> bool {
        // Same user is guaranteed by the pipe's owner-only ACL; here we check
        // that the client is our own native host binary.
        let Some(expected) = expected else {
            return false;
        };
        aegis_winsys::pipe_client_pid(pipe)
            .and_then(aegis_winsys::process_image_path)
            .and_then(|p| p.canonicalize().ok())
            .is_some_and(|exe| &exe == expected)
    }

    fn handle_connection(pipe: File, shared: &Shared) -> io::Result<()> {
        if !peer_is_trusted(&pipe, shared.expected_peer.as_ref()) {
            return common::send(&pipe, &BridgeResponse::error(BridgeErrorCode::Denied));
        }
        // Synchronous pipes have no read timeout: a watchdog disconnects the
        // pipe if the request line has not arrived in time.
        let received = Arc::new(AtomicBool::new(false));
        if let Ok(watch) = pipe.try_clone() {
            let received = Arc::clone(&received);
            let _ = thread::Builder::new().name("aegis-bridge-timeout".into()).spawn(move || {
                let deadline = Instant::now() + REQUEST_TIMEOUT;
                while Instant::now() < deadline {
                    if received.load(Ordering::SeqCst) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                if !received.load(Ordering::SeqCst) {
                    aegis_winsys::disconnect_pipe(&watch);
                }
            });
        }
        common::serve(&pipe, shared, || received.store(true, Ordering::SeqCst))
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    use super::Running;

    pub(super) fn supported() -> bool {
        false
    }

    pub(super) fn start(_app: tauri::AppHandle) -> std::io::Result<Running> {
        Err(std::io::Error::other("the browser bridge is not supported on this platform"))
    }
}
