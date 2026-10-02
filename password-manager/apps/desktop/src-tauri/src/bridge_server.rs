//! Desktop side of the browser bridge (Linux).
//!
//! Listens on `$XDG_RUNTIME_DIR/aegis-vault/bridge.sock` **only while the
//! vault is unlocked and browser access is enabled**. Every connection must
//! pass, in order:
//! 1. kernel peer credentials: same OS user (`SO_PEERCRED`);
//! 2. the peer executable must be our own `aegis-native-host` binary (so
//!    scripts cannot talk to the socket directly);
//! 3. a global rate limit;
//! 4. strict request parsing (closed enum, `deny_unknown_fields`, size cap);
//! 5. for anything that reveals data: an explicit per-site approval by the
//!    user in the desktop window, valid until the vault locks;
//! 6. exact origin matching of the requested credential.
//!
//! Secrets are never written to the socket: copy requests are fulfilled by
//! placing the value on the OS clipboard (history-excluded, auto-cleared).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use crate::state::lock;

/// Handle to the (optional) running bridge listener.
#[derive(Default)]
pub struct BridgeServer {
    running: Mutex<Option<Running>>,
}

struct Running {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    path: PathBuf,
}

impl BridgeServer {
    /// Whether the platform supports the bridge.
    pub fn supported() -> bool {
        cfg!(target_os = "linux") && aegis_ipc::bridge::socket_path().is_some()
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
        #[cfg(target_os = "linux")]
        if let Ok(r) = linux::start(app.clone()) {
            *running = Some(r);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = app;
    }

    /// Stops listening and removes the socket file.
    pub fn stop(&self) {
        let taken = lock(&self.running).take();
        if let Some(mut r) = taken {
            r.stop.store(true, Ordering::SeqCst);
            if let Some(h) = r.handle.take() {
                let _ = h.join();
            }
            let _ = std::fs::remove_file(&r.path);
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::VecDeque;
    use std::fs;
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use aegis_core::CoreError;
    use aegis_ipc::bridge::{
        socket_path, BridgeEnvelope, BridgeErrorCode, BridgeResponse, BridgeResult, CopyField, ExtensionRequest,
        MAX_REQUEST_BYTES, NATIVE_HOST_BINARY, PROTOCOL_VERSION,
    };
    use aegis_ipc::origin::Origin;
    use tauri::{AppHandle, Manager};

    use super::Running;
    use crate::platform;
    use crate::state::{lock, AppState};

    const MAX_CONNECTIONS: usize = 4;
    const RATE_WINDOW: Duration = Duration::from_secs(10);
    const RATE_MAX: usize = 30;

    struct Shared {
        app: AppHandle,
        expected_peer: Option<PathBuf>,
        connections: AtomicUsize,
        recent: Mutex<VecDeque<Instant>>,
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

        let expected_peer = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|d| d.join(NATIVE_HOST_BINARY)))
            .and_then(|p| p.canonicalize().ok());
        let shared = Arc::new(Shared {
            app,
            expected_peer,
            connections: AtomicUsize::new(0),
            recent: Mutex::new(VecDeque::new()),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("aegis-bridge".into())
            .spawn(move || accept_loop(&listener, &stop_flag, &shared))?;
        Ok(Running { stop, handle: Some(handle), path })
    }

    fn accept_loop(listener: &UnixListener, stop: &AtomicBool, shared: &Arc<Shared>) {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if shared.connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                        shared.connections.fetch_sub(1, Ordering::SeqCst);
                        continue; // dropped: too many concurrent connections
                    }
                    let s = Arc::clone(shared);
                    let spawned = thread::Builder::new().name("aegis-bridge-conn".into()).spawn(move || {
                        let _ = handle_connection(stream, &s);
                        s.connections.fetch_sub(1, Ordering::SeqCst);
                    });
                    if spawned.is_err() {
                        shared.connections.fetch_sub(1, Ordering::SeqCst);
                    }
                }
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

    fn send(stream: &UnixStream, response: &BridgeResponse) -> io::Result<()> {
        let mut out = serde_json::to_vec(response).map_err(|_| io::Error::other("encode"))?;
        out.push(b'\n');
        let mut w = stream;
        w.write_all(&out)?;
        w.flush()
    }

    fn handle_connection(stream: UnixStream, shared: &Shared) -> io::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        if !peer_is_trusted(&stream, shared.expected_peer.as_ref()) {
            return send(&stream, &BridgeResponse::error(BridgeErrorCode::Denied));
        }
        if rate_limited(shared) {
            return send(&stream, &BridgeResponse::error(BridgeErrorCode::RateLimited));
        }
        let mut reader = BufReader::new((&stream).take(MAX_REQUEST_BYTES as u64 + 1));
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line)?;
        if line.last() != Some(&b'\n') {
            return send(&stream, &BridgeResponse::error(BridgeErrorCode::Invalid));
        }
        line.pop();
        let envelope = match serde_json::from_slice::<BridgeEnvelope>(&line) {
            Ok(e) if e.v == PROTOCOL_VERSION && e.request.validate().is_ok() => e,
            _ => return send(&stream, &BridgeResponse::error(BridgeErrorCode::Invalid)),
        };
        let response = dispatch(&shared.app, envelope.request);
        send(&stream, &response)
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
                    let action = match field {
                        CopyField::Username => "copy a username",
                        CopyField::Password => "copy a password",
                        CopyField::Totp => "copy a two-factor code",
                    };
                    ensure_approved(app, &state, &origin, action, Some(title))?;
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
