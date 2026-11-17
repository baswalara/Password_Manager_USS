//! `aegis-native-host` – Native Messaging host (Chrome, Edge, Brave, Firefox)
//! for Aegis Vault.
//!
//! The browser starts this process when the Aegis Vault extension calls
//! `runtime.sendNativeMessage` / `runtime.connectNative`. It is deliberately tiny and holds no
//! secrets and no vault access of its own:
//!
//! 1. Refuses to run for any caller other than the pinned extension
//!    (Chrome passes the caller origin as the first argument, Firefox passes
//!    the host manifest path and the add-on id; the browser also enforces
//!    `allowed_origins` / `allowed_extensions` in the host manifest).
//! 2. Reads length-prefixed messages (max 16 KiB each) from stdin.
//! 3. Parses them into the closed [`ExtensionRequest`] enum (unknown commands
//!    or fields are rejected) and validates origins and ids.
//! 4. Relays the request to the desktop app over a per-user Unix socket
//!    (Linux; the server must run as the same OS user) or a per-user named
//!    pipe (Windows; the server process must be the `aegis-vault.exe` that
//!    sits next to this binary, and may only identify – never impersonate –
//!    this process).
//! 5. Returns the desktop app's validated response.
//!
//! Secrets never pass through this process: "copy" requests make the desktop
//! app write to the OS clipboard itself after the user approved the site.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::time::Duration;

use aegis_ipc::bridge::{
    caller_is_allowed, BridgeErrorCode, BridgeResponse, ExtensionRequest, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
};

/// How long to wait for the desktop app (it may be waiting for the user to approve).
const DESKTOP_TIMEOUT: Duration = Duration::from_secs(75);

fn main() {
    let caller_args: Vec<String> = std::env::args().skip(1).collect();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    if !caller_is_allowed(&caller_args) {
        let _ = write_message(&mut out, &BridgeResponse::error(BridgeErrorCode::Invalid));
        std::process::exit(1);
    }

    loop {
        let message = match read_message(&mut input) {
            Ok(Some(m)) => m,
            Ok(None) => break,
            Err(_) => {
                // Oversized or truncated frame: answer once and stop reading
                // (the rest of the stream cannot be trusted to be in sync).
                let _ = write_message(&mut out, &BridgeResponse::error(BridgeErrorCode::Invalid));
                break;
            }
        };
        let response = handle(&message);
        if write_message(&mut out, &response).is_err() {
            break;
        }
    }
}

/// Reads one native-messaging frame (`u32` native-endian length + body).
/// Returns `Ok(None)` on a clean end of input.
fn read_message(r: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_ne_bytes(len_buf) as usize;
    if len == 0 || len > MAX_REQUEST_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid frame length"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

/// Writes one native-messaging frame.
fn write_message(w: &mut impl Write, response: &BridgeResponse) -> io::Result<()> {
    let mut body = serde_json::to_vec(response).map_err(|_| io::Error::other("encode"))?;
    if body.len() > MAX_RESPONSE_BYTES {
        body = serde_json::to_vec(&BridgeResponse::error(BridgeErrorCode::Internal))
            .map_err(|_| io::Error::other("encode"))?;
    }
    let len = u32::try_from(body.len()).map_err(|_| io::Error::other("too large"))?;
    w.write_all(&len.to_ne_bytes())?;
    w.write_all(&body)?;
    w.flush()
}

fn handle(message: &[u8]) -> BridgeResponse {
    match ExtensionRequest::parse(message) {
        Ok(request) => forward(request).unwrap_or_else(BridgeResponse::error),
        Err(code) => BridgeResponse::error(code),
    }
}

/// Sends one request line and reads one response line.
fn exchange<S>(stream: &S, request: ExtensionRequest) -> Result<BridgeResponse, BridgeErrorCode>
where
    for<'a> &'a S: Read + Write,
{
    use aegis_ipc::bridge::{BridgeEnvelope, PROTOCOL_VERSION};

    let mut line =
        serde_json::to_vec(&BridgeEnvelope { v: PROTOCOL_VERSION, request }).map_err(|_| BridgeErrorCode::Internal)?;
    line.push(b'\n');
    let mut w = stream;
    w.write_all(&line).map_err(|_| BridgeErrorCode::Unavailable)?;

    let mut reader = BufReader::new(stream.take(MAX_RESPONSE_BYTES as u64 + 1));
    let mut response = Vec::new();
    reader.read_until(b'\n', &mut response).map_err(|_| BridgeErrorCode::Unavailable)?;
    if response.last() != Some(&b'\n') || response.len() > MAX_RESPONSE_BYTES {
        return Err(BridgeErrorCode::Internal);
    }
    response.pop();
    serde_json::from_slice::<BridgeResponse>(&response).map_err(|_| BridgeErrorCode::Internal)
}

#[cfg(unix)]
fn forward(request: ExtensionRequest) -> Result<BridgeResponse, BridgeErrorCode> {
    use std::os::unix::net::UnixStream;

    use aegis_ipc::bridge::socket_path;

    let path = socket_path().ok_or(BridgeErrorCode::Unavailable)?;
    verify_socket_location(&path)?;
    let stream = UnixStream::connect(&path).map_err(|_| BridgeErrorCode::Unavailable)?;
    verify_server_is_same_user(&stream)?;
    stream
        .set_read_timeout(Some(DESKTOP_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(5))))
        .map_err(|_| BridgeErrorCode::Unavailable)?;
    exchange(&stream, request)
}

#[cfg(windows)]
fn forward(request: ExtensionRequest) -> Result<BridgeResponse, BridgeErrorCode> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use aegis_ipc::bridge::pipe_name;

    let sid = aegis_winsys::current_user_sid().ok_or(BridgeErrorCode::Unavailable)?;
    let name = pipe_name(&sid).ok_or(BridgeErrorCode::Unavailable)?;
    let pipe = aegis_winsys::open_pipe_client(&name).map_err(|_| BridgeErrorCode::Unavailable)?;
    verify_server_is_desktop_app(&pipe)?;

    // Synchronous pipes have no timeouts: give up (and let the browser see
    // the host exit) if the desktop app does not answer in time.
    let done = Arc::new(AtomicBool::new(false));
    let watchdog_done = Arc::clone(&done);
    std::thread::spawn(move || {
        std::thread::sleep(DESKTOP_TIMEOUT);
        if !watchdog_done.load(Ordering::SeqCst) {
            std::process::exit(1);
        }
    });
    let result = exchange(&pipe, request);
    done.store(true, Ordering::SeqCst);
    result
}

/// Windows: the pipe ACL already limits the server to our own user; in
/// addition the server process must be the desktop app installed next to
/// this binary, so a look-alike pipe server cannot collect requests.
#[cfg(windows)]
fn verify_server_is_desktop_app(pipe: &std::fs::File) -> Result<(), BridgeErrorCode> {
    let expected = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.join(aegis_ipc::bridge::desktop_app_file_name())))
        .and_then(|p| p.canonicalize().ok());
    let actual = aegis_winsys::pipe_server_pid(pipe)
        .and_then(aegis_winsys::process_image_path)
        .and_then(|p| p.canonicalize().ok());
    match (expected, actual) {
        (Some(e), Some(a)) if e == a => Ok(()),
        _ => Err(BridgeErrorCode::Unavailable),
    }
}

#[cfg(not(any(unix, windows)))]
fn forward(_request: ExtensionRequest) -> Result<BridgeResponse, BridgeErrorCode> {
    Err(BridgeErrorCode::Unavailable)
}

/// Refuses to talk to a socket that is not in a private (0700) directory owned
/// by this user, or that is not itself a socket owned by this user – e.g. a
/// misconfigured or hijacked `XDG_RUNTIME_DIR`. (Checking the server's
/// executable, as on Windows, is not possible on Linux: the desktop app is
/// non-dumpable, so `/proc/<pid>/exe` is unreadable even for the same user;
/// the kernel uid check below is the boundary against other accounts.)
#[cfg(unix)]
fn verify_socket_location(path: &std::path::Path) -> Result<(), BridgeErrorCode> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let me = current_uid();
    let dir = path.parent().ok_or(BridgeErrorCode::Unavailable)?;
    let dir_meta = std::fs::symlink_metadata(dir).map_err(|_| BridgeErrorCode::Unavailable)?;
    let sock_meta = std::fs::symlink_metadata(path).map_err(|_| BridgeErrorCode::Unavailable)?;
    let dir_ok = dir_meta.is_dir() && dir_meta.uid() == me && dir_meta.mode() & 0o077 == 0;
    let sock_ok = sock_meta.file_type().is_socket() && sock_meta.uid() == me;
    if dir_ok && sock_ok {
        Ok(())
    } else {
        Err(BridgeErrorCode::Unavailable)
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn current_uid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

/// The socket lives in the user's private runtime directory, but we still
/// confirm with the kernel (`SO_PEERCRED`) that the listening process runs
/// as the same user, so another account cannot impersonate the desktop app.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn verify_server_is_same_user(stream: &std::os::unix::net::UnixStream) -> Result<(), BridgeErrorCode> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream` owns a valid socket fd; `cred` is a correctly sized,
    // writable `ucred` and `len` holds its size, as SO_PEERCRED requires.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc == 0 && cred.uid == current_uid() {
        Ok(())
    } else {
        Err(BridgeErrorCode::Unavailable)
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn verify_server_is_same_user(_stream: &std::os::unix::net::UnixStream) -> Result<(), BridgeErrorCode> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut v = (body.len() as u32).to_ne_bytes().to_vec();
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn reads_frames_and_detects_eof() {
        let mut data = frame(br#"{"type":"PING"}"#);
        data.extend(frame(br#"{"type":"STATUS"}"#));
        let mut r = &data[..];
        assert_eq!(read_message(&mut r).unwrap().unwrap(), br#"{"type":"PING"}"#);
        assert_eq!(read_message(&mut r).unwrap().unwrap(), br#"{"type":"STATUS"}"#);
        assert!(read_message(&mut r).unwrap().is_none());
    }

    #[test]
    fn rejects_oversized_or_zero_frames_without_allocating() {
        let mut huge = (u32::MAX).to_ne_bytes().to_vec();
        huge.extend_from_slice(b"x");
        assert!(read_message(&mut &huge[..]).is_err());
        let zero = 0u32.to_ne_bytes();
        assert!(read_message(&mut &zero[..]).is_err());
        let truncated = frame(b"{\"type\":\"PING\"}");
        assert!(read_message(&mut &truncated[..truncated.len() - 3]).is_err());
    }

    #[test]
    fn invalid_requests_never_reach_the_desktop() {
        for bad in
            [&br#"{"type":"EXEC","cmd":"id"}"#[..], b"garbage", br#"{"type":"LIST_MATCHES","origin":"http://x.com"}"#]
        {
            match handle(bad) {
                BridgeResponse::Error { code, .. } => assert_eq!(code, BridgeErrorCode::Invalid),
                other => panic!("{other:?}"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn socket_location_must_be_private_and_owned() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        let base = std::env::temp_dir().join(format!("aegis-nh-test-{}", std::process::id()));
        let dir = base.join("aegis-vault");
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("bridge.sock");
        let _listener = UnixListener::bind(&sock).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(verify_socket_location(&sock), Ok(()));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(verify_socket_location(&sock), Err(BridgeErrorCode::Unavailable), "group/other-accessible dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let not_socket = dir.join("plain");
        std::fs::write(&not_socket, b"x").unwrap();
        assert_eq!(verify_socket_location(&not_socket), Err(BridgeErrorCode::Unavailable), "regular file");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn response_frame_roundtrip() {
        let mut out = Vec::new();
        write_message(&mut out, &BridgeResponse::error(BridgeErrorCode::Locked)).unwrap();
        let len = u32::from_ne_bytes(out[..4].try_into().unwrap()) as usize;
        assert_eq!(len, out.len() - 4);
        let parsed: BridgeResponse = serde_json::from_slice(&out[4..]).unwrap();
        assert_eq!(parsed, BridgeResponse::error(BridgeErrorCode::Locked));
    }
}
