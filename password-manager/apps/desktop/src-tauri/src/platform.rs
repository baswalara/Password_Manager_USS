//! OS integration that needs raw system calls. This is the only module in
//! the desktop app that contains `unsafe` code; every block documents why it
//! is sound.

use std::time::Duration;

/// Process hardening applied before anything else runs (Linux):
/// * `PR_SET_DUMPABLE = 0` – other processes of the same user can no longer
///   `ptrace`-attach or read `/proc/<pid>/mem`, so malware without root cannot
///   simply scrape the unlocked vault key from memory; no core dumps are written.
/// * `RLIMIT_CORE = 0` – belt and braces: core dumps disabled.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn harden_process() {
    // SAFETY: prctl(PR_SET_DUMPABLE, 0) takes integer arguments only and has
    // no memory-safety preconditions.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `limit` is a valid, initialised rlimit that outlives the call.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn harden_process() {}

/// True if process hardening is in effect (shown in the security page).
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn is_hardened() -> bool {
    // SAFETY: prctl(PR_GET_DUMPABLE) has no memory-safety preconditions.
    unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) == 0 }
}

#[cfg(not(target_os = "linux"))]
pub fn is_hardened() -> bool {
    false
}

/// A clock that keeps running while the machine is suspended
/// (`CLOCK_BOOTTIME`). Idle time therefore includes time spent asleep, and
/// comparing it with the monotonic clock reveals a suspend/resume.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn boottime() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec; CLOCK_BOOTTIME is supported
    // on every Linux kernel Tauri runs on.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    if rc != 0 {
        return fallback_clock();
    }
    Duration::new(u64::try_from(ts.tv_sec).unwrap_or(0), u32::try_from(ts.tv_nsec).unwrap_or(0))
}

#[cfg(not(target_os = "linux"))]
pub fn boottime() -> Duration {
    fallback_clock()
}

fn fallback_clock() -> Duration {
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed()
}

/// Real user id of this process.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn current_uid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

/// (pid, uid) of the process on the other end of a Unix socket, from the kernel.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn peer_credentials(fd: std::os::fd::RawFd) -> Option<(i32, u32)> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `fd` is a live socket owned by the caller; `cred`/`len` are a
    // correctly sized writable buffer and its length, as SO_PEERCRED requires.
    let rc = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len)
    };
    (rc == 0).then_some((cred.pid, cred.uid))
}

/// Whether the desktop session is currently locked (screen locker active),
/// using systemd-logind's `LockedHint`. The query has a hard timeout so a
/// hung D-Bus can never stall the auto-lock monitor.
#[cfg(target_os = "linux")]
pub fn session_locked() -> bool {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let Ok(mut child) = Command::new("loginctl")
        .args(["show-session", "auto", "-p", "LockedHint", "--value"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_millis(1500);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
    let mut out = String::new();
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout.take(64).read_to_string(&mut out);
    }
    out.trim() == "yes"
}

#[cfg(not(target_os = "linux"))]
pub fn session_locked() -> bool {
    false
}
