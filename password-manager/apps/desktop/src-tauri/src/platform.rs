//! OS integration that needs raw system calls. This is the only module in
//! the desktop app that contains `unsafe` code (Linux/macOS); the Windows
//! equivalents live in the audited `aegis-winsys` crate. Every block
//! documents why it is sound.
//!
//! | Function            | Linux                         | Windows                               | macOS                    |
//! |---------------------|-------------------------------|---------------------------------------|--------------------------|
//! | `harden_process`    | `PR_SET_DUMPABLE=0`, no cores | owner-restricted process DACL, no-heap crash dumps, mitigations | no cores, `PT_DENY_ATTACH` (release) |
//! | `boottime`          | `CLOCK_BOOTTIME`              | `GetTickCount64`                      | `CLOCK_MONOTONIC`        |
//! | `awake_time`        | `CLOCK_MONOTONIC`             | `QueryUnbiasedInterruptTime`          | `mach_absolute_time`     |
//! | `session_locked`    | logind `LockedHint`           | input desktop ≠ `Default`             | not detected             |
//! | `system_idle`       | GNOME Mutter idle monitor     | `GetLastInputInfo`                    | IOKit `HIDIdleTime`      |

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
    disable_core_dumps();
}

/// Windows: see `aegis_winsys::harden_process` – other non-elevated processes
/// of the same user cannot open this process for memory reads/writes, thread
/// injection or handle duplication; crash dumps exclude the heap.
#[cfg(windows)]
pub fn harden_process() {
    aegis_winsys::harden_process();
}

/// macOS: no core dumps; release builds also refuse debugger attachment
/// (`PT_DENY_ATTACH`), which stops same-user `task_for_pid`-style scraping by
/// debuggers. Debug builds stay debuggable for development.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn harden_process() {
    disable_core_dumps();
    if !cfg!(debug_assertions) {
        // SAFETY: ptrace(PT_DENY_ATTACH) takes no pointers that are dereferenced.
        let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        MAC_DENY_ATTACH.store(rc == 0, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(target_os = "macos")]
static MAC_DENY_ATTACH: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn harden_process() {}

#[cfg(unix)]
#[allow(unsafe_code)]
fn disable_core_dumps() {
    let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `limit` is a valid, initialised rlimit that outlives the call.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }
}

/// True if process hardening is in effect (shown in the security page).
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn is_hardened() -> bool {
    // SAFETY: prctl(PR_GET_DUMPABLE) has no memory-safety preconditions.
    unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) == 0 }
}

#[cfg(windows)]
pub fn is_hardened() -> bool {
    aegis_winsys::is_hardened()
}

#[cfg(target_os = "macos")]
pub fn is_hardened() -> bool {
    MAC_DENY_ATTACH.load(std::sync::atomic::Ordering::SeqCst)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn is_hardened() -> bool {
    false
}

/// A clock that keeps running while the machine is suspended. Idle time
/// therefore includes time spent asleep, and comparing it with
/// [`awake_time`] reveals a suspend/resume.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(unsafe_code)]
pub fn boottime() -> Duration {
    // Linux: CLOCK_BOOTTIME includes suspend. macOS: CLOCK_MONOTONIC is
    // mach_continuous_time, which includes sleep.
    #[cfg(target_os = "linux")]
    const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    #[cfg(target_os = "macos")]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec and CLOCK is supported by
    // every kernel version Tauri runs on.
    let rc = unsafe { libc::clock_gettime(CLOCK, &mut ts) };
    if rc != 0 {
        return awake_time();
    }
    Duration::new(u64::try_from(ts.tv_sec).unwrap_or(0), u32::try_from(ts.tv_nsec).unwrap_or(0))
}

#[cfg(windows)]
pub fn boottime() -> Duration {
    aegis_winsys::boot_time()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn boottime() -> Duration {
    awake_time()
}

/// A clock that stops while the machine is suspended (Rust's `Instant` is
/// `CLOCK_MONOTONIC` on Linux and `mach_absolute_time` on macOS, both of
/// which exclude sleep; on Windows `Instant` may include sleep, so the
/// unbiased interrupt time is used instead).
#[cfg(windows)]
pub fn awake_time() -> Duration {
    aegis_winsys::awake_time()
}

#[cfg(not(windows))]
pub fn awake_time() -> Duration {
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

/// Resolves a system tool by absolute path only. `$PATH` is never searched:
/// a directory put in front of it could otherwise supply a fake `loginctl`
/// that always answers "not locked" (BUG-035).
#[cfg(unix)]
fn system_tool(name: &str) -> Option<std::path::PathBuf> {
    ["/usr/bin", "/bin", "/usr/sbin"].iter().map(|dir| std::path::Path::new(dir).join(name)).find(|p| p.is_file())
}

/// Runs a small system query with a hard timeout (a hung D-Bus or tool must
/// never stall the auto-lock monitor) and returns its first bytes of output.
#[cfg(unix)]
fn query(program: &str, args: &[&str]) -> Option<String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let mut child = Command::new(system_tool(program)?)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_millis(1500);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return None,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut out = String::new();
    child.stdout.take()?.take(4096).read_to_string(&mut out).ok()?;
    Some(out)
}

/// Whether the desktop session is currently locked (screen locker active),
/// using systemd-logind's `LockedHint`.
#[cfg(target_os = "linux")]
pub fn session_locked() -> bool {
    query("loginctl", &["show-session", "auto", "-p", "LockedHint", "--value"]).is_some_and(|o| o.trim() == "yes")
}

/// Time since the last keyboard/mouse input anywhere in the session, if the
/// desktop can tell (GNOME's idle monitor; works on Wayland and X11).
#[cfg(target_os = "linux")]
pub fn system_idle() -> Option<Duration> {
    let out = query(
        "gdbus",
        &[
            "call",
            "--session",
            "--dest",
            "org.gnome.Mutter.IdleMonitor",
            "--object-path",
            "/org/gnome/Mutter/IdleMonitor/Core",
            "--method",
            "org.gnome.Mutter.IdleMonitor.GetIdletime",
        ],
    )?;
    // "(uint64 274787,)"
    let ms: u64 = out.trim().trim_start_matches("(uint64 ").trim_end_matches(",)").parse().ok()?;
    Some(Duration::from_millis(ms))
}

/// macOS: IOKit's HIDIdleTime (nanoseconds since the last input event).
#[cfg(target_os = "macos")]
pub fn system_idle() -> Option<Duration> {
    let out = query("ioreg", &["-c", "IOHIDSystem", "-d", "4"])?;
    let line = out.lines().find(|l| l.contains("\"HIDIdleTime\""))?;
    let ns: u64 = line.rsplit('=').next()?.trim().parse().ok()?;
    Some(Duration::from_nanos(ns))
}

#[cfg(windows)]
pub fn system_idle() -> Option<Duration> {
    aegis_winsys::system_idle()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn system_idle() -> Option<Duration> {
    None
}

/// Windows: the workstation is locked when the input desktop is no longer
/// the user's `Default` desktop (Win+L, lock screen, or a secure-desktop
/// prompt – in doubt the vault locks).
#[cfg(windows)]
pub fn session_locked() -> bool {
    aegis_winsys::input_desktop_locked()
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn session_locked() -> bool {
    false
}
