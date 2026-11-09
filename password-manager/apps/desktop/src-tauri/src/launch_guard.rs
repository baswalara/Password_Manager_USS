//! Launch-time integrity checks and environment self-assessment (BUG-041/042).
//!
//! Someone who can start Aegis Vault as you – e.g. a peer tester logged in on
//! the same desktop – does not need root to get code into the app: environment
//! variables make the dynamic loader, GTK, GIO, GStreamer and WebKit load
//! arbitrary libraries, and a debugger can be wrapped around the launch.
//! WebKit's web process, where the master password is typed, inherits all of
//! that. Release builds therefore:
//!
//! 1. remove every code-loading variable and **restart themselves** with a
//!    clean environment (so neither this process nor WebKit's child processes
//!    load the attacker's code from then on);
//! 2. **refuse to run while being traced** (`gdb`, `strace`, `ltrace` …);
//!    after start-up `PR_SET_DUMPABLE=0` blocks attaching.
//!
//! Honest limit: a preloaded library runs *before* `main`, so a library
//! written specifically against this check can still interfere (e.g. by
//! hooking `execve`). This stops generic injection, not a targeted exploit by
//! someone who already runs code as you (out of scope, O1).
//!
//! [`environment_warnings`] reports weaknesses of the desktop itself that the
//! app cannot fix (X11, unrestricted `ptrace`, no OS idle time, unencrypted
//! swap) so the Settings page can show them.

// The checks are Linux/Unix-specific; elsewhere only the unit tests use them.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

/// Variables that load code and are removed whenever present.
const ALWAYS_REMOVE: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_DEBUG_OUTPUT",
    "LD_PROFILE",
    "GTK_MODULES",
    "GTK3_MODULES",
    "WEBKIT_INSPECTOR_SERVER",
    "WEBKIT_INSPECTOR_HTTP_SERVER",
    "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS",
    "WEBKIT_FORCE_SANDBOX",
    "WEBKIT_EXEC_PATH",
    "WEBKIT_INJECTED_BUNDLE_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
];

/// Search-path variables: kept only when every entry lies inside the app's
/// own read-only AppImage mount (an AppImage sets some of them for its
/// bundled GTK), removed otherwise (`.deb` installs never need them).
const PATH_VARS: &[&str] = &[
    "LD_LIBRARY_PATH",
    "GTK_PATH",
    "GTK_EXE_PREFIX",
    "GTK_DATA_PREFIX",
    "GTK_IM_MODULE_FILE",
    "GIO_EXTRA_MODULES",
    "GIO_MODULE_DIR",
    "GDK_PIXBUF_MODULEDIR",
    "GDK_PIXBUF_MODULE_FILE",
    "GST_PLUGIN_PATH",
    "GST_PLUGIN_PATH_1_0",
    "GST_PLUGIN_SYSTEM_PATH",
    "GST_PLUGIN_SYSTEM_PATH_1_0",
    "GST_PLUGIN_SCANNER",
    "GST_PLUGIN_SCANNER_1_0",
];

/// Set on the clean restart so a failed clean-up cannot loop.
const RESTART_MARKER: &str = "AEGIS_VAULT_CLEAN_LAUNCH";

/// The AppImage mount (`/tmp/.mount_<name>`) that contains `exe`, if any.
/// The kernel reports the executable path, so this cannot be faked by the
/// caller's environment.
pub fn appimage_root(exe: &Path) -> Option<PathBuf> {
    let mut parts = exe.components();
    match (parts.next(), parts.next(), parts.next()) {
        (Some(Component::RootDir), Some(Component::Normal(tmp)), Some(Component::Normal(mount)))
            if tmp == "tmp" && mount.to_string_lossy().starts_with(".mount_") =>
        {
            Some(Path::new("/tmp").join(mount))
        }
        _ => None,
    }
}

/// True if every entry of a `:`-separated path list is an absolute path
/// inside `root` without `..` components.
fn all_inside(value: &OsStr, root: &Path) -> bool {
    let value = value.to_string_lossy();
    !value.is_empty()
        && value.split(':').all(|entry| {
            // Unix semantics on every platform (the variables are Unix ones).
            let p = Path::new(entry);
            entry.starts_with('/') && p.starts_with(root) && !p.components().any(|c| c == Component::ParentDir)
        })
}

/// Names of the variables in `vars` that must be removed before the app runs.
pub fn variables_to_remove(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
    appimage_root: Option<&Path>,
) -> Vec<OsString> {
    vars.into_iter()
        .filter(|(name, value)| {
            let name = name.to_string_lossy();
            if ALWAYS_REMOVE.contains(&name.as_ref()) {
                return true;
            }
            if PATH_VARS.contains(&name.as_ref()) {
                return !appimage_root.is_some_and(|root| all_inside(value, root));
            }
            false
        })
        .map(|(name, _)| name)
        .collect()
}

/// `TracerPid` from `/proc/<pid>/status` (0 = not traced).
pub fn tracer_pid(status: &str) -> Option<u32> {
    status.lines().find_map(|l| l.strip_prefix("TracerPid:")).and_then(|v| v.trim().parse().ok())
}

fn refuse(reason: &str) -> ! {
    eprintln!("Aegis Vault refused to start: {reason}");
    std::process::exit(1);
}

/// Runs first in `main` (release builds on Unix). May replace the process
/// with a clean restart of itself, or exit.
#[cfg(unix)]
pub fn enforce() {
    use std::os::unix::process::CommandExt;

    if cfg!(debug_assertions) {
        return; // development builds must stay debuggable
    }
    let exe = std::env::current_exe().ok();
    let root = exe.as_deref().and_then(appimage_root);
    let remove = variables_to_remove(std::env::vars_os(), root.as_deref());
    if !remove.is_empty() {
        if std::env::var_os(RESTART_MARKER).is_some() {
            refuse("unsafe environment variables could not be removed");
        }
        let Some(exe) = exe else { refuse("cannot locate its own program file") };
        let mut cmd = std::process::Command::new(exe);
        cmd.args(std::env::args_os().skip(1)).env(RESTART_MARKER, "1");
        for name in &remove {
            cmd.env_remove(name);
        }
        let err = cmd.exec(); // only returns on failure
        refuse(&format!("clean restart failed ({})", err.kind()));
    }
    #[cfg(target_os = "linux")]
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        if tracer_pid(&status).is_some_and(|pid| pid != 0) {
            refuse("it is running under a debugger or tracer");
        }
    }
}

#[cfg(not(unix))]
pub fn enforce() {}

// ------------------------------------------------------------------ environment report

/// True if this window will be an X11 window (native X11 session, or
/// XWayland because Wayland is unavailable or `GDK_BACKEND` prefers x11).
pub fn runs_on_x11(session_type: Option<&str>, wayland_display: bool, gdk_backend: Option<&str>) -> bool {
    let prefers_x11 = gdk_backend.is_some_and(|b| b.trim_start().starts_with("x11"));
    session_type == Some("x11") || !wayland_display || prefers_x11
}

/// True if other programs of the same user may attach a debugger to this
/// app's processes (Yama absent or `ptrace_scope` = 0).
pub fn ptrace_unrestricted(ptrace_scope: Option<&str>) -> bool {
    ptrace_scope.and_then(|s| s.trim().parse::<u8>().ok()).is_none_or(|scope| scope == 0)
}

/// True if `/proc/swaps` lists swap that is neither compressed RAM (zram)
/// nor a device-mapper device (typically dm-crypt).
pub fn unencrypted_swap(proc_swaps: &str) -> bool {
    proc_swaps
        .lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().next())
        .any(|dev| !dev.starts_with("/dev/zram") && !dev.starts_with("/dev/dm-") && !dev.starts_with("/dev/mapper/"))
}

const X11_WARNING: &str = "This window runs on X11: any program you start can read your keystrokes (including the \
master password), the screen and the clipboard. Log in with a Wayland session (Ubuntu's default) instead.";
const PTRACE_WARNING: &str = "Debugger attachment between your programs is not restricted (ptrace_scope = 0): \
another program of yours could read what you type into this window. Ask an administrator to set \
kernel.yama.ptrace_scope to 2 (see scripts/harden-vm.sh).";
const IDLE_WARNING: &str = "This desktop does not report idle time to apps, so auto-lock relies on activity in this \
window only. Lock-on-sleep still works.";
const SWAP_WARNING: &str =
    "Swap is not encrypted: decrypted logins of an unlocked vault may be written to it. Only an \
administrator can read swap, but a stolen disk would expose it. Use zram or encrypted swap.";

/// Weaknesses of this computer's setup that the app cannot fix itself.
#[cfg(target_os = "linux")]
pub fn environment_warnings() -> Vec<String> {
    let mut out = Vec::new();
    let session = std::env::var("XDG_SESSION_TYPE").ok();
    let gdk = std::env::var("GDK_BACKEND").ok();
    if runs_on_x11(session.as_deref(), std::env::var_os("WAYLAND_DISPLAY").is_some(), gdk.as_deref()) {
        out.push(X11_WARNING.to_owned());
    }
    if ptrace_unrestricted(std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").ok().as_deref()) {
        out.push(PTRACE_WARNING.to_owned());
    }
    if crate::platform::system_idle().is_none() {
        out.push(IDLE_WARNING.to_owned());
    }
    if std::fs::read_to_string("/proc/swaps").is_ok_and(|s| unencrypted_swap(&s)) {
        out.push(SWAP_WARNING.to_owned());
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub fn environment_warnings() -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs.iter().map(|(k, v)| (OsString::from(k), OsString::from(v))).collect()
    }

    #[test]
    fn code_loading_variables_are_removed() {
        let remove = variables_to_remove(
            vars(&[
                ("LD_PRELOAD", "/home/t/evil.so"),
                ("GTK_MODULES", "gail:atk-bridge"),
                ("WEBKIT_INSPECTOR_HTTP_SERVER", "127.0.0.1:9222"),
                ("LD_LIBRARY_PATH", "/home/t/libs"),
                ("GIO_EXTRA_MODULES", "/home/t/gio"),
                ("HOME", "/home/t"),
                ("WEBKIT_DISABLE_DMABUF_RENDERER", "1"),
                ("PATH", "/usr/bin"),
            ]),
            None,
        );
        let names: Vec<_> = remove.iter().map(|n| n.to_string_lossy().into_owned()).collect();
        assert_eq!(
            names,
            ["LD_PRELOAD", "GTK_MODULES", "WEBKIT_INSPECTOR_HTTP_SERVER", "LD_LIBRARY_PATH", "GIO_EXTRA_MODULES"]
        );
    }

    #[test]
    fn appimage_paths_inside_its_own_mount_are_kept() {
        let exe = Path::new("/tmp/.mount_AegisVxyz/usr/bin/aegis-vault");
        let root = appimage_root(exe).unwrap();
        assert_eq!(root, Path::new("/tmp/.mount_AegisVxyz"));
        let remove = variables_to_remove(
            vars(&[
                ("LD_LIBRARY_PATH", "/tmp/.mount_AegisVxyz/usr/lib:/tmp/.mount_AegisVxyz/usr/lib64"),
                ("GTK_PATH", "/tmp/.mount_AegisVxyz/usr/lib/../../../../home/t"),
                ("GIO_EXTRA_MODULES", "/tmp/.mount_AegisVxyz/usr/lib:/home/t/gio"),
                ("LD_PRELOAD", "/tmp/.mount_AegisVxyz/usr/lib/x.so"),
            ]),
            Some(&root),
        );
        let names: Vec<_> = remove.iter().map(|n| n.to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["GTK_PATH", "GIO_EXTRA_MODULES", "LD_PRELOAD"]);
    }

    #[test]
    fn only_real_appimage_mounts_are_trusted() {
        assert!(appimage_root(Path::new("/usr/bin/aegis-vault")).is_none());
        assert!(appimage_root(Path::new("/home/t/squashfs-root/usr/bin/aegis-vault")).is_none());
        assert!(appimage_root(Path::new("/tmp/evil/usr/bin/aegis-vault")).is_none());
    }

    #[test]
    fn tracer_detection() {
        assert_eq!(tracer_pid("Name:\taegis\nTracerPid:\t0\nUid:\t1000\n"), Some(0));
        assert_eq!(tracer_pid("Name:\taegis\nTracerPid:\t4242\n"), Some(4242));
        assert_eq!(tracer_pid("Name:\taegis\n"), None);
    }

    #[test]
    fn environment_checks() {
        assert!(!runs_on_x11(Some("wayland"), true, None));
        assert!(runs_on_x11(Some("x11"), false, None));
        assert!(runs_on_x11(Some("wayland"), true, Some("x11")));
        assert!(runs_on_x11(Some("wayland"), false, None));
        assert!(!runs_on_x11(Some("wayland"), true, Some("wayland,x11")));

        assert!(ptrace_unrestricted(Some("0\n")));
        assert!(ptrace_unrestricted(None));
        assert!(!ptrace_unrestricted(Some("1\n")));
        assert!(!ptrace_unrestricted(Some("2")));

        let header = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
        assert!(unencrypted_swap(&format!("{header}/swap.img  file  2097148  0  -2\n")));
        assert!(!unencrypted_swap(&format!("{header}/dev/zram0  partition  4G  0  100\n")));
        assert!(!unencrypted_swap(&format!("{header}/dev/dm-1  partition  4G  0  -2\n")));
        assert!(!unencrypted_swap(header));
    }
}
