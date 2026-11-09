//! Audited Windows system-call wrappers used by the desktop app and the
//! native messaging host. This crate (together with the Linux module
//! `apps/desktop/src-tauri/src/platform.rs` and `crates/native-host/src/main.rs`)
//! is the only place where `unsafe` code is allowed; every block documents why
//! it is sound. On non-Windows targets the crate is empty.
//!
//! Provided:
//! * [`harden_process`] – owner-restricted process DACL (other processes of the
//!   same user cannot open the app to read or write its memory, inject threads
//!   or duplicate its handles), crash dumps without heap memory, extension-point
//!   and remote/low-integrity image-load mitigations.
//! * [`boot_time`] / [`awake_time`] – a clock that keeps running in sleep and
//!   one that stops, so the auto-lock monitor can detect suspend/hibernate.
//! * [`input_desktop_locked`] – whether the workstation is locked.
//! * [`system_idle`] – time since the last keyboard/mouse input in the session.
//! * [`restrict_to_owner`] – protected owner-only ACL on a directory (the vault
//!   folder), equivalent to `chmod 0700` and independent of inherited ACLs.
//! * [`PipeListener`] / [`open_pipe_client`] – named pipe restricted to the
//!   current user's SID, local clients only, squatting-resistant.
//! * [`pipe_client_pid`], [`pipe_server_pid`], [`process_image_path`] –
//!   identify the program at the other end of a pipe.

#![cfg_attr(not(windows), forbid(unsafe_code))]
#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::{c_void, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
    SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Diagnostics::Debug::{SetErrorMode, SEM_NOGPFAULTERRORBOX};
use windows_sys::Win32::System::ErrorReporting::{WerSetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_READOBJECTS, UOI_NAME,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::SystemServices::{
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY, PROCESS_MITIGATION_IMAGE_LOAD_POLICY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
    QueryFullProcessImageNameW, SetProcessMitigationPolicy, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

/// Rights other processes of the same user keep on the app process:
/// SYNCHRONIZE (wait for exit), PROCESS_QUERY_LIMITED_INFORMATION (Task
/// Manager), PROCESS_TERMINATE (end task). Notably absent: PROCESS_VM_READ,
/// PROCESS_VM_WRITE, PROCESS_VM_OPERATION, PROCESS_CREATE_THREAD,
/// PROCESS_DUP_HANDLE.
const USER_PROCESS_RIGHTS: u32 = 0x0010_0000 | 0x0000_1000 | 0x0000_0001;
/// Pipe buffer size; requests and responses are far smaller.
const PIPE_BUFFER: u32 = 64 * 1024;

static HARDENED: AtomicBool = AtomicBool::new(false);

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// A security descriptor allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is created once, never mutated afterwards and only
// read by the kernel; it is freed exactly once in `Drop`.
unsafe impl Send for SecurityDescriptor {}
// SAFETY: see `Send` – shared access is read-only.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let text = wide(OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `text` is a NUL-terminated UTF-16 string that outlives the
        // call; `sd` is a valid out-pointer; the size out-parameter is optional.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }

    fn dacl(&self) -> Option<*mut ACL> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `self.0` is a valid self-relative descriptor; all out-pointers
        // are valid. The returned DACL points into the descriptor and lives as
        // long as `self`.
        let ok = unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) };
        (ok != 0 && present != 0 && !dacl.is_null()).then_some(dacl)
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated with LocalAlloc by the conversion function, freed once.
        unsafe { LocalFree(self.0 as HLOCAL) };
    }
}

/// String SID of the user running this process (e.g. `S-1-5-21-…-1001`).
pub fn current_user_sid() -> Option<String> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the pseudo-handle from GetCurrentProcess is always valid; `token`
    // is a valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    // SAFETY: `token` was just opened by us and is closed exactly once.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };

    let mut needed = 0u32;
    // SAFETY: size query – a null buffer with length 0 is allowed.
    unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 || needed > 4096 {
        return None;
    }
    // u64 storage keeps the buffer aligned for TOKEN_USER.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: `buf` is writable and at least `needed` bytes long.
    let ok =
        unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, buf.as_mut_ptr().cast(), needed, &mut needed) };
    if ok == 0 {
        return None;
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID pointer
    // points into the same buffer, which is still alive.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is a valid SID; `text` receives a LocalAlloc'd string.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
        return None;
    }
    // SAFETY: `text` is a NUL-terminated UTF-16 string allocated above.
    let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    // SAFETY: `len` u16 values starting at `text` were just validated as readable.
    let result = String::from_utf16(unsafe { std::slice::from_raw_parts(text, len) }).ok();
    // SAFETY: allocated by ConvertSidToStringSidW, freed once.
    unsafe { LocalFree(text as HLOCAL) };
    result
}

/// Applies Windows process hardening. Returns whether the protective DACL is
/// in effect (failures of the optional mitigations are ignored: they are
/// defence in depth and not available on every Windows version).
pub fn harden_process() -> bool {
    // Crash dumps (Windows Error Reporting) must not contain heap memory,
    // which is where decrypted vault data lives; no crash dialog either.
    // SAFETY: both calls take plain flags and have no memory preconditions.
    unsafe {
        WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
        SetErrorMode(SEM_NOGPFAULTERRORBOX);
    }

    // Block legacy DLL injection points (AppInit DLLs, window hooks of
    // legacy extension points) and DLLs loaded from network shares or
    // low-integrity locations.
    let mut ext = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY::default();
    ext.Anonymous.Flags = 0x1; // DisableExtensionPoints
    let mut img = PROCESS_MITIGATION_IMAGE_LOAD_POLICY::default();
    img.Anonymous.Flags = 0x1 | 0x2; // NoRemoteImages | NoLowMandatoryLabelImages
                                     // SAFETY: each buffer is a correctly sized, initialised policy struct that
                                     // outlives the call.
    unsafe {
        SetProcessMitigationPolicy(
            ProcessExtensionPointDisablePolicy,
            (&ext as *const PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY).cast::<c_void>(),
            std::mem::size_of_val(&ext),
        );
        SetProcessMitigationPolicy(
            ProcessImageLoadPolicy,
            (&img as *const PROCESS_MITIGATION_IMAGE_LOAD_POLICY).cast::<c_void>(),
            std::mem::size_of_val(&img),
        );
    }

    // Replace the process DACL: SYSTEM keeps full access, our own user only
    // the harmless rights in USER_PROCESS_RIGHTS. Other non-elevated processes
    // of the same user can therefore no longer read the unlocked vault key
    // from memory with OpenProcess(PROCESS_VM_READ) / ReadProcessMemory.
    let applied = current_user_sid()
        .and_then(|sid| {
            SecurityDescriptor::from_sddl(&format!("D:P(A;;0x{USER_PROCESS_RIGHTS:x};;;{sid})(A;;GA;;;SY)")).ok()
        })
        .and_then(|sd| {
            let dacl = sd.dacl()?;
            // SAFETY: the pseudo-handle is valid; `dacl` points into `sd`,
            // which is alive for the duration of the call.
            let rc = unsafe {
                SetSecurityInfo(
                    GetCurrentProcess(),
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    dacl,
                    ptr::null(),
                )
            };
            Some(rc == 0)
        })
        .unwrap_or(false);
    HARDENED.store(applied, Ordering::SeqCst);
    applied
}

/// Whether [`harden_process`] succeeded in this process.
pub fn is_hardened() -> bool {
    HARDENED.load(Ordering::SeqCst)
}

/// Replaces the ACL of `path` (a directory) with a *protected* one that grants
/// full access to the current user and SYSTEM only, inherited by every file
/// created inside. Inherited ACEs from the parent (e.g. a shared or
/// misconfigured profile folder) no longer apply – the equivalent of
/// `chmod 0700` on Linux.
pub fn restrict_to_owner(path: &std::path::Path) -> io::Result<()> {
    let sid = current_user_sid().ok_or_else(|| io::Error::other("no user SID"))?;
    let sd = SecurityDescriptor::from_sddl(&format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"))?;
    let dacl = sd.dacl().ok_or_else(|| io::Error::other("no DACL"))?;
    let name = wide(path.as_os_str());
    // SAFETY: `name` is NUL-terminated UTF-16 that outlives the call; `dacl`
    // points into `sd`, which is alive for the duration of the call.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(i32::try_from(rc).unwrap_or(i32::MAX)))
    }
}

/// Time since boot, **including** time spent asleep or hibernated.
pub fn boot_time() -> Duration {
    // SAFETY: no preconditions.
    Duration::from_millis(unsafe { GetTickCount64() })
}

/// Time since boot, **excluding** sleep and hibernation.
pub fn awake_time() -> Duration {
    let mut t = 0u64;
    // SAFETY: `t` is a valid out-pointer.
    if unsafe { QueryUnbiasedInterruptTime(&mut t) } == 0 {
        return boot_time();
    }
    Duration::from_nanos(t.saturating_mul(100))
}

/// Time since the last keyboard or mouse input anywhere in this session.
pub fn system_idle() -> Option<Duration> {
    let mut info = LASTINPUTINFO { cbSize: u32::try_from(std::mem::size_of::<LASTINPUTINFO>()).ok()?, dwTime: 0 };
    // SAFETY: `info` is a correctly sized, writable LASTINPUTINFO.
    if unsafe { GetLastInputInfo(&mut info) } == 0 {
        return None;
    }
    // Both values are in the 32-bit tick domain (wrapping after ~49.7 days).
    // SAFETY: no preconditions.
    let now = unsafe { GetTickCount64() } as u32;
    Some(Duration::from_millis(u64::from(now.wrapping_sub(info.dwTime))))
}

/// True if the user's input desktop is not the normal `Default` desktop:
/// the workstation is locked (Winlogon desktop) or a secure-desktop prompt
/// is showing. Errs on the side of "locked".
pub fn input_desktop_locked() -> bool {
    // SAFETY: plain flags; a null return is handled below.
    let desk = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    if desk.is_null() {
        return true;
    }
    let mut name = [0u16; 64];
    let mut needed = 0u32;
    // SAFETY: `desk` is a valid desktop handle; `name` is writable for the
    // byte length passed.
    let ok = unsafe {
        GetUserObjectInformationW(
            desk,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            u32::try_from(std::mem::size_of_val(&name)).unwrap_or(0),
            &mut needed,
        )
    };
    // SAFETY: opened above, closed once.
    unsafe { CloseDesktop(desk) };
    if ok == 0 {
        return true;
    }
    let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    !String::from_utf16_lossy(&name[..len]).eq_ignore_ascii_case("Default")
}

/// Full path of the executable of process `pid`.
pub fn process_image_path(pid: u32) -> Option<PathBuf> {
    // SAFETY: plain arguments; a null return is handled.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    // SAFETY: just opened by us, closed exactly once.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut buf = vec![0u16; 32 * 1024];
    let mut len = u32::try_from(buf.len()).unwrap_or(0);
    // SAFETY: `buf` is writable for `len` UTF-16 units; `len` is updated to
    // the number of characters written.
    let ok =
        unsafe { QueryFullProcessImageNameW(process.as_raw_handle(), PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    if ok == 0 {
        return None;
    }
    buf.truncate(len as usize);
    Some(PathBuf::from(OsString::from_wide(&buf)))
}

/// Process id of the client connected to a server pipe handle.
pub fn pipe_client_pid(pipe: &File) -> Option<u32> {
    let mut pid = 0u32;
    // SAFETY: `pipe` is a live pipe handle owned by `File`; `pid` is valid.
    (unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } != 0).then_some(pid)
}

/// Process id of the server at the other end of a client pipe handle.
pub fn pipe_server_pid(pipe: &File) -> Option<u32> {
    let mut pid = 0u32;
    // SAFETY: `pipe` is a live pipe handle owned by `File`; `pid` is valid.
    (unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } != 0).then_some(pid)
}

/// Forces a connected server pipe closed, which also aborts a read that is
/// blocked on it in another thread (used as a read timeout).
pub fn disconnect_pipe(pipe: &File) {
    // SAFETY: `pipe` is a live server pipe handle owned by `File`.
    unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) };
}

/// Opens the client end of a named pipe. The server is only allowed to
/// *identify* us, never to impersonate us.
pub fn open_pipe_client(name: &str) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(name)
}

/// Server side of an owner-only named pipe.
///
/// * The ACL grants access to `owner_sid` only (not even other local users or
///   the "Everyone"/anonymous read access of the default pipe ACL).
/// * Remote (SMB) clients are rejected.
/// * The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so
///   binding fails if another process already owns the name, and one idle
///   instance is always kept open so the name can never be taken over later.
pub struct PipeListener {
    name: Vec<u16>,
    security: SecurityDescriptor,
    pending: Mutex<Option<OwnedHandle>>,
}

impl PipeListener {
    /// Creates the pipe `name` (e.g. `\\.\pipe\…`) for `owner_sid`.
    pub fn bind(name: &str, owner_sid: &str) -> io::Result<Self> {
        let security = SecurityDescriptor::from_sddl(&format!("D:P(A;;GA;;;{owner_sid})"))?;
        let listener = Self { name: wide(OsStr::new(name)), security, pending: Mutex::new(None) };
        let first = listener.create_instance(true)?;
        *listener.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(first);
        Ok(listener)
    }

    fn create_instance(&self, first: bool) -> io::Result<OwnedHandle> {
        let attrs = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: self.security.0,
            bInheritHandle: 0,
        };
        let open_mode = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        // SAFETY: `self.name` is NUL-terminated UTF-16; `attrs` and the
        // descriptor it points to outlive the call.
        let handle = unsafe {
            CreateNamedPipeW(
                self.name.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                &attrs,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh, valid handle owned by nobody else.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }

    /// Blocks until a client connects and returns the connected pipe.
    pub fn accept(&self) -> io::Result<File> {
        let handle = match self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
            Some(h) => h,
            None => self.create_instance(false)?,
        };
        // SAFETY: `handle` is a valid, unconnected server pipe; synchronous
        // mode, so no OVERLAPPED structure is needed.
        let ok = unsafe { ConnectNamedPipe(handle.as_raw_handle(), ptr::null_mut()) };
        // SAFETY: reading the calling thread's last-error value.
        if ok == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            return Err(io::Error::last_os_error());
        }
        // Keep the name occupied before handing this instance out.
        if let Ok(next) = self.create_instance(false) {
            *self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(next);
        }
        Ok(File::from(handle))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    #[test]
    fn current_user_has_a_sid() {
        let sid = current_user_sid().expect("sid");
        assert!(sid.starts_with("S-1-"), "{sid}");
    }

    #[test]
    fn own_image_path_is_found() {
        let me = process_image_path(std::process::id()).expect("image path");
        assert_eq!(me.canonicalize().unwrap(), std::env::current_exe().unwrap().canonicalize().unwrap());
    }

    #[test]
    fn owner_only_directory_acl_is_applied() {
        let dir = std::env::temp_dir().join(format!("aegis-winsys-acl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        restrict_to_owner(&dir).unwrap();
        // Still usable by the owner afterwards, including new files inside.
        std::fs::write(dir.join("f"), b"x").unwrap();
        assert_eq!(std::fs::read(dir.join("f")).unwrap(), b"x");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn system_idle_is_available() {
        assert!(system_idle().is_some());
    }

    #[test]
    fn clocks_are_consistent() {
        assert!(boot_time() + Duration::from_secs(1) >= awake_time());
    }

    #[test]
    fn owner_only_pipe_roundtrip_and_peer_identification() {
        let sid = current_user_sid().unwrap();
        let name = format!(r"\\.\pipe\aegis-winsys-test-{}", std::process::id());
        let listener = PipeListener::bind(&name, &sid).unwrap();
        // A second "first instance" must fail: the name is taken.
        assert!(PipeListener::bind(&name, &sid).is_err());
        let client_name = name.clone();
        let client = std::thread::spawn(move || {
            let mut c = open_pipe_client(&client_name).unwrap();
            assert_eq!(pipe_server_pid(&c), Some(std::process::id()));
            c.write_all(b"ping\n").unwrap();
            let mut answer = [0u8; 5];
            c.read_exact(&mut answer).unwrap();
            answer
        });
        let mut server = listener.accept().unwrap();
        assert_eq!(pipe_client_pid(&server), Some(std::process::id()));
        let mut got = [0u8; 5];
        server.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping\n");
        server.write_all(b"pong\n").unwrap();
        assert_eq!(&client.join().unwrap(), b"pong\n");
    }
}
