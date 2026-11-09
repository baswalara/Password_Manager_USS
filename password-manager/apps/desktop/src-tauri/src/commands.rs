//! Tauri commands: the complete IPC surface exposed to the webview.
//!
//! Rules every command follows:
//! * Thin wrapper: all validation and security decisions happen in
//!   `aegis-core` (the UI is untrusted).
//! * Typed inputs only (`deny_unknown_fields` DTOs, closed enums); no command
//!   accepts a file path, shell command or arbitrary key/value data.
//! * File dialogs are opened by Rust, never by the webview.
//! * Secrets are returned only by explicit "reveal" actions; copying never
//!   sends the secret to the webview at all.
//! * Expensive key-derivation work runs on a blocking thread so the UI stays
//!   responsive, and is serialised/throttled by the core.
//! * Errors are structured `ErrorDto`s with safe messages.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aegis_backup::{parse_csv, MAX_CSV_BYTES};
use aegis_biometric::BiometricAvailability;
use aegis_core::CoreError;
use aegis_crypto::{SecretString, Zeroizing};
use aegis_ipc::bridge::{EXTENSION_ID, NATIVE_HOST_NAME};
use aegis_ipc::dto::{
    AppStatus, BiometricDto, BridgeApprovalRequest, CopyResult, CredentialDetail, CredentialInput, CredentialSummary,
    DeviceSlotDto, DeviceUnlockInfo, EventDto, GeneratedDto, ImportOutcome, ImportPreview, RecoveryKeyDto,
    RevealedSecret, SecretField, SecurityReport, SettingsDto, StrengthDto, UnlockResult,
};
use aegis_ipc::{ErrorCode, ErrorDto};
use aegis_password::{PassphrasePolicy, PasswordPolicy};
use aegis_vault::storage::read_bounded;
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;

use crate::bridge_server::BridgeServer;
use crate::platform;
use crate::state::{lock, AppState, PendingCsv};

type CmdResult<T> = Result<T, ErrorDto>;

fn core<T>(r: aegis_core::Result<T>) -> CmdResult<T> {
    r.map_err(ErrorDto::from)
}

fn cancelled() -> ErrorDto {
    ErrorDto::new(ErrorCode::Cancelled, "Cancelled.")
}

/// Runs blocking/expensive work off the main thread.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> CmdResult<T> + Send + 'static) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|_| ErrorDto::internal())?
}

fn biometric_dto(state: &AppState) -> BiometricDto {
    match state.biometric.availability() {
        BiometricAvailability::Available { provider } => BiometricDto { available: true, reason: provider },
        BiometricAvailability::Unavailable { reason } => BiometricDto { available: false, reason },
    }
}

fn remember_recovery_key(state: &AppState, dto: &RecoveryKeyDto) {
    *lock(&state.pending_recovery) = Some(Zeroizing::new(dto.recovery_key.expose().to_owned()));
}

fn clipboard_secs(state: &AppState) -> u32 {
    state.service.current_settings().map(|s| s.clipboard_clear_secs).unwrap_or(20)
}

fn copy_to_clipboard(app: &AppHandle, state: &AppState, value: &str, secs: u32) -> CmdResult<CopyResult> {
    let clipboard = state
        .clipboard
        .as_ref()
        .ok_or_else(|| ErrorDto::new(ErrorCode::NotSupported, "The system clipboard is not available."))?;
    let app2 = app.clone();
    clipboard
        .copy(value, Duration::from_secs(u64::from(secs)), move || {
            let _ = app2.emit("clipboard-cleared", ());
        })
        .map_err(|_| ErrorDto::new(ErrorCode::NotSupported, "The system clipboard is not available."))?;
    Ok(CopyResult { clears_in_secs: secs })
}

/// `YYYY-MM-DD` for default backup file names (civil-from-days, no deps).
fn today() -> String {
    let days = aegis_vault::now_unix().div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

// ------------------------------------------------------------------ status & lifecycle

#[tauri::command]
pub fn app_status(state: State<'_, AppState>) -> AppStatus {
    state.service.status(biometric_dto(&state), BridgeServer::supported())
}

#[tauri::command]
pub async fn create_vault(
    state: State<'_, AppState>,
    password: SecretString,
    confirm: SecretString,
) -> CmdResult<RecoveryKeyDto> {
    let svc = Arc::clone(&state.service);
    let dto = blocking(move || core(svc.create_vault(password.expose(), confirm.expose()))).await?;
    remember_recovery_key(&state, &dto);
    state.activity.touch();
    Ok(dto)
}

#[tauri::command]
pub async fn unlock(state: State<'_, AppState>, password: SecretString) -> CmdResult<UnlockResult> {
    let svc = Arc::clone(&state.service);
    let result = blocking(move || core(svc.unlock(password.expose()))).await?;
    state.activity.touch();
    Ok(result)
}

#[tauri::command]
pub async fn recover(
    state: State<'_, AppState>,
    recovery_key: SecretString,
    new_password: SecretString,
    confirm: SecretString,
) -> CmdResult<RecoveryKeyDto> {
    let svc = Arc::clone(&state.service);
    let dto =
        blocking(move || core(svc.recover(recovery_key.expose(), new_password.expose(), confirm.expose()))).await?;
    remember_recovery_key(&state, &dto);
    state.activity.touch();
    Ok(dto)
}

#[tauri::command]
pub fn lock_vault(app: AppHandle, state: State<'_, AppState>) {
    state.lock_vault(&app, "manual");
}

/// Activity heartbeat from the UI (keyboard/mouse), used by auto-lock.
#[tauri::command]
pub fn touch(state: State<'_, AppState>) {
    if state.service.is_unlocked() {
        state.activity.touch();
    }
}

#[tauri::command]
pub fn restore_previous_version(state: State<'_, AppState>) -> CmdResult<()> {
    core(state.service.restore_previous_version())
}

#[tauri::command]
pub fn start_over_damaged(state: State<'_, AppState>) -> CmdResult<()> {
    core(state.service.quarantine_damaged_vault())
}

// ------------------------------------------------------------------ credentials

#[tauri::command]
pub fn list_credentials(state: State<'_, AppState>) -> CmdResult<Vec<CredentialSummary>> {
    state.activity.touch();
    core(state.service.list())
}

#[tauri::command]
pub fn get_credential(state: State<'_, AppState>, id: String) -> CmdResult<CredentialDetail> {
    state.activity.touch();
    core(state.service.detail(&id))
}

#[tauri::command]
pub fn reveal_secret(state: State<'_, AppState>, id: String, field: SecretField) -> CmdResult<RevealedSecret> {
    state.activity.touch();
    if field == SecretField::Username {
        return Err(CoreError::Invalid("field").into());
    }
    core(state.service.reveal(&id, field))
}

#[tauri::command]
pub fn copy_secret(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    field: SecretField,
) -> CmdResult<CopyResult> {
    state.activity.touch();
    let secret = core(state.service.secret_for_copy(&id, field))?;
    let secs = if field == SecretField::Totp {
        // A TOTP code is useless after its period anyway; keep it short.
        clipboard_secs(&state).min(30)
    } else {
        clipboard_secs(&state)
    };
    copy_to_clipboard(&app, &state, secret.expose(), secs)
}

/// Copies a freshly generated password (from the generator screen) through the
/// same secure path: history-excluded and auto-cleared.
#[tauri::command]
pub fn copy_generated(app: AppHandle, state: State<'_, AppState>, value: SecretString) -> CmdResult<CopyResult> {
    // The generator lives inside the unlocked vault; while locked the webview
    // has no reason to write to the clipboard (BUG-039).
    if !state.service.is_unlocked() {
        return Err(ErrorDto::locked());
    }
    if value.is_empty() || value.expose().len() > 4096 || value.expose().chars().any(char::is_control) {
        return Err(CoreError::Invalid("value").into());
    }
    state.activity.touch();
    copy_to_clipboard(&app, &state, value.expose(), clipboard_secs(&state))
}

#[tauri::command]
pub fn add_credential(state: State<'_, AppState>, input: CredentialInput) -> CmdResult<String> {
    state.activity.touch();
    core(state.service.add(input))
}

#[tauri::command]
pub fn update_credential(state: State<'_, AppState>, id: String, input: CredentialInput) -> CmdResult<()> {
    state.activity.touch();
    core(state.service.update(&id, input))
}

#[tauri::command]
pub fn delete_credential(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.activity.touch();
    core(state.service.delete(&id))
}

#[tauri::command]
pub fn open_credential_url(app: AppHandle, state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.activity.touch();
    let detail = core(state.service.detail(&id))?;
    let url = url::Url::parse(&detail.summary.url).map_err(|_| ErrorDto::from(CoreError::Invalid("URL")))?;
    if !matches!(url.scheme(), "https" | "http") {
        return Err(CoreError::Invalid("URL").into());
    }
    app.opener()
        .open_url(url.as_str(), None::<&str>)
        .map_err(|_| ErrorDto::new(ErrorCode::NotSupported, "Could not open the web browser."))
}

// ------------------------------------------------------------------ settings, reports, generators

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> CmdResult<SettingsDto> {
    core(state.service.settings())
}

/// Changes that weaken protection need `current_password` (the core answers
/// `password_required` otherwise). Runs off the UI thread because it may
/// run the key derivation.
#[tauri::command]
pub async fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: SettingsDto,
    current_password: Option<SecretString>,
) -> CmdResult<SettingsDto> {
    state.activity.touch();
    let svc = Arc::clone(&state.service);
    let updated =
        blocking(move || core(svc.update_settings(&settings, current_password.as_ref().map(SecretString::expose))))
            .await?;
    if updated.extension_bridge_enabled {
        state.bridge.ensure_running(&app);
    } else {
        state.bridge.stop();
        state.approvals.cancel_all();
    }
    Ok(updated)
}

#[tauri::command]
pub fn security_report(state: State<'_, AppState>) -> CmdResult<SecurityReport> {
    state.activity.touch();
    core(state.service.security_report())
}

#[tauri::command]
pub fn security_events(state: State<'_, AppState>) -> CmdResult<Vec<EventDto>> {
    state.activity.touch();
    core(state.service.events())
}

#[tauri::command]
pub fn generate_password(state: State<'_, AppState>, policy: PasswordPolicy) -> CmdResult<GeneratedDto> {
    state.activity.touch();
    core(state.service.generate_password(&policy))
}

#[tauri::command]
pub fn generate_passphrase(state: State<'_, AppState>, policy: PassphrasePolicy) -> CmdResult<GeneratedDto> {
    state.activity.touch();
    core(state.service.generate_passphrase(&policy))
}

#[tauri::command]
pub fn check_strength(
    state: State<'_, AppState>,
    password: SecretString,
    context: Vec<String>,
) -> CmdResult<StrengthDto> {
    let context: Vec<&str> = context.iter().take(8).map(String::as_str).collect();
    core(state.service.strength(password.expose(), &context))
}

// ------------------------------------------------------------------ key management

#[tauri::command]
pub async fn change_master_password(
    state: State<'_, AppState>,
    current: SecretString,
    new_password: SecretString,
    confirm: SecretString,
) -> CmdResult<RecoveryKeyDto> {
    state.activity.touch();
    let svc = Arc::clone(&state.service);
    let dto =
        blocking(move || core(svc.change_master_password(current.expose(), new_password.expose(), confirm.expose())))
            .await?;
    remember_recovery_key(&state, &dto);
    Ok(dto)
}

#[tauri::command]
pub async fn regenerate_recovery_key(state: State<'_, AppState>, current: SecretString) -> CmdResult<RecoveryKeyDto> {
    state.activity.touch();
    let svc = Arc::clone(&state.service);
    let dto = blocking(move || core(svc.regenerate_recovery_key(current.expose()))).await?;
    remember_recovery_key(&state, &dto);
    Ok(dto)
}

/// Copies the just-issued recovery key through the secure clipboard path.
#[tauri::command]
pub fn copy_recovery_key(app: AppHandle, state: State<'_, AppState>) -> CmdResult<CopyResult> {
    let key = lock(&state.pending_recovery)
        .clone()
        .ok_or_else(|| ErrorDto::new(ErrorCode::NotFound, "The recovery key is no longer available."))?;
    copy_to_clipboard(&app, &state, &key, 30)
}

/// The user confirmed they saved the recovery key: forget it.
#[tauri::command]
pub fn acknowledge_recovery_key(state: State<'_, AppState>) {
    *lock(&state.pending_recovery) = None;
    if let Some(c) = &state.clipboard {
        c.clear_now();
    }
}

// ------------------------------------------------------------------ backups

#[tauri::command]
pub async fn export_backup(app: AppHandle, state: State<'_, AppState>) -> CmdResult<bool> {
    if !state.service.is_unlocked() {
        return Err(ErrorDto::locked());
    }
    state.activity.touch();
    let dialog_app = app.clone();
    let chosen = blocking(move || {
        Ok(dialog_app
            .dialog()
            .file()
            .set_title("Save encrypted backup")
            .add_filter("Aegis Vault backup", &[aegis_backup::BACKUP_EXTENSION])
            .set_file_name(format!("aegis-vault-backup-{}.{}", today(), aegis_backup::BACKUP_EXTENSION))
            .blocking_save_file())
    })
    .await?;
    let Some(chosen) = chosen else {
        return Ok(false);
    };
    let mut path: PathBuf = chosen.into_path().map_err(|_| cancelled())?;
    if path.extension().and_then(|e| e.to_str()) != Some(aegis_backup::BACKUP_EXTENSION) {
        path.set_extension(aegis_backup::BACKUP_EXTENSION);
    }
    let svc = Arc::clone(&state.service);
    blocking(move || core(svc.export_backup(&path))).await?;
    Ok(true)
}

/// Opens a file picker for a backup and remembers the choice (the webview
/// never handles paths). Returns the file name for display.
#[tauri::command]
pub async fn select_backup_file(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Option<String>> {
    let dialog_app = app.clone();
    let chosen = blocking(move || {
        Ok(dialog_app
            .dialog()
            .file()
            .set_title("Choose an Aegis Vault backup")
            .add_filter("Aegis Vault backup", &[aegis_backup::BACKUP_EXTENSION, "enc"])
            .blocking_pick_file())
    })
    .await?;
    let Some(chosen) = chosen else {
        return Ok(None);
    };
    let path = chosen.into_path().map_err(|_| cancelled())?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    *lock(&state.pending_backup) = Some(path);
    Ok(Some(name))
}

/// Installs the selected backup as the vault (only when no usable vault exists).
#[tauri::command]
pub async fn restore_backup(state: State<'_, AppState>, password: SecretString) -> CmdResult<UnlockResult> {
    let path = lock(&state.pending_backup).clone().ok_or_else(cancelled)?;
    let svc = Arc::clone(&state.service);
    let result = blocking(move || core(svc.restore_backup_as_vault(&path, password.expose()))).await?;
    *lock(&state.pending_backup) = None;
    state.activity.touch();
    Ok(result)
}

/// Merges the selected backup's entries into the unlocked vault.
#[tauri::command]
pub async fn merge_backup(state: State<'_, AppState>, password: SecretString) -> CmdResult<ImportOutcome> {
    let path = lock(&state.pending_backup).clone().ok_or_else(cancelled)?;
    let svc = Arc::clone(&state.service);
    let result = blocking(move || core(svc.merge_backup(&path, password.expose()))).await?;
    *lock(&state.pending_backup) = None;
    state.activity.touch();
    Ok(result)
}

// ------------------------------------------------------------------ CSV import

#[tauri::command]
pub async fn select_csv_file(app: AppHandle, state: State<'_, AppState>) -> CmdResult<Option<ImportPreview>> {
    if !state.service.is_unlocked() {
        return Err(ErrorDto::locked());
    }
    state.activity.touch();
    let dialog_app = app.clone();
    let chosen = blocking(move || {
        Ok(dialog_app
            .dialog()
            .file()
            .set_title("Choose a browser password export (CSV)")
            .add_filter("CSV file", &["csv"])
            .blocking_pick_file())
    })
    .await?;
    let Some(chosen) = chosen else {
        return Ok(None);
    };
    let path = chosen.into_path().map_err(|_| cancelled())?;
    let bytes = Zeroizing::new(read_bounded(&path, MAX_CSV_BYTES).map_err(|e| ErrorDto::from(CoreError::from(e)))?);
    let import = parse_csv(&bytes).map_err(|e| ErrorDto::from(CoreError::Import(e)))?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let preview = core(state.service.csv_preview(&import, &name))?;
    *lock(&state.pending_csv) = Some(PendingCsv { import, path });
    Ok(Some(preview))
}

#[tauri::command]
pub fn import_csv_commit(state: State<'_, AppState>) -> CmdResult<ImportOutcome> {
    state.activity.touch();
    let pending = lock(&state.pending_csv).take().ok_or_else(cancelled)?;
    let outcome = core(state.service.import_csv(&pending.import.rows))?;
    *lock(&state.imported_csv) = Some(pending.path.clone());
    Ok(outcome)
}

#[tauri::command]
pub fn import_csv_cancel(state: State<'_, AppState>) {
    *lock(&state.pending_csv) = None;
}

/// Overwrites and deletes the plaintext CSV the user just imported (explicit
/// user action, confirmed in the UI). Best effort on SSDs – the UI says so.
#[tauri::command]
pub fn delete_imported_csv(state: State<'_, AppState>) -> CmdResult<()> {
    use std::io::Write;
    if !state.service.is_unlocked() {
        return Err(ErrorDto::locked());
    }
    let path = lock(&state.imported_csv).take().ok_or_else(cancelled)?;
    let meta = std::fs::symlink_metadata(&path).map_err(|_| ErrorDto::from(CoreError::Io))?;
    let is_csv = path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("csv"));
    if !meta.is_file() || !is_csv {
        return Err(CoreError::Invalid("file").into());
    }
    // BUG-034: open without following a symlink and make sure it is still
    // the file checked above, so a file swapped in meanwhile (e.g. a link to
    // another document) is never overwritten.
    let mut f = open_regular_file_no_follow(&path).map_err(|_| ErrorDto::from(CoreError::Invalid("file")))?;
    let opened = f.metadata().map_err(|_| ErrorDto::from(CoreError::Io))?;
    if !opened.is_file() || !same_file(&meta, &opened) {
        return Err(CoreError::Invalid("file").into());
    }
    let zeros = vec![0u8; 64 * 1024];
    let mut remaining = opened.len();
    while remaining > 0 {
        let n = usize::try_from(remaining.min(zeros.len() as u64)).unwrap_or(zeros.len());
        if f.write_all(&zeros[..n]).is_err() {
            break;
        }
        remaining -= n as u64;
    }
    let _ = f.sync_all();
    drop(f);
    std::fs::remove_file(&path).map_err(|_| ErrorDto::from(CoreError::Io))
}

/// Opens `path` for writing without following a symbolic link (or other
/// reparse point) in its last component.
fn open_regular_file_no_follow(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path)
}

/// True if both metadata describe the same regular file.
#[cfg(unix)]
fn same_file(checked: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    checked.dev() == opened.dev() && checked.ino() == opened.ino()
}

#[cfg(windows)]
fn same_file(checked: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    opened.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
        && checked.len() == opened.len()
        && checked.creation_time() == opened.creation_time()
}

#[cfg(not(any(unix, windows)))]
fn same_file(_checked: &std::fs::Metadata, _opened: &std::fs::Metadata) -> bool {
    false
}

// ------------------------------------------------------------------ browser bridge

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeInfo {
    supported: bool,
    running: bool,
    extension_id: &'static str,
    host_name: &'static str,
    host_installed: bool,
    process_hardened: bool,
    keys_memory_locked: bool,
    /// Weaknesses of this computer's setup the app cannot fix (BUG-042).
    environment_warnings: Vec<String>,
}

/// Whether the native messaging host is registered for this user.
fn native_host_registered() -> bool {
    // Windows: scripts/install-native-host.ps1 writes the manifest here and
    // points the browsers' registry keys at it.
    #[cfg(windows)]
    return std::env::var_os("LOCALAPPDATA").is_some_and(|base| {
        PathBuf::from(base)
            .join("AegisVault")
            .join("NativeMessagingHosts")
            .join(format!("{NATIVE_HOST_NAME}.json"))
            .is_file()
    });
    #[cfg(not(windows))]
    std::env::var_os("HOME").is_some_and(|home| {
        let home = PathBuf::from(home);
        ["google-chrome", "chromium", "BraveSoftware/Brave-Browser"].iter().any(|b| {
            home.join(".config").join(b).join("NativeMessagingHosts").join(format!("{NATIVE_HOST_NAME}.json")).is_file()
        })
    })
}

#[tauri::command]
pub fn bridge_info(state: State<'_, AppState>) -> BridgeInfo {
    BridgeInfo {
        supported: BridgeServer::supported(),
        running: state.bridge.is_running(),
        extension_id: EXTENSION_ID,
        host_name: NATIVE_HOST_NAME,
        host_installed: native_host_registered(),
        process_hardened: platform::is_hardened(),
        keys_memory_locked: aegis_crypto::memory_locking_active(),
        environment_warnings: crate::launch_guard::environment_warnings(),
    }
}

#[tauri::command]
pub fn pending_bridge_requests(state: State<'_, AppState>) -> Vec<BridgeApprovalRequest> {
    state.approvals.list()
}

#[tauri::command]
pub fn respond_bridge_request(state: State<'_, AppState>, request_id: String, allow: bool) -> CmdResult<()> {
    state.activity.touch();
    if state.approvals.respond(&request_id, allow) {
        Ok(())
    } else {
        Err(ErrorDto::new(ErrorCode::NotFound, "That request has expired."))
    }
}

// ------------------------------------------------------------------ device unlock (biometrics / security key)

#[tauri::command]
pub fn device_unlock_info(state: State<'_, AppState>) -> DeviceUnlockInfo {
    state.service.device_unlock_info(state.biometric.as_ref())
}

/// Sets up device unlock. Runs off the UI thread: the platform shows its own
/// face / fingerprint / PIN prompt.
#[tauri::command]
pub async fn add_device_unlock(
    state: State<'_, AppState>,
    label: String,
    current_password: SecretString,
) -> CmdResult<DeviceSlotDto> {
    if label.chars().count() > 64 {
        return Err(CoreError::Invalid("label").into());
    }
    state.activity.touch();
    let svc = Arc::clone(&state.service);
    let provider = Arc::clone(&state.biometric);
    blocking(move || core(svc.add_device_unlock(provider.as_ref(), &label, current_password.expose()))).await
}

/// Removing a device unlock needs the current master password (BUG-031).
#[tauri::command]
pub async fn remove_device_unlock(
    state: State<'_, AppState>,
    id: String,
    current_password: SecretString,
) -> CmdResult<()> {
    state.activity.touch();
    let svc = Arc::clone(&state.service);
    blocking(move || core(svc.remove_device_unlock(&id, current_password.expose()))).await
}

#[tauri::command]
pub async fn unlock_with_device(state: State<'_, AppState>, id: String) -> CmdResult<UnlockResult> {
    let svc = Arc::clone(&state.service);
    let provider = Arc::clone(&state.biometric);
    let result = blocking(move || core(svc.unlock_with_device(provider.as_ref(), &id))).await?;
    state.activity.touch();
    Ok(result)
}

/// Answer to a security-key PIN prompt (`pin = None` cancels).
#[tauri::command]
pub fn respond_device_pin(state: State<'_, AppState>, request_id: String, pin: Option<SecretString>) -> bool {
    if pin.as_ref().is_some_and(|p| p.expose().len() > 255) {
        return false;
    }
    state.pin_prompts.respond(&request_id, pin)
}
