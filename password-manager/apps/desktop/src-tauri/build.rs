//! Build script: generates the Tauri context and an access-control manifest
//! that turns every app command into an explicit permission. Commands not
//! granted in `capabilities/main.json` cannot be invoked from the webview.

const COMMANDS: &[&str] = &[
    "app_status",
    "create_vault",
    "unlock",
    "recover",
    "lock_vault",
    "touch",
    "list_credentials",
    "get_credential",
    "reveal_secret",
    "copy_secret",
    "copy_generated",
    "add_credential",
    "update_credential",
    "delete_credential",
    "get_settings",
    "update_settings",
    "security_report",
    "security_events",
    "generate_password",
    "generate_passphrase",
    "check_strength",
    "change_master_password",
    "regenerate_recovery_key",
    "copy_recovery_key",
    "acknowledge_recovery_key",
    "export_backup",
    "select_backup_file",
    "restore_backup",
    "merge_backup",
    "select_csv_file",
    "import_csv_commit",
    "import_csv_cancel",
    "delete_imported_csv",
    "restore_previous_version",
    "start_over_damaged",
    "open_credential_url",
    "pending_bridge_requests",
    "respond_bridge_request",
    "bridge_info",
    "device_unlock_info",
    "add_device_unlock",
    "remove_device_unlock",
    "unlock_with_device",
    "respond_device_pin",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("failed to run tauri-build");
}
