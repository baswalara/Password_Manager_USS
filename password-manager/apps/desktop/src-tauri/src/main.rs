//! Aegis Vault desktop application.
//!
//! The webview (React UI) is treated as untrusted presentation code. All
//! security-relevant state and decisions live in Rust:
//! `aegis-core` (vault service) + this crate (OS integration, IPC commands,
//! auto-lock monitor, clipboard, browser bridge).

// Hide the console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![deny(unsafe_code)]

mod approvals;
mod bridge_server;
mod commands;
mod monitor;
mod platform;
mod state;

use std::sync::Arc;

use aegis_core::VaultService;
use aegis_crypto::kdf::KdfParams;
use aegis_vault::{VaultError, VaultStore};
use tauri::webview::NewWindowResponse;
use tauri::{Manager, RunEvent, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};

use crate::state::AppState;

/// Only the app's own bundled pages may ever be loaded in the window.
fn is_app_url(url: &url::Url) -> bool {
    match url.scheme() {
        "tauri" => url.host_str() == Some("localhost"),
        "http" | "https" => {
            url.host_str() == Some("tauri.localhost")
                || (cfg!(debug_assertions) && url.host_str() == Some("localhost") && url.port() == Some(1420))
        }
        _ => false,
    }
}

/// True only for debug builds launched by `tauri-driver` (end-to-end tests).
fn under_e2e_automation() -> bool {
    cfg!(debug_assertions) && std::env::var("TAURI_WEBVIEW_AUTOMATION").as_deref() == Ok("true")
}

fn data_dir(app: &tauri::App) -> std::path::PathBuf {
    // Debug builds may point at a scratch vault for testing/demos.
    #[cfg(debug_assertions)]
    if let Some(dir) = std::env::var_os("AEGIS_VAULT_DATA_DIR") {
        return dir.into();
    }
    // Windows: the *local* (non-roaming) profile, so the vault is never copied
    // to a domain server by roaming profiles, in its own sub-directory because
    // the webview cache lives under the same local app directory.
    #[cfg(windows)]
    return app
        .path()
        .app_local_data_dir()
        .expect("the platform must provide a local application data directory")
        .join("vault");
    #[cfg(not(windows))]
    app.path().app_data_dir().expect("the platform must provide an application data directory")
}

fn main() {
    platform::harden_process();
    std::panic::set_hook(Box::new(|_| {
        // Never print panic payloads: they could contain data from the vault.
        eprintln!("Aegis Vault hit an internal error and closed to protect your data.");
    }));

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            commands::app_status,
            commands::create_vault,
            commands::unlock,
            commands::recover,
            commands::lock_vault,
            commands::touch,
            commands::list_credentials,
            commands::get_credential,
            commands::reveal_secret,
            commands::copy_secret,
            commands::copy_generated,
            commands::add_credential,
            commands::update_credential,
            commands::delete_credential,
            commands::get_settings,
            commands::update_settings,
            commands::security_report,
            commands::security_events,
            commands::generate_password,
            commands::generate_passphrase,
            commands::check_strength,
            commands::change_master_password,
            commands::regenerate_recovery_key,
            commands::copy_recovery_key,
            commands::acknowledge_recovery_key,
            commands::export_backup,
            commands::select_backup_file,
            commands::restore_backup,
            commands::merge_backup,
            commands::select_csv_file,
            commands::import_csv_commit,
            commands::import_csv_cancel,
            commands::delete_imported_csv,
            commands::restore_previous_version,
            commands::start_over_damaged,
            commands::open_credential_url,
            commands::pending_bridge_requests,
            commands::respond_bridge_request,
            commands::bridge_info,
        ])
        .setup(|app| {
            let store = VaultStore::open(data_dir(app))?;
            let instance_lock = match store.acquire_instance_lock() {
                Ok(l) => l,
                Err(VaultError::Busy) => {
                    app.dialog()
                        .message("Aegis Vault is already running.")
                        .title("Aegis Vault")
                        .kind(MessageDialogKind::Info)
                        .show(|_| std::process::exit(0));
                    return Ok(());
                }
                Err(e) => return Err(Box::new(e)),
            };
            let service = Arc::new(VaultService::new(store, KdfParams::RECOMMENDED));
            app.manage(AppState::new(service, instance_lock));

            // WebKit gets its own (cache) directory so the vault directory only ever
            // contains Aegis Vault's encrypted files.
            let webview_dir = app.path().app_cache_dir().map(|d| d.join("webview"));

            let mut builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()));
            if let Ok(dir) = webview_dir {
                builder = builder.data_directory(dir);
            }
            builder
                .title("Aegis Vault")
                .inner_size(1120.0, 760.0)
                .min_inner_size(860.0, 600.0)
                .center()
                // Excludes the window from screenshots/screen recording where
                // the OS supports it (Windows, macOS).
                .content_protected(true)
                // Ephemeral WebKit data store: the webview persists nothing to disk
                // (no HTTP cache, local storage, cookies or HSTS database). It also
                // prevents WebDriver automation from attaching to release builds.
                // Only debug builds started by the end-to-end test driver skip it.
                .incognito(!under_e2e_automation())
                // Windows WebView2 form "suggestions" must never store credentials.
                .general_autofill_enabled(false)
                .devtools(cfg!(debug_assertions))
                .disable_drag_drop_handler()
                .on_navigation(is_app_url)
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .on_download(|_, _| false)
                .build()?;

            monitor::spawn(app.handle().clone());
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building Aegis Vault");

    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            if let Some(state) = handle.try_state::<AppState>() {
                state.lock_vault(handle, "exit");
            }
        }
    });
}
