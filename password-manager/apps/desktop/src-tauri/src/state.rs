//! Application state shared by commands, the monitor thread and the bridge.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use aegis_backup::CsvImport;
use aegis_clipboard::{ClipboardManager, SystemClipboard};
use aegis_core::VaultService;
use aegis_crypto::Zeroizing;
use aegis_vault::InstanceLock;
use serde::Serialize;
use tauri::{AppHandle, Emitter};

use crate::approvals::Approvals;
use crate::bridge_server::BridgeServer;
use crate::platform;

/// Lock a mutex, recovering from poisoning (a panic elsewhere must never
/// leave the vault permanently unlockable or unlocked).
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// User-activity tracker for auto-lock (suspend-aware clock).
pub struct Activity {
    last: Mutex<Duration>,
}

impl Activity {
    fn new() -> Self {
        Self { last: Mutex::new(platform::boottime()) }
    }

    /// Records user activity now.
    pub fn touch(&self) {
        *lock(&self.last) = platform::boottime();
    }

    /// Time since the last activity (includes time the machine was asleep).
    pub fn idle(&self) -> Duration {
        platform::boottime().saturating_sub(*lock(&self.last))
    }
}

/// A CSV file selected for import, parsed and waiting for confirmation.
pub struct PendingCsv {
    pub import: CsvImport,
    pub path: PathBuf,
}

/// Everything the commands need.
pub struct AppState {
    pub service: Arc<VaultService>,
    pub clipboard: Option<ClipboardManager<SystemClipboard>>,
    pub activity: Activity,
    pub approvals: Approvals,
    pub bridge: BridgeServer,
    /// The most recent recovery key, kept only until the user confirms they
    /// saved it, so it can be copied through the secure clipboard path.
    pub pending_recovery: Mutex<Option<Zeroizing<String>>>,
    pub pending_csv: Mutex<Option<PendingCsv>>,
    /// Path of the last imported CSV, so the user can delete the plaintext file.
    pub imported_csv: Mutex<Option<PathBuf>>,
    pub pending_backup: Mutex<Option<PathBuf>>,
    /// Biometric / security-key provider of this computer.
    pub biometric: Arc<dyn aegis_biometric::BiometricProvider>,
    /// Pending security-key PIN prompt.
    pub pin_prompts: Arc<crate::pin_prompt::PinPrompts>,
    _instance_lock: InstanceLock,
}

#[derive(Clone, Serialize)]
struct LockedEvent<'a> {
    reason: &'a str,
}

impl AppState {
    pub fn new(
        service: Arc<VaultService>,
        instance_lock: InstanceLock,
        biometric: Arc<dyn aegis_biometric::BiometricProvider>,
        pin_prompts: Arc<crate::pin_prompt::PinPrompts>,
    ) -> Self {
        Self {
            service,
            clipboard: SystemClipboard::new().ok().map(ClipboardManager::new),
            activity: Activity::new(),
            approvals: Approvals::default(),
            bridge: BridgeServer::default(),
            pending_recovery: Mutex::new(None),
            pending_csv: Mutex::new(None),
            imported_csv: Mutex::new(None),
            pending_backup: Mutex::new(None),
            biometric,
            pin_prompts,
            _instance_lock: instance_lock,
        }
    }

    /// Locks the vault and wipes every piece of session state: DEK and
    /// decrypted data (inside the service), clipboard secrets, pending
    /// approvals, recovery key, pending imports, and the browser bridge.
    pub fn lock_vault(&self, app: &AppHandle, reason: &str) {
        let was_unlocked = self.service.lock();
        if let Some(c) = &self.clipboard {
            c.clear_now();
        }
        self.approvals.cancel_all();
        *lock(&self.pending_recovery) = None;
        *lock(&self.pending_csv) = None;
        *lock(&self.imported_csv) = None;
        *lock(&self.pending_backup) = None;
        self.bridge.stop();
        if was_unlocked {
            let _ = app.emit("vault-locked", LockedEvent { reason });
        }
    }
}
