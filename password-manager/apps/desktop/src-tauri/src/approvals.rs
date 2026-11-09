//! User approval for browser-extension access ("Allow github.com to use
//! your saved logins?"). Requests wait for an explicit click in the desktop
//! window; silence, timeout or locking means *deny*. At most a few prompts
//! can be pending at once, so a malicious caller cannot flood the user with
//! prompts hoping for an accidental click.

use std::collections::HashMap;
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::Duration;

use aegis_ipc::dto::BridgeApprovalRequest;
use tauri::{AppHandle, Emitter, Manager};

use crate::state::lock;

const MAX_PENDING: usize = 2;
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

struct Pending {
    request: BridgeApprovalRequest,
    reply: mpsc::Sender<bool>,
}

/// Pending approval requests.
#[derive(Default)]
pub struct Approvals {
    pending: Mutex<HashMap<String, Pending>>,
}

impl Approvals {
    /// Shows a prompt in the desktop window and blocks (this runs on a bridge
    /// connection thread) until the user answers or the request times out.
    pub fn request(&self, app: &AppHandle, origin: String, action: &str, credential_title: Option<String>) -> bool {
        let (tx, rx) = mpsc::channel();
        let request_id = match aegis_crypto::random::id_hex() {
            Ok(id) => id,
            Err(_) => return false,
        };
        let request = BridgeApprovalRequest {
            request_id: request_id.clone(),
            origin,
            action: action.to_owned(),
            credential_title,
        };
        {
            let mut pending = lock(&self.pending);
            if pending.len() >= MAX_PENDING {
                return false;
            }
            pending.insert(request_id.clone(), Pending { request: request.clone(), reply: tx });
        }
        let _ = app.emit("bridge-request", request);
        if let Some(w) = app.get_webview_window("main") {
            // Make the prompt visible, but do not grab keyboard focus: a key
            // press or click meant for another window must not land on the
            // prompt (BUG-029). The task bar / dock flashes instead, and the
            // UI keeps "Allow" disabled for a moment after it gains focus.
            let _ = w.unminimize();
            let _ = w.show();
            let _ = w.request_user_attention(Some(tauri::UserAttentionType::Critical));
        }
        let answer = rx.recv_timeout(APPROVAL_TIMEOUT).unwrap_or(false);
        lock(&self.pending).remove(&request_id);
        let _ = app.emit("bridge-request-closed", request_id);
        answer
    }

    /// Delivers the user's answer.
    pub fn respond(&self, request_id: &str, allow: bool) -> bool {
        match lock(&self.pending).remove(request_id) {
            Some(p) => p.reply.send(allow).is_ok(),
            None => false,
        }
    }

    /// Requests currently waiting for an answer.
    pub fn list(&self) -> Vec<BridgeApprovalRequest> {
        lock(&self.pending).values().map(|p| p.request.clone()).collect()
    }

    /// Denies everything (used when the vault locks).
    pub fn cancel_all(&self) {
        // Dropping the senders makes every waiting `recv` return an error = deny.
        lock(&self.pending).clear();
    }
}
