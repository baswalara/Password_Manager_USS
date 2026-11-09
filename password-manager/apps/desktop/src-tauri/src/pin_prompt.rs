//! PIN prompt for security keys (FIDO2). The provider runs on a worker thread
//! and blocks here until the user typed the key's PIN in the desktop window,
//! cancelled, or 60 seconds passed. One request at a time.

use std::sync::mpsc;
use std::sync::Mutex;
use std::time::Duration;

use aegis_crypto::{SecretString, Zeroizing};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};

use crate::state::lock;

const PIN_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PinRequestEvent {
    request_id: String,
    retry: bool,
    attempts_left: Option<u8>,
}

type Reply = mpsc::Sender<Option<Zeroizing<String>>>;

/// Pending PIN request (at most one).
#[derive(Default)]
pub struct PinPrompts {
    pending: Mutex<Option<(String, Reply)>>,
}

impl PinPrompts {
    /// Asks the UI for the security key's PIN; `None` = cancelled / timed out.
    #[cfg_attr(not(feature = "fido2"), allow(dead_code))]
    pub fn request(&self, app: &AppHandle, retry: bool, attempts_left: Option<u8>) -> Option<Zeroizing<String>> {
        let request_id = aegis_crypto::random::id_hex().ok()?;
        let (tx, rx) = mpsc::channel();
        {
            let mut pending = lock(&self.pending);
            if pending.is_some() {
                return None;
            }
            *pending = Some((request_id.clone(), tx));
        }
        let _ =
            app.emit("device-pin-request", PinRequestEvent { request_id: request_id.clone(), retry, attempts_left });
        if let Some(w) = app.get_webview_window("main") {
            let _ = w.set_focus();
        }
        let answer = rx.recv_timeout(PIN_TIMEOUT).ok().flatten();
        lock(&self.pending).take();
        answer
    }

    /// Delivers the user's answer; `false` if no such request is pending.
    pub fn respond(&self, request_id: &str, pin: Option<SecretString>) -> bool {
        let mut pending = lock(&self.pending);
        match pending.as_ref() {
            Some((id, _)) if id == request_id => {
                let (_, reply) = pending.take().expect("checked above");
                reply.send(pin.map(|p| Zeroizing::new(p.expose().to_owned()))).is_ok()
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_without_a_matching_request_are_ignored() {
        let prompts = PinPrompts::default();
        assert!(!prompts.respond("not-pending", Some(SecretString::from("1234"))));
        let (tx, rx) = mpsc::channel();
        *lock(&prompts.pending) = Some(("abc".to_owned(), tx));
        assert!(!prompts.respond("other", None), "wrong request id");
        assert!(prompts.respond("abc", Some(SecretString::from("1234"))));
        assert_eq!(rx.recv().unwrap().as_deref().map(String::as_str), Some("1234"));
        assert!(lock(&prompts.pending).is_none());
    }
}
