//! Secure clipboard handling (SR-007).
//!
//! * Copies are marked as sensitive so clipboard managers / history skip them:
//!   `x-kde-passwordManagerHint` on Linux (honoured by KDE Klipper and other
//!   managers), `ExcludeClipboardContentFromMonitorProcessing` + cloud/history
//!   exclusion on Windows, and the concealed type on macOS.
//! * Every copy is automatically cleared after a timeout.
//! * Clearing is *verified*: we only clear if the clipboard still holds the
//!   value we placed there (compared by SHA-256, so the secret itself is not
//!   kept around for the comparison). A value the user copied afterwards is
//!   never destroyed.
//! * Secrets are also cleared when the vault locks and when the app exits.
//!
//! Limitation (documented): a clipboard manager that ignores the sensitivity
//! hint may already have stored a copy; no application can recall that.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

/// Clipboard errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ClipboardError {
    /// The OS clipboard is unavailable (e.g. no display server).
    #[error("the system clipboard is not available")]
    Unavailable,
}

/// Abstraction over the OS clipboard so the clearing logic can be tested.
pub trait ClipboardBackend: Send + 'static {
    /// Places `text` on the clipboard, marked as sensitive.
    fn set_sensitive(&mut self, text: &str) -> Result<(), ClipboardError>;
    /// Reads the current text, if any.
    fn get_text(&mut self) -> Option<Zeroizing<String>>;
    /// Clears the clipboard.
    fn clear(&mut self) -> Result<(), ClipboardError>;
}

/// The real OS clipboard (via `arboard`).
pub struct SystemClipboard {
    inner: arboard::Clipboard,
}

impl SystemClipboard {
    /// Connects to the OS clipboard.
    pub fn new() -> Result<Self, ClipboardError> {
        arboard::Clipboard::new().map(|inner| Self { inner }).map_err(|_| ClipboardError::Unavailable)
    }
}

impl ClipboardBackend for SystemClipboard {
    fn set_sensitive(&mut self, text: &str) -> Result<(), ClipboardError> {
        let set = self.inner.set();
        #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
        let set = {
            use arboard::SetExtLinux;
            set.exclude_from_history()
        };
        #[cfg(target_os = "windows")]
        let set = {
            use arboard::SetExtWindows;
            set.exclude_from_history().exclude_from_cloud().exclude_from_monitoring()
        };
        #[cfg(target_os = "macos")]
        let set = {
            use arboard::SetExtApple;
            set.exclude_from_history()
        };
        set.text(text.to_owned()).map_err(|_| ClipboardError::Unavailable)
    }

    fn get_text(&mut self) -> Option<Zeroizing<String>> {
        self.inner.get_text().ok().map(Zeroizing::new)
    }

    fn clear(&mut self) -> Result<(), ClipboardError> {
        self.inner.clear().map_err(|_| ClipboardError::Unavailable)
    }
}

struct Pending {
    generation: u64,
    digest: [u8; 32],
}

struct Inner<B: ClipboardBackend> {
    backend: B,
    pending: Option<Pending>,
    generation: u64,
}

/// Clipboard manager with verified auto-clear.
pub struct ClipboardManager<B: ClipboardBackend> {
    inner: Arc<Mutex<Inner<B>>>,
}

impl<B: ClipboardBackend> Clone for ClipboardManager<B> {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

fn digest(text: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"aegis-clipboard/v1");
    h.update(text.as_bytes());
    h.finalize().into()
}

impl<B: ClipboardBackend> ClipboardManager<B> {
    /// Wraps a backend.
    pub fn new(backend: B) -> Self {
        Self { inner: Arc::new(Mutex::new(Inner { backend, pending: None, generation: 0 })) }
    }

    /// Copies `text` and schedules a verified clear after `clear_after`.
    /// `on_cleared` runs (on a background thread) if the clear happened.
    /// Returns the copy generation.
    pub fn copy(
        &self,
        text: &str,
        clear_after: Duration,
        on_cleared: impl FnOnce() + Send + 'static,
    ) -> Result<u64, ClipboardError> {
        let generation = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            inner.backend.set_sensitive(text)?;
            inner.generation += 1;
            let generation = inner.generation;
            inner.pending = Some(Pending { generation, digest: digest(text) });
            generation
        };
        let me = self.clone();
        thread::Builder::new()
            .name("clipboard-clear".into())
            .spawn(move || {
                thread::sleep(clear_after);
                if me.clear_generation(generation) {
                    on_cleared();
                }
            })
            .map_err(|_| ClipboardError::Unavailable)?;
        Ok(generation)
    }

    /// Clears the clipboard now if it still holds a value we copied.
    /// Returns true if something was cleared.
    pub fn clear_now(&self) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        Self::clear_if_ours(&mut inner)
    }

    /// True if a copied secret is waiting to be cleared.
    pub fn has_pending(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.pending.is_some()
    }

    fn clear_generation(&self, generation: u64) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        match &inner.pending {
            Some(p) if p.generation == generation => Self::clear_if_ours(&mut inner),
            _ => false, // superseded by a newer copy, or already cleared
        }
    }

    fn clear_if_ours(inner: &mut Inner<B>) -> bool {
        let Some(pending) = inner.pending.take() else {
            return false;
        };
        let still_ours = inner
            .backend
            .get_text()
            .map(|current| aegis_crypto_free_ct_eq(&digest(&current), &pending.digest))
            .unwrap_or(false);
        if still_ours {
            inner.backend.clear().is_ok()
        } else {
            false
        }
    }
}

fn aegis_crypto_free_ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

/// In-memory clipboard used by tests.
#[derive(Default)]
pub struct MemoryClipboard {
    /// Current content.
    pub content: Arc<Mutex<Option<String>>>,
    /// Whether the last set was marked sensitive.
    pub last_sensitive: Arc<Mutex<bool>>,
}

impl ClipboardBackend for MemoryClipboard {
    fn set_sensitive(&mut self, text: &str) -> Result<(), ClipboardError> {
        *self.content.lock().unwrap() = Some(text.to_owned());
        *self.last_sensitive.lock().unwrap() = true;
        Ok(())
    }
    fn get_text(&mut self) -> Option<Zeroizing<String>> {
        self.content.lock().unwrap().clone().map(Zeroizing::new)
    }
    fn clear(&mut self) -> Result<(), ClipboardError> {
        *self.content.lock().unwrap() = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn mem() -> (ClipboardManager<MemoryClipboard>, Arc<Mutex<Option<String>>>) {
        let backend = MemoryClipboard::default();
        let content = Arc::clone(&backend.content);
        (ClipboardManager::new(backend), content)
    }

    #[test]
    fn copy_then_auto_clear() {
        let (m, content) = mem();
        let fired = Arc::new(AtomicBool::new(false));
        let f = Arc::clone(&fired);
        m.copy("s3cret", Duration::from_millis(50), move || f.store(true, Ordering::SeqCst)).unwrap();
        assert_eq!(content.lock().unwrap().as_deref(), Some("s3cret"));
        thread::sleep(Duration::from_millis(200));
        assert_eq!(*content.lock().unwrap(), None);
        assert!(fired.load(Ordering::SeqCst));
    }

    #[test]
    fn does_not_clear_values_copied_by_the_user_later() {
        let (m, content) = mem();
        m.copy("s3cret", Duration::from_millis(50), || {}).unwrap();
        *content.lock().unwrap() = Some("user's own text".into());
        thread::sleep(Duration::from_millis(200));
        assert_eq!(content.lock().unwrap().as_deref(), Some("user's own text"));
    }

    #[test]
    fn newer_copy_is_not_cleared_by_older_timer() {
        let (m, content) = mem();
        m.copy("first", Duration::from_millis(50), || {}).unwrap();
        m.copy("second", Duration::from_millis(400), || {}).unwrap();
        thread::sleep(Duration::from_millis(150));
        assert_eq!(content.lock().unwrap().as_deref(), Some("second"));
        thread::sleep(Duration::from_millis(450));
        assert_eq!(*content.lock().unwrap(), None);
    }

    #[test]
    fn clear_now_on_lock() {
        let (m, content) = mem();
        m.copy("s3cret", Duration::from_secs(60), || {}).unwrap();
        assert!(m.has_pending());
        assert!(m.clear_now());
        assert_eq!(*content.lock().unwrap(), None);
        assert!(!m.has_pending());
        assert!(!m.clear_now());
    }
}
