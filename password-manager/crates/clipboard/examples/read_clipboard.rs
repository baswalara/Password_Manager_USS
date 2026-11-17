//! Prints a SHA-256 fingerprint of the current clipboard text (never the
//! text itself). Used by the end-to-end clipboard check.
//! Run: `cargo run -q -p aegis-clipboard --example read_clipboard`
use sha2::{Digest, Sha256};

fn main() {
    let mut cb = match arboard::Clipboard::new() {
        Ok(cb) => cb,
        Err(_) => {
            println!("unavailable");
            return;
        }
    };
    match cb.get_text() {
        Ok(t) if !t.is_empty() => {
            let digest = Sha256::digest(t.as_bytes());
            let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
            println!("text:{hex}");
        }
        _ => println!("empty"),
    }
}
