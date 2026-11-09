//! Second, independent record of the newest vault generation opened on this
//! device, kept **outside the vault directory** (SR-027).
//!
//! The rollback hint in the unlock guard lives next to the vault, so restoring
//! an old copy of the *whole folder* (an old backup of the directory, a sync
//! conflict, an attacker who can write to that folder only) would roll the
//! hint back too. The witness lives elsewhere (the app's config directory),
//! so such a rollback is still detected. Like the guard, it *detects*; it
//! cannot prevent a same-user attacker who rewrites both locations.
//!
//! It also keeps a copy of the failed-unlock counter (BUG-027), so resetting
//! the guard file in the vault folder alone does not lift the brute-force
//! delay, and it remembers whether its file was missing or unreadable when
//! loaded, so the core can report a deleted witness (BUG-032).

use std::path::{Path, PathBuf};

use aegis_vault::storage::{read_bounded, write_atomic, FailPoint};
use serde::{Deserialize, Serialize};

const MAX_WITNESS_FILE: usize = 4 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessState {
    vault_id: String,
    generation: u64,
    /// Mirror of the unlock guard's consecutive failure count.
    #[serde(default)]
    failures: u32,
}

/// File-backed generation witness.
#[derive(Debug)]
pub struct GenerationWitness {
    path: PathBuf,
    state: Option<WitnessState>,
    /// The file could not be read or parsed when loaded.
    missing_on_load: bool,
}

impl GenerationWitness {
    /// Loads the witness at `path`; a missing or unreadable file means "no
    /// history yet" (it is rebuilt on the next successful unlock), and
    /// [`Self::was_missing`] reports it.
    pub fn load(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let state = read_bounded(&path, MAX_WITNESS_FILE)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<WitnessState>(&bytes).ok());
        let missing_on_load = state.is_none();
        Self { path, state, missing_on_load }
    }

    /// True if the witness file was missing or damaged when it was loaded.
    pub fn was_missing(&self) -> bool {
        self.missing_on_load
    }

    /// The mirrored failure count (0 if none recorded).
    pub fn failures(&self) -> u32 {
        self.state.as_ref().map_or(0, |s| s.failures)
    }

    /// Mirrors the guard's failure count.
    pub fn note_failures(&mut self, failures: u32) {
        let state = self.state.get_or_insert_with(WitnessState::default);
        if state.failures != failures {
            state.failures = failures;
            self.persist();
        }
    }

    /// Records the opened (or newly written) generation. Returns `true` if it
    /// is older than the newest generation this device has seen (rollback).
    pub fn note(&mut self, vault_id: &str, generation: u64) -> bool {
        let rollback = self.state.as_ref().is_some_and(|s| s.vault_id == vault_id && generation < s.generation);
        let newer = self.state.as_ref().is_none_or(|s| s.vault_id != vault_id || generation > s.generation);
        if newer {
            let failures = self.failures();
            self.state = Some(WitnessState { vault_id: vault_id.to_owned(), generation, failures });
            self.persist();
            // The history is rebuilt now; a missing file is reported only once.
            self.missing_on_load = false;
        }
        rollback
    }

    /// Starts a new history (new vault, restored backup).
    pub fn reset(&mut self, vault_id: &str, generation: u64) {
        self.state = Some(WitnessState { vault_id: vault_id.to_owned(), generation, failures: 0 });
        self.missing_on_load = false;
        self.persist();
    }

    /// Location of the witness file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn persist(&self) {
        let Some(state) = &self.state else { return };
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(bytes) = serde_json::to_vec(state) {
            // Best effort: the witness is an additional check, never a reason
            // to refuse access to the vault.
            let _ = write_atomic(&self.path, &bytes, FailPoint::None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_older_generations_and_survives_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("witness.json");
        let mut w = GenerationWitness::load(&p);
        assert!(!w.note("vault-a", 3));
        assert!(!w.note("vault-a", 9));
        let mut w = GenerationWitness::load(&p);
        assert!(w.note("vault-a", 4), "older generation must be flagged after a restart");
        assert!(!w.note("vault-b", 1), "a different vault starts a new history");
    }

    #[test]
    fn failure_count_is_mirrored_and_survives_generation_updates() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("witness.json");
        let mut w = GenerationWitness::load(&p);
        assert!(w.was_missing());
        w.note("vault-a", 3);
        w.note_failures(7);
        w.note("vault-a", 4);
        let w = GenerationWitness::load(&p);
        assert!(!w.was_missing());
        assert_eq!(w.failures(), 7);
    }

    #[test]
    fn old_witness_files_without_a_counter_still_load() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("witness.json");
        std::fs::write(&p, br#"{"vault_id":"v","generation":5}"#).unwrap();
        let mut w = GenerationWitness::load(&p);
        assert!(!w.was_missing());
        assert_eq!(w.failures(), 0);
        assert!(w.note("v", 4));
    }

    #[test]
    fn reset_starts_a_new_history_and_garbage_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("witness.json");
        std::fs::write(&p, b"{not json").unwrap();
        let mut w = GenerationWitness::load(&p);
        assert!(!w.note("vault-a", 5));
        w.reset("vault-a", 2);
        assert!(!w.note("vault-a", 2));
    }
}
