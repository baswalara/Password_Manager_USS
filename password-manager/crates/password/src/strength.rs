use serde::Serialize;

/// zxcvbn's matching is super-linear in the input length, so very long inputs
/// are estimated on their first `MAX_ESTIMATE_CHARS` characters. A prefix of
/// that length is already far beyond "very strong", so this never under-rates
/// a strong password in practice, and it bounds CPU use for hostile input.
pub const MAX_ESTIMATE_CHARS: usize = 128;

/// Human-oriented strength estimate.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct StrengthReport {
    /// 0 (very weak) – 4 (very strong).
    pub score: u8,
    /// log10 of the estimated number of guesses.
    pub guesses_log10: f64,
    /// Estimated time to crack offline against a slow hash (10⁴ guesses/s).
    pub crack_time: String,
    /// Main problem with the password, if any.
    pub warning: Option<String>,
    /// Concrete suggestions to improve it.
    pub suggestions: Vec<String>,
    /// Length in characters.
    pub length: usize,
}

/// Estimates password strength. `user_inputs` are context words (e.g. the
/// site name or username) that should count as easily guessable.
pub fn estimate(password: &str, user_inputs: &[&str]) -> StrengthReport {
    let length = password.chars().count();
    if password.is_empty() {
        return StrengthReport {
            score: 0,
            guesses_log10: 0.0,
            crack_time: "instant".to_owned(),
            warning: Some("The password is empty.".to_owned()),
            suggestions: vec!["Use a passphrase of several random words.".to_owned()],
            length: 0,
        };
    }
    let truncated: String = password.chars().take(MAX_ESTIMATE_CHARS).collect();
    let inputs: Vec<&str> = user_inputs.iter().copied().filter(|s| !s.is_empty() && s.len() <= 256).collect();
    let entropy = zxcvbn::zxcvbn(&truncated, &inputs);
    let mut truncated = truncated;
    aegis_crypto::Zeroize::zeroize(&mut truncated);

    let (warning, suggestions) = match entropy.feedback() {
        Some(fb) => (fb.warning().map(|w| w.to_string()), fb.suggestions().iter().map(ToString::to_string).collect()),
        None => (None, Vec::new()),
    };
    StrengthReport {
        score: u8::from(entropy.score()),
        guesses_log10: entropy.guesses_log10(),
        crack_time: entropy.crack_times().offline_slow_hashing_1e4_per_second().to_string(),
        warning,
        suggestions,
        length,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_passwords_score_low() {
        for pw in ["password", "123456", "qwerty123", "iloveyou", "P@ssw0rd"] {
            assert!(estimate(pw, &[]).score <= 1, "{pw} scored too high");
        }
    }

    #[test]
    fn random_passphrase_scores_high() {
        let r = estimate("cobalt-unusual-headset-gravity-quiver-amend", &[]);
        assert_eq!(r.score, 4);
        assert!(r.guesses_log10 > 15.0);
    }

    #[test]
    fn user_inputs_are_penalised() {
        let without = estimate("github2024alice", &[]);
        let with = estimate("github2024alice", &["github", "alice"]);
        assert!(with.guesses_log10 < without.guesses_log10);
    }

    #[test]
    fn empty_and_huge_inputs_are_handled() {
        assert_eq!(estimate("", &[]).score, 0);
        let huge = "a".repeat(100_000);
        let r = estimate(&huge, &[]);
        assert_eq!(r.length, 100_000);
    }
}
