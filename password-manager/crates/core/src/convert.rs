//! Conversions from internal models to UI DTOs (never including secrets).

use aegis_ipc::dto::{CredentialSummary, EventDto, ReportItem, SettingsDto, StrengthDto, TotpInfo};
use aegis_ipc::origin::display_host;
use aegis_password::StrengthReport;
use aegis_totp::{TotpAlgorithm, TotpConfig};
use aegis_vault::{Credential, SecurityEvent, Settings};

/// Strength report → DTO.
pub fn strength_dto(r: &StrengthReport) -> StrengthDto {
    StrengthDto {
        score: r.score,
        crack_time: r.crack_time.clone(),
        warning: r.warning.clone(),
        suggestions: r.suggestions.clone(),
        guesses_log10: r.guesses_log10,
        length: r.length,
    }
}

/// Credential → list row.
pub fn summary(c: &Credential, strength_score: Option<u8>, reused: bool) -> CredentialSummary {
    CredentialSummary {
        id: c.id.clone(),
        title: c.title.clone(),
        username: c.username.clone(),
        url: c.url.clone(),
        host: display_host(&c.url),
        tags: c.tags.clone(),
        favorite: c.favorite,
        has_totp: c.totp.is_some(),
        has_password: !c.password.is_empty(),
        strength_score,
        reused,
        updated_at: c.updated_at,
    }
}

/// Credential → report reference.
pub fn report_item(c: &Credential) -> ReportItem {
    ReportItem { id: c.id.clone(), title: c.title.clone(), username: c.username.clone() }
}

/// TOTP config → metadata (no seed).
pub fn totp_info(t: &TotpConfig) -> TotpInfo {
    TotpInfo {
        issuer: t.issuer.clone(),
        account: t.account.clone(),
        digits: t.digits,
        period: t.period,
        algorithm: match t.algorithm {
            TotpAlgorithm::Sha1 => "SHA1",
            TotpAlgorithm::Sha256 => "SHA256",
            TotpAlgorithm::Sha512 => "SHA512",
        }
        .to_owned(),
    }
}

/// Settings → DTO.
pub fn settings_dto(s: &Settings) -> SettingsDto {
    SettingsDto {
        auto_lock_secs: s.auto_lock_secs,
        clipboard_clear_secs: s.clipboard_clear_secs,
        lock_on_minimize: s.lock_on_minimize,
        lock_on_screen_lock: s.lock_on_screen_lock,
        extension_bridge_enabled: s.extension_bridge_enabled,
    }
}

/// DTO → settings (validated by the caller).
pub fn settings_from(d: &SettingsDto) -> Settings {
    Settings {
        auto_lock_secs: d.auto_lock_secs,
        clipboard_clear_secs: d.clipboard_clear_secs,
        lock_on_minimize: d.lock_on_minimize,
        lock_on_screen_lock: d.lock_on_screen_lock,
        extension_bridge_enabled: d.extension_bridge_enabled,
    }
}

/// Event → DTO.
pub fn event_dto(e: &SecurityEvent) -> EventDto {
    EventDto {
        at: e.at,
        kind: serde_json::to_value(e.kind).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default(),
        detail: e.detail.clone(),
    }
}
