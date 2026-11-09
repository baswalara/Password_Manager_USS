//! Hardened import of browser password exports (Chrome, Firefox, Bitwarden,
//! generic CSV).
//!
//! Browser CSV exports are *plaintext*. The importer therefore:
//! * enforces a file-size limit (5 MiB) and a row limit (5 000) before/while parsing;
//! * uses a real CSV parser (quoted fields, embedded newlines) and skips
//!   malformed records instead of failing or guessing;
//! * removes control characters from text fields and rejects passwords that
//!   contain them;
//! * validates every field with the same rules as manual entry;
//! * accepts only http(s) URLs (no `javascript:`/`file:` links);
//! * flags cells that start with spreadsheet formula characters (`= + - @`)
//!   – they are stored strictly as inert text and never evaluated;
//! * detects duplicates inside the file;
//! * never puts secret values into error or warning messages.

use std::collections::HashSet;

use aegis_crypto::{SecretString, Zeroizing};
use aegis_totp::TotpConfig;
use aegis_vault::validate;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum CSV size.
pub const MAX_CSV_BYTES: usize = 5 * 1024 * 1024;
/// Maximum number of data rows.
pub const MAX_CSV_ROWS: usize = 5_000;
const MAX_MESSAGES: usize = 100;

/// Detected CSV dialect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsvFormat {
    /// Google Chrome / Chromium / Edge / Brave export.
    Chrome,
    /// Mozilla Firefox export.
    Firefox,
    /// Bitwarden export.
    Bitwarden,
    /// Any CSV with recognisable column names.
    Generic,
}

impl CsvFormat {
    /// Display name.
    pub fn name(self) -> &'static str {
        match self {
            CsvFormat::Chrome => "Chrome / Chromium",
            CsvFormat::Firefox => "Firefox",
            CsvFormat::Bitwarden => "Bitwarden",
            CsvFormat::Generic => "Generic CSV",
        }
    }
}

/// Import errors (whole-file problems).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ImportError {
    /// File too large.
    #[error("the file is larger than 5 MB")]
    TooLarge,
    /// Not UTF-8 text.
    #[error("the file is not a UTF-8 text file")]
    NotText,
    /// Header row missing or no password column.
    #[error("this does not look like a password export (no password column found)")]
    UnknownFormat,
    /// Too many rows.
    #[error("the file has more than 5000 entries")]
    TooManyRows,
    /// No usable rows.
    #[error("no importable logins were found in the file")]
    Empty,
}

/// One importable login.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CsvRow {
    /// Title.
    pub title: String,
    /// Username.
    pub username: String,
    /// Password.
    pub password: SecretString,
    /// Normalised URL or empty.
    pub url: String,
    /// Notes.
    pub notes: SecretString,
    /// TOTP.
    pub totp: Option<TotpConfig>,
}

impl std::fmt::Debug for CsvRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CsvRow([REDACTED])")
    }
}

/// Parsed import.
#[derive(Debug)]
pub struct CsvImport {
    /// Detected dialect.
    pub format: CsvFormat,
    /// Valid rows.
    pub rows: Vec<CsvRow>,
    /// Skipped rows and why (no secrets).
    pub skipped: Vec<String>,
    /// Warnings (no secrets).
    pub warnings: Vec<String>,
}

#[derive(Default)]
struct Columns {
    title: Option<usize>,
    url: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    notes: Option<usize>,
    totp: Option<usize>,
    kind: Option<usize>,
}

fn find(headers: &[String], names: &[&str]) -> Option<usize> {
    headers.iter().position(|h| names.contains(&h.as_str()))
}

fn detect(headers: &[String]) -> Result<(CsvFormat, Columns), ImportError> {
    let has = |n: &str| headers.iter().any(|h| h == n);
    let format = if has("login_uri") || has("login_password") {
        CsvFormat::Bitwarden
    } else if has("httprealm") || has("formactionorigin") {
        CsvFormat::Firefox
    } else if headers.len() >= 4 && has("name") && has("url") && has("username") && has("password") {
        CsvFormat::Chrome
    } else {
        CsvFormat::Generic
    };
    let cols = Columns {
        title: find(headers, &["name", "title", "account", "site", "service"]),
        url: find(headers, &["url", "login_uri", "uri", "website", "web site", "origin"]),
        username: find(headers, &["username", "login_username", "user", "email", "login", "user name"]),
        password: find(headers, &["password", "login_password", "pass"]),
        notes: find(headers, &["note", "notes", "extra", "comments"]),
        totp: find(headers, &["totp", "login_totp", "otp", "otpauth", "2fa"]),
        kind: if format == CsvFormat::Bitwarden { find(headers, &["type"]) } else { None },
    };
    if cols.password.is_none() || (cols.url.is_none() && cols.title.is_none()) {
        return Err(ImportError::UnknownFormat);
    }
    Ok((format, cols))
}

fn strip_control(s: &str, allow_newlines: bool) -> (String, bool) {
    let mut changed = false;
    let out: String = s
        .chars()
        .filter(|c| {
            let invisible = c.is_control() || (!allow_newlines && validate::is_format_char(*c));
            let keep = !invisible || (allow_newlines && matches!(c, '\n' | '\t'));
            changed |= !keep;
            keep
        })
        .collect();
    (out, changed)
}

fn looks_like_formula(s: &str) -> bool {
    matches!(s.trim_start().chars().next(), Some('=' | '+' | '-' | '@'))
        && s.trim_start().chars().nth(1).is_some_and(|c| !c.is_whitespace())
        && s.chars().any(|c| matches!(c, '(' | '!' | '|' | ':'))
}

fn push_msg(list: &mut Vec<String>, msg: String) {
    if list.len() < MAX_MESSAGES {
        list.push(msg);
    } else if list.len() == MAX_MESSAGES {
        list.push("… more messages were omitted".to_owned());
    }
}

/// Parses a CSV export.
pub fn parse_csv(bytes: &[u8]) -> Result<CsvImport, ImportError> {
    if bytes.len() > MAX_CSV_BYTES {
        return Err(ImportError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ImportError::NotText)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    let mut reader = csv::ReaderBuilder::new().has_headers(true).flexible(true).from_reader(text.as_bytes());
    let headers: Vec<String> = reader
        .headers()
        .map_err(|_| ImportError::UnknownFormat)?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let (format, cols) = detect(&headers)?;

    let mut rows = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for (i, record) in reader.records().enumerate() {
        let line = i + 2; // 1-based, after the header
        if i >= MAX_CSV_ROWS {
            return Err(ImportError::TooManyRows);
        }
        let record = match record {
            Ok(r) => r,
            Err(_) => {
                push_msg(&mut skipped, format!("Row {line}: malformed CSV record"));
                continue;
            }
        };
        let get = |c: Option<usize>| c.and_then(|idx| record.get(idx)).unwrap_or("");

        if let Some(kind_col) = cols.kind {
            let kind = record.get(kind_col).unwrap_or("").trim().to_ascii_lowercase();
            if !kind.is_empty() && kind != "login" {
                push_msg(&mut skipped, format!("Row {line}: not a login entry ({kind})"));
                continue;
            }
        }

        let password = SecretString::from(get(cols.password));
        if validate::password(password.expose()).is_err() {
            push_msg(&mut skipped, format!("Row {line}: the password is too long or contains invalid characters"));
            continue;
        }

        let mut sanitized = false;
        let (raw_title, c1) = strip_control(get(cols.title).trim(), false);
        let (username, c2) = strip_control(get(cols.username).trim(), false);
        let (raw_url, c3) = strip_control(get(cols.url).trim(), false);
        let (notes_text, c4) = strip_control(get(cols.notes), true);
        let notes = SecretString::new(notes_text);
        sanitized |= c1 || c2 || c3 || c4;

        let url = match validate::normalize_url(&raw_url) {
            Ok(u) => u,
            Err(_) => {
                push_msg(&mut warnings, format!("Row {line}: unsupported or invalid website address was left empty"));
                String::new()
            }
        };
        let host = aegis_ipc_free_host(&url);
        let title = if !raw_title.is_empty() {
            raw_title
        } else if !host.is_empty() {
            host.clone()
        } else if !username.is_empty() {
            username.clone()
        } else {
            push_msg(&mut skipped, format!("Row {line}: no name, website or username"));
            continue;
        };
        if password.is_empty() && username.is_empty() {
            push_msg(&mut skipped, format!("Row {line}: no username or password"));
            continue;
        }
        if validate::title(&title).is_err()
            || validate::username(&username).is_err()
            || validate::notes(notes.expose()).is_err()
        {
            push_msg(&mut skipped, format!("Row {line}: a field is too long"));
            continue;
        }
        if sanitized {
            push_msg(&mut warnings, format!("Row {line}: invisible control characters were removed"));
        }
        if [title.as_str(), username.as_str(), notes.expose()].iter().any(|s| looks_like_formula(s)) {
            push_msg(
                &mut warnings,
                format!("Row {line}: a field looks like a spreadsheet formula; it is stored as plain text and never evaluated"),
            );
        }

        let raw_totp = Zeroizing::new(get(cols.totp).trim().to_owned());
        let totp = if raw_totp.is_empty() {
            None
        } else {
            match aegis_totp::parse(&raw_totp) {
                Ok(mut t) => {
                    // Issuer/account are displayed: strip invisible characters (BUG-033).
                    t.issuer = strip_control(&t.issuer, false).0;
                    t.account = strip_control(&t.account, false).0;
                    Some(t)
                }
                Err(_) => {
                    push_msg(
                        &mut warnings,
                        format!("Row {line}: the authenticator (TOTP) key was invalid and was not imported"),
                    );
                    None
                }
            }
        };

        let key = (if host.is_empty() { title.to_lowercase() } else { host }, username.to_lowercase());
        if !seen.insert(key) {
            push_msg(&mut skipped, format!("Row {line}: duplicate of an earlier row"));
            continue;
        }
        rows.push(CsvRow { title, username, password, url, notes, totp });
    }
    if rows.is_empty() {
        return Err(ImportError::Empty);
    }
    Ok(CsvImport { format, rows, skipped, warnings })
}

fn aegis_ipc_free_host(url: &str) -> String {
    url::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_owned)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_export() {
        let csv = "name,url,username,password,note\nGitHub,https://github.com/login,alice,pw1,\nBank,bank.example.com,bob,pw2,my note\n";
        let r = parse_csv(csv.as_bytes()).unwrap();
        assert_eq!(r.format, CsvFormat::Chrome);
        assert_eq!(r.rows.len(), 2);
        assert_eq!(r.rows[1].url, "https://bank.example.com/");
        assert_eq!(r.rows[1].notes.expose(), "my note");
    }

    #[test]
    fn firefox_export_derives_titles() {
        let csv = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\"https://accounts.example.org\",\"carol\",\"pw\",,\"https://accounts.example.org\",\"{x}\",\"1\",\"1\",\"1\"\n";
        let r = parse_csv(csv.as_bytes()).unwrap();
        assert_eq!(r.format, CsvFormat::Firefox);
        assert_eq!(r.rows[0].title, "accounts.example.org");
    }

    #[test]
    fn bitwarden_export_skips_non_logins_and_reads_totp() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Mail,,,0,https://mail.example.com,dave,pw,JBSWY3DPEHPK3PXP\n,,note,Secret note,text,,0,,,,\n";
        let r = parse_csv(csv.as_bytes()).unwrap();
        assert_eq!(r.format, CsvFormat::Bitwarden);
        assert_eq!(r.rows.len(), 1);
        assert!(r.rows[0].totp.is_some());
        assert_eq!(r.skipped.len(), 1);
    }

    #[test]
    fn hostile_content_is_neutralised() {
        let csv = concat!(
            "name,url,username,password,note\n",
            "\"=HYPERLINK(\"\"http://evil\"\")\",https://a.com,eve,pw,\n", // formula
            "Bad URL,javascript:alert(1),x,pw,\n",                         // script URL
            "Ctl,https://c.com,\"bell\u{7}user\",pw,\n",                   // control char in username
            "PwCtl,https://d.com,u,\"pa\nss\",\n",                         // newline inside password
            "\"unterminated,https://e.com,u,pw\n",                         // malformed quotes
            "Dup,https://a.com,eve,pw2,\n",                                // duplicate
        );
        let r = parse_csv(csv.as_bytes()).unwrap();
        assert!(r.warnings.iter().any(|w| w.contains("formula")));
        assert!(r.warnings.iter().any(|w| w.contains("website address")));
        assert!(r.warnings.iter().any(|w| w.contains("control characters")));
        let bad_url = r.rows.iter().find(|x| x.title == "Bad URL").unwrap();
        assert_eq!(bad_url.url, "");
        let ctl = r.rows.iter().find(|x| x.title == "Ctl").unwrap();
        assert_eq!(ctl.username, "belluser");
        assert!(r.rows.iter().all(|x| !x.password.expose().contains('\n')));
        // No secret ever appears in messages.
        for m in r.warnings.iter().chain(r.skipped.iter()) {
            assert!(!m.contains("pw"), "{m}");
        }
    }

    #[test]
    fn limits_are_enforced() {
        assert_eq!(parse_csv(&vec![b'a'; MAX_CSV_BYTES + 1]).unwrap_err(), ImportError::TooLarge);
        assert_eq!(parse_csv(&[0xff, 0xfe, 0x00]).unwrap_err(), ImportError::NotText);
        assert_eq!(parse_csv(b"foo,bar\n1,2\n").unwrap_err(), ImportError::UnknownFormat);
        let mut many = String::from("name,url,username,password\n");
        for i in 0..=MAX_CSV_ROWS {
            many.push_str(&format!("s{i},https://s{i}.com,u,p\n"));
        }
        assert_eq!(parse_csv(many.as_bytes()).unwrap_err(), ImportError::TooManyRows);
        let huge_field = format!("name,url,username,password\n{},https://x.com,u,p\n", "T".repeat(5000));
        assert_eq!(parse_csv(huge_field.as_bytes()).unwrap_err(), ImportError::Empty);
    }

    #[test]
    fn debug_never_prints_rows() {
        let r = parse_csv(b"name,url,username,password\nA,https://a.com,u,hunter2\n").unwrap();
        assert!(!format!("{r:?}").contains("hunter2"));
    }
}
