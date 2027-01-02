//! The app's texts. Spanish and English are complete; the other languages have those of the
//! official app.

use std::{
    collections::HashMap,
    sync::{LazyLock, RwLock},
};

use bitoxide_core::{BadFile, CoreError};

use crate::languages::OTHERS;

type Table = HashMap<&'static str, &'static str>;

/// What is missing appears in English.
static CHOSEN: LazyLock<RwLock<&Table>> = LazyLock::new(|| RwLock::new(&*ES));
static ES: LazyLock<Table> = LazyLock::new(|| read(include_str!("../locales/es.json")));
static EN: LazyLock<Table> = LazyLock::new(|| read(include_str!("../locales/en.json")));

fn read(json: &'static str) -> Table {
    let map: HashMap<String, String> =
        serde_json::from_str(json).expect("malformed translation file");
    // They live as long as the program.
    map.into_iter()
        .map(|(k, v)| (&*k.leak(), &*v.leak()))
        .collect()
}

/// With the position the settings store: 0 is the system's.
pub fn set_language(position: i32) {
    let position = usize::try_from(position).unwrap_or(0);
    let table = match if position == 0 {
        system_default()
    } else {
        position
    } {
        1 => &*ES,
        2 => &*EN,
        // It stays in memory: it is a few KB, and nobody changes language many times.
        n => OTHERS
            .get(n - 3)
            .map_or(&*EN, |o| &*Box::leak(Box::new(read(o.2)))),
    };
    *CHOSEN
        .write()
        .expect("nothing panics while holding the language") = table;
}

/// "Same as system" and each language with its name.
pub fn languages() -> Vec<String> {
    let built_in = [t("sameAsSystem"), "Español".into(), "English".into()];
    let others = OTHERS.iter().map(|o| o.1.to_owned());
    built_in.into_iter().chain(others).collect()
}

fn system_default() -> usize {
    position_of(&crate::system::language())
}

/// The position of the language closest to a system one, like `pt-BR` or `de-AT`.
fn position_of(name: &str) -> usize {
    let name = match name {
        n if n.starts_with("zh-Hant") || n == "zh-HK" || n == "zh-MO" => "zh-TW",
        n if n.starts_with("zh") && n != "zh-TW" => "zh-CN",
        n if n.starts_with("pt") && n != "pt-BR" => "pt-PT",
        n if n == "no" || n.starts_with("no-") => "nb",
        n => n,
    };
    let root = name.split('-').next().unwrap_or_default();
    let search = |n: &str| OTHERS.iter().position(|o| o.0.eq_ignore_ascii_case(n));
    match root {
        "es" => 1,
        "en" => search(name).map_or(2, |p| p + 3),
        _ => search(name).or_else(|| search(root)).map_or(2, |p| p + 3),
    }
}

/// What is added to the key of a text that changes on this system.
const OS_SUFFIX: &str = if cfg!(windows) {
    "OnWindows"
} else if cfg!(target_os = "macos") {
    "OnMac"
} else {
    "OnLinux"
};

/// The text in the chosen language. A key that does not exist is returned as it is.
pub fn t(key: &str) -> String {
    let chosen = *CHOSEN
        .read()
        .expect("nothing panics while holding the language");
    let search = |c: &str| chosen.get(c).or_else(|| EN.get(c));
    let text = search(&format!("{key}{OS_SUFFIX}")).or_else(|| search(key));
    text.map_or_else(|| key.to_owned(), |t| (*t).to_owned())
}

pub fn failure(f: &CoreError) -> String {
    match f {
        CoreError::WrongPassword => t("errorPassword"),
        CoreError::HiddenSettings => t("errorHiddenSettings"),
        CoreError::WrongPin => t("invalidPin"),
        CoreError::PinExhausted => t("tooManyInvalidPinEntryAttemptsLoggingOut"),
        CoreError::AliasKey => t("aliasBadKey"),
        CoreError::KeyHasPassword => t("enterSshKeyPasswordDesc"),
        CoreError::Cancelled => t("errorHello"),
        CoreError::Locked => t("errorLocked"),
        CoreError::Offline => t("errorConnection"),
        CoreError::Certificate(m) => format!("{} {m}", t("errorCertificate")),
        CoreError::SessionExpired => t("errorExpired"),
        CoreError::Conflict => t("errorConflict"),
        CoreError::ReadOnly(m) => format!("{} {m}", t("errorReadOnly")),
        CoreError::NotFound => t("errorNotFound"),
        CoreError::InUse => t("errorInUse"),
        CoreError::Rejected(m) if m.contains("invalid_client") => t("badApiKey").to_owned(),
        // It is what the server answers to any wrong login, always in English.
        CoreError::Rejected(m) if m.to_lowercase().contains("password is incorrect") => {
            t("errorLogin")
        }
        CoreError::Rejected(m) => format!("{} {m}", t("errorRejected")),
        CoreError::BadFile(m) => match m {
            BadFile::Unknown => t("fileUnknown"),
            BadFile::Encoding => t("fileBadEncoding"),
            BadFile::Line(l) => t("fileLine").replace("$N$", &l.to_string()),
            BadFile::Password => t("invalidFilePassword"),
            BadFile::Encryption => t("importUnsupportedKdfSettings"),
            BadFile::OtherAccount => t("fileOtherAccount"),
            BadFile::Damaged => t("fileDamaged"),
            BadFile::TooLarge => t("maxFileSize"),
            BadFile::Repeated => t("duplicateAttachmentNameError"),
        },
        CoreError::OldAttachment => t("errorOldAttachment"),
        CoreError::NoMasterPassword => t("errorNoMasterPassword"),
        CoreError::TooLate => t("errorTimeout"),
        CoreError::NoPort => t("ssoError"),
        CoreError::Uncertain => t("importUncertain"),
        CoreError::Other(e) => format!("{} {e:#}", t("errorOther")),
    }
}

/// Why an item cannot be changed. The core gives it as a fixed sentence.
pub fn reason(m: &str) -> String {
    t(if m.contains("permission") {
        "readOnlyPermission"
    } else if m.contains("hides") {
        "readOnlyProtected"
    } else {
        "readOnlyDamaged"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_official_language_loads_and_fits() {
        for (name, _, json) in OTHERS {
            let table = read(json);
            assert!(table.len() > 10, "{name}");
            for (key, text) in table {
                let slots = |t: &str| t.matches('$').count();
                assert_eq!(slots(text), slots(EN[key]), "{name} {key}");
                assert!(!text.is_empty() && !text.contains("itwarden"));
            }
        }
    }

    #[test]
    fn the_system_language() {
        let name = |w: &str| match position_of(w) {
            1 => "es",
            2 => "en",
            n => OTHERS[n - 3].0,
        };
        for (windows, ok) in [
            ("es-ES", "es"),
            ("es-419", "es"),
            ("en-US", "en"),
            ("en-GB", "en-GB"),
            ("de-AT", "de"),
            ("pt-BR", "pt-BR"),
            ("pt-AO", "pt-PT"),
            ("zh-Hans-CN", "zh-CN"),
            ("zh-HK", "zh-TW"),
            ("nb-NO", "nb"),
            ("ar-SA", "en"),
            ("xx", "en"),
            ("", "en"),
        ] {
            assert_eq!(name(windows), ok, "{windows}");
        }
    }

    /// Every key used by the interface or the code has text in both languages.
    #[test]
    fn no_text_is_missing() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut used = Vec::new();
        for folder in ["ui", "src"] {
            for a in std::fs::read_dir(root.join(folder)).unwrap() {
                let path = a.unwrap().path();
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                for marker in [" t(\"", "(t(\"", ".t(\"", "!t(\"", "title: \"", "&t(\""] {
                    for chunk in text.split(marker).skip(1) {
                        used.push(chunk.split('"').next().unwrap().to_owned());
                    }
                }
            }
        }
        assert!(used.len() > 150, "{}", used.len());
        let missing: Vec<_> = used
            .iter()
            .filter(|c| c.len() > 1 && (!ES.contains_key(&***c) || !EN.contains_key(&***c)))
            .collect();
        assert!(missing.is_empty(), "{missing:?}");
        for v in ES.values().chain(EN.values()) {
            // These are filled in by `import_export.rs` and this file.
            let v = v.replace("$N$", "").replace("$FILENAME$", "");
            // This one is for the terminal.
            let v = v.replace("$HOME", "");
            assert!(!v.contains('$'), "a placeholder was left unfilled: {v}");
        }
    }
}
