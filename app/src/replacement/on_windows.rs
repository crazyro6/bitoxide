//! Where browsers and links look for this program on Windows: the registry.

use std::{io, path::PathBuf};

use super::Replacement;
use crate::system::registry;
pub use crate::system::registry::{delete, read, write};

/// The browsers the official app supports. The third, Mozilla's, reads another file.
const BROWSERS: [&str; 6] = [
    r"SOFTWARE\Microsoft\Edge",
    r"SOFTWARE\Google\Chrome",
    r"SOFTWARE\Mozilla",
    r"SOFTWARE\BraveSoftware\Brave-Browser",
    r"SOFTWARE\Chromium",
    r"SOFTWARE\Vivaldi",
];
const LINKS: &str = r"SOFTWARE\Classes\bitwarden";

pub fn base() -> io::Result<String> {
    Ok(String::new())
}

pub fn program() -> io::Result<PathBuf> {
    std::env::current_exe()
}

pub fn values(r: &Replacement) -> Vec<(String, &'static str, String)> {
    // Browsers do not understand the `\\?\` that Windows adds to full paths.
    let path = |n| {
        let path = r.file(n).to_string_lossy().into_owned();
        path.strip_prefix(r"\\?\").unwrap_or(&path).to_owned()
    };
    let mut all: Vec<_> = BROWSERS
        .iter()
        .map(|n| {
            let key = format!(r"{}{n}\NativeMessagingHosts\com.8bit.bitwarden", r.base);
            let file = if n.ends_with("Mozilla") {
                "firefox.json"
            } else {
                "chrome.json"
            };
            (key, "", path(file))
        })
        .collect();
    let links = format!("{}{LINKS}", r.base);
    let command = format!("\"{}\" \"%1\"", r.program);
    all.push((format!(r"{links}\shell\open\command"), "", command));
    all.push((links.clone(), "URL Protocol", String::new()));
    all.push((links, "", "URL:bitwarden".into()));
    all
}

/// The keys left with nothing inside.
pub fn clean_up(r: &Replacement) {
    let links = format!("{}{LINKS}", r.base);
    let link_keys = [r"\shell\open\command", r"\shell\open", r"\shell", ""];
    let link_keys = link_keys.iter().map(|c| format!("{links}{c}"));
    let others = values(r).into_iter().map(|(c, ..)| c);
    for key in link_keys.chain(others) {
        registry::delete_if_empty(&key);
    }
}

/// In a made-up registry branch, which is deleted at the end.
#[cfg(test)]
#[test]
fn sets_and_undoes_without_losing_what_was_there() {
    let name = format!("bitoxide-test-{}", uuid::Uuid::new_v4());
    let folder = std::env::temp_dir().join(&name);
    std::fs::create_dir_all(&folder).unwrap();
    let mut r = Replacement::new(&folder).unwrap();
    r.base = format!(r"SOFTWARE\{name}\");
    let key = |c: &str| format!("{}{c}", r.base);
    let chrome = key(r"SOFTWARE\Google\Chrome\NativeMessagingHosts\com.8bit.bitwarden");
    let edge = key(r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.8bit.bitwarden");
    let command = key(r"SOFTWARE\Classes\bitwarden\shell\open\command");
    let icon = key(r"SOFTWARE\Classes\bitwarden\DefaultIcon");
    let read = |c: &str| registry::read(c, "").unwrap();
    // This is how the official app leaves it, only in Chrome and with something else in its links.
    registry::write(&chrome, "", r"C:\official\chrome.json").unwrap();
    registry::write(&command, "", r#""C:\official ñ\Bitwarden.exe" "%1""#).unwrap();
    registry::write(&icon, "", "Bitwarden.exe,1").unwrap();
    let as_it_was = || {
        assert_eq!(read(&chrome).unwrap(), r"C:\official\chrome.json");
        assert_eq!(
            read(&command).unwrap(),
            r#""C:\official ñ\Bitwarden.exe" "%1""#
        );
        assert_eq!(read(&icon).unwrap(), "Bitwarden.exe,1");
        assert!(!registry::exists(&edge));
        assert!(!r.can_undo() && !r.is_set());
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
    };

    assert!(!r.is_set() && !r.can_undo());
    r.put().unwrap();
    assert!(r.is_set() && r.can_undo());
    let manifest = std::fs::read(read(&chrome).unwrap()).unwrap();
    let manifest: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
    assert_eq!(manifest["path"], r.program.as_str());
    // Setting it twice does not record ours as what was there.
    r.put().unwrap();
    r.undo().unwrap();
    as_it_was();

    // The official one takes it back by itself: it is replaced again, and can be put back.
    r.put().unwrap();
    registry::write(&chrome, "", r"C:\official\chrome.json").unwrap();
    assert!(!r.is_set());
    r.put().unwrap();
    assert!(r.is_set());
    // Or it keeps its own, which is not touched.
    registry::write(&edge, "", "someone else's").unwrap();
    r.undo().unwrap();
    assert_eq!(read(&edge).unwrap(), "someone else's");
    registry::delete(&edge, "").unwrap();
    registry::delete_if_empty(&edge);
    as_it_was();

    registry::delete_everything(&format!(r"SOFTWARE\{name}"));
    assert!(!registry::exists(&format!(r"SOFTWARE\{name}")));
    std::fs::remove_dir_all(&folder).unwrap();
}
