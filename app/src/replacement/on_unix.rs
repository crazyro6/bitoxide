//! Where browsers and links look for this program on Linux and Mac: files in the user's folder. On Mac, links
//! are requested from the system.

use std::{fs, io, path::Path};

use super::Replacement;
pub use crate::system::program;
use crate::system::{NAME, delete_file, home, write_file};

/// The folder of each browser the official app supports, and the one inside where it looks. Firefox
/// reads another file.
#[cfg(target_os = "linux")]
const BROWSERS: [(&str, &str); 7] = [
    (".mozilla", "native-messaging-hosts"),
    (".config/google-chrome", "NativeMessagingHosts"),
    (".config/microsoft-edge", "NativeMessagingHosts"),
    (
        ".config/BraveSoftware/Brave-Browser",
        "NativeMessagingHosts",
    ),
    (".config/chromium", "NativeMessagingHosts"),
    (".config/vivaldi", "NativeMessagingHosts"),
    (".config/net.imput.helium", "NativeMessagingHosts"),
];
#[cfg(target_os = "macos")]
const BROWSERS: [(&str, &str); 9] = [
    (
        "Library/Application Support/Mozilla",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Google/Chrome",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Google/Chrome Beta",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Microsoft Edge",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/BraveSoftware/Brave-Browser",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Chromium",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Vivaldi",
        "NativeMessagingHosts",
    ),
    ("Library/Application Support/Zen", "NativeMessagingHosts"),
    (
        "Library/Application Support/net.imput.helium",
        "NativeMessagingHosts",
    ),
];
/// Firefox may not have created its own folder yet, but these folders show it is installed.
const FIREFOX_PRESENT: [&str; 2] = [".config/mozilla", "Library/Application Support/Firefox"];
const MANIFEST: &str = "com.8bit.bitwarden.json";
/// Not a file: the app that opens the links.
const LINKS: &str = "x-scheme-handler/bitwarden";

#[cfg_attr(all(test, target_os = "macos"), allow(dead_code))]
pub fn base() -> io::Result<String> {
    Ok(home()?.to_string_lossy().into_owned())
}

pub fn values(r: &Replacement) -> Vec<(String, &'static str, String)> {
    let home = Path::new(&r.base);
    let mut all = Vec::new();
    for (browser, inside) in BROWSERS {
        let mozilla = browser.to_lowercase().ends_with("mozilla");
        let firefox = mozilla || browser.ends_with("Zen");
        let present = home.join(browser).is_dir()
            || (mozilla && FIREFOX_PRESENT.iter().any(|c| home.join(c).is_dir()));
        if present {
            let path = home.join(browser).join(inside).join(MANIFEST);
            let text = format!("{:#}\n", r.manifest(firefox));
            all.push((path.to_string_lossy().into_owned(), "", text));
        }
    }
    all.extend(links(r));
    all
}

/// An entry that is not shown in the menu, and what makes the links reach it.
#[cfg(target_os = "linux")]
fn links(r: &Replacement) -> Vec<(String, &'static str, String)> {
    let entry = format!("{}/.local/share/applications/{}", r.base, desktop_file());
    let command = crate::system::for_desktop(&r.program);
    let text = format!(
        "[Desktop Entry]\nType=Application\nName=Bitoxide\nExec={command} %u\nIcon={NAME}\nNoDisplay=true\nMimeType={LINKS};\n"
    );
    vec![
        (entry, "", text),
        (
            format!("{}#{LINKS}", list(&r.base)),
            "",
            self::desktop_file(),
        ),
    ]
}

#[cfg(target_os = "linux")]
fn desktop_file() -> String {
    format!("{NAME}.links.desktop")
}

/// Which program opens each thing.
#[cfg(target_os = "linux")]
fn list(home: &str) -> String {
    format!("{home}/.config/mimeapps.list")
}

#[cfg(target_os = "macos")]
fn links(_: &Replacement) -> Vec<(String, &'static str, String)> {
    vec![(LINKS.to_owned(), "", NAME.to_owned())]
}

pub fn read(key: &str, _: &str) -> io::Result<Option<String>> {
    if key.ends_with(LINKS) {
        return handler::read(key);
    }
    match fs::read_to_string(key) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        r => r.map(Some),
    }
}

pub fn write(key: &str, _: &str, value: &str) -> io::Result<()> {
    if key.ends_with(LINKS) {
        return handler::put(key, Some(value));
    }
    write_file(Path::new(key), value)
}

pub fn delete(key: &str, _: &str) -> io::Result<()> {
    if key.ends_with(LINKS) {
        return handler::put(key, None);
    }
    delete_file(Path::new(key))
}

/// The folders left with nothing inside.
pub fn clean_up(r: &Replacement) {
    for (key, ..) in values(r) {
        if key.ends_with(MANIFEST)
            && let Some(c) = Path::new(&key).parent()
        {
            // If it holds something, it is not deleted.
            let _ = fs::remove_dir(c);
        }
    }
}

/// A line of `mimeapps.list`. The key is the file, `#` and what is opened.
#[cfg(target_os = "linux")]
mod handler {
    use super::*;

    const GROUP: &str = "[Default Applications]";

    fn parts(key: &str) -> (&Path, &str) {
        let (file, what) = key.rsplit_once('#').unwrap_or((key, LINKS));
        (Path::new(file), what)
    }

    pub fn read(key: &str) -> io::Result<Option<String>> {
        let (file, what) = parts(key);
        let everything = super::read(&file.to_string_lossy(), "")?.unwrap_or_default();
        let group = everything
            .lines()
            .map(str::trim)
            .skip_while(|l| *l != GROUP);
        let mut group = group.skip(1).take_while(|l| !l.starts_with('['));
        let line = group.find_map(|l| l.strip_prefix(what)?.trim_start().strip_prefix('='));
        Ok(line.map(|v| v.trim().trim_end_matches(';').to_owned()))
    }

    /// Changes, adds or removes only that line.
    pub fn put(key: &str, value: Option<&str>) -> io::Result<()> {
        let (file, what) = parts(key);
        let everything = super::read(&file.to_string_lossy(), "")?.unwrap_or_default();
        let new = value.map(|v| format!("{what}={v}"));
        let (mut inside, mut placed, mut lines) = (false, false, Vec::new());
        for l in everything.lines() {
            if l.trim().starts_with('[') {
                inside = l.trim() == GROUP;
            }
            let is_ours = inside
                && l.trim()
                    .strip_prefix(what)
                    .is_some_and(|r| r.trim_start().starts_with('='));
            if !is_ours {
                lines.push(l.to_owned());
            }
            if l.trim() == GROUP && !placed {
                lines.extend(new.clone());
                placed = true;
            }
        }
        if !placed && let Some(n) = new {
            lines.extend([GROUP.to_owned(), n]);
        }
        // If only ours was left, the file was not there before.
        if lines
            .iter()
            .all(|l| l.trim().is_empty() || l.trim() == GROUP)
        {
            return delete_file(file);
        }
        // All or nothing: it also says what opens everything else.
        let provisional = file.with_extension("bitoxide");
        write_file(&provisional, &(lines.join("\n") + "\n"))?;
        fs::rename(provisional, file)
    }
}

/// It is requested from the system.
#[cfg(target_os = "macos")]
mod handler {
    use objc2::rc::Retained;
    use objc2_foundation::{NSString, ns_string};

    use super::*;

    // `NSString` and `CFString` are the same.
    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        fn LSCopyDefaultHandlerForURLScheme(what: &NSString) -> *mut NSString;
        fn LSSetDefaultHandlerForURLScheme(what: &NSString, who: &NSString) -> i32;
    }

    pub fn read(_: &str) -> io::Result<Option<String>> {
        // SAFETY: the string is fixed, and what it returns is ours or nothing.
        let who = unsafe {
            Retained::from_raw(LSCopyDefaultHandlerForURLScheme(ns_string!("bitwarden")))
        };
        // The system sometimes returns it in lowercase.
        Ok(who.map(|q| q.to_string()).map(|q| {
            if q.eq_ignore_ascii_case(NAME) {
                NAME.to_owned()
            } else {
                q
            }
        }))
    }

    /// The scheme cannot be left without a handler: if there was none, this program stays one
    /// until it is deleted.
    pub fn put(_: &str, value: Option<&str>) -> io::Result<()> {
        let Some(value) = value else { return Ok(()) };
        // SAFETY: both strings live through the call.
        let r = unsafe {
            LSSetDefaultHandlerForURLScheme(ns_string!("bitwarden"), &NSString::from_str(value))
        };
        if r == 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!("macOS does not allow it ({r})")))
        }
    }
}

/// In a made-up user folder.
#[cfg(all(test, target_os = "linux"))]
#[test]
fn sets_and_undoes_without_losing_what_was_there() {
    let home = std::env::temp_dir().join(format!("bitoxide-test-{}", uuid::Uuid::new_v4()));
    let folder = home.join("data");
    for c in [
        "data",
        ".config/google-chrome/NativeMessagingHosts",
        ".config/chromium",
        ".config/mozilla",
    ] {
        fs::create_dir_all(home.join(c)).unwrap();
    }
    let mut r = Replacement::new(&folder).unwrap();
    r.base = home.to_string_lossy().into_owned();
    let chrome = home
        .join(".config/google-chrome/NativeMessagingHosts")
        .join(MANIFEST);
    let chromium = home
        .join(".config/chromium/NativeMessagingHosts")
        .join(MANIFEST);
    let firefox = home.join(".mozilla/native-messaging-hosts").join(MANIFEST);
    let list = home.join(".config/mimeapps.list");
    // This is how the official app leaves Chrome and the links, with other people's things around.
    let theirs = "[Added Associations]\nx-scheme-handler/bitwarden=other.desktop;\n\n[Default Applications]\ntext/html=firefox.desktop\nx-scheme-handler/bitwarden=bitwarden.desktop\n";
    fs::write(&chrome, "the official one").unwrap();
    fs::write(&list, theirs).unwrap();
    let as_it_was = || {
        assert_eq!(fs::read_to_string(&chrome).unwrap(), "the official one");
        let l = fs::read_to_string(&list).unwrap();
        let sorted = |t: &str| {
            let mut l: Vec<_> = t.lines().map(str::to_owned).collect();
            l.sort();
            l
        };
        assert_eq!(sorted(&l), sorted(theirs));
        assert!(!chromium.exists() && !firefox.exists());
        assert!(!r.can_undo() && !r.is_set());
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
    };

    r.put().unwrap();
    assert!(r.is_set() && r.can_undo());
    let read_back =
        |a: &Path| -> serde_json::Value { serde_json::from_slice(&fs::read(a).unwrap()).unwrap() };
    assert_eq!(read_back(&chrome)["path"], r.program.as_str());
    assert!(read_back(&chromium)["allowed_origins"].is_array());
    assert!(read_back(&firefox)["allowed_extensions"].is_array());
    let l = fs::read_to_string(&list).unwrap();
    assert!(l.contains("=other.desktop;") && l.contains("text/html=firefox.desktop"));
    // Setting it twice does not record ours as what was there.
    r.put().unwrap();
    r.undo().unwrap();
    as_it_was();

    // If the official one takes it back, its own is not touched.
    r.put().unwrap();
    fs::write(&chrome, "the official one").unwrap();
    assert!(!r.is_set());
    r.undo().unwrap();
    as_it_was();

    // Without a links file, none is left behind.
    fs::remove_file(&list).unwrap();
    r.put().unwrap();
    assert!(r.is_set());
    r.undo().unwrap();
    assert!(!list.exists());
    fs::remove_dir_all(&home).unwrap();
}
