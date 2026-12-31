//! "Use instead of Bitwarden": the browser extension and the `bitwarden://` links reach this
//! program. What was there is recorded, so that it can be put back.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::json;

#[cfg(unix)]
#[path = "replacement/on_unix.rs"]
mod places;
#[cfg(windows)]
#[path = "replacement/on_windows.rs"]
mod places;

/// The official extension in Chrome, its beta, Edge and Opera.
const EXTENSION_IDS: [&str; 4] = [
    "chrome-extension://nngceckbapebfimnlniiiahkandclblb/",
    "chrome-extension://hccnnhgbibccigepcmlgppchkpfdophk/",
    "chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh/",
    "chrome-extension://ccnckbpmaceehanjmeomladnmlffdjgn/",
];
const IN_FIREFOX: &str = "{446900e4-71c2-419f-a6a7-df9c091e268b}";

/// A place before touching it: a registry value on Windows, a file elsewhere.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Previous {
    key: String,
    name: String,
    /// `None` if it was not there.
    value: Option<String>,
}

pub struct Replacement {
    /// What goes in front of each place: nothing in the registry, and the user's folder elsewhere.
    base: String,
    folder: PathBuf,
    program: String,
}

impl Replacement {
    #[cfg_attr(all(test, target_os = "macos"), allow(dead_code))]
    pub fn new(folder: &Path) -> io::Result<Self> {
        Ok(Self {
            base: places::base()?,
            folder: folder.canonicalize()?,
            program: places::program()?.to_string_lossy().into_owned(),
        })
    }

    fn file(&self, name: &str) -> PathBuf {
        self.folder.join(name)
    }

    /// Key, name and value of everything that is changed.
    fn values(&self) -> Vec<(String, &'static str, String)> {
        places::values(self)
    }

    /// What the browser reads to know which program to open.
    fn manifest(&self, firefox: bool) -> serde_json::Value {
        let mut f = json!({
            "name": "com.8bit.bitwarden",
            "description": "Unofficial client <-> browser bridge",
            "path": self.program,
            "type": "stdio",
        });
        if firefox {
            f["allowed_extensions"] = json!([IN_FIREFOX]);
        } else {
            f["allowed_origins"] = json!(EXTENSION_IDS);
        }
        f
    }

    /// Whether everything reaches this program. The official app takes it back when it opens.
    pub fn is_set(&self) -> bool {
        self.values()
            .iter()
            .all(|(c, n, v)| places::read(c, n).is_ok_and(|now| now.as_ref() == Some(v)))
    }

    /// Whether there is something to put back.
    pub fn can_undo(&self) -> bool {
        self.file("previous.json").exists()
    }

    pub fn put(&self) -> io::Result<()> {
        let mut before = self.before()?;
        for (key, name, ours) in self.values() {
            let value = places::read(&key, name)?;
            let recorded = before.iter().position(|a| a.key == key && a.name == name);
            match recorded {
                // Ours from a previous time is not what was there.
                _ if value.as_ref() == Some(&ours) && recorded.is_some() => {}
                Some(i) => before[i].value = value,
                None => before.push(Previous {
                    key,
                    name: name.to_owned(),
                    value,
                }),
            }
        }
        // First what makes going back possible.
        self.write("previous.json", &json!(before))?;
        #[cfg(windows)]
        for (name, firefox) in [("chrome.json", false), ("firefox.json", true)] {
            self.write(name, &self.manifest(firefox))?;
        }
        for (key, name, value) in self.values() {
            places::write(&key, name, &value)?;
        }
        Ok(())
    }

    /// Leaves it as it was. What another program changed afterwards is not touched.
    pub fn undo(&self) -> io::Result<()> {
        let before = self.before()?;
        for (key, name, ours) in self.values() {
            if places::read(&key, name)? != Some(ours) {
                continue;
            }
            let had = before.iter().find(|a| a.key == key && a.name == name);
            match had.and_then(|a| a.value.as_ref()) {
                Some(v) => places::write(&key, name, v)?,
                None => places::delete(&key, name)?,
            }
        }
        places::clean_up(self);
        for a in ["chrome.json", "firefox.json", "previous.json"] {
            match fs::remove_file(self.file(a)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    fn before(&self) -> io::Result<Vec<Previous>> {
        match fs::read(self.file("previous.json")) {
            Ok(t) => Ok(serde_json::from_slice(&t)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    fn write(&self, name: &str, what: &serde_json::Value) -> io::Result<()> {
        // All or nothing: without what was there, there would be no way back.
        let new = self.file(&format!("{name}.new"));
        fs::write(&new, serde_json::to_vec_pretty(what)?)?;
        fs::rename(new, self.file(name))
    }
}
