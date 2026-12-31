//! There is no separate installer: the installer is this same file with "setup" in its name.

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

use super::VERSION;
use crate::{
    replacement::Replacement,
    system::{self, registry},
    texts::t,
};

/// What the freshly installed one is told, so that it waits for the previous one to go away.
pub const AFTER_OTHER: &str = "--after-other";
pub const REMOVE: &str = "--uninstall";
const PROGRAM: &str = "bitoxide.exe";
const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Bitoxide";

pub struct Installation {
    folder: PathBuf,
    shortcut: PathBuf,
    /// What goes in front of the registry key. Empty except in the tests.
    base: String,
}

impl Installation {
    fn new() -> io::Result<Self> {
        let var_path = |v| std::env::var_os(v).map(PathBuf::from).ok_or_else(missing);
        Ok(Self {
            folder: var_path("LOCALAPPDATA")?.join(r"Programs\Bitoxide"),
            shortcut: var_path("APPDATA")?
                .join(r"Microsoft\Windows\Start Menu\Programs")
                .join(format!("{}.lnk", t("appName"))),
            base: String::new(),
        })
    }

    fn program(&self) -> PathBuf {
        self.folder.join(PROGRAM)
    }

    fn key(&self) -> String {
        format!("{}{UNINSTALL_KEY}", self.base)
    }

    /// What Windows shows in its list of apps.
    fn registry_values(&self) -> Vec<(&'static str, String)> {
        let program = self.program().to_string_lossy().into_owned();
        vec![
            ("DisplayName", t("appName")),
            ("DisplayVersion", env!("CARGO_PKG_VERSION").into()),
            ("DisplayIcon", program.clone()),
            (
                "InstallLocation",
                self.folder.to_string_lossy().into_owned(),
            ),
            ("UninstallString", format!("\"{program}\" {REMOVE}")),
        ]
    }

    fn install(&self, start: &Path) -> io::Result<()> {
        fs::create_dir_all(&self.folder)?;
        put_program(&self.program(), &fs::read(start)?)?;
        create_shortcut(&self.shortcut, &self.program())?;
        self.record()
    }

    fn record(&self) -> io::Result<()> {
        for (name, value) in self.registry_values() {
            registry::write(&self.key(), name, &value)?;
        }
        Ok(())
    }

    /// Removes what `install` put in place, except the program, which is running.
    fn remove(&self) -> io::Result<()> {
        match fs::remove_file(&self.shortcut) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        for (name, _) in self.registry_values() {
            registry::delete(&self.key(), name)?;
        }
        registry::delete_if_empty(&self.key());
        Ok(())
    }
}

fn missing() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "the install folder is unknown")
}

fn with(program: &Path, end: &str) -> PathBuf {
    let mut r = program.as_os_str().to_owned();
    r.push(end);
    r.into()
}

/// Replaces it even while it is running: Windows allows renaming it. If something fails, the
/// previous one is restored.
pub fn put_program(path: &Path, new: &[u8]) -> io::Result<()> {
    let (old, provisional) = (with(path, ".old"), with(path, ".new"));
    fs::write(&provisional, new)?;
    if path.exists() {
        // One may be left over from another time.
        let _ = fs::remove_file(&old);
        fs::rename(path, &old)?;
    }
    fs::rename(&provisional, path).inspect_err(|_| {
        let _ = fs::rename(&old, path);
    })?;
    // If it is running this is not allowed: the new one deletes it on start.
    let _ = fs::remove_file(&old);
    Ok(())
}

fn create_shortcut(shortcut: &Path, program: &Path) -> io::Result<()> {
    use windows::{
        Win32::{
            System::Com::{
                CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
                IPersistFile,
            },
            UI::Shell::{IShellLinkW, ShellLink},
        },
        core::{HSTRING, Interface},
    };
    if let Some(p) = shortcut.parent() {
        fs::create_dir_all(p)?;
    }
    let make = || -> windows::core::Result<()> {
        // SAFETY: ordinary calls to the Windows component that makes shortcuts; the strings live
        // through each one.
        unsafe {
            // If it was already there, nothing happens.
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(&HSTRING::from(program))?;
            link.cast::<IPersistFile>()?
                .Save(&HSTRING::from(shortcut), true)
        }
    };
    make().map_err(io::Error::other)
}

/// Whether this file is named like the installer.
pub fn is_installer() -> bool {
    std::env::current_exe().is_ok_and(|p| {
        let name = p.file_stem().unwrap_or_default().to_string_lossy();
        name.to_lowercase().contains("setup")
    })
}

/// What the installer file does.
pub fn install(data: &Path) -> anyhow::Result<()> {
    let title = t("installTitle");
    let text = format!("{} {}\n\n{}", t("version"), VERSION, t("installHelp"));
    if !system::ask_on_top(&title, &text) {
        return Ok(());
    }
    if system::is_open(data) {
        system::say(&title, &t("installCloses"));
        return Ok(());
    }
    let i = Installation::new()?;
    let r = std::env::current_exe().and_then(|me| i.install(&me));
    match r.and_then(|()| Command::new(i.program()).spawn()) {
        Ok(_) => {}
        Err(e) => system::say(&title, &format!("{} {e}", t("installFailed"))),
    }
    Ok(())
}

/// Requested by Windows from its list of apps.
pub fn uninstall(data: &Path) -> anyhow::Result<()> {
    let title = t("removeTitle");
    if !system::ask_on_top(&title, &t("removeHelp")) {
        return Ok(());
    }
    if system::is_open(data) {
        system::say(&title, &t("installCloses"));
        return Ok(());
    }
    let i = Installation::new()?;
    let r = (|| {
        // First what depends on the data: the extension goes back to the official app.
        if data.exists() {
            let r = Replacement::new(data)?;
            if r.can_undo() {
                r.undo()?;
            }
        }
        system::start_with_system(false)?;
        i.remove()
    })();
    if let Err(e) = r {
        system::say(&title, &format!("{} {e}", t("installFailed")));
        return Ok(());
    }
    if data.exists()
        && system::ask_on_top(&title, &t("removeData"))
        && let Err(e) = fs::remove_dir_all(data)
    {
        system::say(&title, &format!("{} {e}", t("installFailed")));
    }
    delete_itself(&i)?;
    Ok(())
}

/// A running program cannot delete itself: Windows does it a moment later. Only our files are
/// deleted, and the folder if it ends up empty.
fn delete_itself(i: &Installation) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    const NO_WINDOW: u32 = 0x0800_0000;
    let (program, folder) = (i.program(), &i.folder);
    let command = format!(
        "/d /s /c \"ping -n 3 127.0.0.1 >nul & del \"{0}\" \"{0}.old\" & rd \"{1}\"\"",
        program.display(),
        folder.display()
    );
    let system = std::env::var_os("SystemRoot").ok_or_else(missing)?;
    let system = Path::new(&system).join("System32");
    Command::new(system.join("cmd.exe"))
        .raw_arg(command)
        .current_dir(&system)
        .creation_flags(NO_WINDOW)
        .spawn()?;
    Ok(())
}

/// On start: what is left of the previous version.
pub fn clean_up() {
    if let Ok(me) = std::env::current_exe() {
        let _ = fs::remove_file(with(&me, ".old"));
        if let Ok(i) = Installation::new()
            && i.program() == me
            && let Err(e) = i.record()
        {
            eprintln!("cannot record the version: {e}");
        }
    }
}

/// Opens the program that was just installed. The old one does it when it has finished with
/// everything.
pub fn open_new_one(data: &Path) -> io::Result<()> {
    let mut new = Command::new(std::env::current_exe()?);
    new.arg(AFTER_OTHER);
    if std::env::args_os().any(|a| a == "--data") {
        new.arg("--data").arg(data);
    }
    new.spawn().map(drop)
}

#[cfg(test)]
#[test]
fn installs_updates_and_uninstalls() {
    let id = uuid::Uuid::new_v4();
    let folder = std::env::temp_dir().join(format!("app-install-{id}"));
    let i = Installation {
        folder: folder.join("program"),
        shortcut: folder.join(r"menu\The program.lnk"),
        base: format!(r"Software\bitoxide-tests\{id}\"),
    };
    fs::create_dir_all(&folder).unwrap();
    let origin = folder.join("setup.exe");
    fs::write(&origin, "one").unwrap();
    i.install(&origin).unwrap();
    // The second overwrites the first.
    fs::write(&origin, "two").unwrap();
    i.install(&origin).unwrap();
    assert_eq!(fs::read(i.program()).unwrap(), b"two");
    assert!(i.shortcut.exists());
    let command = registry::read(&i.key(), "UninstallString").unwrap();
    assert!(command.unwrap().ends_with("bitoxide.exe\" --uninstall"));

    // A running one is also replaced, and keeps working.
    let ping = Path::new(&std::env::var_os("SystemRoot").unwrap()).join(r"System32\PING.EXE");
    fs::copy(ping, i.program()).unwrap();
    let mut running = Command::new(i.program())
        .args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    put_program(&i.program(), b"three").unwrap();
    assert_eq!(fs::read(i.program()).unwrap(), b"three");
    assert!(with(&i.program(), ".old").exists());
    assert!(running.try_wait().unwrap().is_none());
    running.kill().unwrap();
    running.wait().unwrap();

    i.remove().unwrap();
    assert!(!i.shortcut.exists() && !registry::exists(&i.key()));
    // Twice does not fail.
    i.remove().unwrap();
    delete_itself(&i).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while i.folder.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(!i.folder.exists());
    registry::delete_everything(&format!(r"Software\bitoxide-tests\{id}"));
    fs::remove_dir_all(&folder).unwrap();
}
