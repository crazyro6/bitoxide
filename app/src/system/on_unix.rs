//! What is the same on Linux and Mac.

use std::{
    fs::{File, TryLockError},
    io,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use slint::{
    ComponentHandle,
    winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent},
};

/// What a second copy tells the one already open.
pub const SHOW: &str = "show";

/// The official app does not type in other programs on these systems either: the option is not
/// shown.
pub fn set_hotkey(letter: Option<u8>) -> bool {
    letter.is_none()
}

/// Here the system's questions are not attached to a window.
pub fn active_window() -> isize {
    0
}

pub fn menu_height() -> i32 {
    0
}

/// The system places it, and does not let it end up off the screen.
pub fn visible_area(before: Option<super::WindowSpot>) -> Option<super::WindowSpot> {
    before.filter(|h| h.width > 0 && h.height > 0)
}

/// If another copy already runs with this folder, asks it to show its window. Returns whether there
/// is one.
pub fn wake_other_copy(folder: &Path) -> bool {
    /// While this program stays open, no other uses the folder.
    static OURS: OnceLock<File> = OnceLock::new();
    let lock_file = match File::create(folder.join("instance.lock")) {
        Ok(c) => c,
        // It will be noticed when opening the data, which is where it can be explained.
        Err(_) => return false,
    };
    if !matches!(lock_file.try_lock(), Err(TryLockError::WouldBlock)) {
        let _ = OURS.set(lock_file);
        return false;
    }
    let channel = bitoxide_core::channel_name(folder);
    let Ok(runtime) = bitoxide_core::runtime() else {
        return true;
    };
    // It may still be starting.
    for _ in 0..30 {
        if runtime
            .block_on(bitoxide_core::send_link_to_app(&channel, SHOW))
            .is_ok()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

/// The last time our window was touched.
static TOUCHED: Mutex<Option<Instant>> = Mutex::new(None);

/// Records when the window is touched, for locking when idle.
pub fn track_input(window: &crate::AppWindow) {
    window.window().on_winit_window_event(|_, what| {
        let touched = matches!(
            what,
            WindowEvent::KeyboardInput { .. }
                | WindowEvent::CursorMoved { .. }
                | WindowEvent::MouseInput { .. }
                | WindowEvent::MouseWheel { .. }
                | WindowEvent::Touch(_)
                | WindowEvent::Focused(true)
        );
        if touched && let Ok(mut t) = TOUCHED.lock() {
            *t = Some(Instant::now());
        }
        EventResult::Propagate
    });
}

/// Time since the last key press or mouse movement in our window.
pub fn untouched() -> Option<Duration> {
    Some(TOUCHED.lock().ok()?.as_ref()?.elapsed())
}

/// Time the computer has been on. Suspended time counts too.
pub fn clock() -> Duration {
    const WHICH: libc::clockid_t = if cfg!(target_os = "linux") {
        // `CLOCK_BOOTTIME`, which Mac lacks: there the monotonic clock already counts suspended
        // time.
        7
    } else {
        libc::CLOCK_MONOTONIC
    };
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` lives through the call.
    unsafe { libc::clock_gettime(WHICH, &mut t) };
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

/// The file to open in order to open this program.
pub fn program() -> io::Result<PathBuf> {
    let me = std::env::current_exe()?;
    // Inside an AppImage, the program is in a folder that disappears when it closes.
    let env_path = |v| std::env::var_os(v).map(PathBuf::from);
    match (env_path("APPIMAGE"), env_path("APPDIR")) {
        (Some(file), Some(inside)) if me.starts_with(&inside) => Ok(file),
        _ => Ok(me),
    }
}

/// Writes a file, and its folder if it is missing.
pub fn write_file(path: &Path, text: &str) -> io::Result<()> {
    if let Some(c) = path.parent() {
        std::fs::create_dir_all(c)?;
    }
    std::fs::write(path, text)
}

/// Deletes a file. It not being there is not a failure.
pub fn delete_file(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

pub fn starts_with_system() -> bool {
    super::startup_file().is_ok_and(|a| a.exists())
}

pub fn start_with_system(yes: bool) -> io::Result<()> {
    let file = super::startup_file()?;
    if !yes {
        return delete_file(&file);
    }
    let program = program()?;
    write_file(&file, &super::startup_entry(&program.to_string_lossy()))
}

/// The user's folder.
pub fn home() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME").filter(|c| !c.is_empty());
    home.map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is missing"))
}

/// Waits for a file to be chosen. On Linux only [`super::choose_separately`] calls it.
#[cfg(any(not(test), target_os = "macos"))]
pub fn choose_here(what: &super::Choose) -> Option<PathBuf> {
    use super::Choose;
    let d = rfd::FileDialog::new();
    match what {
        Choose::Open => d
            .add_filter(
                "JSON, CSV, ZIP, 1PUX, KDBX",
                &["json", "csv", "zip", "1pux", "kdbx"],
            )
            .add_filter("*", &["*"])
            .pick_file(),
        Choose::Any => d.pick_file(),
        Choose::Save { name, extension } => {
            let d = d.set_file_name(name);
            if extension.is_empty() {
                d.save_file()
            } else {
                d.add_filter(extension, &[extension]).save_file()
            }
        }
    }
}

/// Signs with a security key connected over USB, and waits for the person to connect and touch it.
/// `None` if they do not in time or the key does not belong to the account.
// shortcut: without the key's PIN, which Bitwarden does not ask for in two-step login, and without
// old U2F-only keys; ask for it if some server requires it.
pub fn sign_with_key(
    _: isize,
    p: &bitoxide_core::KeyChallenge,
) -> Option<bitoxide_core::KeySignature> {
    use ctap_hid_fido2::{Cfg, FidoKeyHid, fidokey::GetAssertionArgsBuilder, get_fidokey_devices};
    let deadline = Instant::now() + Duration::from_millis(p.wait_ms.into());
    let connected = loop {
        let devices = get_fidokey_devices();
        if !devices.is_empty() {
            break devices;
        }
        if Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    let mut cfg = Cfg::init();
    cfg.keep_alive_msg.clear();
    // It hashes the data by itself.
    let mut asks = GetAssertionArgsBuilder::new(&p.site, p.data.as_bytes());
    if p.user_verification != bitoxide_core::UserVerification::Always {
        asks = asks.without_pin_and_uv();
    }
    for id in &p.credential_ids {
        asks = asks.add_credential_id(id);
    }
    let asks = asks.build();
    // One that does not belong to the account answers no.
    connected.into_iter().find_map(|key| {
        let r = FidoKeyHid::new(&[key.param], &cfg).and_then(|l| l.get_assertion_with_args(&asks));
        let signature = r
            .inspect_err(|e| eprintln!("the security key does not sign: {e}"))
            .ok()?
            .into_iter()
            .next()?;
        // With a single key in the list, some do not repeat which one it is.
        let key = match signature.credential_id {
            id if id.is_empty() => p.credential_ids.first()?.clone(),
            id => id,
        };
        Some(bitoxide_core::KeySignature {
            key,
            authenticator: signature.auth_data,
            signature: signature.signature,
        })
    })
}

/// A window of ours with the question, in front of the others.
#[cfg(not(test))]
pub fn ask_in_a_window(title: &str, text: &str) -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    let (title, text) = (title.to_owned(), text.to_owned());
    let show = move || {
        let v = match crate::Question::new() {
            Ok(v) => v,
            Err(e) => return eprintln!("cannot ask: {e}"),
        };
        v.set_heading(title.into());
        v.set_text(text.into());
        v.set_yes(crate::texts::t("yes").into());
        v.set_no(crate::texts::t("no").into());
        // The window is kept in its own answer, and released when it is answered.
        let alive = std::rc::Rc::new(std::cell::RefCell::new(Some(v.clone_strong())));
        let reply_with = {
            let alive = alive.clone();
            move |yes: bool| {
                let _ = tx.send(yes);
                if let Some(v) = alive.take() {
                    let _ = v.hide();
                }
            }
        };
        let close = reply_with.clone();
        v.window().on_close_requested(move || {
            close(false);
            slint::CloseRequestResponse::HideWindow
        });
        v.on_answer(reply_with);
        if let Err(e) = v.show() {
            eprintln!("cannot ask: {e}");
            alive.take();
        }
    };
    if slint::invoke_from_event_loop(show).is_err() {
        return false;
    }
    // If the window disappears without an answer, it is a no.
    rx.recv().unwrap_or(false)
}

/// With a long folder and a short one, and without touching anything of the user's.
#[cfg(test)]
#[test]
fn a_second_copy_does_not_open() {
    let folder = std::env::temp_dir().join(format!("app-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&folder).unwrap();
    assert!(!wake_other_copy(&folder));
    // A lock can be requested twice from the same program: it counts as another copy.
    let other = File::create(folder.join("instance.lock")).unwrap();
    assert!(matches!(other.try_lock(), Err(TryLockError::WouldBlock)));
    std::fs::remove_dir_all(&folder).unwrap();
}
