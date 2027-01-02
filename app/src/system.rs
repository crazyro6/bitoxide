//! What is asked of the system: clipboard, idle time, language and opening the browser.

#[cfg(not(target_os = "macos"))]
use std::time::Duration;

use zeroize::Zeroizing;

use crate::settings::WindowSpot;

/// What happens to the computer and may lock the accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemEvent {
    /// Five minutes without anyone touching the computer, as in the official app.
    Idle,
    Suspended,
    ScreenLocked,
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[cfg(target_os = "linux")]
mod on_linux;
#[cfg(target_os = "macos")]
mod on_mac;
#[cfg(unix)]
mod on_unix;
#[cfg(target_os = "linux")]
pub use on_linux::*;
#[cfg(target_os = "macos")]
pub use on_mac::*;
#[cfg(unix)]
pub use on_unix::*;

/// The interface thread does it. We wait a little, so that there is time before suspending.
#[cfg(not(target_os = "macos"))]
fn in_app(f: impl FnOnce(&std::rc::Rc<crate::app::App>) + Send + 'static) {
    let (done, wait) = std::sync::mpsc::channel::<()>();
    let task = move || {
        crate::app::App::current(f);
        drop(done);
    };
    if slint::invoke_from_event_loop(task).is_ok() {
        let _ = wait.recv_timeout(Duration::from_secs(1));
    }
}

/// A window that is not visible, on its own thread: Windows tells it when the computer suspends or
/// locks, and another copy of the program asks it to show ours.
#[cfg(windows)]
mod watcher {
    use std::{path::Path, ptr::null};

    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, LRESULT, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            RemoteDesktop::{NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification},
        },
        UI::WindowsAndMessaging::*,
    };

    use super::{SystemEvent, in_app, wide};

    const CLASS: &str = "bitoxide-watcher";
    const SHOW: u32 = WM_APP + 1;

    /// Each data folder is a different program.
    fn title(folder: &Path) -> Vec<u16> {
        let folder = folder.canonicalize().unwrap_or(folder.to_path_buf());
        wide(&folder.to_string_lossy())
    }

    pub fn watch_system(folder: &Path) {
        let title = title(folder);
        std::thread::spawn(move || {
            let class = wide(CLASS);
            // SAFETY: the strings end in zero and outlive the window, which belongs to this thread.
            unsafe {
                let program = GetModuleHandleW(null());
                RegisterClassW(&WNDCLASSW {
                    lpfnWndProc: Some(when_notified),
                    hInstance: program,
                    lpszClassName: class.as_ptr(),
                    ..Default::default()
                });
                // It cannot be message-only: those are not told about suspending.
                let window = CreateWindowExW(
                    0,
                    class.as_ptr(),
                    title.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    program,
                    null(),
                );
                if window.is_null() {
                    return eprintln!("cannot watch for the screen being locked");
                }
                SetTimer(window, 1, 500, None);
                let mut m = MSG::default();
                while GetMessageW(&mut m, std::ptr::null_mut(), 0, 0) > 0 {
                    DispatchMessageW(&m);
                }
            }
        });
    }

    unsafe extern "system" fn when_notified(v: HWND, what: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        match what {
            // At sign-in, Windows may take a while to accept it: it is repeated until it says yes.
            WM_TIMER => {
                // SAFETY: `v` is the window that receives the message.
                unsafe {
                    if WTSRegisterSessionNotification(v, NOTIFY_FOR_THIS_SESSION) != 0 {
                        KillTimer(v, 1);
                    }
                }
                0
            }
            WM_WTSSESSION_CHANGE if w as u32 == WTS_SESSION_LOCK => {
                in_app(|app| app.on_system_event(SystemEvent::ScreenLocked));
                0
            }
            // It is repeated on resume, in case there was no time when suspending.
            WM_POWERBROADCAST if [PBT_APMSUSPEND, PBT_APMRESUMEAUTOMATIC].contains(&(w as u32)) => {
                in_app(|app| app.on_system_event(SystemEvent::Suspended));
                1
            }
            SHOW => {
                in_app(|app| app.bring());
                1
            }
            // SAFETY: this is the data Windows gave, untouched.
            _ => unsafe { DefWindowProcW(v, what, w, l) },
        }
    }

    /// Whether a copy is running with this folder.
    pub fn is_open(folder: &Path) -> bool {
        // SAFETY: zero-terminated strings that live through the call.
        unsafe { !FindWindowW(wide(CLASS).as_ptr(), title(folder).as_ptr()).is_null() }
    }

    /// If another copy already runs with this folder, asks it to show its window. Returns whether
    /// it does.
    pub fn wake_other_copy(folder: &Path) -> bool {
        let (class, title) = (wide(CLASS), title(folder));
        let mut r = 0;
        // SAFETY: zero-terminated strings and pointers to variables that live through the calls.
        unsafe {
            let other = FindWindowW(class.as_ptr(), title.as_ptr());
            if other.is_null() {
                return false;
            }
            let mut process_id = 0;
            GetWindowThreadProcessId(other, &mut process_id);
            // Windows only lets whoever the person opened come to the front, and that is this one.
            AllowSetForegroundWindow(process_id);
            SendMessageTimeoutW(other, SHOW, 0, 0, SMTO_ABORTIFHUNG, 3000, &mut r);
        }
        r == 1
    }
}

/// The hotkey that types in other programs, on a thread that only waits for it.
#[cfg(windows)]
mod hotkey {
    use std::{
        ptr::null_mut,
        sync::{Mutex, mpsc},
        thread::JoinHandle,
    };

    use windows_sys::Win32::{
        System::Threading::GetCurrentThreadId,
        UI::{
            Input::KeyboardAndMouse::{
                INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE,
                MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, RegisterHotKey, SendInput, VK_CONTROL, VK_MENU,
                VK_TAB,
            },
            WindowsAndMessaging::*,
        },
    };

    use crate::app::App;

    static THREAD: Mutex<Option<(u32, JoinHandle<()>)>> = Mutex::new(None);

    /// Ctrl, Alt and that letter, or none. Returns whether Windows accepted.
    pub fn set_hotkey(letter: Option<u8>) -> bool {
        let mut thread = THREAD
            .lock()
            .expect("nothing panics while holding the hotkey");
        if let Some((id, before)) = thread.take() {
            // SAFETY: the thread stays alive until it receives this. When it ends, Windows removes
            // its hotkey.
            unsafe { PostThreadMessageW(id, WM_QUIT, 0, 0) };
            let _ = before.join();
        }
        let Some(letter) = letter else { return true };
        let (says, wait) = mpsc::channel();
        let new = std::thread::spawn(move || {
            let mut m = MSG::default();
            // SAFETY: pointers to live variables; the hotkey and the messages belong to this
            // thread.
            unsafe {
                // With this it can already receive messages when its number becomes known.
                PeekMessageW(&mut m, null_mut(), WM_USER, WM_USER, PM_NOREMOVE);
                let modifiers = MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
                let registered = RegisterHotKey(null_mut(), 1, modifiers, letter.into()) != 0;
                let _ = says.send((GetCurrentThreadId(), registered));
                while registered && GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
                    if m.message != WM_HOTKEY {
                        continue;
                    }
                    let (window, title) = in_front();
                    let _ = slint::invoke_from_event_loop(move || {
                        App::current(|app| app.auto_type(window, title));
                    });
                }
            }
        });
        match wait.recv() {
            Ok((id, true)) => {
                *thread = Some((id, new));
                true
            }
            _ => false,
        }
    }

    /// The window the person has in front, and its title.
    fn in_front() -> (isize, String) {
        let mut title = [0u16; 512];
        // SAFETY: the buffer has the size it is said to have.
        unsafe {
            let v = GetForegroundWindow();
            let n = GetWindowTextW(v, title.as_mut_ptr(), title.len() as i32);
            (v as isize, String::from_utf16_lossy(&title[..n as usize]))
        }
    }

    /// As if typed, but only if that window is still in front.
    pub fn type_into(window: isize, text: &str) {
        let key_press = |vk: u16, scan: u16, flags: u32| INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        // The person is still holding the hotkey's keys.
        let mut key_presses = vec![
            key_press(VK_MENU, 0, KEYEVENTF_KEYUP),
            key_press(VK_CONTROL, 0, KEYEVENTF_KEYUP),
        ];
        for u in text.encode_utf16() {
            let (vk, scan, flags) = match u {
                9 => (VK_TAB, 0, 0),
                _ => (0, u, KEYEVENTF_UNICODE),
            };
            key_presses.push(key_press(vk, scan, flags));
            key_presses.push(key_press(vk, scan, flags | KEYEVENTF_KEYUP));
        }
        // SAFETY: the list lives through the call and its size is given.
        unsafe {
            if GetForegroundWindow() as isize == window {
                SendInput(
                    key_presses.len() as u32,
                    key_presses.as_ptr(),
                    size_of::<INPUT>() as i32,
                );
            }
        }
        // The password must not stay in memory.
        for t in &mut key_presses {
            // SAFETY: it writes a valid value in its place, and the compiler cannot remove it.
            unsafe { std::ptr::write_volatile(t, INPUT::default()) };
        }
    }
}

#[cfg(windows)]
pub use hotkey::{set_hotkey, type_into};

/// A Windows message, for when there is no window of ours.
#[cfg(windows)]
pub fn say(title: &str, text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    // SAFETY: the strings end in zero and live through the call.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            wide(text).as_ptr(),
            wide(title).as_ptr(),
            MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND,
        )
    };
}

/// What was asked in the tests, and what is answered.
#[cfg(test)]
pub static QUESTIONS: std::sync::Mutex<(Vec<String>, bool)> =
    std::sync::Mutex::new((Vec::new(), false));

/// Yes or no, in front of any window and with "no" as the default. Waits for an answer.
pub fn ask_on_top(title: &str, text: &str) -> bool {
    // One at a time: several at once would cover each other.
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock();
    #[cfg(test)]
    {
        let mut p = QUESTIONS.lock().unwrap();
        p.0.push(format!("{title}\n{text}"));
        p.1
    }
    #[cfg(all(windows, not(test)))]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::*;
        let how = MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND;
        // SAFETY: the strings end in zero and live through the call.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                wide(text).as_ptr(),
                wide(title).as_ptr(),
                how,
            ) == IDYES
        }
    }
    #[cfg(all(unix, not(test)))]
    ask_in_a_window(title, text)
}

#[cfg(windows)]
pub use watcher::{is_open, wake_other_copy, watch_system};

#[cfg(windows)]
pub fn bring_to_front(window: isize) {
    // SAFETY: if the window no longer exists, Windows does nothing.
    unsafe { windows_sys::Win32::UI::WindowsAndMessaging::SetForegroundWindow(window as _) };
}

/// Returns whether Windows accepted.
#[cfg(windows)]
pub fn allow_screenshots(window: isize, yes: bool) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
    };
    let what = if yes {
        WDA_NONE
    } else {
        WDA_EXCLUDEFROMCAPTURE
    };
    // SAFETY: if the window no longer exists, Windows does nothing.
    unsafe { SetWindowDisplayAffinity(window as _, what) != 0 }
}

/// The argument added when the system opens the program at sign-in.
pub const HIDDEN: &str = "--background";

/// Registry strings, always under `HKEY_CURRENT_USER`.
#[cfg(windows)]
pub mod registry {
    use std::{io, ptr::null_mut};

    use windows_sys::Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS},
        System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_READ, REG_SZ, RRF_RT_REG_SZ, RegCloseKey,
            RegDeleteKeyValueW, RegDeleteKeyW, RegGetValueW, RegOpenKeyExW, RegQueryInfoKeyW,
            RegSetKeyValueW,
        },
    };

    use super::wide;

    fn ok(r: u32) -> io::Result<()> {
        match r {
            ERROR_SUCCESS => Ok(()),
            r => Err(io::Error::from_raw_os_error(r as i32)),
        }
    }

    /// `None` if it is not there. If it is not text, it fails.
    pub fn read(key: &str, name: &str) -> io::Result<Option<String>> {
        let (key, name) = (wide(key), wide(name));
        let mut buffer = vec![0u16; 1024];
        loop {
            let mut bytes = (buffer.len() * 2) as u32;
            // SAFETY: zero-terminated strings, and the size given is the buffer's.
            let r = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    name.as_ptr(),
                    RRF_RT_REG_SZ,
                    null_mut(),
                    buffer.as_mut_ptr().cast(),
                    &mut bytes,
                )
            };
            match r {
                ERROR_FILE_NOT_FOUND => return Ok(None),
                ERROR_MORE_DATA => buffer.resize(buffer.len() * 2, 0),
                r => {
                    ok(r)?;
                    let length = buffer.iter().position(|l| *l == 0).unwrap_or(buffer.len());
                    return Ok(Some(String::from_utf16_lossy(&buffer[..length])));
                }
            }
        }
    }

    pub fn write(key: &str, name: &str, value: &str) -> io::Result<()> {
        let (key, name, value) = (wide(key), wide(name), wide(value));
        // SAFETY: zero-terminated strings, and the size given is that of `value`.
        ok(unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                REG_SZ,
                value.as_ptr().cast(),
                (value.len() * 2) as u32,
            )
        })
    }

    /// Does not fail if it was not there.
    pub fn delete(key: &str, name: &str) -> io::Result<()> {
        let (key, name) = (wide(key), wide(name));
        // SAFETY: zero-terminated strings.
        match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()) } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            r => ok(r),
        }
    }

    /// How many keys and how many values it has inside.
    fn inside(key: &str) -> Option<(u32, u32)> {
        let (mut opened, mut keys, mut values): (HKEY, u32, u32) = (null_mut(), 0, 0);
        // SAFETY: zero-terminated strings and pointers to variables that live through the calls.
        unsafe {
            ok(RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide(key).as_ptr(),
                0,
                KEY_READ,
                &mut opened,
            ))
            .ok()?;
            let r = RegQueryInfoKeyW(
                opened,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut keys,
                null_mut(),
                null_mut(),
                &mut values,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            RegCloseKey(opened);
            ok(r).ok()?;
        }
        Some((keys, values))
    }

    pub fn delete_if_empty(key: &str) {
        if inside(key) == Some((0, 0)) {
            // SAFETY: the string ends in zero. If it fails, only an empty key is left.
            unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide(key).as_ptr()) };
        }
    }

    #[cfg(test)]
    pub fn exists(key: &str) -> bool {
        inside(key).is_some()
    }

    #[cfg(test)]
    pub fn delete_everything(key: &str) {
        use windows_sys::Win32::System::Registry::RegDeleteTreeW;
        // SAFETY: the string ends in zero.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(key).as_ptr()) };
    }
}

#[cfg(windows)]
mod startup {
    use super::registry;

    const PLACE: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const NAME: &str = "Bitoxide";

    fn command() -> std::io::Result<String> {
        let program = std::env::current_exe()?;
        let program = program.to_string_lossy();
        Ok(format!("\"{program}\" {}", super::HIDDEN))
    }

    /// If it points somewhere else, because the program moved, it counts as no.
    pub fn starts_with_system() -> bool {
        command().is_ok_and(|o| registry::read(PLACE, NAME).is_ok_and(|value| value == Some(o)))
    }

    pub fn start_with_system(yes: bool) -> std::io::Result<()> {
        if yes {
            registry::write(PLACE, NAME, &command()?)
        } else {
            registry::delete(PLACE, NAME)
        }
    }
}

#[cfg(windows)]
pub use startup::{start_with_system, starts_with_system};

/// A clipboard that remembers the last thing it put there, to be able to clear it.
pub struct Clipboard {
    copied: Option<Zeroizing<String>>,
    /// It is kept open: on Linux, what was copied is lost when it closes.
    open: Option<arboard::Clipboard>,
    /// The tests do not touch the real clipboard.
    fake: Option<String>,
}

impl Clipboard {
    pub fn new(fake: bool) -> Self {
        Self {
            copied: None,
            open: None,
            fake: fake.then(String::new),
        }
    }

    fn open(&mut self) -> Result<&mut arboard::Clipboard, arboard::Error> {
        if self.open.is_none() {
            self.open = Some(arboard::Clipboard::new()?);
        }
        self.open
            .as_mut()
            .ok_or(arboard::Error::ContentNotAvailable)
    }

    /// Copies without Windows saving it in its history (Win+V), sending it to other devices or
    /// offering it to the programs that watch the clipboard.
    pub fn copy(&mut self, text: &str) -> Result<(), String> {
        if let Some(f) = &mut self.fake {
            *f = text.to_owned();
        } else {
            let set = self.open().map_err(|e| e.to_string())?.set();
            #[cfg(windows)]
            let set = {
                use arboard::SetExtWindows;
                set.exclude_from_cloud()
                    .exclude_from_history()
                    .exclude_from_monitoring()
            };
            // These are asked not to, and programs that keep a history comply.
            #[cfg(target_os = "linux")]
            let set = arboard::SetExtLinux::exclude_from_history(set);
            #[cfg(target_os = "macos")]
            let set = arboard::SetExtApple::exclude_from_history(set);
            set.text(text).map_err(|e| e.to_string())?;
        }
        self.copied = Some(Zeroizing::new(text.to_owned()));
        Ok(())
    }

    pub fn read(&mut self) -> Option<Zeroizing<String>> {
        if let Some(f) = &self.fake {
            return Some(Zeroizing::new(f.clone()));
        }
        let text = self.open().ok()?.get_text().ok()?;
        Some(Zeroizing::new(text))
    }

    /// Clears it only if it still holds what this program put there.
    pub fn clear(&mut self) {
        let Some(ours) = self.copied.take() else {
            return;
        };
        if self.read().is_none_or(|now| *now != *ours) {
            return;
        }
        if let Some(f) = &mut self.fake {
            f.clear();
        } else if let Err(e) = self.open().and_then(|p| p.clear()) {
            // Another program is holding it: try again.
            eprintln!("cannot clear the clipboard: {e}");
            self.copied = Some(ours);
        }
    }

    pub fn pending(&self) -> bool {
        self.copied.is_some()
    }
}

/// What is asked of the system's file chooser.
pub enum Choose {
    /// One to import.
    Open,
    Any,
    Save {
        name: String,
        extension: String,
    },
}

/// The name of a file that comes from outside, with nothing that takes it to another folder or
/// makes it look like another type.
pub fn safe_name(name: &str) -> String {
    let clean: String = name
        .chars()
        // Text direction marks reverse what is read.
        .filter(|c| !matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let clean = clean.trim_matches([' ', '.']);
    let extra = clean.chars().count().saturating_sub(150);
    let clean: String = clean.chars().skip(extra).collect();
    let base = clean.split('.').next().unwrap_or_default().trim();
    let base = base.to_ascii_uppercase();
    let reserved = matches!(&*base, "" | "CON" | "PRN" | "AUX" | "NUL")
        || (base.len() == 4
            && (base.starts_with("COM") || base.starts_with("LPT"))
            && base.ends_with(|c: char| c.is_ascii_digit()));
    if reserved { format!("_{clean}") } else { clean }
}

#[cfg(test)]
#[test]
fn an_outside_name_stays_in_the_folder() {
    for (name, ok) in [
        ("report ñ.pdf", "report ñ.pdf"),
        ("..\\..\\start\\x.exe", "_.._start_x.exe"),
        ("/etc/passwd", "_etc_passwd"),
        ("C:\\a.txt", "C__a.txt"),
        ("invoice\u{202e}fdp.exe", "invoicefdp.exe"),
        ("nul.txt", "_nul.txt"),
        ("COM1", "_COM1"),
        ("", "_"),
        ("..", "_"),
        ("a\0b\n.txt ", "a_b_.txt"),
    ] {
        assert_eq!(safe_name(name), ok);
    }
    assert!(safe_name(&format!("{}.pdf", "x".repeat(900))).ends_with(".pdf"));
}

/// Our window, if it is the one in use. It must be called from the interface thread.
#[cfg(windows)]
pub fn active_window() -> isize {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetActiveWindow;
    // SAFETY: it receives nothing.
    (unsafe { GetActiveWindow() }) as isize
}

/// Waits for a file to be chosen. Meanwhile `window` takes no clicks.
#[cfg(windows)]
pub fn choose_file(window: isize, what: &Choose) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, GetSaveFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER, OFN_FILEMUSTEXIST,
        OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    let mut path = vec![0u16; 32 * 1024];
    let (filter, extension, more) = match what {
        Choose::Open => (
            "*.json;*.csv;*.zip;*.1pux;*.kdbx\0*.json;*.csv;*.zip;*.1pux;*.kdbx\0*.*\0*.*\0"
                .to_owned(),
            "",
            OFN_FILEMUSTEXIST,
        ),
        Choose::Any => ("*.*\0*.*\0".to_owned(), "", OFN_FILEMUSTEXIST),
        Choose::Save { name, extension } => {
            for (d, l) in path.iter_mut().zip(name.encode_utf16()) {
                *d = l;
            }
            let mut filter = "*.*\0*.*\0".to_owned();
            if !extension.is_empty() {
                filter = format!("*.{extension}\0*.{extension}\0{filter}");
            }
            (filter, extension.as_str(), OFN_OVERWRITEPROMPT)
        }
    };
    let (filter, extension) = (wide(&filter), wide(extension));
    let mut o = OPENFILENAMEW {
        lStructSize: u32::try_from(size_of::<OPENFILENAMEW>()).ok()?,
        hwndOwner: window as _,
        lpstrFilter: filter.as_ptr(),
        lpstrFile: path.as_mut_ptr(),
        nMaxFile: u32::try_from(path.len()).ok()?,
        lpstrDefExt: extension.as_ptr(),
        Flags: OFN_EXPLORER
            | OFN_NOCHANGEDIR
            | OFN_DONTADDTORECENT
            | OFN_HIDEREADONLY
            | OFN_PATHMUSTEXIST
            | more,
        ..Default::default()
    };
    // SAFETY: every pointer is to zero-terminated strings that live until the end.
    let ok = unsafe {
        match what {
            Choose::Open | Choose::Any => GetOpenFileNameW(&mut o),
            Choose::Save { .. } => GetSaveFileNameW(&mut o),
        }
    };
    if ok == 0 {
        return None;
    }
    let length = path.iter().position(|l| *l == 0)?;
    Some(std::ffi::OsString::from_wide(&path[..length]).into())
}

/// Asks Windows to sign with a security key, and waits for the person to touch it. `None` if it is
/// cancelled, times out or the key does not belong to the account.
#[cfg(windows)]
pub fn sign_with_key(
    window: isize,
    p: &bitoxide_core::KeyChallenge,
) -> Option<bitoxide_core::KeySignature> {
    use windows_sys::Win32::Networking::WindowsWebServices::*;
    let site = wide(&p.site);
    let mut data = p.data.clone().into_bytes();
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: u32::try_from(data.len()).ok()?,
        pbClientDataJSON: data.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let mut ids = p.credential_ids.clone();
    let mut key_store = Vec::with_capacity(ids.len());
    for id in &mut ids {
        key_store.push(WEBAUTHN_CREDENTIAL_EX {
            dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
            cbId: u32::try_from(id.len()).ok()?,
            pbId: id.as_mut_ptr(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            // Zero: through any transport (USB, NFC, phone...).
            dwTransports: 0,
        });
    }
    let mut pointers: Vec<*mut WEBAUTHN_CREDENTIAL_EX> =
        key_store.iter_mut().map(std::ptr::from_mut).collect();
    let mut list = WEBAUTHN_CREDENTIAL_LIST {
        cCredentials: u32::try_from(pointers.len()).ok()?,
        ppCredentials: pointers.as_mut_ptr(),
    };
    let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
        dwTimeoutMilliseconds: p.wait_ms,
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
        dwUserVerificationRequirement: match p.user_verification {
            bitoxide_core::UserVerification::Always => {
                WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
            }
            bitoxide_core::UserVerification::IfPossible => {
                WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED
            }
            bitoxide_core::UserVerification::Never => {
                WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED
            }
        },
        pAllowCredentialList: &mut list,
        ..Default::default()
    };
    let mut r: *mut WEBAUTHN_ASSERTION = std::ptr::null_mut();
    // SAFETY: everything pointed to lives until the end of the function, and the sizes are theirs.
    let error = unsafe {
        WebAuthNAuthenticatorGetAssertion(window as _, site.as_ptr(), &client, &options, &mut r)
    };
    if error < 0 || r.is_null() {
        return None;
    }
    let copy_bytes = |d: *const u8, n: u32| {
        if d.is_null() || n == 0 {
            return Vec::new();
        }
        // SAFETY: Windows gives each pointer with its size, and they are valid until `r` is freed.
        unsafe { std::slice::from_raw_parts(d, n as usize) }.to_vec()
    };
    // SAFETY: Windows reported success, so `r` points to a complete answer. It is freed once, after
    // copying it.
    unsafe {
        let a = &*r;
        let signature = bitoxide_core::KeySignature {
            key: copy_bytes(a.Credential.pbId, a.Credential.cbId),
            authenticator: copy_bytes(a.pbAuthenticatorData, a.cbAuthenticatorData),
            signature: copy_bytes(a.pbSignature, a.cbSignature),
        };
        WebAuthNFreeAssertion(r);
        Some(signature)
    }
}

/// Time since the last key press or mouse movement, if our window is in front.
#[cfg(windows)]
pub fn untouched() -> Option<Duration> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId,
    };
    let mut process_id = 0;
    // SAFETY: the pointer is to a variable that lives through the call.
    unsafe { GetWindowThreadProcessId(GetForegroundWindow(), &mut process_id) };
    (process_id == std::process::id()).then(system_idle)
}

/// Time since the last key press or mouse movement, in any program.
#[cfg(windows)]
pub fn system_idle() -> Duration {
    use windows_sys::Win32::{
        System::SystemInformation::GetTickCount,
        UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO},
    };
    let mut last_input = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: functions that only require pointers to valid variables.
    let now = unsafe {
        if GetLastInputInfo(&mut last_input) == 0 {
            return Duration::ZERO;
        }
        GetTickCount()
    };
    Duration::from_millis(now.wrapping_sub(last_input.dwTime).into())
}

/// Where to open the window so that it is fully visible: where it was, or in the centre.
#[cfg(windows)]
pub fn visible_area(before: Option<WindowSpot>) -> Option<WindowSpot> {
    use windows_sys::Win32::{Foundation::RECT, Graphics::Gdi, UI::HiDpi::GetDpiForSystem};
    let near = before.unwrap_or(WindowSpot {
        x: 0,
        y: 0,
        width: 1,
        height: 1,
    });
    let rect = RECT {
        left: near.x,
        top: near.y,
        right: near.x.saturating_add(near.width),
        bottom: near.y.saturating_add(near.height),
    };
    // SAFETY: it is all numbers; `cbSize` holds the size of the structure being filled.
    let (info, dpi) = unsafe {
        let mut info: Gdi::MONITORINFO = std::mem::zeroed();
        info.cbSize = size_of::<Gdi::MONITORINFO>() as u32;
        let monitor = Gdi::MonitorFromRect(&rect, Gdi::MONITOR_DEFAULTTONEAREST);
        if Gdi::GetMonitorInfoW(monitor, &mut info) == 0 {
            return None;
        }
        (info.rcWork, GetDpiForSystem() as i32)
    };
    let scale = |n: i32| n * dpi / 96;
    let free = WindowSpot {
        x: info.left,
        y: info.top,
        width: info.right - info.left,
        height: info.bottom - info.top,
    };
    let frame = (scale(16), scale(40) + menu_height());
    let spot = before.unwrap_or_else(|| {
        let (width, height) = (scale(1100), scale(720));
        WindowSpot {
            x: free.x + (free.width - width - frame.0) / 2,
            y: free.y + (free.height - height - frame.1) / 2,
            width,
            height,
        }
    });
    Some(spot.fit_inside(free, frame))
}

#[cfg(windows)]
pub fn menu_height() -> i32 {
    use windows_sys::Win32::UI::{HiDpi, WindowsAndMessaging::SM_CYMENU};
    // SAFETY: it only receives numbers.
    unsafe { HiDpi::GetSystemMetricsForDpi(SM_CYMENU, HiDpi::GetDpiForSystem()) }
}

/// Milliseconds since the computer was turned on. Suspended time counts too.
#[cfg(windows)]
pub fn clock() -> Duration {
    // SAFETY: it receives nothing.
    Duration::from_millis(unsafe {
        windows_sys::Win32::System::SystemInformation::GetTickCount64()
    })
}

/// The system's language, like `es-ES`.
#[cfg(windows)]
pub fn language() -> String {
    use windows_sys::Win32::Globalization::{GetUserDefaultUILanguage, LCIDToLocaleName};
    let mut name = [0u16; 85];
    // SAFETY: the size given is the buffer's, which lives through the call.
    let n = unsafe {
        let number = GetUserDefaultUILanguage();
        LCIDToLocaleName(number.into(), name.as_mut_ptr(), 85, 0)
    };
    let n = usize::try_from(n).unwrap_or(0).saturating_sub(1);
    String::from_utf16_lossy(&name[..n])
}

/// Opens a page in the browser. `web` has already been through `web_address`.
#[cfg(windows)]
pub fn open_website(web: &str) {
    debug_assert!(web.starts_with("https://") || web.starts_with("http://"));
    let (verb, web) = (wide("open"), wide(web));
    // SAFETY: zero-terminated strings that live through the call.
    unsafe {
        windows_sys::Win32::UI::Shell::ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            web.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
        );
    }
}

/// The security key library is there and answers. Without a site, it refuses before showing
/// anything.
#[cfg(all(test, windows))]
#[test]
fn windows_rejects_a_request_without_a_site() {
    let p = bitoxide_core::KeyChallenge {
        site: String::new(),
        data: "{}".into(),
        credential_ids: vec![vec![1; 16]],
        user_verification: bitoxide_core::UserVerification::Never,
        wait_ms: 15_000,
    };
    assert!(sign_with_key(0, &p).is_none());
}

/// Really types, but only in a window of the test itself. It is skipped if Windows does not allow
/// bringing it to the front, which is usual while someone is using the computer.
#[cfg(all(test, windows))]
#[test]
#[ignore = "brings a window to the front for a moment"]
fn types_in_the_right_window() {
    use windows_sys::Win32::UI::{Input::KeyboardAndMouse::SetFocus, WindowsAndMessaging::*};
    // Setting it, changing it and removing it.
    assert!(set_hotkey(Some(b'Y')) && set_hotkey(Some(b'U')) && set_hotkey(None));
    let look = |v, ms: u64| {
        let deadline = std::time::Instant::now() + Duration::from_millis(ms);
        while std::time::Instant::now() < deadline {
            let mut m = MSG::default();
            // SAFETY: it is this thread's window.
            unsafe {
                while PeekMessageW(&mut m, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    TranslateMessage(&m);
                    DispatchMessageW(&m);
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut t = [0u16; 128];
        // SAFETY: the buffer has the size it is said to have.
        let n = unsafe { GetWindowTextW(v, t.as_mut_ptr(), 128) };
        String::from_utf16_lossy(&t[..n as usize])
    };
    // SAFETY: zero-terminated strings; the window belongs to this thread and is destroyed here.
    unsafe {
        let v = CreateWindowExW(
            WS_EX_TOPMOST,
            wide("EDIT").as_ptr(),
            wide("").as_ptr(),
            WS_POPUP | WS_VISIBLE | WS_BORDER,
            0,
            0,
            300,
            30,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
        );
        assert!(!v.is_null());
        SetForegroundWindow(v);
        SetFocus(v);
        look(v, 200);
        if GetForegroundWindow() != v {
            DestroyWindow(v);
            return println!("SKIPPED: Windows does not allow bringing it to the front");
        }
        type_into(v as isize, "ann@x.test ñ€😀 Ab1!");
        let written = look(v, 300);
        // If the previous one is no longer in front, nothing.
        type_into(1, "no");
        let same = look(v, 200);
        DestroyWindow(v);
        assert_eq!(written, "ann@x.test ñ€😀 Ab1!");
        assert_eq!(same, written);
    }
}
