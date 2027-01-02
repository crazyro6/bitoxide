//! Preferences of this device. Nothing secret is stored here.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::system::SystemEvent;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// 0 the system's, 1 Spanish, 2 English, and then those in [`crate::languages::OTHERS`]
    pub language: i32,
    /// 0 the system's, 1 light, 2 dark
    pub theme: i32,
    /// Position in [`MINUTES`]
    pub lock_timeout: i32,
    /// The minutes the user typed, if `lock_timeout` is [`CUSTOM`]
    pub minutes: u32,
    /// 0 lock, 1 log out
    pub on_lock: i32,
    /// Position in [`SECONDS`]
    pub clipboard: i32,
    pub minimize_on_copy: bool,
    /// Request the icons of the sites, like the official app.
    pub icons: bool,
    pub always_on_top: bool,
    /// When the window is closed it stays in the tray, like the official app.
    pub run_in_background: bool,
    /// Whether the window can appear in screenshots and when sharing the screen.
    pub screenshots: bool,
    /// Let other programs use the SSH keys, asking for permission.
    pub ssh: bool,
    /// When it asks: 0 always, 1 once until the vault is locked, 2 never.
    pub ssh_asks: i32,
    /// 0 off, and then the position of the hotkey that types the user name and password.
    pub auto_type_hotkey: i32,
    /// Check on start whether there is a new version.
    pub updates: bool,
    /// As a percentage.
    pub zoom: u32,
    /// Address of the last self-hosted server.
    pub address: String,
    pub server_choice: i32,
    /// The account that was in use.
    pub last_account: String,
    /// Where the window was last time.
    pub window: Option<WindowSpot>,
    pub maximized: bool,
    pub generator: Generator,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Generator {
    pub what: i32,
    pub length: i32,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub min_digits: i32,
    pub min_symbols: i32,
    pub avoid_ambiguous: bool,
    pub words: i32,
    pub separator: String,
    pub passphrase_capitalize: bool,
    pub passphrase_number: bool,
    pub username_type: i32,
    pub username_capitalize: bool,
    pub username_number: bool,
}

/// Position after those in [`MINUTES`].
pub const CUSTOM: i32 = MINUTES.len() as i32;
/// Positions after the custom one: they depend not on time but on what happens to the system.
const WITH_SYSTEM: [SystemEvent; 3] = [
    SystemEvent::Idle,
    SystemEvent::Suspended,
    SystemEvent::ScreenLocked,
];
/// One week.
pub const MAX_MINUTES: u32 = 7 * 24 * 60;

/// Minutes without activity until locking. The last is "when the program closes".
pub const MINUTES: [Option<u64>; 7] = [
    Some(1),
    Some(5),
    Some(15),
    Some(30),
    Some(60),
    Some(240),
    None,
];
/// Seconds until the clipboard is cleared.
pub const SECONDS: [Option<u64>; 7] = [
    None,
    Some(10),
    Some(20),
    Some(30),
    Some(60),
    Some(120),
    Some(300),
];

/// The window's place on the screen, in pixels. The size is the inner one.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowSpot {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// On other systems the desktop takes care of this.
#[cfg(any(windows, test))]
impl WindowSpot {
    /// Fits it whole inside `free`, counting that the frame and the menu take an extra `frame`.
    pub fn fit_inside(self, free: Self, frame: (i32, i32)) -> Self {
        let width = self.width.min(free.width - frame.0).max(1);
        let height = self.height.min(free.height - frame.1).max(1);
        let cap = |start: i32, room: i32, mine: i32| (start + room - mine).max(start);
        Self {
            x: self
                .x
                .clamp(free.x, cap(free.x, free.width, width + frame.0)),
            y: self
                .y
                .clamp(free.y, cap(free.y, free.height, height + frame.1)),
            width,
            height,
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: 0,
            theme: 0,
            lock_timeout: 2,
            minutes: 15,
            on_lock: 0,
            clipboard: 4,
            minimize_on_copy: false,
            icons: true,
            always_on_top: false,
            run_in_background: true,
            screenshots: true,
            ssh: false,
            ssh_asks: 0,
            auto_type_hotkey: 0,
            updates: true,
            zoom: 100,
            address: String::new(),
            server_choice: 0,
            last_account: String::new(),
            window: None,
            maximized: false,
            generator: Generator::default(),
        }
    }
}

impl Default for Generator {
    fn default() -> Self {
        Self {
            what: 0,
            length: 14,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: false,
            min_digits: 1,
            min_symbols: 1,
            avoid_ambiguous: false,
            words: 6,
            separator: "-".into(),
            passphrase_capitalize: false,
            passphrase_number: false,
            username_type: 0,
            username_capitalize: false,
            username_number: false,
        }
    }
}

impl Settings {
    /// If they cannot be read it starts with the defaults: none is essential.
    pub fn read(folder: &Path) -> Self {
        std::fs::read(folder.join("settings.json"))
            .ok()
            .and_then(|t| serde_json::from_slice(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, folder: &Path) -> std::io::Result<()> {
        let new = folder.join("settings.json.new");
        std::fs::write(&new, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(new, folder.join("settings.json"))
    }

    pub fn minutes(&self) -> Option<u64> {
        if self.lock_timeout == CUSTOM {
            return Some(self.minutes.clamp(1, MAX_MINUTES).into());
        }
        if self.moment().is_some() {
            return None;
        }
        choose(&MINUTES, self.lock_timeout, 2)
    }

    /// What has to happen to the system to lock, if that is the choice.
    pub fn moment(&self) -> Option<SystemEvent> {
        let position = usize::try_from(self.lock_timeout.checked_sub(CUSTOM + 1)?).ok()?;
        WITH_SYSTEM.get(position).copied()
    }

    pub fn seconds(&self) -> Option<u64> {
        choose(&SECONDS, self.clipboard, 4)
    }
}

/// A value outside the list (file edited by hand) goes back to the default, never to "no limit".
fn choose(list: &[Option<u64>], position: i32, fallback: usize) -> Option<u64> {
    let position = usize::try_from(position).unwrap_or(fallback);
    list.get(position).copied().unwrap_or(list[fallback])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deadline_is_never_unlimited_by_mistake() {
        let with = |lock_timeout, minutes| {
            let a = Settings {
                lock_timeout,
                minutes,
                ..Settings::default()
            };
            a.minutes()
        };
        assert_eq!(with(1, 90), Some(5));
        assert_eq!(with(6, 90), None);
        assert_eq!(with(CUSTOM, 90), Some(90));
        assert_eq!(with(CUSTOM, 0), Some(1));
        assert_eq!(with(CUSTOM, u32::MAX), Some(MAX_MINUTES.into()));
        assert_eq!(with(CUSTOM + 3, 90), None);
        assert_eq!(with(CUSTOM + 4, 90), Some(15));
        assert_eq!(with(99, 90), Some(15));
        assert_eq!(with(i32::MIN, 90), Some(15));
        assert_eq!(with(-1, 90), Some(15));
    }

    #[test]
    fn the_window_always_fits() {
        let h = |x, y, width, height| WindowSpot {
            x,
            y,
            width,
            height,
        };
        let free = h(0, 0, 1920, 1020);
        let frame = (20, 75);
        // Where it was, if it fits.
        let ok = h(100, 100, 1375, 800);
        assert_eq!(ok.fit_inside(free, frame), ok);
        // It went off the bottom.
        assert_eq!(
            h(224, 224, 1375, 900).fit_inside(free, frame),
            h(224, 45, 1375, 900)
        );
        // Larger than the screen, or on a monitor that is gone.
        assert_eq!(
            h(-50, 5000, 4000, 3000).fit_inside(free, frame),
            h(0, 0, 1900, 945)
        );
        // Monitor to the left of the main one.
        assert_eq!(
            h(-3000, 0, 800, 600).fit_inside(h(-1280, 0, 1280, 720), frame),
            h(-1280, 0, 800, 600)
        );
        // Nonsense in the file: it must not fail.
        let _ = h(i32::MIN, i32::MAX, -5, 0).fit_inside(h(0, 0, 10, 10), frame);
    }
}
