//! The portable version and new versions. On Windows the program installs and replaces itself; on
//! Linux and Mac the package does that, and here it only tells the person.

use std::{path::PathBuf, time::Duration};

#[cfg(windows)]
use crate::texts;
use crate::{app::App, texts::t};

#[cfg(windows)]
mod on_windows;
#[cfg(windows)]
pub use on_windows::*;

/// Where the versions are published.
const SITE: &str = "https://github.com/crazyro6/bitoxide/releases/latest/download/";
#[cfg(unix)]
const PAGE: &str = "https://github.com/crazyro6/bitoxide/releases/latest";
/// Public key of whoever signs the versions. While it is empty, they are not looked for.
const SIGNING_KEY: &str = include_str!("../signing.pub");

/// The file the person opens.
fn this_program() -> std::io::Result<PathBuf> {
    #[cfg(windows)]
    return std::env::current_exe();
    #[cfg(unix)]
    crate::system::program()
}

/// The `data` folder next to the program, if this is the portable version.
pub fn data_next_to_program() -> Option<PathBuf> {
    let data = this_program().ok()?.parent()?.join("data");
    data.is_dir().then_some(data)
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn can_update() -> bool {
    !SIGNING_KEY.trim().is_empty()
}

/// How often it is looked for while the program stays open.
const EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// What the notice next to the menu says.
#[derive(Clone, Copy, PartialEq)]
// Elsewhere it only opens the download page.
#[cfg_attr(unix, allow(dead_code))]
pub enum Stage {
    Hidden,
    Available,
    Downloading,
    /// Downloaded, and waiting for the person because there was something half done.
    Ready,
}

impl App {
    /// `by_hand` if the person asked for it: then they are also told when there is nothing.
    pub fn find_version(&self, by_hand: bool) {
        self.version_checked.set(crate::system::clock());
        if !can_update() || self.in_tests() || (!by_hand && !self.settings.borrow().updates) {
            return;
        }
        self.job_for_everyone(
            bitoxide_core::find_update(SITE, SIGNING_KEY, VERSION),
            move |app, r| match r {
                Ok(Some(n)) => {
                    let version = n.version.clone();
                    *app.new_version.borrow_mut() = Some(n);
                    app.new_version_available(&version);
                }
                Ok(None) if by_hand => app.notify(&t("updateUpToDate")),
                Err(e) if by_hand => app.problem(&e),
                _ => {}
            },
        );
    }

    /// For those who leave it open for weeks.
    pub fn find_version_daily(&self, now: Duration) {
        if now.saturating_sub(self.version_checked.get()) >= EVERY {
            self.find_version(false);
        }
    }

    pub fn stage(&self, stage: Stage) {
        self.view(|e| e.set_update_stage(stage as i32));
    }

    pub fn new_version_available(&self, version: &str) {
        let text = format!("{} {version}", t("updateAvailable"));
        self.view(|e| e.set_newer_version(text.into()));
        let hidden = self.view(|e| e.get_update_stage()) == Stage::Hidden as i32;
        // "Not now" lasts until the next start, unless an even newer one comes out.
        if hidden && *self.dismissed_version.borrow() != version {
            *self.dismissed_version.borrow_mut() = version.to_owned();
            self.stage(Stage::Available);
        }
    }

    pub fn update_later(&self) {
        self.stage(Stage::Hidden);
    }

    /// Goes to the download page.
    #[cfg(unix)]
    pub fn update(&self) {
        self.update_later();
        self.browser(PAGE);
    }

    /// Downloads the new version while the program is still in use. Then it installs it and starts
    /// over.
    #[cfg(windows)]
    pub fn update(&self) {
        if self.downloaded.borrow().is_some() {
            return self.if_no_changes(|app: &std::rc::Rc<App>| app.start_new_version());
        }
        let Some(n) = self.new_version.take() else {
            return;
        };
        // The notice says how it is going, and it is behind the dialog.
        self.view(|e| {
            e.set_problem("".into());
            e.set_dialog("".into());
        });
        self.stage(Stage::Downloading);
        let work = async move {
            let program = n.download().await;
            (n, program)
        };
        self.job_for_everyone(work, |app, (n, program)| {
            *app.new_version.borrow_mut() = Some(n);
            app.version_downloaded(program);
        });
    }

    /// Starts over, unless the person is in the middle of something: then it waits for them.
    #[cfg(windows)]
    pub fn version_downloaded(&self, program: bitoxide_core::CoreResult<Vec<u8>>) {
        match program {
            Ok(p) => *self.downloaded.borrow_mut() = Some(p),
            Err(e) => {
                self.stage(Stage::Available);
                return self.notify(&format!("{} {}", t("updateFailed"), texts::failure(&e)));
            }
        }
        let in_use = self.view(|e| e.get_busy() || !e.get_dialog().is_empty());
        if in_use || self.has_changes() {
            self.stage(Stage::Ready);
        } else {
            self.start_new_version();
        }
    }

    #[cfg(windows)]
    fn start_new_version(&self) {
        let Some(program) = self.downloaded.take() else {
            return;
        };
        let installed = if self.in_tests() {
            Ok(())
        } else {
            std::env::current_exe().and_then(|me| put_program(&me, &program))
        };
        match installed {
            Ok(()) => {
                self.start_over.set(true);
                let _ = slint::quit_event_loop();
            }
            Err(e) => {
                self.stage(Stage::Available);
                self.notify(&format!("{} {e}", t("updateFailed")));
            }
        }
    }
}

/// With a key that cannot be read, no update would ever arrive and nobody would notice.
#[cfg(test)]
#[test]
fn the_signing_key_can_be_read() {
    // Without the comment, which names whoever made it and their computer.
    assert_eq!(SIGNING_KEY.split_whitespace().count(), 2);
    // Nobody listens there: it gets as far as asking, so the key was fine.
    let nowhere = "http://127.0.0.1:1/";
    let search = async { bitoxide_core::find_update(nowhere, SIGNING_KEY, VERSION).await };
    let r = bitoxide_core::runtime().unwrap().block_on(search);
    let Err(e) = r else {
        panic!("there is nothing there")
    };
    assert!(!format!("{e:?}").contains("signing key"), "{e:?}");
}
