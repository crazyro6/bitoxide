//! The portable version and new versions. On Windows the program installs and replaces itself; on
//! Linux and Mac the package does that, and here it only tells the person.

use std::path::PathBuf;

use bitoxide_core::NewVersion;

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

impl App {
    /// `by_hand` if the person asked for it: then they are also told when there is nothing.
    pub fn find_version(&self, by_hand: bool) {
        if !can_update() || (!by_hand && !self.settings.borrow().updates) {
            return;
        }
        self.job(
            bitoxide_core::find_update(SITE, SIGNING_KEY, VERSION),
            move |app, r| match r {
                Ok(Some(n)) => app.new_version_available(n),
                Ok(None) if by_hand => app.notify(&t("updateUpToDate")),
                Err(e) if by_hand => app.problem(&e),
                // shortcut: only checked on start and by hand; check daily if people leave it open
                // for weeks.
                _ => {}
            },
        );
    }

    fn new_version_available(&self, n: NewVersion) {
        let text = format!("{} {}", t("updateAvailable"), n.version);
        self.view(|e| e.set_newer_version(text.into()));
        *self.new_version.borrow_mut() = Some(n);
    }

    /// Goes to the download page.
    #[cfg(unix)]
    pub fn update(&self) {
        self.browser(PAGE);
    }

    /// Downloads the new version, installs it and starts over.
    #[cfg(windows)]
    pub fn update(&self) {
        self.if_no_changes(|app: &std::rc::Rc<App>| {
            let Some(n) = app.new_version.take() else {
                return;
            };
            app.view(|e| {
                e.set_busy(true);
                e.set_problem("".into());
            });
            let work = async move {
                let program = n.download().await;
                (n, program)
            };
            app.job(work, |app, (n, program)| {
                app.view(|e| e.set_busy(false));
                *app.new_version.borrow_mut() = Some(n);
                let installed = program.and_then(|p| {
                    let me = std::env::current_exe();
                    me.and_then(|me| put_program(&me, &p))
                        .map_err(|e| bitoxide_core::CoreError::Other(e.into()))
                });
                match installed {
                    Ok(()) => {
                        app.start_over.set(true);
                        let _ = slint::quit_event_loop();
                    }
                    Err(e) => app.problem(&e),
                }
            });
        });
    }
}
