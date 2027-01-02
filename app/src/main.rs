//! Desktop program for Bitwarden accounts. Unofficial.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod accounts;
mod app;
mod browser;
mod dialogs;
mod edit;
mod form;
mod import_export;
mod install;
mod languages;
mod list_actions;
mod login;
mod organizations;
mod other_apps;
mod quick_unlock;
mod replacement;
mod settings;
mod sharing;
mod system;
#[cfg(test)]
mod tests;
mod texts;
mod vault;

use std::path::PathBuf;

use anyhow::Context;
use slint::ComponentHandle;

slint::include_modules!();

fn main() -> anyhow::Result<()> {
    let mut hidden_start = false;
    let mut folder = None;
    // This is how browsers start it: with the caller or, in Firefox, with the file we gave it.
    let mut from_browser = false;
    let mut link = None;
    #[cfg(windows)]
    let (mut after_other, mut remove) = (false, false);
    #[cfg(all(target_os = "linux", not(test)))]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == system::CHOOSE)
    {
        return Ok(system::choose_separately(std::env::args_os().skip(2))?);
    }
    #[cfg(unix)]
    if let Err(e) = bitoxide_core::harden_process() {
        eprintln!("cannot protect the program's memory: {e}");
    }
    let mut arguments = std::env::args_os().skip(1);
    while let Some(a) = arguments.next() {
        #[cfg(windows)]
        match &a {
            a if a == install::AFTER_OTHER => after_other = true,
            a if a == install::REMOVE => remove = true,
            _ => {}
        }
        if a == system::HIDDEN {
            hidden_start = true;
        } else if a == "--data" {
            // For the tests.
            folder = Some(arguments.next().context("the folder is missing")?.into());
        } else if let Some(a) = a.to_str() {
            if a.starts_with("chrome-extension://") || a.ends_with(".json") {
                from_browser = true;
            } else if a.starts_with("bitwarden://") {
                link = Some(a.to_owned());
            }
        }
    }
    let folder: PathBuf = folder.map_or_else(data_folder, Ok)?;
    if from_browser {
        // The extension tries again every so often: if the program is not open, nothing happens.
        let runtime = bitoxide_core::runtime()?;
        let r = runtime.block_on(bitoxide_core::act_as_bridge(&bitoxide_core::channel_name(
            &folder,
        )));
        // A thread stays reading from the browser: nobody waits for it.
        std::process::exit(r.is_err().into());
    }
    #[cfg(windows)]
    if remove || install::is_installer() {
        // There are no settings to read yet: in the system's language.
        texts::set_language(0);
        return if remove {
            install::uninstall(&folder)
        } else {
            install::install(&folder)
        };
    }
    std::fs::create_dir_all(&folder).context("cannot create the data folder")?;
    #[cfg(windows)]
    if after_other {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while system::is_open(&folder) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    if system::wake_other_copy(&folder) {
        if let Some(link) = link {
            let channel = bitoxide_core::channel_name(&folder);
            bitoxide_core::runtime()?.block_on(bitoxide_core::send_link_to_app(&channel, &link))?;
        }
        return Ok(());
    }
    #[cfg(windows)]
    install::clean_up();
    #[cfg(windows)]
    system::watch_system(&folder);
    let runtime = bitoxide_core::runtime().context("cannot start the async runtime")?;
    let window = AppWindow::new()?;
    // This is how the desktop matches the window with its icon.
    #[cfg(target_os = "linux")]
    slint::set_xdg_app_id(system::NAME)?;
    #[cfg(unix)]
    system::track_input(&window);
    // On Mac the window has to exist already.
    #[cfg(unix)]
    system::watch_system(&folder);
    let app = app::App::new(&window, runtime.handle().clone(), folder, false);
    app.place_window();
    app.start_tray(Tray::new()?);
    app.start_with();
    // Without the tray icon there would be no way to open it.
    if !(hidden_start && app.settings.borrow().run_in_background) {
        window.show()?;
    }
    let r = slint::run_event_loop_until_quit();
    app.on_exit(&runtime);
    runtime.shutdown_timeout(std::time::Duration::from_secs(2));
    #[cfg(windows)]
    if app.start_over.get() {
        install::open_new_one(&app.folder)?;
    }
    Ok(r?)
}

/// The user's folder, different from the official one.
fn data_folder() -> anyhow::Result<PathBuf> {
    if let Some(data) = install::data_next_to_program() {
        return Ok(data);
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA");
        Ok(PathBuf::from(base.context("there is nowhere to store the data")?).join("Bitoxide"))
    }
    #[cfg(target_os = "macos")]
    return Ok(system::home()?.join("Library/Application Support/Bitoxide"));
    #[cfg(target_os = "linux")]
    {
        let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from);
        let data = data.filter(|d| d.is_absolute());
        Ok(match data {
            Some(d) => d,
            None => system::home()?.join(".local/share"),
        }
        .join("Bitoxide"))
    }
}
