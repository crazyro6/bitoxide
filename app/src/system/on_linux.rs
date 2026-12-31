//! What is specific to Linux: almost everything is asked of the desktop over D-Bus.

use std::{
    ffi::OsString,
    io,
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use futures_util::StreamExt;
use zbus::{Connection, MatchRule, MessageStream, message::Type, zvariant::OwnedFd};

use super::{Choose, HIDDEN, SystemEvent, home, in_app};

/// What the desktop calls the program.
pub const NAME: &str = "io.github.crazyro6.bitoxide";
const SESSIONS: &str = "org.freedesktop.login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const PATH: &str = "/org/freedesktop/login1";

/// Milliseconds without anyone touching the computer.
static IDLE: AtomicU64 = AtomicU64::new(0);

pub fn system_idle() -> Duration {
    Duration::from_millis(IDLE.load(Ordering::Relaxed))
}

/// On a thread that waits for what the desktop says.
pub fn watch_system(_: &Path) {
    std::thread::spawn(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let Ok(runtime) = runtime else { return };
        runtime.block_on(async {
            // If one of the two is missing, the other still works.
            let (a, b) = tokio::join!(watch_screen(), watch_sleep());
            for e in [a.err(), b.err()].into_iter().flatten() {
                eprintln!("cannot watch the system: {e}");
            }
        });
    });
}

/// The screen lock and the time without touching anything.
async fn watch_screen() -> zbus::Result<()> {
    let bus = Connection::session().await?;
    // GNOME, KDE and the rest say it the same way, each under its own name.
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .member("ActiveChanged")?
        .build();
    let mut notifications = MessageStream::for_match_rule(rule, &bus, None).await?;
    let mut each = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            m = notifications.next() => {
                let Some(m) = m else { return Ok(()) };
                let m = m?;
                let is_screensaver =
                    m.header().interface().is_some_and(|i| i.ends_with(".ScreenSaver"));
                if is_screensaver && m.body().deserialize::<bool>().unwrap_or(false) {
                    // It may take up to a second, and there is nothing else to do here.
                    in_app(|app| app.on_system_event(SystemEvent::ScreenLocked));
                }
            }
            _ = each.tick() => IDLE.store(without_anyone(&bus).await.unwrap_or(0), Ordering::Relaxed),
        }
    }
}

/// Milliseconds since someone touched the computer. `None` if this desktop does not say.
// shortcut: GNOME, KDE and anything on X11; other Wayland desktops, with `ext-idle-notify`, if
// someone asks.
async fn without_anyone(bus: &Connection) -> Option<u64> {
    let r = bus
        .call_method(
            Some("org.gnome.Mutter.IdleMonitor"),
            "/org/gnome/Mutter/IdleMonitor/Core",
            Some("org.gnome.Mutter.IdleMonitor"),
            "GetIdletime",
            &(),
        )
        .await;
    if let Ok(r) = r {
        return r.body().deserialize().ok();
    }
    if std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return on_x11().ok();
    }
    let r = bus
        .call_method(
            Some("org.freedesktop.ScreenSaver"),
            "/org/freedesktop/ScreenSaver",
            Some("org.freedesktop.ScreenSaver"),
            "GetSessionIdleTime",
            &(),
        )
        .await;
    // KDE gives it in milliseconds.
    r.ok()?.body().deserialize::<u32>().ok().map(u64::from)
}

fn on_x11() -> Result<u64, Box<dyn std::error::Error>> {
    use x11rb::{connection::Connection, protocol::screensaver::ConnectionExt};
    let (x, screen) = x11rb::connect(None)?;
    let root = x.setup().roots.get(screen).ok_or("no display")?.root;
    Ok(x.screensaver_query_info(root)?
        .reply()?
        .ms_since_user_input
        .into())
}

/// When suspending, asks for a moment to lock first.
async fn watch_sleep() -> zbus::Result<()> {
    let bus = Connection::system().await?;
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(SESSIONS)?
        .interface(MANAGER)?
        .member("PrepareForSleep")?
        .build();
    let mut notifications = MessageStream::for_match_rule(rule, &bus, None).await?;
    let mut _wait = wait_for_us(&bus).await;
    while let Some(m) = notifications.next().await {
        let goes_to_sleep: bool = m?.body().deserialize()?;
        // It is repeated on resume, in case there was no time.
        in_app(|app| app.on_system_event(SystemEvent::Suspended));
        _wait = if goes_to_sleep {
            None
        } else {
            wait_for_us(&bus).await
        };
    }
    Ok(())
}

/// While it lives, the computer waits a little before suspending.
async fn wait_for_us(bus: &Connection) -> Option<OwnedFd> {
    let data = ("sleep", "Bitoxide", "Lock the vault", "delay");
    let r = bus
        .call_method(Some(SESSIONS), PATH, Some(MANAGER), "Inhibit", &data)
        .await;
    r.ok()?.body().deserialize().ok()
}

/// How this program is started so that it only shows the file chooser.
pub const CHOOSE: &str = "--choose";

/// The desktop does not show it to a program that closes its memory to others, like this one:
/// another copy, with nothing to hide, asks for it and prints what was chosen.
pub fn choose_file(_: isize, what: &Choose) -> Option<PathBuf> {
    let mut command = std::process::Command::new(std::env::current_exe().ok()?);
    command.arg(CHOOSE);
    match what {
        Choose::Open => command.arg("open"),
        Choose::Any => command.arg("any"),
        Choose::Save { name, extension } => command.args(["save", name, extension]),
    };
    let r = command
        .stderr(std::process::Stdio::inherit())
        .output()
        .inspect_err(|e| eprintln!("cannot choose a file: {e}"))
        .ok()?;
    let path = PathBuf::from(OsString::from_vec(r.stdout));
    (r.status.success() && path.is_absolute()).then_some(path)
}

/// What that other copy does.
#[cfg(not(test))]
pub fn choose_separately(mut data: impl Iterator<Item = OsString>) -> io::Result<()> {
    let mut datum = || {
        data.next()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    };
    let what = match datum().as_str() {
        "open" => Choose::Open,
        "save" => Choose::Save {
            name: datum(),
            extension: datum(),
        },
        _ => Choose::Any,
    };
    let path = super::on_unix::choose_here(&what).unwrap_or_default();
    io::Write::write_all(&mut io::stdout(), &path.into_os_string().into_vec())
}

pub fn startup_file() -> io::Result<PathBuf> {
    Ok(home()?.join(format!(".config/autostart/{NAME}.desktop")))
}

pub fn startup_entry(program: &str) -> String {
    let command = for_desktop(program);
    format!(
        "[Desktop Entry]\nType=Application\nName=Bitoxide\nExec={command} {HIDDEN}\nIcon={NAME}\n"
    )
}

/// A path inside `Exec`, with its quotes.
pub fn for_desktop(path: &str) -> String {
    let mut r = String::from("\"");
    for c in path.chars() {
        match c {
            '"' | '`' | '$' => r.extend(['\\', '\\', c]),
            '\\' => r.push_str(r"\\\\"),
            '%' => r.push_str("%%"),
            c => r.push(c),
        }
    }
    r + "\""
}

/// The desktop's language, like `es-ES`.
pub fn language() -> String {
    let l = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find(|v| !v.is_empty())
        .unwrap_or_default();
    let l = l.split(['.', '@']).next().unwrap_or_default();
    l.replace('_', "-")
}

/// Opens a page in the browser. `web` has already been through `web_address`.
pub fn open_website(web: &str) {
    debug_assert!(web.starts_with("https://") || web.starts_with("http://"));
    match std::process::Command::new("xdg-open").arg(web).spawn() {
        // It must not linger in the process list.
        Ok(mut p) => drop(std::thread::spawn(move || p.wait())),
        Err(e) => eprintln!("cannot open the browser: {e}"),
    }
}

#[cfg(test)]
#[test]
fn odd_paths_do_not_break_the_command() {
    assert_eq!(for_desktop("/opt/a b/x"), "\"/opt/a b/x\"");
    assert_eq!(for_desktop("/a%u"), "\"/a%%u\"");
    assert_eq!(for_desktop("/a\"$"), r#""/a\\"\\$""#);
    assert!(startup_entry("/x").contains("\nExec=\"/x\" --background\n"));
}
