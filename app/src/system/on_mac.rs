//! What is specific to Mac.

use std::{
    io,
    path::{Path, PathBuf},
    ptr::NonNull,
    time::Duration,
};

use block2::RcBlock;
use objc2::{AnyThread, define_class, msg_send, rc::Retained, sel};
use objc2_app_kit::{
    NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceWillSleepNotification,
};
use objc2_foundation::{
    NSAppleEventDescriptor, NSAppleEventManager, NSDistributedNotificationCenter, NSLocale,
    NSNotification, NSNotificationCenter, NSObject, NSString, ns_string,
};

use super::{HIDDEN, SystemEvent, home};
use crate::app::App;

/// What the system calls the program. The one in `packaging/macos/Info.plist`.
pub const NAME: &str = "io.github.crazyro6.bitoxide";

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGEventSourceSecondsSinceLastEventType(state: i32, what: u32) -> f64;
}

/// Time without anyone touching the computer.
pub fn system_idle() -> Duration {
    // SAFETY: it only receives numbers: the state of the devices (1) and any event on them.
    let s = unsafe { CGEventSourceSecondsSinceLastEventType(1, u32::MAX) };
    Duration::try_from_secs_f64(s).unwrap_or_default()
}

/// Called from the interface thread, and the notifications arrive on that same thread.
pub fn watch_system(_: &Path) {
    let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
    let distributed = NSDistributedNotificationCenter::defaultCenter();
    // SAFETY: they are fixed system names.
    let (will_sleep, wakes) = unsafe {
        (
            NSWorkspaceWillSleepNotification,
            NSWorkspaceDidWakeNotification,
        )
    };
    observe(&workspace, will_sleep, SystemEvent::Suspended);
    // It is repeated on resume, in case there was no time when suspending.
    observe(&workspace, wakes, SystemEvent::Suspended);
    let screen_locked = ns_string!("com.apple.screenIsLocked");
    observe(&distributed, screen_locked, SystemEvent::ScreenLocked);
    receive_links();
    // Again with the program already running: on start, the system installs its own handlers over
    // ours.
    let _ = slint::invoke_from_event_loop(receive_links);
}

fn observe(center: &NSNotificationCenter, name: &NSString, what: SystemEvent) {
    let f =
        RcBlock::new(move |_: NonNull<NSNotification>| App::current(|a| a.on_system_event(what)));
    // SAFETY: what it does never leaves this thread, which is the one notified.
    let observer =
        unsafe { center.addObserverForName_object_queue_usingBlock(Some(name), None, None, &f) };
    // It lasts as long as the program.
    std::mem::forget(observer);
}

const fn letters(t: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*t)
}

define_class!(
    // SAFETY: `NSObject` asks nothing of its subclasses, and there is no `Drop`.
    #[unsafe(super(NSObject))]
    #[name = "BitoxideLinkHandler"]
    struct LinkHandler;

    impl LinkHandler {
        /// A `bitwarden://` link was opened.
        #[unsafe(method(link:replies:))]
        fn link(&self, what: &NSAppleEventDescriptor, _: &NSAppleEventDescriptor) {
            let link = what.paramDescriptorForKeyword(letters(b"----"));
            if let Some(e) = link.and_then(|e| e.stringValue()) {
                App::current(|a| a.link_arrived(&e.to_string()));
            }
        }

        /// Its icon was clicked with the program already open.
        #[unsafe(method(open:replies:))]
        fn open(&self, _: &NSAppleEventDescriptor, _: &NSAppleEventDescriptor) {
            App::current(|a| a.bring());
        }
    }
);

fn receive_links() {
    let link_handler = LinkHandler::alloc().set_ivars(());
    // SAFETY: it is `NSObject`'s `init`.
    let link_handler: Retained<LinkHandler> = unsafe { msg_send![super(link_handler), init] };
    let manager = NSAppleEventManager::sharedAppleEventManager();
    // SAFETY: both methods exist and receive what the system gives.
    unsafe {
        manager.setEventHandler_andSelector_forEventClass_andEventID(
            &link_handler,
            sel!(link:replies:),
            letters(b"GURL"),
            letters(b"GURL"),
        );
        manager.setEventHandler_andSelector_forEventClass_andEventID(
            &link_handler,
            sel!(open:replies:),
            letters(b"aevt"),
            letters(b"rapp"),
        );
    }
    // The manager does not keep it. It lasts as long as the program.
    std::mem::forget(link_handler);
}

pub fn choose_file(_: isize, what: &super::Choose) -> Option<PathBuf> {
    super::on_unix::choose_here(what)
}

pub fn startup_file() -> io::Result<PathBuf> {
    Ok(home()?.join(format!("Library/LaunchAgents/{NAME}.plist")))
}

pub fn startup_entry(program: &str) -> String {
    let program = program.replace('&', "&amp;").replace('<', "&lt;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{NAME}</string>
<key>ProgramArguments</key><array><string>{program}</string><string>{HIDDEN}</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
"#
    )
}

/// The first of the chosen languages, like `es-ES`.
pub fn language() -> String {
    let all = NSLocale::preferredLanguages();
    all.firstObject()
        .map_or_else(String::new, |l| l.to_string())
}

/// Opens a page in the browser. `web` has already been through `web_address`.
pub fn open_website(web: &str) {
    debug_assert!(web.starts_with("https://") || web.starts_with("http://"));
    match std::process::Command::new("/usr/bin/open").arg(web).spawn() {
        // It must not linger in the process list.
        Ok(mut p) => drop(std::thread::spawn(move || p.wait())),
        Err(e) => eprintln!("cannot open the browser: {e}"),
    }
}
