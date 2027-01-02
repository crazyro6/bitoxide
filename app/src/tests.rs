//! The whole app without opening any window: it is driven the way a person would (clicking, typing)
//! and drawn to a file. Against the test server on this computer, with made-up accounts.
//!
//! Slint only supports one loop per process: each test goes in its own, see `tests/README.md`.

use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    rc::Rc,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use i_slint_backend_testing::ElementHandle;
use slint::{
    ComponentHandle, Global, Model, PhysicalSize, Rgb8Pixel, SharedString,
    platform::{
        EventLoopProxy, Key, Platform, WindowAdapter, WindowEvent,
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
    },
};

use crate::{Actions, AppWindow, State, app::App, form, system};

const TALL: PhysicalSize = PhysicalSize {
    width: 1180,
    height: 2600,
};
const LOCAL: &str = "http://127.0.0.1:8087";

type Task = Box<dyn FnOnce() + Send>;

#[derive(Clone, Default)]
struct Mailbox(Arc<Mutex<Vec<Task>>>);

impl EventLoopProxy for Mailbox {
    fn quit_event_loop(&self) -> Result<(), slint::EventLoopError> {
        Ok(())
    }
    fn invoke_from_event_loop(&self, e: Task) -> Result<(), slint::EventLoopError> {
        self.0.lock().unwrap().push(e);
        Ok(())
    }
}

struct HeadlessPlatform {
    window: Rc<MinimalSoftwareWindow>,
    mailbox: Mailbox,
    startup: Instant,
}

impl Platform for HeadlessPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.window.clone())
    }
    fn new_event_loop_proxy(&self) -> Option<Box<dyn EventLoopProxy>> {
        Some(Box::new(self.mailbox.clone()))
    }
    fn duration_since_start(&self) -> Duration {
        self.startup.elapsed()
    }
}

struct TestDesk {
    v: AppWindow,
    app: Rc<App>,
    runtime: tokio::runtime::Runtime,
    canvas: Rc<MinimalSoftwareWindow>,
    mailbox: Mailbox,
    folder: PathBuf,
    snapshots: RefCell<u32>,
    name: &'static str,
}

impl Drop for TestDesk {
    fn drop(&mut self) {
        // Each test creates its folder inside the temporary one: it only holds our things.
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

impl TestDesk {
    fn new(name: &'static str) -> Self {
        let canvas = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        let mailbox = Mailbox::default();
        slint::platform::set_platform(Box::new(HeadlessPlatform {
            window: canvas.clone(),
            mailbox: mailbox.clone(),
            startup: Instant::now(),
        }))
        .unwrap();
        let folder = std::env::temp_dir().join(format!("app-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("settings.json"), r#"{"language":2,"theme":1}"#).unwrap();
        let runtime = bitoxide_core::runtime().unwrap();
        let v = AppWindow::new().unwrap();
        let app = App::new(&v, runtime.handle().clone(), folder.clone(), true);
        // Very tall, so that every field of a form is in view.
        canvas.set_size(TALL);
        v.show().unwrap();
        canvas.dispatch_event(WindowEvent::WindowActiveChanged(true));
        app.start_with();
        Self {
            v,
            app,
            runtime,
            canvas,
            mailbox,
            folder,
            snapshots: RefCell::new(0),
            name,
        }
    }

    fn step(&self) {
        slint::platform::update_timers_and_animations();
        let tasks = std::mem::take(&mut *self.mailbox.0.lock().unwrap());
        for e in tasks {
            e();
        }
        std::thread::sleep(Duration::from_millis(3));
    }

    fn idle(&self, ms: u64) {
        let deadline = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < deadline {
            self.step();
        }
    }

    #[track_caller]
    fn wait_for(&self, what: &str, yes: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !yes(self) {
            if Instant::now() > deadline {
                self.snapshot("failure");
                let e = State::get(&self.v);
                let (p, d, m) = (e.get_screen(), e.get_dialog(), e.get_problem());
                panic!("timed out waiting for: {what}. Screen {p}, dialog «{d}», problem «{m}»");
            }
            self.step();
        }
    }

    fn e(&self) -> State<'_> {
        State::get(&self.v)
    }

    /// Draws the window to a file, to look at it.
    fn snapshot(&self, name: &str) {
        self.snapshot_of(name, PhysicalSize::new(1180, 760));
    }

    fn snapshot_of(&self, name: &str, size: PhysicalSize) {
        let Some(dir) = std::env::var_os("SCREENSHOTS") else {
            return;
        };
        self.canvas.set_size(size);
        self.idle(250);
        let t = self.canvas.size();
        let (width, height) = (t.width as usize, t.height as usize);
        let mut pixels = vec![Rgb8Pixel::default(); width * height];
        self.canvas.request_redraw();
        self.canvas.draw_if_needed(|r| {
            r.render(&mut pixels, width);
        });
        let mut n = self.snapshots.borrow_mut();
        *n += 1;
        let mut ppm = format!("P6 {width} {height} 255\n").into_bytes();
        ppm.extend(pixels.iter().flat_map(|p| [p.r, p.g, p.b]));
        let file = format!("{}-{:02}-{name}.ppm", self.name, *n);
        std::fs::write(Path::new(&dir).join(file), ppm).unwrap();
        self.canvas.set_size(TALL);
        self.idle(30);
    }

    #[track_caller]
    fn control(&self, name: &str) -> ElementHandle {
        let all: Vec<_> = ElementHandle::find_by_accessible_label(&self.v, name).collect();
        let usable = |h: &&ElementHandle| {
            h.accessible_role()
                .is_some_and(|r| r != i_slint_backend_testing::AccessibleRole::Text)
                && h.size().height > 0.
        };
        match all.iter().find(usable) {
            Some(h) => h.clone(),
            None => {
                self.snapshot("missing");
                panic!("«{name}» is not there ({} with that name)", all.len())
            }
        }
    }

    fn any(&self, name: &str) -> bool {
        ElementHandle::find_by_accessible_label(&self.v, name)
            .next()
            .is_some()
    }

    #[track_caller]
    fn press(&self, name: &str) {
        self.control(name).invoke_accessible_default_action();
        self.idle(30);
    }

    #[track_caller]
    fn write(&self, name: &str, text: &str) {
        self.control(name).set_accessible_value(text);
        self.idle(15);
        assert_eq!(
            self.control(name).accessible_value().unwrap_or_default(),
            text
        );
    }

    fn key_press(&self, t: impl Into<SharedString>) {
        let text = t.into();
        self.v
            .window()
            .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        self.v
            .window()
            .dispatch_event(WindowEvent::KeyReleased { text });
        self.idle(30);
    }

    fn hotkey(&self, key_press: &str) {
        let w = self.v.window();
        let control: SharedString = Key::Control.into();
        w.dispatch_event(WindowEvent::KeyPressed {
            text: control.clone(),
        });
        self.key_press(key_press);
        w.dispatch_event(WindowEvent::KeyReleased { text: control });
        self.idle(30);
    }

    fn account(&self) -> (String, String) {
        let sign_up = self
            .runtime
            .spawn(bitoxide_core::test_accounts::made_up_account(LOCAL));
        self.runtime.block_on(sign_up).unwrap()
    }

    /// Logs in with a freshly created account.
    fn inside(&self) -> (String, String) {
        let (email, password) = self.account();
        self.wait_for("login screen", |m| m.e().get_screen() == "login");
        self.e().set_server_choice(2);
        self.e().set_log_in_with(0);
        self.idle(50);
        self.write("Server URL", LOCAL);
        self.write("Email address", &email);
        self.write("Master password", &password);
        self.snapshot("login");
        self.press("Log in");
        self.wait_for("the vault", |m| m.e().get_screen() == "vault");
        (email, password)
    }

    fn notice(&self, text: &str) {
        self.wait_for(text, |m| m.e().get_notice() == text);
    }

    fn copied(&self) -> String {
        self.app.clipboard.borrow_mut().read().unwrap().to_string()
    }

    fn names(&self) -> Vec<String> {
        self.e().get_rows().iter().map(|f| f.name.into()).collect()
    }

    /// The value shown in the detail view.
    fn datum(&self, label: &str) -> Option<(String, String)> {
        let sections = self.e().get_sections();
        let data = sections
            .iter()
            .flat_map(|s| s.data.iter().collect::<Vec<_>>());
        data.into_iter()
            .find(|d| d.label == label)
            .map(|d| (d.value.into(), d.key.into()))
    }

    fn remove_notices(&self) {
        self.e().set_notice("".into());
    }
}

/// A ZIP without compression, written by hand: the app has nothing to make one.
fn stored_zip(files: &[(&str, &str)]) -> Vec<u8> {
    let crc = |data: &[u8]| {
        let mut c = !0u32;
        for b in data {
            c ^= u32::from(*b);
            for _ in 0..8 {
                c = (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg());
            }
        }
        !c
    };
    let (mut all, mut index) = (Vec::new(), Vec::new());
    for (name, data) in files {
        let place = all.len() as u32;
        let mut common = vec![20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0];
        common.extend(crc(data.as_bytes()).to_le_bytes());
        common.extend((data.len() as u32).to_le_bytes());
        common.extend((data.len() as u32).to_le_bytes());
        common.extend((name.len() as u16).to_le_bytes());
        common.extend([0, 0]);
        all.extend(b"PK\x03\x04");
        all.extend(&common);
        all.extend(name.as_bytes());
        all.extend(data.as_bytes());
        index.extend(b"PK\x01\x02\x14\0");
        index.extend(&common);
        index.extend([0; 10]);
        index.extend(place.to_le_bytes());
        index.extend(name.as_bytes());
    }
    let place = all.len() as u32;
    all.extend(&index);
    all.extend(b"PK\x05\x06\0\0\0\0");
    let count = (files.len() as u16).to_le_bytes();
    all.extend([count, count].concat());
    all.extend((index.len() as u32).to_le_bytes());
    all.extend(place.to_le_bytes());
    all.extend([0, 0]);
    all
}

/// What the final dialog says.
fn outcome(m: &TestDesk) -> String {
    let l: Vec<String> = m.e().get_outcome().iter().map(Into::into).collect();
    l.join("\n")
}

/// Importing from a browser, an encrypted export, opening it again, and everything that can go
/// wrong.
#[test]
#[ignore = "needs the test server"]
fn import_export() {
    let m = TestDesk::new("import-export");
    let (_, password) = m.inside();
    m.wait_for("list loaded", |m| m.e().get_synced() != "");
    let a = Actions::get(&m.v);
    let file = |name: &str, text: &str| -> PathBuf {
        let path = m.folder.join(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    let choose = |path: &Path| {
        *m.app.test_file.borrow_mut() = Some(path.to_owned());
        m.press("Choose file");
        m.wait_for("read-data", |m| !m.e().get_busy());
    };
    a.invoke_folder_save("Home".into());
    m.wait_for("folder", |m| m.e().get_folder_list().iter().count() == 1);
    m.remove_notices();

    // A file that is no use, a broken one, and closing the file chooser. Nothing changes.
    a.invoke_import_open();
    m.idle(50);
    m.snapshot("import");
    m.press("Choose file");
    m.wait_for("cancelled", |m| !m.e().get_busy());
    assert_eq!(
        (m.e().get_problem(), m.e().get_import_step()),
        ("".into(), 0)
    );
    choose(&file("photos.csv", "a,b\n1,2\n"));
    assert!(m.e().get_problem().starts_with("This file is not from"));
    choose(&file(
        "broken.csv",
        "name,url,username,password\nx,y,z,\"unclosed\n",
    ));
    assert!(
        m.e().get_problem().contains("line 2"),
        "{}",
        m.e().get_problem()
    );

    // From Chrome, with a line that does not add up, into a folder.
    let chrome = "name,url,username,password,note\n\
        One,https://one.test/,ann,\"c,1\",\n\
        Two,https://two.test/,eve,c2,note\n\
        Three,https://three.test/,x,y,z,extra\n";
    choose(&file("Chrome Passwords.csv", chrome));
    assert_eq!((m.e().get_import_step(), m.e().get_import_count()), (2, 2));
    assert!(m.any("Chrome or similar · Items: 2 · Folders: 0"));
    assert!(m.any("line 4 has more values than columns"));
    m.snapshot("import-summary");
    m.e().set_import_destination(1);
    m.press("Import");
    m.wait_for("imported", |m| m.e().get_dialog() == "outcome");
    assert!(m.e().get_result_ok());
    let r = outcome(&m);
    assert!(
        r.contains("imported: 2") && r.contains("could not be read: 1"),
        "{r}"
    );
    assert!(r.contains("Don't forget to delete") && r.contains("Chrome Passwords.csv"));
    m.snapshot("imported");
    m.press("OK");
    m.wait_for("in the list", |m| m.names() == ["One", "Two"]);
    assert!(m.e().get_rows().iter().all(|f| f.folder == "Home"));

    // Encrypted export. First, what does not let it go ahead.
    let backup = m.folder.join("backup.json");
    let export_vault = |one: &str, other: &str| {
        a.invoke_export_open();
        m.idle(50);
        m.write("File password", one);
        m.write("Confirm file password", other);
        m.press("Export");
    };
    export_vault("", "");
    assert_eq!(m.e().get_problem(), "The file password is required.");
    m.snapshot("export-vault");
    export_vault("ñ1", "ñ2");
    assert!(m.e().get_problem().contains("do not match"));
    export_vault("ñ1", "ñ1");
    assert_eq!(m.e().get_dialog(), "password");
    m.write("Master password", "is not this one");
    m.press("OK");
    m.wait_for("does not happen", |m| m.e().get_problem() != "");
    assert_eq!(m.e().get_dialog(), "password");
    assert!(!backup.exists());
    // Without choosing a place nothing is written.
    m.write("Master password", &password);
    m.press("OK");
    m.wait_for("cancelled", |m| m.e().get_dialog() == "");
    assert!(!m.e().get_busy());
    export_vault("ñ1", "ñ1");
    *m.app.test_file.borrow_mut() = Some(backup.clone());
    m.write("Master password", &password);
    m.press("OK");
    m.wait_for("exported", |m| m.e().get_dialog() == "outcome");
    let r = outcome(&m);
    assert!(m.e().get_result_ok(), "{r}");
    assert!(
        r.contains("Items: 2 · Folders: 1") && r.contains("backup.json"),
        "{r}"
    );
    m.snapshot("exported");
    m.press("OK");
    let text = std::fs::read_to_string(&backup).unwrap();
    assert!(text.contains("passwordProtected") && !text.contains("one.test"));

    // A 1Password file, with one attached: everything is announced first, and it goes in.
    let doc = r#"{"accounts":[{"vaults":[{"items":[{"categoryUuid":"006",
        "overview":{"title":"Invoice"},
        "details":{"documentAttributes":{"fileName":"i.pdf","documentId":"aa"}}}]}]}]}"#;
    let onepux = file("export.1pux", "");
    std::fs::write(
        &onepux,
        stored_zip(&[("export.data", doc), ("files/aa__i.pdf", "pdf")]),
    )
    .unwrap();
    a.invoke_import_open();
    m.idle(50);
    choose(&onepux);
    assert_eq!((m.e().get_import_step(), m.e().get_import_count()), (2, 1));
    assert!(m.any("1Password · Items: 1 · Folders: 0") && m.any("•  Attachments: 1"));
    m.snapshot("import-1pux");
    m.press("Import");
    m.wait_for("imported", |m| m.e().get_dialog() == "outcome");
    let r = outcome(&m);
    assert!(
        m.e().get_result_ok() && r.contains("Attachments imported: 1"),
        "{r}"
    );
    m.press("OK");
    m.wait_for("with its file", |m| {
        m.e()
            .get_rows()
            .iter()
            .any(|f| f.name == "Invoice" && f.attachments)
    });
    let invoice = m
        .e()
        .get_rows()
        .iter()
        .find(|f| f.name == "Invoice")
        .unwrap()
        .id;
    a.invoke_view(invoice);
    m.wait_for("opened", |m| m.e().get_panel() == "view");
    a.invoke_move_to_trash();
    a.invoke_confirm();
    m.wait_for("as before", |m| m.names() == ["One", "Two"]);

    // It opens with its password. The folder is not repeated.
    a.invoke_import_open();
    m.idle(50);
    choose(&backup);
    assert_eq!(m.e().get_import_step(), 1);
    m.write("File password", "other");
    m.press("Continue");
    m.wait_for("wrong password", |m| m.e().get_problem() != "");
    m.snapshot("import-password");
    m.write("File password", "ñ1");
    m.press("Continue");
    m.wait_for("opened", |m| m.e().get_import_step() == 2);
    m.press("Import");
    m.wait_for("imported", |m| m.e().get_dialog() == "outcome");
    m.press("OK");
    m.wait_for("doubles", |m| m.names() == ["One", "One", "Two", "Two"]);
    assert_eq!(m.e().get_folder_list().iter().count(), 1);

    // Unencrypted, it warns and says what does not fit. An impossible place leaves nothing halfway.
    let id = m.e().get_rows().row_data(0).unwrap().id;
    a.invoke_view(id);
    m.wait_for("opened", |m| m.e().get_panel() == "view");
    a.invoke_move_to_trash();
    a.invoke_confirm();
    m.wait_for("to the trash", |m| m.names().len() == 3);
    for (path, ok) in [("does/not/exist/a.csv", false), ("plain.csv", true)] {
        a.invoke_export_open();
        m.e().set_export_format(2);
        m.idle(50);
        if ok {
            m.snapshot("export-csv");
        }
        m.press("Export");
        *m.app.test_file.borrow_mut() = Some(m.folder.join(path));
        m.write("Master password", &password);
        m.press("OK");
        m.wait_for("outcome", |m| m.e().get_dialog() == "outcome");
        assert_eq!(m.e().get_result_ok(), ok, "{}", outcome(&m));
        if ok {
            assert!(outcome(&m).contains("Items in the trash: 2"));
        }
        m.press("OK");
    }
    assert!(
        std::fs::read_to_string(m.folder.join("plain.csv"))
            .unwrap()
            .contains("\"c,1\"")
    );

    // After locking, nothing of the file is left in the app.
    a.invoke_import_open();
    m.idle(50);
    choose(&m.folder.join("plain.csv"));
    assert!(m.app.importing.borrow().is_some());
    a.invoke_lock();
    m.wait_for("locked", |m| m.e().get_screen() == "locked");
    assert!(m.app.importing.borrow().is_none());
    assert_eq!(m.e().get_import_summary().iter().count(), 0);
}

/// KeePass, the export with attachments, an alias, an SSH key with a password, Ctrl+C and the Tab
/// key.
#[test]
#[ignore = "needs the test server"]
fn import_alias_and_keyboard() {
    let m = TestDesk::new("keyboard");
    let (_, password) = m.inside();
    m.wait_for("list loaded", |m| m.e().get_synced() != "");
    let a = Actions::get(&m.v);

    // The file is made by `keepass_alias_and_export_with_attachments`, in the core.
    let kdbx = m.folder.join("passwords.kdbx");
    std::fs::write(&kdbx, include_bytes!("../tests/sample.kdbx")).unwrap();
    a.invoke_import_open();
    m.idle(50);
    *m.app.test_file.borrow_mut() = Some(kdbx);
    m.press("Choose file");
    m.wait_for("asks for the password", |m| m.e().get_import_step() == 1);
    m.write("File password", "other");
    m.press("Continue");
    m.wait_for("wrong password", |m| m.e().get_problem() != "");
    m.write("File password", "opens");
    m.press("Continue");
    m.wait_for("imported", |m| m.e().get_dialog() == "outcome");
    assert!(m.e().get_result_ok(), "{}", outcome(&m));
    m.press("OK");
    m.wait_for("in the list", |m| m.names() == ["Company"]);

    a.invoke_export_open();
    m.e().set_export_format(3);
    m.idle(50);
    m.snapshot("export-zip");
    m.press("Export");
    let zip = m.folder.join("all.zip");
    *m.app.test_file.borrow_mut() = Some(zip.clone());
    m.write("Master password", &password);
    m.press("OK");
    m.wait_for("exported", |m| m.e().get_dialog() == "outcome");
    assert!(m.e().get_result_ok(), "{}", outcome(&m));
    assert!(std::fs::read(&zip).unwrap().starts_with(b"PK"));
    m.press("OK");

    // The alias is not requested without a key, nor from an unencrypted address.
    a.invoke_open_generator("".into(), "".into());
    m.wait_for("generator", |m| m.e().get_generated() != "");
    m.e().set_generate_what(2);
    m.e().set_username_type(3);
    m.idle(50);
    m.press("Create an alias");
    assert_eq!(
        m.e().get_problem(),
        "Enter the API key of the service.",
        "{}",
        m.e().get_dialog()
    );
    m.e().set_alias_service(5);
    m.e().set_alias_key("x".into());
    m.e().set_alias_address("http://127.0.0.1:1".into());
    m.idle(50);
    m.snapshot("alias");
    m.press("Create an alias");
    assert!(m.e().get_problem().contains("https://"));
    a.invoke_cancel();
    m.idle(50);

    // What is copied with Ctrl+C clears itself, just like with the button.
    m.app.clipboard_timer.stop();
    m.hotkey("c");
    m.app.clipboard.borrow_mut().copy("by hand").unwrap();
    m.idle(150);
    assert!(m.app.clipboard_timer.running());

    // The Tab key does not leave the dialog: Escape always closes it.
    for back in [false, true] {
        for times in 1..12 {
            m.e().set_dialog("about".into());
            m.idle(40);
            for _ in 0..times {
                m.key_press(if back { Key::Backtab } else { Key::Tab });
            }
            m.key_press(Key::Escape);
            assert_eq!(m.e().get_dialog(), "", "{times} {back}");
        }
    }

    // An SSH key with a password.
    let path = m.folder.join("password");
    let mut o = std::process::Command::new(openssh("ssh-keygen"));
    o.args(["-q", "-t", "ed25519", "-N", "opens", "-f"])
        .arg(&path);
    assert!(o.status().unwrap().success());
    let text = std::fs::read_to_string(&path).unwrap();
    a.invoke_new(5);
    m.wait_for("form", |m| m.e().get_panel() == "edit");
    m.app.clipboard.borrow_mut().copy(&text).unwrap();
    m.press("Paste a key");
    m.wait_for("asks for the password", |m| {
        m.e().get_dialog() == "key-password"
    });
    m.snapshot("key-password");
    let password_text = crate::texts::t("enterSshKeyPassword");
    m.write(&password_text, "other");
    m.press("OK");
    m.wait_for("bad", |m| m.e().get_problem() != "");
    m.write(&password_text, "opens");
    m.press("OK");
    m.wait_for("set", |m| m.e().get_dialog() == "");
    m.write("Name", "With password");
    m.press("Save");
    m.wait_for("saved", |m| m.names().contains(&"With password".to_owned()));
}

/// A normal day: log in, create, copy, edit, search, folders, trash, lock and exit.
#[test]
#[ignore = "needs the test server"]
fn a_whole_day() {
    let m = TestDesk::new("day");
    let (email, password) = m.inside();
    m.wait_for("list loaded", |m| m.e().get_synced() != "");
    m.snapshot("empty");

    // Create an item, with a generated password, one-time code, website, notes and fields.
    Actions::get(&m.v).invoke_new(1);
    m.wait_for("form", |m| m.e().get_panel() == "edit");
    m.press("Save");
    assert_eq!(m.e().get_problem(), "Name is required.");
    m.write("Name", "Home email");
    m.write("Username", "ñandú@example.test");
    m.press("Generate password");
    m.wait_for("generator", |m| m.e().get_generated() != "");
    m.snapshot("generator");
    let generated_one = m.e().get_generated().to_string();
    assert_eq!(generated_one.chars().count(), 14);
    m.press("Use this");
    m.write("Authenticator key", "JBSWY3DPEHPK3PXP");
    m.write("Website (URI) 1", "https://mail.example.test/login");
    m.write("Notes", "first line\nsecond line");
    m.e().get_form();
    let fields = m.e().get_form().row_count() as i32 - 1;
    Actions::get(&m.v).invoke_add(fields, 1);
    m.write("Field label", "Question");
    m.write("Hidden", "secret answer");
    m.snapshot("form");
    m.press("Save");
    m.notice("Item added");
    m.wait_for("in the list", |m| m.names() == ["Home email"]);
    m.snapshot("detail");

    // Hidden things are not on screen until someone asks.
    let (value, datum) = m.datum("Password").unwrap();
    assert_eq!(value, "");
    Actions::get(&m.v).invoke_reveal(datum.clone().into());
    assert_eq!(m.datum("Password").unwrap().0, generated_one);
    Actions::get(&m.v).invoke_reveal(datum.into());
    assert_eq!(m.datum("Password").unwrap().0, "");
    // Copy: user name, password and code.
    m.press("Copy Username");
    assert_eq!(m.copied(), "ñandú@example.test");
    m.press("Copy Password");
    assert_eq!(m.copied(), generated_one);
    m.press("Copy Verification code (TOTP)");
    let code = m.copied();
    assert_eq!(code.len(), 6);
    assert_eq!(m.e().get_code().replace(' ', ""), code);
    m.press("Open in browser");
    let websites = m.app.opened_websites.borrow().clone().unwrap();
    assert_eq!(websites, ["https://mail.example.test/login"]);
    // When clearing, only ours is erased.
    m.app.clipboard.borrow_mut().clear();
    assert_eq!(m.copied(), "");

    // Edit: opening and saving untouched saves nothing.
    m.remove_notices();
    m.press("Edit");
    m.press("Save");
    m.wait_for("detail", |m| m.e().get_panel() == "view");
    assert_eq!(m.e().get_notice(), "");
    // With a change, closing asks before losing it.
    m.idle(300);
    m.press("Edit");
    m.write("Password", "another ñ€");
    m.press("Close");
    m.wait_for("question", |m| m.e().get_dialog() == "question");
    m.snapshot("question");
    m.key_press(Key::Escape);
    assert_eq!(m.e().get_panel(), "edit");
    // Closing the window only hides it, with what was written. Exiting shows it and asks.
    m.v.window().dispatch_event(WindowEvent::CloseRequested);
    assert!(!m.v.window().is_visible());
    assert_eq!(
        (m.e().get_dialog(), m.e().get_panel()),
        ("".into(), "edit".into())
    );
    m.app.close();
    assert!(m.v.window().is_visible());
    assert_eq!(m.e().get_dialog(), "question");
    m.key_press(Key::Escape);
    // Without staying in the tray, closing the window is exiting.
    m.app.settings.borrow_mut().run_in_background = false;
    m.v.window().dispatch_event(WindowEvent::CloseRequested);
    assert_eq!(m.e().get_dialog(), "question");
    assert!(m.v.window().is_visible());
    m.key_press(Key::Escape);
    m.press("Save");
    m.notice("Item saved");
    m.wait_for("history", |m| m.e().get_old_password_count() >= 1);
    m.press("Copy Password");
    assert_eq!(m.copied(), "another ñ€");
    Actions::get(&m.v).invoke_view_old();
    let old: Vec<_> = m.e().get_generated_list().iter().map(|g| g.value).collect();
    assert!(old.iter().any(|a| *a == generated_one.as_str()), "{old:?}");
    m.snapshot("password-history");
    m.key_press(Key::Escape);
    assert_eq!(
        (m.e().get_dialog(), m.e().get_panel()),
        ("".into(), "view".into())
    );

    // Folders.
    Actions::get(&m.v).invoke_folder_new();
    m.idle(50);
    m.write("Name", "Home/Ñ");
    m.key_press(Key::Return);
    m.notice("Folder added");
    m.wait_for("folder in the list", |m| {
        m.e().get_folder_list().row_count() == 1
    });
    m.press("Edit");
    m.idle(100);
    let form = m.e().get_form();
    let data = form.row_data(0).unwrap().fields;
    let mut field = data.row_data(1).unwrap();
    assert_eq!(
        field.options.iter().collect::<Vec<_>>(),
        ["No folder", "Home/Ñ"]
    );
    field.selected = 1;
    data.set_row_data(1, field);
    let mut field = data.row_data(2).unwrap();
    field.ticked = true;
    data.set_row_data(2, field);
    m.remove_notices();
    m.press("Save");
    m.notice("Item saved");
    m.wait_for("in its folder", |m| {
        m.e()
            .get_rows()
            .row_data(0)
            .is_some_and(|f| f.folder == "Home/Ñ" && f.favorite)
    });
    m.press("My folders");
    m.snapshot("folders");
    let id = m.e().get_folder_list().row_data(0).unwrap().id;
    m.press("Edit folder Home/Ñ");
    m.write("Name", "Household");
    m.press("Save");
    m.notice("Folder saved");
    m.wait_for("renamed", |m| {
        m.e()
            .get_folder_list()
            .row_data(0)
            .is_some_and(|c| c.name == "Household")
    });
    Actions::get(&m.v).invoke_folder_view(id.clone());
    assert_eq!(m.names(), ["Home email"]);

    // A card protected with the master password.
    m.press("My vault");
    Actions::get(&m.v).invoke_new(2);
    m.write("Name", "Bank");
    m.write("Number", "4111111111111111");
    m.write("Security code", "123");
    m.press("Master password re-prompt");
    m.remove_notices();
    m.press("Save");
    m.notice("Item added");
    m.wait_for("two", |m| m.names() == ["Bank", "Home email"]);
    let ids: Vec<_> = m.e().get_rows().iter().map(|f| f.id).collect();
    Actions::get(&m.v).invoke_view(ids[1].clone());
    m.wait_for("the other one", |m| m.e().get_name() == "Home email");
    Actions::get(&m.v).invoke_view(ids[0].clone());
    m.wait_for("asks for the password", |m| {
        m.e().get_dialog() == "password"
    });
    assert_eq!(m.e().get_panel(), "");
    m.write("Master password", "is not this one");
    m.press("OK");
    m.wait_for("not valid", |m| {
        m.e().get_problem() == "Invalid master password."
    });
    m.snapshot("protected");
    m.write("Master password", &password);
    m.press("OK");
    m.wait_for("opens", |m| m.e().get_panel() == "view");
    assert_eq!(m.e().get_name(), "Bank");
    // Copying another protected one from the list also asks for it; the one already open does not.
    Actions::get(&m.v).invoke_copy_from(ids[0].clone(), "d.1".into());
    assert_eq!(m.copied(), "4111111111111111");

    // Search, without accents and by website; filter by type and favourites.
    m.write("Search vault", "NANDU");
    Actions::get(&m.v).invoke_filter_items();
    assert_eq!(m.names(), ["Home email"]);
    m.write("Search vault", "mail.example");
    Actions::get(&m.v).invoke_filter_items();
    assert_eq!(m.names(), ["Home email"]);
    m.write("Search vault", "zzz");
    Actions::get(&m.v).invoke_filter_items();
    assert!(m.names().is_empty());
    m.snapshot("no-results");
    m.write("Search vault", "");
    m.e().set_item_type(2);
    Actions::get(&m.v).invoke_filter_items();
    assert_eq!(m.names(), ["Bank"]);
    m.e().set_item_type(0);
    m.press("Favorites");
    assert_eq!(m.names(), ["Home email"]);
    m.press("Favorites");

    // Trash: send, restore, send and delete for good.
    m.press("Delete");
    m.wait_for("question", |m| m.e().get_dialog() == "question");
    m.remove_notices();
    Actions::get(&m.v).invoke_confirm();
    m.notice("Item sent to trash");
    m.wait_for("one", |m| m.names() == ["Home email"]);
    m.press("Trash");
    assert_eq!(m.names(), ["Bank"]);
    m.snapshot("trash");
    let id = m.e().get_rows().row_data(0).unwrap().id;
    let open = |m: &TestDesk| {
        Actions::get(&m.v).invoke_view(id.clone());
        m.wait_for("asks for the password", |m| {
            m.e().get_dialog() == "password"
        });
        m.write("Master password", &password);
        m.press("OK");
        m.wait_for("opens", |m| m.e().get_panel() == "view");
    };
    open(&m);
    m.press("Restore");
    m.notice("Item restored");
    m.wait_for("empty", |m| m.names().is_empty());
    m.press("My vault");
    assert_eq!(m.names(), ["Bank", "Home email"]);
    open(&m);
    m.press("Delete");
    Actions::get(&m.v).invoke_confirm();
    m.notice("Item sent to trash");
    m.wait_for("one", |m| m.names() == ["Home email"]);
    m.press("Trash");
    open(&m);
    m.press("Permanently delete");
    Actions::get(&m.v).invoke_confirm();
    m.notice("Item permanently deleted");
    m.wait_for("empty", |m| m.names().is_empty());

    // Lock: nothing is left in view. A wrong password does not open it; the right one does.
    m.press("Lock vault");
    m.wait_for("locked", |m| m.e().get_screen() == "locked");
    let e = m.e();
    assert_eq!(e.get_rows().row_count() + e.get_sections().row_count(), 0);
    assert_eq!(
        e.get_form().row_count() + e.get_generated_list().row_count(),
        0
    );
    assert_eq!((e.get_name(), e.get_code()), ("".into(), "".into()));
    m.wait_for("no passwords", |m| m.app.session().unwrap().locked());
    m.snapshot("locked");
    m.write("Master password", "is not this one");
    m.key_press(Key::Return);
    m.wait_for("not valid", |m| {
        m.e().get_problem() == "Invalid master password."
    });
    m.write("Master password", &password);
    m.press("Unlock");
    m.wait_for("inside", |m| m.names() == ["Home email"]);

    // The official app's shortcuts.
    let id = m.e().get_rows().row_data(0).unwrap().id;
    Actions::get(&m.v).invoke_view(id);
    m.wait_for("detail", |m| m.e().get_panel() == "view");
    m.hotkey("u");
    assert_eq!(m.copied(), "ñandú@example.test");
    m.hotkey("p");
    assert_eq!(m.copied(), "another ñ€");
    m.hotkey("t");
    assert_eq!(m.copied().len(), 6);
    m.hotkey("f");
    m.key_press("x");
    assert_eq!(m.e().get_search_text(), "x");
    m.key_press(Key::Backspace);
    m.hotkey("g");
    assert_eq!(m.e().get_dialog(), "generator");
    // With a dialog in front, the other shortcuts do nothing.
    m.hotkey("n");
    assert_eq!(
        (m.e().get_dialog(), m.e().get_panel()),
        ("generator".into(), "view".into())
    );
    m.key_press(Key::Escape);
    m.hotkey("n");
    assert_eq!(m.e().get_panel(), "edit");
    m.key_press(Key::Escape);
    assert_eq!(m.e().get_panel(), "");
    m.hotkey("l");
    m.wait_for("locked", |m| m.e().get_screen() == "locked");
    m.write("Master password", &password);
    m.press("Unlock");
    m.wait_for("inside", |m| m.names() == ["Home email"]);

    // Locking when idle: only what happens with our window in front counts.
    let now = system::clock();
    m.app.activity.set(now);
    m.app.watch_idle(now + Duration::from_secs(14 * 60), None);
    assert_eq!(m.e().get_screen(), "vault");
    let later = now + Duration::from_secs(20 * 60);
    m.app.watch_idle(later, Some(Duration::from_secs(60)));
    assert_eq!(m.e().get_screen(), "vault");
    m.app.watch_idle(later + Duration::from_secs(15 * 60), None);
    assert_eq!(m.e().get_screen(), "locked");

    // Logging out deletes what is stored on the device.
    Actions::get(&m.v).invoke_log_out();
    Actions::get(&m.v).invoke_confirm();
    m.wait_for("left-out", |m| m.e().get_screen() == "login");
    m.idle(200);
    let remaining: Vec<_> = std::fs::read_dir(m.folder.join("accounts"))
        .unwrap()
        .map(|a| a.unwrap().file_name())
        .collect();
    assert!(remaining.is_empty(), "{remaining:?}");
    // Nothing about the account in the settings.
    let settings = std::fs::read_to_string(m.folder.join("settings.json")).unwrap();
    assert!(!settings.contains(&email) && !settings.contains(&password));
}

/// What is done without opening anything: the menu of an item, several at once and the breaches.
#[test]
#[ignore = "needs the test server"]
fn from_the_list() {
    let m = TestDesk::new("list");
    let (_, password) = m.inside();
    m.wait_for("list loaded", |m| m.e().get_synced() != "");
    let a = Actions::get(&m.v);
    for (n, name) in ["Ant", "Bee", "Cat"].into_iter().enumerate() {
        a.invoke_new(1);
        m.write("Name", name);
        m.write("Username", "u");
        m.write("Password", "p");
        m.press("Save");
        m.wait_for("saved", |m| m.names().len() == n + 1);
    }
    a.invoke_new(2);
    m.write("Name", "Zebra card");
    m.write("Number", "4111111111111111");
    m.write("Security code", "123");
    m.write("Expiration year", "2020");
    m.press("Master password re-prompt");
    m.press("Save");
    m.wait_for("four", |m| m.names().len() == 4);
    // An expired card says so.
    m.wait_for("detail", |m| m.e().get_panel() == "view");
    assert!(m.e().get_card_expired());
    m.snapshot("expired");
    a.invoke_close_panel();
    let id = |m: &TestDesk, name: &str| {
        let row = m.e().get_rows().iter().find(|r| r.name == name);
        row.unwrap_or_else(|| panic!("{name} is not there")).id
    };
    let labels = |m: &TestDesk| -> Vec<String> {
        let copies = m.e().get_menu().copies;
        copies.iter().map(|c| c.label.into()).collect()
    };

    // The right button opens the menu of that row, without opening the item.
    let row = m.control("Ant, u");
    let (place, size) = (row.absolute_position(), row.size());
    let position = slint::LogicalPosition::new(place.x + 150., place.y + size.height / 2.);
    let button = slint::platform::PointerEventButton::Right;
    let w = m.v.window();
    w.dispatch_event(WindowEvent::PointerMoved { position });
    w.dispatch_event(WindowEvent::PointerPressed { position, button });
    w.dispatch_event(WindowEvent::PointerReleased { position, button });
    m.idle(100);
    assert_eq!(m.e().get_menu().id, id(&m, "Ant"));
    assert_eq!(m.e().get_panel(), "");
    assert_eq!(labels(&m), ["Username", "Password"]);
    m.snapshot_of("menu", TALL);
    // It is drawn next to the pointer: clicking on what it says does it.
    let click = |x: f32, y: f32| {
        let position = slint::LogicalPosition::new(position.x + x, position.y + y);
        let button = slint::platform::PointerEventButton::Left;
        w.dispatch_event(WindowEvent::PointerMoved { position });
        w.dispatch_event(WindowEvent::PointerPressed { position, button });
        w.dispatch_event(WindowEvent::PointerReleased { position, button });
        m.idle(700);
    };
    click(30., 20.);
    m.snapshot_of("submenu", TALL);
    click(330., 60.);
    m.wait_for("the password", |m| m.copied() == "p");

    // Copying and the favourite, from there.
    a.invoke_copy_from(id(&m, "Ant"), "d.0".into());
    m.wait_for("copied", |m| m.copied() == "u");
    a.invoke_from_menu(id(&m, "Bee"), "favorite".into());
    let star = |m: &TestDesk| {
        m.e()
            .get_rows()
            .iter()
            .any(|r| r.name == "Bee" && r.favorite)
    };
    m.wait_for("favourite", star);
    a.invoke_from_menu(id(&m, "Bee"), "favorite".into());
    m.wait_for("not any more", |m| !star(m));
    a.invoke_from_menu(id(&m, "Cat"), "clone".into());
    m.wait_for("a copy", |m| m.e().get_panel() == "edit");
    a.invoke_close_panel();
    m.idle(50);
    // A protected one asks for the master password, from the menu too.
    a.invoke_prepare_menu(id(&m, "Zebra card"));
    assert_eq!(labels(&m), ["Number", "Expiration year", "Security code"]);
    a.invoke_from_menu(id(&m, "Zebra card"), "edit".into());
    m.wait_for("asks", |m| m.e().get_dialog() == "password");
    assert_eq!(m.e().get_panel(), "");
    m.press("Cancel");

    // Several at once. Filtering unticks what is no longer in view.
    a.invoke_folder_save("Zoo".into());
    m.wait_for("folder", |m| m.e().get_folder_list().row_count() == 1);
    m.press("Select Ant");
    m.press("Select Bee");
    assert_eq!(m.e().get_marked_count(), 2);
    let hover = |name: &str, part: f32| {
        let b = m.control(name);
        let (place, size) = (b.absolute_position(), b.size());
        let position =
            slint::LogicalPosition::new(place.x + size.width / 2., place.y + size.height * part);
        w.dispatch_event(WindowEvent::PointerMoved { position });
        m.idle(50);
        // Its name shows under it, not on top of it.
        let tip = crate::Tip::get(&m.v);
        assert_eq!(tip.get_text(), *name);
        assert!(tip.get_bottom() >= place.y + size.height);
    };
    hover("Add to folder", 0.1);
    m.snapshot_of("marked", TALL);
    hover("Copy password", 0.9);
    m.snapshot_of("row-hover", TALL);
    // Leaving the button takes it off.
    let position = slint::LogicalPosition::new(600., 20.);
    w.dispatch_event(WindowEvent::PointerMoved { position });
    m.idle(50);
    assert_eq!(crate::Tip::get(&m.v).get_text(), "");
    m.write("Search vault", "ant");
    a.invoke_filter_items();
    assert_eq!(m.e().get_marked_count(), 1);
    m.write("Search vault", "");
    a.invoke_filter_items();
    assert_eq!(m.e().get_marked_count(), 1);
    m.press("Select Bee");
    m.remove_notices();
    m.press("Add to folder");
    assert_eq!(m.e().get_dialog(), "move");
    m.e().set_move_folder(1);
    m.snapshot("move");
    m.press("Move");
    m.notice("Done. Items changed: 2");
    m.wait_for("moved", |m| {
        let rows = m.e().get_rows();
        rows.iter().filter(|r| r.folder == "Zoo").count() == 2
    });
    assert_eq!(m.e().get_marked_count(), 0);

    // With a protected one among them, the password comes first. Saying no changes nothing.
    m.press("Select Ant");
    m.press("Select all");
    assert_eq!(m.e().get_marked_count(), 4);
    a.invoke_act_on_marked("trash".into());
    m.idle(30);
    assert_eq!(m.e().get_dialog(), "password");
    m.write("Master password", &password);
    m.press("OK");
    m.wait_for("question", |m| m.e().get_dialog() == "question");
    assert!(m.e().get_question_text().contains('4'));
    m.snapshot("question");
    m.press("Cancel");
    m.press("Clear selection");
    assert_eq!((m.names().len(), m.e().get_marked_count()), (4, 0));
    for name in ["Select Ant", "Select Bee"] {
        m.press(name);
    }
    m.remove_notices();
    a.invoke_act_on_marked("trash".into());
    m.idle(30);
    a.invoke_confirm();
    m.notice("Done. Items changed: 2");
    m.wait_for("two left", |m| m.names() == ["Cat", "Zebra card"]);

    // From the trash, one goes back and the other goes for good.
    a.invoke_go_to("trash".into());
    m.wait_for("the trash", |m| m.names() == ["Ant", "Bee"]);
    m.press("Select Ant");
    a.invoke_act_on_marked("restore".into());
    m.wait_for("one", |m| m.names() == ["Bee"]);
    a.invoke_mark_all();
    m.snapshot("marked-trash");
    a.invoke_act_on_marked("delete".into());
    m.idle(30);
    a.invoke_confirm();
    m.wait_for("empty", |m| m.names().is_empty());
    a.invoke_go_to("all".into());
    assert_eq!(m.names(), ["Ant", "Cat", "Zebra card"]);

    // The breaches: the open item, and what is being written.
    a.invoke_view(id(&m, "Cat"));
    m.wait_for("detail", |m| m.e().get_panel() == "view");
    m.remove_notices();
    m.press("Check if password has been exposed.");
    m.wait_for("safe", |m| m.e().get_notice().contains("not found"));
    m.app.test_exposed.set(7);
    m.press("Edit");
    m.press("Check if password has been exposed.");
    m.wait_for("exposed", |m| m.e().get_problem().contains(" 7 times"));
    m.snapshot("exposed");

    // The Edit menu does what the keys do.
    m.write("Name", "Cat");
    a.invoke_edit_key("a".into());
    m.idle(50);
    a.invoke_edit_key("x".into());
    m.idle(50);
    assert_eq!(m.control("Name").accessible_value().unwrap(), "");
    a.invoke_edit_key("z".into());
    m.idle(50);
    assert_eq!(m.control("Name").accessible_value().unwrap(), "Cat");

    // Locking leaves nothing ticked nor in the menu.
    a.invoke_discard();
    a.invoke_confirm();
    a.invoke_mark_all();
    a.invoke_lock();
    assert_eq!(m.e().get_marked_count(), 0);
    assert_eq!(m.e().get_menu().id, "");
    assert!(m.app.marked.borrow().is_empty());
}

/// The notice of a new version: it goes away, downloads without getting in the way, and never
/// restarts in the middle of something.
#[test]
#[ignore = "needs the test server"]
fn new_version() {
    use crate::install::Stage;
    let m = TestDesk::new("update");
    let (_, password) = m.inside();
    m.wait_for("list loaded", |m| m.e().get_synced() != "");
    let stage = |m: &TestDesk| m.e().get_update_stage();
    let normal = PhysicalSize::new(1100, 720);
    m.app.new_version_available("9.1.0");
    assert_eq!(stage(&m), Stage::Available as i32);
    // It does not take the keyboard from what is being written.
    m.hotkey("f");
    m.key_press("x");
    assert_eq!(m.e().get_search_text(), "x");
    m.key_press(Key::Backspace);
    m.snapshot_of("available", normal);
    m.snapshot_of("short-window", PhysicalSize::new(900, 620));
    m.snapshot_of("smallest", PhysicalSize::new(760, 560));

    // "Not now" lasts even if the same one is found again, but not for a newer one.
    m.press("Not now");
    assert_eq!(stage(&m), Stage::Hidden as i32);
    m.app.new_version_available("9.1.0");
    assert_eq!(stage(&m), Stage::Hidden as i32);
    assert!(m.e().get_newer_version().contains("9.1.0"));
    m.app.new_version_available("9.2.0");
    assert_eq!(stage(&m), Stage::Available as i32);

    // It is looked for once a day, counting from the last time.
    let now = system::clock() - Duration::from_secs(10);
    m.app.version_checked.set(now);
    let day = Duration::from_secs(24 * 60 * 60);
    m.app.find_version_daily(now + day - Duration::from_secs(1));
    assert_eq!(m.app.version_checked.get(), now);
    m.app.find_version_daily(now + day);
    assert!(m.app.version_checked.get() != now);

    // Locking does not lose a download that is under way.
    let done = Rc::new(std::cell::Cell::new(false));
    let other = done.clone();
    let work = async { tokio::time::sleep(Duration::from_millis(200)).await };
    m.app.job_for_everyone(work, move |_, ()| other.set(true));
    Actions::get(&m.v).invoke_lock();
    m.wait_for("it goes on", |_| done.get());
    m.write("Master password", &password);
    m.press("Unlock");
    m.wait_for("inside", |m| m.e().get_screen() == "vault");

    #[cfg(windows)]
    {
        let a = Actions::get(&m.v);
        let failed = || Err(bitoxide_core::CoreError::Offline);
        m.app.stage(Stage::Downloading);
        m.snapshot_of("downloading", normal);
        // If it fails it says so, and it can be tried again.
        m.app.version_downloaded(failed());
        assert_eq!(stage(&m), Stage::Available as i32);
        assert!(m.e().get_notice().contains("could not be done"));
        m.remove_notices();

        // With something half written it waits. Restarting asks, and saying no loses nothing.
        a.invoke_new(1);
        m.write("Name", "Half written");
        m.app.version_downloaded(Ok(b"program".to_vec()));
        assert_eq!(stage(&m), Stage::Ready as i32);
        assert!(!m.app.start_over.get() && m.e().get_dialog() == "");
        m.snapshot_of("ready", normal);
        m.press("Restart now");
        assert_eq!(m.e().get_dialog(), "question");
        m.key_press(Key::Escape);
        assert_eq!(m.e().get_dialog(), "");
        assert!(!m.app.start_over.get());
        assert_eq!(m.e().get_panel(), "edit");
        // Nothing has to be downloaded again.
        m.press("Save");
        m.notice("Item added");
        m.press("Restart now");
        assert!(m.app.start_over.get());

        // With nothing half done, it restarts as soon as it arrives: it was already accepted.
        m.app.start_over.set(false);
        m.app.version_downloaded(Ok(b"program".to_vec()));
        assert!(m.app.start_over.get());
    }
}

/// The other dialogs, Spanish, the dark theme, the zoom and the remaining types.
#[test]
#[ignore = "needs the test server"]
fn dialogs_and_item_types() {
    let m = TestDesk::new("rest");
    m.inside();
    m.wait_for("list loaded", |m| m.e().get_synced() != "");
    let a = Actions::get(&m.v);

    // One item of each type, with only the name; the SSH key, created here.
    for (i, item_type) in form::ITEM_TYPES.iter().enumerate() {
        a.invoke_new(i as i32 + 1);
        m.wait_for("form", |m| m.e().get_panel() == "edit");
        m.write("Name", item_type.2);
        if item_type.2 == "console" {
            m.press("Save");
            assert!(m.e().get_problem().starts_with("Create or paste"));
            a.invoke_new_ssh_key();
            m.wait_for("password", |m| m.any("Fingerprint"));
        }
        if item_type.2 == "passport" {
            m.write("Expiration date (YYYY-MM-DD)", "2030-02-31");
            m.press("Save");
            assert!(m.e().get_problem().contains("not valid"));
            m.write("Expiration date (YYYY-MM-DD)", "2030-02-28");
        }
        if item_type.2 == "identity" || item_type.2 == "bank" {
            m.snapshot(item_type.2);
        }
        m.press("Save");
        m.wait_for("saved", |m| m.e().get_panel() == "view");
        m.wait_for("in the list", |m| m.names().len() == i + 1);
    }
    assert_eq!(m.datum("Expiration date").unwrap().0, "2030-02-28");
    m.snapshot("all");
    // Arrow keys through the list.
    let console = m.names().iter().position(|n| n == "console").unwrap();
    let id = m.e().get_rows().row_data(console).unwrap().id;
    a.invoke_view(id);
    m.wait_for("ssh key", |m| m.datum("Public key").is_some());
    assert!(m.datum("Public key").unwrap().0.starts_with("ssh-ed25519 "));

    // Generator from the menu: passphrase, user name, history.
    a.invoke_open_generator("".into(), "".into());
    m.wait_for("generatedText", |m| m.e().get_generated() != "");
    m.press("Passphrase");
    m.wait_for("passphrase", |m| {
        m.e().get_generated().split('-').count() == 6
    });
    let passphrase = m.e().get_generated();
    m.press("Copy");
    assert_eq!(m.copied(), passphrase.as_str());
    m.press("Username");
    m.wait_for("word", |m| {
        let g = m.e().get_generated();
        !g.is_empty() && !g.contains('-')
    });
    m.e().set_username_type(1);
    a.invoke_generate();
    m.wait_for("email", |m| m.e().get_generated().contains("+"));
    m.snapshot("generator");
    a.invoke_view_generated();
    m.wait_for("history", |m| m.e().get_dialog() == "generator-history");
    m.snapshot("history");
    let values: Vec<_> = m.e().get_generated_list().iter().map(|g| g.value).collect();
    assert!(values.contains(&passphrase));
    a.invoke_delete_generated();
    a.invoke_confirm();
    m.notice("History cleared");
    a.invoke_cancel();
    a.invoke_view_fingerprint();
    m.wait_for("fingerprint", |m| {
        m.e().get_fingerprint().split('-').count() == 5
    });
    m.snapshot("fingerprint");
    a.invoke_cancel();
    a.invoke_open_website("#/settings/security/password".into());
    m.e().set_dialog("about".into());
    m.press("Support Bitoxide");
    m.snapshot("about");
    m.e().set_dialog("".into());
    let webs = m.app.opened_websites.borrow().clone().unwrap();
    let last = &webs[webs.len() - 2..];
    assert_eq!(
        last,
        [
            &*format!("{LOCAL}/#/settings/security/password"),
            "https://ko-fi.com/roypara"
        ]
    );

    // Language, theme and zoom.
    a.invoke_view_settings();
    m.snapshot("settings");
    m.e().set_setting_language(2);
    m.e().set_setting_theme(2);
    a.invoke_save_settings();
    m.idle(50);
    assert!(m.any("Settings"));
    assert_eq!(
        (m.e().get_setting_theme(), m.e().get_setting_lock()),
        (2, 2)
    );
    m.snapshot("settings-dark");
    m.key_press(Key::Escape);
    assert_eq!(m.e().get_dialog(), "");
    m.idle(100);
    assert!(m.e().get_synced().starts_with("Synced"));
    m.remove_notices();
    m.snapshot("dark");
    m.snapshot_of("small", PhysicalSize::new(760, 560));
    a.invoke_zoom(1);
    m.snapshot("zoom");
    assert!((m.v.window().scale_factor() - 1.1).abs() < 0.001);
    a.invoke_zoom(0);
    assert!((m.v.window().scale_factor() - 1.0).abs() < 0.001);
    m.app.save_settings();
    let read_back = crate::settings::Settings::read(&m.folder);
    assert_eq!(
        (
            read_back.language,
            read_back.theme,
            read_back.generator.what
        ),
        (2, 2, 2)
    );
}

/// Two devices at once: changes arrive by themselves and neither overwrites the other.
#[test]
#[ignore = "needs the test server"]
fn two_devices() {
    let m = TestDesk::new("two");
    let (email, password) = m.inside();
    m.wait_for("list loaded", |m| m.e().get_synced() != "");
    let a = Actions::get(&m.v);
    a.invoke_new(1);
    m.write("Name", "Shared");
    m.write("Password", "first");
    m.press("Save");
    m.notice("Item added");
    m.wait_for("in the list", |m| m.names().len() == 1);

    // The other device is the core on its own, with its own folder.
    let folder = m.folder.join("other");
    let (c, k) = (email.clone(), password.clone());
    let other = m.runtime.spawn(async move {
        let n = bitoxide_core::Engine::open(&folder).unwrap();
        let s = bitoxide_core::Server::own(LOCAL).unwrap();
        let bitoxide_core::Step::LoggedIn(s) = n.log_in(&s, &c, &k).await.unwrap() else {
            panic!("does not ask for a code")
        };
        s.sync(true).await.unwrap();
        Arc::new(*s)
    });
    let other = m.runtime.block_on(other).unwrap();
    m.idle(1500); // the notification connection must be ready

    let change = |password: &'static str| {
        let s = other.clone();
        let t = m.runtime.spawn(async move {
            s.sync(true).await.unwrap();
            let v = s.items().await.unwrap().items.remove(0).view;
            let mut d = v.clone();
            d.login.as_mut().unwrap().password = Some(password.into());
            d.name = format!("Shared {password}");
            s.edit(&v, d).await.unwrap();
        });
        m.runtime.block_on(t).unwrap();
    };
    // With the item open, the change shows up by itself.
    change("second");
    m.wait_for("changes by itself", |m| m.e().get_name() == "Shared second");
    m.press("Copy Password");
    assert_eq!(m.copied(), "second");

    // While it is edited here, the other changes it: it is not overwritten and what was written is
    // not lost.
    m.press("Edit");
    m.write("Password", "mine");
    change("third");
    m.idle(800);
    assert_eq!(m.e().get_panel(), "edit");
    m.press("Save");
    m.wait_for("conflict", |m| m.e().get_conflict());
    m.snapshot("conflict");
    assert!(
        m.e()
            .get_problem()
            .starts_with("It changed on another device")
    );
    m.press("See the new version");
    a.invoke_confirm();
    m.wait_for("the new one", |m| {
        m.e().get_panel() == "view" && m.e().get_name() == "Shared third"
    });
    m.press("Copy Password");
    assert_eq!(m.copied(), "third");

    // Another device asks to log in: the request shows and is approved.
    let folder = m.folder.join("third");
    let (c, k) = (email.clone(), password.clone());
    let request = m.runtime.spawn(async move {
        let n = bitoxide_core::Engine::open(&folder).unwrap();
        let s = bitoxide_core::Server::own(LOCAL).unwrap();
        // The server only allows it if this device has logged in at some point.
        let bitoxide_core::Step::LoggedIn(d) = n.log_in(&s, &c, &k).await.unwrap() else {
            panic!("does not ask for a code")
        };
        d.log_out().await.unwrap();
        n.ask_other_device(&s, &c).await.unwrap()
    });
    let request = m.runtime.block_on(request).unwrap();
    m.wait_for("login-request", |m| m.e().get_dialog() == "login-request");
    assert_eq!(
        m.e().get_login_request_fingerprint(),
        request.fingerprint.as_str()
    );
    m.snapshot("login-request");
    m.press("Confirm access");
    m.notice("Login approved");
    let r = m
        .runtime
        .spawn(async move { request.check().await.unwrap().is_some() });
    assert!(m.runtime.block_on(r).unwrap());

    // The program closes and opens: locked, and it unlocks without asking the server.
    m.app.on_exit(&m.runtime);
    assert_eq!(m.copied(), "", "the clipboard is cleared on close");
}

/// What cannot go wrong when saving: opening and saving untouched leaves the item the same.
#[test]
fn saving_untouched_changes_nothing() {
    let odd_items = r#"[
      {"type":1,"login":{"username":"","password":" with spaces ","uris":[{"uri":"HTTP://A.example.test","match":4,"uriChecksum":"x"},{"uri":null,"match":null,"uriChecksum":null}],"totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP","autofillOnPageLoad":true},
       "fields":[{"name":"","value":"","type":0,"linkedId":null},{"name":null,"value":"True","type":2,"linkedId":null},{"name":"e","value":null,"type":3,"linkedId":101},{"name":"o","value":"a\r\nb","type":1,"linkedId":null}]},
      {"type":2,"secureNote":{"type":0}},
      {"type":2},
      {"type":3,"card":{"cardholderName":"","expMonth":"07","expYear":"","code":"1","brand":"Dankort","number":"4 1"}},
      {"type":4,"identity":{"title":"Doña","firstName":" a ","email":""}},
      {"type":5,"sshKey":{"privateKey":"p","publicKey":"q","fingerprint":"r"}},
      {"type":6,"bankAccount":{"accountType":"payroll","iban":"","pin":"0000"}},
      {"type":7,"driversLicense":{"dateOfBirth":"1890-02-28","issuingState":""}},
      {"type":8,"passport":{"sex":"X","issueDate":"2024-02-29"}}
    ]"#;
    let odd_items: Vec<serde_json::Value> = serde_json::from_str(odd_items).unwrap();
    for r in odd_items {
        let mut j = serde_json::json!({
            "id": "b5a2c3d4-0000-4000-8000-000000000001", "collectionIds": [], "name": " n ",
            "notes": "a\r\nb", "favorite": true, "reprompt": 1, "organizationUseTotp": false,
            "edit": true, "viewPassword": true, "folderId": "b5a2c3d4-0000-4000-8000-000000000002",
            "creationDate": "2024-01-01T00:00:00Z", "revisionDate": "2024-01-01T00:00:00Z"
        });
        j.as_object_mut()
            .unwrap()
            .extend(r.as_object().unwrap().clone());
        let mut v: bitoxide_core::vault::CipherView = serde_json::from_value(j).unwrap();
        // With the passwords in view, and without permission to see them.
        for view in [true, false] {
            v.view_password = view;
            let mut b = form::Draft::from_view(&v);
            // The known folders do not include its own.
            let choices = form::Choices::default();
            let sections = b.sections(&choices, &|_| false);
            let fields = sections
                .iter()
                .flat_map(|s| s.fields.iter().collect::<Vec<_>>());
            let written: Vec<_> = fields
                .map(|c| form::Written {
                    key: c.key.into(),
                    text: c.value.into(),
                    selected: c.selected,
                    ticked: c.ticked,
                })
                .collect();
            if !view {
                let secrets = [" with spaces ", "a\r\nb"];
                let not_notes = written.iter().filter(|e| e.key != "notes-text");
                for e in not_notes {
                    assert!(!secrets.contains(&&*e.text), "{}", e.key);
                }
            }
            b.apply(&written, &choices).unwrap();
            let same = |v: &bitoxide_core::vault::CipherView| serde_json::to_value(v).unwrap();
            assert_eq!(same(&b.on_top_of(&v)), same(&v), "{:?}", v.r#type);
        }
        // The detail view does not show hidden values and does not fail on anything.
        for s in form::detail(&v, &|_| false) {
            for d in s.data.iter().filter(|d| d.kind == form::SECRET) {
                assert_eq!(d.value, "");
            }
        }
    }
}

#[test]
fn a_card_is_good_until_its_month_ends() {
    let day = |y, m, d| chrono::NaiveDate::from_ymd_opt(y, m, d).unwrap();
    let expired = |month: &str, year: &str, today| {
        let card = serde_json::json!({
            "type": 3, "card": { "expMonth": month, "expYear": year }
        });
        form::card_expired(&made_up_view(card), today)
    };
    assert!(!expired("5", "2027", day(2027, 5, 31)));
    assert!(expired("5", "2027", day(2027, 6, 1)));
    assert!(expired("12", "26", day(2027, 1, 1)));
    assert!(!expired("", "2027", day(2027, 12, 31)));
    // What is not a date does not expire.
    assert!(!expired("5", "", day(2027, 6, 1)) && !expired("x", "soon", day(2027, 6, 1)));
}

/// The list copies values by their key: it must never be the one that generates the codes.
#[test]
fn what_can_be_copied_from_the_list() {
    let login = serde_json::json!({
        "type": 1, "notes": "n",
        "login": { "username": "u", "password": "p", "totp": "JBSWY3DPEHPK3PXP",
            "uris": [{ "uri": "androidapp://x" }, { "uri": "https://a.test" }] }
    });
    let mut v = made_up_view(login);
    let keys = |v: &_| -> Vec<String> {
        let all = form::copy_choices(v).into_iter();
        all.map(|c| c.0).collect()
    };
    assert_eq!(keys(&v), ["d.0", "d.1", "totp", "notes-text"]);
    assert_eq!(form::value(&v, "d.1").as_deref(), Some("p"));
    assert_eq!(form::first_website(&v).as_deref(), Some("uri.1"));
    v.view_password = false;
    assert_eq!(keys(&v), ["d.0", "totp", "notes-text"]);
}

/// An item with the given data and everything else as usual.
fn made_up_view(data: serde_json::Value) -> bitoxide_core::vault::CipherView {
    let mut j = serde_json::json!({
        "id": "b5a2c3d4-0000-4000-8000-000000000001", "collectionIds": [], "name": "n",
        "favorite": false, "reprompt": 0, "organizationUseTotp": false, "edit": true,
        "viewPassword": true, "creationDate": "2024-01-01T00:00:00Z",
        "revisionDate": "2024-01-01T00:00:00Z"
    });
    let all = j.as_object_mut().unwrap();
    all.extend(data.as_object().unwrap().clone());
    serde_json::from_value(j).unwrap()
}

#[test]
fn only_web_pages_are_opened() {
    let web = form::web_address;
    assert_eq!(
        web("example.com/a?b").as_deref(),
        Some("https://example.com/a?b")
    );
    assert_eq!(web("nas.lan:8080").as_deref(), Some("https://nas.lan:8080"));
    assert_eq!(web(" HTTP://x.test ").as_deref(), Some("HTTP://x.test"));
    for bad in [
        "file:///C:/Windows/System32/calc.exe",
        "C:\\Windows\\System32\\calc.exe",
        "\\\\computer\\folder\\x.exe",
        "javascript:alert(1)",
        "ms-settings:display",
        "androidapp://com.example",
        "calc.exe & x",
        "https://a.test\" /x",
        "https://a.test\nb",
        "",
        "ssh:22",
        "mailto:a@example.test",
    ] {
        assert_eq!(web(bad), None, "{bad}");
    }
}

/// API key, two-step login and approval from another device. And closing the program and opening it
/// again.
#[test]
#[ignore = "needs the test server"]
fn other_ways_to_log_in() {
    let mut m = TestDesk::new("unlock-methods");
    let (email, password) = m.account();
    let folder = m.folder.join("other");
    let (c, k) = (email.clone(), password.clone());
    let other = m.runtime.spawn(async move {
        let n = bitoxide_core::Engine::open(&folder).unwrap();
        let s = bitoxide_core::Server::own(LOCAL).unwrap();
        let bitoxide_core::Step::LoggedIn(s) = n.log_in(&s, &c, &k).await.unwrap() else {
            panic!("does not ask for a code")
        };
        let accesses = bitoxide_core::test_accounts::prepare_accesses(&s, &k).await;
        (Arc::new(*s), accesses)
    });
    let (other, accesses) = m.runtime.block_on(other).unwrap();
    m.wait_for("login screen", |m| m.e().get_screen() == "login");
    m.snapshot("bitwarden-com");
    m.snapshot_of("small", PhysicalSize::new(760, 560));
    // Email and password come first. If they are rejected there, the other server is mentioned.
    assert_eq!(m.e().get_log_in_with(), 0);
    let wrong = bitoxide_core::CoreError::WrongPassword;
    m.app.suggest_server(&wrong);
    assert!(m.e().get_problem().contains("bitwarden.eu are separate"));
    // One message in one language, whatever the server says.
    let rejected =
        bitoxide_core::CoreError::Rejected("Username or password is incorrect. Try again.".into());
    assert_eq!(
        crate::texts::failure(&rejected),
        "The email or the password is not correct."
    );
    let hidden = bitoxide_core::CoreError::HiddenSettings;
    m.app.problem(&hidden);
    m.app.suggest_server(&hidden);
    assert!(m.e().get_problem().contains("the newest accounts need it"));
    m.snapshot("other-server");
    m.e().set_problem("".into());
    m.app.suggest_server(&bitoxide_core::CoreError::Offline);
    assert_eq!(m.e().get_problem(), "");
    m.e().set_server_choice(2);
    m.app.suggest_server(&wrong);
    assert_eq!(m.e().get_problem(), "");
    m.e().set_log_in_with(1);
    m.idle(50);
    m.e().set_address("ftp://x".into());
    m.write("client_id", &accesses.id);
    m.press("Log in");
    assert_eq!(
        m.e().get_problem(),
        "The client_id and client_secret are required."
    );
    m.e().set_address(LOCAL.into());
    m.write("client_secret", "fake");
    m.write("Master password", &password);
    m.press("Log in");
    m.wait_for("bad api key", |m| {
        !m.e().get_busy() && m.e().get_problem() != ""
    });
    println!("BAD API KEY: {}", m.e().get_problem());
    m.e().set_address("ftp://x".into());
    m.write("client_secret", &accesses.secret);
    m.write("Master password", &password);
    m.press("Log in");
    assert!(
        m.e()
            .get_problem()
            .starts_with("The server address is not valid")
    );
    m.e().set_address(LOCAL.into());
    m.press("Log in");
    m.wait_for("inside", |m| {
        m.e().get_screen() == "vault" && m.e().get_email() == *email
    });
    let exit = |m: &TestDesk| {
        Actions::get(&m.v).invoke_log_out();
        Actions::get(&m.v).invoke_confirm();
        m.wait_for("left-out", |m| {
            m.e().get_screen() == "login" && !m.e().get_busy()
        });
    };
    exit(&m);

    // With a password it asks for the code.
    m.e().set_log_in_with(0);
    m.idle(50);
    m.write("Email address", &email);
    m.write("Master password", "is not this one");
    m.press("Log in");
    m.wait_for("not valid", |m| m.e().get_problem() != "");
    m.write("Master password", &password);
    m.press("Log in");
    m.wait_for("asks for a code", |m| m.e().get_screen() == "code");
    m.snapshot("code");
    m.write("Verification code", "000000");
    m.press("Continue logging in");
    m.wait_for("wrong code", |m| m.e().get_problem() != "");
    assert_eq!(m.e().get_screen(), "code");
    // The server does not accept the same one twice: the next period's is used.
    let later = chrono::Utc::now() + chrono::Duration::seconds(30);
    let code = bitoxide_core::vault::generate_totp(accesses.seed.clone(), Some(later)).unwrap();
    m.write("Verification code", &code.code);
    m.press("Don't ask again on this device for 30 days");
    m.press("Continue logging in");
    m.wait_for("inside", |m| m.e().get_screen() == "vault");
    exit(&m);

    // With approval from the other device, without typing the password.
    m.idle(50);
    m.write("Email address", &email);
    m.press("Log in with another device");
    m.wait_for("waiting for approval", |m| m.e().get_screen() == "approval");
    m.snapshot("approval");
    let s = other.clone();
    let fingerprint = m.runtime.spawn(async move {
        let login_request = s.login_requests().await.unwrap().remove(0);
        s.reply_with(&login_request, true).await.unwrap();
        login_request.fingerprint
    });
    assert_eq!(
        m.runtime.block_on(fingerprint).unwrap(),
        m.e().get_fingerprint().as_str()
    );
    m.wait_for("inside", |m| m.e().get_screen() == "vault");
    Actions::get(&m.v).invoke_new(4);
    m.write("Name", "Still here");
    m.press("Save");
    m.notice("Item added");
    m.idle(300);

    // The program is closed and opened again.
    m.app.on_exit(&m.runtime);
    let two = bitoxide_core::Engine::open(&m.folder);
    assert!(
        matches!(two, Err(bitoxide_core::CoreError::InUse)),
        "only one can be open"
    );
    let empty = m.folder.join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    m.app = App::new(&m.v, m.runtime.handle().clone(), empty, true);
    m.idle(100);
    m.app = App::new(&m.v, m.runtime.handle().clone(), m.folder.clone(), true);
    m.app.start_with();
    m.wait_for("locked", |m| m.e().get_screen() == "locked");
    assert_eq!(m.e().get_email(), email.as_str());
    m.write("Master password", &password);
    m.press("Unlock");
    m.wait_for("inside", |m| m.names() == ["Still here"]);
}

/// With 5,000 items the list filters and draws without anyone noticing.
#[test]
#[ignore = "measures timings"]
fn many_items() {
    let m = TestDesk::new("many");
    m.idle(100);
    let view = |i: usize| -> bitoxide_core::vault::CipherView {
        serde_json::from_value(serde_json::json!({
            "id": uuid::Uuid::from_u128(i as u128 + 1), "collectionIds": [],
            "name": format!("Site number {i}"), "favorite": i.is_multiple_of(7), "reprompt": 0,
            "organizationUseTotp": false, "edit": true, "viewPassword": true, "type": 1,
            "login": {"username": format!("user{i}@example.test"), "password": "x",
                "uris": [{"uri": format!("https://site{i}.example.test/login")}]},
            "creationDate": "2024-01-01T00:00:00Z", "revisionDate": "2024-01-01T00:00:00Z"
        }))
        .unwrap()
    };
    let list = (0..5000).map(|i| bitoxide_core::VaultItem {
        view: view(i),
        read_only: None,
    });
    m.app.test_list(list.collect());
    m.e().set_screen("vault".into());
    m.idle(100);
    let mut worst = Duration::ZERO;
    let mut pixels = vec![Rgb8Pixel::default(); 1180 * 760];
    m.canvas.set_size(PhysicalSize::new(1180, 760));
    for text in ["s", "si", "site 49", "zzz", "number", ""] {
        let t = Instant::now();
        m.e().set_search_text(text.into());
        Actions::get(&m.v).invoke_filter_items();
        let filter_items = t.elapsed();
        slint::platform::update_timers_and_animations();
        m.canvas.request_redraw();
        m.canvas.draw_if_needed(|r| {
            r.render(&mut pixels, 1180);
        });
        println!(
            "«{text}»: {} rows, {filter_items:?}, drawn in {:?}",
            m.names().len(),
            t.elapsed()
        );
        worst = worst.max(t.elapsed());
    }
    m.snapshot("list");
    assert!(
        worst < Duration::from_millis(if cfg!(debug_assertions) { 1500 } else { 60 }),
        "{worst:?}"
    );
}

#[path = "tests/access.rs"]
mod access;
#[path = "tests/organizations.rs"]
mod organizations;
#[path = "tests/sharing.rs"]
mod sharing;

/// The OpenSSH programs that come with the system.
pub fn openssh(program: &str) -> String {
    if cfg!(windows) {
        format!(r"C:\Windows\System32\OpenSSH\{program}.exe")
    } else {
        format!("/usr/bin/{program}")
    }
}
