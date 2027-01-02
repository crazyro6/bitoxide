//! Logging in with the company account, the site icons and the languages.

use bitoxide_core::test_accounts;
use slint::{ModelRc, VecModel};

use super::*;
use crate::texts::t;

const WITH_SSO: &str = "http://127.0.0.1:8089";

#[test]
#[ignore = "needs the test server"]
fn company_account() {
    let m = TestDesk::new("company");
    let a = Actions::get(&m.v);
    let sign_up = m.runtime.spawn(test_accounts::made_up_account(WITH_SSO));
    let (email, password) = m.runtime.block_on(sign_up).unwrap();
    m.wait_for("login screen", |m| m.e().get_screen() == "login");
    m.e().set_server_choice(2);
    m.e().set_log_in_with(0);
    m.idle(50);
    m.write("Server URL", WITH_SSO);
    m.press("Use single sign-on");
    assert_ne!(m.e().get_problem(), "");
    m.write("Email address", &email);
    m.snapshot("login");
    let web = |m: &TestDesk| {
        let opened = m.app.opened_websites.borrow();
        opened.as_ref().unwrap().last().cloned()
    };
    // Cancelling leaves the port free, and it can start over.
    m.press("Use single sign-on");
    m.wait_for("browser", |m| m.e().get_screen() == "browser");
    let first = web(&m).unwrap();
    m.snapshot("browser");
    m.press("Cancel");
    assert_eq!(m.e().get_screen(), "login");
    assert_eq!(m.e().get_browser_url(), "");
    m.idle(100);
    m.press("Use single sign-on");
    m.wait_for("browser", |m| m.e().get_screen() == "browser");
    let second = web(&m).unwrap();
    assert_ne!(first, second);
    m.press("Open the page again");
    assert_eq!(web(&m).unwrap(), second);

    let identity = email.clone();
    m.runtime
        .spawn(async move { test_accounts::identify(&second, &identity).await });
    m.wait_for("password-text", |m| m.e().get_screen() == "password");
    m.snapshot("password");
    m.write("Master password", "is not this one");
    m.press("Unlock");
    m.wait_for("bad", |m| m.e().get_problem() != "");
    assert_eq!(m.e().get_screen(), "password");
    m.write("Master password", &password);
    m.press("Unlock");
    m.wait_for("inside", |m| m.e().get_screen() == "vault");
    assert!(m.app.to_open.borrow().is_none());
    m.wait_for("who", |m| m.e().get_username_email() == email);

    // The two new forms of two-step login, only to look at them.
    a.invoke_lock();
    m.app.screen("code");
    let methods = ["Security key (WebAuthn)".into(), "Recovery code".into()];
    m.e()
        .set_methods(ModelRc::new(VecModel::from(methods.to_vec())));
    m.e().set_method_security_key(true);
    m.idle(30);
    m.snapshot("key");
    m.e().set_method_security_key(false);
    m.e().set_method(1);
    m.e().set_method_recovery(true);
    m.idle(30);
    m.snapshot("recovery");
}

#[test]
#[ignore = "needs the test server"]
fn icons_and_languages() {
    let m = TestDesk::new("languages");
    let a = Actions::get(&m.v);
    m.inside();
    // A 2x2 green square, made here.
    let mut png = std::io::Cursor::new(Vec::new());
    image::RgbaImage::from_pixel(2, 2, image::Rgba([0, 160, 60, 255]))
        .write_to(&mut png, image::ImageFormat::Png)
        .unwrap();
    *m.app.test_icon.borrow_mut() = Some(png.into_inner());
    for (name, web) in [
        ("Shop", "https://www.example.com/login"),
        ("Router", "http://192.168.1.1"),
    ] {
        a.invoke_new(1);
        m.idle(50);
        m.write("Name", name);
        m.write("Website (URI) 1", web);
        m.press("Save");
        m.wait_for("saved", |m| m.names().contains(&name.to_owned()));
    }
    m.wait_for("icon", |m| {
        let i = m.app.icons.borrow();
        i.len() == 1 && i["www.example.com"].size().width > 0
    });
    m.snapshot("icons");
    // What is not an image is left alone.
    *m.app.test_icon.borrow_mut() = Some(b"<html>".to_vec());
    assert_eq!(m.app.icon_of("other.example.com").size().width, 0);
    m.idle(100);
    assert_eq!(m.app.icon_of("other.example.com").size().width, 0);
    m.e().set_setting_icons(false);
    a.invoke_save_settings();
    assert_eq!(m.app.icon_of("www.example.com").size().width, 0);
    m.e().set_setting_icons(true);

    let names: Vec<_> = m.e().get_languages().iter().collect();
    assert_eq!(names[..3], [&*t("sameAsSystem"), "Español", "English"]);
    for (i, name) in names.iter().enumerate().skip(1) {
        m.e().set_setting_language(i as i32);
        a.invoke_save_settings();
        assert_eq!(m.e().get_setting_language(), i as i32, "{name}");
        if ["Deutsch", "日本語", "हिन्दी", "русский", "ไทย", "한국어"].contains(&name.as_str())
        {
            a.invoke_view_settings();
            m.snapshot(&format!("language-{i}"));
            m.key_press(Key::Escape);
        }
    }
    a.invoke_lock();
    m.idle(50);
    assert!(m.app.icons.borrow().is_empty());
}

/// They are set up in the settings and used on the lock screen.
#[test]
#[ignore = "needs the local server"]
fn unlock_with_pin_and_hello() {
    use std::sync::atomic::Ordering::SeqCst;
    let m = TestDesk::new("quick-unlock");
    let a = Actions::get(&m.v);
    let (_, password) = m.inside();
    m.wait_for("list loaded", |m| m.e().get_synced() != "");
    let windows_says = |yes| m.app.test_hello.yes.store(yes, SeqCst);
    let lock = |with: &str| {
        a.invoke_lock();
        m.wait_for("closed", |m| m.opened() == 0);
        m.wait_for(with, |m| m.e().get_unlock_method() == with);
    };
    let unlocked = || m.wait_for("unlocked", |m| m.e().get_screen() == "vault");
    let settings = || {
        a.invoke_view_settings();
        m.wait_for("settings", |m| m.e().get_has_hello());
        m.idle(50);
    };
    lock("password");
    assert!(!m.any("Unlock with PIN"));
    m.write("Master password", &password);
    m.press("Unlock");
    unlocked();

    // A PIN.
    settings();
    m.press("Unlock with PIN");
    m.write("PIN", "123");
    m.press(&t("ok"));
    assert_eq!(m.e().get_problem(), t("pinTooShort"));
    m.key_press(Key::Escape);
    m.wait_for("without a PIN", |m| !m.e().get_setting_pin());
    assert_eq!(m.e().get_dialog(), "settings");
    m.press("Unlock with PIN");
    m.write("PIN", "4821");
    m.snapshot("pin");
    m.press(&t("ok"));
    m.wait_for("with a PIN", |m| {
        m.e().get_dialog() == "settings" && m.e().get_setting_pin()
    });
    m.key_press(Key::Escape);
    lock("pin");
    m.write("PIN", "0000");
    m.press("Unlock");
    m.wait_for("wrong PIN", |m| m.e().get_problem() == t("invalidPin"));
    m.snapshot("lock-pin");
    m.write("PIN", "4821");
    m.press("Unlock");
    unlocked();

    // Windows Hello: if the person says no, it is not set.
    settings();
    windows_says(false);
    m.press(&t("unlockWithWindowsHello"));
    m.wait_for("says no", |m| m.e().get_problem() == t("errorHello"));
    m.wait_for("not set", |m| !m.e().get_setting_hello());
    windows_says(true);
    m.press(&t("unlockWithWindowsHello"));
    m.wait_for("set", |m| m.e().get_setting_hello() && !m.e().get_busy());
    m.idle(50);
    assert!(m.e().get_setting_hello_on_restart());
    m.press(&t("passwordOnOpen"));
    m.idle(200);
    m.wait_for("on open", |m| {
        !m.e().get_busy() && !m.e().get_setting_hello_on_restart()
    });
    m.snapshot("settings");
    m.key_press(Key::Escape);
    let unlock_methods = || {
        let s = m.app.session().unwrap();
        m.runtime.block_on(async move { s.unlock_methods().await })
    };
    assert!(unlock_methods().hello.unwrap().at_start && !unlock_methods().pin.unwrap().at_start);
    lock("hello");
    m.idle(50);
    m.snapshot("lock-hello");
    windows_says(false);
    // The button already has the keyboard.
    m.key_press(Key::Return);
    m.wait_for("says no", |m| m.e().get_problem() == t("errorHello"));
    assert_eq!(m.opened(), 0);
    windows_says(true);
    m.key_press(Key::Return);
    unlocked();

    // At the fifth wrong PIN the account is logged out.
    lock("hello");
    m.press("Unlock with master password");
    m.press("Unlock with PIN");
    for i in 1..=5 {
        m.write("PIN", "0000");
        m.press("Unlock");
        m.wait_for("replies", |m| !m.e().get_busy());
        if i < 5 {
            assert_eq!(m.e().get_problem(), t("invalidPin"));
        }
    }
    m.wait_for("left-out", |m| m.e().get_screen() == "login");
    assert_eq!(
        m.e().get_problem(),
        t("tooManyInvalidPinEntryAttemptsLoggingOut")
    );
}

/// The browser, Duo's links, the SSH agent and the settings for all of it.
#[test]
#[ignore = "needs the test server"]
fn with_other_apps() {
    use std::{process::Command, sync::atomic::Ordering::SeqCst};

    use bitoxide_core::Desktop;

    let m = TestDesk::new("apps");
    let a = Actions::get(&m.v);
    let (_, password) = m.inside();
    m.wait_for("list loaded", |m| m.e().get_synced() != "");
    let user = m.app.session().unwrap().user();

    // The extension asks for the account: the one there is available, also when locked, and no
    // other.
    let bridge = Arc::new(crate::browser::Bridge {
        hello: m.app.test_hello.clone(),
    });
    let ask = |u| {
        let bridge = bridge.clone();
        let thread = m.runtime.spawn(async move { bridge.account(u).await });
        m.wait_for("replies", |_| thread.is_finished());
        m.runtime.block_on(thread).unwrap().map(|(s, _)| s.user())
    };
    assert_eq!(ask(user), Some(user));
    assert_eq!(ask(bitoxide_core::UserId::new(uuid::Uuid::new_v4())), None);

    // An SSH key of ours, from the agent that is turned on in the settings.
    a.invoke_new(5);
    m.idle(50);
    m.write("Name", "my server");
    a.invoke_new_ssh_key();
    m.idle(200);
    a.invoke_save();
    m.wait_for("saved", |m| m.names() == ["my server"]);
    let channel = format!("{}-ssh", bitoxide_core::channel_name(&m.folder));
    let keys = |m: &TestDesk| {
        let mut o = Command::new(crate::tests::openssh("ssh-add"));
        o.arg("-L").env("SSH_AUTH_SOCK", &channel);
        let thread = std::thread::spawn(move || o.output().unwrap());
        m.wait_for("ssh-add", |_| thread.is_finished());
        String::from_utf8_lossy(&thread.join().unwrap().stdout).into_owned()
    };
    assert!(!keys(&m).contains("my server"));
    a.invoke_view_settings();
    m.idle(100);
    m.snapshot_of("settings", PhysicalSize::new(1180, 1100));
    m.press(&t("sshSetting"));
    let public_key = keys(&m);
    assert!(public_key.contains("my server"), "{public_key}");
    m.key_press(Key::Escape);

    // It signs if the person wants to.
    let file = |n: &str| m.folder.join(n);
    std::fs::write(file("key.pub"), &public_key).unwrap();
    std::fs::write(file("text"), "hi").unwrap();
    let sign = |yes: bool| {
        crate::system::QUESTIONS.lock().unwrap().1 = yes;
        let _ = std::fs::remove_file(file("text.sig"));
        let mut o = Command::new(crate::tests::openssh("ssh-keygen"));
        o.args(["-Y", "sign", "-n", "git", "-f"])
            .args([file("key.pub"), file("text")])
            .env("SSH_AUTH_SOCK", &channel);
        std::thread::spawn(move || o.output().unwrap().status.success())
    };
    for yes in [false, true] {
        let thread = sign(yes);
        m.wait_for("ssh-keygen", |_| thread.is_finished());
        assert_eq!(thread.join().unwrap(), yes);
        let (questions, _) = &*crate::system::QUESTIONS.lock().unwrap();
        let last = questions.last().unwrap();
        for part in ["ssh-keygen", "my server", &t("sshGitSign")] {
            assert!(last.contains(part), "{last}");
        }
    }

    // "Once, until it locks": the second time it does not ask.
    let asked = || crate::system::QUESTIONS.lock().unwrap().0.len();
    let signs = |m: &TestDesk| {
        let thread = sign(true);
        m.wait_for("ssh-keygen", |_| thread.is_finished());
        thread.join().unwrap()
    };
    m.app.settings.borrow_mut().ssh_asks = 1;
    let before = asked();
    assert!(signs(&m) && signs(&m));
    assert_eq!(asked(), before + 1);
    // "Never" does not ask.
    m.app.settings.borrow_mut().ssh_asks = 2;
    assert!(signs(&m));
    assert_eq!(asked(), before + 1);
    m.app.settings.borrow_mut().ssh_asks = 1;

    // Locked, it waits for the person to unlock it, and then it asks again.
    a.invoke_lock();
    m.wait_for("closed", |m| m.opened() == 0);
    let thread = sign(true);
    m.notice(&t("sshOpens"));
    assert!(!thread.is_finished());
    m.write("Master password", &password);
    m.press("Unlock");
    m.wait_for("ssh-keygen", |_| thread.is_finished());
    assert!(thread.join().unwrap());
    assert_eq!(asked(), before + 2);

    // The extension can ask for it while locked, and confirming does not unlock it here.
    m.wait_for("inside", |m| m.e().get_screen() == "vault");
    a.invoke_lock();
    m.wait_for("closed", |m| m.opened() == 0);
    assert_eq!(ask(user), Some(user));
    m.write("Master password", &password);
    m.press("Unlock");
    m.wait_for("inside", |m| m.e().get_screen() == "vault");

    // Turning it off turns it off.
    a.invoke_view_settings();
    m.idle(100);
    m.press(&t("sshSetting"));
    m.idle(100);
    assert!(!keys(&m).contains("my server"));
    m.key_press(Key::Escape);

    // Duo: the screen, and a link nobody expects does nothing.
    a.invoke_lock();
    let link = "bitwarden://duo-callback?code=1&state=2";
    m.app.screen("code");
    m.e().set_method_duo(true);
    m.idle(50);
    m.snapshot("duo");
    m.app.link_arrived(link);
    assert!(!m.e().get_busy());
    m.app.duo.set(Some(false));
    m.app
        .link_arrived("bitwarden://something-else?code=1&state=2");
    assert_eq!(m.app.duo.get(), Some(false));
    m.app.link_arrived(link);
    assert_eq!(m.app.duo.get(), None);
    m.app.test_hello.yes.store(false, SeqCst);
}
