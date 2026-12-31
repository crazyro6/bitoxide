//! Archive, attachments, Sends and several accounts, driving the app.

use super::*;

impl TestDesk {
    fn chooses(&self, path: &Path) {
        *self.app.test_file.borrow_mut() = Some(path.to_owned());
    }

    fn attachments(&self) -> Vec<String> {
        let all = self.e().get_attachments();
        all.iter().map(|a| a.name.into()).collect()
    }

    fn sends(&self) -> Vec<String> {
        let all = self.e().get_sends();
        all.iter().map(|a| a.name.into()).collect()
    }

    /// Creates an item from the form.
    pub(super) fn create(&self, name: &str) {
        Actions::get(&self.v).invoke_new(1);
        self.idle(50);
        self.write("Name", name);
        self.press("Save");
        self.wait_for("saved", |m| {
            m.e().get_panel() == "view" && !m.e().get_busy()
        });
        self.wait_for("in the list", |m| m.names().contains(&name.to_owned()));
    }

    pub(super) fn active(&self) -> String {
        let all = self.e().get_accounts();
        let c = all.iter().find(|c| c.active);
        c.map(|c| c.email.into()).unwrap_or_default()
    }

    pub(super) fn opened(&self) -> usize {
        let all = self.e().get_accounts();
        all.iter().filter(|c| c.unlocked).count()
    }

    fn go_to_account(&self, email: &str) {
        let all = self.e().get_accounts();
        let c = all.iter().find(|c| c.email == email).unwrap();
        Actions::get(&self.v).invoke_account_switch(c.id);
        self.wait_for("the other account", |m| {
            m.active() == email && m.e().get_screen() != "loading"
        });
    }
}

#[test]
#[ignore = "needs the test server"]
fn archive_attach_and_send() {
    let m = TestDesk::new("send");
    let (email, password) = m.inside();
    m.wait_for("list loaded", |m| m.e().get_synced() != "");
    let a = Actions::get(&m.v);
    m.create("Bank");
    m.wait_for("premium", |m| m.e().get_premium());

    // An attachment, with a name Windows does not fully accept.
    let invoice = m.folder.join("invoice ñ.pdf");
    let data: Vec<u8> = (0..200_000u32).map(|n| (n * 7 % 251) as u8).collect();
    std::fs::write(&invoice, &data).unwrap();
    m.press("Add attachment");
    m.idle(100);
    assert!(m.attachments().is_empty() && !m.e().get_busy());
    m.chooses(&invoice);
    m.press("Add attachment");
    m.wait_for("attachment", |m| m.attachments() == ["invoice ñ.pdf"]);
    m.notice("Attachment saved");
    assert_eq!(m.e().get_dialog(), "");
    m.snapshot("attachment");
    m.chooses(&invoice);
    m.press("Add attachment");
    m.wait_for("repeated", |m| {
        m.e().get_problem().contains("already has an attachment")
    });
    m.snapshot("repeated-attachment");
    let downloaded = m.folder.join("downloaded.pdf");
    m.chooses(&downloaded);
    m.press("Download invoice ñ.pdf");
    m.notice("File saved");
    assert_eq!(std::fs::read(&downloaded).unwrap(), data);
    assert_eq!(m.e().get_problem(), "");
    assert!(m.e().get_rows().iter().all(|f| f.attachments));
    // With attachments, the item can still be edited and keeps them.
    m.remove_notices();
    m.press("Edit");
    m.write("Name", "New bank");
    m.press("Save");
    m.notice("Item saved");
    m.wait_for("still", |m| m.attachments().len() == 1);
    m.press("Delete attachment invoice ñ.pdf");
    m.snapshot("delete-attachment");
    a.invoke_confirm();
    m.wait_for("no attachments", |m| m.attachments().is_empty());
    m.notice("Attachment deleted");

    // Archive and back.
    a.invoke_archive();
    m.idle(30);
    assert_eq!(m.e().get_dialog(), "question");
    m.snapshot("archive");
    m.press("Cancel");
    assert_eq!(m.names(), ["New bank"]);
    a.invoke_archive();
    m.idle(30);
    a.invoke_confirm();
    m.notice("Item archived");
    m.wait_for("off the list", |m| m.names().is_empty());
    a.invoke_go_to("archive".into());
    m.wait_for("in the archive", |m| m.names() == ["New bank"]);
    a.invoke_view(m.e().get_rows().row_data(0).unwrap().id);
    m.wait_for("opened", |m| m.e().get_panel() == "view");
    m.snapshot("archived");
    m.press("Unarchive");
    m.notice("Item unarchived");
    m.wait_for("empty", |m| m.names().is_empty());

    // Text Send. First, what does not let it go ahead.
    a.invoke_go_to("sends".into());
    m.snapshot("send-empty");
    a.invoke_send_new(false);
    m.idle(50);
    m.press("Save");
    assert_eq!(m.e().get_problem(), "Name is required.");
    m.write("Name", "Wifi password");
    m.press("Save");
    assert!(m.e().get_problem().contains("The text to share is missing"));
    m.e().set_send_text("wifi ñ 🔐".into());
    m.e().set_send_who(2);
    m.idle(50);
    m.press("Save");
    assert_eq!(m.e().get_problem(), "The Send password is missing.");
    m.write("Password", "opens");
    m.write("Limit views", "0");
    m.press("Save");
    assert!(m.e().get_problem().contains("number above zero"));
    m.write("Limit views", "3");
    m.snapshot_of("send-new", PhysicalSize::new(1180, 1250));
    // Leaving without saving asks first.
    m.press("Cancel");
    assert_eq!(m.e().get_dialog(), "question");
    a.invoke_cancel();
    m.press("Save");
    m.notice("Send added");
    let link = m.e().get_send_link();
    assert!(link.starts_with("http://127.0.0.1:8087/#/send/"), "{link}");
    assert_eq!(m.e().get_send_password(), "");
    m.wait_for("in the list", |m| m.sends() == ["Wifi password"]);
    m.press("Copy link");
    assert_eq!(m.copied(), link.as_str());
    m.snapshot_of("send-created", PhysicalSize::new(1180, 1350));

    // Edit, and remove the password.
    m.write("Name", "Home wifi");
    m.e().set_send_deletion_choice(1);
    m.press("Save");
    m.notice("Send saved");
    m.wait_for("changed", |m| m.sends() == ["Home wifi"]);
    let detail = m.e().get_sends().row_data(0).unwrap().detail;
    assert!(detail.contains("With password"), "{detail}");
    assert_eq!(m.e().get_send_link(), link);
    m.remove_notices();
    m.press("Remove password");
    a.invoke_confirm();
    m.notice("Send saved");
    assert_eq!(m.e().get_send_protected(), 0);
    m.wait_for("without a password", |m| {
        !m.e()
            .get_sends()
            .row_data(0)
            .unwrap()
            .detail
            .contains("With password")
    });

    // Another device changes it while writing: it warns and does not overwrite.
    m.remove_notices();
    m.write("Name", "my data");
    let other = m.folder.join("other-device");
    let change = async move {
        let n = bitoxide_core::Engine::open(&other).unwrap();
        let server = bitoxide_core::Server::own(LOCAL).unwrap();
        let bitoxide_core::Step::LoggedIn(s) = n.log_in(&server, &email, &password).await.unwrap()
        else {
            panic!("does not log in")
        };
        s.sync(true).await.unwrap();
        let v = s.sends().await.unwrap().sends.remove(0).view;
        let change = bitoxide_core::send_item::SendEditRequest {
            name: "the other's data".into(),
            notes: None,
            view_type: bitoxide_core::send_item::SendViewType::Text(v.text.clone().unwrap()),
            max_access_count: None,
            disabled: false,
            hide_email: false,
            deletion_date: v.deletion_date,
            expiration_date: v.expiration_date,
            auth: bitoxide_core::send_item::AuthEdit::Preserve,
        };
        s.edit_send(&v, change).await.unwrap();
    };
    m.runtime.block_on(m.runtime.spawn(change)).unwrap();
    m.wait_for("reaches the list", |m| m.sends() == ["the other's data"]);
    assert_eq!(m.e().get_send_name(), "my data");
    m.press("Save");
    m.wait_for("conflict", |m| m.e().get_conflict());
    m.snapshot("send-conflict");
    a.invoke_view_new_version();
    a.invoke_confirm();
    m.wait_for("their data", |m| {
        !m.e().get_conflict() && m.e().get_send_name() == "the other's data"
    });
    assert_eq!(m.e().get_problem(), "");
    m.write("Name", "Home wifi");
    m.press("Save");
    m.notice("Send saved");

    // A file one.
    a.invoke_send_new(true);
    m.idle(50);
    m.write("Name", "Invoice");
    m.press("Save");
    assert!(m.e().get_problem().contains("Choose the file"));
    m.chooses(&invoice);
    m.press("Choose file");
    m.wait_for("chosen", |m| {
        m.e().get_send_file_name() == "invoice ñ.pdf (195.3 KB)"
    });
    m.press("Save");
    m.wait_for("uploaded", |m| m.sends() == ["Home wifi", "Invoice"]);
    assert_eq!(m.e().get_dialog(), "");
    m.canvas.set_size(PhysicalSize::new(1180, 760));
    m.idle(50);
    m.press("New Send");
    m.snapshot("send-list");
    m.key_press(Key::Escape);
    m.e().set_sends_text("invo".into());
    a.invoke_filter_sends();
    assert_eq!(m.sends(), ["Invoice"]);
    m.e().set_sends_text("".into());
    a.invoke_filter_sends();

    // The generator writes in the Send.
    a.invoke_send_new(false);
    m.idle(50);
    m.e().set_send_who(2);
    m.idle(50);
    m.press("Generate password");
    m.wait_for("generated-one", |m| m.e().get_generated() != "");
    let g = m.e().get_generated();
    a.invoke_use_generated();
    assert_eq!(m.e().get_send_password(), g);
    // Locking clears everything from the screen.
    a.invoke_lock();
    m.idle(50);
    assert_eq!(m.e().get_send_password(), "");
    assert!(m.sends().is_empty() && m.e().get_send_link() == "");
}

#[test]
#[ignore = "needs the test server"]
fn several_accounts() {
    let m = TestDesk::new("accounts");
    let a = Actions::get(&m.v);
    let (one, key_one) = m.inside();
    m.create("from the first");
    m.wait_for("written down", |m| m.active() == one);

    // Add another. Cancelling goes back to the previous one, without asking for the password again.
    a.invoke_account_add();
    m.idle(50);
    assert_eq!(m.e().get_screen(), "login");
    assert!(m.names().is_empty() && m.e().get_email() == "");
    m.snapshot("add");
    m.press("Cancel");
    m.wait_for("back again", |m| m.names() == ["from the first"]);
    a.invoke_account_add();
    m.idle(50);
    // The same one cannot be added twice.
    m.e().set_server_choice(2);
    m.e().set_log_in_with(0);
    m.idle(50);
    m.write("Email address", &one.to_uppercase());
    m.write("Master password", &key_one);
    m.press("Log in");
    m.wait_for("repeated", |m| {
        m.e().get_problem().contains("is already on this computer")
    });
    let (two, key_two) = m.inside();
    m.wait_for("written down", |m| m.active() == two);
    m.idle(300);
    assert!(m.names().is_empty());
    m.create("from the second");
    assert_eq!(m.opened(), 2);

    // There and back: each has its own.
    m.go_to_account(&one);
    assert_eq!(m.e().get_screen(), "vault");
    m.wait_for("their data", |m| m.names() == ["from the first"]);
    m.canvas.set_size(PhysicalSize::new(1180, 760));
    m.idle(50);
    m.press("Switch account");
    m.snapshot("account-list");
    m.key_press(Key::Escape);
    // With something half written, it asks.
    a.invoke_new(1);
    m.idle(50);
    m.write("Name", "halfway");
    let other = m.e().get_accounts().iter().find(|c| !c.active).unwrap().id;
    a.invoke_account_switch(other);
    assert_eq!(
        (m.e().get_dialog(), m.active()),
        ("question".into(), one.clone())
    );
    a.invoke_confirm();
    m.wait_for("switched", |m| m.names() == ["from the second"]);
    assert_eq!(m.e().get_panel(), "");

    // A change from another device also reaches the one out of view.
    let other = m.folder.join("other-device");
    let (email, password) = (one.clone(), key_one.clone());
    let job = m.runtime.spawn(async move {
        let n = bitoxide_core::Engine::open(&other).unwrap();
        let server = bitoxide_core::Server::own(LOCAL).unwrap();
        let bitoxide_core::Step::LoggedIn(s) = n.log_in(&server, &email, &password).await.unwrap()
        else {
            panic!("does not log in")
        };
        s.create_folder("from outside").await.unwrap();
        Arc::new(*s)
    });
    let s = m.runtime.block_on(job).unwrap();
    let theirs = |m: &TestDesk| {
        let accounts = m.app.accounts.borrow();
        let c = accounts.iter().find(|c| c.user == s.user()).unwrap();
        c.session.clone().unwrap()
    };
    m.wait_for("arrives by itself", |m| {
        let s = theirs(m);
        let read = m
            .runtime
            .spawn(async move { s.folders().await.unwrap().len() });
        m.runtime.block_on(read).unwrap() == 1
    });

    // Locking one does not lock the other. Being idle does.
    a.invoke_lock();
    m.wait_for("locked", |m| m.opened() == 1);
    m.canvas.set_size(PhysicalSize::new(1180, 760));
    m.idle(50);
    m.press("Switch account");
    m.snapshot("locked");
    m.key_press(Key::Escape);
    m.go_to_account(&one);
    assert_eq!(m.e().get_screen(), "vault");
    let a_lot = system::clock() + Duration::from_secs(5 * 3600);
    m.app.watch_idle(a_lot, None);
    m.wait_for("all", |m| m.opened() == 0);
    assert_eq!(m.e().get_screen(), "locked");
    m.go_to_account(&two);
    assert_eq!(m.e().get_screen(), "locked");
    m.write("Master password", &key_one);
    m.press("Unlock");
    m.wait_for("is not theirs", |m| m.e().get_problem() != "");
    m.write("Master password", &key_two);
    m.press("Unlock");
    m.wait_for("opened", |m| m.names() == ["from the second"]);

    // The one out of view is logged out from another device.
    m.go_to_account(&one);
    m.write("Master password", &key_one);
    m.press("Unlock");
    m.wait_for("opened", |m| m.names() == ["from the first"]);
    m.go_to_account(&two);
    let (s, password) = (s.clone(), key_one.clone());
    let throw_out =
        async move { bitoxide_core::test_accounts::log_everyone_out(&s, &password).await };
    m.runtime.block_on(m.runtime.spawn(throw_out)).unwrap();
    m.wait_for("is no longer there", |m| {
        m.e().get_accounts().iter().count() == 1
    });
    assert_eq!(
        (m.active(), m.names()),
        (two.clone(), vec!["from the second".to_owned()])
    );
    assert!(m.e().get_notice().starts_with(&*one));

    // Up to five. Logging out of one switches to another.
    for _ in 0..4 {
        a.invoke_account_add();
        m.idle(30);
        m.inside();
        m.idle(200);
    }
    a.invoke_account_add();
    assert!(m.e().get_notice().contains("five accounts") && !m.e().get_room_for_more());
    assert_eq!(m.e().get_screen(), "vault");
    let last = m.active();
    m.canvas.set_size(PhysicalSize::new(1180, 760));
    m.idle(50);
    m.press("Switch account");
    m.snapshot("five");
    m.key_press(Key::Escape);
    a.invoke_log_out();
    a.invoke_confirm();
    m.wait_for("four", |m| m.e().get_accounts().iter().count() == 4);
    m.wait_for("in another", |m| {
        m.active() != "" && m.e().get_screen() == "vault"
    });
    assert_ne!(m.active(), last);
}
