//! Organizations, driving the app: owner, collections, permissions and policies.

use bitoxide_core::test_accounts::{self, Permissions};

use super::*;

impl TestDesk {
    /// Does something with the core outside the window, as if it were another device.
    fn left_out<T: Send + 'static>(&self, f: impl Future<Output = T> + Send + 'static) -> T {
        self.runtime.block_on(self.runtime.spawn(f)).unwrap()
    }

    fn other_device(
        &self,
        folder: &str,
        email: &str,
        password: &str,
    ) -> Arc<bitoxide_core::Session> {
        let data = self.folder.join(folder);
        let (email, password) = (email.to_owned(), password.to_owned());
        self.left_out(async move {
            let n = bitoxide_core::Engine::open(&data).unwrap();
            let server = bitoxide_core::Server::own(LOCAL).unwrap();
            let r = n.log_in(&server, &email, &password).await.unwrap();
            let bitoxide_core::Step::LoggedIn(s) = r else {
                panic!("does not log in")
            };
            s.sync(true).await.unwrap();
            Arc::new(*s)
        })
    }

    fn owners(&self) -> Vec<String> {
        let all = self.e().get_owners();
        all.iter().map(|d| d.trim().to_owned()).collect()
    }

    /// Chooses in the vault filter.
    fn look(&self, name: &str) {
        let position = self.owners().iter().position(|d| d == name).unwrap();
        self.e().set_owner(position as i32);
        Actions::get(&self.v).invoke_filter_items();
    }

    /// Changes a form field by its key.
    fn put(&self, key: &str, change: impl FnOnce(&mut crate::FormField)) {
        for s in self.e().get_form().iter() {
            for (i, mut c) in s.fields.iter().enumerate() {
                if c.key.starts_with(key) {
                    change(&mut c);
                    s.fields.set_row_data(i, c);
                    return self.idle(30);
                }
            }
        }
        panic!("{key} is missing");
    }

    fn form_keys(&self) -> Vec<String> {
        let sections = self.e().get_form();
        let fields = sections.iter().flat_map(|s| {
            let c: Vec<_> = s.fields.iter().collect();
            c
        });
        fields.map(|c| c.key.into()).collect()
    }

    fn open_by_name(&self, name: &str) {
        let rows = self.e().get_rows();
        let f = rows.iter().find(|f| f.name == name).unwrap();
        Actions::get(&self.v).invoke_view(f.id);
        self.wait_for("opened", |m| {
            m.e().get_panel() == "view" && m.e().get_name() == name
        });
    }
}

#[test]
#[ignore = "needs the test server"]
fn organizations_on_screen() {
    let m = TestDesk::new("organizations");
    let a = Actions::get(&m.v);
    let (email, password) = m.inside();
    m.wait_for("list loaded", |m| m.e().get_synced() != "");
    // Without organizations none of this is on screen.
    assert!(m.owners().is_empty() && !m.e().get_shareable());
    m.create("Mine");

    // This account belongs to someone else's organization: it edits in one collection, views in the
    // other, and in the third organization it is the owner.
    let (owner_email, owner_password) = m.account();
    let owner = m.other_device("owner", &owner_email, &owner_password);
    let me = m.other_device("me", &email, &password);
    let (j, y) = (owner.clone(), me.clone());
    let company = m.left_out(async move {
        let o = test_accounts::organization(&j, "Company").await;
        let reading = Permissions {
            read_only: true,
            hide_passwords: true,
            ..Permissions::default()
        };
        o.add(&j, &y, &[(0, Permissions::default()), (1, reading)])
            .await;
        o
    });
    a.invoke_sync();
    m.wait_for("the organization arrives", |m| {
        m.owners() == ["All vaults", "My vault", "Company", "Main", "Team/Servers"]
    });

    // Create in the collection being viewed.
    m.look("Main");
    assert!(m.names().is_empty());
    a.invoke_new(1);
    m.idle(50);
    m.write("Name", "Office wifi");
    m.write("Password", "wifi-password");
    m.snapshot_of("new-shared", PhysicalSize::new(1180, 1000));
    m.press("Save");
    m.wait_for("saved", |m| m.names() == ["Office wifi"]);
    m.wait_for("whose", |m| m.e().get_whose() == "Company · Main");
    m.snapshot("shared");
    m.look("My vault");
    assert_eq!(m.names(), ["Mine"]);

    // Changing the owner in the form changes what can be chosen.
    m.look("All vaults");
    a.invoke_new(1);
    m.idle(50);
    m.write("Name", "Other");
    let with_folder = |m: &TestDesk| {
        let c = m.form_keys();
        c.iter().any(|c| c.starts_with("collection."))
    };
    assert!(!with_folder(&m));
    m.put("owner", |c| c.selected = 1);
    a.invoke_owner_changed();
    m.idle(30);
    assert!(with_folder(&m));
    m.put("collection.", |c| c.ticked = false);
    m.press("Save");
    assert!(m.e().get_problem().contains("at least one shared folder"));
    m.put("owner", |c| c.selected = 0);
    a.invoke_owner_changed();
    m.idle(30);
    assert!(!with_folder(&m));
    m.press("Save");
    m.wait_for("saved", |m| m.names().contains(&"Other".to_owned()));
    m.wait_for("own", |m| m.e().get_panel() == "view");
    assert_eq!(m.e().get_whose(), "");

    // Move one of its own to the organization.
    m.open_by_name("Mine");
    m.press("Move to organization");
    m.idle(50);
    m.snapshot("move");
    m.press("Move");
    m.notice("Moved to the organization");
    m.wait_for("already theirs", |m| m.e().get_whose() == "Company · Main");
    // Now the owner sees it, and also puts it where this account can only view.
    let (j, place) = (owner.clone(), company.collections.clone());
    m.left_out(async move {
        j.sync(true).await.unwrap();
        let all = j.items().await.unwrap().items;
        let e = all.into_iter().find(|e| e.view.name == "Mine").unwrap();
        j.put_in_collections(&e.view, place).await.unwrap();
    });
    m.wait_for("in both", |m| m.e().get_whose().contains("Servers"));
    m.press("Add to shared folder");
    m.idle(50);
    assert_eq!(m.e().get_share_locked(), "Team/Servers");
    m.snapshot("shared-folders");
    m.key_press(Key::Escape);

    // One that can only be viewed, and without seeing the password.
    let (j, org, place) = (owner.clone(), company.id, company.collections[1]);
    m.left_out(async move {
        let v = serde_json::json!({
            "organizationId": org, "collectionIds": [place], "folderId": null, "name": "Server",
            "notes": null, "favorite": false, "reprompt": 0,
            "type": { "login": { "username": "root", "password": "not-visible", "uris": null,
                "passwordRevisionDate": null, "totp": "JBSWY3DPEHPK3PXP",
                "autofillOnPageLoad": null, "fido2Credentials": null } },
            "fields": [{ "name": "is-hidden", "value": "not either", "type": 1, "linkedId": null }],
        });
        j.create(serde_json::from_value(v).unwrap()).await.unwrap();
    });
    m.wait_for("arrives", |m| m.names().contains(&"Server".to_owned()));
    m.open_by_name("Server");
    assert!(m.e().get_read_only().contains("You can only view it"));
    assert!(m.datum("Password").is_none() && m.datum("is-hidden").is_none());
    assert!(m.datum("Username").is_some());
    assert!(!m.any("Delete") && !m.any("Clone"));
    m.snapshot("read-only");
    a.invoke_move_to_trash();
    assert_eq!(m.e().get_dialog(), "");
    let id = m.e().get_selected();
    m.remove_notices();
    a.invoke_copy_from(id, "password".into());
    m.idle(50);
    assert_ne!(m.copied(), "not-visible");
    // The star and the folder can.
    m.press("Edit");
    m.idle(50);
    assert_eq!(m.form_keys(), ["folder", "favorite"]);
    m.snapshot("own-data");
    m.put("favorite", |c| c.ticked = true);
    m.press("Save");
    m.wait_for("with a star", |m| {
        m.e().get_panel() == "view" && m.e().get_favorite()
    });
    assert!(m.e().get_read_only().contains("You can only view it"));

    // Cloning one from the organization leaves it in the organization.
    m.open_by_name("Office wifi");
    m.press("Clone");
    m.idle(50);
    assert_eq!(m.form_keys()[0], "name");
    m.press("Save");
    m.wait_for("cloned", |m| {
        m.names().contains(&"Office wifi - Clone".to_owned())
    });
    m.wait_for("with the same", |m| m.e().get_whose() == "Company · Main");
    a.invoke_copy("password".into());
    assert_eq!(m.copied(), "wifi-password");

    // Policies: no personal items, no Send and passwords of 20.
    let j = owner.clone();
    m.left_out(async move {
        for (item_type, data) in [
            (3, serde_json::Value::Null),
            (5, serde_json::Value::Null),
            (6, serde_json::Value::Null),
            (
                2,
                serde_json::json!({ "minLength": 20, "useSpecial": true }),
            ),
        ] {
            company.policy(&j, item_type, data).await;
        }
    });
    a.invoke_sync();
    m.wait_for("policies", |m| {
        m.e().get_without_sends() && m.e().get_generator_policy()
    });
    a.invoke_send_new(false);
    m.idle(50);
    assert_ne!(m.e().get_panel(), "send");
    a.invoke_import_open();
    assert_eq!(m.e().get_dialog(), "");
    a.invoke_new(1);
    m.idle(50);
    m.put("owner", |c| {
        assert_eq!(c.options.row_count(), 1);
        assert_eq!(c.options.row_data(0).unwrap(), "Company");
    });
    a.invoke_close_panel();
    a.invoke_open_generator("".into(), "".into());
    m.e().set_length(8);
    a.invoke_generate();
    m.wait_for("long", |m| m.e().get_generated().chars().count() == 20);
    assert!(m.e().get_symbols());
    m.snapshot("generator-policy");
    m.key_press(Key::Escape);

    // Locking clears everything from the screen.
    a.invoke_lock();
    m.idle(50);
    assert!(m.owners().is_empty() && m.names().is_empty() && m.e().get_whose() == "");
}

#[test]
#[ignore = "needs the test server"]
fn lock_when_idle() {
    let m = TestDesk::new("idle");
    let a = Actions::get(&m.v);
    let (one, _) = m.inside();
    m.wait_for("list loaded", |m| m.e().get_synced() != "");
    a.invoke_account_add();
    m.idle(50);
    let (two, key_two) = m.inside();
    m.wait_for("written down", |m| m.active() == two);
    m.wait_for("list loaded", |m| m.e().get_synced() != "");

    // A custom timeout.
    a.invoke_view_settings();
    m.idle(50);
    m.e().set_setting_lock(crate::settings::CUSTOM);
    m.e().set_setting_minutes(7);
    a.invoke_save_settings();
    m.idle(50);
    m.snapshot("settings");
    m.key_press(Key::Escape);
    let past = |minutes: u64| system::clock() + Duration::from_secs(minutes * 60);
    m.app.watch_idle(past(6), None);
    assert_eq!(m.opened(), 2);
    // The organization of the one out of view asks for less: only that one locks.
    let user = m.app.accounts.borrow().iter().find_map(|c| {
        let s = c.session.as_ref()?;
        (Some(s.user()) != m.app.session().map(|s| s.user())).then(|| s.user())
    });
    let short = bitoxide_core::LockTimeout {
        minutes: Some(5),
        log_out: false,
        on_system_event: false,
    };
    m.app.limit_account(user.unwrap(), Some(short));
    m.app.watch_idle(past(6), None);
    m.wait_for("one", |m| m.opened() == 1);
    assert_eq!(m.e().get_screen(), "vault");

    // When the system locks, and not by time. Suspending is another option.
    let unlock = || {
        a.invoke_unlock(key_two.as_str().into());
        m.wait_for("opened", |m| m.e().get_screen() == "vault");
    };
    m.e().set_setting_lock(crate::settings::CUSTOM + 3);
    a.invoke_save_settings();
    m.app.watch_idle(past(600), None);
    m.app.on_system_event(system::SystemEvent::Suspended);
    m.app.on_system_event(system::SystemEvent::Idle);
    m.idle(50);
    assert_eq!(m.e().get_screen(), "vault");
    m.app.on_system_event(system::SystemEvent::ScreenLocked);
    m.wait_for("locked", |m| m.opened() == 0);
    assert_eq!(m.e().get_screen(), "locked");
    unlock();
    // If the organization requires it, the choice does not matter.
    m.e().set_setting_lock(crate::settings::CUSTOM);
    a.invoke_save_settings();
    m.app.on_system_event(system::SystemEvent::ScreenLocked);
    m.idle(50);
    assert_eq!(m.e().get_screen(), "vault");
    let active = m.app.session().unwrap().user();
    let on_system_event = bitoxide_core::LockTimeout {
        minutes: None,
        log_out: false,
        on_system_event: true,
    };
    m.app.limit_account(active, Some(on_system_event));
    m.app.on_system_event(system::SystemEvent::ScreenLocked);
    m.wait_for("locked", |m| m.opened() == 0);
    m.app.limit_account(active, None);
    unlock();

    // Logging out instead of locking: the locked one stays as it is.
    m.e().set_setting_on_lock(1);
    a.invoke_save_settings();
    m.app.watch_idle(past(8), None);
    m.wait_for("the other one remains", |m| {
        m.e().get_accounts().iter().count() == 1 && m.active() == one
    });
    assert_eq!(m.e().get_screen(), "locked");
}
