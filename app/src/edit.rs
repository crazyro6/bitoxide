//! Creating and editing items.

use std::rc::Rc;

use bitoxide_core::{
    CoreError,
    vault::{CipherId, CipherView},
};
use slint::{Model, ModelRc, SharedString, VecModel};

use crate::{
    app::{App, Edit, OpenItem},
    form::{self, Draft, ITEM_TYPES, Written},
    texts::t,
};

impl App {
    /// What is written in the form right now.
    fn written(&self) -> Vec<Written> {
        let sections = self.view(|e| e.get_form());
        let fields = sections
            .iter()
            .flat_map(|s| s.fields.iter().collect::<Vec<_>>());
        fields
            .map(|c| Written {
                key: c.key.into(),
                text: c.value.into(),
                selected: c.selected,
                ticked: c.ticked,
            })
            .collect()
    }

    fn form_snapshot(&self) -> String {
        let public_key = self
            .edit
            .borrow()
            .as_ref()
            .map(|e| e.draft.missing_ssh_key());
        let mut r = format!("{public_key:?}");
        for e in self.written() {
            r += &format!(
                "{}\u{1}{}\u{1}{}{}\u{2}",
                e.key, e.text, e.selected, e.ticked
            );
        }
        r
    }

    pub fn has_changes(&self) -> bool {
        let before = self.edit.borrow().as_ref().map(|e| e.fingerprint.clone());
        before.is_some_and(|a| a != self.form_snapshot()) || self.send_with_changes()
    }

    /// Goes ahead if nothing written is lost. Otherwise, it asks.
    pub fn if_no_changes(&self, then_do: impl FnOnce(&Rc<App>) + 'static) {
        if self.has_changes() {
            let text = "unsavedChangesConfirmation";
            self.ask_user("unsavedChangesTitle", text, "discardChanges", true, then_do);
        } else {
            then_do(&self.me());
        }
    }

    pub fn new_item(&self, item_type: i32) {
        let Some(item_type) = usize::try_from(item_type - 1)
            .ok()
            .and_then(|i| ITEM_TYPES.get(i))
        else {
            return;
        };
        if self.forbidden_type(item_type.0) {
            return;
        }
        self.if_no_changes(move |app| {
            let (organization, collections) = app.owner_of_new_items();
            // It starts in the folder being viewed.
            let position = usize::try_from(app.view(|e| e.get_folder()) - 2).ok();
            let folder = position.and_then(|p| app.folders.borrow().get(p).map(|c| c.id));
            let favorite = app.view(|e| e.get_favorites_only());
            app.drop_panel();
            app.view(|e| e.set_section("all".into()));
            app.filter_items();
            let mut draft = Draft::new(item_type.0, folder, favorite);
            draft.organization = organization;
            draft.collections = collections;
            app.start_edit(None, draft, false);
        });
    }

    pub fn edit(&self) {
        if self.edit.borrow().is_some() {
            return;
        }
        let (fixed, own_only) = self.view(|e| (e.get_read_only(), e.get_personal_fields_only()));
        let view = {
            let open_item = self.open_item.borrow();
            let Some(a) = open_item.as_ref() else { return };
            let possible = fixed.is_empty() || own_only;
            if !possible || a.item.view.deleted_date.is_some() {
                return;
            }
            a.item.view.clone()
        };
        let draft = Draft::from_view(&view);
        self.start_edit(Some(view), draft, own_only);
    }

    /// Starts a new item equal to the open one. Passkeys are not copied.
    pub fn clone_item(&self) {
        let view = {
            let open_item = self.open_item.borrow();
            let Some(a) = open_item.as_ref() else { return };
            // A password that cannot be seen cannot be copied.
            if a.item.view.partial || !a.item.view.view_password {
                return;
            }
            a.item.view.clone()
        };
        if self.edit.borrow().is_some() || self.forbidden_type(view.r#type) {
            return;
        }
        let login = view.login.as_ref();
        let with_passkeys = login
            .and_then(|l| l.fido2_credentials.as_ref())
            .is_some_and(|f| !f.is_empty());
        let keep_going = move |app: &Rc<App>| app.start_clone(&view);
        if with_passkeys {
            let text = "passkeyNotCopiedAlert";
            self.ask_user("passkeyNotCopied", text, "clone", false, keep_going);
        } else {
            keep_going(&self.me());
        }
    }

    fn start_clone(&self, view: &CipherView) {
        let mut b = Draft::copy_of(view);
        let choices = self.choices();
        let fits =
            |o: &bitoxide_core::OrganizationId| choices.owners.iter().any(|d| d.0 == Some(*o));
        b.organization = view.organization_id.filter(fits);
        b.collections = view.collection_ids.clone();
        b.collections
            .retain(|c| choices.collections.iter().any(|x| x.1 == *c));
        if b.organization.is_none() {
            (b.organization, b.collections) = self.owner_of_new_items();
        }
        self.drop_panel();
        self.start_edit(None, b, false);
    }

    /// Changing the owner changes the collections that can be chosen.
    pub fn owner_changed(&self) {
        self.change_draft(false, |_| {});
    }

    fn start_edit(&self, before: Option<CipherView>, draft: Draft, own: bool) {
        let item_type = ITEM_TYPES[form::type_position(draft.item_type())];
        let title = if before.is_some() {
            "editItem"
        } else {
            "newItem"
        };
        *self.edit.borrow_mut() = Some(Edit {
            before,
            draft,
            own_only: own,
            fingerprint: String::new(),
        });
        self.put_options();
        self.show_form(&|_| false);
        self.view(|e| {
            e.set_problem("".into());
            e.set_conflict(false);
            e.set_panel_title(format!("{}: {}", t(title), t(item_type.1)).into());
            e.set_panel("edit".into());
        });
        let fingerprint = self.form_snapshot();
        if let Some(e) = &mut *self.edit.borrow_mut() {
            e.fingerprint = fingerprint;
        }
    }

    /// Draws the draft. Sections that do not change are left alone.
    fn show_form(&self, visible: &dyn Fn(&str) -> bool) {
        let choices = self.choices();
        let new_sections = match &*self.edit.borrow() {
            Some(e) if e.own_only => vec![e.draft.own_data(&choices, visible)],
            Some(e) => e.draft.sections(&choices, visible),
            None => return,
        };
        let model_id = self.view(|e| e.get_form());
        if model_id.row_count() != new_sections.len() {
            let model_id = ModelRc::new(VecModel::from(new_sections));
            return self.view(|e| e.set_form(model_id));
        }
        for (i, new) in new_sections.into_iter().enumerate() {
            let stale = model_id
                .row_data(i)
                .map(|s| s.fields.iter().collect::<Vec<_>>());
            let keys = |c: &[crate::FormField]| {
                let c = c.iter().map(|c| (c.key.clone(), c.value.clone(), c.kind));
                c.collect::<Vec<_>>()
            };
            let fields: Vec<_> = new.fields.iter().collect();
            if stale.is_none_or(|v| keys(&v) != keys(&fields)) {
                model_id.set_row_data(i, new);
            }
        }
    }

    /// Moves what was written to the draft. If something is wrong it says so and returns `false`.
    fn apply_form(&self) -> bool {
        let (written, choices) = (self.written(), self.choices());
        let r = match &mut *self.edit.borrow_mut() {
            Some(e) => e.draft.apply(&written, &choices),
            None => return false,
        };
        self.view(|e| e.set_problem(r.clone().err().unwrap_or_default().into()));
        r.is_ok()
    }

    fn change_draft(&self, hidden_fields: bool, change: impl FnOnce(&mut Draft)) {
        if !self.apply_form() {
            return;
        }
        let sections = self.view(|e| e.get_form());
        let visible_keys: Vec<_> = sections
            .iter()
            .flat_map(|s| s.fields.iter().collect::<Vec<_>>())
            .filter(|c| c.visible && !(hidden_fields && c.key.starts_with("field.")))
            .map(|c| c.key)
            .collect();
        if let Some(e) = &mut *self.edit.borrow_mut() {
            change(&mut e.draft);
        }
        self.show_form(&|c| visible_keys.iter().any(|v| v == c));
    }

    fn what_it_adds(&self, section: i32) -> SharedString {
        let sections = self.view(|e| e.get_form());
        let s = usize::try_from(section)
            .ok()
            .and_then(|i| sections.row_data(i));
        s.map(|s| s.add).unwrap_or_default()
    }

    pub fn add(&self, section: i32, kind: i32) {
        let web = self.what_it_adds(section) == "web";
        self.change_draft(false, |b| {
            if web {
                b.add_website();
            } else {
                b.add_field(usize::try_from(kind).unwrap_or(0));
            }
        });
    }

    pub fn remove(&self, section: i32, position: i32) {
        let sections = self.view(|e| e.get_form());
        let field = usize::try_from(section)
            .ok()
            .and_then(|i| sections.row_data(i))
            .and_then(|s| s.fields.row_data(usize::try_from(position).ok()?));
        let Some(field) = field else { return };
        let mut parts = field.key.split('.');
        let what = parts.next().unwrap_or_default();
        let Some(n) = parts.next().and_then(|n| n.parse().ok()) else {
            return;
        };
        // The numbers shift: what was visible could now be another hidden field.
        self.change_draft(true, |b| {
            if what == "uri" {
                b.remove_website(n);
            } else {
                b.remove_field(n);
            }
        });
    }

    pub fn key_new(&self) {
        self.with_session(
            |_| async { bitoxide_core::create_ssh_key() },
            |app, k| app.change_draft(false, |b| b.put_key(k)),
        );
    }

    pub fn key_pasted(&self) {
        let Some(text) = self.clipboard.borrow_mut().read() else {
            return self.view(|e| e.set_problem(t("badSshKey").into()));
        };
        let Some(_) = self.session() else { return };
        *self.key_to_open.borrow_mut() = Some(text);
        self.read_key(None);
    }

    /// The password of the pasted SSH key.
    pub fn key_with_password(&self, password: SharedString) {
        self.read_key(Some(password.into()));
    }

    fn read_key(&self, password: Option<String>) {
        let Some(text) = self.key_to_open.borrow().clone() else {
            return;
        };
        let read = async move { bitoxide_core::read_ssh_key(&text, password) };
        self.job(read, |app, r| match r {
            Ok(k) => {
                app.key_to_open.take();
                app.view(|e| {
                    e.set_problem("".into());
                    e.set_dialog("".into());
                });
                app.change_draft(false, |b| b.put_key(k));
            }
            Err(CoreError::KeyHasPassword) => app.view(|e| {
                e.set_problem("".into());
                e.set_dialog("key-password".into());
            }),
            Err(CoreError::BadFile(_)) => {
                app.view(|e| e.set_problem(t("sshKeyWrongPassword").into()));
            }
            Err(_) => app.view(|e| e.set_problem(t("badSshKey").into())),
        });
    }

    pub fn save(&self) {
        let (busy, conflict) = self.view(|e| (e.get_busy(), e.get_conflict()));
        if busy || conflict || !self.apply_form() {
            return;
        }
        if !self.has_changes()
            && self
                .edit
                .borrow()
                .as_ref()
                .is_some_and(|e| e.before.is_some())
        {
            return self.back_to_detail();
        }
        let no_personal_items = self.shared.borrow().policies.no_personal_items.is_some();
        let (before, after, request, own) = {
            let mut edit = self.edit.borrow_mut();
            let Some(e) = &mut *edit else { return };
            let missing = if e.draft.name.trim().is_empty() {
                Some("nameRequired")
            } else if e.draft.missing_ssh_key() {
                Some("missingSshKey")
            } else if e.before.is_none()
                && e.draft.organization.is_some()
                && e.draft.collections.is_empty()
            {
                Some("missingShared")
            } else if e.before.is_none() && e.draft.organization.is_none() && no_personal_items {
                Some("personalOwnershipSubmitError")
            } else {
                None
            };
            if let Some(f) = missing {
                return self.view(|e| e.set_problem(t(f).into()));
            }
            e.draft.clear();
            let after = e.before.as_ref().map(|a| e.draft.on_top_of(a));
            let request = e.draft.request();
            (e.before.clone(), after, request, e.own_only)
        };
        let new = |view| bitoxide_core::VaultItem {
            view,
            read_only: None,
        };
        self.with_session(
            move |s| async move {
                match (before, after) {
                    (Some(a), Some(d)) if own => {
                        let id = a.id.ok_or(bitoxide_core::CoreError::NotFound)?;
                        s.change_own_data(id, d.folder_id, d.favorite).await?;
                        Ok((s.item(id).await?, "editedItem"))
                    }
                    (Some(a), Some(d)) => s.edit(&a, d).await.map(|v| (new(v), "editedItem")),
                    _ => s.create(request).await.map(|v| (new(v), "addedItem")),
                }
            },
            |app, (item, notice)| {
                app.edit.take();
                app.notify(&t(notice));
                if let Some(id) = item.view.id {
                    app.show(id, item);
                }
                app.reload();
            },
        );
    }

    fn show(&self, id: CipherId, item: bitoxide_core::VaultItem) {
        self.revealed.borrow_mut().clear();
        *self.open_item.borrow_mut() = Some(OpenItem { id, item });
        self.show_detail();
        self.view(|e| {
            e.set_problem("".into());
            e.set_conflict(false);
            e.set_selected(id.to_string().into());
            e.set_panel("view".into());
            e.set_form(ModelRc::default());
        });
    }

    /// Stops editing and shows the item as it was.
    fn back_to_detail(&self) {
        self.edit.take();
        let open_item = self.open_item.take();
        match open_item {
            Some(a) => {
                self.show(a.id, a.item);
                // A change from another device may have arrived while editing.
                self.reload();
            }
            None => self.drop_panel(),
        }
    }

    /// The panel's X and the Cancel button.
    pub fn close_panel(&self) {
        let editing = self.edit.borrow().is_some();
        self.if_no_changes(move |app| {
            if editing {
                app.back_to_detail();
            } else {
                app.drop_panel();
            }
        });
    }

    /// After a conflict: what was written is discarded and what the server has is shown.
    pub fn view_new(&self) {
        if self.open_send.borrow().is_some() {
            return self.if_no_changes(|app| app.send_view_new());
        }
        self.if_no_changes(|app| {
            app.back_to_detail();
            app.sync(true);
        });
    }
}
