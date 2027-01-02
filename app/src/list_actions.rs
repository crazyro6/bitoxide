//! What can be done from the list without opening an item: its menu, and acting on several at once.

use std::{rc::Rc, sync::Arc};

use bitoxide_core::{CoreResult, Session, vault::CipherId};
use slint::{Model, ModelRc, SharedString, VecModel};

use crate::{CopyChoice, ItemMenu, app::App, form, texts::t, vault::Summary};

/// The most the official app sends at once.
const BATCH: usize = 500;

/// What is done to the ticked items.
#[derive(Clone, Copy, PartialEq)]
enum Bulk {
    Folder,
    Archive,
    Unarchive,
    Trash,
    Restore,
    Delete,
}

impl App {
    // -----------------------------------------------------------------------------------------
    // Menu of an item

    /// Fills the menu in just before it opens.
    pub fn prepare_menu(&self, id: SharedString) {
        let list = self.list.borrow();
        let Some(r) = list.iter().find(|r| r.id.to_string() == *id) else {
            return;
        };
        let active = self.reachable(r);
        let copies = r.copies.iter().map(|(key, label)| CopyChoice {
            key: key.into(),
            label: t(label).into(),
        });
        let menu = ItemMenu {
            id,
            favorite: r.favorite,
            deleted: r.deleted,
            archived: r.archived,
            editable: active && (!r.fixed || r.own_only),
            changeable: active && !r.fixed,
            clonable: r.clonable,
            shareable: active && !r.fixed && self.can_share(r.organization),
            in_organization: r.organization.is_some(),
            deletable: active && r.deletable,
            restorable: active && r.restorable,
            website: r.website.clone().into(),
            copies: ModelRc::new(VecModel::from_iter(copies)),
        };
        self.view(|e| e.set_menu(menu));
    }

    /// Does something to an item of the list that may not be open.
    pub fn choose_in_menu(&self, id: SharedString, what: SharedString) {
        let Ok(id) = id.parse::<CipherId>() else {
            return;
        };
        let then_do: fn(&Rc<App>) = match &*what {
            "view" => |_| {},
            "edit" => |app| app.edit(),
            "clone" => |app| app.clone_item(),
            "share" => |app| app.share_open(),
            "archive" => |app| app.archive(),
            "unarchive" => |app| app.unarchive(),
            "trash" => |app| app.move_to_trash(),
            "restore" => |app| app.restore(),
            "delete" => |app| app.delete(),
            "favorite" => return self.change_favorite(id),
            _ => return,
        };
        self.open_then(id, then_do);
    }

    fn change_favorite(&self, id: CipherId) {
        self.with_session(
            move |s| async move {
                let v = s.item(id).await?.view;
                s.change_own_data(id, v.folder_id, !v.favorite).await
            },
            |app, ()| app.reload(),
        );
    }

    /// Opens the website of an item of the list. Addresses are never behind the master password.
    pub fn open_from(&self, id: SharedString, key: SharedString) {
        let Ok(id) = id.parse::<CipherId>() else {
            return;
        };
        self.with_session(
            move |s| async move { s.item(id).await },
            move |app, item| {
                let web = form::value(&item.view, &key);
                match web.and_then(|w| form::web_address(&w)) {
                    Some(w) => app.browser(&w),
                    None => app.notify(&t("badWebsite")),
                }
            },
        );
    }

    /// Whether the organization it belongs to lets it be used.
    fn reachable(&self, r: &Summary) -> bool {
        r.organization.is_none_or(|o| self.is_active(o))
    }

    // -----------------------------------------------------------------------------------------
    // Several at once

    /// Only what is in view can be ticked: nothing is changed without being seen.
    pub fn keep_marked_in_view(&self) {
        let visible: Vec<String> =
            self.view(|e| e.get_rows().iter().map(|r| r.id.into()).collect());
        let mut marked = self.marked.borrow_mut();
        if !marked.is_empty() {
            let visible: std::collections::HashSet<_> = visible.into_iter().collect();
            marked.retain(|id| visible.contains(&id.to_string()));
        }
        let count = marked.len() as i32;
        self.view(|e| e.set_marked_count(count));
    }

    fn draw_marked(&self) {
        let marked = self.marked.borrow();
        self.view(|e| {
            let rows = e.get_rows();
            for (i, mut r) in rows.iter().enumerate() {
                let yes = r.id.parse().is_ok_and(|id| marked.contains(&id));
                if r.marked != yes {
                    r.marked = yes;
                    rows.set_row_data(i, r);
                }
            }
            e.set_marked_count(marked.len() as i32);
        });
    }

    pub fn mark(&self, id: SharedString) {
        let Ok(id) = id.parse::<CipherId>() else {
            return;
        };
        {
            let mut marked = self.marked.borrow_mut();
            if !marked.remove(&id) {
                marked.insert(id);
            }
        }
        self.draw_marked();
    }

    pub fn mark_all(&self) {
        let rows = self.view(|e| e.get_rows());
        *self.marked.borrow_mut() = rows.iter().filter_map(|r| r.id.parse().ok()).collect();
        self.draw_marked();
    }

    pub fn unmark_all(&self) {
        self.marked.borrow_mut().clear();
        self.draw_marked();
    }

    /// A button of the bar that shows with something ticked.
    pub fn act_on_marked(&self, what: SharedString) {
        let what = match &*what {
            "folder" => Bulk::Folder,
            "archive" => Bulk::Archive,
            "unarchive" => Bulk::Unarchive,
            "trash" => Bulk::Trash,
            "restore" => Bulk::Restore,
            "delete" => Bulk::Delete,
            _ => return,
        };
        if what == Bulk::Archive && self.without_premium() {
            return;
        }
        let (ids, allowed, protected) = {
            let (list, marked) = (self.list.borrow(), self.marked.borrow());
            let chosen: Vec<_> = list.iter().filter(|r| marked.contains(&r.id)).collect();
            let can = |r: &&Summary| {
                self.reachable(r)
                    && match what {
                        Bulk::Trash => r.deletable && !r.deleted,
                        Bulk::Delete => r.deletable && r.deleted,
                        Bulk::Restore => r.restorable,
                        Bulk::Folder => !r.fixed || r.own_only,
                        Bulk::Archive | Bulk::Unarchive => !r.fixed,
                    }
            };
            (
                chosen.iter().map(|r| r.id).collect::<Vec<_>>(),
                chosen.iter().all(can),
                chosen.iter().any(|r| r.protected),
            )
        };
        if ids.is_empty() {
            return;
        }
        if !allowed {
            // All or none: leaving some out without saying so would look as if they were done.
            return self.view(|e| e.set_problem(t("markedNotAllowed").into()));
        }
        self.if_no_changes(move |app| {
            app.drop_panel();
            let then_do = move |app: &Rc<App>| app.confirm_marked(what, ids);
            if !protected {
                return then_do(app);
            }
            *app.after_password.borrow_mut() = Some(Box::new(then_do));
            app.view(|e| e.set_dialog("password".into()));
        });
    }

    fn confirm_marked(&self, what: Bulk, ids: Vec<CipherId>) {
        let (title, text, button) = match what {
            Bulk::Restore | Bulk::Unarchive => return self.change_marked(what, ids),
            Bulk::Folder => {
                let folders = self.folders.borrow();
                let names = folders
                    .iter()
                    .filter(|c| !c.damaged)
                    .map(|c| c.name.clone());
                let names = std::iter::once(t("noneFolder")).chain(names);
                let names = VecModel::from_iter(names.map(SharedString::from));
                *self.to_move.borrow_mut() = ids;
                return self.view(|e| {
                    e.set_problem("".into());
                    e.set_move_folders(ModelRc::new(names));
                    e.set_move_folder(0);
                    e.set_dialog("move".into());
                });
            }
            Bulk::Archive => ("archiveVerb", "archiveMarkedConfirmation", "archiveVerb"),
            Bulk::Trash => ("delete", "trashMarkedConfirmation", "delete"),
            Bulk::Delete => (
                "permanentlyDelete",
                "deleteMarkedConfirmation",
                "permanentlyDelete",
            ),
        };
        // A text that is not a key is shown as it is.
        let text = t(text).replace("$N$", &ids.len().to_string());
        let danger = what != Bulk::Archive;
        self.ask_user(title, &text, button, danger, move |app| {
            app.change_marked(what, ids);
        });
    }

    /// The button of the dialog that asks for the folder.
    pub fn move_marked(&self) {
        let ids = self.to_move.take();
        self.view(|e| e.set_dialog("".into()));
        if !ids.is_empty() {
            self.change_marked(Bulk::Folder, ids);
        }
    }

    fn change_marked(&self, what: Bulk, ids: Vec<CipherId>) {
        let Some(s) = self.session() else { return };
        let position = usize::try_from(self.view(|e| e.get_move_folder()) - 1).ok();
        let folder = position.and_then(|p| {
            let folders = self.folders.borrow();
            folders.iter().filter(|c| !c.damaged).nth(p).map(|c| c.id)
        });
        self.view(|e| {
            e.set_busy(true);
            e.set_problem("".into());
        });
        let count = ids.len();
        let work = async move {
            for part in ids.chunks(BATCH).map(<[_]>::to_vec) {
                match what {
                    Bulk::Folder => s.move_to_folder(part, folder).await?,
                    Bulk::Archive => s.archive(part).await?,
                    Bulk::Unarchive => s.unarchive(part).await?,
                    Bulk::Trash => s.move_to_trash(part).await?,
                    Bulk::Restore => s.restore(part).await?,
                    Bulk::Delete => s.delete_forever(part).await?,
                }
            }
            CoreResult::Ok(())
        };
        self.job(work, move |app, r| {
            app.view(|e| e.set_busy(false));
            // Even if it fails halfway, part of it may be done.
            app.reload();
            match r {
                Ok(()) => {
                    app.unmark_all();
                    app.notify(&t("markedDone").replace("$N$", &count.to_string()));
                }
                Err(f) => app.problem(&f),
            }
        });
    }

    // -----------------------------------------------------------------------------------------
    // Known breaches

    /// Looks for a password in the known breaches. Without one, that of the open item.
    pub fn check_password(&self, password: SharedString) {
        let password = if password.is_empty() {
            let open_item = self.open_item.borrow();
            let of_open = open_item.as_ref();
            of_open.and_then(|a| form::value(&a.item.view, "password"))
        } else {
            Some(password.into())
        };
        let Some(password) = password.map(zeroize::Zeroizing::new) else {
            return;
        };
        #[cfg(test)]
        let for_testing = Some(self.test_exposed.get());
        #[cfg(not(test))]
        let for_testing: Option<u32> = None;
        self.with_session(
            move |s: Arc<Session>| async move {
                match for_testing {
                    Some(times) => Ok(times),
                    None => s.times_exposed(&password).await,
                }
            },
            |app, times| {
                if times == 0 {
                    return app.notify(&t("passwordSafe"));
                }
                let text = t("exposedTimes").replace("$N$", &times.to_string());
                app.view(|e| {
                    // What was said about another one does not stay next to this.
                    e.set_notice("".into());
                    e.set_problem(text.into());
                });
            },
        );
    }
}
