//! The list, the filters, the detail view, the folders and the trash.

use std::rc::Rc;

use bitoxide_core::{
    CollectionId, CoreError, OrganizationId, VaultItem,
    vault::{CipherId, CipherRepromptType, CipherType, CipherView, FolderId},
};
use slint::{Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel};

use crate::{
    FolderRowView, Row, State,
    app::{App, FolderRow, OpenItem},
    form::{self, ITEM_TYPES},
    system, texts,
    texts::t,
};

/// Just enough of each item for the list. The rest is requested when it is opened.
pub struct Summary {
    pub id: CipherId,
    pub name: String,
    detail: String,
    pub item_type: CipherType,
    pub folder: Option<FolderId>,
    pub favorite: bool,
    pub deleted: bool,
    pub archived: bool,
    pub organization: Option<OrganizationId>,
    pub collections: Vec<CollectionId>,
    attachments: bool,
    user: bool,
    password: bool,
    /// Where its icon comes from.
    site: String,
    /// Name, detail and websites, without accents or capitals.
    searchable: String,
    sort_key: String,
    /// It cannot be changed, or only its folder and favorite can.
    pub fixed: bool,
    pub own_only: bool,
    pub clonable: bool,
    pub deletable: bool,
    pub restorable: bool,
    /// It asks for the master password again.
    pub protected: bool,
    /// What can be copied from it: the key of each value and that of its name.
    pub copies: Vec<(String, &'static str)>,
    /// The key of the first website that can be opened, if any.
    pub website: String,
}

impl Summary {
    fn from_item(e: VaultItem) -> Option<Self> {
        let (fixed, own_only) = (e.read_only.is_some(), e.own_only());
        let v = e.view;
        let detail = form::subtitle(&v);
        let websites = v.login.iter().flat_map(|l| l.uris.iter().flatten());
        let mut searchable = format!("{}\n{detail}", v.name);
        for w in websites.filter_map(|u| u.uri.as_deref()) {
            searchable.push('\n');
            searchable.push_str(w);
        }
        Some(Self {
            id: v.id?,
            item_type: v.r#type,
            folder: v.folder_id,
            favorite: v.favorite,
            deleted: v.deleted_date.is_some(),
            archived: v.archived_date.is_some(),
            organization: v.organization_id,
            collections: v.collection_ids.clone(),
            attachments: v.attachments.as_ref().is_some_and(|a| !a.is_empty()),
            user: form::value(&v, "user").is_some(),
            password: form::value(&v, "password").is_some(),
            site: icon_site(&v),
            searchable: without_accents(&searchable),
            sort_key: without_accents(&v.name),
            name: v.name.clone(),
            detail,
            fixed,
            own_only,
            clonable: v.view_password && !v.partial,
            deletable: !v.partial && bitoxide_core::can_delete(&v),
            restorable: !v.partial && bitoxide_core::can_restore(&v),
            protected: v.reprompt != CipherRepromptType::None,
            copies: form::copy_choices(&v),
            website: form::first_website(&v).unwrap_or_default(),
        })
    }
}

/// The site of the first website, if it is on the internet.
fn icon_site(v: &bitoxide_core::vault::CipherView) -> String {
    let web = v.login.iter().flat_map(|l| l.uris.iter().flatten()).next();
    let web = web.and_then(|u| u.uri.as_deref());
    web.and_then(bitoxide_core::site_of).unwrap_or_default()
}

/// It comes from outside: its size is checked before opening it.
fn open_image(data: &[u8]) -> Option<SharedPixelBuffer<Rgba8Pixel>> {
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(1024);
    limits.max_image_height = Some(1024);
    limits.max_alloc = Some(16 * 1024 * 1024);
    let mut reader = image::ImageReader::new(std::io::Cursor::new(data));
    reader.limits(limits);
    let image = reader.with_guessed_format().ok()?.decode().ok()?;
    // At twice the size it is shown, so that zooming does not show.
    let image = image.thumbnail(64, 64).into_rgba8();
    Some(SharedPixelBuffer::clone_from_slice(
        image.as_raw(),
        image.width(),
        image.height(),
    ))
}

/// Lowercase and without the accents of Spanish and nearby languages.
pub fn without_accents(text: &str) -> String {
    text.chars()
        .flat_map(char::to_lowercase)
        .filter(|c| !('\u{300}'..='\u{36f}').contains(c))
        .map(|c| match c {
            'á' | 'à' | 'ä' | 'â' | 'ã' | 'å' => 'a',
            'é' | 'è' | 'ë' | 'ê' => 'e',
            'í' | 'ì' | 'ï' | 'î' => 'i',
            'ó' | 'ò' | 'ö' | 'ô' | 'õ' => 'o',
            'ú' | 'ù' | 'ü' | 'û' => 'u',
            'ñ' => 'n',
            'ç' => 'c',
            c => c,
        })
        .collect()
}

fn texts_model(v: impl IntoIterator<Item = String>) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from_iter(v.into_iter().map(SharedString::from)))
}

impl App {
    /// Option lists, which depend on the language and the folders.
    pub fn put_options(&self) {
        let mut item_types = vec![t("allItems")];
        item_types.extend(ITEM_TYPES.iter().map(|x| t(x.1)));
        let mut folders = vec![t("allTheFolders"), t("noneFolder")];
        folders.extend(self.folders.borrow().iter().map(|c| c.name.clone()));
        let owners = self.owner_names();
        let edited_type = self.edit.borrow().as_ref().map(|e| e.draft.item_type());
        self.view(|e| {
            // Changing the option list must not change the selection.
            let (item_type, folder) = (e.get_item_type(), e.get_folder());
            e.set_item_types(texts_model(item_types));
            e.set_folders(texts_model(folders));
            e.set_item_type(item_type);
            e.set_folder(folder);
            let owner = e.get_owner();
            e.set_owners(texts_model(owners));
            e.set_owner(owner);
            let fields = form::types_of_field(edited_type.unwrap_or(CipherType::Login));
            e.set_field_types(texts_model(fields));
        });
        self.show_detail();
    }

    /// Reads this device's vault again.
    pub fn reload(&self) {
        let Some(s) = self.session() else { return };
        let work = async move {
            let list = s.items().await?;
            let folders = s.folders().await?;
            let unknown = list.unknown_items;
            let mut summary: Vec<_> = list
                .items
                .into_iter()
                .filter_map(Summary::from_item)
                .collect();
            summary.sort_by(|a, b| {
                a.sort_key
                    .cmp(&b.sort_key)
                    .then_with(|| a.name.cmp(&b.name))
            });
            let mut folders: Vec<_> = folders
                .into_iter()
                .filter_map(|c| {
                    Some(FolderRow {
                        id: c.view.id?,
                        name: c.view.name,
                        damaged: c.damaged,
                    })
                })
                .collect();
            folders.sort_by_key(|c| without_accents(&c.name));
            let sends = s.sends().await?;
            let shared = (
                s.organizations().await,
                s.collections().await?,
                s.policies().await,
            );
            let premium = s.premium().await;
            Ok((summary, folders, unknown, sends, premium, shared))
        };
        self.job(work, |app, r| match r {
            Ok((list, folders, unknown, sends, premium, (orgs, collections, policies))) => {
                app.receive_shared(orgs, collections, policies);
                app.receive(list, folders);
                app.receive_sends(sends);
                app.view(|e| {
                    e.set_unknown_items(unknown as i32);
                    e.set_premium(premium);
                });
                app.set_time();
            }
            Err(CoreError::Locked) => {}
            Err(f) => app.problem(&f),
        });
    }

    #[cfg(test)]
    pub fn test_list(&self, items: Vec<VaultItem>) {
        self.receive(
            items.into_iter().filter_map(Summary::from_item).collect(),
            vec![],
        );
    }

    fn receive(&self, list: Vec<Summary>, folders: Vec<FolderRow>) {
        // The folder chosen in the filter may have moved or be gone.
        let selected = usize::try_from(self.view(|e| e.get_folder())).unwrap_or(0);
        let new = if selected < 2 {
            selected
        } else {
            let id = self.folders.borrow().get(selected - 2).map(|c| c.id);
            let index = folders.iter().position(|c| Some(c.id) == id);
            index.map_or(0, |i| i + 2)
        };
        *self.list.borrow_mut() = list;
        *self.folders.borrow_mut() = folders;
        self.view(|e| e.set_folder(new as i32));
        self.put_options();
        self.filter_items();
        self.refresh_open_item();
    }

    pub fn filter_items(&self) {
        let folders = self.folders.borrow();
        let list = self.list.borrow();
        let marked = self.marked.borrow().clone();
        let folder_name = |id: Option<FolderId>| {
            let c = folders.iter().find(|c| Some(c.id) == id);
            c.map(|c| c.name.clone()).unwrap_or_default()
        };
        let (section, text, item_type, folder, favorites) = self.view(|e| {
            (
                e.get_section(),
                without_accents(e.get_search_text().trim()),
                e.get_item_type(),
                e.get_folder(),
                e.get_favorites_only(),
            )
        });
        let owner = self.chosen_owner();
        let words: Vec<&str> = text.split_whitespace().collect();
        let item_type = usize::try_from(item_type - 1)
            .ok()
            .and_then(|i| ITEM_TYPES.get(i));
        let rows: Vec<Row> = list
            .iter()
            .filter(|r| match &*section {
                "trash" => r.deleted,
                "archive" => r.archived && !r.deleted,
                _ => !r.deleted && !r.archived,
            })
            .filter(|r| item_type.is_none_or(|t| t.0 == r.item_type))
            .filter(|r| match folder {
                0 => true,
                // A folder that no longer exists counts as none.
                1 => !folders.iter().any(|c| Some(c.id) == r.folder),
                n => folders
                    .get(n as usize - 2)
                    .is_some_and(|c| Some(c.id) == r.folder),
            })
            .filter(|r| !favorites || r.favorite)
            .filter(|r| owner.includes(r))
            .filter(|r| words.iter().all(|p| r.searchable.contains(p)))
            .map(|r| Row {
                id: r.id.to_string().into(),
                name: r.name.clone().into(),
                detail: r.detail.clone().into(),
                icon: ITEM_TYPES[form::type_position(r.item_type)].2.into(),
                site: r.site.clone().into(),
                folder: folder_name(r.folder).into(),
                favorite: r.favorite,
                attachments: r.attachments,
                organization: r.organization.is_some(),
                has_username: r.user,
                has_password: r.password,
                marked: marked.contains(&r.id),
            })
            .collect();
        let count = |c: &FolderRow| {
            let inside = list.iter().filter(|r| r.folder == Some(c.id));
            inside.filter(|r| !r.deleted && !r.archived).count()
        };
        let views: Vec<_> = folders
            .iter()
            .map(|c| FolderRowView {
                id: c.id.to_string().into(),
                name: c.name.clone().into(),
                item_count: count(c) as i32,
                damaged: c.damaged,
            })
            .collect();
        self.view(|e| {
            e.set_total(rows.len() as i32);
            e.set_rows(ModelRc::new(VecModel::from(rows)));
            e.set_folder_list(ModelRc::new(VecModel::from(views)));
        });
        self.keep_marked_in_view();
    }

    pub fn go_to(&self, section: SharedString) {
        self.if_no_changes(move |app| {
            app.drop_panel();
            app.view(|e| {
                e.set_problem("".into());
                e.set_section(section);
                e.set_search_text("".into());
                e.set_item_type(0);
                e.set_folder(0);
                e.set_owner(0);
                e.set_favorites_only(false);
            });
            app.filter_items();
        });
    }

    // -----------------------------------------------------------------------------------------
    // Detail view

    pub fn view_item(&self, id: SharedString) {
        let already = self.view(|e| e.get_selected() == id && e.get_panel() == "view");
        let Ok(id) = id.parse::<CipherId>() else {
            return;
        };
        if already {
            return;
        }
        self.open_then(id, |_| {});
    }

    /// Opens an item, asking for the master password if it wants it, and then does something.
    pub fn open_then(&self, id: CipherId, then_do: impl FnOnce(&Rc<App>) + 'static) {
        if self.open_id() == Some(id) && self.view(|e| e.get_panel()) == "view" {
            return then_do(&self.me());
        }
        self.if_no_changes(move |app| {
            app.drop_panel();
            app.view(|e| e.set_selected(id.to_string().into()));
            app.with_permission(id, move |app, item| {
                *app.open_item.borrow_mut() = Some(OpenItem { id, item });
                app.view(|e| e.set_panel("view".into()));
                app.show_detail();
                then_do(app);
            });
        });
    }

    /// Reads an item. If it asks for the master password again, that must be given first.
    fn with_permission(&self, id: CipherId, then_do: impl FnOnce(&Rc<App>, VaultItem) + 'static) {
        let Some(s) = self.session() else { return };
        self.job(async move { s.item(id).await }, move |app, r| match r {
            // Another one was chosen while reading: this one is no longer of interest.
            Ok(_) if app.view(|e| e.get_selected()) != id.to_string() => {}
            Ok(item) if item.view.reprompt == CipherRepromptType::None => {
                then_do(app, item);
            }
            Ok(item) => {
                *app.after_password.borrow_mut() = Some(Box::new(move |app| then_do(app, item)));
                app.view(|e| {
                    e.set_problem("".into());
                    e.set_dialog("password".into());
                });
            }
            Err(f) => app.problem(&f),
        });
    }

    /// After a change in the vault, what is shown on the right is brought up to date.
    fn refresh_open_item(&self) {
        let id = self.open_item.borrow().as_ref().map(|a| a.id);
        let (Some(id), Some(s)) = (id, self.session()) else {
            return;
        };
        if self.edit.borrow().is_some() {
            return;
        }
        self.job(async move { s.item(id).await }, move |app, r| {
            if app.edit.borrow().is_some() {
                return;
            }
            let other = app.open_item.borrow().as_ref().is_none_or(|a| a.id != id);
            match r {
                _ if other => {}
                Ok(item) => {
                    // If it went into or out of the trash or the archive, it is no longer in this
                    // list.
                    let before = app.open_item.borrow().as_ref().map(which_list);
                    let new = OpenItem { id, item };
                    if before != Some(which_list(&new)) {
                        return app.drop_panel();
                    }
                    *app.open_item.borrow_mut() = Some(new);
                    app.show_detail();
                }
                Err(_) => app.drop_panel(),
            }
        });
    }

    pub fn show_detail(&self) {
        let open_item = self.open_item.borrow();
        let Some(a) = open_item.as_ref() else { return };
        if self.edit.borrow().is_some() {
            return;
        }
        let v = &a.item.view;
        let revealed = self.revealed.borrow();
        let sections = form::detail(v, &|c| revealed.contains(c));
        let folders = self.folders.borrow();
        let folder = folders.iter().find(|c| Some(c.id) == v.folder_id);
        let folder = folder.map_or_else(|| t("noneFolder"), |c| c.name.clone());
        let suspended = v.organization_id.is_some_and(|o| !self.is_active(o));
        let reason = if suspended {
            Some(t("suspendedOrganization"))
        } else {
            a.item.read_only.map(texts::reason)
        };
        let own = !suspended && a.item.own_only();
        let deletable = !suspended && !v.partial && bitoxide_core::can_delete(v);
        let restorable = !suspended && !v.partial && bitoxide_core::can_restore(v);
        let shareable = reason.is_none() && self.can_share(v.organization_id);
        let whose = self.whose(v);
        let old_count = v.password_history.as_ref().map_or(0, Vec::len);
        let item_type = ITEM_TYPES[form::type_position(v.r#type)];
        let expired = form::card_expired(v, chrono::Local::now().date_naive());
        self.view(|e| {
            e.set_card_expired(expired);
            e.set_panel_title(t(item_type.1).into());
            e.set_name(v.name.clone().into());
            e.set_icon(item_type.2.into());
            e.set_site(icon_site(v).into());
            e.set_folder_name(folder.into());
            e.set_favorite(v.favorite);
            e.set_deleted(v.deleted_date.is_some());
            e.set_archived(v.archived_date.is_some());
            e.set_read_only(reason.unwrap_or_default().into());
            e.set_personal_fields_only(own);
            e.set_deletable(deletable);
            e.set_restorable(restorable);
            e.set_shareable(shareable);
            e.set_clonable(v.view_password && !v.partial);
            e.set_in_organization(v.organization_id.is_some());
            e.set_whose(whose.into());
            e.set_old_password_count(if v.view_password { old_count as i32 } else { 0 });
            e.set_sections(ModelRc::new(VecModel::from(sections)));
        });
        self.set_attachments(v.attachments.as_ref());
        drop((open_item, revealed, folders));
        self.set_code();
    }

    /// Computes the one-time code of the open item.
    pub fn set_code(&self) {
        let key = self.open_item.borrow().as_ref().and_then(|a| {
            let key = form::value(&a.item.view, "totp")?;
            self.edit.borrow().is_none().then_some(key)
        });
        let Some(key) = key else { return };
        let (text, remaining, part) = match bitoxide_core::code(&key) {
            Ok(c) => {
                let period = i64::from(c.period.max(1));
                let remaining = period - chrono::Utc::now().timestamp() % period;
                (
                    split_up(&c.code),
                    remaining,
                    remaining as f32 / period as f32,
                )
            }
            Err(_) => (t("badCode"), 0, 0.),
        };
        self.view(|e| {
            e.set_code(text.into());
            e.set_code_seconds_left(remaining as i32);
            e.set_code_fraction(part);
        });
    }

    fn open_value(&self, key: &str) -> Option<String> {
        let open_item = self.open_item.borrow();
        value_to_copy(&open_item.as_ref()?.item.view, key)
    }

    pub fn copy_value(&self, key: SharedString) {
        match self.open_value(&key) {
            Some(v) => self.copy(&v),
            None => self.notify(&t("noDetailsToCopy")),
        }
    }

    /// Copies from an item in the list, without opening it.
    pub fn copy_from(&self, id: SharedString, what: SharedString) {
        let Ok(id) = id.parse::<CipherId>() else {
            return;
        };
        if self.open_item.borrow().as_ref().is_some_and(|a| a.id == id) {
            return self.copy_value(what);
        }
        self.if_no_changes(move |app| {
            if app.open_item.borrow().is_some() || app.edit.borrow().is_some() {
                app.drop_panel();
            }
            app.view(|e| e.set_selected(id.to_string().into()));
            app.with_permission(id, move |app, e| match value_to_copy(&e.view, &what) {
                Some(v) => app.copy(&v),
                None => app.notify(&t("noDetailsToCopy")),
            });
        });
    }

    pub fn reveal(&self, key: SharedString) {
        {
            let mut v = self.revealed.borrow_mut();
            if !v.remove(&*key) {
                v.insert(key.to_string());
            }
        }
        // Only that row changes: this way the keyboard focus stays where it was.
        let open_item = self.open_item.borrow();
        let Some(a) = open_item.as_ref() else { return };
        let visible = self.revealed.borrow().contains(&*key);
        let value = form::value(&a.item.view, &key).unwrap_or_default();
        let sections = self.view(|e| e.get_sections());
        for s in sections.iter() {
            for (i, mut d) in s.data.iter().enumerate() {
                if d.key == key {
                    d.visible = visible;
                    d.value = if visible { (&value).into() } else { "".into() };
                    s.data.set_row_data(i, d);
                    return;
                }
            }
        }
    }

    pub fn open(&self, key: SharedString) {
        let web = self.open_value(&key);
        match web.and_then(|w| form::web_address(&w)) {
            Some(w) => self.browser(&w),
            None => self.notify(&t("badWebsite")),
        }
    }

    /// A page of the account's web server.
    pub fn open_website(&self, part: SharedString) {
        let server = match &*self.view(|e| e.get_screen()) {
            "login" => match self.view(|e| e.get_server_choice()) {
                0 => Some(bitoxide_core::Server::bitwarden_com()),
                1 => Some(bitoxide_core::Server::bitwarden_eu()),
                _ => None,
            },
            _ => self.server.borrow().clone(),
        };
        if let Some(s) = server {
            self.browser(&format!("{}/{part}", s.web()));
        }
    }

    /// The icon of a site. If it is not there it is requested, and the list is drawn again when it
    /// arrives. Only called with the rows in view.
    pub fn icon_of(&self, site: &str) -> slint::Image {
        if site.is_empty() || !self.settings.borrow().icons {
            return slint::Image::default();
        }
        if let Some(i) = self.icons.borrow().get(site) {
            return i.clone();
        }
        let Some(s) = self.session() else {
            return slint::Image::default();
        };
        self.icons
            .borrow_mut()
            .insert(site.to_owned(), slint::Image::default());
        #[cfg(test)]
        let for_testing = Some(self.test_icon.borrow().clone());
        #[cfg(not(test))]
        let for_testing: Option<Option<Vec<u8>>> = None;
        let (turn, requested) = (self.icon_slots.clone(), site.to_owned());
        let work = async move {
            let data = match for_testing {
                Some(d) => d?,
                None => {
                    let _turn = turn.acquire().await.ok()?;
                    let deadline = std::time::Duration::from_secs(15);
                    let r = tokio::time::timeout(deadline, s.icon(&requested)).await;
                    r.ok()?.ok()??
                }
            };
            Some((requested, open_image(&data)?))
        };
        self.job(work, |app, r| {
            if let Some((site, image)) = r {
                let image = slint::Image::from_rgba8(image);
                app.icons.borrow_mut().insert(site, image);
                app.view(|e| e.set_icons_arrived(e.get_icons_arrived() + 1));
            }
        });
        slint::Image::default()
    }

    pub fn open_browser(&self) {
        let web = self.view(|e| e.get_browser_url());
        if !web.is_empty() {
            self.browser(&web);
        }
    }

    pub fn support(&self) {
        self.browser("https://ko-fi.com/roypara");
    }

    /// A page that is the same for every account.
    pub fn open_page(&self, web: SharedString) {
        self.browser(&web);
    }

    pub fn browser(&self, web: &str) {
        if let Some(opened) = &mut *self.opened_websites.borrow_mut() {
            opened.push(web.to_owned());
        } else {
            system::open_website(web);
        }
    }

    pub fn drop_panel(&self) {
        self.open_item.take();
        self.edit.take();
        self.open_send.take();
        self.revealed.borrow_mut().clear();
        self.view(|e| {
            e.set_panel("".into());
            e.set_selected("".into());
            e.set_problem("".into());
            e.set_conflict(false);
            e.set_code("".into());
            e.set_name("".into());
            e.set_sections(ModelRc::default());
            e.set_form(ModelRc::default());
            e.set_attachments(ModelRc::default());
            // What was written in a Send does not stay either.
            for delete in [
                State::set_send_name,
                State::set_send_text,
                State::set_send_file_name,
                State::set_send_emails,
                State::set_send_password,
                State::set_send_note,
                State::set_send_link,
            ] {
                delete(&e, "".into());
            }
        });
    }

    // -----------------------------------------------------------------------------------------
    // Trash

    pub fn open_id(&self) -> Option<CipherId> {
        self.open_item.borrow().as_ref().map(|a| a.id)
    }

    pub fn move_to_trash(&self) {
        let Some(id) = self.open_id() else { return };
        let (dialog, can) = self.view(|e| (e.get_dialog(), e.get_deletable()));
        if self.edit.borrow().is_some() || !dialog.is_empty() || !can {
            return;
        }
        if self.open_item.borrow().as_ref().is_some_and(deleted) {
            return self.delete();
        }
        self.ask_user(
            "deleteItem",
            "deleteItemConfirmation",
            "delete",
            true,
            move |app| {
                app.with_session(
                    move |s| async move { s.move_to_trash(vec![id]).await },
                    |app, ()| app.done("deletedItem"),
                );
            },
        );
    }

    pub fn restore(&self) {
        let Some(id) = self.open_id() else { return };
        self.with_session(
            move |s| async move { s.restore(vec![id]).await },
            |app, ()| app.done("restoredItem"),
        );
    }

    pub fn delete(&self) {
        let Some(id) = self.open_id() else { return };
        let text = "permanentlyDeleteItemConfirmation";
        self.ask_user(
            "deleteItemPermanently",
            text,
            "permanentlyDelete",
            true,
            move |app| {
                app.with_session(
                    move |s| async move { s.delete_forever(vec![id]).await },
                    |app, ()| app.done("permanentlyDeletedItem"),
                );
            },
        );
    }

    pub fn done(&self, notice: &str) {
        self.drop_panel();
        self.reload();
        self.notify(&t(notice));
    }

    // -----------------------------------------------------------------------------------------
    // Folders

    fn folder_dialog(&self, id: Option<FolderId>, name: &str) {
        self.edited_folder.set(id);
        self.view(|e| {
            e.set_problem("".into());
            e.set_folder_text(name.into());
            e.set_dialog("folder".into());
        });
    }

    pub fn folder_new(&self) {
        self.folder_dialog(None, "");
    }

    fn folder(&self, id: &str) -> Option<FolderRow> {
        let id = id.parse::<FolderId>().ok()?;
        self.folders.borrow().iter().find(|c| c.id == id).cloned()
    }

    pub fn folder_rename(&self, id: SharedString) {
        if let Some(c) = self.folder(&id) {
            self.folder_dialog(Some(c.id), &c.name);
        }
    }

    pub fn folder_save(&self, name: SharedString) {
        let name = name.trim().to_owned();
        if name.is_empty() {
            return self.view(|e| e.set_problem(t("nameRequired").into()));
        }
        let id = self.edited_folder.get();
        // The name that was shown, so that the core notices if another device changed it.
        let seen = self
            .folders
            .borrow()
            .iter()
            .find(|c| Some(c.id) == id)
            .cloned();
        let work = move |s: std::sync::Arc<bitoxide_core::Session>| async move {
            let Some(id) = id else {
                return s.create_folder(&name).await.map(|_| "addedFolder");
            };
            let all = s.folders().await?;
            let now = all.iter().find(|c| c.view.id == Some(id));
            let now = now.ok_or(CoreError::NotFound)?;
            if seen.is_some_and(|v| v.name != now.view.name) {
                return Err(CoreError::Conflict);
            }
            s.rename_folder(&now.view, &name).await?;
            Ok("editedFolder")
        };
        self.with_session(work, |app, notice| {
            app.view(|e| e.set_dialog("".into()));
            app.reload();
            app.notify(&t(notice));
        });
    }

    pub fn folder_delete(&self, id: SharedString) {
        let Some(c) = self.folder(&id) else { return };
        let text = "deleteFolderHelp";
        self.ask_user("deleteFolder", text, "delete", true, move |app| {
            app.with_session(
                move |s| async move { s.delete_folder(c.id).await },
                |app, ()| {
                    app.reload();
                    app.notify(&t("deletedFolder"));
                },
            );
        });
    }

    pub fn folder_view(&self, id: SharedString) {
        let position = {
            let all = self.folders.borrow();
            all.iter().position(|c| c.id.to_string() == *id)
        };
        self.view(|e| {
            e.set_section("all".into());
            e.set_folder(position.map_or(0, |p| p as i32 + 2));
            e.set_owner(0);
        });
        self.filter_items();
    }
}

/// Which list it is in: the normal one, the archive or the trash.
fn which_list(a: &OpenItem) -> (bool, bool) {
    (deleted(a), a.item.view.archived_date.is_some())
}

fn deleted(a: &OpenItem) -> bool {
    a.item.view.deleted_date.is_some()
}

/// For the one-time code, the code is copied, not the key that generates it.
fn value_to_copy(v: &CipherView, key: &str) -> Option<String> {
    let value = form::value(v, key)?;
    if key == "totp" {
        return bitoxide_core::code(&value).ok().map(|c| c.code);
    }
    Some(value)
}

/// `123456` reads better as `123 456`.
fn split_up(code: &str) -> String {
    if code.len() < 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return code.to_owned();
    }
    let (a, b) = code.split_at(code.len() / 2);
    format!("{a} {b}")
}
