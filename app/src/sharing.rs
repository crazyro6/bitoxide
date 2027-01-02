//! Archiving, attachments and Bitwarden Send.

use std::{future::Future, path::PathBuf, rc::Rc, sync::Arc};

use bitoxide_core::{
    BadFile, CoreError, CoreResult, SendItem, Sends, Session,
    send_item::{
        AuthEdit, AuthType, SendAddRequest, SendAuthType, SendEditRequest, SendFileView,
        SendTextView, SendType, SendViewType,
    },
    vault::{AttachmentView, CipherId},
};
use chrono::{DateTime, TimeDelta, Utc};
use slint::{Model, ModelRc, SharedString, VecModel};
use zeroize::Zeroizing;

use crate::{
    Attachment, SendRow,
    app::App,
    import_export::{lines, with},
    system::{self, Choose},
    texts::{self, t},
    vault::without_accents,
};

/// Hours until a Send is deleted.
const DEADLINES: [i64; 7] = [1, 24, 2 * 24, 3 * 24, 7 * 24, 14 * 24, 30 * 24];
const DEFAULT_DEADLINE: i32 = 4;

const ANYONE: i32 = 0;
const WITH_EMAIL: i32 = 1;
const WITH_PASSWORD: i32 = 2;

/// The Send being created or edited.
pub struct OpenSend {
    /// `None` if it is new.
    pub before: Option<SendItem>,
    file: Option<PathBuf>,
    /// The form as it was when opened, to tell whether there are changes.
    fingerprint: String,
}

async fn read_file(path: PathBuf) -> CoreResult<Zeroizing<Vec<u8>>> {
    let read = move || {
        measure(&path)?;
        let data = std::fs::read(&path).map_err(|e| CoreError::Other(e.into()))?;
        Ok(Zeroizing::new(data))
    };
    let r = tokio::task::spawn_blocking(read).await;
    r.map_err(|e| CoreError::Other(e.into()))?
}

fn measure(path: &std::path::Path) -> CoreResult<u64> {
    let data = std::fs::metadata(path).map_err(|e| CoreError::Other(e.into()))?;
    if data.len() > bitoxide_core::MAX_FILE {
        return Err(CoreError::BadFile(BadFile::TooLarge));
    }
    Ok(data.len())
}

fn size_text(bytes: u64) -> String {
    let b = bytes as f64;
    match bytes {
        0..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{:.1} KB", b / 1024.),
        _ => format!("{:.1} MB", b / 1_048_576.),
    }
}

fn name_of(path: &std::path::Path) -> String {
    let name = path.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

fn time(f: DateTime<Utc>) -> String {
    let f = f.with_timezone(&chrono::Local);
    f.format("%d/%m/%Y %H:%M").to_string()
}

/// Separated by commas, spaces or lines. `None` if any does not look like an email.
fn emails(text: &str) -> Option<Vec<String>> {
    let chunks = text.split(|c: char| c == ',' || c == ';' || c.is_whitespace());
    let all: Vec<String> = chunks
        .filter(|c| !c.is_empty())
        .map(str::to_lowercase)
        .collect();
    let ok = |c: &String| {
        c.split_once('@')
            .is_some_and(|(a, b)| !a.is_empty() && b.contains('.') && !b.contains('@'))
    };
    (!all.is_empty() && all.iter().all(ok)).then_some(all)
}

impl App {
    /// Like `with_session`, for what may take long: it covers the window until it finishes.
    fn slowly<T, F>(
        &self,
        title: &str,
        work: impl FnOnce(Arc<Session>) -> F,
        then_do: impl FnOnce(&Rc<App>, T) + 'static,
    ) where
        T: Send + 'static,
        F: Future<Output = CoreResult<T>> + Send + 'static,
    {
        let Some(s) = self.session() else { return };
        self.working(title);
        self.view(|e| e.set_problem("".into()));
        self.job(work(s), |app, r| {
            app.view(|e| {
                e.set_busy(false);
                e.set_dialog("".into());
            });
            match r {
                Ok(r) => then_do(app, r),
                Err(f) => app.problem(&f),
            }
        });
    }

    pub fn without_premium(&self) -> bool {
        let missing = !self.view(|e| e.get_premium());
        if missing {
            self.view(|e| e.set_problem(t("premiumRequiredDesc").into()));
        }
        missing
    }

    // -----------------------------------------------------------------------------------------
    // Archive

    pub fn archive(&self) {
        let Some(id) = self.open_id() else { return };
        if self.without_premium() {
            return;
        }
        let text = "archiveItemDialogContent";
        self.ask_user("archiveItem", text, "archiveVerb", false, move |app| {
            app.with_session(
                move |s| async move { s.archive(vec![id]).await },
                |app, ()| app.done("itemArchiveToast"),
            );
        });
    }

    pub fn unarchive(&self) {
        let Some(id) = self.open_id() else { return };
        self.with_session(
            move |s| async move { s.unarchive(vec![id]).await },
            |app, ()| app.done("itemUnarchivedToast"),
        );
    }

    // -----------------------------------------------------------------------------------------
    // Attachments

    pub fn set_attachments(&self, attachments: Option<&Vec<AttachmentView>>) {
        let rows = attachments.into_iter().flatten().filter_map(|a| {
            Some(Attachment {
                id: a.id.as_ref()?.into(),
                name: a.file_name.as_deref().unwrap_or_default().into(),
                size_text: a.size_name.as_deref().unwrap_or_default().into(),
                old: a.key.is_none(),
            })
        });
        let rows = ModelRc::new(VecModel::from_iter(rows));
        self.view(|e| e.set_attachments(rows));
    }

    fn attachment(&self, id: &str) -> Option<(CipherId, Attachment)> {
        let item = self.open_id()?;
        let a = self
            .view(|e| e.get_attachments())
            .iter()
            .find(|a| a.id == id)?;
        Some((item, a))
    }

    pub fn attachment_add(&self) {
        let Some(id) = self.open_id() else { return };
        if self.without_premium() {
            return;
        }
        self.view(|e| e.set_problem("".into()));
        let upload = move |app: &Rc<App>, path: PathBuf| {
            // Another item was opened while the file was being chosen.
            if app.open_id() != Some(id) {
                return;
            }
            let work = move |s: Arc<Session>| async move {
                let name = name_of(&path);
                let data = read_file(path).await?;
                s.attach(id, &name, &data).await
            };
            app.slowly("addAttachment", work, |app, ()| {
                app.reload();
                app.notify(&t("attachmentSaved"));
            });
        };
        self.choose(Choose::Any, upload, |_| {});
    }

    pub fn attachment_download(&self, attachment: SharedString) {
        let Some((id, a)) = self.attachment(&attachment) else {
            return;
        };
        let name = system::safe_name(&a.name);
        let extension = name.rsplit_once('.').map(|(_, e)| e.to_owned());
        let what = Choose::Save {
            name,
            extension: extension.unwrap_or_default(),
        };
        self.view(|e| e.set_problem("".into()));
        let download = move |app: &Rc<App>, path: PathBuf| {
            let work = move |s: Arc<Session>| async move {
                let data = s.download_attachment(id, &attachment).await?;
                bitoxide_core::save_file(&path, &data)
            };
            app.slowly("download", work, |app, ()| {
                app.notify(&t("attachmentDownloaded"));
            });
        };
        self.choose(what, download, |_| {});
    }

    pub fn attachment_delete(&self, attachment: SharedString) {
        let Some((id, _)) = self.attachment(&attachment) else {
            return;
        };
        let text = "deleteAttachmentConfirmation";
        self.ask_user("deleteAttachment", text, "delete", true, move |app| {
            app.with_session(
                move |s| async move { s.delete_attachment(id, &attachment).await },
                |app, ()| {
                    app.reload();
                    app.notify(&t("deletedAttachment"));
                },
            );
        });
    }

    pub fn attachment_renew(&self, attachment: SharedString) {
        let Some((id, _)) = self.attachment(&attachment) else {
            return;
        };
        let work = move |s: Arc<Session>| async move { s.renew_attachment(id, &attachment).await };
        self.slowly("fixEncryption", work, |app, ()| {
            app.reload();
            app.notify(&t("attachmentSaved"));
        });
    }

    // -----------------------------------------------------------------------------------------
    // Sends: the list

    pub fn receive_sends(&self, e: Sends) {
        let mut sends = e.sends;
        sends.sort_by_key(|e| without_accents(&e.view.name));
        *self.sends.borrow_mut() = sends;
        self.view(|v| v.set_unknown_sends(e.unknown as i32));
        self.show_sends();
        // The one being viewed is brought up to date, unless something written would be lost.
        let open = self.send_id();
        if let Some(id) = open
            && !self.has_changes()
        {
            let date = |e: &SendItem| e.view.revision_date;
            let before = self.open_send.borrow().as_ref().and_then(|e| {
                let a = e.before.as_ref()?;
                Some(date(a))
            });
            match self.send_item(&id) {
                Some(e) if Some(date(&e)) == before => {}
                Some(e) => self.open_send(Some(e), false),
                None => self.drop_panel(),
            }
        }
    }

    pub fn show_sends(&self) {
        let text = without_accents(self.view(|e| e.get_sends_text()).trim());
        let words: Vec<&str> = text.split_whitespace().collect();
        let now = Utc::now();
        let sends = self.sends.borrow();
        let rows = sends.iter().filter_map(|e| {
            let v = &e.view;
            let name = without_accents(&v.name);
            if !words.iter().all(|p| name.contains(p)) {
                return None;
            }
            let mut detail = format!("{}: {}", t("willBeDeleted"), time(v.deletion_date));
            let labels = [
                (v.has_password, "withPassword"),
                (v.auth_type == AuthType::Email, "specificPeople"),
                (v.expiration_date.is_some_and(|f| f <= now), "expired"),
                (
                    v.max_access_count.is_some_and(|m| v.access_count >= m),
                    "maxAccessCountReached",
                ),
                (v.disabled, "disabled"),
            ];
            for (_, a) in labels.iter().filter(|a| a.0) {
                detail += &format!(" · {}", t(a));
            }
            Some(SendRow {
                id: v.id?.to_string().into(),
                name: (&v.name).into(),
                detail: detail.into(),
                is_file: v.r#type == SendType::File,
            })
        });
        let rows = ModelRc::new(VecModel::from_iter(rows));
        self.view(|e| e.set_sends(rows));
    }

    fn send_item(&self, id: &str) -> Option<SendItem> {
        let sends = self.sends.borrow();
        let e = sends
            .iter()
            .find(|e| e.view.id.is_some_and(|i| i.to_string() == id));
        e.cloned()
    }

    fn send_id(&self) -> Option<String> {
        let open = self.open_send.borrow();
        let before = open.as_ref()?.before.as_ref()?;
        Some(before.view.id?.to_string())
    }

    pub fn send_copy(&self, id: SharedString) {
        if let Some(e) = self.send_item(&id) {
            self.copy(&e.link);
        }
    }

    pub fn send_delete(&self, id: SharedString) {
        let Some(send_id) = self.send_item(&id).and_then(|e| e.view.id) else {
            return;
        };
        let text = "deleteSendPermanentConfirmation";
        self.ask_user("deleteSend", text, "delete", true, move |app| {
            app.with_session(
                move |s| async move { s.delete_send(send_id).await },
                move |app, ()| {
                    if app.send_id().as_deref() == Some(&*id) {
                        app.drop_panel();
                    }
                    app.reload();
                    app.notify(&t("deletedSend"));
                },
            );
        });
    }

    // -----------------------------------------------------------------------------------------
    // Sends: the form

    pub fn send_new(&self, is_file: bool) {
        if self.prevented(|n| n.without_sends, "sendDisabledWarning") {
            return;
        }
        self.if_no_changes(move |app| {
            app.drop_panel();
            app.view(|e| {
                e.set_section("sends".into());
                e.set_send_is_file(is_file);
            });
            if !is_file || !app.without_premium() {
                app.open_send(None, is_file);
            }
        });
    }

    pub fn send_view(&self, id: SharedString) {
        if self.send_id().as_deref() == Some(&*id) {
            return;
        }
        self.if_no_changes(move |app| {
            app.drop_panel();
            if let Some(e) = app.send_item(&id) {
                app.open_send(Some(e), false);
            }
        });
    }

    fn open_send(&self, before: Option<SendItem>, is_file: bool) {
        let mut deadlines: Vec<String> = DEADLINES
            .iter()
            .map(|h| match h {
                1 => t("oneHour"),
                24 => t("oneDay"),
                h => with("nDays", (h / 24) as usize),
            })
            .collect();
        if let Some(e) = &before {
            deadlines.insert(0, time(e.view.deletion_date));
        }
        let v = before.as_ref().map(|a| &a.view);
        let text = v.and_then(|v| v.text.as_ref());
        let file = v.and_then(|v| v.file.as_ref()).map(|f| {
            let size_text = f.size_name.as_deref().unwrap_or_default();
            format!("{} ({size_text})", f.file_name)
        });
        let who = v.map_or(ANYONE, |v| match v.auth_type {
            AuthType::Email => WITH_EMAIL,
            _ if v.has_password => WITH_PASSWORD,
            _ => ANYONE,
        });
        self.view(|e| {
            e.set_problem("".into());
            e.set_conflict(false);
            e.set_panel_title(
                t(if v.is_some() {
                    "editSend"
                } else {
                    "createSend"
                })
                .into(),
            );
            e.set_selected(
                v.and_then(|v| v.id)
                    .map_or_else(SharedString::default, |i| i.to_string().into()),
            );
            e.set_send_link(before.as_ref().map(|a| &*a.link).unwrap_or_default().into());
            e.set_send_is_file(v.map_or(is_file, |v| v.r#type == SendType::File));
            e.set_send_read_only(
                before
                    .as_ref()
                    .and_then(|a| a.read_only)
                    .map(|m| {
                        t(if m.contains("item") {
                            "sendFromItem"
                        } else {
                            "readOnlyDamaged"
                        })
                    })
                    .unwrap_or_default()
                    .into(),
            );
            // Existing ones can only be copied and deleted.
            if e.get_without_sends() {
                e.set_send_read_only(t("sendDisabledWarning").into());
            }
            e.set_send_name(v.map(|v| &*v.name).unwrap_or_default().into());
            let content = text.and_then(|t| t.text.as_deref());
            e.set_send_text(content.unwrap_or_default().into());
            e.set_send_text_hidden(text.is_some_and(|t| t.hidden));
            e.set_send_file_name(file.unwrap_or_default().into());
            e.set_send_deletion_choices(lines(deadlines));
            e.set_send_deletion_choice(if v.is_some() { 0 } else { DEFAULT_DEADLINE });
            e.set_send_who(who);
            e.set_send_protected(who);
            e.set_send_emails(v.map(|v| v.emails.join(", ")).unwrap_or_default().into());
            e.set_send_password("".into());
            let max = v.and_then(|v| v.max_access_count).map(|m| m.to_string());
            e.set_send_max_views(max.unwrap_or_default().into());
            e.set_send_views(v.map_or(0, |v| v.access_count) as i32);
            let hide = v.is_some_and(|v| v.hide_email) && !e.get_send_with_email();
            e.set_send_hide_email(hide);
            let note = v.and_then(|v| v.notes.as_deref());
            e.set_send_note(note.unwrap_or_default().into());
            e.set_panel("send".into());
        });
        *self.open_send.borrow_mut() = Some(OpenSend {
            before,
            file: None,
            fingerprint: String::new(),
        });
        let fingerprint = self.send_snapshot();
        if let Some(e) = &mut *self.open_send.borrow_mut() {
            e.fingerprint = fingerprint;
        }
    }

    fn send_snapshot(&self) -> String {
        let file = self
            .open_send
            .borrow()
            .as_ref()
            .and_then(|e| e.file.clone());
        self.view(|e| {
            format!(
                "{file:?}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}",
                e.get_send_name(),
                e.get_send_text(),
                e.get_send_text_hidden(),
                e.get_send_deletion_choice(),
                e.get_send_who(),
                e.get_send_emails(),
                e.get_send_password(),
                e.get_send_max_views(),
                e.get_send_hide_email(),
                e.get_send_note(),
            )
        })
    }

    pub fn send_with_changes(&self) -> bool {
        let before = self
            .open_send
            .borrow()
            .as_ref()
            .map(|e| e.fingerprint.clone());
        before.is_some_and(|a| a != self.send_snapshot())
    }

    pub fn send_select(&self) {
        self.choose(
            Choose::Any,
            |app, path| match measure(&path) {
                Ok(bytes) => {
                    if let Some(e) = &mut *app.open_send.borrow_mut() {
                        let name = format!("{} ({})", name_of(&path), size_text(bytes));
                        app.view(|v| {
                            v.set_send_file_name(name.into());
                            v.set_problem("".into());
                        });
                        e.file = Some(path);
                    }
                }
                Err(f) => app.problem(&f),
            },
            |_| {},
        );
    }

    /// What is missing or wrong in the form, or who will be able to see it.
    fn check_send(&self, new: bool, file: bool) -> Result<Option<SendAuthType>, &'static str> {
        self.view(|e| {
            if e.get_send_name().trim().is_empty() {
                return Err("nameRequired");
            }
            if e.get_send_is_file() {
                if new && !file {
                    return Err("selectFile");
                }
            } else if e.get_send_text().is_empty() {
                return Err("missingText");
            }
            let max = e.get_send_max_views();
            let max = max.trim();
            if !max.is_empty() && !max.parse::<i32>().is_ok_and(|n| n > 0) {
                return Err("badMaximum");
            }
            let (who, before) = (e.get_send_who(), e.get_send_protected());
            match who {
                WITH_EMAIL => {
                    if !e.get_premium() {
                        return Err("premiumRequiredDesc");
                    }
                    let emails = emails(&e.get_send_emails()).ok_or("badEmails")?;
                    Ok(Some(SendAuthType::Emails { emails }))
                }
                // The password it had cannot be seen, only removed.
                WITH_PASSWORD if before == WITH_PASSWORD => Ok(None),
                WITH_PASSWORD if e.get_send_password().is_empty() => Err("missingSendPassword"),
                WITH_PASSWORD => Ok(Some(SendAuthType::Password {
                    password: e.get_send_password().into(),
                })),
                _ if new => Ok(Some(SendAuthType::None)),
                _ => Ok(None),
            }
        })
    }

    pub fn send_save(&self) {
        let (busy, conflict) = self.view(|e| (e.get_busy(), e.get_conflict()));
        if busy || conflict {
            return;
        }
        let (before, file) = match &*self.open_send.borrow() {
            Some(e) => (e.before.clone(), e.file.clone()),
            None => return,
        };
        if before.is_some() && !self.send_with_changes() {
            return self.drop_panel();
        }
        let auth = match self.check_send(before.is_none(), file.is_some()) {
            Ok(a) => a,
            Err(f) => return self.view(|e| e.set_problem(t(f).into())),
        };
        let new = self.view(|e| {
            let note = e.get_send_note();
            let deadline = usize::try_from(e.get_send_deletion_choice()).unwrap_or(0);
            // When editing, the first option is to keep the date it had.
            let deleted = match &before {
                Some(a) if deadline == 0 => a.view.deletion_date,
                Some(_) => Utc::now() + TimeDelta::hours(DEADLINES[deadline - 1]),
                None => Utc::now() + TimeDelta::hours(DEADLINES[deadline]),
            };
            let content = if e.get_send_is_file() {
                let existing = before.as_ref().and_then(|a| a.view.file.clone());
                SendViewType::File(existing.unwrap_or(SendFileView {
                    id: None,
                    file_name: file.as_deref().map(name_of).unwrap_or_default(),
                    size: None,
                    size_name: None,
                }))
            } else {
                SendViewType::Text(SendTextView {
                    text: Some(e.get_send_text().into()),
                    hidden: e.get_send_text_hidden(),
                })
            };
            SendAddRequest {
                name: e.get_send_name().trim().into(),
                notes: (!note.is_empty()).then(|| note.into()),
                view_type: content,
                max_access_count: e.get_send_max_views().trim().parse().ok(),
                disabled: before.as_ref().is_some_and(|a| a.view.disabled),
                hide_email: e.get_send_hide_email(),
                deletion_date: deleted,
                expiration_date: Some(deleted),
                auth: auth.clone().unwrap_or(SendAuthType::None),
            }
        });
        let Some(before) = before else {
            let work = move |s: Arc<Session>| async move {
                let data = match file {
                    Some(path) => Some(read_file(path).await?.to_vec()),
                    None => None,
                };
                s.create_send(new, data).await
            };
            return self.slowly("createSend", work, |app, e| {
                app.saved_send(e, "createdSend");
            });
        };
        let mut date = new.expiration_date;
        if new.deletion_date == before.view.deletion_date {
            date = before.view.expiration_date;
        }
        let change = SendEditRequest {
            name: new.name,
            notes: new.notes,
            view_type: new.view_type,
            max_access_count: new.max_access_count,
            disabled: new.disabled,
            hide_email: new.hide_email,
            deletion_date: new.deletion_date,
            expiration_date: date,
            auth: auth.map_or(AuthEdit::Preserve, |auth| AuthEdit::Set { auth }),
        };
        self.with_session(
            move |s| async move { s.edit_send(&before.view, change).await },
            |app, e| app.saved_send(e, "editedSend"),
        );
    }

    /// It stays open, with its link in view to copy it.
    fn saved_send(&self, e: SendItem, notice: &str) {
        self.open_send(Some(e), false);
        self.reload();
        self.notify(&t(notice));
    }

    /// Removes the password or the email list.
    pub fn send_open_to_everyone(&self) {
        self.if_no_changes(|app| {
            let before = {
                let open = app.open_send.borrow();
                open.as_ref().and_then(|e| e.before.clone())
            };
            let Some(before) = before else { return };
            let title = if before.view.has_password {
                "removePassword"
            } else {
                "removeEmails"
            };
            app.ask_user(title, "openToEveryone", "remove", true, move |app| {
                app.with_session(
                    move |s| async move { s.open_send_to_everyone(&before.view).await },
                    |app, e| app.saved_send(e, "editedSend"),
                );
            });
        });
    }

    /// After a conflict: it shows the Send as the other device left it.
    pub fn send_view_new(&self) {
        let Some(id) = self.send_id() else { return };
        self.with_session(
            |s| async move { s.sends().await },
            move |app, e| {
                app.drop_panel();
                app.receive_sends(e);
                match app.send_item(&id) {
                    Some(e) => app.open_send(Some(e), false),
                    None => app.notify(&texts::failure(&CoreError::NotFound)),
                }
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emails_are_split_and_checked() {
        let c = emails(" Ann@Example.test, eve@example.test;\nlucy@example.test ");
        assert_eq!(
            c.unwrap().join(" "),
            "ann@example.test eve@example.test lucy@example.test"
        );
        for bad in [
            "",
            " , ",
            "ann",
            "ann@",
            "@example.test",
            "ann@home",
            "a@b.c, eve",
        ] {
            assert!(emails(bad).is_none(), "{bad}");
        }
    }
}
