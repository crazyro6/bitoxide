//! Exporting the vault to a file and importing those of other programs.

use std::{io::Read, path::PathBuf, rc::Rc, sync::Arc};

use bitoxide_core::{
    CoreError, CoreResult, Format, Import, LeftOut, Origin, Reading, Reason,
    vault::{CipherType, FolderId},
};
use slint::{ModelRc, SharedString, VecModel};
use zeroize::Zeroizing;

use crate::{
    app::App,
    system::{self, Choose},
    texts::{self, t},
};

/// A password file does not come anywhere near this.
const MAX: u64 = 100 * 1024 * 1024;
/// A ZIP brings the attachments too.
const MAX_ARCHIVE: u64 = 2 * 1024 * 1024 * 1024;

const ITEM_TYPES: [(CipherType, &str); 8] = [
    (CipherType::Login, "typeLogin"),
    (CipherType::Card, "typeCard"),
    (CipherType::Identity, "typeIdentity"),
    (CipherType::SecureNote, "typeNote"),
    (CipherType::SshKey, "typeSshKey"),
    (CipherType::BankAccount, "typeBankAccount"),
    (CipherType::DriversLicense, "typeDriversLicense"),
    (CipherType::Passport, "typePassport"),
];

/// What was in the chosen file.
enum Opened {
    Text(Zeroizing<String>),
    KeePass(Zeroizing<Vec<u8>>),
    List(Import),
}

/// The file being imported.
pub struct Importing {
    path: PathBuf,
    text: Arc<Zeroizing<String>>,
    list: Option<Import>,
    /// A KeePass file, which is opened and imported in one go.
    keepass: Option<Zeroizing<Vec<u8>>>,
}

/// The text of `key` with the number in its place.
pub fn with(key: &str, n: usize) -> String {
    t(key).replace("$N$", &n.to_string())
}

pub fn lines(l: Vec<String>) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from_iter(l.into_iter().map(Into::into)))
}

fn reason(m: &Reason) -> String {
    match m {
        Reason::ItemType => t("importSkipReasonUnsupportedType"),
        Reason::SshKeyPair => t("importSkipReasonSshKeyParse"),
        Reason::Unreadable => t("reasonUnreadable"),
        Reason::Detail(d) => format!("{} ({d})", t("reasonValue")),
        Reason::Attachment => t("reasonAttachment"),
        Reason::Line(l) => with("reasonLine", *l),
    }
}

fn whose(o: Origin) -> String {
    match o {
        Origin::Bitwarden => "Bitwarden".into(),
        Origin::Chrome => t("sourceChrome"),
        Origin::Firefox => "Firefox".into(),
        Origin::Safari => "Safari".into(),
        Origin::LastPass => "LastPass".into(),
        Origin::OnePassword => "1Password".into(),
        Origin::Dashlane => "Dashlane".into(),
        Origin::KeePassXc => "KeePassXC".into(),
        Origin::ProtonPass => "Proton Pass".into(),
        Origin::NordPass => "NordPass".into(),
    }
}

/// What is in the account and not in the file, in sentences.
fn what_is_missing(f: &LeftOut) -> Vec<String> {
    [
        (f.unknown_items, "leftOutUnknown"),
        (f.incomplete, "leftOutIncomplete"),
        (f.with_attachments, "leftOutAttachments"),
        (f.in_organization, "leftOutOrganization"),
        (f.trash, "leftOutTrash"),
        (f.other_types, "leftOutTypes"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, c)| with(c, n))
    .collect()
}

impl App {
    /// Chooses a file with the system's window. `after` is not called if it is cancelled.
    pub fn choose(
        &self,
        what: Choose,
        then_do: impl FnOnce(&Rc<App>, PathBuf) + 'static,
        cancelled: impl FnOnce(&Rc<App>) + 'static,
    ) {
        let in_tests = self.opened_websites.borrow().is_some();
        let for_testing = self.test_file.borrow_mut().take();
        let window = system::active_window();
        let choose = async move {
            if in_tests {
                return for_testing;
            }
            // It waits for the person: it cannot hold one of the worker threads.
            let thread = tokio::task::spawn_blocking(move || system::choose_file(window, &what));
            thread.await.ok().flatten()
        };
        self.job(choose, |app, r| match r {
            Some(path) => then_do(app, path),
            None => cancelled(app),
        });
    }

    fn outcome(&self, title: &str, ok: bool, text: Vec<String>) {
        self.view(|e| {
            e.set_busy(false);
            e.set_problem("".into());
            e.set_result_title(t(title).into());
            e.set_result_ok(ok);
            e.set_outcome(lines(text));
            e.set_dialog("outcome".into());
        });
    }

    pub fn working(&self, title: &str) {
        self.view(|e| {
            e.set_busy(true);
            e.set_result_title(t(title).into());
            e.set_dialog("working".into());
        });
    }

    // -----------------------------------------------------------------------------------------
    // Export

    pub fn export_open(&self) {
        if self.prevented(|n| n.not_exported, "personalVaultExportPolicyInEffect") {
            return;
        }
        self.view(|e| {
            e.set_problem("".into());
            e.set_export_format(0);
            e.set_export_type(0);
            e.set_dialog("export-vault".into());
        });
    }

    pub fn export_vault(&self, password: SharedString, repeated: SharedString) {
        let (format, item_type) = self.view(|e| (e.get_export_format(), e.get_export_type()));
        let format = match (format, item_type) {
            (0, 0) if password.is_empty() => {
                return self.view(|e| e.set_problem(t("missingFilePassword").into()));
            }
            (0, 0) if password != repeated => {
                let m = t("filePasswordConfirmationMismatch");
                return self.view(|e| e.set_problem(m.into()));
            }
            (0, 0) => Format::WithPassword(password.to_string().into()),
            (0, _) => Format::AccountEncrypted,
            (1, _) => Format::Json,
            (2, _) => Format::Csv,
            _ => return self.export_after_password(None),
        };
        self.export_after_password(Some(format));
    }

    /// `None` is the ZIP with the attachments.
    fn export_after_password(&self, format: Option<Format>) {
        *self.after_password.borrow_mut() = Some(Box::new(move |app| app.export_to(format)));
        self.view(|e| {
            e.set_problem("".into());
            e.set_dialog("password".into());
        });
    }

    fn export_to(&self, format: Option<Format>) {
        let (encrypted, extension) = match format {
            Some(Format::WithPassword(_) | Format::AccountEncrypted) => (true, "json"),
            Some(Format::Json) => (false, "json"),
            Some(Format::Csv) => (false, "csv"),
            None => (false, "zip"),
        };
        let today = chrono::Local::now().format("%Y%m%d%H%M%S");
        let name = t(if encrypted {
            "encryptedExportName"
        } else {
            "unencryptedExportName"
        });
        let what = Choose::Save {
            name: format!("{name}_{today}.{extension}"),
            extension: extension.into(),
        };
        self.working("exportTitle");
        let write = move |app: &Rc<App>, path: PathBuf| {
            let Some(s) = app.session() else { return };
            let destination = path.clone();
            let work = async move {
                let e = match format {
                    Some(format) => {
                        let e = s.export_vault(format).await?;
                        bitoxide_core::save_file(&destination, &e.text)?;
                        e
                    }
                    None => {
                        let (e, zip) = s.export_with_attachments().await?;
                        bitoxide_core::save_file(&destination, &zip)?;
                        e
                    }
                };
                Ok((e.items, e.folders, e.left_out, e.up_to_date))
            };
            app.job(work, move |app, r: CoreResult<_>| match r {
                Ok((items, folders, left_out, up_to_date)) => {
                    let mut l = vec![
                        path.display().to_string(),
                        format!("{} · {}", with("nItems", items), with("nFolders", folders)),
                    ];
                    if !up_to_date {
                        l.push(t("exportedOffline"));
                    }
                    let missing = what_is_missing(&left_out);
                    if !missing.is_empty() {
                        l.push(t("notInTheFile"));
                        l.extend(missing.into_iter().map(|f| format!("•  {f}")));
                    }
                    l.push(t(if encrypted {
                        "exportVerified"
                    } else {
                        "exportUnencryptedWarningDesc"
                    }));
                    app.outcome("exportSuccess", true, l);
                }
                Err(f) => app.import_export_failure("notExported", &f),
            });
        };
        self.choose(what, write, App::drop_import_export);
    }

    /// Leaves the screen as it was before opening these dialogs.
    fn drop_import_export(self: &Rc<Self>) {
        self.importing.take();
        self.view(|e| e.set_busy(false));
        self.cancel();
    }

    fn import_export_failure(&self, title: &str, f: &CoreError) {
        if matches!(f, CoreError::SessionExpired | CoreError::Locked) {
            return self.problem(f);
        }
        self.outcome(title, false, vec![texts::failure(f)]);
    }

    // -----------------------------------------------------------------------------------------
    // Import

    pub fn import_open(&self) {
        let policy = "personalOwnershipPolicyInEffectImports";
        if self.prevented(|n| n.no_personal_items.is_some(), policy) {
            return;
        }
        self.importing.take();
        self.view(|e| {
            e.set_problem("".into());
            e.set_import_step(0);
            e.set_import_file("".into());
            e.set_dialog("import".into());
        });
    }

    pub fn import_choose(&self) {
        self.view(|e| {
            e.set_busy(true);
            e.set_problem("".into());
        });
        self.choose(
            Choose::Open,
            |app, path| {
                let source = path.clone();
                let read = async move {
                    let bad = |e: std::io::Error| CoreError::Other(e.into());
                    let size = std::fs::metadata(&source).map_err(bad)?.len();
                    let mut file = std::fs::File::open(&source).map_err(bad)?;
                    let mut start = [0; 4];
                    let _ = file.read_exact(&mut start);
                    let archive = bitoxide_core::is_archive(&start);
                    if size > if archive { MAX_ARCHIVE } else { MAX } {
                        return Err(CoreError::BadFile(bitoxide_core::BadFile::Unknown));
                    }
                    let data = Zeroizing::new(std::fs::read(&source).map_err(bad)?);
                    if archive {
                        return Ok(Opened::List(bitoxide_core::read_archive(&data)?));
                    }
                    if bitoxide_core::is_keepass(&data) {
                        return Ok(Opened::KeePass(data));
                    }
                    Ok(Opened::Text(bitoxide_core::read_text(&data)?))
                };
                app.job(read, |app, r| match r {
                    Ok(opened) => {
                        let (text, list, keepass) = match opened {
                            Opened::Text(t) => (t, None, None),
                            Opened::List(l) => (Zeroizing::default(), Some(l), None),
                            Opened::KeePass(d) => (Zeroizing::default(), None, Some(d)),
                        };
                        let from_keepass = keepass.is_some();
                        let name = path.file_name().unwrap_or_default().to_string_lossy();
                        app.view(|e| e.set_import_file(name.as_ref().into()));
                        *app.importing.borrow_mut() = Some(Importing {
                            path,
                            text: Arc::new(text),
                            list: None,
                            keepass,
                        });
                        if from_keepass {
                            return app.view(|e| {
                                e.set_busy(false);
                                e.set_import_step(1);
                            });
                        }
                        match list {
                            Some(l) => {
                                app.view(|e| e.set_busy(false));
                                app.import_summary(l);
                            }
                            None => app.import_read(None),
                        }
                    }
                    Err(f) => app.import_failed(&f),
                });
            },
            |app| app.view(|e| e.set_busy(false)),
        );
    }

    fn import_failed(&self, f: &CoreError) {
        self.view(|e| e.set_busy(false));
        self.problem(f);
    }

    pub fn import_password(&self, password: SharedString) {
        if password.is_empty() {
            return self.view(|e| e.set_problem(t("missingFilePassword").into()));
        }
        let password = Zeroizing::new(String::from(password));
        let keepass = self
            .importing
            .borrow()
            .as_ref()
            .and_then(|i| i.keepass.clone());
        let Some(data) = keepass else {
            return self.import_read(Some(password));
        };
        self.with_session(
            |s| async move { s.import_keepass(data, &password).await },
            |app, r| {
                app.reload();
                app.imported(r, 0);
            },
        );
    }

    fn imported(&self, r: bitoxide_core::Imported, skipped: usize) {
        let file = self.importing.take().map(|i| i.path.display().to_string());
        let mut l = vec![with("nImported", r.items)];
        if skipped > 0 {
            l.push(with("nSkipped", skipped));
        }
        if r.missing > 0 {
            l.push(with("importedMissing", r.missing));
        }
        if r.attachments > 0 {
            l.push(with("nAttachments", r.attachments));
        }
        if !r.lost.is_empty() {
            l.push(t("attachmentsLost"));
            l.extend(r.lost.iter().map(|n| format!("•  {n}")));
        }
        let file = file.unwrap_or_default();
        l.push(t("importDeleteFileTip").replace("$FILENAME$", &file));
        self.outcome("importSuccess", r.missing == 0 && r.lost.is_empty(), l);
    }

    fn import_read(&self, password: Option<Zeroizing<String>>) {
        let text = self.importing.borrow().as_ref().map(|i| i.text.clone());
        let Some(text) = text else { return };
        self.with_session(
            |s| async move {
                let password = password.as_deref().map(String::as_str);
                s.read_import(&text, password).await
            },
            |app, r| match r {
                Reading::PasswordNeeded => app.view(|e| e.set_import_step(1)),
                Reading::Ready(l) => app.import_summary(l),
            },
        );
    }

    fn import_summary(&self, l: Import) {
        let attachments = l.attachments();
        // On bitwarden.com attachments are a paid feature. The items go in all the same.
        let without = attachments > 0 && !self.view(|e| e.get_premium());
        let l = if without { l.without_attachments() } else { l };
        let mut summary = vec![format!(
            "{} · {} · {}",
            whose(l.origin),
            with("nItems", l.items()),
            with("nFolders", l.folders())
        )];
        let item_types = ITEM_TYPES
            .iter()
            .map(|(item_type, n)| (l.of_type(*item_type), n));
        let item_types = item_types.filter(|(n, _)| *n > 0);
        summary.extend(item_types.map(|(n, c)| format!("•  {}: {n}", t(c))));
        if attachments > 0 {
            summary.push(format!("•  {}: {attachments}", t("attachments")));
        }
        if without {
            summary.push(t("importWithoutAttachments"));
        }
        let skipped = l.skipped.iter();
        let skipped = skipped.map(|o| match &o.reason {
            m @ Reason::Line(_) => reason(m),
            m => format!("{}: {}", o.name, reason(m)),
        });
        let mut destinations = vec![t("importNoDestination")];
        destinations.extend(self.healthy_folders().into_iter().map(|(_, n)| n));
        self.view(|e| {
            e.set_import_summary(lines(summary));
            e.set_import_skipped(lines(skipped.collect()));
            e.set_import_destinations(lines(destinations));
            e.set_import_destination(0);
            e.set_import_count(i32::try_from(l.items()).unwrap_or(i32::MAX));
            e.set_import_step(2);
        });
        if let Some(i) = &mut *self.importing.borrow_mut() {
            i.list = Some(l);
        }
    }

    fn healthy_folders(&self) -> Vec<(FolderId, String)> {
        let c = self.folders.borrow();
        let healthy = c.iter().filter(|c| !c.damaged);
        healthy.map(|c| (c.id, c.name.clone())).collect()
    }

    pub fn import(&self) {
        let selected = usize::try_from(self.view(|e| e.get_import_destination())).unwrap_or(0);
        let name = self.view(|e| {
            use slint::Model;
            e.get_import_destinations().row_data(selected)
        });
        // By the name shown: the list may have changed in the meantime.
        let destination = (selected > 0).then(|| {
            let c = self.healthy_folders();
            let same = |c: &&(FolderId, String)| Some(c.1.as_str()) == name.as_deref();
            c.iter().find(same).map(|c| c.0)
        });
        if destination == Some(None) {
            return self.problem(&CoreError::NotFound);
        }
        let i = self.importing.borrow();
        let Some(list) = i.as_ref().and_then(|i| i.list.clone()) else {
            return;
        };
        drop(i);
        let Some(s) = self.session() else { return };
        let skipped = list.skipped.len();
        self.working("importingTitle");
        let work = async move { s.import(list, destination.flatten()).await };
        self.job(work, move |app, r| {
            // Something may have changed even if it fails.
            app.reload();
            match r {
                Ok(r) => app.imported(r, skipped),
                Err(f) => {
                    app.importing.take();
                    app.import_export_failure("importError", &f);
                }
            }
        });
    }
}
