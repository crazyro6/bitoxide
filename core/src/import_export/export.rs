//! Writing the vault to a file, in the same formats as the official app.
//!
//! The SDK's export keeps quiet about what it cannot convert (bank accounts, passports…), and in a
//! backup that means losing data. Here everything left out is counted, and the encrypted export is
//! opened again before accepting it. The encryption is the SDK's.

use std::{io::Write, num::NonZeroU32, path::Path};

use anyhow::Context;
use bitwarden_core::key_management::SymmetricKeySlotId;
use bitwarden_crypto::{Kdf, KeyEncryptable, PinKey, PrimitiveEncryptable, generate_random_bytes};
use bitwarden_encoding::B64;
use bitwarden_vault::{Cipher, CipherType, CipherView, Folder};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{csv, import, item_json};
use crate::{CoreError, CoreResult, session::Session};

pub enum Format {
    Json,
    Csv,
    /// JSON encrypted with a password chosen for the file. It opens in any account.
    WithPassword(Zeroizing<String>),
    /// JSON encrypted with this account's key. It only opens in this account.
    AccountEncrypted,
}

/// What is in the account and does not go in the file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeftOut {
    pub trash: usize,
    pub in_organization: usize,
    /// Items and folders this program cannot read.
    pub unknown_items: usize,
    /// They go in the file, but without the data that cannot be decrypted.
    pub incomplete: usize,
    /// Items with attachments: the item goes, the attachment does not.
    pub with_attachments: usize,
    /// Types that do not fit in a CSV.
    pub other_types: usize,
}

pub struct Export {
    pub text: Zeroizing<String>,
    pub items: usize,
    pub folders: usize,
    pub left_out: LeftOut,
    /// Offline, the copy on this device is exported, which may not be up to date.
    pub up_to_date: bool,
}

impl Session {
    pub async fn export_vault(&self, format: Format) -> CoreResult<Export> {
        self.require_open()?;
        let up_to_date = match self.sync(false).await {
            Ok(_) => true,
            Err(CoreError::Offline) => false,
            Err(f) => return Err(f),
        };
        let list = self.items().await?;
        let mut left_out = LeftOut {
            unknown_items: list.unknown_items,
            ..LeftOut::default()
        };
        let mut views = Vec::new();
        for e in list.items {
            if e.view.organization_id.is_some() || e.view.partial {
                left_out.in_organization += 1;
            } else if e.view.deleted_date.is_some() {
                left_out.trash += 1;
            } else {
                left_out.incomplete += usize::from(e.damaged());
                views.push(e.view);
            }
        }
        let mut folders = Vec::new();
        for c in self.folders().await? {
            if c.damaged {
                left_out.unknown_items += 1;
            } else {
                folders.push(c.view);
            }
        }
        if matches!(format, Format::Csv) {
            let fits =
                |v: &CipherView| matches!(v.r#type, CipherType::Login | CipherType::SecureNote);
            left_out.other_types = views.iter().filter(|v| !fits(v)).count();
            views.retain(fits);
        }
        let with_attachments =
            |v: &&CipherView| v.attachments.as_ref().is_some_and(|a| !a.is_empty());
        left_out.with_attachments = views.iter().filter(with_attachments).count();
        let plain = || -> CoreResult<Zeroizing<String>> {
            let doc = json!({
                "encrypted": false,
                "folders": folders.iter()
                    .map(|c| json!({ "id": c.id, "name": c.name }))
                    .collect::<Vec<_>>(),
                "items": views.iter().map(item_json::to_json).collect::<Vec<_>>(),
            });
            to_text(&doc)
        };
        let text = match format {
            Format::Json => plain()?,
            Format::Csv => {
                let name = |v: &CipherView| {
                    let id = v.folder_id?;
                    let c = folders.iter().find(|c| c.id == Some(id))?;
                    Some(c.name.clone())
                };
                to_csv(&views, name)
            }
            Format::WithPassword(password) => {
                let plain = plain()?;
                let kdf = self
                    .pm
                    .0
                    .internal
                    .get_kdf()
                    .await
                    .map_err(CoreError::wrap)?;
                let text = encrypt(&plain, &password, strengthen(kdf))?;
                // A backup that cannot be opened again is worse than none.
                if *import::decrypt(&text, &password)? != *plain {
                    return Err(
                        anyhow::anyhow!("the encrypted export does not open correctly").into(),
                    );
                }
                text
            }
            Format::AccountEncrypted => {
                let text = self.of_the_account().await?;
                let read_data =
                    import::read_account_encrypted(&self.pm, &to_json_value(&text)?).await?;
                if read_data.items.len() + read_data.skipped.len() != views.len()
                    || read_data.skipped.len() > left_out.incomplete
                {
                    return Err(
                        anyhow::anyhow!("the encrypted export does not open correctly").into(),
                    );
                }
                text
            }
        };
        Ok(Export {
            text,
            items: views.len(),
            folders: folders.len(),
            left_out,
            up_to_date,
        })
    }

    /// An unencrypted ZIP with the items as JSON and their attachments, like the official app's.
    pub async fn export_with_attachments(&self) -> CoreResult<(Export, Zeroizing<Vec<u8>>)> {
        let mut e = self.export_vault(Format::Json).await?;
        e.left_out.with_attachments = 0;
        // shortcut: it is all put together in memory; write it in chunks if someone has several GB.
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        let mut put = |name: &str, data: &[u8]| -> anyhow::Result<()> {
            zip.start_file(name, options)?;
            Ok(zip.write_all(data)?)
        };
        put("data.json", e.text.as_bytes())?;
        for v in self.items().await?.items {
            let v = v.view;
            if v.organization_id.is_some() || v.partial || v.deleted_date.is_some() {
                continue;
            }
            let Some(id) = v.id else { continue };
            let mut missing = v
                .attachment_decryption_failures
                .is_some_and(|a| !a.is_empty());
            let mut names = std::collections::HashSet::new();
            for a in v.attachments.into_iter().flatten() {
                let Some(attachment_id) = a.id else { continue };
                let data = match self.download_attachment(id, &attachment_id).await {
                    Ok(d) => d,
                    Err(CoreError::BadFile(_) | CoreError::NotFound) => {
                        missing = true;
                        continue;
                    }
                    Err(f) => return Err(f),
                };
                let mut name = a.file_name.unwrap_or_default().replace(['/', '\\'], "_");
                if name.trim_matches('.').is_empty() || !names.insert(name.to_lowercase()) {
                    name = format!("{attachment_id}_{name}");
                }
                put(&format!("attachments/{id}/{name}"), &data)?;
            }
            e.left_out.with_attachments += usize::from(missing);
        }
        let zip = zip.finish().map_err(CoreError::wrap)?.into_inner();
        Ok((e, zip.into()))
    }

    /// The same as on the server, without decrypting it.
    async fn of_the_account(&self) -> CoreResult<Zeroizing<String>> {
        let encrypted_ones = self
            .store::<Cipher>()?
            .list()
            .await
            .map_err(CoreError::wrap)?;
        let folders = self
            .store::<Folder>()?
            .list()
            .await
            .map_err(CoreError::wrap)?;
        let understood = self.items().await?.items;
        let understood: std::collections::HashSet<_> =
            understood.iter().filter_map(|e| e.view.id).collect();
        let items = encrypted_ones
            .iter()
            .filter(|c| {
                c.organization_id.is_none()
                    && c.deleted_date.is_none()
                    && c.partial_data.is_none()
                    && c.id.is_some_and(|id| understood.contains(&id))
            })
            .map(item_json::encrypted_to_json)
            .collect::<Result<Vec<_>, _>>()
            .map_err(CoreError::wrap)?;
        let validation = uuid::Uuid::new_v4().to_string();
        let validation = {
            let mut ctx = self.pm.0.internal.get_key_store().context();
            validation
                .encrypt(&mut ctx, SymmetricKeySlotId::User)
                .map_err(CoreError::wrap)?
        };
        to_text(&json!({
            "encrypted": true,
            "encKeyValidation_DO_NOT_EDIT": validation.to_string(),
            "folders": folders.iter()
                .map(|c| json!({ "id": c.id, "name": c.name.to_string() }))
                .collect::<Vec<_>>(),
            "items": items,
        }))
    }
}

fn to_text(v: &Value) -> CoreResult<Zeroizing<String>> {
    serde_json::to_string_pretty(v)
        .map(Zeroizing::new)
        .map_err(CoreError::wrap)
}

fn to_json_value(text: &str) -> CoreResult<Value> {
    serde_json::from_str(text).map_err(CoreError::wrap)
}

/// The official app uses the account's settings. Those of a very old one fall short for a file that
/// may end up anywhere.
fn strengthen(kdf: Kdf) -> Kdf {
    const MINIMUM: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
    match kdf {
        Kdf::PBKDF2 { iterations } => Kdf::PBKDF2 {
            iterations: iterations.max(MINIMUM),
        },
        k => k,
    }
}

pub(super) fn encrypt(plain: &str, password: &str, kdf: Kdf) -> CoreResult<Zeroizing<String>> {
    if password.is_empty() {
        return Err(anyhow::anyhow!("the file password is missing").into());
    }
    let salt = B64::from(generate_random_bytes::<[u8; 16]>().as_slice()).to_string();
    // The salt is the base64 text, not the bytes: that is how the official app does it.
    let key =
        PinKey::derive(password.as_bytes(), salt.as_bytes(), &kdf).map_err(CoreError::wrap)?;
    let encrypt = |t: String| {
        t.encrypt_with_key(&key)
            .map(|c| c.to_string())
            .map_err(CoreError::wrap)
    };
    let mut doc = json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": salt,
        "encKeyValidation_DO_NOT_EDIT": encrypt(uuid::Uuid::new_v4().to_string())?,
        "data": encrypt(plain.to_owned())?,
    });
    match kdf {
        Kdf::PBKDF2 { iterations } => {
            doc["kdfType"] = 0.into();
            doc["kdfIterations"] = iterations.get().into();
        }
        Kdf::Argon2id {
            iterations,
            memory,
            parallelism,
        } => {
            doc["kdfType"] = 1.into();
            doc["kdfIterations"] = iterations.get().into();
            doc["kdfMemory"] = memory.get().into();
            doc["kdfParallelism"] = parallelism.get().into();
        }
    }
    to_text(&doc)
}

pub(super) fn to_csv(
    views: &[CipherView],
    folder: impl Fn(&CipherView) -> Option<String>,
) -> Zeroizing<String> {
    let mut text = csv::write([
        "folder",
        "favorite",
        "type",
        "name",
        "notes",
        "fields",
        "reprompt",
        "archivedDate",
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    ]);
    for v in views {
        let fields: Vec<String> = v
            .fields
            .iter()
            .flatten()
            .map(|f| {
                let (n, v) = (f.name.as_deref(), f.value.as_deref());
                format!("{}: {}", n.unwrap_or_default(), v.unwrap_or_default())
            })
            .collect();
        let l = v.login.as_ref();
        let websites = l.and_then(|l| l.uris.as_ref()).into_iter().flatten();
        let websites = csv::write(websites.filter_map(|u| u.uri.as_deref()));
        let from_login = |f: fn(&bitwarden_vault::LoginView) -> &Option<String>| {
            l.and_then(|l| f(l).clone()).unwrap_or_default()
        };
        let archived = v
            .archived_date
            .map(|f| f.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        text.push_str("\r\n");
        text.push_str(&csv::write([
            folder(v).unwrap_or_default().as_str(),
            if v.favorite { "1" } else { "" },
            if l.is_some() { "login" } else { "note" },
            &v.name,
            v.notes.as_deref().unwrap_or_default(),
            &fields.join("\n"),
            &(v.reprompt as u8).to_string(),
            archived.as_deref().unwrap_or_default(),
            &websites,
            &from_login(|l| &l.username),
            &from_login(|l| &l.password),
            &from_login(|l| &l.totp),
        ]));
    }
    Zeroizing::new(text)
}

/// Writes the whole file or does not write it, and checks what ended up on disk.
pub fn save_file(path: &Path, content: impl AsRef<[u8]>) -> CoreResult<()> {
    let content = content.as_ref();
    let name = path.file_name().context("the file name is missing")?;
    let mut provisional = name.to_owned();
    provisional.push(format!(".{}", uuid::Uuid::new_v4().simple()));
    let provisional = path.with_file_name(provisional);
    let write = || -> anyhow::Result<()> {
        let mut f = std::fs::File::create_new(&provisional)?;
        f.write_all(content)?;
        f.sync_all()?;
        drop(f);
        let written = Zeroizing::new(std::fs::read(&provisional)?);
        anyhow::ensure!(
            *written == content,
            "the disk does not store the file correctly"
        );
        std::fs::rename(&provisional, path)?;
        Ok(())
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&provisional);
        CoreError::wrap(e.context("cannot write the file"))
    })
}
