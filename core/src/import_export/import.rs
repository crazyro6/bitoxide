//! Reading a file and putting its items in the vault.
//!
//! The file can come from anywhere, so nothing is taken for granted. What cannot be read is
//! reported, item by item, before importing.

use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU32,
};

use bitwarden_api_api::models::{ImportCiphersRequestModel, Int32Int32KeyValuePair};
use bitwarden_api_base::AuthRequired;
use bitwarden_core::key_management::SymmetricKeySlotId;
use bitwarden_crypto::{Decryptable, EncString, Kdf, KeyDecryptable, PinKey};
use bitwarden_importers::{ImportError, ImportOptions};
use bitwarden_pm::PasswordManagerClient;
use bitwarden_vault::{Cipher, CipherId, CipherType, CipherView, Folder, FolderId, FolderView};
use chrono::Utc;
use serde_json::Value;
use zeroize::Zeroizing;

use super::{Reason, Skipped, archive::Loose, item_json, other_managers};
use crate::{
    CoreError, CoreResult,
    error::BadFile::{self, Damaged, Encoding, Encryption, OtherAccount, Password, Unknown},
    session::Session,
};

/// Which program the file is from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Bitwarden,
    /// Chrome and those that export the same way: Edge, Brave, Opera, Vivaldi.
    Chrome,
    Firefox,
    Safari,
    LastPass,
    OnePassword,
    Dashlane,
    KeePassXc,
    ProtonPass,
    NordPass,
}

/// What would be imported. The account has not been touched yet.
#[derive(Clone)]
pub struct Import {
    pub origin: Origin,
    pub(super) items: Vec<CipherView>,
    pub(super) folders: Vec<String>,
    /// Item and folder, by position.
    pub(super) relation: Vec<(usize, usize)>,
    pub(super) attachments: Vec<Loose>,
    pub skipped: Vec<Skipped>,
}

pub enum Reading {
    Ready(Import),
    /// The file's password must be asked for.
    PasswordNeeded,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Imported {
    pub items: usize,
    /// Those the server accepted but do not appear afterwards.
    pub missing: usize,
    pub attachments: usize,
    /// The item and the name of each one that could not be uploaded.
    pub lost: Vec<String>,
}

const fn bad(m: BadFile) -> CoreError {
    CoreError::BadFile(m)
}

impl Import {
    pub(super) fn new(origin: Origin) -> Self {
        Self {
            origin,
            items: vec![],
            folders: vec![],
            relation: vec![],
            attachments: vec![],
            skipped: vec![],
        }
    }

    pub fn items(&self) -> usize {
        self.items.len()
    }

    pub fn folders(&self) -> usize {
        self.folders.len()
    }

    pub fn attachments(&self) -> usize {
        self.attachments.len()
    }

    /// For accounts that cannot have them.
    pub fn without_attachments(mut self) -> Self {
        self.attachments.clear();
        self
    }

    pub fn of_type(&self, item_type: CipherType) -> usize {
        self.items.iter().filter(|e| e.r#type == item_type).count()
    }

    pub(super) fn put(&mut self, e: Result<CipherView, Reason>, name: &str, folder: Option<usize>) {
        match e {
            Ok(e) => {
                let i = self.items.len();
                self.relation.extend(folder.map(|c| (i, c)));
                self.items.push(e);
            }
            Err(reason) => self.skipped.push(Skipped {
                name: name.to_owned(),
                reason,
            }),
        }
    }

    /// The folder's position. It also creates the ones above: `a/b` needs `a`.
    pub(super) fn folder(&mut self, name: &str) -> Option<usize> {
        let name: String = name
            .replace('\\', "/")
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        let name = name.trim().trim_matches('/');
        if name.is_empty() {
            return None;
        }
        let mut placed = |n: &str| {
            let already = self.folders.iter().position(|c| c == n);
            already.unwrap_or_else(|| {
                self.folders.push(n.to_owned());
                self.folders.len() - 1
            })
        };
        let this = placed(name);
        for (i, _) in name.match_indices('/') {
            placed(&name[..i]);
        }
        Some(this)
    }
}

/// The text of a file. If the encoding is unclear it is rejected: with misread accents, passwords
/// would be wrong without anyone noticing.
pub fn read_text(data: &[u8]) -> CoreResult<Zeroizing<String>> {
    let two_step = |which: fn([u8; 2]) -> u16| {
        let pairs = data[2..].chunks(2);
        let u: Option<Vec<u16>> = pairs.map(|p| Some(which(p.try_into().ok()?))).collect();
        String::from_utf16(&Zeroizing::new(u?)).ok()
    };
    let text = match data {
        [0xFF, 0xFE, ..] => two_step(u16::from_le_bytes),
        [0xFE, 0xFF, ..] => two_step(u16::from_be_bytes),
        [0xEF, 0xBB, 0xBF, d @ ..] | d => std::str::from_utf8(d).ok().map(str::to_owned),
    };
    text.filter(|t| !t.contains('\0'))
        .map(Zeroizing::new)
        .ok_or(bad(Encoding))
}

/// How `.kdbx` files start.
pub fn is_keepass(data: &[u8]) -> bool {
    data.starts_with(&[0x03, 0xD9, 0xA2, 0x9A])
}

impl Session {
    /// Puts a KeePass file in the account. The SDK opens it and sends it, all in one request.
    pub async fn import_keepass(
        &self,
        data: Zeroizing<Vec<u8>>,
        password: &str,
    ) -> CoreResult<Imported> {
        self.require_open()?;
        let _turn = self.turn.lock().await;
        self.sync_with_turn(true).await?;
        let before = self.ids().await?;
        let options = ImportOptions {
            organization_id: None,
            target_folder: None,
            target_collection: None,
            restricted_types: vec![],
        };
        // shortcut: no key file (`.key`); add it if someone uses one.
        let r = self
            .pm
            .importers()
            .import_kdbx(data.to_vec(), Some(password.to_owned()), None, options)
            .await;
        let r = r.map_err(|e| match e {
            ImportError::KdbxWrongCredentials => bad(Password),
            ImportError::KdbxInvalidFormat | ImportError::KdbxCorruptOrUnsupported => bad(Damaged),
            ImportError::KdbxFileTooLarge => bad(BadFile::TooLarge),
            e => CoreError::wrap(e),
        });
        if matches!(
            r,
            Err(CoreError::BadFile(_) | CoreError::Rejected(_) | CoreError::SessionExpired)
        ) {
            return r.map(|_| Imported::default());
        }
        // As in `import`: what really ended up there is what counts.
        let added = match (&r, self.sync_with_turn(true).await) {
            (_, Ok(_)) => self.ids().await?.difference(&before).count(),
            (Ok(_), Err(f)) => return Err(f),
            (Err(_), Err(_)) => return Err(CoreError::Uncertain),
        };
        let items = match r {
            Ok(r) => r.ciphers.iter().map(|c| c.count as usize).sum(),
            Err(f) if added == 0 => return Err(f),
            Err(_) => added,
        };
        Ok(Imported {
            items,
            missing: items.saturating_sub(added),
            ..Imported::default()
        })
    }

    /// Looks at what a file contains. It changes nothing.
    pub async fn read_import(&self, text: &str, password: Option<&str>) -> CoreResult<Reading> {
        self.require_open()?;
        let text = text.trim();
        if !text.starts_with('{') {
            return other_managers::read(text).map(Reading::Ready);
        }
        let doc: Value = serde_json::from_str(text).map_err(|_| bad(Damaged))?;
        let yes = |c: &str| doc[c].as_bool() == Some(true);
        if yes("encrypted") && yes("passwordProtected") {
            let Some(password) = password else {
                return Ok(Reading::PasswordNeeded);
            };
            let plain = decrypt(text, password)?;
            let doc = serde_json::from_str(&plain).map_err(|_| bad(Damaged))?;
            return read_plain(&doc).map(|r| Reading::Ready(r.0));
        }
        if yes("encrypted") {
            return read_account_encrypted(&self.pm, &doc)
                .await
                .map(Reading::Ready);
        }
        read_plain(&doc).map(|r| Reading::Ready(r.0))
    }

    /// Puts the items in the account. All of them go in or none does: it is a single request. Their
    /// attachments go afterwards, one by one, and those that fail are named.
    ///
    /// With `destination`, what has no folder goes to that one and the file's folders end up inside
    /// it.
    pub async fn import(
        &self,
        mut i: Import,
        destination: Option<FolderId>,
    ) -> CoreResult<Imported> {
        let attachments = std::mem::take(&mut i.attachments);
        let owners: HashMap<usize, CipherView> = attachments
            .iter()
            .filter_map(|a| Some((a.item, i.items.get(a.item)?.clone())))
            .collect();
        let (mut r, new) = self.import_items(i, destination).await?;
        if attachments.is_empty() {
            return Ok(r);
        }
        let mut views = Vec::new();
        for id in new {
            // One that cannot be read cannot be recognised either.
            views.extend(self.item(id).await.ok().map(|e| e.view));
        }
        let places = recognise(&owners, &views);
        for a in attachments {
            let sent = match places.get(&a.item) {
                Some(id) => self.attach(*id, &a.name, &a.data).await,
                None => Err(CoreError::NotFound),
            };
            match sent {
                Ok(()) => r.attachments += 1,
                Err(_) => {
                    let owner = owners.get(&a.item).map_or("--", |v| v.name.as_str());
                    r.lost.push(format!("{owner}: {}", a.name));
                }
            }
        }
        Ok(r)
    }

    /// And the items that are new.
    async fn import_items(
        &self,
        i: Import,
        destination: Option<FolderId>,
    ) -> CoreResult<(Imported, Vec<CipherId>)> {
        self.require_open()?;
        let _turn = self.turn.lock().await;
        self.sync_with_turn(true).await?;
        let before: HashSet<CipherId> = self.ids().await?;
        let Import {
            items,
            mut folders,
            mut relation,
            ..
        } = i;
        let existing = self.folders().await?;
        if let Some(id) = destination {
            let d = existing
                .iter()
                .find(|c| c.view.id == Some(id) && !c.damaged);
            let d = &d.ok_or(CoreError::NotFound)?.view.name;
            for c in &mut folders {
                *c = format!("{d}/{c}");
            }
            let with_folder: HashSet<usize> = relation.iter().map(|r| r.0).collect();
            let loose_ones = (0..items.len()).filter(|e| !with_folder.contains(e));
            let index = folders.len();
            relation.extend(loose_ones.map(|e| (e, index)));
            folders.push(d.clone());
        }
        // Those that already exist with that name are used, instead of repeating them.
        let by_name: HashMap<&str, Option<FolderId>> = existing
            .iter()
            .filter(|c| !c.damaged)
            .map(|c| (c.view.name.as_str(), c.view.id))
            .collect();
        let names: Vec<String> = items.iter().map(|e| e.name.clone()).collect();
        let request = {
            let key_store = self.pm.0.internal.get_key_store();
            let folders = folders
                .iter()
                .map(|n| {
                    let f: Folder = key_store.encrypt(FolderView {
                        id: by_name.get(n.as_str()).copied().flatten(),
                        name: n.clone(),
                        revision_date: Utc::now(),
                    })?;
                    Ok((&f).into())
                })
                .collect::<Result<Vec<_>, bitwarden_crypto::CryptoError>>()
                .map_err(CoreError::wrap)?;
            let encrypted_ones = self.pm.vault().ciphers().encrypt_list(items).await;
            let encrypted_ones = encrypted_ones.map_err(CoreError::wrap)?;
            let pair = |(e, c): (usize, usize)| {
                Some(Int32Int32KeyValuePair {
                    key: Some(e.try_into().ok()?),
                    value: Some(c.try_into().ok()?),
                })
            };
            ImportCiphersRequestModel {
                folders: Some(folders),
                ciphers: Some(encrypted_ones.into_iter().map(Into::into).collect()),
                folder_relationships: Some(relation.into_iter().filter_map(pair).collect()),
            }
        };
        let r = self.send_import(&request, &names).await;
        if let Err(CoreError::Rejected(_) | CoreError::SessionExpired) = r {
            return Err(r.unwrap_err());
        }
        // What really ended up there is checked, also if the connection was cut halfway.
        let synced = self.sync_with_turn(true).await;
        let added = match (&r, synced) {
            (_, Ok(_)) => {
                let now = self.ids().await?;
                now.difference(&before).copied().collect::<Vec<_>>()
            }
            (Ok(()), Err(f)) => return Err(f),
            (Err(_), Err(_)) => return Err(CoreError::Uncertain),
        };
        match r {
            Err(f) if added.is_empty() => Err(f),
            _ => Ok((
                Imported {
                    items: names.len(),
                    missing: names.len().saturating_sub(added.len()),
                    ..Imported::default()
                },
                added,
            )),
        }
    }

    async fn ids(&self) -> CoreResult<HashSet<CipherId>> {
        let all = self
            .store::<Cipher>()?
            .list()
            .await
            .map_err(CoreError::wrap)?;
        Ok(all.into_iter().filter_map(|c| c.id).collect())
    }

    async fn send_import(
        &self,
        request: &ImportCiphersRequestModel,
        names: &[String],
    ) -> CoreResult<()> {
        let r = self
            .configuration()
            .api_config
            .request(http::Method::POST, "/ciphers/import")
            .with_extension(AuthRequired::Bearer)
            .json(request)
            .send()
            .await
            .map_err(CoreError::wrap)?;
        let state = r.status();
        match state.as_u16() {
            200..300 => Ok(()),
            401 => Err(CoreError::SessionExpired),
            400..500 => {
                let text = r.text().await.unwrap_or_default();
                Err(CoreError::Rejected(reasons(&text, names)))
            }
            // The server failed: it may have saved it already.
            _ => Err(anyhow::anyhow!("the server answers {state}").into()),
        }
    }
}

/// The server does not say which item is which: they are recognised by what they contain. Two
/// identical ones are interchangeable.
fn recognise(owners: &HashMap<usize, CipherView>, new: &[CipherView]) -> HashMap<usize, CipherId> {
    let content = |v: &CipherView| {
        let mut v = item_json::to_json(v);
        for changes in [
            "id",
            "folderId",
            "creationDate",
            "revisionDate",
            "archivedDate",
            "passwordHistory",
        ] {
            v[changes] = Value::Null;
        }
        v
    };
    let mut free: Vec<(&CipherView, Value)> = new.iter().map(|v| (v, content(v))).collect();
    let mut places = HashMap::new();
    let mut positions: Vec<_> = owners.iter().collect();
    positions.sort_by_key(|o| *o.0);
    for (position, owner) in positions {
        let whole = content(owner);
        let same = free.iter().position(|(_, c)| *c == whole);
        // If the server tidied something up, the name is enough when there is only one.
        let same = same.or_else(|| {
            let called = |v: &CipherView| v.name == owner.name && v.r#type == owner.r#type;
            let mut with_name = free.iter().enumerate().filter(|(_, f)| called(f.0));
            let first = with_name.next()?.0;
            with_name.next().is_none().then_some(first)
        });
        if let Some(n) = same {
            places.extend(free.swap_remove(n).0.id.map(|id| (*position, id)));
        }
    }
    places
}

/// The server names the item it dislikes by its position. Here the name is added.
pub(super) fn reasons(text: &str, names: &[String]) -> String {
    let r: Value = serde_json::from_str(text).unwrap_or_default();
    let by_item: Vec<String> = r["validationErrors"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(place, what)| {
            let i = place.to_lowercase();
            let i = i
                .split_once("ciphers[")?
                .1
                .split_once(']')?
                .0
                .parse::<usize>();
            let what = match what {
                Value::Array(a) => a.first()?.as_str()?,
                q => q.as_str()?,
            };
            Some(format!("«{}»: {what}", names.get(i.ok()?)?))
        })
        .take(5)
        .collect();
    if by_item.is_empty() {
        crate::login::reason_as_text(text)
    } else {
        by_item.join("\n")
    }
}

// ---------------------------------------------------------------------------------------------
// Bitwarden files

/// Decrypts a file protected with a password.
pub(super) fn decrypt(text: &str, password: &str) -> CoreResult<Zeroizing<String>> {
    let doc: Value = serde_json::from_str(text).map_err(|_| bad(Damaged))?;
    let kdf = kdf(&doc).ok_or(bad(Encryption))?;
    let salt = doc["salt"].as_str().ok_or(bad(Damaged))?;
    let encrypted = |c: &str| -> CoreResult<EncString> {
        let t = doc[c].as_str().ok_or(bad(Damaged))?;
        t.parse().map_err(|_| bad(Damaged))
    };
    let (validation, data) = (
        encrypted("encKeyValidation_DO_NOT_EDIT")?,
        encrypted("data")?,
    );
    if password.is_empty() {
        return Err(bad(Password));
    }
    let key =
        PinKey::derive(password.as_bytes(), salt.as_bytes(), &kdf).map_err(CoreError::wrap)?;
    let _: String = validation
        .decrypt_with_key(&key)
        .map_err(|_| bad(Password))?;
    let plain: String = data.decrypt_with_key(&key).map_err(|_| bad(Damaged))?;
    Ok(Zeroizing::new(plain))
}

/// Only the settings Bitwarden's clients use. With others, a malicious file could ask for all of
/// the computer's memory.
fn kdf(doc: &Value) -> Option<Kdf> {
    let between = |c: &str, minimum: u32, max: u32| {
        let n = u32::try_from(doc[c].as_u64()?).ok()?;
        NonZeroU32::new(n).filter(|_| (minimum..=max).contains(&n))
    };
    match doc["kdfType"].as_u64()? {
        0 => Some(Kdf::PBKDF2 {
            iterations: between("kdfIterations", 5_000, 2_000_000)?,
        }),
        1 => Some(Kdf::Argon2id {
            iterations: between("kdfIterations", 2, 10)?,
            memory: between("kdfMemory", 16, 1024)?,
            parallelism: between("kdfParallelism", 1, 16)?,
        }),
        _ => None,
    }
}

fn list(doc: &Value, key: &str) -> Vec<Value> {
    doc[key].as_array().cloned().unwrap_or_default()
}

fn name(v: &Value) -> String {
    v["name"].as_str().unwrap_or("--").to_owned()
}

/// The file's folders by their identifier. Those of an organization are called collections.
fn folders(
    i: &mut Import,
    doc: &Value,
    read: impl Fn(&str) -> Option<String>,
) -> HashMap<String, usize> {
    let mut by_id = HashMap::new();
    for key in ["folders", "collections"] {
        for c in list(doc, key) {
            let (Some(id), Some(n)) = (c["id"].as_str(), c["name"].as_str()) else {
                continue;
            };
            let Some(n) = read(n) else {
                i.skipped.push(Skipped {
                    name: "--".into(),
                    reason: Reason::Unreadable,
                });
                continue;
            };
            if let Some(p) = i.folder(&n) {
                by_id.insert(id.to_owned(), p);
            }
        }
    }
    by_id
}

fn its_folder(v: &Value, by_id: &HashMap<String, usize>) -> Option<usize> {
    let id = v["folderId"]
        .as_str()
        .or_else(|| v["collectionIds"][0].as_str())?;
    by_id.get(id).copied()
}

/// And where each item of the file ended up, by its identifier there.
pub(super) fn read_plain(doc: &Value) -> CoreResult<(Import, HashMap<String, usize>)> {
    if !doc["items"].is_array() {
        return Err(bad(Unknown));
    }
    let mut i = Import::new(Origin::Bitwarden);
    let by_id = folders(&mut i, doc, |n| Some(n.to_owned()));
    let mut places = HashMap::new();
    for v in list(doc, "items") {
        let place = i.items.len();
        i.put(item_json::from_json(&v), &name(&v), its_folder(&v, &by_id));
        if let Some(id) = v["id"].as_str().filter(|_| i.items.len() > place) {
            places.insert(id.to_owned(), place);
        }
    }
    Ok((i, places))
}

pub(super) async fn read_account_encrypted(
    pm: &PasswordManagerClient,
    doc: &Value,
) -> CoreResult<Import> {
    if !doc["items"].is_array() {
        return Err(bad(Unknown));
    }
    let open = |t: &str| -> Option<String> {
        let c: EncString = t.parse().ok()?;
        let mut ctx = pm.0.internal.get_key_store().context();
        c.decrypt(&mut ctx, SymmetricKeySlotId::User).ok()
    };
    let validation = doc["encKeyValidation_DO_NOT_EDIT"].as_str();
    validation.and_then(open).ok_or(bad(OtherAccount))?;
    let mut i = Import::new(Origin::Bitwarden);
    let by_id = folders(&mut i, doc, open);
    for v in list(doc, "items") {
        let e = decrypted(pm, &v).await;
        let name = v["name"].as_str().and_then(open);
        let name = name.unwrap_or_else(|| "--".into());
        i.put(e, &name, its_folder(&v, &by_id));
    }
    Ok(i)
}

async fn decrypted(pm: &PasswordManagerClient, v: &Value) -> Result<CipherView, Reason> {
    let c = item_json::encrypted_from_json(v)?;
    let websites = |l: Option<usize>| l.unwrap_or(0);
    let before = websites(v["login"]["uris"].as_array().map(Vec::len));
    let r = pm.vault().ciphers().decrypt(c).await;
    let e = r.map_err(|_| Reason::Unreadable)?;
    let now = websites(e.login.as_ref().and_then(|l| Some(l.uris.as_ref()?.len())));
    // The SDK silently removes the addresses someone has altered.
    if now < before {
        return Err(Reason::Unreadable);
    }
    item_json::fix(e)
}
