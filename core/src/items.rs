//! Reading and writing the vault.
//!
//! Before saving a change, the item is requested from the server as it is now. If it changed on
//! another device, or holds something we could not give back unchanged, it is not saved.

use anyhow::Context;
use bitwarden_api_api::models::{
    CipherBulkArchiveRequestModel, CipherBulkUnarchiveRequestModel, CipherDetailsResponseModel,
    FolderResponseModel,
};
use bitwarden_api_base::AuthRequired;
use bitwarden_vault::{
    Cipher, CipherCreateRequest, CipherEditRequest, CipherId, CipherView, Folder,
    FolderAddEditRequest, FolderId, FolderView,
};
use chrono::{DateTime, TimeDelta, Utc};
use reqwest_middleware::RequestBuilder;
use serde_json::Value;

use crate::{CoreError, CoreResult, session::Session};

/// A decrypted item.
#[derive(Clone, Debug)]
pub struct VaultItem {
    pub view: CipherView,
    /// Why it cannot be changed, if that is the case.
    pub read_only: Option<&'static str>,
}

impl VaultItem {
    /// Only its folder and favorite can be changed, which belong to each person.
    pub fn own_only(&self) -> bool {
        self.read_only == Some(NO_PERMISSION)
    }

    /// It lacks data that cannot be decrypted.
    pub(crate) fn damaged(&self) -> bool {
        self.read_only == Some(DAMAGED)
    }
}

#[derive(Debug)]
pub struct VaultFolder {
    pub view: FolderView,
    /// The name cannot be decrypted.
    pub damaged: bool,
}

pub struct ItemList {
    /// All of them, including those in the trash (`deleted_date`).
    pub items: Vec<VaultItem>,
    /// Items and folders that are on the server and this program cannot read.
    pub unknown_items: usize,
}

const DAMAGED: &str = "it has data that cannot be decrypted";
const PROTECTED: &str = "the server hides part of its data";
const NO_PERMISSION: &str = "you have no permission to change it";

pub(crate) fn read_only_reason(v: &CipherView) -> Option<&'static str> {
    if v.partial {
        Some(PROTECTED)
    } else if !v.edit {
        Some(NO_PERMISSION)
    } else if v
        .attachment_decryption_failures
        .as_ref()
        .is_some_and(|a| !a.is_empty())
    {
        Some(DAMAGED)
    } else {
        None
    }
}

impl Session {
    /// The decrypted vault, from this device's copy. It does not use the network.
    pub async fn items(&self) -> CoreResult<ItemList> {
        self.require_open()?;
        let r = self
            .pm
            .vault()
            .ciphers()
            .get_all()
            .await
            .map_err(CoreError::wrap)?;
        let mut items: Vec<VaultItem> = r
            .successes
            .into_iter()
            .map(|view| VaultItem {
                read_only: read_only_reason(&view),
                view,
            })
            .collect();
        let mut unknown_items = self.unknown_items().await;
        for damaged in r.failures {
            match self.decrypt_what_we_can(&damaged) {
                Some(e) => items.push(e),
                None => unknown_items += 1,
            }
        }
        Ok(ItemList {
            items,
            unknown_items,
        })
    }

    pub async fn item(&self, id: CipherId) -> CoreResult<VaultItem> {
        self.require_open()?;
        let encrypted = self
            .store::<Cipher>()?
            .get(id)
            .await
            .map_err(CoreError::wrap)?
            .ok_or(CoreError::NotFound)?;
        match self.pm.vault().ciphers().decrypt(encrypted.clone()).await {
            Ok(view) => Ok(VaultItem {
                read_only: read_only_reason(&view),
                view,
            }),
            Err(e) => self
                .decrypt_what_we_can(&encrypted)
                .ok_or(CoreError::wrap(e)),
        }
    }

    /// What cannot be decrypted comes out empty, so it can never be changed.
    fn decrypt_what_we_can(&self, encrypted: &Cipher) -> Option<VaultItem> {
        let view: CipherView = self.pm.0.internal.get_key_store().decrypt(encrypted).ok()?;
        Some(VaultItem {
            read_only: Some(read_only_reason(&view).unwrap_or(DAMAGED)),
            view,
        })
    }

    pub async fn create(&self, new: CipherCreateRequest) -> CoreResult<CipherView> {
        self.require_open()?;
        let _turn = self.turn.lock().await;
        self.pm
            .vault()
            .ciphers()
            .create(new)
            .await
            .map_err(CoreError::wrap)
    }

    /// Saves `after`, which starts from the version `before`.
    ///
    /// With [`CoreError::Conflict`] the local copy already has the server's new version, so that
    /// the interface can show both.
    pub async fn edit(&self, before: &CipherView, mut after: CipherView) -> CoreResult<CipherView> {
        self.require_open()?;
        if after.id != before.id
            || after.r#type != before.r#type
            || after.organization_id != before.organization_id
            || after.revision_date != before.revision_date
        {
            return Err(anyhow::anyhow!("the change does not belong to this item").into());
        }
        let _turn = self.turn.lock().await;
        let view = self.unchanged(before).await?;
        after.revision_date = view.revision_date;
        let change = CipherEditRequest::try_from(after).map_err(CoreError::wrap)?;
        let ciphers = self.pm.vault().ciphers();
        ciphers.edit(change).await.map_err(CoreError::wrap)
    }

    /// Requests the item from the server and checks that it is the one being viewed, that all of it
    /// is understood and that it can be changed. The turn must be held.
    pub(crate) async fn unchanged(&self, before: &CipherView) -> CoreResult<CipherView> {
        let id = before.id.context("the item has no identifier")?;
        if let Some(m) = read_only_reason(before) {
            return Err(CoreError::ReadOnly(m.into()));
        }
        let text = self.fetch_item(id).await?;
        let current = self.record(id, lossless(&text)?).await?;
        if !may_be_the_same(current.revision_date, before.revision_date) {
            return Err(CoreError::Conflict);
        }
        let ciphers = self.pm.vault().ciphers();
        // The same version has to decrypt in full, field by field.
        let view = ciphers
            .decrypt(current)
            .await
            .map_err(|_| CoreError::ReadOnly(DAMAGED.into()))?;
        if let Some(m) = read_only_reason(&view) {
            return Err(CoreError::ReadOnly(m.into()));
        }
        if view.revision_date != before.revision_date && !same_content(&view, before)? {
            return Err(CoreError::Conflict);
        }
        Ok(view)
    }

    /// The item as the server has it now.
    async fn fetch_item(&self, id: CipherId) -> CoreResult<String> {
        match self.ask(&format!("/ciphers/{id}/details")).await {
            // Not every server answers 404 when it no longer exists.
            Err(CoreError::Rejected(m)) => {
                self.up_to_date().await?;
                Err(match self.store::<Cipher>()?.get(id).await {
                    Ok(None) => CoreError::NotFound,
                    _ => CoreError::Rejected(m),
                })
            }
            r => r,
        }
    }

    /// Saves in the local copy what the server just said.
    async fn record(&self, id: CipherId, model: CipherDetailsResponseModel) -> CoreResult<Cipher> {
        let mut current = Cipher::try_from(model).map_err(CoreError::wrap)?;
        let store = self.store::<Cipher>()?;
        if let Some(local) = store.get(id).await.map_err(CoreError::wrap)? {
            current.local_data = local.local_data;
        }
        store
            .set(id, current.clone())
            .await
            .map_err(CoreError::wrap)?;
        Ok(current)
    }

    /// Brings a single item up to date.
    pub(crate) async fn refresh(&self, id: CipherId) -> CoreResult<()> {
        let text = self.fetch_item(id).await?;
        let model = serde_json::from_str(&text).map_err(CoreError::wrap)?;
        self.record(id, model).await.map(drop)
    }

    /// Sends items to the trash.
    pub async fn move_to_trash(&self, ids: Vec<CipherId>) -> CoreResult<()> {
        let _turn = self.turn.lock().await;
        let c = self.pm.vault().ciphers();
        c.soft_delete_many(ids, None)
            .await
            .map_err(CoreError::wrap)?;
        self.up_to_date().await
    }

    pub async fn restore(&self, ids: Vec<CipherId>) -> CoreResult<()> {
        self.require_open()?;
        let _turn = self.turn.lock().await;
        let c = self.pm.vault().ciphers();
        c.restore_many(ids).await.map_err(CoreError::wrap)?;
        self.up_to_date().await
    }

    /// Sets items aside without deleting them. On bitwarden.com it is a paid feature.
    pub async fn archive(&self, ids: Vec<CipherId>) -> CoreResult<()> {
        let _turn = self.turn.lock().await;
        let ids = ids.into_iter().map(Into::into).collect();
        self.configuration()
            .api_client
            .ciphers_api()
            .put_archive_many(Some(CipherBulkArchiveRequestModel::new(ids)))
            .await
            .map_err(CoreError::wrap)?;
        self.up_to_date().await
    }

    pub async fn unarchive(&self, ids: Vec<CipherId>) -> CoreResult<()> {
        let _turn = self.turn.lock().await;
        let ids = ids.into_iter().map(Into::into).collect();
        self.configuration()
            .api_client
            .ciphers_api()
            .put_unarchive_many(Some(CipherBulkUnarchiveRequestModel::new(ids)))
            .await
            .map_err(CoreError::wrap)?;
        self.up_to_date().await
    }

    /// Deletes for good. It cannot be undone, so it only accepts what is already in the trash.
    pub async fn delete_forever(&self, ids: Vec<CipherId>) -> CoreResult<()> {
        let _turn = self.turn.lock().await;
        self.up_to_date().await?;
        let store = self.store::<Cipher>()?;
        for id in &ids {
            let e = store
                .get(*id)
                .await
                .map_err(CoreError::wrap)?
                .ok_or(CoreError::NotFound)?;
            if e.deleted_date.is_none() {
                return Err(anyhow::anyhow!("it must be moved to the trash first").into());
            }
        }
        let c = self.pm.vault().ciphers();
        c.delete_many(ids, None).await.map_err(CoreError::wrap)
    }

    /// Moves items to another folder. `None`: no folder.
    pub async fn move_to_folder(
        &self,
        ids: Vec<CipherId>,
        folder: Option<FolderId>,
    ) -> CoreResult<()> {
        let _turn = self.turn.lock().await;
        let c = self.pm.vault().ciphers();
        c.move_many(ids, folder).await.map_err(CoreError::wrap)?;
        self.up_to_date().await
    }

    pub async fn folders(&self) -> CoreResult<Vec<VaultFolder>> {
        self.require_open()?;
        let all = self
            .store::<Folder>()?
            .list()
            .await
            .map_err(CoreError::wrap)?;
        let key_store = self.pm.0.internal.get_key_store();
        Ok(all
            .into_iter()
            .map(|c| match key_store.decrypt(&c) {
                Ok(view) => VaultFolder {
                    view,
                    damaged: false,
                },
                Err(_) => VaultFolder {
                    view: FolderView {
                        id: c.id,
                        name: String::new(),
                        revision_date: c.revision_date,
                    },
                    damaged: true,
                },
            })
            .collect())
    }

    pub async fn create_folder(&self, name: &str) -> CoreResult<FolderView> {
        self.require_open()?;
        let _turn = self.turn.lock().await;
        let request = FolderAddEditRequest { name: name.into() };
        self.pm
            .vault()
            .folders()
            .create(request)
            .await
            .map_err(CoreError::wrap)
    }

    pub async fn rename_folder(&self, before: &FolderView, name: &str) -> CoreResult<FolderView> {
        self.require_open()?;
        let id = before.id.context("the folder has no identifier")?;
        let _turn = self.turn.lock().await;
        let text = self.ask(&format!("/folders/{id}")).await?;
        let current =
            Folder::try_from(lossless::<FolderResponseModel>(&text)?).map_err(CoreError::wrap)?;
        let revision = current.revision_date;
        let current_name = {
            let key_store = self.pm.0.internal.get_key_store();
            let view: Result<FolderView, _> = key_store.decrypt(&current);
            view.ok().map(|v| v.name)
        };
        self.store::<Folder>()?
            .set(id, current)
            .await
            .map_err(CoreError::wrap)?;
        let same_one = revision == before.revision_date
            || (may_be_the_same(revision, before.revision_date)
                && current_name.as_ref() == Some(&before.name));
        if !same_one {
            return Err(CoreError::Conflict);
        }
        let request = FolderAddEditRequest { name: name.into() };
        self.pm
            .vault()
            .folders()
            .edit(id, request)
            .await
            .map_err(CoreError::wrap)
    }

    /// Deletes the folder. Its items stay, without a folder.
    pub async fn delete_folder(&self, id: FolderId) -> CoreResult<()> {
        let _turn = self.turn.lock().await;
        self.configuration()
            .api_client
            .folders_api()
            .delete(&id.to_string())
            .await
            .map_err(CoreError::wrap)?;
        self.up_to_date().await
    }

    /// These operations change the items' date on the server without saying what it is, and without
    /// it the next edit would look like a conflict.
    pub(crate) async fn up_to_date(&self) -> CoreResult<()> {
        self.sync_with_turn(true).await.map(drop)
    }

    async fn ask(&self, path: &str) -> CoreResult<String> {
        let request: RequestBuilder = self
            .configuration()
            .api_config
            .request(http::Method::GET, path);
        let r = request
            .with_extension(AuthRequired::Bearer)
            .send()
            .await
            .map_err(CoreError::wrap)?;
        let state = r.status();
        let text = r.text().await.map_err(CoreError::wrap)?;
        match state.as_u16() {
            200..300 => Ok(text),
            401 => Err(CoreError::SessionExpired),
            404 => Err(CoreError::NotFound),
            _ => Err(CoreError::Rejected(crate::login::reason_as_text(&text))),
        }
    }
}

/// bitwarden.com does not always give the same date for the same version: it answers a save with
/// one and then shows another almost equal. Its server allows a second of difference. We also
/// require the content to be identical.
pub(crate) fn may_be_the_same(a: DateTime<Utc>, b: DateTime<Utc>) -> bool {
    (a - b).abs() <= TimeDelta::seconds(1)
}

/// Compares everything that would be lost by saving on top.
fn same_content(a: &CipherView, b: &CipherView) -> CoreResult<bool> {
    let comparable = |v: &CipherView| -> CoreResult<Value> {
        let mut v = serde_json::to_value(v).map_err(CoreError::wrap)?;
        if let Some(o) = v.as_object_mut() {
            for not_content in [
                "revisionDate",
                "creationDate",
                "localData",
                "permissions",
                "edit",
                "viewPassword",
                "organizationUseTotp",
            ] {
                o.remove(not_content);
            }
            let attachments = o.get_mut("attachments").and_then(Value::as_array_mut);
            for a in attachments.into_iter().flatten() {
                // The download address changes in every response.
                a.as_object_mut().map(|a| a.remove("url"));
            }
            // What is empty arrives as an empty list, as null or not at all.
            o.retain(|_, v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty));
        }
        Ok(v)
    };
    Ok(comparable(a)? == comparable(b)?)
}

/// Reads a response and checks that nothing is missing when writing it again. If the server sends a
/// field the SDK does not know, saving on top would erase it.
fn lossless<T: serde::de::DeserializeOwned + serde::Serialize>(text: &str) -> CoreResult<T> {
    let original: Value = serde_json::from_str(text).map_err(CoreError::wrap)?;
    let read_data: T = serde_json::from_value(original.clone()).map_err(CoreError::wrap)?;
    let round_trip = serde_json::to_value(&read_data).map_err(CoreError::wrap)?;
    match first_loss(&original, &round_trip, "") {
        Some(field) => Err(CoreError::ReadOnly(format!(
            "it has a value this version does not know ({field})"
        ))),
        None => Ok(read_data),
    }
}

/// Copies in an old format of data that also travels in another field.
const REPEATED: [&str; 1] = ["login.uri"];

fn first_loss(before: &Value, after: &Value, path: &str) -> Option<String> {
    match (before, after) {
        (Value::Null, _) => None,
        (Value::Object(a), Value::Object(d)) => a.iter().find_map(|(k, v)| {
            let path = if path.is_empty() {
                k.clone()
            } else {
                format!("{path}.{k}")
            };
            if v.is_null() || REPEATED.contains(&path.as_str()) {
                return None;
            }
            match d.iter().find(|(other, _)| other.eq_ignore_ascii_case(k)) {
                Some((_, other)) => first_loss(v, other, &path),
                None => Some(path),
            }
        }),
        (Value::Array(a), Value::Array(d)) if a.len() == d.len() => {
            a.iter().zip(d).find_map(|(x, y)| first_loss(x, y, path))
        }
        (a, d) if a == d => None,
        _ => Some(path.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn read(v: Value) -> CoreResult<CipherDetailsResponseModel> {
        lossless(&v.to_string())
    }

    #[test]
    fn unknown_data_prevents_saving() {
        assert!(read(json!({"type": 1, "name": "x", "login": {"username": "y"}})).is_ok());
        assert!(read(json!({"type": 1, "new": null})).is_ok());
        for v in [
            json!({"type": 1, "new": "x"}),
            json!({"type": 1, "login": {"username": "y", "new": 3}}),
            json!({"type": 1, "login": {"uris": [{"uri": "a"}, {"uri": "b", "new": true}]}}),
            json!({"type": 1, "fields": [{"type": 0, "name": "a", "new": {}}]}),
        ] {
            let e = read(v).expect_err("must fail");
            assert!(
                matches!(&e, CoreError::ReadOnly(m) if m.contains("new")),
                "{e}"
            );
        }
    }
}
