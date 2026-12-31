//! Bitwarden Send: texts and files shared with a link.
//!
//! Each Send's key goes in the link, after `#`, which the browser does not send to the server.

use anyhow::{Context, anyhow};
use bitwarden_send::{
    AuthType, FileUploadType, Send, SendAddRequest, SendEditRequest, SendId, SendType, SendView,
    SendViewType,
};

use crate::{
    CoreError, CoreResult, attachments::require_size, server::require_secure, session::Session,
};

#[derive(Clone, Debug)]
pub struct SendItem {
    pub view: SendView,
    /// What is sent to whoever will receive it. It holds the key: whoever has it can read it.
    pub link: String,
    /// Why it cannot be changed, if that is the case.
    pub read_only: Option<&'static str>,
}

pub struct Sends {
    pub sends: Vec<SendItem>,
    pub unknown: usize,
}

const DAMAGED: &str = "it has data that cannot be decrypted";
const SHARES_ITEM: &str = "it shares an item, which we do not support yet";

impl Session {
    /// This account's Sends, from this device's copy. It does not use the network.
    pub async fn sends(&self) -> CoreResult<Sends> {
        self.require_open()?;
        let base = self.server().await.sends_web();
        let all = self
            .store::<Send>()?
            .list()
            .await
            .map_err(CoreError::wrap)?;
        let total = all.len();
        let sends: Vec<_> = all
            .iter()
            .filter_map(|e| self.decrypt_send(e, &base))
            .collect();
        Ok(Sends {
            unknown: self.unknown_sends().await + total - sends.len(),
            sends,
        })
    }

    fn decrypt_send(&self, e: &Send, base: &str) -> Option<SendItem> {
        let view: SendView = self.pm.0.internal.get_key_store().decrypt(e).ok()?;
        // The SDK leaves empty what it cannot decrypt. Saving it like that would erase it.
        let missing = view.name.is_empty()
            || e.notes.is_some() != view.notes.is_some()
            || e.text.is_some() != view.text.is_some()
            || e.file.is_some() != view.file.is_some()
            || e.text.as_ref().is_some_and(|t| t.text.is_some())
                != view.text.as_ref().is_some_and(|t| t.text.is_some());
        let read_only = if view.r#type == SendType::Item {
            Some(SHARES_ITEM)
        } else if missing {
            Some(DAMAGED)
        } else {
            None
        };
        let who = view.access_id.as_deref().unwrap_or_default();
        let key = view.key.as_deref().unwrap_or_default();
        Some(SendItem {
            link: format!("{base}{who}/{key}"),
            read_only,
            view,
        })
    }

    async fn send_of(&self, view: &SendView) -> CoreResult<SendItem> {
        let id = view.id.context("the Send has no identifier")?;
        let e = self
            .store::<Send>()?
            .get(id)
            .await
            .map_err(CoreError::wrap)?;
        let base = self.server().await.sends_web();
        let e = e.ok_or(CoreError::NotFound)?;
        self.decrypt_send(&e, &base)
            .ok_or_else(|| anyhow!("the Send cannot be decrypted").into())
    }

    /// Creates a Send. File ones carry their contents; if it cannot be uploaded, nothing is left.
    pub async fn create_send(
        &self,
        new: SendAddRequest,
        file: Option<Vec<u8>>,
    ) -> CoreResult<SendItem> {
        self.require_open()?;
        let is_file = matches!(new.view_type, SendViewType::File(_));
        if is_file != file.is_some() {
            return Err(anyhow!("the Send and its content do not match").into());
        }
        let _turn = self.turn.lock().await;
        let sends = self.pm.sends();
        let Some(file) = file else {
            let view = sends.create(new).await.map_err(CoreError::wrap)?;
            return self.send_of(&view).await;
        };
        require_size(&file)?;
        let r = sends
            .create_file_send(new, file)
            .await
            .map_err(CoreError::wrap)?;
        let id = r.send.id.context("the Send has no identifier")?;
        let secure = match r.file_upload_type {
            FileUploadType::Azure => require_secure(&r.url),
            FileUploadType::Direct => Ok(()),
        };
        let upload = match secure {
            Ok(()) => sends
                .upload_send_file(
                    id,
                    r.file_id,
                    r.encrypted_file_name,
                    r.file_upload_type,
                    r.url,
                    r.encrypted_file_buffer,
                )
                .await
                .map_err(CoreError::wrap),
            e => e,
        };
        if let Err(e) = upload {
            let _ = self.remove_send(id).await;
            return Err(e);
        }
        self.send_of(&r.send).await
    }

    /// Saves the changes of a Send, which start from the version `before`.
    ///
    /// With [`CoreError::Conflict`] the local copy already has the server's new version.
    pub async fn edit_send(
        &self,
        before: &SendView,
        change: SendEditRequest,
    ) -> CoreResult<SendItem> {
        self.require_open()?;
        let id = before.id.context("the Send has no identifier")?;
        let _turn = self.turn.lock().await;
        self.unchanged_by_others(id, before).await?;
        let view = self
            .pm
            .sends()
            .edit(id, change)
            .await
            .map_err(CoreError::wrap)?;
        self.send_of(&view).await
    }

    /// Requests the Send from the server and checks that it is the one being viewed.
    async fn unchanged_by_others(&self, id: SendId, before: &SendView) -> CoreResult<()> {
        let current = match self.pm.sends().fetch(id).await.map_err(CoreError::wrap) {
            // It expired, or it was deleted on another device.
            Err(CoreError::NotFound) => {
                let _ = self.store::<Send>()?.remove(id).await;
                return Err(CoreError::NotFound);
            }
            r => r?,
        };
        let base = String::new();
        let now = self
            .decrypt_send(&current, &base)
            .ok_or(CoreError::ReadOnly(DAMAGED.into()))?;
        if let Some(m) = now.read_only {
            return Err(CoreError::ReadOnly(m.into()));
        }
        if !same_send(&now.view, before) {
            return Err(CoreError::Conflict);
        }
        Ok(())
    }

    /// Removes the password or the email list: anyone with the link will be able to see it.
    pub async fn open_send_to_everyone(&self, before: &SendView) -> CoreResult<SendItem> {
        self.require_open()?;
        let id = before.id.context("the Send has no identifier")?;
        let _turn = self.turn.lock().await;
        if before.auth_type == AuthType::Email {
            let c = self.configuration();
            let r = c
                .api_client
                .sends_api()
                .put_remove_auth(&id.to_string())
                .await;
            let e = Send::try_from(r.map_err(CoreError::wrap)?).map_err(CoreError::wrap)?;
            self.store::<Send>()?
                .set(id, e)
                .await
                .map_err(CoreError::wrap)?;
            return self.send_of(before).await;
        }
        let view = self.pm.sends().remove_password(id).await;
        self.send_of(&view.map_err(CoreError::wrap)?).await
    }

    pub async fn delete_send(&self, id: SendId) -> CoreResult<()> {
        let _turn = self.turn.lock().await;
        self.remove_send(id).await
    }

    /// It does not use the SDK's deletion: if that fails, it silently leaves it for later.
    async fn remove_send(&self, id: SendId) -> CoreResult<()> {
        let c = self.configuration();
        let r = c.api_client.sends_api().delete(&id.to_string()).await;
        match r.map_err(CoreError::wrap) {
            // It was already gone.
            Ok(()) | Err(CoreError::NotFound) => {}
            e => return e,
        }
        let store = self.store::<Send>()?;
        store.remove(id).await.map_err(CoreError::wrap)
    }
}

/// Compares what can be changed. The date is no use: some servers change it every time someone
/// opens the link.
fn same_send(a: &SendView, b: &SendView) -> bool {
    let text = |v: &SendView| v.text.as_ref().map(|t| (t.text.clone(), t.hidden));
    let file = |v: &SendView| v.file.as_ref().map(|f| f.file_name.clone());
    a.name == b.name
        && a.notes == b.notes
        && a.key == b.key
        && a.has_password == b.has_password
        && text(a) == text(b)
        && file(a) == file(b)
        && a.max_access_count == b.max_access_count
        && a.disabled == b.disabled
        && a.hide_email == b.hide_email
        && a.deletion_date == b.deletion_date
        && a.expiration_date == b.expiration_date
        && a.emails == b.emails
        && a.auth_type == b.auth_type
}
