//! Attachments. They are encrypted here, with their own key, and uploaded already encrypted.

use anyhow::{Context, anyhow};
use bitwarden_api_base::{AuthRequired, process_with_empty_response, urlencode};
use bitwarden_vault::{
    AttachmentFileUploadType, AttachmentView, Cipher, CipherId, CipherView,
    CreateAttachmentRequest, CreatedAttachment,
};
use zeroize::Zeroizing;

use crate::{
    CoreError, CoreResult, error::BadFile, items::read_only_reason, server::require_secure,
    session::Session,
};

/// What Bitwarden allows per file, also in Sends: 500 MB.
pub const MAX_FILE: u64 = 524_288_000;

pub(crate) fn require_size(content: &[u8]) -> CoreResult<()> {
    if content.len() as u64 > MAX_FILE {
        return Err(CoreError::BadFile(BadFile::TooLarge));
    }
    Ok(())
}

impl Session {
    async fn with_view(&self, id: CipherId) -> CoreResult<(Cipher, CipherView)> {
        let view = self.item(id).await?.view;
        let encrypted = self.store::<Cipher>()?.get(id).await;
        Ok((
            encrypted
                .map_err(CoreError::wrap)?
                .ok_or(CoreError::NotFound)?,
            view,
        ))
    }

    /// The item, if attachments can be added to it and removed.
    async fn editable(&self, id: CipherId) -> CoreResult<(Cipher, CipherView)> {
        let (encrypted, view) = self.with_view(id).await?;
        if let Some(m) = read_only_reason(&view) {
            return Err(CoreError::ReadOnly(m.into()));
        }
        if view.deleted_date.is_some() {
            return Err(CoreError::ReadOnly("it is in the trash".into()));
        }
        Ok((encrypted, view))
    }

    /// Encrypts a file and uploads it. If something fails, nothing is left halfway in the item.
    pub async fn attach(&self, id: CipherId, name: &str, content: &[u8]) -> CoreResult<()> {
        self.require_open()?;
        require_size(content)?;
        let _turn = self.turn.lock().await;
        // The item's key may have changed on another device, and not every server checks it.
        self.refresh(id).await?;
        let (encrypted, view) = self.editable(id).await?;
        let repeated = |a: &AttachmentView| a.file_name.as_deref() == Some(name);
        if view.attachments.iter().flatten().any(repeated) {
            return Err(CoreError::BadFile(BadFile::Repeated));
        }
        let revision = encrypted.revision_date;
        let attachments = self.pm.vault().attachments();
        let data = AttachmentView {
            id: None,
            url: None,
            size: None,
            size_name: None,
            file_name: Some(name.into()),
            key: None,
        };
        let r = attachments
            .encrypt_buffer(encrypted, data, content)
            .map_err(CoreError::wrap)?;
        let request = CreateAttachmentRequest {
            key: r.attachment.key.context("the attachment key is missing")?,
            file_name: r.attachment.file_name.context("the name is missing")?,
            file_size: r.contents.len() as u64,
            last_known_revision_date: revision,
        };
        let slot = attachments
            .create_attachment(id, request)
            .await
            .map_err(CoreError::wrap)?;
        let upload = self.upload_attachment(id, &slot, r.contents).await;
        if upload.is_err() {
            // Without its file, the attachment is useless.
            let _ = attachments.delete_attachment(id, slot.attachment_id).await;
        }
        // What comes next only updates the local copy. If it fails, what happened does not change.
        let _ = self.up_to_date().await;
        upload
    }

    async fn upload_attachment(
        &self,
        id: CipherId,
        slot: &CreatedAttachment,
        ciphertext: Vec<u8>,
    ) -> CoreResult<()> {
        let c = self.configuration();
        let client = &c.api_config.client;
        let request = match slot.file_upload_type {
            AttachmentFileUploadType::Azure => {
                require_secure(&slot.upload_url)?;
                let mut p = client
                    .put(&slot.upload_url)
                    .header("x-ms-blob-type", "BlockBlob")
                    .header("content-type", "application/octet-stream");
                // The version the server signed the address with.
                let url = reqwest::Url::parse(&slot.upload_url).map_err(CoreError::wrap)?;
                if let Some((_, v)) = url.query_pairs().find(|(k, _)| k == "sv") {
                    p = p.header("x-ms-version", v.into_owned());
                }
                p.body(ciphertext)
            }
            AttachmentFileUploadType::Direct => {
                let url = format!(
                    "{}/ciphers/{id}/attachment/{}",
                    c.api_config.base_path,
                    urlencode(&slot.attachment_id)
                );
                let name = slot.encrypted_name();
                let part = reqwest::multipart::Part::bytes(ciphertext)
                    .file_name(name)
                    .mime_str("application/octet-stream")
                    .map_err(CoreError::wrap)?;
                client
                    .post(url)
                    .with_extension(AuthRequired::Bearer)
                    .multipart(reqwest::multipart::Form::new().part("data", part))
            }
        };
        process_with_empty_response(request)
            .await
            .map_err(CoreError::wrap)
    }

    /// Downloads and decrypts an attachment.
    pub async fn download_attachment(
        &self,
        id: CipherId,
        attachment: &str,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        self.require_open()?;
        let (encrypted, view) = self.with_view(id).await?;
        let data = view
            .attachments
            .into_iter()
            .flatten()
            .find(|a| a.id.as_deref() == Some(attachment))
            .ok_or(CoreError::NotFound)?;
        let attachments = self.pm.vault().attachments();
        let url = attachments
            .get_attachment_download_url(id, attachment.into(), None)
            .await
            .map_err(CoreError::wrap)?;
        let ciphertext = self.download_file(&url).await?;
        // If it arrives cut off or altered, it cannot be decrypted.
        attachments
            .decrypt_buffer(encrypted, data, &ciphertext)
            .map(Zeroizing::new)
            .map_err(|_| CoreError::BadFile(BadFile::Damaged))
    }

    /// Without the account's token: the address already carries its own permission.
    async fn download_file(&self, url: &str) -> CoreResult<Vec<u8>> {
        require_secure(url)?;
        let c = self.configuration();
        let r = c.api_config.client.get(url).send().await;
        let r = r.map_err(CoreError::wrap)?;
        match r.status().as_u16() {
            200..300 => {}
            404 => return Err(CoreError::NotFound),
            n => return Err(anyhow!("the server does not deliver the file ({n})").into()),
        }
        // A cut halfway through the file.
        let data = r.bytes().await.map_err(|_| CoreError::Offline)?;
        Ok(data.into())
    }

    pub async fn delete_attachment(&self, id: CipherId, attachment: &str) -> CoreResult<()> {
        self.require_open()?;
        let _turn = self.turn.lock().await;
        self.editable(id).await?;
        let attachments = self.pm.vault().attachments();
        let r = attachments.delete_attachment(id, attachment.into()).await;
        let _ = self.up_to_date().await;
        r.map(drop).map_err(CoreError::wrap)
    }

    /// Encrypts a very old attachment again with its own key.
    pub async fn renew_attachment(&self, id: CipherId, attachment: &str) -> CoreResult<()> {
        self.require_open()?;
        let _turn = self.turn.lock().await;
        self.refresh(id).await?;
        self.reencrypt(id, attachment).await
    }

    pub(crate) async fn reencrypt(&self, id: CipherId, attachment: &str) -> CoreResult<()> {
        self.editable(id).await?;
        let attachments = self.pm.vault().attachments();
        let r = attachments.upgrade_attachment(id, attachment.into()).await;
        let _ = self.up_to_date().await;
        r.map(drop).map_err(CoreError::wrap)
    }
}

trait UploadSlot {
    fn encrypted_name(&self) -> String;
}

impl UploadSlot for CreatedAttachment {
    /// The way the official app sends it: the file name is encrypted too.
    fn encrypted_name(&self) -> String {
        let all = self.cipher.attachments.iter().flatten();
        all.filter(|a| a.id.as_deref() == Some(&self.attachment_id))
            .find_map(|a| a.file_name.as_ref().map(ToString::to_string))
            .unwrap_or_else(|| "data".into())
    }
}
