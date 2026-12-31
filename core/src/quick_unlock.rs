//! Unlocking an account without the master password: with a PIN or with Windows Hello.
//!
//! Each can work only while the program stays open (what unlocks the account stays in memory) or also
//! after a restart (it is stored on this device).
//!
//! The envelopes are the SDK's, the same the official app uses. The PIN's is expensive to try on
//! purpose. Windows Hello's is locked with a signature Windows only gives to the person.

use std::sync::{Arc, atomic::Ordering};

use anyhow::{Context, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD};
use bitwarden_core::key_management::{
    KeySlotIds, SymmetricKeySlotId, crypto::InitUserCryptoMethod,
};
use bitwarden_crypto::{
    Decryptable, EncString, KeyStore, PrimitiveEncryptable,
    safe::{
        HighEntropySecret, PasswordProtectedKeyEnvelope, PasswordProtectedKeyEnvelopeNamespace,
        SecretProtectedKeyEnvelope, SecretProtectedKeyEnvelopeNamespace,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{CoreError, CoreResult, Hello, session::Session, storage::MaskedKey};

/// Like the official app.
pub const MIN_PIN: usize = 4;
const ATTEMPTS: u8 = 5;

/// What is stored on this device.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct QuickUnlock {
    pub pin: Option<Pin>,
    pub hello: Option<SavedHello>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Pin {
    /// Encrypted with the account's key, to seal the envelope again after unlocking with the
    /// password.
    encrypted: EncString,
    /// Only if it is valid when the program opens.
    envelope: Option<PasswordProtectedKeyEnvelope>,
    failures: u8,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SavedHello {
    /// Only if it is valid when the program opens.
    envelope: Option<HelloEnvelope>,
}

#[derive(Clone, Serialize, Deserialize)]
struct HelloEnvelope {
    /// What Windows signs. It is not secret.
    challenge: uuid::Uuid,
    envelope: SecretProtectedKeyEnvelope,
}

/// What is only valid while the program stays open. Locking does not erase it.
#[derive(Default)]
pub(crate) struct InMemory {
    pin: Option<PasswordProtectedKeyEnvelope>,
    key: Option<MaskedKey>,
}

/// What is set up in an account and whether it works right now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnlockMethods {
    pub pin: Option<UnlockMethod>,
    pub hello: Option<UnlockMethod>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnlockMethod {
    /// Also valid as soon as the program opens.
    pub at_start: bool,
    /// Otherwise, the account must first be unlocked once with the password.
    pub ready: bool,
}

fn secret(h: &dyn Hello, challenge: uuid::Uuid) -> CoreResult<HighEntropySecret> {
    let signature = h.sign(challenge.as_bytes()).ok_or(CoreError::Cancelled)?;
    let hash = Zeroizing::new(STANDARD.encode(Sha256::digest(&signature)));
    hash.parse().map_err(CoreError::wrap)
}

/// The system's questions wait for the person, so they go on a separate thread.
async fn ask_user<T: Send + 'static>(
    f: impl FnOnce() -> CoreResult<T> + Send + 'static,
) -> CoreResult<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(CoreError::wrap)?
}

impl Session {
    pub async fn unlock_methods(&self) -> UnlockMethods {
        let memory = self.in_memory.lock().await;
        let account = self.account.get().await;
        let a = &account.quick_unlock;
        UnlockMethods {
            pin: a.pin.as_ref().map(|p| UnlockMethod {
                at_start: p.envelope.is_some(),
                ready: p.envelope.is_some() || memory.pin.is_some(),
            }),
            hello: a.hello.as_ref().map(|h| UnlockMethod {
                at_start: h.envelope.is_some(),
                ready: h.envelope.is_some() || memory.key.is_some(),
            }),
        }
    }

    /// Sets a PIN, or changes the existing one.
    pub async fn set_pin(&self, pin: &str, at_start: bool) -> CoreResult<()> {
        self.require_open()?;
        if pin.chars().count() < MIN_PIN {
            return Err(anyhow!("the PIN is too short").into());
        }
        if self.organization_data().await.policies().without_pin {
            return Err(anyhow!("the organization does not allow a PIN").into());
        }
        let (encrypted, envelope) = {
            let mut ctx = self.pm.0.internal.get_key_store().context_mut();
            let encrypted = pin.encrypt(&mut ctx, SymmetricKeySlotId::User);
            (
                encrypted.map_err(CoreError::wrap)?,
                pin_envelope(pin, &ctx)?,
            )
        };
        let mut memory = self.in_memory.lock().await;
        let new = Pin {
            encrypted,
            envelope: at_start.then(|| envelope.clone()),
            failures: 0,
        };
        self.account
            .change(|c| c.quick_unlock.pin = Some(new))
            .await?;
        memory.pin = Some(envelope);
        Ok(())
    }

    pub async fn remove_pin(&self) -> CoreResult<()> {
        let mut memory = self.in_memory.lock().await;
        memory.pin = None;
        Ok(self.account.change(|c| c.quick_unlock.pin = None).await?)
    }

    /// At the fifth wrong PIN it is removed and the account must be logged out, as in the official
    /// app.
    pub async fn unlock_with_pin(&self, pin: &str) -> CoreResult<()> {
        let lock_requests = self.lock_requests.load(Ordering::SeqCst);
        let saved = self.account.get().await.quick_unlock.pin.clone();
        let saved = saved.ok_or(CoreError::NotFound)?;
        let envelope = self.in_memory.lock().await.pin.clone();
        let envelope = envelope
            .or(saved.envelope.clone())
            .ok_or(CoreError::NotFound)?;
        let method = InitUserCryptoMethod::PinEnvelope {
            pin: pin.to_owned(),
            pin_protected_user_key_envelope: envelope.clone(),
        };
        // It is recorded before trying: closing the program halfway does not give a free attempt.
        let failures = saved.failures.saturating_add(1);
        self.account
            .change(|c| {
                if let Some(p) = &mut c.quick_unlock.pin {
                    p.failures = failures;
                }
            })
            .await?;
        match self.open_with(lock_requests, method).await {
            Err(CoreError::WrongPin) if failures >= ATTEMPTS => {
                self.remove_pin().await?;
                Err(CoreError::PinExhausted)
            }
            r => r,
        }
    }

    /// Asks the system and, if the person says yes, from now on it is valid for this account.
    pub async fn set_hello(
        &self,
        hello: Arc<dyn Hello>,
        text: String,
        at_start: bool,
    ) -> CoreResult<()> {
        self.require_open()?;
        let envelope = if at_start {
            let challenge = uuid::Uuid::new_v4();
            let secret = ask_user(move || secret(&*hello, challenge)).await?;
            // It may have been locked while asking.
            self.require_open()?;
            let envelope = SecretProtectedKeyEnvelope::seal(
                SymmetricKeySlotId::User,
                &secret,
                SecretProtectedKeyEnvelopeNamespace::DesktopBiometricUnlock,
                &self.pm.0.internal.get_key_store().context(),
            );
            Some(HelloEnvelope {
                challenge,
                envelope: envelope.map_err(CoreError::wrap)?,
            })
        } else {
            let yes = ask_user(move || Ok(hello.confirm(&text))).await?;
            if !yes {
                return Err(CoreError::Cancelled);
            }
            None
        };
        let key = self.masked_key().await?;
        let mut memory = self.in_memory.lock().await;
        self.account
            .change(|c| c.quick_unlock.hello = Some(SavedHello { envelope }))
            .await?;
        memory.key = Some(key);
        Ok(())
    }

    pub async fn remove_hello(&self) -> CoreResult<()> {
        let mut memory = self.in_memory.lock().await;
        memory.key = None;
        Ok(self.account.change(|c| c.quick_unlock.hello = None).await?)
    }

    pub async fn unlock_with_hello(&self, hello: Arc<dyn Hello>, text: String) -> CoreResult<()> {
        let lock_requests = self.lock_requests.load(Ordering::SeqCst);
        let key = self.key_with_hello(hello, text).await?;
        let method = InitUserCryptoMethod::DecryptedKey {
            decrypted_user_key: key.to_string(),
        };
        self.open_with(lock_requests, method).await
    }

    /// The account's key, if the person says yes.
    pub(crate) async fn key_with_hello(
        &self,
        hello: Arc<dyn Hello>,
        text: String,
    ) -> CoreResult<Zeroizing<String>> {
        let saved = self.account.get().await.quick_unlock.hello.clone();
        let saved = saved.ok_or(CoreError::NotFound)?;
        if self.in_memory.lock().await.key.is_some() {
            if !ask_user(move || Ok(hello.confirm(&text))).await? {
                return Err(CoreError::Cancelled);
            }
            // It is only unmasked after the yes. It may have been removed meanwhile.
            let memory = self.in_memory.lock().await;
            Ok(memory.key.as_ref().ok_or(CoreError::NotFound)?.unmask()?)
        } else {
            let s = saved.envelope.ok_or(CoreError::NotFound)?;
            let secret = ask_user(move || secret(&*hello, s.challenge)).await?;
            open_envelope(&s.envelope, &secret)
        }
    }

    async fn masked_key(&self) -> CoreResult<MaskedKey> {
        let key = self.pm.crypto().get_user_encryption_key().await;
        let key = Zeroizing::new(key.map_err(CoreError::wrap)?.to_string());
        Ok(MaskedKey::mask(&key)?)
    }

    /// With the account just unlocked, prepares what will unlock it next time. `pin` is the one
    /// just used.
    pub(crate) async fn prepare_quick_unlock(&self, pin: Option<&str>) -> CoreResult<()> {
        let quick_unlock = self.account.get().await.quick_unlock.clone();
        if quick_unlock.hello.is_some() {
            let key = self.masked_key().await?;
            self.in_memory.lock().await.key = Some(key);
        }
        let Some(saved) = quick_unlock.pin else {
            return Ok(());
        };
        if saved.failures > 0 {
            self.account
                .change(|c| {
                    if let Some(p) = &mut c.quick_unlock.pin {
                        p.failures = 0;
                    }
                })
                .await?;
        }
        let envelope = self.in_memory.lock().await.pin.clone();
        // It only decrypts if the account still has the same key as when the envelope was sealed.
        let decrypted: Result<String, _> = {
            let mut ctx = self.pm.0.internal.get_key_store().context_mut();
            saved.encrypted.decrypt(&mut ctx, SymmetricKeySlotId::User)
        };
        let new = match (decrypted, envelope.or(saved.envelope.clone()), pin) {
            (Ok(_), Some(envelope), _) => {
                self.in_memory.lock().await.pin = Some(envelope);
                return Ok(());
            }
            (Ok(p), None, _) => Zeroizing::new(p),
            (Err(_), _, Some(p)) => Zeroizing::new(p.to_owned()),
            // The account's key has changed: it must be set up again. If it was just locked there
            // is no telling, and it is left alone.
            (Err(_), _, None) if !self.locked() => return self.remove_pin().await,
            (Err(e), _, None) => return Err(CoreError::wrap(e)),
        };
        self.set_pin(&new, saved.envelope.is_some()).await
    }
}

fn pin_envelope(
    pin: &str,
    ctx: &bitwarden_crypto::KeyStoreContext<'_, KeySlotIds>,
) -> CoreResult<PasswordProtectedKeyEnvelope> {
    PasswordProtectedKeyEnvelope::seal(
        SymmetricKeySlotId::User,
        pin,
        PasswordProtectedKeyEnvelopeNamespace::PinUnlock,
        ctx,
    )
    .map_err(CoreError::wrap)
}

/// The account's key, the way the SDK asks for it to unlock it.
fn open_envelope(
    envelope: &SecretProtectedKeyEnvelope,
    secret: &HighEntropySecret,
) -> CoreResult<Zeroizing<String>> {
    let separate = KeyStore::<KeySlotIds>::default();
    let mut ctx = separate.context_mut();
    let position = envelope
        .unseal(
            secret,
            SecretProtectedKeyEnvelopeNamespace::DesktopBiometricUnlock,
            &mut ctx,
        )
        // Windows Hello was removed and set up again: its key is now another.
        .context("Windows Hello has changed and no longer opens this account: set it up again")?;
    #[allow(deprecated)]
    let key = ctx
        .dangerous_get_symmetric_key(position)
        .map_err(CoreError::wrap)?;
    Ok(Zeroizing::new(key.to_base64().to_string()))
}
