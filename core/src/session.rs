//! An account open on this device: lock, unlock and sync.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context, anyhow};
use bitwarden_api_api::models::SyncResponseModel;
use bitwarden_core::{
    UserId,
    client::{ApiConfigurations, encryption_settings::EncryptionSettingsError},
    key_management::{
        LocalUserDataKeyState,
        account_cryptographic_state::WrappedAccountCryptographicState,
        crypto::{InitUserCryptoMethod, InitUserCryptoRequest},
    },
};
use bitwarden_crypto::CryptoError;
use bitwarden_crypto_sync_handler::CryptoSyncData;
use bitwarden_pm::{PasswordManagerClient, UnlockError, UnlockMethod};
use bitwarden_send::{Send, SendId};
use bitwarden_state::{
    DatabaseConfiguration, PersistedValueItem,
    registry::StateRegistry,
    repository::{Repository, RepositoryItem, RepositoryMigrationStep::Add, RepositoryMigrations},
};
use bitwarden_vault::{Cipher, CipherId, Folder, FolderId};
use chrono::{DateTime, Utc};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::{
    CoreError, CoreResult,
    engine::{Inner, Reservation},
    login::identity,
    organizations::Organizations,
    quick_unlock::InMemory,
    storage::{Account, StoredFile},
    tokens::{TokenGate, Tokens},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    NoChanges,
    Updated,
    /// The account's keys changed and the vault was locked.
    MustUnlock,
}

/// Goes up when the local copy starts storing something new. 1: Sends and whether the account is a
/// paid one. 2: organizations.
const PARTS: u32 = 2;

pub struct Session {
    pub(crate) pm: PasswordManagerClient,
    pub(crate) tokens: Arc<Tokens>,
    pub(crate) account: Arc<StoredFile<Account>>,
    inner: Arc<Inner>,
    user: UserId,
    /// Syncing and writing at the same time could drop from the local copy what was just saved.
    pub(crate) turn: Mutex<()>,
    /// How many times locking was requested.
    pub(crate) lock_requests: AtomicU64,
    pub(crate) in_memory: Mutex<InMemory>,
    /// Declared last so it is dropped after the database is closed.
    reservation: Reservation,
}

impl Session {
    /// Prepares a saved account, locked.
    pub(crate) async fn mount(
        inner: Arc<Inner>,
        account: Arc<StoredFile<Account>>,
        reservation: Reservation,
    ) -> CoreResult<Self> {
        let (user, server) = account.initial_value(|c| (c.user, c.server.clone()));
        let data = StateRegistry::new_with_db(
            DatabaseConfiguration::Sqlite {
                db_name: user.to_string(),
                folder_path: inner.folder().to_path_buf(),
            },
            tables(),
        )
        .await
        .map_err(CoreError::wrap)?;
        let tokens = Arc::new(Tokens::default());
        // The renewal uses a separate client, so as not to go through itself.
        tokens.activate(
            account.clone(),
            identity(&inner.bare_client(&server)),
            inner.device_id.clone(),
        );
        let client = inner.client(&server, Arc::new(TokenGate(tokens.clone())), data);
        // A damaged field must be a visible error and not a blank that is later saved as empty.
        client
            .flags()
            .load(HashMap::from([(
                "pm-34500-strict-cipher-decryption".into(),
                true,
            )]))
            .await;
        if !client.flags().get().await.strict_cipher_decryption {
            return Err(anyhow!("cannot enable strict decryption").into());
        }
        Ok(Self {
            pm: PasswordManagerClient(client),
            tokens,
            account,
            inner,
            user,
            turn: Mutex::new(()),
            lock_requests: AtomicU64::new(0),
            in_memory: Mutex::default(),
            reservation,
        })
    }

    /// Saves an account that has just logged in and opens its vault. If the password is not
    /// correct, the device keeps what it had.
    pub(crate) async fn new(
        inner: Arc<Inner>,
        account: Account,
        method: InitUserCryptoMethod,
    ) -> CoreResult<Self> {
        let reservation = inner.reserve(account.user)?;
        // First in memory: until the password is known to be right nothing is written.
        let probe = PasswordManagerClient(inner.bare_client(&account.server));
        open_vault(&probe, &account, method).await?;
        let key = probe
            .crypto()
            .get_user_encryption_key()
            .await
            .map_err(CoreError::wrap)?;
        probe.unlock().lock().await;

        let path = inner.path(account.user);
        let session = Self::mount(
            inner,
            Arc::new(StoredFile::create(path, account.clone())?),
            reservation,
        )
        .await?;
        let method = InitUserCryptoMethod::DecryptedKey {
            decrypted_user_key: key.to_string(),
        };
        open_vault(&session.pm, &account, method).await?;
        Ok(session)
    }

    pub fn user(&self) -> UserId {
        self.user
    }

    pub async fn email(&self) -> String {
        self.account.get().await.email.clone()
    }

    pub async fn synced(&self) -> Option<DateTime<Utc>> {
        self.account.get().await.synced
    }

    pub(crate) async fn unknown_items(&self) -> usize {
        self.account.get().await.unknown_items
    }

    pub(crate) async fn unknown_sends(&self) -> usize {
        self.account.get().await.unknown_sends
    }

    /// Whether the account can use what is paid for on bitwarden.com: archive, attachments and file
    /// Sends. The server decides; this only serves to explain it beforehand.
    pub async fn premium(&self) -> bool {
        self.account.get().await.premium
    }

    pub(crate) async fn organization_data(&self) -> Organizations {
        self.account.get().await.organizations.clone()
    }

    pub(crate) async fn generated_list(&self) -> Vec<bitwarden_vault::PasswordHistory> {
        self.account.get().await.generated.clone()
    }

    pub(crate) async fn change_generated(
        &self,
        change: impl FnOnce(&mut Vec<bitwarden_vault::PasswordHistory>),
    ) -> CoreResult<()> {
        Ok(self.account.change(|c| change(&mut c.generated)).await?)
    }

    pub async fn server(&self) -> crate::Server {
        self.account.get().await.server.clone()
    }

    pub(crate) async fn notifications_address(&self) -> String {
        self.account.get().await.server.notifications.clone()
    }

    #[cfg(test)]
    pub(crate) fn test_account(&self) -> &StoredFile<Account> {
        &self.account
    }

    pub(crate) fn device_id(&self) -> &str {
        &self.inner.device_id
    }

    pub(crate) fn configuration(&self) -> Arc<ApiConfigurations> {
        self.pm.0.internal.get_api_configurations()
    }

    pub(crate) fn store<T: RepositoryItem>(&self) -> CoreResult<Arc<dyn Repository<T>>> {
        self.pm
            .platform()
            .state()
            .get::<T>()
            .map_err(CoreError::wrap)
    }

    pub fn locked(&self) -> bool {
        !self.pm.is_unlocked()
    }

    pub(crate) fn require_open(&self) -> CoreResult<()> {
        if self.locked() {
            return Err(CoreError::Locked);
        }
        Ok(())
    }

    /// Erases the keys from memory. It waits for nothing, not even a running sync.
    pub async fn lock(&self) {
        self.lock_requests.fetch_add(1, Ordering::SeqCst);
        self.pm.unlock().lock().await;
    }

    /// It needs no connection.
    pub async fn unlock(&self, password: &str) -> CoreResult<()> {
        if !self.locked() {
            return Ok(());
        }
        let lock_requests = self.lock_requests.load(Ordering::SeqCst);
        let method = with_password(&*self.account.get().await, password);
        self.open_with(lock_requests, method).await
    }

    /// `lock_requests` is the lock request count from before the person was asked.
    pub(crate) async fn open_with(
        &self,
        lock_requests: u64,
        method: InitUserCryptoMethod,
    ) -> CoreResult<()> {
        if !self.locked() {
            return Ok(());
        }
        let account = self.account.get().await.clone();
        let pin = match &method {
            InitUserCryptoMethod::PinEnvelope { pin, .. } => Some(Zeroizing::new(pin.clone())),
            _ => None,
        };
        open_vault(&self.pm, &account, method).await?;
        // The account is already unlocked: if this fails, only next time's shortcut is lost.
        let _ = self
            .prepare_quick_unlock(pin.as_ref().map(|p| p.as_str()))
            .await;
        // If locking was requested in the meantime, locking wins.
        if self.lock_requests.load(Ordering::SeqCst) != lock_requests {
            self.lock().await;
            return Err(CoreError::Locked);
        }
        Ok(())
    }

    /// Checks the password without changing anything, for the items that ask for it again.
    pub async fn check_password(&self, password: &str) -> CoreResult<()> {
        let account = self.account.get().await.clone();
        let separate = PasswordManagerClient(self.inner.bare_client(&account.server));
        let r = open_vault(&separate, &account, with_password(&account, password)).await;
        separate.unlock().lock().await;
        r
    }

    /// Brings the server's changes. With `always` it does not ask first whether there are any.
    pub async fn sync(&self, always: bool) -> CoreResult<SyncOutcome> {
        let _turn = self.turn.lock().await;
        self.sync_with_turn(always).await
    }

    pub(crate) async fn sync_with_turn(&self, always: bool) -> CoreResult<SyncOutcome> {
        // It asks before downloading: if something changes in between, it will show next time.
        let revision = self
            .configuration()
            .api_client
            .accounts_api()
            .get_account_revision_date()
            .await
            .map_err(CoreError::wrap)?;
        if revision < 0 {
            return Err(CoreError::SessionExpired);
        }
        let same = {
            let c = self.account.get().await;
            c.revision == Some(revision) && c.parts == PARTS
        };
        if !always && same {
            self.account.change(|c| c.synced = Some(Utc::now())).await?;
            return Ok(SyncOutcome::NoChanges);
        }
        let r = self
            .configuration()
            .api_client
            .sync_api()
            .get(Some(false))
            .await
            .map_err(CoreError::wrap)?;
        let lock = self.save_account(&r).await?;
        self.save_vault(r, revision).await?;
        if lock {
            self.lock().await;
            return Ok(SyncOutcome::MustUnlock);
        }
        Ok(SyncOutcome::Updated)
    }

    /// Saves the data for unlocking. Returns whether the open keys are no longer valid.
    async fn save_account(&self, r: &SyncResponseModel) -> CoreResult<bool> {
        let profile = r
            .profile
            .as_deref()
            .context("the server does not send the profile")?;
        if profile.id != Some(self.user.into()) {
            return Err(anyhow!("the server sends another account's data").into());
        }
        let keys = CryptoSyncData::try_from(r).map_err(CoreError::wrap)?;
        let now = self.account.get().await.clone();
        let stamp = profile.security_stamp.clone();
        if now.stamp.is_some() && stamp.is_some() && now.stamp != stamp {
            return Err(CoreError::SessionExpired);
        }
        let is_new = |e: &WrappedAccountCryptographicState| {
            matches!(e, WrappedAccountCryptographicState::V2 { .. })
        };
        let state = keys.account_cryptographic_state;
        let mut raise = false;
        if let Some(e) = &state {
            if is_new(&now.state) && !is_new(e) {
                return Err(anyhow!(
                    "the server tries to go back to older encryption: not accepted"
                )
                .into());
            }
            raise = is_new(e) && !is_new(&now.state);
        }
        let decrypted = keys.user_decryption;
        let organizations = Organizations::from_sync(r);
        if !self.locked() {
            organizations.open(&self.pm).await;
        }
        let on_trial = profile
            .premium_trial_end_date
            .as_deref()
            .is_some_and(|f| DateTime::parse_from_rfc3339(f).is_ok_and(|f| f > Utc::now()));
        let premium = profile.premium == Some(true)
            || profile.premium_from_organization == Some(true)
            || on_trial;
        self.account
            .change(|c| {
                c.stamp = stamp.or(c.stamp.take());
                c.premium = premium;
                if organizations.policies().without_pin {
                    c.quick_unlock.pin = None;
                }
                c.organizations = organizations;
                if let Some(e) = state {
                    c.state = e;
                }
                if let Some(d) = decrypted {
                    if let Some(unlock_data) = d.master_password_unlock {
                        c.unlock_data = unlock_data;
                    }
                    c.upgrade_token = d.v2_upgrade_token;
                }
                // If what follows fails, the next sync repeats all of it.
                c.revision = None;
            })
            .await?;
        Ok(raise)
    }

    pub(crate) async fn save_vault(&self, r: SyncResponseModel, revision: i64) -> CoreResult<()> {
        // A response without a list is not an empty vault.
        let items = r.ciphers.context("the server does not send the items")?;
        let folders = r.folders.context("the server does not send the folders")?;
        // A server may have no Sends. Then what there is stays.
        let sends = r.sends;
        let total = items.len() + folders.len();
        let items: Vec<(CipherId, Cipher)> = items
            .into_iter()
            .filter_map(|e| Cipher::try_from(e).ok())
            .filter_map(|e| Some((e.id?, e)))
            .collect();
        let folders: Vec<(FolderId, Folder)> = folders
            .into_iter()
            .filter_map(|c| Folder::try_from(c).ok())
            .filter_map(|c| Some((c.id?, c)))
            .collect();
        // What is not understood is not hidden: it is counted and reported.
        let unknown_items = total - items.len() - folders.len();
        self.store::<Cipher>()?
            .replace_all(items)
            .await
            .map_err(CoreError::wrap)?;
        self.store::<Folder>()?
            .replace_all(folders)
            .await
            .map_err(CoreError::wrap)?;
        let mut unknown_sends = 0;
        if let Some(all) = sends {
            let total = all.len();
            let sends: Vec<(SendId, Send)> = all
                .into_iter()
                .filter_map(|e| Send::try_from(e).ok())
                .filter_map(|e| Some((e.id?, e)))
                .collect();
            unknown_sends = total - sends.len();
            self.store::<Send>()?
                .replace_all(sends)
                .await
                .map_err(CoreError::wrap)?;
        }
        self.account
            .change(|c| {
                c.unknown_items = unknown_items;
                c.unknown_sends = unknown_sends;
                c.parts = PARTS;
                c.revision = Some(revision);
                c.synced = Some(Utc::now());
            })
            .await?;
        Ok(())
    }

    /// Logs out and deletes everything about this account from this device. The vault file, already
    /// empty, disappears when the session is released.
    pub async fn log_out(&self) -> CoreResult<()> {
        self.lock().await;
        let _turn = self.turn.lock().await;
        self.reservation.forget();
        *self.in_memory.lock().await = InMemory::default();
        // First the tokens, which are what gives access.
        let tokens = std::fs::remove_file(self.inner.path(self.user));
        self.store::<Cipher>()?
            .remove_all()
            .await
            .map_err(CoreError::wrap)?;
        self.store::<Folder>()?
            .remove_all()
            .await
            .map_err(CoreError::wrap)?;
        self.store::<Send>()?
            .remove_all()
            .await
            .map_err(CoreError::wrap)?;
        match tokens {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(CoreError::wrap(e)),
            _ => Ok(()),
        }
    }
}

/// Tables of the local copy. The SDK's list lacks `LocalUserDataKeyState`, which its own unlocking
/// needs. It can only be extended at the end: the order is the version.
fn tables() -> RepositoryMigrations {
    RepositoryMigrations::new(vec![
        Add(Cipher::data()),
        Add(Folder::data()),
        Add(PersistedValueItem::data()),
        Add(LocalUserDataKeyState::data()),
        Add(Send::data()),
    ])
}

fn with_password(account: &Account, password: &str) -> InitUserCryptoMethod {
    InitUserCryptoMethod::MasterPasswordUnlock {
        password: password.to_owned(),
        master_password_unlock: account.unlock_data.clone(),
    }
}

async fn open_vault(
    pm: &PasswordManagerClient,
    account: &Account,
    method: InitUserCryptoMethod,
) -> CoreResult<()> {
    let with_password_text = matches!(method, InitUserCryptoMethod::MasterPasswordUnlock { .. });
    pm.unlock()
        .unlock(UnlockMethod::Legacy(InitUserCryptoRequest {
            user_id: Some(account.user),
            kdf_params: account.unlock_data.kdf.clone(),
            email: account.email.clone(),
            account_cryptographic_state: account.state.clone(),
            method,
            upgrade_token: account.upgrade_token.clone(),
        }))
        .await
        .map_err(|e| match e {
            // With the wrong password the account's key cannot be opened.
            UnlockError::EncryptionSettings(EncryptionSettingsError::Crypto(
                CryptoError::Decrypt,
            )) if with_password_text => CoreError::WrongPassword,
            UnlockError::EncryptionSettings(EncryptionSettingsError::WrongPin) => {
                CoreError::WrongPin
            }
            e => CoreError::wrap(e),
        })?;
    account.organizations.open(pm).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The data of whoever already used the version without Sends has to open.
    #[tokio::test]
    async fn an_old_local_copy_opens_with_the_new_table() {
        let folder = std::env::temp_dir().join(format!("core-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).unwrap();
        let open = |tables| {
            let place = DatabaseConfiguration::Sqlite {
                db_name: "backup".into(),
                folder_path: folder.clone(),
            };
            StateRegistry::new_with_db(place, tables)
        };
        let id = FolderId::new(uuid::Uuid::new_v4());
        let saved_folder = Folder {
            id: Some(id),
            name: "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                .parse()
                .unwrap(),
            revision_date: Utc::now(),
        };
        let before = RepositoryMigrations::new(vec![
            Add(Cipher::data()),
            Add(Folder::data()),
            Add(PersistedValueItem::data()),
            Add(LocalUserDataKeyState::data()),
        ]);
        let stale = open(before).await.unwrap();
        let folders = stale.get::<Folder>().unwrap();
        folders.set(id, saved_folder).await.unwrap();
        drop((folders, stale));

        let new = open(tables()).await.unwrap();
        assert_eq!(new.get::<Folder>().unwrap().list().await.unwrap().len(), 1);
        assert!(new.get::<Send>().unwrap().list().await.unwrap().is_empty());
        drop(new);
        std::fs::remove_dir_all(folder).unwrap();
    }
}
