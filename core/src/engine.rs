//! Data folder and saved accounts.

use std::{
    collections::HashSet,
    fs::{File, TryLockError},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::Context;
use bitwarden_core::{
    Client, ClientBuilder, ClientSettings, UserId, auth::auth_tokens::TokenHandler,
};
use bitwarden_state::registry::StateRegistry;

use crate::{
    CoreError, CoreResult, Server, TESTED_VERSION, USER_AGENT,
    session::Session,
    storage::{Account, Device, StoredFile},
};

/// Entry point. Only one can be open per folder.
#[derive(Clone)]
pub struct Engine(pub(crate) Arc<Inner>);

pub(crate) struct Inner {
    folder: PathBuf,
    pub device: StoredFile<Device>,
    pub device_id: String,
    opened: Mutex<HashSet<UserId>>,
    /// While it lives, no other program can open the same folder.
    _lock: File,
}

/// An account that has already logged in on this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedAccount {
    pub user: UserId,
    pub email: String,
    pub server: Server,
}

impl Engine {
    pub fn open(folder: &Path) -> CoreResult<Self> {
        let accounts = folder.join("accounts");
        std::fs::create_dir_all(&accounts).context("cannot create the data folder")?;
        #[cfg(unix)]
        std::fs::set_permissions(folder, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .context("cannot restrict the data folder to its owner")?;
        let lock_file = File::create(folder.join("in-use")).context("cannot write")?;
        match lock_file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(CoreError::InUse),
            Err(TryLockError::Error(e)) => return Err(CoreError::wrap(e)),
        }
        clear(&accounts).context("cannot read the data folder")?;
        let path = folder.join("device.bin");
        let device = if path.exists() {
            StoredFile::open(path)?
        } else {
            StoredFile::create(
                path,
                Device {
                    device_id: uuid::Uuid::new_v4(),
                    remembered: Default::default(),
                },
            )?
        };
        let device_id = device.initial_value(|e| e.device_id.to_string());
        Ok(Self(Arc::new(Inner {
            folder: accounts,
            device,
            device_id,
            opened: Mutex::default(),
            _lock: lock_file,
        })))
    }

    /// Saved accounts. One that cannot be read is returned as an error, not hidden.
    pub fn accounts(&self) -> CoreResult<Vec<CoreResult<SavedAccount>>> {
        let mut all = Vec::new();
        for file in std::fs::read_dir(&self.0.folder).map_err(CoreError::wrap)? {
            let path = file.map_err(CoreError::wrap)?.path();
            if path.extension().is_some_and(|e| e == "bin") {
                all.push(
                    StoredFile::<Account>::open(path)
                        .map_err(CoreError::wrap)
                        .map(|a| {
                            a.initial_value(|c| SavedAccount {
                                user: c.user,
                                email: c.email.clone(),
                                server: c.server.clone(),
                            })
                        }),
                );
            }
        }
        Ok(all)
    }

    /// Opens a saved account, locked and without using the network.
    pub async fn reopen(&self, user: UserId) -> CoreResult<Session> {
        let reservation = self.0.reserve(user)?;
        let path = self.0.path(user);
        if !path.exists() {
            return Err(CoreError::NotFound);
        }
        Session::mount(
            self.0.clone(),
            Arc::new(StoredFile::open(path)?),
            reservation,
        )
        .await
    }
}

/// Prevents opening the same account twice.
pub(crate) struct Reservation {
    inner: Arc<Inner>,
    user: UserId,
    forget: AtomicBool,
}

impl Reservation {
    /// When it is released, the account's database is deleted.
    pub fn forget(&self) {
        self.forget.store(true, Ordering::Relaxed);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if *self.forget.get_mut() {
            delete_vault(&self.inner.folder, &self.user.to_string());
        }
        self.inner.opened().remove(&self.user);
    }
}

fn delete_vault(folder: &Path, user: &str) {
    for extension in ["sqlite", "sqlite-wal", "sqlite-shm"] {
        // If it is not possible now, it is tried again on start.
        let _ = std::fs::remove_file(folder.join(format!("{user}.{extension}")));
    }
}

/// Deletes the vaults of accounts that are gone, in case the program was closed halfway.
fn clear(folder: &Path) -> std::io::Result<()> {
    for file in std::fs::read_dir(folder)? {
        let path = file?.path();
        if path.extension().is_some_and(|e| e == "sqlite")
            && !path.with_extension("bin").exists()
            && let Some(user) = path.file_stem().and_then(|n| n.to_str())
            && uuid::Uuid::parse_str(user).is_ok()
        {
            delete_vault(folder, user);
        }
    }
    Ok(())
}

impl Inner {
    fn opened(&self) -> std::sync::MutexGuard<'_, HashSet<UserId>> {
        self.opened.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn reserve(self: &Arc<Self>, user: UserId) -> CoreResult<Reservation> {
        if !self.opened().insert(user) {
            return Err(CoreError::InUse);
        }
        Ok(Reservation {
            inner: self.clone(),
            user,
            forget: AtomicBool::new(false),
        })
    }

    pub fn path(&self, user: UserId) -> PathBuf {
        self.folder.join(format!("{user}.bin"))
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }

    pub fn client(
        &self,
        server: &Server,
        tokens: Arc<dyn TokenHandler>,
        data: StateRegistry,
    ) -> Client {
        ClientBuilder::new()
            .with_settings(ClientSettings {
                identity_url: server.identity.clone(),
                api_url: server.api.clone(),
                user_agent: USER_AGENT.into(),
                device_type: crate::DEVICE_TYPE.0,
                device_identifier: Some(self.device_id.clone()),
                bitwarden_client_version: Some(TESTED_VERSION.into()),
                ..Default::default()
            })
            .with_token_handler(tokens)
            .with_state(data)
            .build()
    }
}
