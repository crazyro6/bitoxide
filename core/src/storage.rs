//! What is stored on this device, protected by the system for the user who signed in.
//!
//! The vault does not go through here: it is in the SDK's database, encrypted with the account's
//! key.

use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use bitwarden_core::{
    UserId,
    key_management::{
        MasterPasswordUnlockData, V2UpgradeToken,
        account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

use crate::Server;

/// What a new token is obtained with when the current one expires.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum LoginCredential {
    Refresh(Zeroizing<String>),
    ApiKey {
        id: String,
        secret: Zeroizing<String>,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Token {
    pub access: Zeroizing<String>,
    pub expires: i64,
    pub credential: LoginCredential,
}

/// Everything needed to open an account again offline, except the master password.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Account {
    pub user: UserId,
    pub email: String,
    pub server: Server,
    pub unlock_data: MasterPasswordUnlockData,
    pub state: WrappedAccountCryptographicState,
    pub upgrade_token: Option<V2UpgradeToken>,
    pub token: Token,
    /// The server changes it when it invalidates the open sessions.
    pub stamp: Option<String>,
    /// The account's change date according to the server, so this device's clock does not matter.
    pub revision: Option<i64>,
    pub synced: Option<DateTime<Utc>>,
    /// Items and folders the server has and this program does not understand.
    pub unknown_items: usize,
    /// Generated passwords, encrypted with the account's key.
    #[serde(default)]
    pub generated: Vec<bitwarden_vault::PasswordHistory>,
    /// The account can use what is paid for on bitwarden.com.
    #[serde(default)]
    pub premium: bool,
    /// Sends the server has and this program does not understand.
    #[serde(default)]
    pub unknown_sends: usize,
    /// Which parts of the account the local copy has. If one is missing, everything is requested
    /// again.
    #[serde(default)]
    pub parts: u32,
    #[serde(default)]
    pub organizations: crate::organizations::Organizations,
    /// Unlocking it with a PIN or with the system.
    #[serde(default)]
    pub quick_unlock: crate::quick_unlock::QuickUnlock,
    /// The email alias service details, encrypted with the account's key.
    #[serde(default)]
    pub alias: Option<String>,
}

/// Data of this installation.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Device {
    pub device_id: uuid::Uuid,
    /// Permissions for not repeating two-step login, by server and email.
    pub remembered: BTreeMap<String, Zeroizing<String>>,
}

/// A protected file and its copy in memory.
pub(crate) struct StoredFile<T> {
    path: PathBuf,
    value: Mutex<T>,
}

impl<T: Clone + Serialize + DeserializeOwned> StoredFile<T> {
    pub fn create(path: PathBuf, value: T) -> Result<Self> {
        write(&path, &value)?;
        Ok(Self {
            path,
            value: Mutex::new(value),
        })
    }

    pub fn open(path: PathBuf) -> Result<Self> {
        let value = read(&path)?;
        Ok(Self {
            path,
            value: Mutex::new(value),
        })
    }

    /// For reading a file that was just opened, when nobody else uses it yet.
    pub fn initial_value<R>(&self, get: impl FnOnce(&T) -> R) -> R {
        get(&self.value.try_lock().expect("just opened"))
    }

    pub async fn get(&self) -> MutexGuard<'_, T> {
        self.value.lock().await
    }

    /// Changes the value. If it cannot be written to disk, the one in memory does not change
    /// either.
    pub async fn change(&self, change: impl FnOnce(&mut T)) -> Result<()> {
        let mut value = self.value.lock().await;
        let mut new = value.clone();
        change(&mut new);
        write(&self.path, &new)?;
        *value = new;
        Ok(())
    }
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let plain = unprotect(&std::fs::read(path).context("cannot read the saved data")?)?;
    serde_json::from_slice(&plain).context("the saved data is damaged")
}

/// Writes to a separate file and renames it: a power cut leaves no data halfway.
fn write<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let plain = Zeroizing::new(serde_json::to_vec(value)?);
    let provisional = path.with_extension("new");
    let mut f = std::fs::File::create(&provisional).context("cannot save the data")?;
    f.write_all(&protect(&plain)?)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&provisional, path).context("cannot save the data")
}

#[cfg(unix)]
mod on_unix;
#[cfg(windows)]
mod on_windows;
#[cfg(unix)]
use on_unix as system;
#[cfg(windows)]
use on_windows as system;

/// The key of a locked account, for when the person confirms who they are. It cannot be read in a
/// memory dump or from another program.
pub(crate) use system::MaskedKey;
#[cfg(unix)]
pub use system::harden_process;
use system::{protect, unprotect};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_data_is_unreadable_on_disk_and_recovers() {
        let path = std::env::temp_dir().join(format!("core-{}.bin", uuid::Uuid::new_v4()));
        let device = Device {
            device_id: uuid::Uuid::new_v4(),
            remembered: [("a".into(), Zeroizing::new("made-up-secret".into()))].into(),
        };
        write(&path, &device).unwrap();
        let disk = std::fs::read(&path).unwrap();
        let secret = b"made-up-secret";
        assert!(!disk.windows(secret.len()).any(|v| v == secret));
        assert_eq!(read::<Device>(&path).unwrap().device_id, device.device_id);

        let mut touched = disk;
        let middle = touched.len() / 2;
        touched[middle] ^= 1;
        std::fs::write(&path, touched).unwrap();
        assert!(read::<Device>(&path).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn the_masked_key_cannot_be_read_from_memory() {
        for key in [
            "short",
            "sixteen letters.",
            "made-up key longer than one block",
        ] {
            let t = MaskedKey::mask(key).unwrap();
            #[cfg(windows)]
            assert!(!t.data.starts_with(key.as_bytes()));
            assert_eq!(*t.unmask().unwrap(), key);
        }
    }
}
