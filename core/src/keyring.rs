//! The user's keyring: the desktop's secret service on Linux, and the keychain on Mac. It only
//! holds the random keys that lock what this program stores in its files.

use anyhow::{Context, Result};
use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};
use zeroize::Zeroizing;

const SERVICE: &str = if cfg!(any(test, feature = "tests")) {
    "bitoxide-tests"
} else {
    "bitoxide"
};

/// The key with that name. If it is missing, and it is asked for, it is created.
pub fn key(name: &str, create: bool) -> Result<SymmetricCryptoKey> {
    // Two threads must not create one each.
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock();
    let any = system::read(name).context("cannot open the system keyring")?;
    if let Some(text) = any {
        return Ok(SymmetricCryptoKey::try_from(text.to_string())?);
    }
    anyhow::ensure!(
        create,
        "the system keyring does not have the key for this data"
    );
    let new = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm);
    let text = Zeroizing::new(new.to_base64().to_string());
    system::write(name, &text).context("cannot save to the system keyring")?;
    Ok(new)
}

#[cfg(target_os = "linux")]
mod system {
    use anyhow::Result;
    use oo7::Keyring;
    use zeroize::Zeroizing;

    use super::SERVICE;
    use crate::utils::wait_for;

    fn its_data(name: &str) -> [(&'static str, String); 2] {
        [
            ("service", SERVICE.to_owned()),
            ("account", name.to_owned()),
        ]
    }

    /// If it is locked, the desktop asks the person to unlock it.
    async fn open() -> Result<Keyring> {
        let keyring = Keyring::new().await?;
        keyring.unlock().await?;
        Ok(keyring)
    }

    pub fn read(name: &str) -> Result<Option<Zeroizing<String>>> {
        wait_for(async {
            let any = open().await?.search_items(&its_data(name)).await?;
            let Some(one) = any.first() else {
                return Ok(None);
            };
            let found = one.secret().await?;
            Ok(Some(Zeroizing::new(
                std::str::from_utf8(found.as_bytes())?.to_owned(),
            )))
        })
    }

    pub fn write(name: &str, value: &str) -> Result<()> {
        wait_for(async {
            let keyring = open().await?;
            keyring
                .create_item("Bitoxide", &its_data(name), value, true)
                .await?;
            Ok(())
        })
    }
}

#[cfg(target_os = "macos")]
mod system {
    use anyhow::Result;
    use security_framework::passwords::{get_generic_password, set_generic_password};
    use zeroize::Zeroizing;

    use super::SERVICE;

    /// `errSecItemNotFound`.
    const NOT_FOUND: i32 = -25300;

    pub fn read(name: &str) -> Result<Option<Zeroizing<String>>> {
        match get_generic_password(SERVICE, name) {
            Ok(v) => Ok(Some(Zeroizing::new(String::from_utf8(v)?))),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn write(name: &str, value: &str) -> Result<()> {
        Ok(set_generic_password(SERVICE, name, value.as_bytes())?)
    }
}
