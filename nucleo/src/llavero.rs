//! El llavero del usuario: el servicio de claves del escritorio en Linux, y el llavero en Mac. Aqui
//! solo van las claves al azar con las que se cierra lo que este programa guarda en sus archivos.

use anyhow::{Context, Result};
use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};
use zeroize::Zeroizing;

const SERVICIO: &str = if cfg!(any(test, feature = "pruebas")) {
    "bitoxide-pruebas"
} else {
    "bitoxide"
};

/// La clave con ese nombre. Si no esta, y se pide, se crea.
pub fn clave(nombre: &str, crear: bool) -> Result<SymmetricCryptoKey> {
    // Que dos hilos no creen cada uno la suya.
    static UNO: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _uno = UNO.lock();
    let hay = sistema::leer(nombre).context("no se puede abrir el llavero del sistema")?;
    if let Some(texto) = hay {
        return Ok(SymmetricCryptoKey::try_from(texto.to_string())?);
    }
    anyhow::ensure!(
        crear,
        "el llavero del sistema no tiene la clave de estos datos"
    );
    let nueva = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm);
    let texto = Zeroizing::new(nueva.to_base64().to_string());
    sistema::escribir(nombre, &texto).context("no se puede guardar en el llavero del sistema")?;
    Ok(nueva)
}

#[cfg(target_os = "linux")]
mod sistema {
    use anyhow::Result;
    use oo7::Keyring;
    use zeroize::Zeroizing;

    use super::SERVICIO;
    use crate::utiles::esperar;

    fn sus_datos(nombre: &str) -> [(&'static str, String); 2] {
        [
            ("service", SERVICIO.to_owned()),
            ("account", nombre.to_owned()),
        ]
    }

    /// Si esta cerrado, el escritorio pide a la persona que lo abra.
    async fn abrir() -> Result<Keyring> {
        let llavero = Keyring::new().await?;
        llavero.unlock().await?;
        Ok(llavero)
    }

    pub fn leer(nombre: &str) -> Result<Option<Zeroizing<String>>> {
        esperar(async {
            let hay = abrir().await?.search_items(&sus_datos(nombre)).await?;
            let Some(una) = hay.first() else {
                return Ok(None);
            };
            let secreto = una.secret().await?;
            Ok(Some(Zeroizing::new(
                std::str::from_utf8(secreto.as_bytes())?.to_owned(),
            )))
        })
    }

    pub fn escribir(nombre: &str, valor: &str) -> Result<()> {
        esperar(async {
            let llavero = abrir().await?;
            llavero
                .create_item("Bitoxide", &sus_datos(nombre), valor, true)
                .await?;
            Ok(())
        })
    }
}

#[cfg(target_os = "macos")]
mod sistema {
    use anyhow::Result;
    use security_framework::passwords::{get_generic_password, set_generic_password};
    use zeroize::Zeroizing;

    use super::SERVICIO;

    /// `errSecItemNotFound`.
    const NO_ESTA: i32 = -25300;

    pub fn leer(nombre: &str) -> Result<Option<Zeroizing<String>>> {
        match get_generic_password(SERVICIO, nombre) {
            Ok(v) => Ok(Some(Zeroizing::new(String::from_utf8(v)?))),
            Err(e) if e.code() == NO_ESTA => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn escribir(nombre: &str, valor: &str) -> Result<()> {
        Ok(set_generic_password(SERVICIO, nombre, valor.as_bytes())?)
    }
}
