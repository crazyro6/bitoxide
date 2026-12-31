//! Lo que se guarda en este equipo, protegido por Windows para el usuario que ha iniciado sesion.
//!
//! La boveda no pasa por aqui: va en la base de datos del SDK, cifrada con la clave de la cuenta.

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

use crate::Servidor;

/// Con que se consigue una ficha nueva cuando la actual caduca.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum Credencial {
    Renovacion(Zeroizing<String>),
    ClaveApi {
        id: String,
        secreto: Zeroizing<String>,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Ficha {
    pub acceso: Zeroizing<String>,
    pub caduca: i64,
    pub credencial: Credencial,
}

/// Todo lo necesario para volver a abrir una cuenta sin conexion, salvo la contrasena maestra.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Cuenta {
    pub usuario: UserId,
    pub correo: String,
    pub servidor: Servidor,
    pub desbloqueo: MasterPasswordUnlockData,
    pub estado: WrappedAccountCryptographicState,
    pub subida: Option<V2UpgradeToken>,
    pub ficha: Ficha,
    /// El servidor lo cambia cuando invalida las sesiones abiertas.
    pub sello: Option<String>,
    /// Fecha de cambio de la cuenta segun el servidor, asi no importa el reloj de este equipo.
    pub revision: Option<i64>,
    pub sincronizada: Option<DateTime<Utc>>,
    /// Entradas y carpetas que el servidor tiene y este programa no entiende.
    pub no_entendidas: usize,
    /// Contrasenas generadas, cifradas con la clave de la cuenta.
    #[serde(default)]
    pub generadas: Vec<bitwarden_vault::PasswordHistory>,
    /// La cuenta puede usar lo que en bitwarden.com es de pago.
    #[serde(default)]
    pub premium: bool,
    /// Envios que el servidor tiene y este programa no entiende.
    #[serde(default)]
    pub envios_no_entendidos: usize,
    /// Que partes de la cuenta trae la copia local. Si falta alguna, se vuelve a pedir todo.
    #[serde(default)]
    pub partes: u32,
    #[serde(default)]
    pub organizaciones: crate::organizaciones::Organizaciones,
    /// Abrirla con un PIN o con Windows Hello.
    #[serde(default)]
    pub atajos: crate::atajos::Atajos,
    /// Los datos del servicio de alias de correo, cifrados con la clave de la cuenta.
    #[serde(default)]
    pub alias: Option<String>,
}

/// Datos de esta instalacion.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Equipo {
    pub dispositivo: uuid::Uuid,
    /// Permisos para no repetir el segundo paso, por servidor y correo.
    pub recordados: BTreeMap<String, Zeroizing<String>>,
}

/// Un archivo protegido y su copia en memoria.
pub(crate) struct Archivo<T> {
    ruta: PathBuf,
    valor: Mutex<T>,
}

impl<T: Clone + Serialize + DeserializeOwned> Archivo<T> {
    pub fn crear(ruta: PathBuf, valor: T) -> Result<Self> {
        escribir(&ruta, &valor)?;
        Ok(Self {
            ruta,
            valor: Mutex::new(valor),
        })
    }

    pub fn abrir(ruta: PathBuf) -> Result<Self> {
        let valor = leer(&ruta)?;
        Ok(Self {
            ruta,
            valor: Mutex::new(valor),
        })
    }

    /// Para leer recien abierto, cuando aun nadie mas lo usa.
    pub fn valor_inicial<R>(&self, ver: impl FnOnce(&T) -> R) -> R {
        ver(&self.valor.try_lock().expect("recien abierto"))
    }

    pub async fn ver(&self) -> MutexGuard<'_, T> {
        self.valor.lock().await
    }

    /// Cambia el valor. Si no se puede escribir en disco, el de memoria tampoco cambia.
    pub async fn cambiar(&self, cambio: impl FnOnce(&mut T)) -> Result<()> {
        let mut valor = self.valor.lock().await;
        let mut nuevo = valor.clone();
        cambio(&mut nuevo);
        escribir(&self.ruta, &nuevo)?;
        *valor = nuevo;
        Ok(())
    }
}

fn leer<T: DeserializeOwned>(ruta: &Path) -> Result<T> {
    let claro =
        desproteger(&std::fs::read(ruta).context("no se pueden leer los datos guardados")?)?;
    serde_json::from_slice(&claro).context("los datos guardados estan danados")
}

/// Escribe en un archivo aparte y lo cambia de nombre: un apagon no deja datos a medias.
fn escribir<T: Serialize>(ruta: &Path, valor: &T) -> Result<()> {
    let claro = Zeroizing::new(serde_json::to_vec(valor)?);
    let provisional = ruta.with_extension("nuevo");
    let mut f = std::fs::File::create(&provisional).context("no se pueden guardar los datos")?;
    f.write_all(&proteger(&claro)?)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&provisional, ruta).context("no se pueden guardar los datos")
}

#[cfg(windows)]
mod sistema {
    use std::ptr::{null, null_mut};

    use anyhow::{Context, Result, ensure};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CRYPTPROTECTMEMORY_SAME_PROCESS,
            CryptProtectData, CryptProtectMemory, CryptUnprotectData, CryptUnprotectMemory,
        },
    };
    use zeroize::{Zeroize, Zeroizing};

    fn bloque(datos: &[u8]) -> Result<CRYPT_INTEGER_BLOB> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(datos.len()).context("datos demasiado grandes")?,
            pbData: datos.as_ptr().cast_mut(),
        })
    }

    /// Copia lo que ha reservado Windows, borra su contenido y lo libera.
    fn recoger(salida: &CRYPT_INTEGER_BLOB) -> Vec<u8> {
        // SAFETY: Windows acaba de devolver este bloque con esta longitud, y nadie mas lo usa.
        unsafe {
            let suyo = std::slice::from_raw_parts_mut(salida.pbData, salida.cbData as usize);
            let copia = suyo.to_vec();
            suyo.zeroize();
            LocalFree(salida.pbData.cast());
            copia
        }
    }

    pub fn proteger(claro: &[u8]) -> Result<Vec<u8>> {
        let (entrada, mut salida) = (bloque(claro)?, CRYPT_INTEGER_BLOB::default());
        // SAFETY: los dos bloques viven durante la llamada y Windows no modifica el de entrada.
        let bien = unsafe {
            CryptProtectData(
                &entrada,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut salida,
            )
        };
        ensure!(bien != 0, "Windows no puede proteger los datos");
        Ok(recoger(&salida))
    }

    /// Cifra, o descifra, sin mover los datos. Solo vale en este proceso.
    pub fn tapar(datos: &mut [u8], si: bool) -> Result<()> {
        let largo = u32::try_from(datos.len())?;
        let sitio = datos.as_mut_ptr().cast();
        // SAFETY: el tamano es el de los datos, multiplo de 16, y Windows no escribe fuera.
        let bien = unsafe {
            if si {
                CryptProtectMemory(sitio, largo, CRYPTPROTECTMEMORY_SAME_PROCESS)
            } else {
                CryptUnprotectMemory(sitio, largo, CRYPTPROTECTMEMORY_SAME_PROCESS)
            }
        };
        ensure!(bien != 0, "Windows no puede proteger la memoria");
        Ok(())
    }

    pub fn desproteger(cifrado: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (entrada, mut salida) = (bloque(cifrado)?, CRYPT_INTEGER_BLOB::default());
        // SAFETY: igual que en `proteger`.
        let bien = unsafe {
            CryptUnprotectData(
                &entrada,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut salida,
            )
        };
        ensure!(
            bien != 0,
            "Windows no puede abrir los datos guardados: son de otro usuario o estan danados"
        );
        Ok(Zeroizing::new(recoger(&salida)))
    }
}

#[cfg(not(windows))]
mod sistema {
    use anyhow::{Result, bail};
    use zeroize::Zeroizing;

    pub fn proteger(_: &[u8]) -> Result<Vec<u8>> {
        bail!("guardar datos solo esta hecho para Windows")
    }

    pub fn desproteger(_: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        bail!("guardar datos solo esta hecho para Windows")
    }

    pub fn tapar(_: &mut [u8], _: bool) -> Result<()> {
        bail!("guardar datos solo esta hecho para Windows")
    }
}

use sistema::{desproteger, proteger, tapar};

/// La clave de una cuenta bloqueada, para cuando Windows Hello diga que si. En la memoria esta
/// cifrada por Windows: no se lee en un volcado ni desde otro programa.
pub(crate) struct LlaveTapada {
    datos: Zeroizing<Vec<u8>>,
    largo: usize,
}

impl LlaveTapada {
    pub fn tapar(llave: &str) -> Result<Self> {
        // Windows lo hace por bloques de 16.
        let mut datos = Zeroizing::new(vec![0; llave.len().next_multiple_of(16)]);
        datos[..llave.len()].copy_from_slice(llave.as_bytes());
        tapar(&mut datos, true)?;
        Ok(Self {
            datos,
            largo: llave.len(),
        })
    }

    pub fn destapar(&self) -> Result<Zeroizing<String>> {
        let mut claro = self.datos.clone();
        tapar(&mut claro, false)?;
        let llave = std::str::from_utf8(&claro[..self.largo])?;
        Ok(Zeroizing::new(llave.to_owned()))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn lo_guardado_no_se_lee_en_el_disco_y_se_recupera() {
        let ruta = std::env::temp_dir().join(format!("nucleo-{}.bin", uuid::Uuid::new_v4()));
        let equipo = Equipo {
            dispositivo: uuid::Uuid::new_v4(),
            recordados: [("a".into(), Zeroizing::new("secreto-inventado".into()))].into(),
        };
        escribir(&ruta, &equipo).unwrap();
        let disco = std::fs::read(&ruta).unwrap();
        assert!(!disco.windows(17).any(|v| v == b"secreto-inventado"));
        assert_eq!(
            leer::<Equipo>(&ruta).unwrap().dispositivo,
            equipo.dispositivo
        );

        let mut tocado = disco;
        let medio = tocado.len() / 2;
        tocado[medio] ^= 1;
        std::fs::write(&ruta, tocado).unwrap();
        assert!(leer::<Equipo>(&ruta).is_err());
        std::fs::remove_file(ruta).unwrap();
    }

    #[test]
    fn la_llave_tapada_no_se_lee_en_la_memoria() {
        for llave in [
            "corta",
            "dieciseis letras",
            "clave inventada mas larga que un bloque",
        ] {
            let t = LlaveTapada::tapar(llave).unwrap();
            assert!(!t.datos.starts_with(llave.as_bytes()));
            assert_eq!(*t.destapar().unwrap(), llave);
        }
    }
}
