//! Windows cierra los archivos y la memoria con lo que solo sabe el usuario que ha iniciado sesion.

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
fn tapar(datos: &mut [u8], si: bool) -> Result<()> {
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

/// La clave de una cuenta bloqueada, para cuando Windows Hello diga que si. En la memoria esta
/// cifrada por Windows: no se lee en un volcado ni desde otro programa.
pub struct LlaveTapada {
    pub datos: Zeroizing<Vec<u8>>,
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
