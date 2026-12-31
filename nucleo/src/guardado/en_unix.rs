//! Los archivos se cierran con el SDK y una clave al azar que guarda el llavero del usuario.

use std::{ptr::NonNull, sync::OnceLock};

use anyhow::{Context, Result};
use bitwarden_crypto::{
    EncString, KeyDecryptable, OctetStreamBytes, PrimitiveEncryptable, SymmetricCryptoKey,
};
use zeroize::Zeroizing;

use crate::llavero;

/// Se pide una vez: si el llavero se cierra despues, se puede seguir guardando.
fn clave(crear: bool) -> Result<&'static SymmetricCryptoKey> {
    static CLAVE: OnceLock<SymmetricCryptoKey> = OnceLock::new();
    if let Some(c) = CLAVE.get() {
        return Ok(c);
    }
    let c = llavero::clave("datos", crear)?;
    Ok(CLAVE.get_or_init(|| c))
}

pub fn proteger(claro: &[u8]) -> Result<Vec<u8>> {
    let aparte =
        bitwarden_crypto::KeyStore::<bitwarden_core::key_management::KeySlotIds>::default();
    let mut ctx = aparte.context_mut();
    let con = ctx.add_local_symmetric_key(clave(true)?.clone());
    let cerrado = OctetStreamBytes::from(claro).encrypt(&mut ctx, con)?;
    Ok(cerrado.to_buffer()?)
}

pub fn desproteger(cifrado: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let cerrado = EncString::from_buffer(cifrado).context("los datos guardados estan danados")?;
    let claro: Vec<u8> = cerrado
        .decrypt_with_key(clave(false)?)
        .context("no se pueden abrir los datos guardados: son de otro usuario o estan danados")?;
    Ok(Zeroizing::new(claro))
}

/// En una pagina aparte que no se escribe en el disco. En Linux, si se puede, en una que no lee ni
/// el administrador.
pub struct LlaveTapada {
    sitio: NonNull<[u8]>,
    /// Se ha podido poner en esa.
    secreta: bool,
}

// SAFETY: la memoria es solo suya, y despues de escribirla al crearla solo se lee.
unsafe impl Send for LlaveTapada {}
// SAFETY: igual.
unsafe impl Sync for LlaveTapada {}

impl LlaveTapada {
    pub fn tapar(llave: &str) -> Result<Self> {
        // SAFETY: se reserva justo lo que ocupa la llave, y se copia antes de que nadie lo lea.
        unsafe {
            #[cfg(target_os = "linux")]
            let secreto = memsec::memfd_secret_sized(llave.len());
            #[cfg(not(target_os = "linux"))]
            let secreto: Option<NonNull<[u8]>> = None;
            let secreta = secreto.is_some();
            let mut sitio = secreto
                .or_else(|| memsec::malloc_sized(llave.len()))
                .context("no se puede proteger la memoria")?;
            sitio.as_mut().copy_from_slice(llave.as_bytes());
            Ok(Self { sitio, secreta })
        }
    }

    pub fn destapar(&self) -> Result<Zeroizing<String>> {
        // SAFETY: la reservo `tapar`, y vive hasta `drop`.
        let llave = std::str::from_utf8(unsafe { self.sitio.as_ref() })?;
        Ok(Zeroizing::new(llave.to_owned()))
    }
}

impl Drop for LlaveTapada {
    fn drop(&mut self) {
        // SAFETY: se suelta una vez, con la pareja de la que la reservo. Las dos la borran antes.
        unsafe {
            #[cfg(target_os = "linux")]
            if self.secreta {
                return memsec::free_memfd_secret(self.sitio);
            }
            debug_assert!(!self.secreta);
            memsec::free(self.sitio);
        }
    }
}

/// Que otros programas del usuario no puedan leer la memoria de este, ni quede en un volcado.
pub fn blindar() -> std::io::Result<()> {
    let nada = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: llamadas sin memoria nuestra, salvo `nada`, que vive durante la suya.
    let bien = unsafe {
        #[cfg(target_os = "linux")]
        let cerrado = libc::prctl(libc::PR_SET_DUMPABLE, 0) == 0;
        #[cfg(target_os = "macos")]
        let cerrado = libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) == 0;
        cerrado && libc::setrlimit(libc::RLIMIT_CORE, &nada) == 0
    };
    if bien {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}
