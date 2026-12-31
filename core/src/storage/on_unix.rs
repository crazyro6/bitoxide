//! The files are locked with the SDK and a random key kept in the user's keyring.

use std::{ptr::NonNull, sync::OnceLock};

use anyhow::{Context, Result};
use bitwarden_crypto::{
    EncString, KeyDecryptable, OctetStreamBytes, PrimitiveEncryptable, SymmetricCryptoKey,
};
use zeroize::Zeroizing;

use crate::keyring;

/// It is requested once: if the keyring is locked later, saving still works.
fn key(create: bool) -> Result<&'static SymmetricCryptoKey> {
    static KEY: OnceLock<SymmetricCryptoKey> = OnceLock::new();
    if let Some(c) = KEY.get() {
        return Ok(c);
    }
    let c = keyring::key("data", create)?;
    Ok(KEY.get_or_init(|| c))
}

pub fn protect(plain: &[u8]) -> Result<Vec<u8>> {
    let separate =
        bitwarden_crypto::KeyStore::<bitwarden_core::key_management::KeySlotIds>::default();
    let mut ctx = separate.context_mut();
    let with = ctx.add_local_symmetric_key(key(true)?.clone());
    let sealed = OctetStreamBytes::from(plain).encrypt(&mut ctx, with)?;
    Ok(sealed.to_buffer()?)
}

pub fn unprotect(encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let sealed = EncString::from_buffer(encrypted).context("the saved data is damaged")?;
    let plain: Vec<u8> = sealed
        .decrypt_with_key(key(false)?)
        .context("the saved data cannot be opened: it belongs to another user or is damaged")?;
    Ok(Zeroizing::new(plain))
}

/// In a separate page that is never written to disk. On Linux, if possible, in one not even the
/// administrator can read.
pub struct MaskedKey {
    site: NonNull<[u8]>,
    /// Whether it is in a `memfd_secret` page.
    is_secret: bool,
}

// SAFETY: the memory is only its own, and after being written on creation it is only read.
unsafe impl Send for MaskedKey {}
// SAFETY: same.
unsafe impl Sync for MaskedKey {}

impl MaskedKey {
    pub fn mask(key: &str) -> Result<Self> {
        // SAFETY: exactly what the key takes is allocated, and it is copied before anyone reads it.
        unsafe {
            #[cfg(target_os = "linux")]
            let secret = memsec::memfd_secret_sized(key.len());
            #[cfg(not(target_os = "linux"))]
            let secret: Option<NonNull<[u8]>> = None;
            let is_secret = secret.is_some();
            let mut site = secret
                .or_else(|| memsec::malloc_sized(key.len()))
                .context("cannot protect the memory")?;
            site.as_mut().copy_from_slice(key.as_bytes());
            Ok(Self { site, is_secret })
        }
    }

    pub fn unmask(&self) -> Result<Zeroizing<String>> {
        // SAFETY: `mask` allocated it, and it lives until `drop`.
        let key = std::str::from_utf8(unsafe { self.site.as_ref() })?;
        Ok(Zeroizing::new(key.to_owned()))
    }
}

impl Drop for MaskedKey {
    fn drop(&mut self) {
        // SAFETY: it is freed once, with the counterpart of what allocated it. Both erase it first.
        unsafe {
            #[cfg(target_os = "linux")]
            if self.is_secret {
                return memsec::free_memfd_secret(self.site);
            }
            debug_assert!(!self.is_secret);
            memsec::free(self.site);
        }
    }
}

/// The user's other programs cannot read this one's memory, nor does it end up in a dump.
pub fn harden_process() -> std::io::Result<()> {
    let nothing = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: calls without memory of ours, except `nothing`, which lives through its own.
    let ok = unsafe {
        #[cfg(target_os = "linux")]
        let sealed = libc::prctl(libc::PR_SET_DUMPABLE, 0) == 0;
        #[cfg(target_os = "macos")]
        let sealed = libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) == 0;
        sealed && libc::setrlimit(libc::RLIMIT_CORE, &nothing) == 0
    };
    if ok {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}
