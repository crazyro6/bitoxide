//! Windows locks the files and the memory with what only the signed-in user knows.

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

fn block(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB> {
    Ok(CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).context("the data is too large")?,
        pbData: data.as_ptr().cast_mut(),
    })
}

/// Copies what Windows allocated, erases its contents and frees it.
fn pick_up(output: &CRYPT_INTEGER_BLOB) -> Vec<u8> {
    // SAFETY: Windows just returned this block with this length, and nobody else uses it.
    unsafe {
        let theirs = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let backup = theirs.to_vec();
        theirs.zeroize();
        LocalFree(output.pbData.cast());
        backup
    }
}

pub fn protect(plain: &[u8]) -> Result<Vec<u8>> {
    let (input, mut output) = (block(plain)?, CRYPT_INTEGER_BLOB::default());
    // SAFETY: both blocks live through the call and Windows does not modify the input one.
    let ok = unsafe {
        CryptProtectData(
            &input,
            null(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    ensure!(ok != 0, "Windows cannot protect the data");
    Ok(pick_up(&output))
}

/// Encrypts, or decrypts, in place. Only valid in this process.
fn mask(data: &mut [u8], yes: bool) -> Result<()> {
    let length = u32::try_from(data.len())?;
    let site = data.as_mut_ptr().cast();
    // SAFETY: the size is the data's, a multiple of 16, and Windows does not write outside it.
    let ok = unsafe {
        if yes {
            CryptProtectMemory(site, length, CRYPTPROTECTMEMORY_SAME_PROCESS)
        } else {
            CryptUnprotectMemory(site, length, CRYPTPROTECTMEMORY_SAME_PROCESS)
        }
    };
    ensure!(ok != 0, "Windows cannot protect the memory");
    Ok(())
}

pub fn unprotect(encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (input, mut output) = (block(encrypted)?, CRYPT_INTEGER_BLOB::default());
    // SAFETY: same as in `protect`.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            null_mut(),
            null(),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    ensure!(
        ok != 0,
        "Windows cannot open the saved data: it belongs to another user or is damaged"
    );
    Ok(Zeroizing::new(pick_up(&output)))
}

/// The key of a locked account, for when Windows Hello says yes. In memory it is encrypted by
/// Windows: it cannot be read in a dump or from another program.
pub struct MaskedKey {
    pub data: Zeroizing<Vec<u8>>,
    length: usize,
}

impl MaskedKey {
    pub fn mask(key: &str) -> Result<Self> {
        // Windows does it in blocks of 16.
        let mut data = Zeroizing::new(vec![0; key.len().next_multiple_of(16)]);
        data[..key.len()].copy_from_slice(key.as_bytes());
        mask(&mut data, true)?;
        Ok(Self {
            data,
            length: key.len(),
        })
    }

    pub fn unmask(&self) -> Result<Zeroizing<String>> {
        let mut plain = self.data.clone();
        mask(&mut plain, false)?;
        let key = std::str::from_utf8(&plain[..self.length])?;
        Ok(Zeroizing::new(key.to_owned()))
    }
}
