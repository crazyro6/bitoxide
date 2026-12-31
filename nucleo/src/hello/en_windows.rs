//! Windows Hello: la cara, la huella o el PIN de Windows.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use windows::{
    Security::{
        Credentials::{
            KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
            UI::{
                UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
            },
        },
        Cryptography::CryptographicBuffer,
    },
    Win32::{
        Foundation::HWND,
        System::WinRT::IUserConsentVerifierInterop,
        UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow},
    },
    core::{Array, HSTRING, Result, factory, h, w},
};
use windows_future::IAsyncOperation;
use zeroize::Zeroizing;

use super::{Hello, HelloDelEquipo};

/// Distinto del de la app oficial, para no compartir su clave. No cambiarlo: de el dependen los
/// sobres ya guardados.
const NOMBRE: &HSTRING = h!("cliente-no-oficial");

impl Hello for HelloDelEquipo {
    fn disponible(&self) -> bool {
        let r = UserConsentVerifier::CheckAvailabilityAsync().and_then(|r| r.join());
        matches!(
            r,
            Ok(UserConsentVerifierAvailability::Available
                | UserConsentVerifierAvailability::DeviceBusy)
        )
    }

    fn confirmar(&self, texto: &str) -> bool {
        confirmar(self.0, texto).unwrap_or(false)
    }

    fn firmar(&self, reto: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        firmar(reto).ok().flatten()
    }
}

fn confirmar(ventana: isize, texto: &str) -> Result<bool> {
    let pregunta = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
    // SAFETY: si la ventana ya no existe, Windows devuelve un error.
    let r: IAsyncOperation<UserConsentVerificationResult> = unsafe {
        pregunta.RequestVerificationForWindowAsync(HWND(ventana as _), &HSTRING::from(texto))?
    };
    Ok(r.join()? == UserConsentVerificationResult::Verified)
}

/// Esta pregunta de Windows no se pone delante sola, y sin estarlo falla la cara y la huella. La
/// app oficial hace lo mismo.
struct Delante(Arc<AtomicBool>);

impl Delante {
    fn nuevo() -> Self {
        let seguir = Arc::new(AtomicBool::new(true));
        let suyo = seguir.clone();
        std::thread::spawn(move || {
            while suyo.load(Ordering::Relaxed) {
                // SAFETY: el nombre es un texto fijo; la ventana puede no existir.
                unsafe {
                    if let Ok(v) = FindWindowW(w!("Credential Dialog Xaml Host"), None) {
                        let _ = SetForegroundWindow(v);
                    }
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        });
        Self(seguir)
    }
}

impl Drop for Delante {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

fn firmar(reto: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let _delante = Delante::nuevo();
    let crear = KeyCredentialCreationOption::FailIfExists;
    let mut r = KeyCredentialManager::RequestCreateAsync(NOMBRE, crear)?.join()?;
    if r.Status()? == KeyCredentialStatus::CredentialAlreadyExists {
        r = KeyCredentialManager::OpenAsync(NOMBRE)?.join()?;
    }
    if r.Status()? != KeyCredentialStatus::Success {
        return Ok(None);
    }
    let reto = CryptographicBuffer::CreateFromByteArray(reto)?;
    let r = r.Credential()?.RequestSignAsync(&reto)?.join()?;
    if r.Status()? != KeyCredentialStatus::Success {
        return Ok(None);
    }
    let mut firma = Array::new();
    CryptographicBuffer::CopyToByteArray(&r.Result()?, &mut firma)?;
    Ok(Some(Zeroizing::new(firma.to_vec())))
}
