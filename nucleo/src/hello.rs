//! Windows Hello: la cara, la huella o el PIN de Windows. Aqui solo se pregunta a Windows; lo que se
//! hace con la respuesta esta en `atajos`.

use zeroize::Zeroizing;

/// Quien comprueba que la persona esta delante. Todo espera a la persona: no se puede llamar desde
/// los hilos de trabajo.
pub trait Hello: Send + Sync {
    /// Si este equipo lo tiene puesto.
    fn disponible(&self) -> bool;
    /// Solo si o no. `false` tambien si se cancela.
    fn confirmar(&self, texto: &str) -> bool;
    /// Firma con una clave que Windows guarda y no ensena. El mismo reto da siempre la misma firma.
    /// `None` si se cancela.
    fn firmar(&self, reto: &[u8]) -> Option<Zeroizing<Vec<u8>>>;
}

/// El de verdad. Lleva la ventana sobre la que se pregunta.
pub struct HelloDeWindows(pub isize);

#[cfg(windows)]
mod windows_hello {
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
                    UserConsentVerificationResult, UserConsentVerifier,
                    UserConsentVerifierAvailability,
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

    use super::{Hello, HelloDeWindows};

    /// Distinto del de la app oficial, para no compartir su clave. No cambiarlo: de el dependen los
    /// sobres ya guardados.
    const NOMBRE: &HSTRING = h!("cliente-no-oficial");

    impl Hello for HelloDeWindows {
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
}

#[cfg(not(windows))]
impl Hello for HelloDeWindows {
    fn disponible(&self) -> bool {
        false
    }

    fn confirmar(&self, _: &str) -> bool {
        false
    }

    fn firmar(&self, _: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        None
    }
}

/// Contesta lo que se le diga, sin preguntar a nadie.
#[cfg(any(test, feature = "pruebas"))]
#[derive(Default)]
pub struct HelloDePrueba {
    pub si: std::sync::atomic::AtomicBool,
    /// Cuantas veces se ha preguntado.
    pub veces: std::sync::atomic::AtomicU32,
}

#[cfg(any(test, feature = "pruebas"))]
impl HelloDePrueba {
    fn preguntar(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        self.veces.fetch_add(1, SeqCst);
        self.si.load(SeqCst)
    }
}

#[cfg(any(test, feature = "pruebas"))]
impl Hello for HelloDePrueba {
    fn disponible(&self) -> bool {
        true
    }

    fn confirmar(&self, _: &str) -> bool {
        self.preguntar()
    }

    fn firmar(&self, reto: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.preguntar()
            .then(|| Zeroizing::new([reto, b"clave inventada"].concat()))
    }
}

/// La pieza de Windows esta y contesta. No pregunta nada a la persona.
#[cfg(all(test, windows))]
#[test]
fn windows_dice_si_hay_hello() {
    println!("Windows Hello: {}", HelloDeWindows(0).disponible());
    let r = windows::Security::Credentials::UI::UserConsentVerifier::CheckAvailabilityAsync();
    r.unwrap().join().unwrap();
}
