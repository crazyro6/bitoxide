//! Que el sistema confirme quien es la persona: Windows Hello, Touch ID o la contrasena del usuario en
//! Linux. Aqui solo se le pregunta; lo que se hace con la respuesta esta en `atajos`.

use zeroize::Zeroizing;

/// Quien comprueba que la persona esta delante. Todo espera a la persona: no se puede llamar desde
/// los hilos de trabajo.
pub trait Hello: Send + Sync {
    /// Si este equipo lo tiene puesto.
    fn disponible(&self) -> bool;
    /// Solo si o no. `false` tambien si se cancela.
    fn confirmar(&self, texto: &str) -> bool;
    /// Firma con una clave que guarda el sistema. El mismo reto da siempre la misma firma.
    /// `None` si se cancela.
    fn firmar(&self, reto: &[u8]) -> Option<Zeroizing<Vec<u8>>>;
}

/// El de verdad. Lleva la ventana sobre la que se pregunta, que solo hace falta en Windows.
pub struct HelloDelEquipo(pub isize);

#[cfg(target_os = "linux")]
mod en_linux;
#[cfg(target_os = "macos")]
mod en_mac;
#[cfg(windows)]
mod en_windows;

/// Lo que hace de firma donde el sistema solo dice si o no: el reto con un secreto del llavero.
#[cfg(unix)]
fn firma(reto: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let secreto = crate::llavero::clave("abrir", true)
        .inspect_err(|e| eprintln!("{e:#}"))
        .ok()?;
    let secreto = Zeroizing::new(secreto.to_base64().to_string());
    Some(Zeroizing::new([reto, secreto.as_bytes()].concat()))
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
    println!("Windows Hello: {}", HelloDelEquipo(0).disponible());
    let r = windows::Security::Credentials::UI::UserConsentVerifier::CheckAvailabilityAsync();
    r.unwrap().join().unwrap();
}

#[cfg(all(test, unix))]
#[test]
fn el_mismo_reto_da_la_misma_firma() {
    let una = firma(b"reto").unwrap();
    assert_eq!(una, firma(b"reto").unwrap());
    assert_ne!(una, firma(b"otro").unwrap());
    println!("se puede preguntar: {}", HelloDelEquipo(0).disponible());
}
