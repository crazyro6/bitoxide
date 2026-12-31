//! Touch ID, o la contrasena del Mac si no se puede usar.
//!
//! Lo que cierra la cuenta esta en el llavero. Que el propio Mac no lo suelte sin la huella solo se lo
//! permite a programas firmados con una cuenta de pago de Apple.

use std::sync::mpsc;

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};
use zeroize::Zeroizing;

use super::{Hello, HelloDelEquipo, firma};

const COMO: LAPolicy = LAPolicy::DeviceOwnerAuthentication;

impl Hello for HelloDelEquipo {
    /// Con huella: sin ella no hay nada mas comodo que la contrasena maestra.
    fn disponible(&self) -> bool {
        // SAFETY: es un objeto nuevo, y solo lo usa este hilo.
        unsafe {
            LAContext::new()
                .canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
                .is_ok()
        }
    }

    fn confirmar(&self, texto: &str) -> bool {
        let (tx, rx) = mpsc::channel();
        let contesta = RcBlock::new(move |si: Bool, _: *mut NSError| {
            let _ = tx.send(si.as_bool());
        });
        // SAFETY: el objeto vive hasta que llega la respuesta, que el sistema da siempre una vez.
        unsafe {
            let contexto = LAContext::new();
            contexto.evaluatePolicy_localizedReason_reply(
                COMO,
                &NSString::from_str(texto),
                &contesta,
            );
            rx.recv().unwrap_or(false)
        }
    }

    fn firmar(&self, reto: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if !self.confirmar("Bitoxide") {
            return None;
        }
        firma(reto)
    }
}
