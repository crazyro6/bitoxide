//! Abrir una cuenta bloqueada sin la contrasena maestra: con un PIN o con Windows Hello.
//!
//! Cada uno puede valer solo mientras el programa siga abierto, y entonces lo que abre la cuenta esta
//! solo en memoria, o tambien al volver a abrirlo, y entonces se guarda en este equipo.
//!
//! Los sobres son los del SDK, los mismos que usa la app oficial. El del PIN cuesta de probar a
//! proposito. El de Windows Hello se cierra con una firma que solo da Windows a la persona.

use std::sync::{Arc, atomic::Ordering};

use anyhow::{Context, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD};
use bitwarden_core::key_management::{
    KeySlotIds, SymmetricKeySlotId, crypto::InitUserCryptoMethod,
};
use bitwarden_crypto::{
    Decryptable, EncString, KeyStore, PrimitiveEncryptable,
    safe::{
        HighEntropySecret, PasswordProtectedKeyEnvelope, PasswordProtectedKeyEnvelopeNamespace,
        SecretProtectedKeyEnvelope, SecretProtectedKeyEnvelopeNamespace,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Fallo, Hello, Resultado, guardado::LlaveTapada, sesion::Sesion};

/// Como la app oficial.
pub const MINIMO_PIN: usize = 4;
const INTENTOS: u8 = 5;

/// Lo que se guarda en este equipo.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Atajos {
    pub pin: Option<Pin>,
    pub hello: Option<HelloGuardado>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Pin {
    /// Cifrado con la clave de la cuenta, para volver a cerrar el sobre tras abrirla con la contrasena.
    cifrado: EncString,
    /// Solo si vale al abrir el programa.
    sobre: Option<PasswordProtectedKeyEnvelope>,
    fallos: u8,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct HelloGuardado {
    /// Solo si vale al abrir el programa.
    sobre: Option<SobreHello>,
}

#[derive(Clone, Serialize, Deserialize)]
struct SobreHello {
    /// Lo que firma Windows. No es secreto.
    reto: uuid::Uuid,
    sobre: SecretProtectedKeyEnvelope,
}

/// Lo que solo vale mientras el programa siga abierto. Bloquear no lo borra.
#[derive(Default)]
pub(crate) struct EnMemoria {
    pin: Option<PasswordProtectedKeyEnvelope>,
    llave: Option<LlaveTapada>,
}

/// Que hay puesto en una cuenta y si sirve ahora mismo.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Formas {
    pub pin: Option<Forma>,
    pub hello: Option<Forma>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forma {
    /// Vale tambien nada mas abrir el programa.
    pub al_abrir: bool,
    /// Si no, antes hay que abrir la cuenta una vez con la contrasena.
    pub lista: bool,
}

fn secreto(h: &dyn Hello, reto: uuid::Uuid) -> Resultado<HighEntropySecret> {
    let firma = h.firmar(reto.as_bytes()).ok_or(Fallo::Cancelado)?;
    let resumen = Zeroizing::new(STANDARD.encode(Sha256::digest(&firma)));
    resumen.parse().map_err(Fallo::de)
}

/// Las preguntas de Windows esperan a la persona, asi que van en un hilo aparte.
async fn preguntar<T: Send + 'static>(
    f: impl FnOnce() -> Resultado<T> + Send + 'static,
) -> Resultado<T> {
    tokio::task::spawn_blocking(f).await.map_err(Fallo::de)?
}

impl Sesion {
    pub async fn formas(&self) -> Formas {
        let memoria = self.en_memoria.lock().await;
        let cuenta = self.cuenta.ver().await;
        let a = &cuenta.atajos;
        Formas {
            pin: a.pin.as_ref().map(|p| Forma {
                al_abrir: p.sobre.is_some(),
                lista: p.sobre.is_some() || memoria.pin.is_some(),
            }),
            hello: a.hello.as_ref().map(|h| Forma {
                al_abrir: h.sobre.is_some(),
                lista: h.sobre.is_some() || memoria.llave.is_some(),
            }),
        }
    }

    /// Pone un PIN, o cambia el que hay.
    pub async fn poner_pin(&self, pin: &str, al_abrir: bool) -> Resultado<()> {
        self.exigir_abierta()?;
        if pin.chars().count() < MINIMO_PIN {
            return Err(anyhow!("el PIN es demasiado corto").into());
        }
        if self.de_organizaciones().await.normas().sin_pin {
            return Err(anyhow!("la organizacion no permite usar un PIN").into());
        }
        let (cifrado, sobre) = {
            let mut ctx = self.pm.0.internal.get_key_store().context_mut();
            let cifrado = pin.encrypt(&mut ctx, SymmetricKeySlotId::User);
            (cifrado.map_err(Fallo::de)?, sobre_pin(pin, &ctx)?)
        };
        let mut memoria = self.en_memoria.lock().await;
        let nuevo = Pin {
            cifrado,
            sobre: al_abrir.then(|| sobre.clone()),
            fallos: 0,
        };
        self.cuenta.cambiar(|c| c.atajos.pin = Some(nuevo)).await?;
        memoria.pin = Some(sobre);
        Ok(())
    }

    pub async fn quitar_pin(&self) -> Resultado<()> {
        let mut memoria = self.en_memoria.lock().await;
        memoria.pin = None;
        Ok(self.cuenta.cambiar(|c| c.atajos.pin = None).await?)
    }

    /// Al quinto PIN malo se quita y hay que cerrar la sesion, como en la app oficial.
    pub async fn desbloquear_con_pin(&self, pin: &str) -> Resultado<()> {
        let bloqueos = self.bloqueos.load(Ordering::SeqCst);
        let guardado = self.cuenta.ver().await.atajos.pin.clone();
        let guardado = guardado.ok_or(Fallo::NoExiste)?;
        let sobre = self.en_memoria.lock().await.pin.clone();
        let sobre = sobre.or(guardado.sobre.clone()).ok_or(Fallo::NoExiste)?;
        let metodo = InitUserCryptoMethod::PinEnvelope {
            pin: pin.to_owned(),
            pin_protected_user_key_envelope: sobre.clone(),
        };
        // Se apunta antes de probar: cerrar el programa a medias no regala un intento.
        let fallos = guardado.fallos.saturating_add(1);
        self.cuenta
            .cambiar(|c| {
                if let Some(p) = &mut c.atajos.pin {
                    p.fallos = fallos;
                }
            })
            .await?;
        match self.abrir_con(bloqueos, metodo).await {
            Err(Fallo::PinIncorrecto) if fallos >= INTENTOS => {
                self.quitar_pin().await?;
                Err(Fallo::PinAgotado)
            }
            r => r,
        }
    }

    /// Pregunta a Windows y, si la persona dice que si, desde ahora vale para esta cuenta.
    pub async fn poner_hello(
        &self,
        hello: Arc<dyn Hello>,
        texto: String,
        al_abrir: bool,
    ) -> Resultado<()> {
        self.exigir_abierta()?;
        let sobre = if al_abrir {
            let reto = uuid::Uuid::new_v4();
            let secreto = preguntar(move || secreto(&*hello, reto)).await?;
            // Puede haberse bloqueado mientras se preguntaba.
            self.exigir_abierta()?;
            let sobre = SecretProtectedKeyEnvelope::seal(
                SymmetricKeySlotId::User,
                &secreto,
                SecretProtectedKeyEnvelopeNamespace::DesktopBiometricUnlock,
                &self.pm.0.internal.get_key_store().context(),
            );
            Some(SobreHello {
                reto,
                sobre: sobre.map_err(Fallo::de)?,
            })
        } else {
            let si = preguntar(move || Ok(hello.confirmar(&texto))).await?;
            if !si {
                return Err(Fallo::Cancelado);
            }
            None
        };
        let llave = self.llave_tapada().await?;
        let mut memoria = self.en_memoria.lock().await;
        self.cuenta
            .cambiar(|c| c.atajos.hello = Some(HelloGuardado { sobre }))
            .await?;
        memoria.llave = Some(llave);
        Ok(())
    }

    pub async fn quitar_hello(&self) -> Resultado<()> {
        let mut memoria = self.en_memoria.lock().await;
        memoria.llave = None;
        Ok(self.cuenta.cambiar(|c| c.atajos.hello = None).await?)
    }

    pub async fn desbloquear_con_hello(
        &self,
        hello: Arc<dyn Hello>,
        texto: String,
    ) -> Resultado<()> {
        let bloqueos = self.bloqueos.load(Ordering::SeqCst);
        let llave = self.llave_con_hello(hello, texto).await?;
        let metodo = InitUserCryptoMethod::DecryptedKey {
            decrypted_user_key: llave.to_string(),
        };
        self.abrir_con(bloqueos, metodo).await
    }

    /// La clave de la cuenta, si la persona dice que si.
    pub(crate) async fn llave_con_hello(
        &self,
        hello: Arc<dyn Hello>,
        texto: String,
    ) -> Resultado<Zeroizing<String>> {
        let guardado = self.cuenta.ver().await.atajos.hello.clone();
        let guardado = guardado.ok_or(Fallo::NoExiste)?;
        if self.en_memoria.lock().await.llave.is_some() {
            if !preguntar(move || Ok(hello.confirmar(&texto))).await? {
                return Err(Fallo::Cancelado);
            }
            // Se destapa solo despues del si. Puede haberse quitado mientras.
            let memoria = self.en_memoria.lock().await;
            Ok(memoria.llave.as_ref().ok_or(Fallo::NoExiste)?.destapar()?)
        } else {
            let s = guardado.sobre.ok_or(Fallo::NoExiste)?;
            let secreto = preguntar(move || secreto(&*hello, s.reto)).await?;
            abrir_sobre(&s.sobre, &secreto)
        }
    }

    async fn llave_tapada(&self) -> Resultado<LlaveTapada> {
        let llave = self.pm.crypto().get_user_encryption_key().await;
        let llave = Zeroizing::new(llave.map_err(Fallo::de)?.to_string());
        Ok(LlaveTapada::tapar(&llave)?)
    }

    /// Con la cuenta recien abierta, deja listo lo que la abrira la proxima vez. `pin` es el que se
    /// acaba de usar.
    pub(crate) async fn preparar_atajos(&self, pin: Option<&str>) -> Resultado<()> {
        let atajos = self.cuenta.ver().await.atajos.clone();
        if atajos.hello.is_some() {
            let llave = self.llave_tapada().await?;
            self.en_memoria.lock().await.llave = Some(llave);
        }
        let Some(guardado) = atajos.pin else {
            return Ok(());
        };
        if guardado.fallos > 0 {
            self.cuenta
                .cambiar(|c| {
                    if let Some(p) = &mut c.atajos.pin {
                        p.fallos = 0;
                    }
                })
                .await?;
        }
        let sobre = self.en_memoria.lock().await.pin.clone();
        // Solo se descifra si la cuenta sigue con la misma clave que cuando se cerro el sobre.
        let descifrado: Result<String, _> = {
            let mut ctx = self.pm.0.internal.get_key_store().context_mut();
            guardado.cifrado.decrypt(&mut ctx, SymmetricKeySlotId::User)
        };
        let nuevo = match (descifrado, sobre.or(guardado.sobre.clone()), pin) {
            (Ok(_), Some(sobre), _) => {
                self.en_memoria.lock().await.pin = Some(sobre);
                return Ok(());
            }
            (Ok(p), None, _) => Zeroizing::new(p),
            (Err(_), _, Some(p)) => Zeroizing::new(p.to_owned()),
            // La cuenta ha cambiado de clave: hay que volver a ponerlo. Si se acaba de bloquear no se
            // sabe, y se deja.
            (Err(_), _, None) if !self.bloqueada() => return self.quitar_pin().await,
            (Err(e), _, None) => return Err(Fallo::de(e)),
        };
        self.poner_pin(&nuevo, guardado.sobre.is_some()).await
    }
}

fn sobre_pin(
    pin: &str,
    ctx: &bitwarden_crypto::KeyStoreContext<'_, KeySlotIds>,
) -> Resultado<PasswordProtectedKeyEnvelope> {
    PasswordProtectedKeyEnvelope::seal(
        SymmetricKeySlotId::User,
        pin,
        PasswordProtectedKeyEnvelopeNamespace::PinUnlock,
        ctx,
    )
    .map_err(Fallo::de)
}

/// La clave de la cuenta, como la pide el SDK para abrirla.
fn abrir_sobre(
    sobre: &SecretProtectedKeyEnvelope,
    secreto: &HighEntropySecret,
) -> Resultado<Zeroizing<String>> {
    let aparte = KeyStore::<KeySlotIds>::default();
    let mut ctx = aparte.context_mut();
    let puesto = sobre
        .unseal(
            secreto,
            SecretProtectedKeyEnvelopeNamespace::DesktopBiometricUnlock,
            &mut ctx,
        )
        // Se ha quitado y vuelto a poner Windows Hello: su clave ya es otra.
        .context("Windows Hello ha cambiado y ya no abre esta cuenta: hay que ponerlo otra vez")?;
    #[allow(deprecated)]
    let llave = ctx.dangerous_get_symmetric_key(puesto).map_err(Fallo::de)?;
    Ok(Zeroizing::new(llave.to_base64().to_string()))
}
