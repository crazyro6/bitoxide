//! Generador, codigos de un solo uso, claves SSH y otras piezas que la interfaz necesita del SDK.

use bitwarden_vault::{PasswordHistory, PasswordHistoryView, SshKeyView};
use chrono::Utc;

use crate::{ArchivoMalo, Fallo, Resultado, Servidor, sesion::Sesion};

use bitwarden_core::key_management::SymmetricKeySlotId;
use bitwarden_crypto::{Decryptable, EncString, PrimitiveEncryptable};
pub use bitwarden_generators::{PassphraseGeneratorRequest, PasswordGeneratorRequest};
use bitwarden_generators::{UsernameError, UsernameGeneratorRequest};
use bitwarden_ssh::error::SshKeyImportError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

/// Clase de nombre de usuario que se genera.
#[derive(Clone, Debug)]
pub enum RecetaUsuario {
    Palabra {
        mayuscula: bool,
        numero: bool,
    },
    /// `yo+algo@example.test`, a partir de `yo@example.test`.
    CorreoConAnadido {
        correo: String,
    },
    /// Direccion al azar de un dominio propio.
    Dominio {
        dominio: String,
    },
    /// Crea de verdad una direccion nueva en un servicio que reenvia el correo.
    Alias(Alias),
}

/// Los servicios de alias que admite el SDK, en el orden en que se ensenan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServicioAlias {
    #[default]
    AddyIo,
    DuckDuckGo,
    Fastmail,
    Firefox,
    ForwardEmail,
    SimpleLogin,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alias {
    pub servicio: ServicioAlias,
    pub clave: Zeroizing<String>,
    /// Solo Addy.io y Forward Email.
    pub dominio: String,
    /// Solo Addy.io y SimpleLogin, que se pueden tener en un servidor propio.
    pub direccion: String,
}

impl std::fmt::Debug for Alias {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Alias({:?})", self.servicio)
    }
}

impl Alias {
    fn peticion(&self) -> serde_json::Value {
        let (clave, dominio) = (&*self.clave, &self.dominio);
        let direccion = self.direccion.trim_end_matches('/');
        let servicio = match self.servicio {
            ServicioAlias::AddyIo => {
                json!({ "addyIo": { "api_token": clave, "domain": dominio, "base_url": direccion } })
            }
            ServicioAlias::DuckDuckGo => json!({ "duckDuckGo": { "token": clave } }),
            ServicioAlias::Fastmail => json!({ "fastmail": { "api_token": clave } }),
            ServicioAlias::Firefox => json!({ "firefox": { "api_token": clave } }),
            ServicioAlias::ForwardEmail => {
                json!({ "forwardEmail": { "api_token": clave, "domain": dominio } })
            }
            ServicioAlias::SimpleLogin => {
                json!({ "simpleLogin": { "api_key": clave, "base_url": direccion } })
            }
        };
        json!({ "forwarded": { "service": servicio, "website": null } })
    }
}

/// Contrasenas generadas que se recuerdan por cuenta.
const MAXIMO_GENERADAS: usize = 200;

/// Un codigo de un solo uso y lo que dura.
pub struct Codigo {
    pub codigo: String,
    pub periodo: u32,
}

/// Calcula el codigo actual. Admite la clave sola, `otpauth://` y `steam://`.
pub fn codigo(clave: &str) -> Resultado<Codigo> {
    let r = bitwarden_vault::generate_totp(clave.to_owned(), None).map_err(Fallo::de)?;
    Ok(Codigo {
        codigo: r.code,
        periodo: r.period,
    })
}

/// Clave SSH nueva, del tipo Ed25519.
pub fn crear_llave_ssh() -> Resultado<SshKeyView> {
    let algoritmo = bitwarden_ssh::generator::KeyAlgorithm::Ed25519;
    bitwarden_ssh::generator::generate_sshkey(algoritmo)
        .map(vista_ssh)
        .map_err(Fallo::de)
}

/// Lee una clave privada SSH, por ejemplo la que hay en el portapapeles.
pub fn leer_llave_ssh(texto: &str, clave: Option<String>) -> Resultado<SshKeyView> {
    bitwarden_ssh::import::import_key(texto.to_owned(), clave)
        .map(vista_ssh)
        .map_err(|e| match e {
            SshKeyImportError::PasswordRequired => Fallo::LlaveConClave,
            SshKeyImportError::WrongPassword => Fallo::Archivo(ArchivoMalo::Clave),
            e => Fallo::de(e),
        })
}

fn vista_ssh(k: bitwarden_ssh::SshKeyData) -> SshKeyView {
    SshKeyView {
        private_key: k.private_key,
        public_key: k.public_key,
        fingerprint: k.fingerprint,
    }
}

impl Sesion {
    pub fn generar_clave(&self, receta: PasswordGeneratorRequest) -> Resultado<String> {
        self.pm.generator().password(receta).map_err(Fallo::de)
    }

    pub fn generar_frase(&self, receta: PassphraseGeneratorRequest) -> Resultado<String> {
        self.pm.generator().passphrase(receta).map_err(Fallo::de)
    }

    pub async fn generar_usuario(&self, receta: RecetaUsuario) -> Resultado<String> {
        // El SDK no exporta uno de los tipos que hacen falta para crear la peticion a mano.
        let receta = match receta {
            RecetaUsuario::Palabra { mayuscula, numero } => {
                json!({ "word": { "capitalize": mayuscula, "include_number": numero } })
            }
            RecetaUsuario::CorreoConAnadido { correo } => {
                json!({ "subaddress": { "type": "random", "email": correo } })
            }
            RecetaUsuario::Dominio { dominio } => {
                json!({ "catchall": { "type": "random", "domain": dominio } })
            }
            RecetaUsuario::Alias(a) => a.peticion(),
        };
        let receta: UsernameGeneratorRequest = serde_json::from_value(receta).map_err(Fallo::de)?;
        self.pm
            .generator()
            .username(receta)
            .await
            .map_err(|e| match e {
                UsernameError::InvalidApiKey => Fallo::ClaveAlias,
                e => Fallo::de(e),
            })
    }

    /// Los datos del servicio de alias que se usaron la ultima vez en esta cuenta.
    pub async fn alias(&self) -> Resultado<Alias> {
        self.exigir_abierta()?;
        let Some(cifrado) = self.cuenta.ver().await.alias.clone() else {
            return Ok(Alias::default());
        };
        let cifrado: EncString = cifrado.parse().map_err(Fallo::de)?;
        let mut ctx = self.pm.0.internal.get_key_store().context();
        let claro: String = cifrado
            .decrypt(&mut ctx, SymmetricKeySlotId::User)
            .map_err(Fallo::de)?;
        serde_json::from_str(&Zeroizing::new(claro)).map_err(Fallo::de)
    }

    pub async fn recordar_alias(&self, a: &Alias) -> Resultado<()> {
        self.exigir_abierta()?;
        let claro = Zeroizing::new(serde_json::to_string(a).map_err(Fallo::de)?);
        let cifrado: EncString = {
            let mut ctx = self.pm.0.internal.get_key_store().context();
            claro
                .as_str()
                .encrypt(&mut ctx, SymmetricKeySlotId::User)
                .map_err(Fallo::de)?
        };
        self.cuenta
            .cambiar(|c| c.alias = Some(cifrado.to_string()))
            .await
            .map_err(Fallo::Otro)
    }

    /// Guarda una contrasena generada, cifrada con la clave de la cuenta.
    pub async fn recordar_generada(&self, texto: &str) -> Resultado<()> {
        self.exigir_abierta()?;
        let cifrada = self
            .pm
            .vault()
            .password_history()
            .encrypt(PasswordHistoryView {
                password: texto.to_owned(),
                last_used_date: Utc::now(),
            })
            .map_err(Fallo::de)?;
        self.cambiar_generadas(|g| {
            g.insert(0, cifrada);
            g.truncate(MAXIMO_GENERADAS);
        })
        .await
    }

    /// Las contrasenas generadas en este equipo, de la mas nueva a la mas antigua.
    pub async fn generadas(&self) -> Resultado<Vec<PasswordHistoryView>> {
        self.exigir_abierta()?;
        let cifradas: Vec<PasswordHistory> = self.lista_generadas().await;
        self.pm
            .vault()
            .password_history()
            .decrypt_list(cifradas)
            .map_err(Fallo::de)
    }

    pub async fn olvidar_generadas(&self) -> Resultado<()> {
        self.cambiar_generadas(Vec::clear).await
    }

    /// Frase que identifica la cuenta, para compararla con la de otro dispositivo.
    pub fn huella(&self) -> Resultado<String> {
        self.exigir_abierta()?;
        self.pm
            .0
            .platform()
            .user_fingerprint(self.usuario().to_string())
            .map_err(Fallo::de)
    }
}

impl Servidor {
    /// Direccion de la web del servidor.
    pub fn web(&self) -> String {
        for fin in ["com", "eu"] {
            if self.identidad == format!("https://identity.bitwarden.{fin}") {
                return format!("https://vault.bitwarden.{fin}");
            }
        }
        self.identidad.trim_end_matches("/identity").to_owned()
    }

    /// Donde se abre un envio. Le falta quien es y su clave.
    pub(crate) fn web_envios(&self) -> String {
        let web = self.web();
        if web == "https://vault.bitwarden.com" {
            return "https://send.bitwarden.com/#".into();
        }
        format!("{web}/#/send/")
    }

    /// `bitwarden.com`, o el nombre del equipo si es un servidor propio.
    pub fn nombre(&self) -> String {
        let web = self.web();
        let sin = web.split("://").nth(1).unwrap_or(&web);
        sin.trim_start_matches("vault.").to_owned()
    }

    /// bitwarden.com y bitwarden.eu, donde la contrasena sola no basta todavia.
    pub fn es_oficial(&self) -> bool {
        self.web().starts_with("https://vault.bitwarden.")
            && self.identidad.starts_with("https://identity.bitwarden.")
    }
}

#[cfg(test)]
pub(crate) fn peticion_de_alias(a: &Alias) -> Resultado<UsernameGeneratorRequest> {
    serde_json::from_value(a.peticion()).map_err(Fallo::de)
}

/// Espera a algo que habla con el escritorio, desde cualquier hilo.
#[cfg(target_os = "linux")]
pub(crate) fn esperar<T: Send>(
    algo: impl Future<Output = anyhow::Result<T>> + Send,
) -> anyhow::Result<T> {
    // En un hilo aparte: puede llamarse desde uno que ya atiende tareas, y ahi no se puede esperar.
    std::thread::scope(|s| {
        let hilo = s.spawn(|| {
            let motor = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            motor.block_on(algo)
        });
        hilo.join()
            .unwrap_or_else(|_| anyhow::bail!("ha fallado al hablar con el sistema"))
    })
}
