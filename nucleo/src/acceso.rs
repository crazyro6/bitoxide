//! Entrar en una cuenta. El login del SDK no admite segundo paso ni la verificacion de
//! dispositivo nuevo. La criptografia si es la suya: aqui solo se envia la peticion.

use std::{num::NonZeroU32, sync::Arc};

use anyhow::{Context, Result, bail};
use bitwarden_api_api::models::{
    AuthRequestCreateRequestModel, AuthRequestType, AuthRequestUpdateRequestModel,
    MasterPasswordUnlockResponseModel, PrivateKeysResponseModel,
};
use bitwarden_api_base::Configuration;
use bitwarden_core::{
    Client, UserId,
    auth::auth_tokens::NoopTokenHandler,
    key_management::{
        MasterPasswordAuthenticationData, MasterPasswordUnlockData,
        account_cryptographic_state::WrappedAccountCryptographicState,
        crypto::InitUserCryptoMethod,
    },
    platform::FingerprintRequest,
};
use bitwarden_crypto::{Kdf, UnsignedSharedKey};
use bitwarden_encoding::B64;
use bitwarden_state::registry::StateRegistry;
use chrono::{DateTime, Utc};
use reqwest::Url;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    CLIENTE, Fallo, NOMBRE, Resultado, Servidor, TIPO_DISPOSITIVO,
    fichas::{datos_clave_api, leer_ficha},
    guardado::{Credencial, Cuenta},
    llave::{self, FirmaLlave, PeticionLlave},
    nucleo::{Interior, Nucleo},
    sesion::Sesion,
    sso::PorAbrir,
};

/// Formas de dar el codigo que pide el servidor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metodo {
    App,
    Correo,
    /// Llave YubiKey que escribe un codigo de un solo uso.
    YubiKey,
    /// Llave de seguridad (WebAuthn): ver [`Pendiente::pedir_llave`].
    Llave,
    /// Se confirma en la pagina de Duo: ver [`Pendiente::pedir_duo`].
    Duo,
    /// El Duo que pone una organizacion.
    DuoEmpresa,
    /// Codigo de recuperacion. Al usarlo, el servidor quita el segundo paso de la cuenta.
    Recuperacion,
    /// El servidor manda un codigo por correo porque no conoce este equipo.
    DispositivoNuevo,
}

impl Metodo {
    fn numero(self) -> Option<&'static str> {
        match self {
            Self::App => Some("0"),
            Self::Correo => Some("1"),
            Self::YubiKey => Some("3"),
            Self::Llave => Some("7"),
            Self::Duo => Some("2"),
            Self::DuoEmpresa => Some("6"),
            Self::Recuperacion => Some("8"),
            Self::DispositivoNuevo => None,
        }
    }
}

/// Resultado de intentar entrar.
pub enum Paso {
    Dentro(Box<Sesion>),
    FaltaCodigo(Box<Pendiente>),
    /// Solo con [`Nucleo::entrar_con_sso`].
    FaltaClave(Box<PorAbrir>),
}

/// Un login que espera un codigo.
pub struct Pendiente {
    interior: Arc<Interior>,
    cliente: Client,
    servidor: Servidor,
    correo: String,
    datos: Vec<(&'static str, Zeroizing<String>)>,
    apertura: Apertura,
    metodos: Vec<Metodo>,
    /// Lo que ha dado el servidor para cada metodo. Vale para un intento.
    pistas: Option<Value>,
    /// Demuestra que ya se paso por SSO, para pedir el codigo por correo.
    permiso_correo: Option<String>,
    /// bitwarden.com ha contestado como contesta a los programas que toma por bots.
    generica: bool,
}

/// Con que se abre la boveda una vez dentro.
#[derive(Clone)]
pub(crate) enum Apertura {
    Clave(Zeroizing<String>),
    OtroDispositivo {
        privada: B64,
        protegida: UnsignedSharedKey,
    },
    /// Aun no se tiene.
    Preguntar,
}

enum Respuesta {
    Dentro(Box<Sesion>),
    FaltaClave(Box<PorAbrir>),
    FaltaCodigo,
}

/// Peticion para que otro dispositivo de la misma cuenta nos deje entrar.
pub struct PeticionAcceso {
    interior: Arc<Interior>,
    cliente: Client,
    servidor: Servidor,
    correo: String,
    /// Debe ser igual en los dos dispositivos.
    pub huella: String,
    id: uuid::Uuid,
    codigo: Zeroizing<String>,
    privada: B64,
}

/// Otro dispositivo pide entrar en nuestra cuenta.
#[derive(Clone, Debug)]
pub struct Solicitud {
    pub id: uuid::Uuid,
    /// Debe ser igual en los dos dispositivos.
    pub huella: String,
    pub dispositivo: Option<String>,
    pub ip: Option<String>,
    pub creada: Option<DateTime<Utc>>,
    publica: B64,
}

impl Nucleo {
    /// Entra con correo y contrasena maestra.
    ///
    /// bitwarden.com puede rechazarlo aunque sean correctos si toma este programa por un bot:
    /// entonces hay que usar la clave API.
    pub async fn entrar(&self, servidor: &Servidor, correo: &str, clave: &str) -> Resultado<Paso> {
        let correo = correo.trim().to_lowercase();
        let cliente = self.0.cliente_suelto(servidor);
        let (kdf, sal, generica) = pedir_kdf(&cliente, &correo).await?;
        // El SDK rechaza los ajustes demasiado debiles antes de calcular nada.
        let resumen = MasterPasswordAuthenticationData::derive(clave, &kdf, &sal)
            .map_err(Fallo::de)?
            .master_password_authentication_hash
            .to_string();
        let apertura = Apertura::Clave(clave.to_owned().into());
        self.0
            .empezar(
                cliente,
                servidor,
                correo,
                vec![
                    ("grant_type", "password".to_owned().into()),
                    ("password", resumen.into()),
                ],
                apertura,
                generica,
            )
            .await
    }

    /// Entra con la clave API personal, la via que Bitwarden ofrece a otros programas. No pide
    /// segundo paso. La contrasena maestra se usa solo en este equipo, para descifrar.
    pub async fn entrar_con_clave_api(
        &self,
        servidor: &Servidor,
        id: &str,
        secreto: &str,
        clave: &str,
    ) -> Resultado<Sesion> {
        let (id, secreto) = (id.trim(), secreto.trim());
        let cliente = self.0.cliente_suelto(servidor);
        let datos = datos_clave_api(id, secreto, &self.0.dispositivo);
        let (estado, r) = pedir_ficha(&identidad(&cliente), &datos).await?;
        if !estado.is_success() {
            return Err(rechazo(estado, &r));
        }
        let credencial = Credencial::ClaveApi {
            id: id.into(),
            secreto: secreto.to_owned().into(),
        };
        let apertura = Apertura::Clave(clave.to_owned().into());
        abrir(&self.0, servidor, &r, Some(credencial), apertura).await
    }

    /// Pide permiso a otro dispositivo en el que ya se ha entrado. El servidor solo lo admite si
    /// en este equipo tambien se entro alguna vez.
    pub async fn pedir_a_otro_dispositivo(
        &self,
        servidor: &Servidor,
        correo: &str,
    ) -> Resultado<PeticionAcceso> {
        let correo = correo.trim().to_lowercase();
        let cliente = self.0.cliente_suelto(servidor);
        let par = cliente
            .auth()
            .new_auth_request(&correo)
            .await
            .map_err(Fallo::de)?;
        let r = cliente
            .internal
            .get_api_configurations()
            .api_client
            .auth_requests_api()
            .post(Some(AuthRequestCreateRequestModel {
                email: correo.clone(),
                public_key: par.public_key.to_string(),
                device_identifier: self.0.dispositivo.clone(),
                access_code: par.access_code.clone(),
                r#type: AuthRequestType::AuthenticateAndUnlock,
            }))
            .await
            .map_err(Fallo::de)?;
        Ok(PeticionAcceso {
            interior: self.0.clone(),
            cliente,
            servidor: servidor.clone(),
            correo,
            huella: par.fingerprint,
            id: r.id.context("el servidor no da un numero a la peticion")?,
            codigo: par.access_code.into(),
            privada: par.private_key,
        })
    }
}

impl PeticionAcceso {
    /// Pregunta si ya han contestado. `None`: todavia no.
    pub async fn comprobar(&self) -> Resultado<Option<Paso>> {
        let r = self
            .cliente
            .internal
            .get_api_configurations()
            .api_client
            .auth_requests_api()
            .get_response(self.id, Some(&self.codigo))
            .await
            .map_err(Fallo::de)?;
        // Algun servidor dice "no aprobada" tambien mientras espera: lo que cuenta es la fecha.
        if r.response_date.is_none() && r.request_approved != Some(true) {
            return Ok(None);
        }
        if r.request_approved != Some(true) {
            return Err(Fallo::Rechazado(
                "el otro dispositivo ha dicho que no".into(),
            ));
        }
        let apertura = Apertura::OtroDispositivo {
            privada: self.privada.clone(),
            protegida: r
                .key
                .context("el otro dispositivo no ha enviado la clave")?
                .parse()
                .map_err(Fallo::de)?,
        };
        let datos = vec![
            ("grant_type", "password".to_owned().into()),
            ("password", self.codigo.clone()),
            ("authRequest", self.id.to_string().into()),
        ];
        self.interior
            .empezar(
                self.cliente.clone(),
                &self.servidor,
                self.correo.clone(),
                datos,
                apertura,
                false,
            )
            .await
            .map(Some)
    }
}

impl Interior {
    /// Cliente para hablar con el servidor antes de tener sesion.
    pub fn cliente_suelto(&self, servidor: &Servidor) -> Client {
        self.cliente(
            servidor,
            Arc::new(NoopTokenHandler),
            StateRegistry::new_with_memory_db(),
        )
    }

    pub(crate) async fn empezar(
        self: &Arc<Self>,
        cliente: Client,
        servidor: &Servidor,
        correo: String,
        propios: Vec<(&'static str, Zeroizing<String>)>,
        apertura: Apertura,
        generica: bool,
    ) -> Resultado<Paso> {
        let texto = |t: &str| Zeroizing::new(t.to_owned());
        let mut datos = vec![
            ("scope", texto("api offline_access")),
            ("client_id", texto(CLIENTE)),
            ("deviceType", texto(TIPO_DISPOSITIVO.1)),
            ("deviceIdentifier", texto(&self.dispositivo)),
            ("deviceName", texto(NOMBRE)),
            ("username", texto(&correo)),
        ];
        datos.extend(propios);
        let mut p = Pendiente {
            interior: self.clone(),
            cliente,
            servidor: servidor.clone(),
            correo,
            datos,
            apertura,
            metodos: Vec::new(),
            pistas: None,
            permiso_correo: None,
            generica,
        };
        let recordado = self.equipo.ver().await.recordados.get(&p.quien()).cloned();
        if let Some(permiso) = recordado {
            let extra = [
                ("twoFactorToken", permiso),
                ("twoFactorProvider", texto("5")),
            ];
            match p.enviar(&extra).await? {
                Respuesta::Dentro(s) => return Ok(Paso::Dentro(s)),
                Respuesta::FaltaClave(p) => return Ok(Paso::FaltaClave(p)),
                Respuesta::FaltaCodigo => {}
            }
            // El permiso ya no vale.
            let quien = p.quien();
            self.equipo
                .cambiar(|e| drop(e.recordados.remove(&quien)))
                .await?;
            return Ok(Paso::FaltaCodigo(Box::new(p)));
        }
        Ok(match p.enviar(&[]).await? {
            Respuesta::Dentro(s) => Paso::Dentro(s),
            Respuesta::FaltaClave(p) => Paso::FaltaClave(p),
            Respuesta::FaltaCodigo => Paso::FaltaCodigo(Box::new(p)),
        })
    }
}

impl Pendiente {
    /// Metodos que admite la cuenta, por orden de comodidad.
    pub fn metodos(&self) -> &[Metodo] {
        &self.metodos
    }

    fn quien(&self) -> String {
        format!("{} {}", self.servidor.identidad, self.correo)
    }

    fn dato(&self, nombre: &str) -> Option<&str> {
        self.datos
            .iter()
            .find(|(n, _)| *n == nombre)
            .map(|(_, v)| v.as_str())
    }

    /// Pide al servidor que mande el codigo por correo.
    pub async fn enviar_correo(&self) -> Resultado<()> {
        let con_peticion = self.dato("authRequest").is_some();
        let secreto = self.dato("password");
        let conf = self.cliente.internal.get_api_configurations();
        let r = conf
            .api_config
            .request(http::Method::POST, "/two-factor/send-email-login")
            .json(&json!({
                "email": self.correo,
                "deviceIdentifier": self.interior.dispositivo,
                "masterPasswordHash": if con_peticion { None } else { secreto },
                "ssoEmail2FaSessionToken": self.permiso_correo,
                "authRequestId": self.dato("authRequest"),
                "authRequestAccessCode": if con_peticion { secreto } else { None },
            }))
            .send()
            .await
            .map_err(Fallo::de)?;
        let estado = r.status();
        if !estado.is_success() {
            let texto = r.text().await.map_err(Fallo::de)?;
            return Err(Fallo::Rechazado(motivo_en_texto(&texto)));
        }
        Ok(())
    }

    /// Responde con el codigo. Si no es correcto devuelve un error y se puede volver a intentar.
    /// `None`: hace falta otro codigo mas, ver [`Self::metodos`].
    pub async fn responder(
        &mut self,
        metodo: Metodo,
        codigo: &str,
        recordar: bool,
    ) -> Resultado<Option<Paso>> {
        let codigo: Zeroizing<String> = codigo
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .into();
        let extra = match metodo.numero() {
            Some(n) => vec![
                ("twoFactorToken", codigo),
                ("twoFactorProvider", n.to_owned().into()),
                (
                    "twoFactorRemember",
                    if recordar { "1" } else { "0" }.to_owned().into(),
                ),
            ],
            None => vec![("newDeviceOtp", codigo)],
        };
        self.seguir(&extra).await
    }

    async fn seguir(&mut self, extra: &[(&str, Zeroizing<String>)]) -> Resultado<Option<Paso>> {
        Ok(match self.enviar(extra).await? {
            Respuesta::Dentro(s) => Some(Paso::Dentro(s)),
            Respuesta::FaltaClave(p) => Some(Paso::FaltaClave(p)),
            Respuesta::FaltaCodigo => None,
        })
    }

    /// Lo que tiene que firmar la llave de seguridad. Cada peticion vale para un intento.
    pub async fn pedir_llave(&mut self) -> Resultado<PeticionLlave> {
        let opciones = self.pista(Metodo::Llave).await?;
        Ok(llave::preparar(&opciones, &self.servidor.web())?)
    }

    async fn pista(&mut self, metodo: Metodo) -> Resultado<Value> {
        if self.pistas.is_none() {
            // Repetir el primer paso es la forma de que el servidor de otro reto.
            self.enviar(&[]).await?;
        }
        let pistas = self.pistas.take();
        let suya = metodo.numero().and_then(|n| pistas.as_ref()?.get(n));
        Ok(suya.ok_or(Fallo::NoExiste)?.clone())
    }

    /// La pagina que hay que abrir en el navegador. Al terminar, la web abre un enlace del que sale el
    /// codigo que hay que dar a [`Self::responder`]: ver [`codigo_de_duo`]. Vale para un intento.
    pub async fn pedir_duo(&mut self, metodo: Metodo) -> Resultado<String> {
        let pista = self.pista(metodo).await?;
        let suya = campo(&pista, "AuthUrl").and_then(Value::as_str);
        Ok(pagina_de_duo(
            &self.servidor.web(),
            suya.ok_or(Fallo::NoExiste)?,
        )?)
    }

    /// Como [`Self::responder`], con lo que ha firmado la llave.
    pub async fn responder_llave(
        &mut self,
        peticion: &PeticionLlave,
        firma: &FirmaLlave,
        recordar: bool,
    ) -> Resultado<Option<Paso>> {
        let recordar = if recordar { "1" } else { "0" };
        let extra = [
            ("twoFactorToken", llave::escribir(peticion, firma).into()),
            ("twoFactorProvider", "7".to_owned().into()),
            ("twoFactorRemember", recordar.to_owned().into()),
        ];
        self.seguir(&extra).await
    }

    async fn enviar(&mut self, extra: &[(&str, Zeroizing<String>)]) -> Resultado<Respuesta> {
        let datos: Vec<(&str, &str)> = self
            .datos
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .chain(extra.iter().map(|(k, v)| (*k, v.as_str())))
            .collect();
        let (estado, r) = pedir_ficha(&identidad(&self.cliente), &datos).await?;
        if estado.is_success() {
            let permiso = campo(&r, "TwoFactorToken").and_then(Value::as_str);
            if let Some(permiso) = permiso {
                let (quien, permiso) = (self.quien(), permiso.to_owned().into());
                self.interior
                    .equipo
                    .cambiar(|e| drop(e.recordados.insert(quien, permiso)))
                    .await?;
            }
            if matches!(self.apertura, Apertura::Preguntar) {
                let opciones = campo(&r, "UserDecryptionOptions");
                if opciones
                    .and_then(|o| campo(o, "MasterPasswordUnlock"))
                    .is_none()
                {
                    return Err(Fallo::SinClaveMaestra);
                }
                return Ok(Respuesta::FaltaClave(Box::new(PorAbrir {
                    interior: self.interior.clone(),
                    servidor: self.servidor.clone(),
                    respuesta: r,
                })));
            }
            let sesion = abrir(
                &self.interior,
                &self.servidor,
                &r,
                None,
                self.apertura.clone(),
            )
            .await?;
            return Ok(Respuesta::Dentro(Box::new(sesion)));
        }
        if let Some(metodos) = codigos_pedidos(&r)? {
            // Repetir la misma pregunta despues de un codigo significa que no era bueno.
            let repetido = extra.iter().any(|(k, v)| {
                (*k == "newDeviceOtp" && metodos == [Metodo::DispositivoNuevo])
                    || (*k == "twoFactorProvider"
                        && v.as_str() != "5"
                        && metodos != [Metodo::DispositivoNuevo])
            });
            self.metodos = metodos;
            let otros = campo(&r, "TwoFactorProviders2");
            self.pistas = otros.cloned();
            let permiso = campo(&r, "SsoEmail2faSessionToken").and_then(Value::as_str);
            self.permiso_correo = permiso.map(str::to_owned);
            if repetido {
                return Err(Fallo::Rechazado("el codigo no es correcto".into()));
            }
            return Ok(Respuesta::FaltaCodigo);
        }
        Err(match rechazo(estado, &r) {
            Fallo::Rechazado(m) if self.generica => Fallo::Rechazado(format!(
                "{m}. El servidor ha dado una respuesta generica, asi que quiza nos toma por un \
                 bot: entra con la clave API"
            )),
            otro => otro,
        })
    }
}

impl Sesion {
    /// Dispositivos que esperan permiso para entrar en esta cuenta.
    pub async fn solicitudes(&self) -> Resultado<Vec<Solicitud>> {
        let correo = self.correo().await;
        let r = self
            .configuracion()
            .api_client
            .auth_requests_api()
            .get_all()
            .await
            .map_err(Fallo::de)?;
        let mut todas = Vec::new();
        for s in r.data.into_iter().flatten() {
            let (Some(id), Some(publica)) = (s.id, s.public_key) else {
                continue;
            };
            let creada = s
                .creation_date
                .and_then(|f| f.parse::<DateTime<Utc>>().ok());
            // El servidor las anula a los 15 minutos.
            let vieja = creada.is_some_and(|c| Utc::now() - c > chrono::Duration::minutes(15));
            if s.response_date.is_some() || s.request_approved == Some(true) || vieja {
                continue;
            }
            let publica: B64 = publica.parse().map_err(Fallo::de)?;
            todas.push(Solicitud {
                id,
                huella: self
                    .pm
                    .platform()
                    .fingerprint(&FingerprintRequest {
                        fingerprint_material: correo.clone(),
                        public_key: publica.clone(),
                    })
                    .map_err(Fallo::de)?,
                dispositivo: s.request_device_type,
                ip: s.request_ip_address,
                creada,
                publica,
            });
        }
        Ok(todas)
    }

    /// Deja entrar a otro dispositivo, o no. Antes hay que comparar la huella con la suya: la
    /// clave se cifra para el dispositivo que la muestra.
    pub async fn contestar(&self, solicitud: &Solicitud, permitir: bool) -> Resultado<()> {
        self.exigir_abierta()?;
        let mut r = AuthRequestUpdateRequestModel::new(self.dispositivo().into(), permitir);
        // Al rechazar no se manda ninguna clave, pero algun servidor exige el campo.
        r.key = Some(String::new());
        if permitir {
            let clave = self
                .pm
                .0
                .auth()
                .approve_auth_request(solicitud.publica.clone())
                .map_err(Fallo::de)?;
            r.key = Some(clave.to_string());
        }
        self.configuracion()
            .api_client
            .auth_requests_api()
            .put(solicitud.id, Some(r))
            .await
            .map_err(Fallo::de)?;
        Ok(())
    }
}

/// Lee la respuesta del servidor, abre la boveda y guarda la cuenta en este equipo.
pub(crate) async fn abrir(
    interior: &Arc<Interior>,
    servidor: &Servidor,
    r: &Value,
    credencial: Option<Credencial>,
    apertura: Apertura,
) -> Resultado<Sesion> {
    let ficha = leer_ficha(r, credencial.as_ref())?;
    let (usuario, correo) = usuario_de(&ficha.acceso)?;
    let (desbloqueo, estado) = leer_claves(r)?;
    let metodo = match apertura {
        Apertura::Clave(clave) => InitUserCryptoMethod::MasterPasswordUnlock {
            password: clave.as_str().to_owned(),
            master_password_unlock: desbloqueo.clone(),
        },
        Apertura::OtroDispositivo { privada, protegida } => InitUserCryptoMethod::AuthRequest {
            request_private_key: privada,
            protected_user_key: protegida,
        },
        Apertura::Preguntar => return Err(Fallo::Bloqueada),
    };
    let cuenta = Cuenta {
        usuario,
        correo,
        servidor: servidor.clone(),
        desbloqueo,
        estado,
        subida: None,
        ficha,
        sello: None,
        revision: None,
        sincronizada: None,
        no_entendidas: 0,
        generadas: Vec::new(),
        premium: false,
        envios_no_entendidos: 0,
        partes: 0,
        organizaciones: Default::default(),
        atajos: Default::default(),
        alias: None,
    };
    Sesion::nueva(interior.clone(), cuenta, metodo).await
}

pub(crate) fn identidad(cliente: &Client) -> Configuration {
    cliente
        .internal
        .get_api_configurations()
        .identity_config
        .clone()
}

/// Envia una peticion de ficha. Un error del servidor sin JSON llega como `Null`.
pub(crate) async fn pedir_ficha(
    identidad: &Configuration,
    datos: &[(&str, &str)],
) -> Result<(http::StatusCode, Value)> {
    let r = identidad
        .request(http::Method::POST, "/connect/token")
        .form(datos)
        .send()
        .await?;
    let estado = r.status();
    let texto = Zeroizing::new(r.text().await?);
    match serde_json::from_str(&texto) {
        Ok(v) => Ok((estado, v)),
        Err(_) if !estado.is_success() => Ok((estado, Value::Null)),
        Err(_) => bail!("respuesta inesperada del servidor ({estado})"),
    }
}

/// Busca una clave sin distinguir mayusculas: los servidores no usan todos la misma forma.
pub(crate) fn campo<'a>(v: &'a Value, nombre: &str) -> Option<&'a Value> {
    v.as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(nombre))
        .map(|(_, v)| v)
        .filter(|v| !v.is_null())
}

/// Que codigos pide el servidor, o `None` si el fallo es otro.
fn codigos_pedidos(r: &Value) -> Result<Option<Vec<Metodo>>> {
    if let Some(p) = campo(r, "TwoFactorProviders2").and_then(Value::as_object) {
        let conocidos = [
            Metodo::App,
            Metodo::YubiKey,
            Metodo::Llave,
            Metodo::DuoEmpresa,
            Metodo::Duo,
            Metodo::Correo,
        ];
        let mut metodos: Vec<Metodo> = conocidos
            .into_iter()
            .filter(|m| m.numero().is_some_and(|n| p.contains_key(n)))
            .collect();
        // Vale siempre, aunque el servidor no lo diga.
        metodos.push(Metodo::Recuperacion);
        return Ok(Some(metodos));
    }
    // El servidor usa `device_error` para varios fallos: solo dos se arreglan con un codigo.
    let pide = matches!(
        motivo(r).to_lowercase().as_str(),
        "new device verification required" | "invalid new device otp"
    );
    Ok(
        (pide && campo(r, "error").and_then(Value::as_str) == Some("device_error"))
            .then(|| vec![Metodo::DispositivoNuevo]),
    )
}

/// La web de la cuenta lleva a Duo y recoge su respuesta, como con la app oficial.
fn pagina_de_duo(web: &str, suya: &str) -> Result<String> {
    // Los avisos que ensena la web al terminar: los pone en el idioma del navegador.
    let mut u = Url::parse(&format!("{web}/duo-redirect-connector.html"))?;
    u.query_pairs_mut().append_pair("duoFramelessUrl", suya);
    Ok(u.into())
}

/// Lo que hay que contestar tras Duo, si el enlace es el suyo.
pub fn codigo_de_duo(enlace: &str) -> Option<String> {
    let u = Url::parse(enlace).ok()?;
    if u.scheme() != "bitwarden" || u.host_str() != Some("duo-callback") {
        return None;
    }
    let dato = |n: &str| {
        let v = u.query_pairs().find(|(k, _)| k == n)?.1;
        (!v.is_empty()).then(|| v.into_owned())
    };
    Some(format!("{}|{}", dato("code")?, dato("state")?))
}

fn rechazo(estado: http::StatusCode, r: &Value) -> Fallo {
    if r.is_null() {
        return Fallo::Rechazado(format!("respuesta {estado}"));
    }
    Fallo::Rechazado(motivo(r))
}

fn motivo(r: &Value) -> String {
    campo(r, "ErrorModel")
        .and_then(|m| campo(m, "Message"))
        .or_else(|| campo(r, "message"))
        .or_else(|| campo(r, "error_description"))
        .or_else(|| campo(r, "error"))
        .and_then(Value::as_str)
        .unwrap_or("sin explicacion del servidor")
        .to_owned()
}

pub(crate) fn motivo_en_texto(texto: &str) -> String {
    motivo(&serde_json::from_str(texto).unwrap_or(Value::Null))
}

/// Pregunta al servidor como se deriva la clave de esta cuenta y con que sal.
///
/// El ultimo dato avisa de una respuesta sin `kdfSettings`. bitwarden.com la da a los programas que
/// toma por bots, siempre con los mismos ajustes, sean o no los de la cuenta.
async fn pedir_kdf(cliente: &Client, correo: &str) -> Resultado<(Kdf, String, bool)> {
    let r = identidad(cliente)
        .request(http::Method::POST, "/accounts/prelogin/password")
        .json(&json!({ "email": correo }))
        .send()
        .await
        .map_err(Fallo::de)?;
    let estado = r.status();
    let texto = r.text().await.map_err(Fallo::de)?;
    if !estado.is_success() {
        return Err(Fallo::Rechazado(format!(
            "primer paso del login ({estado})"
        )));
    }
    let r: Value = serde_json::from_str(&texto).context("respuesta inesperada del servidor")?;
    // Sin sal propia, Bitwarden usa el correo.
    let sal = campo(&r, "salt")
        .and_then(Value::as_str)
        .map_or_else(|| correo.to_owned(), str::to_owned);
    Ok((leer_kdf(&r)?, sal, campo(&r, "kdfSettings").is_none()))
}

/// Admite el formato nuevo (`kdfSettings`) y el antiguo (campos sueltos).
fn leer_kdf(r: &Value) -> Result<Kdf> {
    let (origen, nombres) = match campo(r, "kdfSettings") {
        Some(k) => (k, ["kdfType", "iterations", "memory", "parallelism"]),
        None => (r, ["kdf", "kdfIterations", "kdfMemory", "kdfParallelism"]),
    };
    let numero = |i: usize| -> Result<NonZeroU32> {
        campo(origen, nombres[i])
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .and_then(NonZeroU32::new)
            .with_context(|| format!("falta {} o no es valido", nombres[i]))
    };
    match campo(origen, nombres[0]).and_then(Value::as_u64) {
        Some(0) => Ok(Kdf::PBKDF2 {
            iterations: numero(1)?,
        }),
        Some(1) => Ok(Kdf::Argon2id {
            iterations: numero(1)?,
            memory: numero(2)?,
            parallelism: numero(3)?,
        }),
        _ => bail!("la cuenta usa una derivacion de clave que no conocemos"),
    }
}

fn leer_claves(r: &Value) -> Result<(MasterPasswordUnlockData, WrappedAccountCryptographicState)> {
    let desbloqueo = campo(r, "UserDecryptionOptions")
        .and_then(|o| campo(o, "MasterPasswordUnlock"))
        .context("el servidor no envia los datos de desbloqueo")?;
    let desbloqueo: MasterPasswordUnlockResponseModel = serde_json::from_value(desbloqueo.clone())?;
    let estado = match campo(r, "AccountKeys") {
        Some(k) => {
            let k: PrivateKeysResponseModel = serde_json::from_value(k.clone())?;
            WrappedAccountCryptographicState::try_from(&k)?
        }
        None => WrappedAccountCryptographicState::V1 {
            private_key: campo(r, "PrivateKey")
                .and_then(Value::as_str)
                .context("falta la clave privada")?
                .parse()?,
        },
    };
    Ok((MasterPasswordUnlockData::try_from(&desbloqueo)?, estado))
}

/// El servidor escribe quien es el usuario dentro de la ficha.
fn usuario_de(ficha: &str) -> Result<(UserId, String)> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let cuerpo = ficha.split('.').nth(1).context("ficha no valida")?;
    let datos: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(cuerpo)?)?;
    let id: uuid::Uuid = datos["sub"]
        .as_str()
        .context("ficha sin usuario")?
        .parse()?;
    let correo = datos["email"].as_str().context("ficha sin correo")?;
    Ok((UserId::new(id), correo.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconoce_cada_codigo() {
        let dos = |p: &[&str]| {
            let p: serde_json::Map<_, _> =
                p.iter().map(|n| ((*n).to_owned(), Value::Null)).collect();
            json!({"error": "invalid_grant", "TwoFactorProviders2": p})
        };
        let pide = |r: &Value| codigos_pedidos(r).unwrap();
        assert_eq!(
            pide(&dos(&["0"])),
            Some(vec![Metodo::App, Metodo::Recuperacion])
        );
        assert_eq!(
            pide(&dos(&["1", "7", "3", "0"])),
            Some(vec![
                Metodo::App,
                Metodo::YubiKey,
                Metodo::Llave,
                Metodo::Correo,
                Metodo::Recuperacion
            ])
        );
        assert_eq!(
            pide(&dos(&["2", "6"])),
            Some(vec![Metodo::DuoEmpresa, Metodo::Duo, Metodo::Recuperacion])
        );
        let equipo = |m: &str| json!({"error": "device_error", "ErrorModel": {"Message": m}});
        for m in ["new device verification required", "invalid new device otp"] {
            assert_eq!(pide(&equipo(m)), Some(vec![Metodo::DispositivoNuevo]));
        }
        assert_eq!(pide(&equipo("no device information provided")), None);
    }

    #[test]
    fn ida_y_vuelta_a_duo() {
        let suya = "https://api-x1.duosecurity.com/oauth/v1/authorize?client_id=a&request=b+c%20d";
        let pagina = Url::parse(&pagina_de_duo("https://vault.example", suya).unwrap()).unwrap();
        assert_eq!(pagina.path(), "/duo-redirect-connector.html");
        let dato = pagina.query_pairs().next().unwrap();
        assert_eq!(dato, ("duoFramelessUrl".into(), suya.into()));
        let c = codigo_de_duo("bitwarden://duo-callback?code=a%2Fb&state=c+d").unwrap();
        assert_eq!(c, "a/b|c d");
        for malo in [
            "bitwarden://sso-callback?code=a&state=b",
            "bitwarden://duo-callback?code=a",
            "bitwarden://duo-callback?code=&state=b",
            "https://duo-callback?code=a&state=b",
            "",
        ] {
            assert_eq!(codigo_de_duo(malo), None, "{malo}");
        }
    }

    #[test]
    fn una_clave_mala_no_pide_codigo() {
        let r = json!({"error": "invalid_grant", "errorModel": {"message": "Clave incorrecta"}});
        assert_eq!(codigos_pedidos(&r).unwrap(), None);
        assert_eq!(motivo(&r), "Clave incorrecta");
    }

    fn numeros(k: Kdf) -> Vec<u32> {
        match k {
            Kdf::PBKDF2 { iterations } => vec![iterations.get()],
            Kdf::Argon2id {
                iterations,
                memory,
                parallelism,
            } => {
                vec![iterations.get(), memory.get(), parallelism.get()]
            }
        }
    }

    #[test]
    fn entiende_los_dos_formatos_de_kdf() {
        let sueltos = |k, i, m: Value, p: Value| json!({"kdf": k, "kdfIterations": i, "kdfMemory": m, "kdfParallelism": p});
        let r = sueltos(0, 600_000, Value::Null, Value::Null);
        assert_eq!(numeros(leer_kdf(&r).unwrap()), [600_000]);
        let r = sueltos(1, 6, json!(32), json!(4));
        assert_eq!(numeros(leer_kdf(&r).unwrap()), [6, 32, 4]);
        let r = json!({"kdf": 0, "kdfIterations": 5000, "kdfSettings":
            {"kdfType": 1, "iterations": 6, "memory": 32, "parallelism": 4}});
        assert_eq!(numeros(leer_kdf(&r).unwrap()), [6, 32, 4]);
        for malo in [
            json!({}),
            sueltos(9, 1, Value::Null, Value::Null),
            sueltos(0, 0, Value::Null, Value::Null),
        ] {
            assert!(leer_kdf(&malo).is_err());
        }
    }

    /// Valores calculados con Python y OpenSSL, sin usar el SDK.
    #[test]
    fn el_resumen_coincide_con_otras_herramientas() {
        let casos = [
            (
                json!({"kdf": 0, "kdfIterations": 600_000}),
                "clave-inventada-ñ€",
                "Hhs/xOPls5Tb46Ie12QDmNviXdLlbpRGeJfMGBYDgtg=",
            ),
            (
                json!({"kdf": 1, "kdfIterations": 6, "kdfMemory": 32, "kdfParallelism": 4}),
                "clave-inventada",
                "C6PKEIAFg2/JHmoPovcfQ670FXkY/fwKiMSmaynb+kw=",
            ),
        ];
        for (kdf, clave, esperado) in casos {
            let kdf = leer_kdf(&kdf).unwrap();
            let d = MasterPasswordAuthenticationData::derive(clave, &kdf, "prueba@example.test")
                .unwrap();
            assert_eq!(d.master_password_authentication_hash.to_string(), esperado);
        }
    }

    #[test]
    fn un_kdf_debil_se_rechaza() {
        let debil = leer_kdf(&json!({"kdf": 0, "kdfIterations": 1000})).unwrap();
        assert!(
            MasterPasswordAuthenticationData::derive("inventada", &debil, "a@example.test")
                .is_err()
        );
    }
}
