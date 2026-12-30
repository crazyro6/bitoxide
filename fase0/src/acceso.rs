//! Login propio. El del SDK no admite 2FA ni la verificacion de dispositivo nuevo.
//! La criptografia sigue siendo la del SDK: aqui solo se envia la peticion.

use std::num::NonZeroU32;

use anyhow::{Context, Result, bail};
use bitwarden_api_api::models::{MasterPasswordUnlockResponseModel, PrivateKeysResponseModel};
use bitwarden_core::{
    Client,
    auth::login::TwoFactorEmailRequest,
    key_management::{
        MasterPasswordAuthenticationData, MasterPasswordUnlockData,
        account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use bitwarden_crypto::Kdf;
use serde_json::{Value, json};

/// Codigo que el servidor necesita para dejarnos entrar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codigo {
    AppDosPasos,
    CorreoDosPasos,
    DispositivoNuevo,
}

pub struct Acceso {
    pub ficha: String,
    pub desbloqueo: MasterPasswordUnlockData,
    pub estado: WrappedAccountCryptographicState,
}

/// Busca una clave sin distinguir mayusculas: los servidores no usan todos la misma forma.
fn campo<'a>(v: &'a Value, nombre: &str) -> Option<&'a Value> {
    v.as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(nombre))
        .map(|(_, v)| v)
        .filter(|v| !v.is_null())
}

/// Decide que codigo pide el servidor, o `None` si el fallo es otro.
fn codigo_pedido(r: &Value) -> Result<Option<Codigo>> {
    if let Some(p) = campo(r, "TwoFactorProviders2").and_then(Value::as_object) {
        return if p.contains_key("0") {
            Ok(Some(Codigo::AppDosPasos))
        } else if p.contains_key("1") {
            Ok(Some(Codigo::CorreoDosPasos))
        } else {
            bail!("la cuenta usa un metodo de 2FA que el prototipo aun no admite")
        };
    }
    // El servidor usa `device_error` para varios fallos: solo dos se arreglan con un codigo.
    let pide = matches!(
        motivo(r).to_lowercase().as_str(),
        "new device verification required" | "invalid new device otp"
    );
    Ok(
        (pide && campo(r, "error").and_then(Value::as_str) == Some("device_error"))
            .then_some(Codigo::DispositivoNuevo),
    )
}

fn motivo(r: &Value) -> String {
    campo(r, "ErrorModel")
        .and_then(|m| campo(m, "Message"))
        .or_else(|| campo(r, "error_description"))
        .or_else(|| campo(r, "error"))
        .and_then(Value::as_str)
        .unwrap_or("sin explicacion del servidor")
        .to_owned()
}

/// Pregunta al servidor como se deriva la clave de esta cuenta y con que sal.
///
/// El ultimo dato avisa de una respuesta sin `kdfSettings`. bitwarden.com la da a los programas que
/// toma por bots, siempre con los mismos ajustes, sean o no los de la cuenta.
async fn pedir_kdf(cliente: &Client, correo: &str) -> Result<(Kdf, String, bool)> {
    let conf = cliente.internal.get_api_configurations();
    let r = conf
        .identity_config
        .client
        .post(format!(
            "{}/accounts/prelogin/password",
            conf.identity_config.base_path
        ))
        .json(&json!({ "email": correo }))
        .send()
        .await?;
    let estado_http = r.status();
    let texto = r.text().await?;
    if !estado_http.is_success() {
        bail!("el servidor no acepta el primer paso del login ({estado_http})");
    }
    let r: Value = serde_json::from_str(&texto).context("respuesta inesperada del servidor")?;
    // Sin sal propia, Bitwarden usa el correo.
    let sal = campo(&r, "salt")
        .and_then(Value::as_str)
        .map_or_else(|| correo.trim().to_lowercase(), str::to_owned);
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

pub async fn entrar(
    cliente: &Client,
    dispositivo: &str,
    correo: &str,
    clave: &str,
    pedir: &mut dyn FnMut(Codigo) -> Result<String>,
) -> Result<Acceso> {
    let (kdf, sal, generica) = pedir_kdf(cliente, correo).await?;
    // El SDK rechaza los ajustes demasiado debiles antes de calcular nada.
    let resumen = MasterPasswordAuthenticationData::derive(clave, &kdf, &sal)?
        .master_password_authentication_hash
        .to_string();
    let conf = cliente.internal.get_api_configurations();
    let base = [
        ("grant_type", "password"),
        ("scope", "api offline_access"),
        ("client_id", "desktop"),
        ("deviceType", "6"),
        ("deviceIdentifier", dispositivo),
        ("deviceName", "fase0"),
        ("username", correo),
        ("password", &resumen),
    ];

    let mut extra: Vec<(&str, String)> = Vec::new();
    for _ in 0..4 {
        let mut datos: Vec<(&str, &str)> = base.to_vec();
        datos.extend(extra.iter().map(|(k, v)| (*k, v.as_str())));
        let r = conf
            .identity_config
            .client
            .post(format!("{}/connect/token", conf.identity_config.base_path))
            .form(&datos)
            .send()
            .await?;
        let estado_http = r.status();
        let texto = r.text().await?;
        let cuerpo: Value = serde_json::from_str(&texto)
            .with_context(|| format!("respuesta inesperada del servidor ({estado_http})"))?;
        if estado_http.is_success() {
            return leer_acceso(&cuerpo);
        }
        let Some(tipo) = codigo_pedido(&cuerpo)? else {
            if generica {
                bail!(
                    "acceso rechazado: {}. El servidor ha dado una respuesta generica, asi que quiza \
                     nos toma por un bot: entra con la clave API",
                    motivo(&cuerpo)
                );
            }
            bail!("acceso rechazado: {}", motivo(&cuerpo));
        };
        if tipo == Codigo::CorreoDosPasos {
            cliente
                .auth()
                .send_two_factor_email(&TwoFactorEmailRequest {
                    email: correo.into(),
                    password: clave.into(),
                })
                .await?;
        }
        let codigo = pedir(tipo)?.trim().to_owned();
        match tipo {
            Codigo::DispositivoNuevo => {
                extra.retain(|(k, _)| *k != "newDeviceOtp");
                extra.push(("newDeviceOtp", codigo));
            }
            Codigo::AppDosPasos | Codigo::CorreoDosPasos => {
                extra.retain(|(k, _)| !k.starts_with("twoFactor"));
                let metodo = if tipo == Codigo::AppDosPasos {
                    "0"
                } else {
                    "1"
                };
                extra.push(("twoFactorToken", codigo));
                extra.push(("twoFactorProvider", metodo.into()));
                extra.push(("twoFactorRemember", "0".into()));
            }
        }
    }
    bail!("demasiados intentos")
}

/// Clave API personal: la via que Bitwarden ofrece a programas que no son los suyos.
pub struct ClaveApi {
    pub id: String,
    pub secreto: String,
}

/// Entra con la clave API. No pide 2FA y la contrasena maestra no interviene: solo hara falta
/// despues, en este equipo, para descifrar.
pub async fn entrar_con_api(cliente: &Client, dispositivo: &str, api: &ClaveApi) -> Result<Acceso> {
    let conf = cliente.internal.get_api_configurations();
    let r = conf
        .identity_config
        .client
        .post(format!("{}/connect/token", conf.identity_config.base_path))
        .form(&[
            ("grant_type", "client_credentials"),
            ("scope", "api"),
            ("client_id", api.id.trim()),
            ("client_secret", api.secreto.trim()),
            ("deviceType", "6"),
            ("deviceIdentifier", dispositivo),
            ("deviceName", "fase0"),
        ])
        .send()
        .await?;
    let estado_http = r.status();
    let texto = r.text().await?;
    let cuerpo: Value = serde_json::from_str(&texto)
        .with_context(|| format!("respuesta inesperada del servidor ({estado_http})"))?;
    if !estado_http.is_success() {
        bail!("clave API rechazada: {}", motivo(&cuerpo));
    }
    leer_acceso(&cuerpo)
}

fn leer_acceso(r: &Value) -> Result<Acceso> {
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
    Ok(Acceso {
        ficha: campo(r, "access_token")
            .and_then(Value::as_str)
            .context("falta la ficha")?
            .into(),
        desbloqueo: MasterPasswordUnlockData::try_from(&desbloqueo)?,
        estado,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reconoce_cada_codigo() {
        let dos = |p: &str| json!({"error": "invalid_grant", "TwoFactorProviders2": {p: null}});
        assert_eq!(codigo_pedido(&dos("0")).unwrap(), Some(Codigo::AppDosPasos));
        assert_eq!(
            codigo_pedido(&dos("1")).unwrap(),
            Some(Codigo::CorreoDosPasos)
        );
        assert!(codigo_pedido(&dos("7")).is_err());
        let equipo = |m: &str| json!({"error": "device_error", "ErrorModel": {"Message": m}});
        for m in ["new device verification required", "invalid new device otp"] {
            assert_eq!(
                codigo_pedido(&equipo(m)).unwrap(),
                Some(Codigo::DispositivoNuevo)
            );
        }
        assert_eq!(
            codigo_pedido(&equipo("no device information provided")).unwrap(),
            None
        );
    }

    #[test]
    fn una_clave_mala_no_pide_codigo() {
        let r = json!({"error": "invalid_grant", "errorModel": {"message": "Clave incorrecta"}});
        assert_eq!(codigo_pedido(&r).unwrap(), None);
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

    /// Usa internet: `cargo test -- --ignored`. Clave inventada.
    #[tokio::test]
    #[ignore = "usa bitwarden.com"]
    async fn bitwarden_com_rechaza_una_clave_api_inventada() {
        let api = ClaveApi {
            id: format!("user.{}", uuid::Uuid::new_v4()),
            secreto: "inventada".into(),
        };
        let equipo = uuid::Uuid::new_v4().to_string();
        let servidor = crate::sesion::Servidor::bitwarden_com();
        let fallo = crate::sesion::Sesion::entrar_con_api(&servidor, &equipo, &api, "inventada")
            .await
            .err()
            .expect("una clave inventada no puede entrar");
        assert_eq!(fallo.to_string(), "clave API rechazada: invalid_client");
    }
}
