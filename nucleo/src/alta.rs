//! Cuentas inventadas en un servidor de pruebas de este equipo. Solo para las pruebas.

use std::num::NonZeroU32;

use bitwarden_crypto::Kdf;
use serde_json::json;

/// Crea una cuenta y devuelve su correo y su contrasena.
#[cfg(feature = "pruebas")]
pub async fn cuenta_inventada(raiz: &str) -> (String, String) {
    let al_azar = || uuid::Uuid::new_v4().simple().to_string();
    let correo = format!("prueba-{}@example.test", al_azar());
    let clave = format!("ñ€ {}", al_azar());
    // El SDK prepara el cifrado de las conexiones, y tiene que hacerlo antes que nadie.
    let _primero = bitwarden_core::Client::new(None);
    let permiso = permiso(raiz, &correo).await;
    registrar(raiz, &correo, &clave, &permiso).await;
    (correo, clave)
}

pub(crate) async fn permiso(raiz: &str, correo: &str) -> String {
    let http = reqwest::Client::new();
    http.post(format!(
        "{raiz}/identity/accounts/register/send-verification-email"
    ))
    .header("accept", "application/json")
    .json(&json!({ "email": correo, "name": "Prueba", "receiveMarketingEmails": false }))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json()
    .await
    .unwrap()
}

/// Con el cifrado de siempre (PBKDF2).
pub(crate) async fn registrar(raiz: &str, correo: &str, clave: &str, permiso: &str) {
    let sdk = bitwarden_core::Client::new(None);
    let http = reqwest::Client::new();
    let kdf = Kdf::PBKDF2 {
        iterations: NonZeroU32::new(600_000).unwrap(),
    };
    let k = sdk
        .auth()
        .make_register_keys(correo.to_owned(), clave.to_owned(), kdf)
        .unwrap();
    http.post(format!("{raiz}/identity/accounts/register/finish"))
        .json(&json!({
            "email": correo, "emailVerificationToken": permiso,
            "masterPasswordHash": k.master_password_hash.to_string(),
            "userSymmetricKey": k.encrypted_user_key.to_string(), "kdf": 0, "kdfIterations": 600_000,
            "userAsymmetricKeys": { "publicKey": k.keys.public.to_string(), "encryptedPrivateKey": k.keys.private.to_string() }
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
}

/// Cierra la sesion de la cuenta en todos los equipos, como se hace desde la web.
#[cfg(feature = "pruebas")]
pub async fn echar_a_todos(s: &crate::Sesion, clave: &str) {
    let r = reqwest::Client::new()
        .post(format!(
            "{}/accounts/security-stamp",
            s.servidor().await.api
        ))
        .bearer_auth(s.fichas.dar(None).await.unwrap().as_str())
        .json(&json!({ "masterPasswordHash": resumen(s, clave).await }))
        .send();
    r.await.unwrap().error_for_status().unwrap();
}

#[cfg(feature = "pruebas")]
async fn resumen(s: &crate::Sesion, clave: &str) -> String {
    use bitwarden_core::key_management::MasterPasswordAuthenticationData;
    let correo = s.correo().await;
    let kdf = s.pm.0.auth().prelogin(correo.clone()).await.unwrap();
    MasterPasswordAuthenticationData::derive(clave, &kdf, &correo)
        .unwrap()
        .master_password_authentication_hash
        .to_string()
}

/// Lo que hace falta para probar las otras formas de entrar.
#[cfg(feature = "pruebas")]
pub struct Accesos {
    pub id: String,
    pub secreto: String,
    /// Clave de la app de codigos.
    pub semilla: String,
}

/// Pide la clave API de la cuenta y le activa el segundo paso con app.
#[cfg(feature = "pruebas")]
pub async fn preparar_accesos(s: &crate::Sesion, clave: &str) -> Accesos {
    let resumen = resumen(s, clave).await;
    let api = s.servidor().await.api;
    let ficha = s.fichas.dar(None).await.unwrap();
    let http = reqwest::Client::new();
    let pedir = async |ruta: &str, cuerpo: serde_json::Value| -> serde_json::Value {
        let r = http
            .post(format!("{api}{ruta}"))
            .bearer_auth(ficha.as_str());
        let r = r.json(&cuerpo).send().await.unwrap();
        r.error_for_status().unwrap().json().await.unwrap()
    };
    let con_clave = json!({ "masterPasswordHash": resumen });
    let r = pedir("/accounts/api-key", con_clave.clone()).await;
    let secreto = r["apiKey"].as_str().unwrap().to_owned();
    let d = pedir("/two-factor/get-authenticator", con_clave).await;
    let semilla = d["authenticator"]["key"].as_str().unwrap().to_owned();
    let codigo = crate::codigo(&semilla).unwrap().codigo;
    let permiso = &d["userVerificationToken"];
    let cuerpo = json!({ "key": semilla, "token": codigo, "userVerificationToken": permiso });
    pedir("/two-factor/authenticator", cuerpo).await;
    Accesos {
        id: format!("user.{}", s.usuario()),
        secreto,
        semilla,
    }
}
