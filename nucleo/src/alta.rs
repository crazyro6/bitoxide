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

/// Una organizacion inventada con dos colecciones.
pub struct OrganizacionInventada {
    pub id: bitwarden_core::OrganizationId,
    pub colecciones: Vec<bitwarden_collections::collection::CollectionId>,
    clave: bitwarden_crypto::SymmetricCryptoKey,
}

/// Permisos sobre una coleccion.
#[derive(Clone, Copy, Default)]
pub struct Permisos {
    pub solo_lectura: bool,
    pub sin_claves: bool,
    pub gestiona: bool,
}

async fn directo(
    s: &crate::Sesion,
    metodo: http::Method,
    ruta: &str,
    cuerpo: serde_json::Value,
) -> serde_json::Value {
    let r = reqwest::Client::new()
        .request(metodo, format!("{}{ruta}", s.servidor().await.api))
        .bearer_auth(s.fichas.dar(None).await.unwrap().as_str())
        .json(&cuerpo)
        .send()
        .await
        .unwrap();
    let (estado, texto) = (r.status(), r.text().await.unwrap());
    assert!(estado.is_success(), "{ruta} {estado} {texto}");
    serde_json::from_str(&texto).unwrap_or_default()
}

/// La clave de la organizacion, cifrada para un miembro.
async fn clave_para(
    s: &crate::Sesion,
    usuario: &str,
    clave: &bitwarden_crypto::SymmetricCryptoKey,
) -> String {
    use bitwarden_crypto::{PublicKey, UnsignedSharedKey};
    use bitwarden_encoding::B64;
    let r = directo(
        s,
        http::Method::GET,
        &format!("/users/{usuario}/public-key"),
        json!({}),
    )
    .await;
    let publica: B64 = r["publicKey"].as_str().unwrap().parse().unwrap();
    let publica = PublicKey::from_encoded(publica.as_bytes()).unwrap();
    #[expect(deprecated)]
    let k = UnsignedSharedKey::encapsulate_key_unsigned(clave, &publica).unwrap();
    k.to_string()
}

fn cifrar(s: &crate::Sesion, clave: &bitwarden_crypto::SymmetricCryptoKey, texto: &str) -> String {
    use bitwarden_crypto::PrimitiveEncryptable;
    let mut ctx = s.pm.0.internal.get_key_store().context_mut();
    let k = ctx.add_local_symmetric_key(clave.clone());
    texto.encrypt(&mut ctx, k).unwrap().to_string()
}

pub async fn organizacion(s: &crate::Sesion, nombre: &str) -> OrganizacionInventada {
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};
    let clave = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let yo = s.usuario().to_string();
    let cuerpo = json!({
        "name": nombre, "billingEmail": s.correo().await, "planType": 0,
        "key": clave_para(s, &yo, &clave).await, "collectionName": cifrar(s, &clave, "Principal"),
    });
    let r = directo(s, http::Method::POST, "/organizations", cuerpo).await;
    let id = r["id"].as_str().unwrap().to_owned();
    let ruta = format!("/organizations/{id}/collections");
    let miembros = directo(
        s,
        http::Method::GET,
        &format!("/organizations/{id}/users"),
        json!({}),
    )
    .await;
    let mio = &miembros["data"][0]["id"];
    let otra = json!({
        "name": cifrar(s, &clave, "Equipo/Servidores"), "groups": [],
        "users": [{ "id": mio, "readOnly": false, "hidePasswords": false, "manage": true }],
    });
    directo(s, http::Method::POST, &ruta, otra).await;
    let r = directo(s, http::Method::GET, &ruta, json!({})).await;
    let mut colecciones: Vec<(bool, uuid::Uuid)> = r["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap().parse().unwrap())
        .map(|c| (false, c))
        .collect();
    // El servidor las da en cualquier orden: primero la que se crea con la organizacion.
    s.sincronizar(true).await.unwrap();
    for c in s.colecciones().await.unwrap() {
        for x in &mut colecciones {
            x.0 |= c.vista.id == Some(bitwarden_collections::collection::CollectionId::new(x.1))
                && c.vista.name != "Principal";
        }
    }
    colecciones.sort();
    OrganizacionInventada {
        id: bitwarden_core::OrganizationId::new(id.parse().unwrap()),
        colecciones: colecciones
            .into_iter()
            .map(|c| bitwarden_collections::collection::CollectionId::new(c.1))
            .collect(),
        clave,
    }
}

impl OrganizacionInventada {
    /// Invita, acepta y confirma a otra cuenta, con permisos para cada coleccion.
    pub async fn anadir(
        &self,
        dueno: &crate::Sesion,
        miembro: &crate::Sesion,
        permisos: &[(usize, Permisos)],
    ) {
        let colecciones: Vec<_> = permisos
            .iter()
            .map(|(n, p)| {
                json!({
                    "id": self.colecciones[*n], "readOnly": p.solo_lectura,
                    "hidePasswords": p.sin_claves, "manage": p.gestiona,
                })
            })
            .collect();
        let raiz = format!("/organizations/{}/users", self.id);
        let correo = miembro.correo().await;
        let cuerpo = json!({
            "emails": [correo], "type": 2, "collections": colecciones, "groups": [],
            "accessSecretsManager": false, "permissions": {},
        });
        directo(dueno, http::Method::POST, &format!("{raiz}/invite"), cuerpo).await;
        let r = directo(dueno, http::Method::GET, &raiz, json!({})).await;
        let quien = r["data"].as_array().unwrap().iter();
        let quien = quien
            .clone()
            .find(|m| m["email"] == correo.as_str())
            .unwrap();
        let clave = clave_para(dueno, &miembro.usuario().to_string(), &self.clave).await;
        let ruta = format!("{raiz}/{}/confirm", quien["id"].as_str().unwrap());
        directo(dueno, http::Method::POST, &ruta, json!({ "key": clave })).await;
    }

    pub async fn norma(&self, dueno: &crate::Sesion, tipo: u8, datos: serde_json::Value) {
        let norma = json!({ "enabled": true, "type": tipo, "data": datos });
        let cuerpo = json!({ "policy": norma, "metadata": null });
        let ruta = format!("/organizations/{}/policies/{tipo}", self.id);
        directo(dueno, http::Method::PUT, &ruta, cuerpo).await;
    }
}

/// Hace lo que haria la persona en el navegador para entrar con la empresa inventada de
/// `identidad.py`: `direccion` es la pagina que abre el programa.
pub async fn identificarse(direccion: &str, correo: &str) {
    let (web, datos) = direccion.split_once("/#/sso?").unwrap();
    let url = reqwest::Url::parse(&format!("http://x/?{datos}")).unwrap();
    let d: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut sitio = reqwest::Url::parse(&format!("{web}/identity/connect/authorize")).unwrap();
    sitio
        .query_pairs_mut()
        .append_pair("client_id", &d["clientId"])
        .append_pair("redirect_uri", &d["redirectUri"])
        .append_pair("response_type", "code")
        .append_pair("scope", "api offline_access")
        .append_pair("state", &format!("{}_identifier=empresa", d["state"]))
        .append_pair("code_challenge", &d["codeChallenge"])
        .append_pair("code_challenge_method", "S256");
    let mut galleta = String::new();
    loop {
        if sitio.path() == "/entrar" {
            sitio.query_pairs_mut().append_pair("correo", correo);
        }
        let r = http.get(sitio.clone()).header("cookie", &galleta).send();
        let r = r.await.unwrap();
        if let Some(g) = r.headers().get("set-cookie") {
            let g = g.to_str().unwrap();
            if !g.contains("Max-Age=0") {
                galleta = g.split(';').next().unwrap().to_owned();
            }
        }
        let Some(otro) = r.headers().get("location") else {
            let estado = r.status();
            let texto = r.text().await.unwrap();
            let bien = estado.is_success() && texto.contains("volver al programa");
            assert!(bien, "{estado} {texto}");
            return;
        };
        sitio = sitio.join(otro.to_str().unwrap()).unwrap();
    }
}
