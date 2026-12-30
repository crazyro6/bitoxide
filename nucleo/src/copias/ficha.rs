//! Una entrada tal como la escribe y la lee la app oficial en sus archivos JSON.

use bitwarden_vault::{
    Cipher, CipherRepromptType, CipherType, CipherView, Fido2CredentialView, FieldView,
    LoginUriView, LoginView, PasswordHistoryView, SecureNoteType, SecureNoteView, SshKeyView,
};
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use super::Motivo;

const TARJETA: &[&str] = &[
    "cardholderName",
    "brand",
    "number",
    "expMonth",
    "expYear",
    "code",
];
const IDENTIDAD: &[&str] = &[
    "title",
    "firstName",
    "middleName",
    "lastName",
    "address1",
    "address2",
    "address3",
    "city",
    "state",
    "postalCode",
    "country",
    "company",
    "email",
    "phone",
    "ssn",
    "username",
    "passportNumber",
    "licenseNumber",
];
const BANCO: &[&str] = &[
    "bankName",
    "nameOnAccount",
    "accountType",
    "accountNumber",
    "routingNumber",
    "branchNumber",
    "pin",
    "swiftCode",
    "iban",
    "bankContactPhone",
];
const CARNET: &[&str] = &[
    "firstName",
    "middleName",
    "lastName",
    "dateOfBirth",
    "licenseNumber",
    "issuingCountry",
    "issuingState",
    "issueDate",
    "expirationDate",
    "issuingAuthority",
    "licenseClass",
];
const PASAPORTE: &[&str] = &[
    "surname",
    "givenName",
    "dateOfBirth",
    "sex",
    "birthPlace",
    "nationality",
    "issuingCountry",
    "passportNumber",
    "passportType",
    "nationalIdentificationNumber",
    "issuingAuthority",
    "issueDate",
    "expirationDate",
];
const FECHAS: &[&str] = &["dateOfBirth", "issueDate", "expirationDate"];
/// Lo que la app oficial guarda del historial de contrasenas al importar.
const ANTIGUAS: usize = 5;

/// `null` en vez de texto vacio, que es lo que pone la app oficial si no hay dato.
fn completa<T: Serialize>(v: Option<&T>, claves: &[&str]) -> Value {
    let Some(mut m) = v.and_then(|v| serde_json::to_value(v).ok()) else {
        return Value::Null;
    };
    if let Some(m) = m.as_object_mut() {
        for c in claves {
            m.entry(*c).or_insert(Value::Null);
        }
    }
    m
}

fn fecha(f: DateTime<Utc>) -> String {
    f.to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub(super) fn a_json(v: &CipherView) -> Value {
    let mut m = json!({
        "id": v.id,
        "organizationId": null,
        "folderId": v.folder_id,
        "collectionIds": null,
        "type": v.r#type,
        "reprompt": v.reprompt,
        "name": v.name,
        "notes": v.notes,
        "favorite": v.favorite,
        "fields": v.fields.iter().flatten().map(|f| json!({
            "name": f.name, "value": f.value, "type": f.r#type, "linkedId": f.linked_id,
        })).collect::<Vec<_>>(),
        "passwordHistory": v.password_history.as_ref().map(|h| h.iter().map(|p| json!({
            "password": p.password, "lastUsedDate": fecha(p.last_used_date),
        })).collect::<Vec<_>>()),
        "creationDate": fecha(v.creation_date),
        "revisionDate": fecha(v.revision_date),
        "deletedDate": v.deleted_date.map(fecha),
        "archivedDate": v.archived_date.map(fecha),
    });
    let (clave, parte) = match v.r#type {
        CipherType::Login => ("login", login_a_json(v.login.as_ref())),
        CipherType::SecureNote => ("secureNote", json!({ "type": 0 })),
        CipherType::Card => ("card", completa(v.card.as_ref(), TARJETA)),
        CipherType::Identity => ("identity", completa(v.identity.as_ref(), IDENTIDAD)),
        CipherType::SshKey => (
            "sshKey",
            v.ssh_key.as_ref().map_or(Value::Null, |k| {
                json!({
                    "privateKey": k.private_key,
                    "publicKey": k.public_key,
                    "keyFingerprint": k.fingerprint,
                })
            }),
        ),
        CipherType::BankAccount => ("bankAccount", completa(v.bank_account.as_ref(), BANCO)),
        CipherType::DriversLicense => (
            "driversLicense",
            completa(v.drivers_license.as_ref(), CARNET),
        ),
        CipherType::Passport => ("passport", completa(v.passport.as_ref(), PASAPORTE)),
    };
    m[clave] = parte;
    m
}

fn login_a_json(l: Option<&LoginView>) -> Value {
    let Some(l) = l else { return Value::Null };
    json!({
        "uris": l.uris.iter().flatten().map(|u| json!({
            "match": u.r#match, "uri": u.uri,
        })).collect::<Vec<_>>(),
        "username": l.username,
        "password": l.password,
        "totp": l.totp,
        "httpAuthenticationEnabled": l.http_authentication_enabled,
        "fido2Credentials": l.fido2_credentials.iter().flatten().map(|c| json!({
            "credentialId": c.credential_id,
            "keyType": c.key_type,
            "keyAlgorithm": c.key_algorithm,
            "keyCurve": c.key_curve,
            "keyValue": c.key_value,
            "rpId": c.rp_id,
            "userHandle": c.user_handle,
            "userName": c.user_name,
            "counter": c.counter,
            "rpName": c.rp_name,
            "userDisplayName": c.user_display_name,
            "discoverable": c.discoverable,
            "creationDate": fecha(c.creation_date),
        })).collect::<Vec<_>>(),
    })
}

/// Una entrada nueva, sin nada.
pub(super) fn vacia(tipo: CipherType, nombre: Option<String>) -> CipherView {
    let ahora = Utc::now();
    CipherView {
        id: None,
        organization_id: None,
        folder_id: None,
        collection_ids: vec![],
        key: None,
        name: nombre
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| "--".into()),
        notes: None,
        r#type: tipo,
        login: (tipo == CipherType::Login).then_some(LoginView {
            username: None,
            password: None,
            password_revision_date: None,
            uris: None,
            totp: None,
            autofill_on_page_load: None,
            http_authentication_enabled: None,
            fido2_credentials: None,
        }),
        identity: None,
        card: None,
        secure_note: (tipo == CipherType::SecureNote).then_some(SecureNoteView {
            r#type: SecureNoteType::Generic,
        }),
        ssh_key: None,
        bank_account: None,
        drivers_license: None,
        passport: None,
        favorite: false,
        reprompt: CipherRepromptType::None,
        organization_use_totp: false,
        edit: true,
        permissions: None,
        view_password: true,
        local_data: None,
        attachments: None,
        attachment_decryption_failures: None,
        fields: None,
        password_history: None,
        creation_date: ahora,
        deleted_date: None,
        revision_date: ahora,
        archived_date: None,
        partial: false,
    }
}

type Leido<T> = Result<T, Motivo>;

/// Texto, tambien si otro programa lo ha escrito como numero.
fn texto(v: &Value, clave: &str) -> Leido<Option<String>> {
    match &v[clave] {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        n @ (Value::Number(_) | Value::Bool(_)) => Ok(Some(n.to_string())),
        _ => Err(Motivo::Dato(clave.to_owned())),
    }
}

fn obligado(v: &Value, clave: &str) -> Leido<String> {
    texto(v, clave)?.ok_or_else(|| Motivo::Dato(clave.to_owned()))
}

fn cuando(v: &Value, clave: &str) -> Leido<Option<DateTime<Utc>>> {
    texto(v, clave)?
        .filter(|t| !t.is_empty())
        .map(|t| t.parse().map_err(|_| Motivo::Dato(clave.to_owned())))
        .transpose()
}

fn valor<T: DeserializeOwned>(v: &Value, clave: &str) -> Leido<T> {
    serde_json::from_value(v[clave].clone()).map_err(|_| Motivo::Dato(clave.to_owned()))
}

fn lista<T>(v: &Value, clave: &str, leer: impl Fn(&Value) -> Leido<T>) -> Leido<Option<Vec<T>>> {
    match &v[clave] {
        Value::Null => Ok(None),
        Value::Array(a) => a.iter().map(leer).collect::<Leido<_>>().map(Some),
        _ => Err(Motivo::Dato(clave.to_owned())),
    }
}

pub(super) fn tipo(v: &Value) -> Leido<CipherType> {
    valor(v, "type").map_err(|_| Motivo::Tipo)
}

/// Lee una entrada sin cifrar.
pub(super) fn de_json(v: &Value) -> Leido<CipherView> {
    let tipo = tipo(v)?;
    let mut e = vacia(tipo, texto(v, "name")?);
    e.notes = texto(v, "notes")?;
    e.favorite = v["favorite"].as_bool().unwrap_or(false);
    if v["reprompt"].as_u64().is_some_and(|r| r != 0) {
        e.reprompt = CipherRepromptType::Password;
    }
    e.archived_date = cuando(v, "archivedDate")?;
    e.creation_date = cuando(v, "creationDate")?.unwrap_or(e.creation_date);
    e.fields = lista(v, "fields", |f| {
        Ok(FieldView {
            name: texto(f, "name")?,
            value: texto(f, "value")?,
            r#type: match &f["type"] {
                Value::Null => bitwarden_vault::FieldType::Text,
                _ => valor(f, "type")?,
            },
            linked_id: valor(f, "linkedId")?,
        })
    })?;
    e.password_history = lista(v, "passwordHistory", |p| {
        Ok(PasswordHistoryView {
            password: texto(p, "password")?.unwrap_or_default(),
            last_used_date: cuando(p, "lastUsedDate")?.unwrap_or(e.creation_date),
        })
    })?;
    match tipo {
        CipherType::Login => {
            if v["login"].is_object() {
                e.login = Some(login(&v["login"])?);
            }
        }
        CipherType::SecureNote => {}
        CipherType::Card => e.card = Some(parte(v, "card", TARJETA, &mut e.fields)?),
        CipherType::Identity => {
            e.identity = Some(parte(v, "identity", IDENTIDAD, &mut e.fields)?);
        }
        CipherType::SshKey => {
            let k = &v["sshKey"];
            e.ssh_key = Some(SshKeyView {
                private_key: obligado(k, "privateKey")?,
                public_key: texto(k, "publicKey")?.unwrap_or_default(),
                fingerprint: texto(k, "keyFingerprint")?.unwrap_or_default(),
            });
        }
        CipherType::BankAccount => {
            e.bank_account = Some(parte(v, "bankAccount", BANCO, &mut e.fields)?);
        }
        CipherType::DriversLicense => {
            e.drivers_license = Some(parte(v, "driversLicense", CARNET, &mut e.fields)?);
        }
        CipherType::Passport => e.passport = Some(parte(v, "passport", PASAPORTE, &mut e.fields)?),
    }
    arreglar(e)
}

fn login(l: &Value) -> Leido<LoginView> {
    Ok(LoginView {
        username: texto(l, "username")?,
        password: texto(l, "password")?,
        password_revision_date: None,
        uris: lista(l, "uris", |u| {
            Ok(LoginUriView {
                uri: texto(u, "uri")?,
                r#match: valor(u, "match")?,
                uri_checksum: None,
            })
        })?,
        totp: texto(l, "totp")?,
        autofill_on_page_load: None,
        http_authentication_enabled: valor(l, "httpAuthenticationEnabled")?,
        fido2_credentials: lista(l, "fido2Credentials", |c| {
            Ok(Fido2CredentialView {
                credential_id: obligado(c, "credentialId")?,
                key_type: obligado(c, "keyType")?,
                key_algorithm: obligado(c, "keyAlgorithm")?,
                key_curve: obligado(c, "keyCurve")?,
                key_value: obligado(c, "keyValue")?,
                rp_id: obligado(c, "rpId")?,
                user_handle: texto(c, "userHandle")?,
                user_name: texto(c, "userName")?,
                counter: texto(c, "counter")?.unwrap_or_else(|| "0".into()),
                rp_name: texto(c, "rpName")?,
                user_display_name: texto(c, "userDisplayName")?,
                discoverable: texto(c, "discoverable")?.unwrap_or_else(|| "false".into()),
                creation_date: cuando(c, "creationDate")?.unwrap_or_else(Utc::now),
            })
        })?,
    })
}

/// Los datos propios de un tipo. Una fecha que no se entiende pasa a campo personalizado.
pub(super) fn parte<T: DeserializeOwned>(
    v: &Value,
    clave: &str,
    claves: &[&str],
    campos: &mut Option<Vec<FieldView>>,
) -> Leido<T> {
    let mut m = Map::new();
    for c in claves {
        let Some(t) = texto(&v[clave], c)? else {
            continue;
        };
        if FECHAS.contains(c) && t.parse::<NaiveDate>().is_err() {
            if !t.trim().is_empty() {
                campos.get_or_insert_default().push(campo(c, t));
            }
            continue;
        }
        m.insert((*c).to_owned(), t.into());
    }
    serde_json::from_value(m.into()).map_err(|_| Motivo::Dato(clave.to_owned()))
}

pub(super) fn campo(nombre: &str, valor: String) -> FieldView {
    FieldView {
        name: Some(nombre.to_owned()),
        value: Some(valor),
        r#type: bitwarden_vault::FieldType::Text,
        linked_id: None,
    }
}

/// Lo ultimo antes de dar por buena cualquier entrada importada.
pub(super) fn arreglar(mut e: CipherView) -> Leido<CipherView> {
    e.id = None;
    e.organization_id = None;
    e.folder_id = None;
    e.collection_ids = vec![];
    e.key = None;
    e.deleted_date = None;
    if e.name.trim().is_empty() {
        e.name = "--".into();
    }
    e.notes = e.notes.filter(|n| !n.trim().is_empty());
    if let Some(h) = &mut e.password_history {
        h.truncate(ANTIGUAS);
    }
    if let Some(k) = &mut e.ssh_key {
        match crate::leer_llave_ssh(&k.private_key, None) {
            Ok(leida) => *k = leida,
            // De una clase que el SDK no lee, pero venia entera: se queda como estaba.
            Err(_) if !k.public_key.is_empty() && !k.fingerprint.is_empty() => {}
            Err(_) => return Err(Motivo::LlaveSsh),
        }
    }
    Ok(e)
}

// ---------------------------------------------------------------------------------------------
// Cifrada con la clave de la cuenta

const COMUNES: &[&str] = &[
    "key",
    "name",
    "notes",
    "type",
    "favorite",
    "reprompt",
    "fields",
    "passwordHistory",
    "creationDate",
    "revisionDate",
    "archivedDate",
    "data",
    "secureNote",
    "card",
    "identity",
    "bankAccount",
    "driversLicense",
    "passport",
];
const LOGIN: &[&str] = &[
    "username",
    "password",
    "uris",
    "totp",
    "httpAuthenticationEnabled",
    "fido2Credentials",
];

fn copiar(de: &Value, claves: &[&str]) -> Map<String, Value> {
    let par = |c: &&str| de.get(*c).map(|v| ((*c).to_owned(), v.clone()));
    claves.iter().filter_map(par).collect()
}

/// La entrada como esta guardada, sin descifrar.
pub(super) fn cifrada_a_json(c: &Cipher) -> serde_json::Result<Value> {
    let v = serde_json::to_value(c)?;
    let mut m = copiar(&v, COMUNES);
    if v["login"].is_object() {
        m.insert("login".into(), copiar(&v["login"], LOGIN).into());
    }
    if v["sshKey"].is_object() {
        let k = &v["sshKey"];
        m.insert(
            "sshKey".into(),
            json!({
                "privateKey": k["privateKey"],
                "publicKey": k["publicKey"],
                "keyFingerprint": k["fingerprint"],
            }),
        );
    }
    for (clave, valor) in [("id", &v["id"]), ("folderId", &v["folderId"])] {
        m.insert(clave.into(), valor.clone());
    }
    for clave in ["organizationId", "collectionIds", "deletedDate"] {
        m.insert(clave.into(), Value::Null);
    }
    Ok(m.into())
}

pub(super) fn cifrada_de_json(v: &Value) -> Leido<Cipher> {
    tipo(v)?;
    let mut m = copiar(v, COMUNES);
    if v["login"].is_object() {
        m.insert("login".into(), copiar(&v["login"], LOGIN).into());
    }
    if v["sshKey"].is_object() {
        let k = &v["sshKey"];
        m.insert(
            "sshKey".into(),
            json!({
                "privateKey": k["privateKey"],
                "publicKey": k["publicKey"],
                "fingerprint": k["keyFingerprint"],
            }),
        );
    }
    let ahora = json!(Utc::now());
    for (clave, por_defecto) in [
        ("collectionIds", json!([])),
        ("favorite", json!(false)),
        ("reprompt", json!(0)),
        ("organizationUseTotp", json!(false)),
        ("edit", json!(true)),
        ("viewPassword", json!(true)),
        ("creationDate", ahora.clone()),
        ("revisionDate", ahora),
    ] {
        if m.get(clave).is_none_or(Value::is_null) {
            m.insert(clave.into(), por_defecto);
        }
    }
    serde_json::from_value(m.into()).map_err(|_| Motivo::Ilegible)
}
