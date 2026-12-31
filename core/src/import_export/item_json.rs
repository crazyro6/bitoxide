//! An item the way the official app writes and reads it in its JSON files.

use bitwarden_vault::{
    Cipher, CipherRepromptType, CipherType, CipherView, Fido2CredentialView, FieldView,
    LoginUriView, LoginView, PasswordHistoryView, SecureNoteType, SecureNoteView, SshKeyView,
};
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use super::Reason;

const CARD: &[&str] = &[
    "cardholderName",
    "brand",
    "number",
    "expMonth",
    "expYear",
    "code",
];
const IDENTITY: &[&str] = &[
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
const BANK: &[&str] = &[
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
const LICENCE: &[&str] = &[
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
const PASSPORT: &[&str] = &[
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
const DATES: &[&str] = &["dateOfBirth", "issueDate", "expirationDate"];
/// What the official app keeps of the password history when importing.
const MAX_OLD_PASSWORDS: usize = 5;

/// `null` instead of empty text, which is what the official app writes when there is no value.
fn complete<T: Serialize>(v: Option<&T>, keys: &[&str]) -> Value {
    let Some(mut m) = v.and_then(|v| serde_json::to_value(v).ok()) else {
        return Value::Null;
    };
    if let Some(m) = m.as_object_mut() {
        for c in keys {
            m.entry(*c).or_insert(Value::Null);
        }
    }
    m
}

fn date(f: DateTime<Utc>) -> String {
    f.to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub(super) fn to_json(v: &CipherView) -> Value {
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
            "password": p.password, "lastUsedDate": date(p.last_used_date),
        })).collect::<Vec<_>>()),
        "creationDate": date(v.creation_date),
        "revisionDate": date(v.revision_date),
        "deletedDate": v.deleted_date.map(date),
        "archivedDate": v.archived_date.map(date),
    });
    let (key, part) = match v.r#type {
        CipherType::Login => ("login", login_to_json(v.login.as_ref())),
        CipherType::SecureNote => ("secureNote", json!({ "type": 0 })),
        CipherType::Card => ("card", complete(v.card.as_ref(), CARD)),
        CipherType::Identity => ("identity", complete(v.identity.as_ref(), IDENTITY)),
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
        CipherType::BankAccount => ("bankAccount", complete(v.bank_account.as_ref(), BANK)),
        CipherType::DriversLicense => (
            "driversLicense",
            complete(v.drivers_license.as_ref(), LICENCE),
        ),
        CipherType::Passport => ("passport", complete(v.passport.as_ref(), PASSPORT)),
    };
    m[key] = part;
    m
}

fn login_to_json(l: Option<&LoginView>) -> Value {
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
            "creationDate": date(c.creation_date),
        })).collect::<Vec<_>>(),
    })
}

/// A new item, with nothing in it.
pub(super) fn empty(item_type: CipherType, name: Option<String>) -> CipherView {
    let now = Utc::now();
    CipherView {
        id: None,
        organization_id: None,
        folder_id: None,
        collection_ids: vec![],
        key: None,
        name: name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| "--".into()),
        notes: None,
        r#type: item_type,
        login: (item_type == CipherType::Login).then_some(LoginView {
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
        secure_note: (item_type == CipherType::SecureNote).then_some(SecureNoteView {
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
        creation_date: now,
        deleted_date: None,
        revision_date: now,
        archived_date: None,
        partial: false,
    }
}

type Read<T> = Result<T, Reason>;

/// Text, also if another program wrote it as a number.
fn text(v: &Value, key: &str) -> Read<Option<String>> {
    match &v[key] {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        n @ (Value::Number(_) | Value::Bool(_)) => Ok(Some(n.to_string())),
        _ => Err(Reason::Detail(key.to_owned())),
    }
}

fn forced(v: &Value, key: &str) -> Read<String> {
    text(v, key)?.ok_or_else(|| Reason::Detail(key.to_owned()))
}

fn date_at(v: &Value, key: &str) -> Read<Option<DateTime<Utc>>> {
    text(v, key)?
        .filter(|t| !t.is_empty())
        .map(|t| t.parse().map_err(|_| Reason::Detail(key.to_owned())))
        .transpose()
}

fn value<T: DeserializeOwned>(v: &Value, key: &str) -> Read<T> {
    serde_json::from_value(v[key].clone()).map_err(|_| Reason::Detail(key.to_owned()))
}

fn list<T>(v: &Value, key: &str, read: impl Fn(&Value) -> Read<T>) -> Read<Option<Vec<T>>> {
    match &v[key] {
        Value::Null => Ok(None),
        Value::Array(a) => a.iter().map(read).collect::<Read<_>>().map(Some),
        _ => Err(Reason::Detail(key.to_owned())),
    }
}

pub(super) fn item_type(v: &Value) -> Read<CipherType> {
    value(v, "type").map_err(|_| Reason::ItemType)
}

/// Reads an unencrypted item.
pub(super) fn from_json(v: &Value) -> Read<CipherView> {
    let item_type = item_type(v)?;
    let mut e = empty(item_type, text(v, "name")?);
    e.notes = text(v, "notes")?;
    e.favorite = v["favorite"].as_bool().unwrap_or(false);
    if v["reprompt"].as_u64().is_some_and(|r| r != 0) {
        e.reprompt = CipherRepromptType::Password;
    }
    e.archived_date = date_at(v, "archivedDate")?;
    e.creation_date = date_at(v, "creationDate")?.unwrap_or(e.creation_date);
    e.fields = list(v, "fields", |f| {
        Ok(FieldView {
            name: text(f, "name")?,
            value: text(f, "value")?,
            r#type: match &f["type"] {
                Value::Null => bitwarden_vault::FieldType::Text,
                _ => value(f, "type")?,
            },
            linked_id: value(f, "linkedId")?,
        })
    })?;
    e.password_history = list(v, "passwordHistory", |p| {
        Ok(PasswordHistoryView {
            password: text(p, "password")?.unwrap_or_default(),
            last_used_date: date_at(p, "lastUsedDate")?.unwrap_or(e.creation_date),
        })
    })?;
    match item_type {
        CipherType::Login => {
            if v["login"].is_object() {
                e.login = Some(login(&v["login"])?);
            }
        }
        CipherType::SecureNote => {}
        CipherType::Card => e.card = Some(part(v, "card", CARD, &mut e.fields)?),
        CipherType::Identity => {
            e.identity = Some(part(v, "identity", IDENTITY, &mut e.fields)?);
        }
        CipherType::SshKey => {
            let k = &v["sshKey"];
            e.ssh_key = Some(SshKeyView {
                private_key: forced(k, "privateKey")?,
                public_key: text(k, "publicKey")?.unwrap_or_default(),
                fingerprint: text(k, "keyFingerprint")?.unwrap_or_default(),
            });
        }
        CipherType::BankAccount => {
            e.bank_account = Some(part(v, "bankAccount", BANK, &mut e.fields)?);
        }
        CipherType::DriversLicense => {
            e.drivers_license = Some(part(v, "driversLicense", LICENCE, &mut e.fields)?);
        }
        CipherType::Passport => e.passport = Some(part(v, "passport", PASSPORT, &mut e.fields)?),
    }
    fix(e)
}

fn login(l: &Value) -> Read<LoginView> {
    Ok(LoginView {
        username: text(l, "username")?,
        password: text(l, "password")?,
        password_revision_date: None,
        uris: list(l, "uris", |u| {
            Ok(LoginUriView {
                uri: text(u, "uri")?,
                r#match: value(u, "match")?,
                uri_checksum: None,
            })
        })?,
        totp: text(l, "totp")?,
        autofill_on_page_load: None,
        http_authentication_enabled: value(l, "httpAuthenticationEnabled")?,
        fido2_credentials: list(l, "fido2Credentials", |c| {
            Ok(Fido2CredentialView {
                credential_id: forced(c, "credentialId")?,
                key_type: forced(c, "keyType")?,
                key_algorithm: forced(c, "keyAlgorithm")?,
                key_curve: forced(c, "keyCurve")?,
                key_value: forced(c, "keyValue")?,
                rp_id: forced(c, "rpId")?,
                user_handle: text(c, "userHandle")?,
                user_name: text(c, "userName")?,
                counter: text(c, "counter")?.unwrap_or_else(|| "0".into()),
                rp_name: text(c, "rpName")?,
                user_display_name: text(c, "userDisplayName")?,
                discoverable: text(c, "discoverable")?.unwrap_or_else(|| "false".into()),
                creation_date: date_at(c, "creationDate")?.unwrap_or_else(Utc::now),
            })
        })?,
    })
}

/// The data specific to a type. A date that is not understood becomes a custom field.
pub(super) fn part<T: DeserializeOwned>(
    v: &Value,
    key: &str,
    keys: &[&str],
    fields: &mut Option<Vec<FieldView>>,
) -> Read<T> {
    let mut m = Map::new();
    for c in keys {
        let Some(t) = text(&v[key], c)? else {
            continue;
        };
        if DATES.contains(c) && t.parse::<NaiveDate>().is_err() {
            if !t.trim().is_empty() {
                fields.get_or_insert_default().push(field(c, t));
            }
            continue;
        }
        m.insert((*c).to_owned(), t.into());
    }
    serde_json::from_value(m.into()).map_err(|_| Reason::Detail(key.to_owned()))
}

pub(super) fn field(name: &str, value: String) -> FieldView {
    FieldView {
        name: Some(name.to_owned()),
        value: Some(value),
        r#type: bitwarden_vault::FieldType::Text,
        linked_id: None,
    }
}

/// The last thing before accepting any imported item.
pub(super) fn fix(mut e: CipherView) -> Read<CipherView> {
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
        h.truncate(MAX_OLD_PASSWORDS);
    }
    if let Some(k) = &mut e.ssh_key {
        match crate::read_ssh_key(&k.private_key, None) {
            Ok(read_back) => *k = read_back,
            // Of a kind the SDK does not read, but it arrived whole: it stays as it was.
            Err(_) if !k.public_key.is_empty() && !k.fingerprint.is_empty() => {}
            Err(_) => return Err(Reason::SshKeyPair),
        }
    }
    Ok(e)
}

// ---------------------------------------------------------------------------------------------
// Encrypted with the account's key

const COMMON: &[&str] = &[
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

fn copy(from: &Value, keys: &[&str]) -> Map<String, Value> {
    let pair = |c: &&str| from.get(*c).map(|v| ((*c).to_owned(), v.clone()));
    keys.iter().filter_map(pair).collect()
}

/// The item as it is stored, without decrypting it.
pub(super) fn encrypted_to_json(c: &Cipher) -> serde_json::Result<Value> {
    let v = serde_json::to_value(c)?;
    let mut m = copy(&v, COMMON);
    if v["login"].is_object() {
        m.insert("login".into(), copy(&v["login"], LOGIN).into());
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
    for (key, value) in [("id", &v["id"]), ("folderId", &v["folderId"])] {
        m.insert(key.into(), value.clone());
    }
    for key in ["organizationId", "collectionIds", "deletedDate"] {
        m.insert(key.into(), Value::Null);
    }
    Ok(m.into())
}

pub(super) fn encrypted_from_json(v: &Value) -> Read<Cipher> {
    item_type(v)?;
    let mut m = copy(v, COMMON);
    if v["login"].is_object() {
        m.insert("login".into(), copy(&v["login"], LOGIN).into());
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
    let now = json!(Utc::now());
    for (key, fallback) in [
        ("collectionIds", json!([])),
        ("favorite", json!(false)),
        ("reprompt", json!(0)),
        ("organizationUseTotp", json!(false)),
        ("edit", json!(true)),
        ("viewPassword", json!(true)),
        ("creationDate", now.clone()),
        ("revisionDate", now),
    ] {
        if m.get(key).is_none_or(Value::is_null) {
            m.insert(key.into(), fallback);
        }
    }
    serde_json::from_value(m.into()).map_err(|_| Reason::Unreadable)
}
