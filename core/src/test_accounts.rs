//! Made-up accounts on a test server on this computer. Only for the tests.

use std::num::NonZeroU32;

use bitwarden_crypto::Kdf;
use serde_json::json;

/// Creates an account and returns its email and its password.
#[cfg(feature = "tests")]
pub async fn made_up_account(root: &str) -> (String, String) {
    let random_text = || uuid::Uuid::new_v4().simple().to_string();
    let email = format!("test-{}@example.test", random_text());
    let password = format!("ñ€ {}", random_text());
    // The SDK prepares the encryption of the connections, and has to do it before anyone else.
    let _first = bitwarden_core::Client::new(None);
    let permission = permission(root, &email).await;
    register(root, &email, &password, &permission).await;
    (email, password)
}

pub(crate) async fn permission(root: &str, email: &str) -> String {
    let http = reqwest::Client::new();
    http.post(format!(
        "{root}/identity/accounts/register/send-verification-email"
    ))
    .header("accept", "application/json")
    .json(&json!({ "email": email, "name": "Test", "receiveMarketingEmails": false }))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json()
    .await
    .unwrap()
}

/// With the usual encryption (PBKDF2).
pub(crate) async fn register(root: &str, email: &str, password: &str, permission: &str) {
    let sdk = bitwarden_core::Client::new(None);
    let http = reqwest::Client::new();
    let kdf = Kdf::PBKDF2 {
        iterations: NonZeroU32::new(600_000).unwrap(),
    };
    let k = sdk
        .auth()
        .make_register_keys(email.to_owned(), password.to_owned(), kdf)
        .unwrap();
    http.post(format!("{root}/identity/accounts/register/finish"))
        .json(&json!({
            "email": email, "emailVerificationToken": permission,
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

/// Logs the account out of every device, as done from the website.
#[cfg(feature = "tests")]
pub async fn log_everyone_out(s: &crate::Session, password: &str) {
    let r = reqwest::Client::new()
        .post(format!("{}/accounts/security-stamp", s.server().await.api))
        .bearer_auth(s.tokens.get(None).await.unwrap().as_str())
        .json(&json!({ "masterPasswordHash": password_hash(s, password).await }))
        .send();
    r.await.unwrap().error_for_status().unwrap();
}

#[cfg(feature = "tests")]
async fn password_hash(s: &crate::Session, password: &str) -> String {
    use bitwarden_core::key_management::MasterPasswordAuthenticationData;
    let email = s.email().await;
    let kdf = s.pm.0.auth().prelogin(email.clone()).await.unwrap();
    MasterPasswordAuthenticationData::derive(password, &kdf, &email)
        .unwrap()
        .master_password_authentication_hash
        .to_string()
}

/// What is needed to test the other ways of logging in.
#[cfg(feature = "tests")]
pub struct Accesses {
    pub id: String,
    pub secret: String,
    /// Key of the authenticator app.
    pub seed: String,
}

/// Requests the account's API key and turns on two-step login with an app.
#[cfg(feature = "tests")]
pub async fn prepare_accesses(s: &crate::Session, password: &str) -> Accesses {
    let hash = password_hash(s, password).await;
    let api = s.server().await.api;
    let token = s.tokens.get(None).await.unwrap();
    let http = reqwest::Client::new();
    let ask = async |path: &str, body: serde_json::Value| -> serde_json::Value {
        let r = http
            .post(format!("{api}{path}"))
            .bearer_auth(token.as_str());
        let r = r.json(&body).send().await.unwrap();
        r.error_for_status().unwrap().json().await.unwrap()
    };
    let with_password = json!({ "masterPasswordHash": hash });
    let r = ask("/accounts/api-key", with_password.clone()).await;
    let secret = r["apiKey"].as_str().unwrap().to_owned();
    let d = ask("/two-factor/get-authenticator", with_password).await;
    let seed = d["authenticator"]["key"].as_str().unwrap().to_owned();
    let code = crate::code(&seed).unwrap().code;
    let permission = &d["userVerificationToken"];
    let body = json!({ "key": seed, "token": code, "userVerificationToken": permission });
    ask("/two-factor/authenticator", body).await;
    Accesses {
        id: format!("user.{}", s.user()),
        secret,
        seed,
    }
}

/// A made-up organization with two collections.
pub struct MadeUpOrganization {
    pub id: bitwarden_core::OrganizationId,
    pub collections: Vec<bitwarden_collections::collection::CollectionId>,
    key: bitwarden_crypto::SymmetricCryptoKey,
}

/// Permissions on a collection.
#[derive(Clone, Copy, Default)]
pub struct Permissions {
    pub read_only: bool,
    pub hide_passwords: bool,
    pub manages: bool,
}

async fn direct(
    s: &crate::Session,
    method: http::Method,
    path: &str,
    body: serde_json::Value,
) -> serde_json::Value {
    let r = reqwest::Client::new()
        .request(method, format!("{}{path}", s.server().await.api))
        .bearer_auth(s.tokens.get(None).await.unwrap().as_str())
        .json(&body)
        .send()
        .await
        .unwrap();
    let (state, text) = (r.status(), r.text().await.unwrap());
    assert!(state.is_success(), "{path} {state} {text}");
    serde_json::from_str(&text).unwrap_or_default()
}

/// The organization's key, encrypted for a member.
async fn org_key_for(
    s: &crate::Session,
    user: &str,
    key: &bitwarden_crypto::SymmetricCryptoKey,
) -> String {
    use bitwarden_crypto::{PublicKey, UnsignedSharedKey};
    use bitwarden_encoding::B64;
    let r = direct(
        s,
        http::Method::GET,
        &format!("/users/{user}/public-key"),
        json!({}),
    )
    .await;
    let public_key: B64 = r["publicKey"].as_str().unwrap().parse().unwrap();
    let public_key = PublicKey::from_encoded(public_key.as_bytes()).unwrap();
    #[expect(deprecated)]
    let k = UnsignedSharedKey::encapsulate_key_unsigned(key, &public_key).unwrap();
    k.to_string()
}

fn encrypt(s: &crate::Session, key: &bitwarden_crypto::SymmetricCryptoKey, text: &str) -> String {
    use bitwarden_crypto::PrimitiveEncryptable;
    let mut ctx = s.pm.0.internal.get_key_store().context_mut();
    let k = ctx.add_local_symmetric_key(key.clone());
    text.encrypt(&mut ctx, k).unwrap().to_string()
}

pub async fn organization(s: &crate::Session, name: &str) -> MadeUpOrganization {
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};
    let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
    let me = s.user().to_string();
    let body = json!({
        "name": name, "billingEmail": s.email().await, "planType": 0,
        "key": org_key_for(s, &me, &key).await, "collectionName": encrypt(s, &key, "Main"),
    });
    let r = direct(s, http::Method::POST, "/organizations", body).await;
    let id = r["id"].as_str().unwrap().to_owned();
    let path = format!("/organizations/{id}/collections");
    let members = direct(
        s,
        http::Method::GET,
        &format!("/organizations/{id}/users"),
        json!({}),
    )
    .await;
    let mine = &members["data"][0]["id"];
    let other = json!({
        "name": encrypt(s, &key, "Team/Servers"), "groups": [],
        "users": [{ "id": mine, "readOnly": false, "hidePasswords": false, "manage": true }],
    });
    direct(s, http::Method::POST, &path, other).await;
    let r = direct(s, http::Method::GET, &path, json!({})).await;
    let mut collections: Vec<(bool, uuid::Uuid)> = r["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap().parse().unwrap())
        .map(|c| (false, c))
        .collect();
    // The server gives them in any order: first the one created with the organization.
    s.sync(true).await.unwrap();
    for c in s.collections().await.unwrap() {
        for x in &mut collections {
            x.0 |= c.view.id == Some(bitwarden_collections::collection::CollectionId::new(x.1))
                && c.view.name != "Main";
        }
    }
    collections.sort();
    MadeUpOrganization {
        id: bitwarden_core::OrganizationId::new(id.parse().unwrap()),
        collections: collections
            .into_iter()
            .map(|c| bitwarden_collections::collection::CollectionId::new(c.1))
            .collect(),
        key,
    }
}

impl MadeUpOrganization {
    /// Invites, accepts and confirms another account, with permissions for each collection.
    pub async fn add(
        &self,
        owner: &crate::Session,
        member: &crate::Session,
        permissions: &[(usize, Permissions)],
    ) {
        let collections: Vec<_> = permissions
            .iter()
            .map(|(n, p)| {
                json!({
                    "id": self.collections[*n], "readOnly": p.read_only,
                    "hidePasswords": p.hide_passwords, "manage": p.manages,
                })
            })
            .collect();
        let root = format!("/organizations/{}/users", self.id);
        let email = member.email().await;
        let body = json!({
            "emails": [email], "type": 2, "collections": collections, "groups": [],
            "accessSecretsManager": false, "permissions": {},
        });
        direct(owner, http::Method::POST, &format!("{root}/invite"), body).await;
        let r = direct(owner, http::Method::GET, &root, json!({})).await;
        let who = r["data"].as_array().unwrap().iter();
        let who = who.clone().find(|m| m["email"] == email.as_str()).unwrap();
        let key = org_key_for(owner, &member.user().to_string(), &self.key).await;
        let path = format!("{root}/{}/confirm", who["id"].as_str().unwrap());
        direct(owner, http::Method::POST, &path, json!({ "key": key })).await;
    }

    pub async fn policy(&self, owner: &crate::Session, item_type: u8, data: serde_json::Value) {
        let policy = json!({ "enabled": true, "type": item_type, "data": data });
        let body = json!({ "policy": policy, "metadata": null });
        let path = format!("/organizations/{}/policies/{item_type}", self.id);
        direct(owner, http::Method::PUT, &path, body).await;
    }
}

/// Does what the person would do in the browser to log in with the made-up company in
/// `identity.py`: `address` is the page the program opens.
pub async fn identify(address: &str, email: &str) {
    let (web, data) = address.split_once("/#/sso?").unwrap();
    let url = reqwest::Url::parse(&format!("http://x/?{data}")).unwrap();
    let d: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut site = reqwest::Url::parse(&format!("{web}/identity/connect/authorize")).unwrap();
    site.query_pairs_mut()
        .append_pair("client_id", &d["clientId"])
        .append_pair("redirect_uri", &d["redirectUri"])
        .append_pair("response_type", "code")
        .append_pair("scope", "api offline_access")
        .append_pair("state", &format!("{}_identifier=company", d["state"]))
        .append_pair("code_challenge", &d["codeChallenge"])
        .append_pair("code_challenge_method", "S256");
    let mut cookie = String::new();
    loop {
        if site.path() == "/login" {
            site.query_pairs_mut().append_pair("email", email);
        }
        let r = http.get(site.clone()).header("cookie", &cookie).send();
        let r = r.await.unwrap();
        if let Some(g) = r.headers().get("set-cookie") {
            let g = g.to_str().unwrap();
            if !g.contains("Max-Age=0") {
                cookie = g.split(';').next().unwrap().to_owned();
            }
        }
        let Some(other) = r.headers().get("location") else {
            let state = r.status();
            let text = r.text().await.unwrap();
            let ok = state.is_success() && text.contains("go back to the app");
            assert!(ok, "{state} {text}");
            return;
        };
        site = site.join(other.to_str().unwrap()).unwrap();
    }
}
