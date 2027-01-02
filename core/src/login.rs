//! Logging in to an account. The SDK's login supports neither two-step login nor new device
//! verification. The cryptography is its own: here the request is only sent.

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
    CLIENT, CoreError, CoreResult, DEVICE_TYPE, NAME, Server,
    engine::{Engine, Inner},
    security_key::{self, KeyChallenge, KeySignature},
    session::Session,
    sso::ToUnlock,
    storage::{Account, LoginCredential},
    tokens::{api_key_data, read_token},
};

/// Ways of giving the code the server asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwoStepMethod {
    App,
    Email,
    /// YubiKey that types a one-time code.
    YubiKey,
    /// Security key (WebAuthn): see [`Pending::ask_security_key`].
    SecurityKey,
    /// Confirmed on Duo's page: see [`Pending::ask_duo`].
    Duo,
    /// The Duo set up by an organization.
    DuoOrganization,
    /// Recovery code. When it is used, the server removes two-step login from the account.
    Recovery,
    /// The server emails a code because it does not know this device.
    NewDevice,
}

impl TwoStepMethod {
    fn number(self) -> Option<&'static str> {
        match self {
            Self::App => Some("0"),
            Self::Email => Some("1"),
            Self::YubiKey => Some("3"),
            Self::SecurityKey => Some("7"),
            Self::Duo => Some("2"),
            Self::DuoOrganization => Some("6"),
            Self::Recovery => Some("8"),
            Self::NewDevice => None,
        }
    }
}

/// Result of trying to log in.
pub enum Step {
    LoggedIn(Box<Session>),
    CodeNeeded(Box<Pending>),
    /// Only with [`Engine::log_in_with_sso`].
    PasswordNeeded(Box<ToUnlock>),
}

/// A login waiting for a code.
pub struct Pending {
    inner: Arc<Inner>,
    client: Client,
    server: Server,
    email: String,
    data: Vec<(&'static str, Zeroizing<String>)>,
    unlocking: Unlocking,
    methods: Vec<TwoStepMethod>,
    /// What the server gave for each method. Valid for one attempt.
    hints: Option<Value>,
    /// Proves that SSO was already passed, to request the code by email.
    email_permission: Option<String>,
    /// The server did not say how the account is encrypted, only some general settings.
    generic: bool,
}

/// What the vault is opened with once inside.
#[derive(Clone)]
pub(crate) enum Unlocking {
    Password(Zeroizing<String>),
    OtherDevice {
        private: B64,
        protected: UnsignedSharedKey,
    },
    /// Not available yet.
    Ask,
}

enum Response {
    LoggedIn(Box<Session>),
    PasswordNeeded(Box<ToUnlock>),
    CodeNeeded,
}

/// Request for another device of the same account to let us in.
pub struct AccessRequest {
    inner: Arc<Inner>,
    client: Client,
    server: Server,
    email: String,
    /// It must be the same on both devices.
    pub fingerprint: String,
    id: uuid::Uuid,
    code: Zeroizing<String>,
    private: B64,
}

/// Another device asks to log in to our account.
#[derive(Clone, Debug)]
pub struct LoginRequest {
    pub id: uuid::Uuid,
    /// It must be the same on both devices.
    pub fingerprint: String,
    pub device_type: Option<String>,
    pub ip: Option<String>,
    pub created: Option<DateTime<Utc>>,
    public_key: B64,
}

impl Engine {
    /// Logs in with email and master password.
    ///
    /// On bitwarden.com it only works for accounts with the older encryption settings (see
    /// `request_kdf`): for the rest the API key must be used.
    pub async fn log_in(&self, server: &Server, email: &str, password: &str) -> CoreResult<Step> {
        let email = email.trim().to_lowercase();
        let client = self.0.bare_client(server);
        let (kdf, salt, generic) = request_kdf(&client, &email).await?;
        // The SDK rejects settings that are too weak before computing anything.
        let hash = MasterPasswordAuthenticationData::derive(password, &kdf, &salt)
            .map_err(CoreError::wrap)?
            .master_password_authentication_hash
            .to_string();
        let unlocking = Unlocking::Password(password.to_owned().into());
        self.0
            .start_with(
                client,
                server,
                email,
                vec![
                    ("grant_type", "password".to_owned().into()),
                    ("password", hash.into()),
                ],
                unlocking,
                generic,
            )
            .await
    }

    /// Logs in with the personal API key, the way Bitwarden offers to other programs. It does not
    /// ask for two-step login. The master password is only used on this device, to decrypt.
    pub async fn log_in_with_api_key(
        &self,
        server: &Server,
        id: &str,
        secret: &str,
        password: &str,
    ) -> CoreResult<Session> {
        let (id, secret) = (id.trim(), secret.trim());
        let client = self.0.bare_client(server);
        let data = api_key_data(id, secret, &self.0.device_id);
        let (state, r) = request_token(&identity(&client), &data).await?;
        if !state.is_success() {
            return Err(rejection(state, &r));
        }
        let credential = LoginCredential::ApiKey {
            id: id.into(),
            secret: secret.to_owned().into(),
        };
        let unlocking = Unlocking::Password(password.to_owned().into());
        open(&self.0, server, &r, Some(credential), unlocking).await
    }

    /// Asks for permission from another device that has already logged in. The server only allows
    /// it if this device also logged in at some point.
    pub async fn ask_other_device(
        &self,
        server: &Server,
        email: &str,
    ) -> CoreResult<AccessRequest> {
        let email = email.trim().to_lowercase();
        let client = self.0.bare_client(server);
        let pair = client
            .auth()
            .new_auth_request(&email)
            .await
            .map_err(CoreError::wrap)?;
        let r = client
            .internal
            .get_api_configurations()
            .api_client
            .auth_requests_api()
            .post(Some(AuthRequestCreateRequestModel {
                email: email.clone(),
                public_key: pair.public_key.to_string(),
                device_identifier: self.0.device_id.clone(),
                access_code: pair.access_code.clone(),
                r#type: AuthRequestType::AuthenticateAndUnlock,
            }))
            .await
            .map_err(CoreError::wrap)?;
        Ok(AccessRequest {
            inner: self.0.clone(),
            client,
            server: server.clone(),
            email,
            fingerprint: pair.fingerprint,
            id: r.id.context("the server gave the request no ID")?,
            code: pair.access_code.into(),
            private: pair.private_key,
        })
    }
}

impl AccessRequest {
    /// Asks whether there is an answer already. `None`: not yet.
    pub async fn check(&self) -> CoreResult<Option<Step>> {
        let r = self
            .client
            .internal
            .get_api_configurations()
            .api_client
            .auth_requests_api()
            .get_response(self.id, Some(&self.code))
            .await
            .map_err(CoreError::wrap)?;
        // Some servers also say "not approved" while waiting: what counts is the date.
        if r.response_date.is_none() && r.request_approved != Some(true) {
            return Ok(None);
        }
        if r.request_approved != Some(true) {
            return Err(CoreError::Rejected("the other device said no".into()));
        }
        let unlocking = Unlocking::OtherDevice {
            private: self.private.clone(),
            protected: r
                .key
                .context("the other device did not send the key")?
                .parse()
                .map_err(CoreError::wrap)?,
        };
        let data = vec![
            ("grant_type", "password".to_owned().into()),
            ("password", self.code.clone()),
            ("authRequest", self.id.to_string().into()),
        ];
        self.inner
            .start_with(
                self.client.clone(),
                &self.server,
                self.email.clone(),
                data,
                unlocking,
                false,
            )
            .await
            .map(Some)
    }
}

impl Inner {
    /// Client to talk to the server before there is a session.
    pub fn bare_client(&self, server: &Server) -> Client {
        self.client(
            server,
            Arc::new(NoopTokenHandler),
            StateRegistry::new_with_memory_db(),
        )
    }

    pub(crate) async fn start_with(
        self: &Arc<Self>,
        client: Client,
        server: &Server,
        email: String,
        own_ones: Vec<(&'static str, Zeroizing<String>)>,
        unlocking: Unlocking,
        generic: bool,
    ) -> CoreResult<Step> {
        let text = |t: &str| Zeroizing::new(t.to_owned());
        let mut data = vec![
            ("scope", text("api offline_access")),
            ("client_id", text(CLIENT)),
            ("deviceType", text(DEVICE_TYPE.1)),
            ("deviceIdentifier", text(&self.device_id)),
            ("deviceName", text(NAME)),
            ("username", text(&email)),
        ];
        data.extend(own_ones);
        let mut p = Pending {
            inner: self.clone(),
            client,
            server: server.clone(),
            email,
            data,
            unlocking,
            methods: Vec::new(),
            hints: None,
            email_permission: None,
            generic,
        };
        let remembered = self.device.get().await.remembered.get(&p.who()).cloned();
        if let Some(permission) = remembered {
            let extra = [
                ("twoFactorToken", permission),
                ("twoFactorProvider", text("5")),
            ];
            match p.submit(&extra).await? {
                Response::LoggedIn(s) => return Ok(Step::LoggedIn(s)),
                Response::PasswordNeeded(p) => return Ok(Step::PasswordNeeded(p)),
                Response::CodeNeeded => {}
            }
            // The permission is no longer valid.
            let who = p.who();
            self.device
                .change(|e| drop(e.remembered.remove(&who)))
                .await?;
            return Ok(Step::CodeNeeded(Box::new(p)));
        }
        Ok(match p.submit(&[]).await? {
            Response::LoggedIn(s) => Step::LoggedIn(s),
            Response::PasswordNeeded(p) => Step::PasswordNeeded(p),
            Response::CodeNeeded => Step::CodeNeeded(Box::new(p)),
        })
    }
}

impl Pending {
    /// Methods the account supports, in order of convenience.
    pub fn methods(&self) -> &[TwoStepMethod] {
        &self.methods
    }

    fn who(&self) -> String {
        format!("{} {}", self.server.identity, self.email)
    }

    fn datum(&self, name: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Asks the server to email the code.
    pub async fn send_email(&self) -> CoreResult<()> {
        let with_request = self.datum("authRequest").is_some();
        let secret = self.datum("password");
        let conf = self.client.internal.get_api_configurations();
        let r = conf
            .api_config
            .request(http::Method::POST, "/two-factor/send-email-login")
            .json(&json!({
                "email": self.email,
                "deviceIdentifier": self.inner.device_id,
                "masterPasswordHash": if with_request { None } else { secret },
                "ssoEmail2FaSessionToken": self.email_permission,
                "authRequestId": self.datum("authRequest"),
                "authRequestAccessCode": if with_request { secret } else { None },
            }))
            .send()
            .await
            .map_err(CoreError::wrap)?;
        let state = r.status();
        if !state.is_success() {
            let text = r.text().await.map_err(CoreError::wrap)?;
            return Err(CoreError::Rejected(reason_as_text(&text)));
        }
        Ok(())
    }

    /// Answers with the code. If it is not correct it returns an error and can be tried again.
    /// `None`: one more code is needed, see [`Self::methods`].
    pub async fn reply_to(
        &mut self,
        method: TwoStepMethod,
        code: &str,
        remember: bool,
    ) -> CoreResult<Option<Step>> {
        let code: Zeroizing<String> = code
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .into();
        let extra = match method.number() {
            Some(n) => vec![
                ("twoFactorToken", code),
                ("twoFactorProvider", n.to_owned().into()),
                (
                    "twoFactorRemember",
                    if remember { "1" } else { "0" }.to_owned().into(),
                ),
            ],
            None => vec![("newDeviceOtp", code)],
        };
        self.keep_going(&extra).await
    }

    async fn keep_going(
        &mut self,
        extra: &[(&str, Zeroizing<String>)],
    ) -> CoreResult<Option<Step>> {
        Ok(match self.submit(extra).await? {
            Response::LoggedIn(s) => Some(Step::LoggedIn(s)),
            Response::PasswordNeeded(p) => Some(Step::PasswordNeeded(p)),
            Response::CodeNeeded => None,
        })
    }

    /// What the security key has to sign. Each request is valid for one attempt.
    pub async fn ask_security_key(&mut self) -> CoreResult<KeyChallenge> {
        let options = self.hint(TwoStepMethod::SecurityKey).await?;
        Ok(security_key::prepare(&options, &self.server.web())?)
    }

    async fn hint(&mut self, method: TwoStepMethod) -> CoreResult<Value> {
        if self.hints.is_none() {
            // Repeating the first step is how the server is made to give another challenge.
            self.submit(&[]).await?;
        }
        let hints = self.hints.take();
        let found = method.number().and_then(|n| hints.as_ref()?.get(n));
        Ok(found.ok_or(CoreError::NotFound)?.clone())
    }

    /// The page to open in the browser. When it finishes, the website opens a link holding the code
    /// to give to [`Self::reply_to`]: see [`duo_code`]. Valid for one attempt.
    pub async fn ask_duo(&mut self, method: TwoStepMethod) -> CoreResult<String> {
        let hint = self.hint(method).await?;
        let url = field(&hint, "AuthUrl").and_then(Value::as_str);
        Ok(duo_page(
            &self.server.web(),
            url.ok_or(CoreError::NotFound)?,
        )?)
    }

    /// Like [`Self::reply_to`], with what the key signed.
    pub async fn reply_with_key(
        &mut self,
        request: &KeyChallenge,
        signature: &KeySignature,
        remember: bool,
    ) -> CoreResult<Option<Step>> {
        let remember = if remember { "1" } else { "0" };
        let extra = [
            (
                "twoFactorToken",
                security_key::write(request, signature).into(),
            ),
            ("twoFactorProvider", "7".to_owned().into()),
            ("twoFactorRemember", remember.to_owned().into()),
        ];
        self.keep_going(&extra).await
    }

    async fn submit(&mut self, extra: &[(&str, Zeroizing<String>)]) -> CoreResult<Response> {
        let data: Vec<(&str, &str)> = self
            .data
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .chain(extra.iter().map(|(k, v)| (*k, v.as_str())))
            .collect();
        let (state, r) = request_token(&identity(&self.client), &data).await?;
        if state.is_success() {
            let permission = field(&r, "TwoFactorToken").and_then(Value::as_str);
            if let Some(permission) = permission {
                let (who, permission) = (self.who(), permission.to_owned().into());
                self.inner
                    .device
                    .change(|e| drop(e.remembered.insert(who, permission)))
                    .await?;
            }
            if matches!(self.unlocking, Unlocking::Ask) {
                let options = field(&r, "UserDecryptionOptions");
                if options
                    .and_then(|o| field(o, "MasterPasswordUnlock"))
                    .is_none()
                {
                    return Err(CoreError::NoMasterPassword);
                }
                return Ok(Response::PasswordNeeded(Box::new(ToUnlock {
                    inner: self.inner.clone(),
                    server: self.server.clone(),
                    response: r,
                })));
            }
            let session = open(&self.inner, &self.server, &r, None, self.unlocking.clone()).await?;
            return Ok(Response::LoggedIn(Box::new(session)));
        }
        if let Some(methods) = requested_codes(&r)? {
            // Repeating the same question after a code means it was wrong.
            let repeated = extra.iter().any(|(k, v)| {
                (*k == "newDeviceOtp" && methods == [TwoStepMethod::NewDevice])
                    || (*k == "twoFactorProvider"
                        && v.as_str() != "5"
                        && methods != [TwoStepMethod::NewDevice])
            });
            self.methods = methods;
            let others = field(&r, "TwoFactorProviders2");
            self.hints = others.cloned();
            let permission = field(&r, "SsoEmail2faSessionToken").and_then(Value::as_str);
            self.email_permission = permission.map(str::to_owned);
            if repeated {
                return Err(CoreError::Rejected("the code is not correct".into()));
            }
            return Ok(Response::CodeNeeded);
        }
        Err(match rejection(state, &r) {
            CoreError::Rejected(_) if self.generic => CoreError::HiddenSettings,
            other => other,
        })
    }
}

impl Session {
    /// Devices waiting for permission to log in to this account.
    pub async fn login_requests(&self) -> CoreResult<Vec<LoginRequest>> {
        let email = self.email().await;
        let r = self
            .configuration()
            .api_client
            .auth_requests_api()
            .get_all()
            .await
            .map_err(CoreError::wrap)?;
        let mut all = Vec::new();
        for s in r.data.into_iter().flatten() {
            let (Some(id), Some(public_key)) = (s.id, s.public_key) else {
                continue;
            };
            let created = s
                .creation_date
                .and_then(|f| f.parse::<DateTime<Utc>>().ok());
            // The server voids them after 15 minutes.
            let stale = created.is_some_and(|c| Utc::now() - c > chrono::Duration::minutes(15));
            if s.response_date.is_some() || s.request_approved == Some(true) || stale {
                continue;
            }
            let public_key: B64 = public_key.parse().map_err(CoreError::wrap)?;
            all.push(LoginRequest {
                id,
                fingerprint: self
                    .pm
                    .platform()
                    .fingerprint(&FingerprintRequest {
                        fingerprint_material: email.clone(),
                        public_key: public_key.clone(),
                    })
                    .map_err(CoreError::wrap)?,
                device_type: s.request_device_type,
                ip: s.request_ip_address,
                created,
                public_key,
            });
        }
        Ok(all)
    }

    /// Lets another device in, or not. Its fingerprint must be compared with ours first: the key is
    /// encrypted for the device that shows it.
    pub async fn reply_with(&self, login_request: &LoginRequest, allow_it: bool) -> CoreResult<()> {
        self.require_open()?;
        let mut r = AuthRequestUpdateRequestModel::new(self.device_id().into(), allow_it);
        // A rejection sends no key, but some server requires the field.
        r.key = Some(String::new());
        if allow_it {
            let key = self
                .pm
                .0
                .auth()
                .approve_auth_request(login_request.public_key.clone())
                .map_err(CoreError::wrap)?;
            r.key = Some(key.to_string());
        }
        self.configuration()
            .api_client
            .auth_requests_api()
            .put(login_request.id, Some(r))
            .await
            .map_err(CoreError::wrap)?;
        Ok(())
    }
}

/// Reads the server's response, opens the vault and saves the account on this device.
pub(crate) async fn open(
    inner: &Arc<Inner>,
    server: &Server,
    r: &Value,
    credential: Option<LoginCredential>,
    unlocking: Unlocking,
) -> CoreResult<Session> {
    let token = read_token(r, credential.as_ref())?;
    let (user, email) = user_of(&token.access)?;
    let (unlock_data, state) = read_keys(r)?;
    let method = match unlocking {
        Unlocking::Password(password) => InitUserCryptoMethod::MasterPasswordUnlock {
            password: password.as_str().to_owned(),
            master_password_unlock: unlock_data.clone(),
        },
        Unlocking::OtherDevice { private, protected } => InitUserCryptoMethod::AuthRequest {
            request_private_key: private,
            protected_user_key: protected,
        },
        Unlocking::Ask => return Err(CoreError::Locked),
    };
    let account = Account {
        user,
        email,
        server: server.clone(),
        unlock_data,
        state,
        upgrade_token: None,
        token,
        stamp: None,
        revision: None,
        synced: None,
        unknown_items: 0,
        generated: Vec::new(),
        premium: false,
        unknown_sends: 0,
        parts: 0,
        organizations: Default::default(),
        quick_unlock: Default::default(),
        alias: None,
    };
    Session::new(inner.clone(), account, method).await
}

pub(crate) fn identity(client: &Client) -> Configuration {
    client
        .internal
        .get_api_configurations()
        .identity_config
        .clone()
}

/// Sends a token request. A server error without JSON arrives as `Null`.
pub(crate) async fn request_token(
    identity: &Configuration,
    data: &[(&str, &str)],
) -> Result<(http::StatusCode, Value)> {
    let r = identity
        .request(http::Method::POST, "/connect/token")
        .form(data)
        .send()
        .await?;
    let state = r.status();
    let text = Zeroizing::new(r.text().await?);
    match serde_json::from_str(&text) {
        Ok(v) => Ok((state, v)),
        Err(_) if !state.is_success() => Ok((state, Value::Null)),
        Err(_) => bail!("unexpected response from the server ({state})"),
    }
}

/// Looks for a key ignoring case: not every server uses the same form.
pub(crate) fn field<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    v.as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
        .filter(|v| !v.is_null())
}

/// Which codes the server asks for, or `None` if the failure is another.
fn requested_codes(r: &Value) -> Result<Option<Vec<TwoStepMethod>>> {
    if let Some(p) = field(r, "TwoFactorProviders2").and_then(Value::as_object) {
        let known_methods = [
            TwoStepMethod::App,
            TwoStepMethod::YubiKey,
            TwoStepMethod::SecurityKey,
            TwoStepMethod::DuoOrganization,
            TwoStepMethod::Duo,
            TwoStepMethod::Email,
        ];
        let mut methods: Vec<TwoStepMethod> = known_methods
            .into_iter()
            .filter(|m| m.number().is_some_and(|n| p.contains_key(n)))
            .collect();
        // Always valid, even if the server does not say so.
        methods.push(TwoStepMethod::Recovery);
        return Ok(Some(methods));
    }
    // The server uses `device_error` for several failures: only two are fixed with a code.
    let asks = matches!(
        reason(r).to_lowercase().as_str(),
        "new device verification required" | "invalid new device otp"
    );
    Ok(
        (asks && field(r, "error").and_then(Value::as_str) == Some("device_error"))
            .then(|| vec![TwoStepMethod::NewDevice]),
    )
}

/// The account's website leads to Duo and picks up its answer, as with the official app.
fn duo_page(web: &str, theirs: &str) -> Result<String> {
    // The website shows the final messages, in the browser's language.
    let mut u = Url::parse(&format!("{web}/duo-redirect-connector.html"))?;
    u.query_pairs_mut().append_pair("duoFramelessUrl", theirs);
    Ok(u.into())
}

/// What to answer after Duo, if the link is its own.
pub fn duo_code(link: &str) -> Option<String> {
    let u = Url::parse(link).ok()?;
    if u.scheme() != "bitwarden" || u.host_str() != Some("duo-callback") {
        return None;
    }
    let datum = |n: &str| {
        let v = u.query_pairs().find(|(k, _)| k == n)?.1;
        (!v.is_empty()).then(|| v.into_owned())
    };
    Some(format!("{}|{}", datum("code")?, datum("state")?))
}

fn rejection(state: http::StatusCode, r: &Value) -> CoreError {
    if r.is_null() {
        return CoreError::Rejected(format!("response {state}"));
    }
    CoreError::Rejected(reason(r))
}

fn reason(r: &Value) -> String {
    field(r, "ErrorModel")
        .and_then(|m| field(m, "Message"))
        .or_else(|| field(r, "message"))
        .or_else(|| field(r, "error_description"))
        .or_else(|| field(r, "error"))
        .and_then(Value::as_str)
        .unwrap_or("no explanation from the server")
        .to_owned()
}

pub(crate) fn reason_as_text(text: &str) -> String {
    reason(&serde_json::from_str(text).unwrap_or(Value::Null))
}

/// Asks the server how this account's key is derived and with which salt.
///
/// The last value is true if the response has no `kdfSettings`. bitwarden.com always answers this
/// program like that, with PBKDF2 and 600,000 rounds, even for accounts that do not exist. They are
/// right for older accounts; new ones use Argon2id and are rejected. bitwarden.eu tells the truth.
/// Other settings are not tried on purpose: it would be getting around what the server hides.
async fn request_kdf(client: &Client, email: &str) -> CoreResult<(Kdf, String, bool)> {
    let r = identity(client)
        .request(http::Method::POST, "/accounts/prelogin/password")
        .json(&json!({ "email": email }))
        .send()
        .await
        .map_err(CoreError::wrap)?;
    let state = r.status();
    let text = r.text().await.map_err(CoreError::wrap)?;
    if !state.is_success() {
        return Err(CoreError::Rejected(format!("first login step ({state})")));
    }
    let r: Value = serde_json::from_str(&text).context("unexpected response from the server")?;
    // Without its own salt, Bitwarden uses the email.
    let salt = field(&r, "salt")
        .and_then(Value::as_str)
        .map_or_else(|| email.to_owned(), str::to_owned);
    Ok((read_kdf(&r)?, salt, field(&r, "kdfSettings").is_none()))
}

/// Accepts the new format (`kdfSettings`) and the old one (separate fields).
fn read_kdf(r: &Value) -> Result<Kdf> {
    let (origin, names) = match field(r, "kdfSettings") {
        Some(k) => (k, ["kdfType", "iterations", "memory", "parallelism"]),
        None => (r, ["kdf", "kdfIterations", "kdfMemory", "kdfParallelism"]),
    };
    let number = |i: usize| -> Result<NonZeroU32> {
        field(origin, names[i])
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .and_then(NonZeroU32::new)
            .with_context(|| format!("{} is missing or not valid", names[i]))
    };
    match field(origin, names[0]).and_then(Value::as_u64) {
        Some(0) => Ok(Kdf::PBKDF2 {
            iterations: number(1)?,
        }),
        Some(1) => Ok(Kdf::Argon2id {
            iterations: number(1)?,
            memory: number(2)?,
            parallelism: number(3)?,
        }),
        _ => bail!("the account uses a key derivation we do not know"),
    }
}

fn read_keys(r: &Value) -> Result<(MasterPasswordUnlockData, WrappedAccountCryptographicState)> {
    let unlock_data = field(r, "UserDecryptionOptions")
        .and_then(|o| field(o, "MasterPasswordUnlock"))
        .context("the server does not send the unlock data")?;
    let unlock_data: MasterPasswordUnlockResponseModel =
        serde_json::from_value(unlock_data.clone())?;
    let state = match field(r, "AccountKeys") {
        Some(k) => {
            let k: PrivateKeysResponseModel = serde_json::from_value(k.clone())?;
            WrappedAccountCryptographicState::try_from(&k)?
        }
        None => WrappedAccountCryptographicState::V1 {
            private_key: field(r, "PrivateKey")
                .and_then(Value::as_str)
                .context("the private key is missing")?
                .parse()?,
        },
    };
    Ok((MasterPasswordUnlockData::try_from(&unlock_data)?, state))
}

/// The server writes who the user is inside the token.
fn user_of(token: &str) -> Result<(UserId, String)> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let body = token.split('.').nth(1).context("token not valid")?;
    let data: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body)?)?;
    let id: uuid::Uuid = data["sub"]
        .as_str()
        .context("token without a user")?
        .parse()?;
    let email = data["email"].as_str().context("token without an email")?;
    Ok((UserId::new(id), email.to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_each_code() {
        let two = |p: &[&str]| {
            let p: serde_json::Map<_, _> =
                p.iter().map(|n| ((*n).to_owned(), Value::Null)).collect();
            json!({"error": "invalid_grant", "TwoFactorProviders2": p})
        };
        let asks = |r: &Value| requested_codes(r).unwrap();
        assert_eq!(
            asks(&two(&["0"])),
            Some(vec![TwoStepMethod::App, TwoStepMethod::Recovery])
        );
        assert_eq!(
            asks(&two(&["1", "7", "3", "0"])),
            Some(vec![
                TwoStepMethod::App,
                TwoStepMethod::YubiKey,
                TwoStepMethod::SecurityKey,
                TwoStepMethod::Email,
                TwoStepMethod::Recovery
            ])
        );
        assert_eq!(
            asks(&two(&["2", "6"])),
            Some(vec![
                TwoStepMethod::DuoOrganization,
                TwoStepMethod::Duo,
                TwoStepMethod::Recovery
            ])
        );
        let device = |m: &str| json!({"error": "device_error", "ErrorModel": {"Message": m}});
        for m in ["new device verification required", "invalid new device otp"] {
            assert_eq!(asks(&device(m)), Some(vec![TwoStepMethod::NewDevice]));
        }
        assert_eq!(asks(&device("no device information provided")), None);
    }

    #[test]
    fn to_duo_and_back() {
        let theirs =
            "https://api-x1.duosecurity.com/oauth/v1/authorize?client_id=a&request=b+c%20d";
        let page = Url::parse(&duo_page("https://vault.example", theirs).unwrap()).unwrap();
        assert_eq!(page.path(), "/duo-redirect-connector.html");
        let datum = page.query_pairs().next().unwrap();
        assert_eq!(datum, ("duoFramelessUrl".into(), theirs.into()));
        let c = duo_code("bitwarden://duo-callback?code=a%2Fb&state=c+d").unwrap();
        assert_eq!(c, "a/b|c d");
        for bad in [
            "bitwarden://sso-callback?code=a&state=b",
            "bitwarden://duo-callback?code=a",
            "bitwarden://duo-callback?code=&state=b",
            "https://duo-callback?code=a&state=b",
            "",
        ] {
            assert_eq!(duo_code(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_wrong_password_does_not_ask_for_a_code() {
        let r = json!({"error": "invalid_grant", "errorModel": {"message": "Wrong password"}});
        assert_eq!(requested_codes(&r).unwrap(), None);
        assert_eq!(reason(&r), "Wrong password");
    }

    fn numbers(k: Kdf) -> Vec<u32> {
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
    fn understands_both_kdf_formats() {
        let loose_fields = |k, i, m: Value, p: Value| json!({"kdf": k, "kdfIterations": i, "kdfMemory": m, "kdfParallelism": p});
        let r = loose_fields(0, 600_000, Value::Null, Value::Null);
        assert_eq!(numbers(read_kdf(&r).unwrap()), [600_000]);
        let r = loose_fields(1, 6, json!(32), json!(4));
        assert_eq!(numbers(read_kdf(&r).unwrap()), [6, 32, 4]);
        let r = json!({"kdf": 0, "kdfIterations": 5000, "kdfSettings":
            {"kdfType": 1, "iterations": 6, "memory": 32, "parallelism": 4}});
        assert_eq!(numbers(read_kdf(&r).unwrap()), [6, 32, 4]);
        for bad in [
            json!({}),
            loose_fields(9, 1, Value::Null, Value::Null),
            loose_fields(0, 0, Value::Null, Value::Null),
        ] {
            assert!(read_kdf(&bad).is_err());
        }
    }

    /// Values computed with Python and OpenSSL, without using the SDK.
    #[test]
    fn the_hash_matches_other_tools() {
        let cases = [
            (
                json!({"kdf": 0, "kdfIterations": 600_000}),
                "made-up-password-ñ€",
                "D3KlNxt5l22ch5ph3BjrHqFx5wb6zrEm+RmQxhR/xfU=",
            ),
            (
                json!({"kdf": 1, "kdfIterations": 6, "kdfMemory": 32, "kdfParallelism": 4}),
                "made-up-password",
                "UBtLwYEEvOaN+jXiDnw1s3ffUT6OQ6eORZpYL/bSnUQ=",
            ),
        ];
        for (kdf, password, expected) in cases {
            let kdf = read_kdf(&kdf).unwrap();
            let d = MasterPasswordAuthenticationData::derive(password, &kdf, "test@example.test")
                .unwrap();
            assert_eq!(d.master_password_authentication_hash.to_string(), expected);
        }
    }

    #[test]
    fn a_weak_kdf_is_rejected() {
        let weak = read_kdf(&json!({"kdf": 0, "kdfIterations": 1000})).unwrap();
        assert!(
            MasterPasswordAuthenticationData::derive("made-up", &weak, "a@example.test").is_err()
        );
    }
}
