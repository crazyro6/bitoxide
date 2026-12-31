//! Puts the access token in each request and renews it when it expires.

use std::sync::{Arc, OnceLock};

use anyhow::{Context, anyhow};
use bitwarden_api_base::{AuthRequired, Configuration};
use bitwarden_core::{auth::auth_tokens::TokenHandler, key_management::KeySlotIds};
use bitwarden_crypto::KeyStore;
use bitwarden_state::registry::StateRegistry;
use chrono::Utc;
use reqwest_middleware::{Middleware, Next};
use serde_json::Value;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::{
    CoreError,
    login::{field, request_token},
    storage::{Account, LoginCredential, StoredFile, Token},
};

/// It is renewed a little early, so that it does not expire halfway through a request.
const MARGIN: i64 = 5 * 60;

#[derive(Default)]
pub(crate) struct Tokens {
    active: OnceLock<ActiveSession>,
    /// Only one renewal at a time: using the same one twice may close the session.
    turn: Mutex<()>,
}

struct ActiveSession {
    account: Arc<StoredFile<Account>>,
    identity: Configuration,
    device_id: String,
}

impl Tokens {
    pub fn activate(
        &self,
        account: Arc<StoredFile<Account>>,
        identity: Configuration,
        device_id: String,
    ) {
        let _ = self.active.set(ActiveSession {
            account,
            identity,
            device_id,
        });
    }

    /// Returns a valid token. `rejected` is the one the server just refused.
    pub async fn get(&self, rejected: Option<&str>) -> anyhow::Result<Zeroizing<String>> {
        let _turn = self.turn.lock().await;
        let d = self.active.get().context("there is no session")?;
        let current = d.account.get().await.token.clone();
        let is_valid = match rejected {
            Some(r) => current.access.as_str() != r,
            None => Utc::now().timestamp() < current.expires - MARGIN,
        };
        if is_valid {
            return Ok(current.access.clone());
        }
        let data: Vec<(&str, &str)> = match &current.credential {
            LoginCredential::Refresh(r) => vec![
                ("grant_type", "refresh_token"),
                ("client_id", crate::CLIENT),
                ("refresh_token", r),
            ],
            LoginCredential::ApiKey { id, secret } => {
                api_key_data(id, secret, &d.device_id).to_vec()
            }
        };
        let (state, r) = request_token(&d.identity, &data).await?;
        // A firewall along the way also answers 403, but not with a server error.
        let the_server_says_so = field(&r, "error").is_some();
        if state.is_client_error()
            && state != http::StatusCode::TOO_MANY_REQUESTS
            && the_server_says_so
        {
            return Err(CoreError::SessionExpired.into());
        }
        if !state.is_success() {
            return Err(anyhow!("the server does not renew the session ({state})"));
        }
        let new = read_token(&r, Some(&current.credential))?;
        let access = new.access.clone();
        d.account.change(|c| c.token = new).await?;
        Ok(access)
    }
}

pub(crate) fn api_key_data<'a>(
    id: &'a str,
    secret: &'a str,
    device_id: &'a str,
) -> [(&'a str, &'a str); 7] {
    [
        ("grant_type", "client_credentials"),
        ("scope", "api"),
        ("client_id", id),
        ("client_secret", secret),
        ("deviceType", crate::DEVICE_TYPE.1),
        ("deviceIdentifier", device_id),
        ("deviceName", crate::NAME),
    ]
}

/// Reads the token from a response. The server does not always send another renewal: then the
/// previous one is used.
pub(crate) fn read_token(r: &Value, previous: Option<&LoginCredential>) -> anyhow::Result<Token> {
    let text = |n: &str| field(r, n).and_then(Value::as_str).map(str::to_owned);
    let credential = match (text("refresh_token"), previous) {
        (_, Some(api @ LoginCredential::ApiKey { .. })) => api.clone(),
        (Some(r), _) => LoginCredential::Refresh(r.into()),
        (None, Some(a)) => a.clone(),
        (None, None) => return Err(anyhow!("the server does not allow renewing the session")),
    };
    Ok(Token {
        access: text("access_token").context("the token is missing")?.into(),
        expires: Utc::now().timestamp()
            + field(r, "expires_in")
                .and_then(Value::as_i64)
                .context("the expiry is missing")?,
        credential,
    })
}

/// Connects the tokens to the SDK.
pub(crate) struct TokenGate(pub Arc<Tokens>);

#[async_trait::async_trait]
impl TokenHandler for TokenGate {
    fn initialize_middleware(
        &self,
        _: &StateRegistry,
        _: Configuration,
        _: KeyStore<KeySlotIds>,
    ) -> Arc<dyn Middleware> {
        Arc::new(Self(self.0.clone()))
    }

    /// Only the SDK's login uses it, which we do not use.
    async fn set_tokens(&self, _: String, _: Option<String>, _: u64) {}
}

#[async_trait::async_trait]
impl Middleware for TokenGate {
    async fn handle(
        &self,
        mut request: reqwest::Request,
        ext: &mut http::Extensions,
        rest: Next<'_>,
    ) -> reqwest_middleware::Result<reqwest::Response> {
        if !matches!(ext.get::<AuthRequired>(), Some(AuthRequired::Bearer)) {
            return rest.run(request, ext).await;
        }
        let token = self.0.get(None).await?;
        let backup = request.try_clone();
        put(&mut request, &token)?;
        let response = rest.clone().run(request, ext).await?;
        // The server may have voided it ahead of time: another one is tried once.
        match backup {
            Some(mut backup) if response.status() == http::StatusCode::UNAUTHORIZED => {
                let other = self.0.get(Some(&token)).await?;
                put(&mut backup, &other)?;
                rest.run(backup, ext).await
            }
            _ => Ok(response),
        }
    }
}

fn put(request: &mut reqwest::Request, token: &str) -> anyhow::Result<()> {
    request
        .headers_mut()
        .insert(http::header::AUTHORIZATION, header(token)?);
    Ok(())
}

pub(crate) fn header(token: &str) -> anyhow::Result<http::HeaderValue> {
    let mut v = http::HeaderValue::from_str(&format!("Bearer {token}"))
        .context("the server gave an invalid token")?;
    v.set_sensitive(true);
    Ok(v)
}
