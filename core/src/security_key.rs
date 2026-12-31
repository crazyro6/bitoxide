//! Two-step login with a security key (WebAuthn). Here what has to be signed is prepared and the
//! response is written; talking to the key is up to the system and the interface does it.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Url;
use serde_json::{Value, json};

use crate::login::field;

/// What the key has to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyChallenge {
    /// The site the key was registered for.
    pub site: String,
    /// The JSON that is signed, as it is.
    pub data: String,
    /// IDs of the account's registered security keys.
    pub credential_ids: Vec<Vec<u8>>,
    /// Also asks for the PIN or the fingerprint: always, if possible or never.
    pub user_verification: UserVerification,
    pub wait_ms: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserVerification {
    Always,
    IfPossible,
    Never,
}

/// What the key answered.
#[derive(Clone, Debug)]
pub struct KeySignature {
    pub key: Vec<u8>,
    pub authenticator: Vec<u8>,
    pub signature: Vec<u8>,
}

/// `options` is what the server sends and `web` the address of its web vault.
///
/// A browser only allows signing for the site being viewed. There is no browser here to prevent it,
/// so it is checked: otherwise a malicious server could ask for a signature for another one.
pub(crate) fn prepare(options: &Value, web: &str) -> Result<KeyChallenge> {
    let web = Url::parse(web)?;
    let host = web.host_str().context("server without a name")?;
    let text = |n: &str| field(options, n).and_then(Value::as_str);
    let site = text("rpId").unwrap_or(host).to_owned();
    let allowed = host == site
        || (site.contains('.')
            && web.domain().is_some()
            && host.strip_suffix(&*site).is_some_and(|r| r.ends_with('.')));
    ensure!(
        allowed,
        "the server asks for a signature for another site: {site}"
    );
    let challenge = text("challenge").context("the security key challenge is missing")?;
    // It is written again: the JSON that is signed cannot hold anything other than this.
    let challenge = URL_SAFE_NO_PAD.encode(read(challenge)?);
    let credential_ids = field(options, "allowCredentials")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| field(c, "id")?.as_str())
        .map(read)
        .collect::<Result<Vec<_>>>()?;
    if credential_ids.is_empty() {
        bail!("the server does not say which keys the account has");
    }
    let origin = web.origin().ascii_serialization();
    let data = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":{},"crossOrigin":false}}"#,
        json!(origin)
    );
    Ok(KeyChallenge {
        site,
        data,
        credential_ids,
        user_verification: match text("userVerification") {
            Some("required") => UserVerification::Always,
            Some("discouraged") => UserVerification::Never,
            _ => UserVerification::IfPossible,
        },
        wait_ms: field(options, "timeout")
            .and_then(Value::as_u64)
            .and_then(|t| u32::try_from(t).ok())
            .map_or(60_000, |t| t.clamp(15_000, 300_000)),
    })
}

/// Accepts both forms of base64, with and without padding.
fn read(t: &str) -> Result<Vec<u8>> {
    let t = t.trim_end_matches('=').replace('+', "-").replace('/', "_");
    Ok(URL_SAFE_NO_PAD.decode(t)?)
}

/// The response, with the same shape as the official website's.
pub(crate) fn write(p: &KeyChallenge, f: &KeySignature) -> String {
    let b = |d: &[u8]| URL_SAFE_NO_PAD.encode(d);
    json!({
        "id": b(&f.key),
        "rawId": b(&f.key),
        "type": "public-key",
        "extensions": {},
        "response": {
            "authenticatorData": b(&f.authenticator),
            "clientDataJson": b(p.data.as_bytes()),
            "signature": b(&f.signature),
        }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_only_for_the_server_site() {
        let ask = |site: &str, web: &str| {
            let o = json!({"rpId": site, "challenge": "QUJD", "allowCredentials": [{"id": "AQI"}]});
            prepare(&o, web)
        };
        for (site, web) in [
            ("bitwarden.com", "https://vault.bitwarden.com"),
            ("vault.bitwarden.com", "https://vault.bitwarden.com"),
            ("vault.example.test", "https://vault.example.test/bw"),
            ("localhost", "http://localhost:8087"),
        ] {
            assert_eq!(ask(site, web).unwrap().site, site);
        }
        for (site, web) in [
            ("bitwarden.com", "https://bad.example.test"),
            ("bitwarden.com", "https://vaultbitwarden.com"),
            ("com", "https://vault.bitwarden.com"),
            ("", "https://vault.bitwarden.com"),
            (".com", "https://vault.bitwarden.com"),
            ("other.vault.bitwarden.com", "https://vault.bitwarden.com"),
            ("0.1", "http://127.0.0.1:8087"),
        ] {
            assert!(ask(site, web).is_err(), "{site} {web}");
        }
    }

    #[test]
    fn prepares_the_same_as_a_browser() {
        let o = json!({
            "Challenge": "+/8=", "timeout": 1, "userVerification": "discouraged",
            "allowCredentials": [{"id": "AQI", "type": "public-key"}, {"id": "Aw=="}],
        });
        let p = prepare(&o, "https://vault.example.test:8443/x/").unwrap();
        assert_eq!(
            p.data,
            r#"{"type":"webauthn.get","challenge":"-_8","origin":"https://vault.example.test:8443","crossOrigin":false}"#
        );
        assert_eq!(p.credential_ids, [vec![1, 2], vec![3]]);
        assert_eq!(
            (p.user_verification, p.wait_ms),
            (UserVerification::Never, 15_000)
        );
        assert_eq!(p.site, "vault.example.test");
        for bad in [
            json!({"challenge": "AA", "allowCredentials": []}),
            json!({"allowCredentials": [{"id": "AQI"}]}),
            json!({"challenge": "¡", "allowCredentials": [{"id": "AQI"}]}),
        ] {
            assert!(prepare(&bad, "https://a.example.test").is_err());
        }
    }
}
