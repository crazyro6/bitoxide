//! Logging in with the company account (SSO). The person identifies themselves in the browser and
//! the answer comes back to this computer through `http://localhost`, one of the official app's two
//! ways. The other is `bitwarden://`, which on this computer is the official app's.
//!
//! Another program could read that answer, but it is useless on its own: the verifier is missing,
//! and it does not leave here until the token is requested from the server (PKCE).

use std::{sync::Arc, time::Duration};

use anyhow::Context;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Url;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use zeroize::Zeroizing;

use crate::{
    CoreError, CoreResult, Server, Session, Step,
    engine::{Engine, Inner},
    login::{Unlocking, open},
};

/// The only ones the server accepts.
const PORTS: std::ops::RangeInclusive<u16> = 8065..=8070;
/// How long the official app waits.
const DEADLINE: Duration = Duration::from_secs(5 * 60);

/// A login that carries on in the browser.
pub struct SsoLogin {
    inner: Arc<Inner>,
    server: Server,
    email: String,
    listener: TcpListener,
    reply_url: String,
    state: String,
    verifier: Zeroizing<String>,
    /// The page to open.
    pub address: String,
}

/// The server already knows us, but only the master password opens the vault.
pub struct ToUnlock {
    pub(crate) inner: Arc<Inner>,
    pub(crate) server: Server,
    pub(crate) response: serde_json::Value,
}

impl ToUnlock {
    /// If the password is not correct it can be tried again.
    pub async fn open(&self, password: &str) -> CoreResult<Session> {
        let unlocking = Unlocking::Password(password.to_owned().into());
        open(&self.inner, &self.server, &self.response, None, unlocking).await
    }
}

impl Engine {
    /// Prepares the login. [`SsoLogin::address`] must be opened in the browser, and then we wait.
    pub async fn log_in_with_sso(&self, server: &Server, email: &str) -> CoreResult<SsoLogin> {
        let mut slot = None;
        for port in PORTS {
            if let Ok(o) = TcpListener::bind(("127.0.0.1", port)).await {
                slot = Some((o, port));
                break;
            }
        }
        let (listener, port) = slot.ok_or(CoreError::NoPort)?;
        let reply_url = format!("http://localhost:{port}");
        let email = email.trim().to_lowercase();
        let (state, verifier) = (random_text(), Zeroizing::new(random_text()));
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut data = Url::parse("http://x/").context("address")?;
        data.query_pairs_mut()
            .append_pair("clientId", crate::CLIENT)
            .append_pair("redirectUri", &reply_url)
            .append_pair("state", &state)
            .append_pair("codeChallenge", &challenge)
            .append_pair("email", &email);
        // The website reads this data with the rules of an address, where `+` is not a space.
        let data = data.query().unwrap_or_default().replace('+', "%20");
        Ok(SsoLogin {
            inner: self.0.clone(),
            server: server.clone(),
            email,
            listener,
            reply_url,
            state,
            verifier,
            address: format!("{}/#/sso?{data}", server.web()),
        })
    }
}

impl SsoLogin {
    /// Waits for it to finish in the browser.
    pub async fn wait_for(self) -> CoreResult<Step> {
        let wait = tokio::time::timeout(DEADLINE, returned_code(&self.listener, &self.state));
        let code = wait.await.map_err(|_| CoreError::TooLate)??;
        let text = |t: &str| Zeroizing::new(t.to_owned());
        let data = vec![
            ("grant_type", text("authorization_code")),
            ("code", code),
            ("code_verifier", self.verifier),
            ("redirect_uri", text(&self.reply_url)),
        ];
        let client = self.inner.bare_client(&self.server);
        self.inner
            .start_with(
                client,
                &self.server,
                self.email,
                data,
                Unlocking::Ask,
                false,
            )
            .await
    }
}

/// Text that cannot be guessed, of 96 letters and digits.
fn random_text() -> String {
    (0..3)
        .map(|_| uuid::Uuid::new_v4().simple().to_string())
        .collect()
}

/// Serves the browser until the answer to our login arrives. Everything else is rejected without
/// giving up the wait: any open page can call this port.
async fn returned_code(listener: &TcpListener, state: &str) -> CoreResult<Zeroizing<String>> {
    let (ready, mut arrives) = mpsc::channel(1);
    let state: Arc<str> = state.into();
    loop {
        tokio::select! {
            Some(c) = arrives.recv() => return Ok(c),
            new = listener.accept() => {
                let Ok((connection, _)) = new else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let (ready, state) = (ready.clone(), state.clone());
                // Browsers open connections they do not use: they must not hold up the good one.
                tokio::spawn(async move {
                    let deadline = Duration::from_secs(10);
                    let r = tokio::time::timeout(deadline, serve(connection, &state)).await;
                    if let Ok(Some(c)) = r {
                        let _ = ready.send(c).await;
                    }
                });
            }
        }
    }
}

async fn serve(mut connection: TcpStream, state: &str) -> Option<Zeroizing<String>> {
    let mut read_data = Zeroizing::new(vec![0; 16 * 1024]);
    let mut n = 0;
    while !read_data[..n].windows(4).any(|v| v == b"\r\n\r\n") {
        let more = connection.read(&mut read_data[n..]).await.ok()?;
        if more == 0 {
            return None;
        }
        n += more;
    }
    let request = str::from_utf8(&read_data[..n]).ok()?;
    let code = read_reply(request, state);
    let (header, message) = if code.is_some() {
        (
            "200 OK",
            "Ya puedes cerrar esta p&aacute;gina y volver al programa.<br>\
             You can close this page and go back to the app.",
        )
    } else {
        ("404 Not Found", "This is not the expected answer.")
    };
    let page = format!("<!doctype html><title>Unofficial client</title><p>{message}</p>");
    let response = format!(
        "HTTP/1.1 {header}\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\n\
         cache-control: no-store\r\nreferrer-policy: no-referrer\r\n\
         content-security-policy: default-src 'none'\r\nconnection: close\r\n\r\n{page}",
        page.len()
    );
    // Even if the browser leaves without reading it, the code is already valid.
    let _ = connection.write_all(response.as_bytes()).await;
    let _ = connection.shutdown().await;
    code
}

/// The code carried by the browser's request, if it is for us.
fn read_reply(request: &str, state: &str) -> Option<Zeroizing<String>> {
    let mut line = request.lines().next()?.split(' ');
    if line.next() != Some("GET") {
        return None;
    }
    let target = line.next().filter(|c| c.starts_with('/'))?;
    let url = Url::parse(&format!("http://localhost{target}")).ok()?;
    let datum = |name: &str| {
        let mut all = url.query_pairs().filter(|(k, _)| k == name);
        let one = all.next()?.1;
        all.next().is_none().then_some(one)
    };
    // The website adds to the state which organization it is.
    let theirs = datum("state")?;
    let theirs = theirs.split("_identifier=").next()?;
    let code = datum("code")?;
    (url.path() == "/" && theirs == state && !code.is_empty()).then(|| code.into_owned().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_answer_to_our_login_is_valid() {
        let read = |target: &str| {
            let p = format!("GET {target} HTTP/1.1\r\nhost: localhost:8065\r\n\r\n");
            read_reply(&p, "abc123").map(|c| c.to_string())
        };
        for good in [
            "/?code=a%2Bb&state=abc123",
            "/?code=a%2Bb&state=abc123_identifier=company&scope=api&iss=x",
        ] {
            assert_eq!(read(good).as_deref(), Some("a+b"), "{good}");
        }
        for bad in [
            "/",
            "/favicon.ico",
            "/?code=a",
            "/?code=a&state=abc",
            "/?code=a&state=abc1234",
            "/?code=a&state=",
            "/?code=&state=abc123",
            "/?state=abc123",
            "/?code=a&code=b&state=abc123",
            "/other?code=a&state=abc123",
            "http://localhost/?code=a&state=abc123",
        ] {
            assert_eq!(read(bad), None, "{bad}");
        }
        assert!(read_reply("POST /?code=a&state=abc123 HTTP/1.1\r\n\r\n", "abc123").is_none());
        assert!(read_reply("", "abc123").is_none());
    }

    #[test]
    fn randomness_meets_pkce_rules() {
        let (a, b) = (random_text(), random_text());
        assert!(a != b && a.len() == 96 && a.bytes().all(|c| c.is_ascii_alphanumeric()));
    }
}
