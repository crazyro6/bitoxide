//! Addresses of the compatible servers.

use anyhow::{Context, anyhow, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};

use crate::CoreResult;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    pub identity: String,
    pub api: String,
    pub notifications: String,
}

impl Server {
    pub fn bitwarden_com() -> Self {
        Self::official("com")
    }

    pub fn bitwarden_eu() -> Self {
        Self::official("eu")
    }

    fn official(tld: &str) -> Self {
        Self {
            identity: format!("https://identity.bitwarden.{tld}"),
            api: format!("https://api.bitwarden.{tld}"),
            notifications: format!("https://notifications.bitwarden.{tld}"),
        }
    }

    /// Self-hosted server, for example `https://vault.example.test`. Without encryption only this
    /// same computer is accepted.
    pub fn own(root: &str) -> CoreResult<Self> {
        Ok(Self::read(root)?)
    }

    fn read(root: &str) -> anyhow::Result<Self> {
        let root = root.trim().trim_end_matches('/');
        let url = Url::parse(root).context("the server address is not valid")?;
        ensure!(secure(&url), "the server address must start with https://");
        ensure!(
            url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "the server address has extra parts"
        );
        Ok(Self {
            identity: format!("{root}/identity"),
            api: format!("{root}/api"),
            notifications: format!("{root}/notifications"),
        })
    }
}

/// Encrypted, or on this same computer in test builds. The SDK only uses http in those; here it is
/// said earlier and more clearly.
fn secure(url: &Url) -> bool {
    let here = cfg!(debug_assertions)
        && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    url.scheme() == "https" || (url.scheme() == "http" && here)
}

/// For the file addresses the server gives.
pub(crate) fn require_secure(url: &str) -> CoreResult<()> {
    let ok = Url::parse(url).is_ok_and(|u| secure(&u));
    if !ok {
        return Err(anyhow!("the server gives an unencrypted address for the file").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepts_secure_addresses() {
        for good in [
            "https://vault.example.test",
            "https://example.test:8443/bw/",
            "http://127.0.0.1:8087",
            "http://localhost:8087",
        ] {
            assert!(Server::own(good).is_ok(), "{good}");
        }
        for bad in [
            "http://vault.example.test",
            "http://127.0.0.1.example.test",
            "http://localhost@example.test",
            "https://user:x@example.test",
            "https://example.test/?a=1",
            "ftp://example.test",
            "example.test",
            "",
        ] {
            assert!(Server::own(bad).is_err(), "{bad}");
        }
        assert!(require_secure("https://files.example.test/a?b=c").is_ok());
        assert!(require_secure("http://files.example.test/a?b=c").is_err());
        assert!(require_secure("/relative").is_err());
    }
}
