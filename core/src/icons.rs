//! Site icons, from the same server the official app uses. By requesting them, that server learns
//! which sites the account has: that is why they can be turned off in the settings, and those of
//! the home or work network are not requested.

use bitwarden_api_base::Configuration;
use reqwest::Url;

use crate::{CoreResult, Server, Session, server::require_secure};

/// Bitwarden's icons are a few KB.
const MAX: usize = 256 * 1024;
/// Names that are only valid inside a network.
const INTERNAL: [&str; 12] = [
    "local",
    "localhost",
    "lan",
    "home",
    "internal",
    "intranet",
    "corp",
    "private",
    "arpa",
    "test",
    "onion",
    "i2p",
];

/// The site name of an item, if it is on the internet.
pub fn site_of(web: &str) -> Option<String> {
    let web = web.trim();
    let url = if web.contains("://") {
        Url::parse(web).ok()?
    } else {
        Url::parse(&format!("http://{web}")).ok()?
    };
    // `domain` discards numeric addresses.
    let site = url.domain()?.trim_end_matches('.');
    let (_, tld) = site.rsplit_once('.')?;
    let ok = matches!(url.scheme(), "http" | "https") && !INTERNAL.contains(&tld);
    ok.then(|| site.to_owned())
}

impl Server {
    fn icons(&self) -> String {
        match &*self.web() {
            "https://vault.bitwarden.com" => "https://icons.bitwarden.net".into(),
            "https://vault.bitwarden.eu" => "https://icons.bitwarden.eu".into(),
            web => format!("{web}/icons"),
        }
    }
}

impl Session {
    /// The image of a site given by [`site_of`], as it arrives. `None` if it has none.
    pub async fn icon(&self, site: &str) -> CoreResult<Option<Vec<u8>>> {
        let url = format!("{}/{site}/icon.png", self.server().await.icons());
        download(&self.configuration().api_config, &url).await
    }
}

async fn download(conf: &Configuration, url: &str) -> CoreResult<Option<Vec<u8>>> {
    require_secure(url)?;
    // Without the account's token.
    let r = conf.client.get(url).send().await;
    let mut r = r.map_err(crate::CoreError::wrap)?;
    if !r.status().is_success() {
        return Ok(None);
    }
    let mut data = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(crate::CoreError::wrap)? {
        if data.len() + chunk.len() > MAX {
            return Ok(None);
        }
        data.extend_from_slice(&chunk);
    }
    Ok((!data.is_empty()).then_some(data))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn only_internet_ones_are_requested() {
        for (web, site) in [
            ("https://github.com/a?b#c", "github.com"),
            ("http://user:x@WWW.Example.com:8080/", "www.example.com"),
            ("example.com/login", "example.com"),
            ("https://ñandú.example", "xn--and-6ma2c.example"),
        ] {
            assert_eq!(site_of(web).as_deref(), Some(site), "{web}");
        }
        for web in [
            "",
            "localhost",
            "http://router/",
            "https://192.168.1.1",
            "https://[fe80::1]/",
            "https://nas.local",
            "https://intranet.company.lan.",
            "https://vault.example.test",
            "http://abc.onion",
            "androidapp://com.example.app",
            "ssh://example.com",
            "not a website",
        ] {
            assert_eq!(site_of(web), None, "{web}");
        }
    }

    #[test]
    fn each_server_has_its_own() {
        let own = Server::own("https://vault.example.test/bw").unwrap();
        for (s, web) in [
            (Server::bitwarden_com(), "https://icons.bitwarden.net"),
            (Server::bitwarden_eu(), "https://icons.bitwarden.eu"),
            (own, "https://vault.example.test/bw/icons"),
        ] {
            assert_eq!(s.icons(), web);
        }
    }

    #[test]
    fn without_token_and_within_size() {
        crate::runtime().unwrap().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let root = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                loop {
                    let (mut c, _) = listener.accept().await.unwrap();
                    let mut b = vec![0; 8192];
                    let n = c.read(&mut b).await.unwrap();
                    let p = String::from_utf8_lossy(&b[..n]).to_lowercase();
                    assert!(!p.contains("authorization"), "{p}");
                    let count = match &p[..8] {
                        "get /fin" => 10,
                        "get /lar" => MAX + 1,
                        _ => 0,
                    };
                    let state = if count == 0 { "404 no" } else { "200 yes" };
                    let r = format!("HTTP/1.1 {state}\r\nconnection: close\r\n\r\n");
                    let _ = c.write_all(r.as_bytes()).await;
                    let _ = c.write_all(&vec![7; count]).await;
                }
            });
            let client = bitwarden_core::Client::new(None);
            let conf = client.internal.get_api_configurations();
            let ask =
                async |what: &str| download(&conf.api_config, &format!("{root}/{what}")).await;
            assert_eq!(ask("fine").await.unwrap(), Some(vec![7; 10]));
            assert_eq!(ask("large").await.unwrap(), None);
            assert_eq!(ask("nothing").await.unwrap(), None);
            assert!(
                download(&conf.api_config, "http://example.com/x")
                    .await
                    .is_err()
            );
        });
    }
}
