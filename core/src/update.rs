//! Looking for a new version and downloading it. Only the one signed by the publisher is accepted.
//!
//! The signature is that of `ssh-keygen -Y sign`, checked by the same component that reads SSH
//! keys. `version.json` is what is signed, with the version and the program's hash: this way nobody
//! can pass off an old version as a new one.

use anyhow::{Context, bail, ensure};
use reqwest::{Client, Url};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use ssh_key::{PublicKey, SshSig};

use crate::{CoreError, CoreResult};

/// So that a signature made for something else is not valid here.
const PURPOSE: &str = "update";
const MAX_MANIFEST: usize = 64 * 1024;
const MAX_PROGRAM: usize = 300 * 1024 * 1024;

#[derive(Deserialize)]
struct Manifest {
    version: String,
    file: String,
    sha256: String,
}

/// A version newer than this one, with the signature already checked.
pub struct NewVersion {
    pub version: String,
    file: Url,
    sha256: String,
    http: Client,
}

/// Checks at `site`, which ends in `/`, whether there is something newer than `current`.
pub async fn find_update(site: &str, key: &str, current: &str) -> CoreResult<Option<NewVersion>> {
    search(site, key, current).await.map_err(CoreError::Other)
}

async fn search(site: &str, key: &str, current: &str) -> anyhow::Result<Option<NewVersion>> {
    let key = PublicKey::from_openssh(key.trim()).context("the signing key is not valid")?;
    let site = Url::parse(site)?;
    let http = bitwarden_api_base::new_http_client_builder()
        .user_agent(crate::USER_AGENT)
        .https_only(site.scheme() == "https")
        // GitHub serves the files from another address.
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()?;
    let manifest = download(&http, site.join("version.json")?, MAX_MANIFEST).await?;
    let signature = download(&http, site.join("version.json.sig")?, MAX_MANIFEST).await?;
    let signature = SshSig::from_pem(&signature).context("the signature cannot be parsed")?;
    key.verify(PURPOSE, &manifest, &signature)
        .context("the signature of the new version is not valid")?;
    let manifest: Manifest = serde_json::from_slice(&manifest)?;
    if numbers(&manifest.version)? <= numbers(current)? {
        return Ok(None);
    }
    Ok(Some(NewVersion {
        version: manifest.version,
        file: site.join(&manifest.file)?,
        sha256: manifest.sha256,
        http,
    }))
}

impl NewVersion {
    /// The new program, if it is the one that was signed.
    pub async fn download(&self) -> CoreResult<Vec<u8>> {
        let r = download(&self.http, self.file.clone(), MAX_PROGRAM).await;
        let program = r.map_err(CoreError::Other)?;
        let hash: String = Sha256::digest(&program)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if hash != self.sha256.to_lowercase() {
            return Err(CoreError::Other(anyhow::anyhow!(
                "the new version arrived corrupted"
            )));
        }
        Ok(program)
    }
}

async fn download(http: &Client, url: Url, max: usize) -> anyhow::Result<Vec<u8>> {
    let mut r = http.get(url).send().await?.error_for_status()?;
    let mut everything = Vec::new();
    while let Some(chunk) = r.chunk().await? {
        ensure!(everything.len() + chunk.len() <= max, "it is too large");
        everything.extend_from_slice(&chunk);
    }
    Ok(everything)
}

fn numbers(version: &str) -> anyhow::Result<[u32; 3]> {
    let parts: Result<Vec<u32>, _> = version.split('.').map(str::parse).collect();
    match parts.ok().and_then(|p| p.try_into().ok()) {
        Some(n) => Ok(n),
        None => bail!("the version «{version}» cannot be parsed"),
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Arc, sync::Mutex};

    use ssh_key::{HashAlg, LineEnding, PrivateKey};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    type Files = Arc<Mutex<HashMap<&'static str, Vec<u8>>>>;

    async fn serve_requests(files: Files) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let site = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut c, _)) = listener.accept().await {
                let mut b = vec![0; 4096];
                let n = c.read(&mut b).await.unwrap();
                let asks = String::from_utf8_lossy(&b[..n]).into_owned();
                let path = asks.split(' ').nth(1).unwrap_or("/")[1..].to_owned();
                let r = files.lock().unwrap().get(&*path).cloned();
                let state = if r.is_some() { "200 OK" } else { "404 No" };
                let body = r.unwrap_or_default();
                let head = format!(
                    "HTTP/1.1 {state}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = c.write_all(&[head.as_bytes(), &body].concat()).await;
            }
        });
        site
    }

    #[test]
    fn only_newer_and_signed_is_accepted() {
        crate::runtime().unwrap().block_on(async {
            let files = Files::default();
            let site = serve_requests(files.clone()).await;
            let theirs =
                PrivateKey::from_openssh(crate::create_ssh_key().unwrap().private_key).unwrap();
            let other =
                PrivateKey::from_openssh(crate::create_ssh_key().unwrap().private_key).unwrap();
            let public_key = theirs.public_key().to_openssh().unwrap();
            let hash: String = Sha256::digest(b"program")
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let manifest = |v: &str| {
                format!(r#"{{"version":"{v}","file":"a.exe","sha256":"{hash}"}}"#).into_bytes()
            };
            let put = |manifest: Vec<u8>, signed: &[u8], with: &PrivateKey, purpose: &str| {
                let f = with.sign(purpose, HashAlg::Sha512, signed).unwrap();
                let f = f.to_pem(LineEnding::LF).unwrap().into_bytes();
                let mut a = files.lock().unwrap();
                a.insert("version.json", manifest);
                a.insert("version.json.sig", f);
            };
            let search = async || find_update(&site, &public_key, "1.2.3").await;

            assert!(search().await.is_err());
            for (version, any) in [("1.2.3", false), ("1.2.2", false), ("1.10.0", true)] {
                put(manifest(version), &manifest(version), &theirs, PURPOSE);
                assert_eq!(search().await.unwrap().is_some(), any, "{version}");
            }
            // What someone else signed, for something else, or changed afterwards.
            let (stale, new) = (manifest("1.0.0"), manifest("2.0.0"));
            put(new.clone(), &new, &other, PURPOSE);
            assert!(search().await.is_err());
            put(new.clone(), &new, &theirs, "git");
            assert!(search().await.is_err());
            put(new.clone(), &stale, &theirs, PURPOSE);
            assert!(search().await.is_err());

            put(new.clone(), &new, &theirs, PURPOSE);
            let n = search().await.unwrap().unwrap();
            assert_eq!(n.version, "2.0.0");
            assert!(n.download().await.is_err());
            files.lock().unwrap().insert("a.exe", b"other".to_vec());
            assert!(n.download().await.is_err());
            files.lock().unwrap().insert("a.exe", b"program".to_vec());
            assert_eq!(n.download().await.unwrap(), b"program");
        });
    }
}
