//! Whether a password is in a known data breach. The SDK asks Have I Been Pwned with the first five
//! characters of its hash, and compares the rest here: neither the password nor its full hash
//! leaves. The request carries nothing about the account.

use anyhow::anyhow;
use bitwarden_pm::PasswordManagerClient;
use bitwarden_vault::{CipherId, CipherLoginDetails, CipherRiskOptions, ExposedPasswordResult};

use crate::{CoreError, CoreResult, Session};

impl Session {
    /// In how many breaches the password appears.
    pub async fn times_exposed(&self, password: &str) -> CoreResult<u32> {
        times_exposed(&self.pm, password, None).await
    }
}

async fn times_exposed(
    pm: &PasswordManagerClient,
    password: &str,
    service: Option<String>,
) -> CoreResult<u32> {
    let login = CipherLoginDetails {
        id: CipherId::new(uuid::Uuid::nil()),
        password: password.to_owned(),
        username: None,
    };
    let options = CipherRiskOptions {
        password_map: None,
        check_exposed: true,
        hibp_base_url: service,
    };
    let risk = pm.vault().cipher_risk();
    let risks = risk.compute_risk(vec![login], options).await;
    match risks
        .map_err(CoreError::wrap)?
        .pop()
        .map(|r| r.exposed_result)
    {
        Some(ExposedPasswordResult::Found(times)) => Ok(times),
        // An unanswered question must not look like good news.
        Some(ExposedPasswordResult::Error(m)) => Err(anyhow!(m).into()),
        Some(ExposedPasswordResult::NotChecked) | None => Err(anyhow!("not checked").into()),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// Answers once as the service does and returns what it was asked.
    async fn ask(password: &str, status: &str, body: &str) -> (CoreResult<u32>, String) {
        let service = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", service.local_addr().unwrap());
        let length = body.len();
        let answer = format!("HTTP/1.1 {status}\r\nContent-Length: {length}\r\n\r\n{body}");
        let asked = tokio::spawn(async move {
            let (mut c, _) = service.accept().await.unwrap();
            let mut data = vec![0; 4096];
            let n = c.read(&mut data).await.unwrap();
            c.write_all(answer.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&data[..n]).into_owned()
        });
        let pm = PasswordManagerClient::new(None);
        let r = times_exposed(&pm, password, Some(url)).await;
        (r, asked.await.unwrap())
    }

    #[test]
    fn only_five_characters_of_the_hash_leave() {
        // The SHA-1 of "password" is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
        let list = "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:6";
        crate::runtime().unwrap().block_on(async {
            let (times, asked) = ask("password", "200 OK", list).await;
            assert_eq!(times.unwrap(), 6);
            assert!(asked.starts_with("GET /range/5BAA6 HTTP/1.1"), "{asked}");
            assert!(!asked.contains("1E4C9") && !asked.contains("password"));
            let asked = asked.to_lowercase();
            assert!(!asked.contains("device") && !asked.contains("authorization"));

            let (times, _) = ask(
                "password",
                "200 OK",
                "0018A45C4D1DEF81644B54AB7F969B88D65:3",
            )
            .await;
            assert_eq!(times.unwrap(), 0);
            // If the service fails, it does not say the password is safe.
            assert!(
                ask("password", "503 Service Unavailable", "")
                    .await
                    .0
                    .is_err()
            );
        });
    }
}
