//! Recovery code, security keys and SSO.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};

use super::*;
use crate::{KeyChallenge, KeySignature, ToUnlock};

/// The same server as `LOCAL`: keys are registered for a name, not for a number.
const WITH_NAME: &str = "http://localhost:8087";
const WITH_SSO: &str = "http://127.0.0.1:8089";

fn b(d: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(d)
}

/// Sets up two-step login with an app and returns the seed.
async fn with_app(s: &Session, c: &MadeUpAccount) -> String {
    let r = json!({ "masterPasswordHash": password_hash_of(s, c).await });
    let d = direct(s, "POST", "/two-factor/get-authenticator", r).await;
    let seed = d["authenticator"]["key"].as_str().unwrap().to_owned();
    let code = generate_totp(seed.clone(), None).unwrap().code;
    let r =
        json!({ "key": seed, "token": code, "userVerificationToken": d["userVerificationToken"] });
    direct(s, "POST", "/two-factor/authenticator", r).await;
    seed
}

#[test]
#[ignore = "needs the test server"]
fn the_recovery_code_removes_two_step_login() {
    in_runtime(async {
        let c = register(false).await;
        let (one, two) = (Data::new(), Data::new());
        let a = log_in(&one.open(), &local(), &c).await;
        with_app(&a, &c).await;
        let r = json!({ "masterPasswordHash": password_hash_of(&a, &c).await });
        let r = direct(&a, "POST", "/two-factor/get-recover", r).await;
        let code = r["code"].as_str().unwrap().to_lowercase();

        let n = two.open();
        let r = n.log_in(&local(), &c.email, &c.password).await.unwrap();
        let Step::CodeNeeded(mut p) = r else {
            panic!("it should ask for a code")
        };
        let bad = p.reply_to(TwoStepMethod::Recovery, "abcd", false).await;
        fails_with!(bad, CoreError::Rejected(_));
        // It is written in groups of four.
        let groups: Vec<_> = code
            .as_bytes()
            .chunks(4)
            .map(|g| str::from_utf8(g).unwrap())
            .collect();
        let code = groups.join(" ");
        let r = p.reply_to(TwoStepMethod::Recovery, &code, false);
        let s = already_in(r.await.unwrap());
        s.sync(true).await.unwrap();
        // There is no two-step login any more.
        log_in(&Data::new().open(), &local(), &c).await;
    });
}

/// A fake security key.
struct FakeSecurityKey {
    secret_key: SigningKey,
    id: Vec<u8>,
}

impl FakeSecurityKey {
    fn new() -> Self {
        let randomness =
            |n: u8| Sha256::digest([uuid::Uuid::new_v4().as_bytes().as_slice(), &[n]].concat());
        Self {
            secret_key: SigningKey::from_slice(&randomness(0)).unwrap(),
            id: randomness(1).to_vec(),
        }
    }

    /// Site, "someone is present" and counter.
    fn state(site: &str, ticks: u8, account: u32) -> Vec<u8> {
        let mut d = Sha256::digest(site).to_vec();
        d.push(ticks);
        d.extend(account.to_be_bytes());
        d
    }

    /// The public part, written by hand in CBOR as the standard says.
    fn registry(&self, site: &str) -> Vec<u8> {
        let mut d = Self::state(site, 0x45, 0);
        d.extend([0; 16]);
        d.extend(u16::try_from(self.id.len()).unwrap().to_be_bytes());
        d.extend(&self.id);
        let point = self.secret_key.verifying_key().to_sec1_point(false);
        d.extend([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
        d.extend(point.x().unwrap());
        d.extend([0x22, 0x58, 32]);
        d.extend(point.y().unwrap());
        let mut r = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
        r.push(u8::try_from(d.len()).unwrap());
        r.extend(d);
        r
    }

    fn sign(&self, p: &KeyChallenge, account: u32) -> KeySignature {
        assert!(p.credential_ids.contains(&self.id));
        let authenticator = Self::state(&p.site, 0x05, account);
        let signed = [&authenticator[..], &Sha256::digest(&p.data)].concat();
        let signature: Signature = self.secret_key.sign(&signed);
        KeySignature {
            key: self.id.clone(),
            authenticator,
            signature: signature.to_der().as_bytes().to_vec(),
        }
    }
}

#[test]
#[ignore = "needs the test server"]
fn two_step_with_security_key() {
    in_runtime(async {
        let server = Server::own(WITH_NAME).unwrap();
        let c = register(false).await;
        let (one, two) = (Data::new(), Data::new());
        let a = log_in(&one.open(), &server, &c).await;
        let key = FakeSecurityKey::new();
        let r = json!({ "masterPasswordHash": password_hash_of(&a, &c).await });
        let r = direct(&a, "POST", "/two-factor/get-webauthn", r).await;
        let permission = r["userVerificationToken"].clone();
        let r = json!({ "userVerificationToken": permission });
        let r = direct(&a, "POST", "/two-factor/get-webauthn-challenge", r).await;
        let challenge = r["options"]["challenge"].as_str().unwrap();
        let data = json!({ "type": "webauthn.create", "challenge": challenge, "origin": WITH_NAME,
            "crossOrigin": false });
        let r = json!({
            "id": 1, "name": "fake", "userVerificationToken": permission,
            "deviceResponse": { "id": b(&key.id), "rawId": b(&key.id), "type": "public-key",
                "response": { "attestationObject": b(&key.registry("localhost")),
                    "clientDataJson": b(data.to_string().as_bytes()) } },
        });
        direct(&a, "POST", "/two-factor/webauthn", r).await;

        let n = two.open();
        let r = n.log_in(&server, &c.email, &c.password).await.unwrap();
        let Step::CodeNeeded(mut p) = r else {
            panic!("it should ask for the security key")
        };
        assert_eq!(
            p.methods(),
            [TwoStepMethod::SecurityKey, TwoStepMethod::Recovery]
        );
        // Another key's signature is not valid, and it can be tried again with another challenge.
        let first = p.ask_security_key().await.unwrap();
        let mut other = FakeSecurityKey::new();
        other.id = key.id.clone();
        let signature = other.sign(&first, 1);
        let bad = p.reply_with_key(&first, &signature, false);
        fails_with!(bad.await, CoreError::Rejected(_));
        let second = p.ask_security_key().await.unwrap();
        assert_ne!(first.data, second.data);
        let signature = key.sign(&second, 2);
        let r = p.reply_with_key(&second, &signature, true);
        let s = already_in(r.await.unwrap());
        s.sync(true).await.unwrap();
        s.log_out().await.unwrap();
        drop(s);
        // Remembered on this device.
        log_in(&n, &server, &c).await;
    });
}

async fn log_in_through_sso(n: &Engine, email: &str) -> CoreResult<Step> {
    let server = Server::own(WITH_SSO).unwrap();
    let e = n.log_in_with_sso(&server, email).await?;
    let address = e.address.clone();
    let reply_url = address.split("localhost%3A").nth(1).unwrap();
    let reply_url = format!("127.0.0.1:{}", &reply_url[..4]);
    let browser = async {
        // Neither a silent connection nor another page interrupts the wait.
        let _quiet = tokio::net::TcpStream::connect(&reply_url).await.unwrap();
        let foreign = format!("http://{reply_url}/?code=x&state=other");
        assert_eq!(reqwest::get(foreign).await.unwrap().status(), 404);
        test_accounts::identify(&address, email).await;
    };
    tokio::join!(e.wait_for(), browser).0
}

#[track_caller]
fn to_open(p: Step) -> ToUnlock {
    let Step::PasswordNeeded(p) = p else {
        panic!("it should ask for the password")
    };
    *p
}

#[test]
#[ignore = "needs the test server"]
fn log_in_with_the_company_account() {
    in_runtime(async {
        let c = register_at(WITH_SSO, false).await;
        let data = Data::new();
        let n = data.open();
        let p = to_open(log_in_through_sso(&n, &c.email).await.unwrap());
        // There is nothing on disk yet, and the password can be corrected.
        assert!(n.accounts().unwrap().is_empty());
        fails_with!(p.open("is not this one").await, CoreError::WrongPassword);
        assert!(n.accounts().unwrap().is_empty());
        let s = p.open(&c.password).await.unwrap();
        s.sync(true).await.unwrap();
        s.lock().await;
        s.unlock(&c.password).await.unwrap();

        // With two-step login, after coming back from the browser.
        let seed = with_app(&s, &c).await;
        let other = Data::new();
        let other = other.open();
        let Step::CodeNeeded(mut p) = log_in_through_sso(&other, &c.email).await.unwrap() else {
            panic!("it should ask for a code")
        };
        let when = chrono::Utc::now() + chrono::Duration::seconds(30);
        let code = generate_totp(seed, Some(when)).unwrap().code;
        let r = p.reply_to(TwoStepMethod::App, &code, false).await.unwrap();
        let s = to_open(r.unwrap()).open(&c.password).await.unwrap();
        s.sync(true).await.unwrap();

        // Someone without an account: the company knows them, but there is no master password.
        let new = format!("new-{}@example.test", uuid::Uuid::new_v4().simple());
        let empty = Data::new();
        let r = log_in_through_sso(&empty.open(), &new).await;
        fails_with!(r, CoreError::NoMasterPassword);
    });
}
