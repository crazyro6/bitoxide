//! Tests against a compatible server on this computer, always with made-up accounts:
//! `cargo test -- --ignored`.

use std::{
    future::Future,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bitwarden_api_api::models::SyncResponseModel;
use bitwarden_auth::{AuthClientExt, registration::UserMasterPasswordRegistrationRequest};
use bitwarden_core::key_management::MasterPasswordAuthenticationData;
use bitwarden_crypto::Kdf;
use bitwarden_vault::*;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};

use crate::{storage::LoginCredential, *};

const LOCAL: &str = "http://127.0.0.1:8087";

fn random() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Each test has its folder and deletes it at the end.
struct Data(PathBuf);

impl Data {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("core-test-{}", random())))
    }

    fn open(&self) -> Engine {
        Engine::open(&self.0).unwrap()
    }

    fn files(&self) -> Vec<PathBuf> {
        let inside = |c: PathBuf| std::fs::read_dir(c).unwrap().map(|a| a.unwrap().path());
        inside(self.0.clone())
            .chain(inside(self.0.join("accounts")))
            .filter(|r| r.is_file())
            .collect()
    }
}

impl Drop for Data {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The way the interface does it: each task on the runtime threads.
fn in_runtime(f: impl Future<Output = ()> + Send + 'static) {
    let m = runtime().unwrap();
    m.block_on(m.spawn(f)).unwrap();
}

struct MadeUpAccount {
    email: String,
    password: String,
}

async fn register(new_encryption: bool) -> MadeUpAccount {
    register_at(LOCAL, new_encryption).await
}

async fn register_at(root: &str, new_encryption: bool) -> MadeUpAccount {
    let c = MadeUpAccount {
        email: format!("test-{}@example.test", random()),
        password: format!("ñ€ {}", random()),
    };
    let sdk = bitwarden_core::Client::new(Some(bitwarden_core::ClientSettings {
        identity_url: format!("{root}/identity"),
        api_url: format!("{root}/api"),
        ..Default::default()
    }));
    let permission = test_accounts::permission(root, &c.email).await;
    if new_encryption {
        sdk.auth_new()
            .registration()
            .post_keys_for_user_password_registration(UserMasterPasswordRegistrationRequest {
                email: c.email.clone(),
                salt: c.email.clone(),
                master_password: c.password.clone(),
                master_password_hint: None,
                email_verification_token: Some(permission),
                sales_assisted_token: None,
                organization_user_id: None,
                org_invite_token: None,
                org_sponsored_free_family_plan_token: None,
                accept_emergency_access_invite_token: None,
                accept_emergency_access_id: None,
                provider_invite_token: None,
                provider_user_id: None,
                open_org_invite: None,
            })
            .await
            .unwrap();
        return c;
    }
    test_accounts::register(root, &c.email, &c.password, &permission).await;
    c
}

/// The session given by the last code.
fn already_in(p: Option<Step>) -> Session {
    let Some(Step::LoggedIn(s)) = p else {
        panic!("did not log in")
    };
    *s
}

async fn log_in(n: &Engine, s: &Server, c: &MadeUpAccount) -> Session {
    match n.log_in(s, &c.email, &c.password).await.unwrap() {
        Step::LoggedIn(s) => *s,
        Step::CodeNeeded(p) => panic!("a code was not expected: {:?}", p.methods()),
        Step::PasswordNeeded(_) => panic!("SSO was not expected"),
    }
}

fn local() -> Server {
    Server::own(LOCAL).unwrap()
}

/// Direct request to the server, for what the core does not do.
async fn direct(s: &Session, method: &str, path: &str, body: Value) -> Value {
    let api = s.test_account().get().await.server.api.clone();
    let r = reqwest::Client::new()
        .request(method.parse().unwrap(), format!("{api}{path}"))
        .bearer_auth(s.tokens.get(None).await.unwrap().as_str())
        .json(&body)
        .send()
        .await
        .unwrap();
    let state = r.status();
    let text = r.text().await.unwrap();
    assert!(state.is_success(), "{path} {state} {text}");
    serde_json::from_str(&text).unwrap_or(Value::Null)
}

fn password_hash(c: &MadeUpAccount, kdf: &Kdf) -> String {
    MasterPasswordAuthenticationData::derive(&c.password, kdf, &c.email)
        .unwrap()
        .master_password_authentication_hash
        .to_string()
}

async fn password_hash_of(s: &Session, c: &MadeUpAccount) -> String {
    let kdf = s.pm.0.auth().prelogin(c.email.clone()).await.unwrap();
    password_hash(c, &kdf)
}

fn new(name: &str, item_type: CipherViewType) -> CipherCreateRequest {
    CipherCreateRequest {
        organization_id: None,
        collection_ids: vec![],
        folder_id: None,
        name: name.into(),
        notes: Some("line 1\nline 2 🔐".into()),
        favorite: false,
        reprompt: CipherRepromptType::None,
        r#type: item_type,
        fields: vec![],
        archived_date: None,
    }
}

fn login(password: &str) -> CipherViewType {
    CipherViewType::Login(LoginView {
        username: Some("made.up.user".into()),
        password: Some(password.into()),
        password_revision_date: None,
        uris: Some(vec![LoginUriView {
            uri: Some("https://example.test/login?a=1&b=ñ".into()),
            r#match: Some(UriMatchType::Host),
            uri_checksum: None,
        }]),
        totp: Some("JBSWY3DPEHPK3PXP".into()),
        autofill_on_page_load: Some(true),
        http_authentication_enabled: None,
        fido2_credentials: None,
    })
}

/// Middleman that can be cut off, to simulate having no network.
struct Cut(Arc<AtomicBool>, String);

impl Cut {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let cut_off = Arc::new(AtomicBool::new(false));
        let c = cut_off.clone();
        tokio::spawn(async move {
            loop {
                let (mut a, _) = listener.accept().await.unwrap();
                let c = c.clone();
                tokio::spawn(async move {
                    if c.load(Ordering::Relaxed) {
                        return;
                    }
                    let mut b = TcpStream::connect("127.0.0.1:8087").await.unwrap();
                    let watch = async {
                        while !c.load(Ordering::Relaxed) {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
                        () = watch => {}
                    }
                });
            }
        });
        Self(cut_off, address)
    }

    async fn cut(&self, yes: bool) {
        self.0.store(yes, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

macro_rules! fails_with {
    ($r:expr, $p:pat) => {
        match $r {
            Err($p) => {}
            Err(e) => panic!("another error: {e:?}"),
            Ok(_) => panic!("it should fail"),
        }
    };
}

async fn locking_and_offline(new_encryption: bool) {
    let c = register(new_encryption).await;
    let folder = Data::new();
    let network = Cut::new().await;
    let server = Server::own(&network.1).unwrap();
    let n = folder.open();
    fails_with!(Engine::open(&folder.0), CoreError::InUse);

    let bad = n.log_in(&server, &c.email, "wrong").await;
    fails_with!(bad, CoreError::Rejected(_));
    assert!(n.accounts().unwrap().is_empty());

    let s = log_in(&n, &server, &c).await;
    let user = s.user();
    fails_with!(n.reopen(user).await, CoreError::InUse);
    let (secret, name) = (random(), random());
    let created = s.create(new(&name, login(&secret))).await.unwrap();
    let id = created.id.unwrap();
    assert_eq!(s.sync(false).await.unwrap(), SyncOutcome::Updated);
    assert_eq!(s.sync(false).await.unwrap(), SyncOutcome::NoChanges);

    s.check_password(&c.password).await.unwrap();
    fails_with!(s.check_password("wrong").await, CoreError::WrongPassword);
    s.lock().await;
    assert!(s.locked());
    fails_with!(s.items().await, CoreError::Locked);
    fails_with!(s.item(id).await, CoreError::Locked);
    fails_with!(s.folders().await, CoreError::Locked);
    fails_with!(s.create(new("x", login("y"))).await, CoreError::Locked);
    fails_with!(s.edit(&created, created.clone()).await, CoreError::Locked);
    fails_with!(s.unlock("wrong").await, CoreError::WrongPassword);
    fails_with!(s.unlock("").await, CoreError::WrongPassword);
    assert!(s.locked());
    // A locked one also receives changes: they are only stored encrypted.
    assert_eq!(s.sync(true).await.unwrap(), SyncOutcome::Updated);
    s.unlock(&c.password).await.unwrap();
    assert_eq!(s.item(id).await.unwrap().view.name, name);

    // The program is closed and opened without a network.
    let token = s.tokens.get(None).await.unwrap();
    drop(s);
    drop(n);
    network.cut(true).await;
    for a in folder.files().iter().filter(|a| !a.ends_with("in-use")) {
        let disk = std::fs::read(a).unwrap();
        for text in [
            secret.as_str(),
            name.as_str(),
            c.password.as_str(),
            token.as_str(),
            "made.up.user",
        ] {
            let any = disk.windows(text.len()).any(|v| v == text.as_bytes());
            assert!(!any, "there is unencrypted data in {}", a.display());
        }
    }
    let n = folder.open();
    let saved = n.accounts().unwrap().remove(0).unwrap();
    assert_eq!((saved.user, saved.email), (user, c.email.clone()));
    let s = n.reopen(user).await.unwrap();
    assert!(s.locked());
    fails_with!(s.unlock("wrong").await, CoreError::WrongPassword);
    s.unlock(&c.password).await.unwrap();
    let e = s.item(id).await.unwrap().view;
    assert_eq!(e.login.as_ref().unwrap().password.as_ref(), Some(&secret));
    fails_with!(s.sync(false).await, CoreError::Offline);
    fails_with!(s.create(new("x", login("y"))).await, CoreError::Offline);
    fails_with!(s.edit(&e, e.clone()).await, CoreError::Offline);
    fails_with!(s.move_to_trash(vec![id]).await, CoreError::Offline);
    assert_eq!(s.items().await.unwrap().items.len(), 1);

    // The network comes back without having to do anything.
    network.cut(false).await;
    s.sync(false).await.unwrap();
    s.log_out().await.unwrap();
    drop(s);
    assert!(n.accounts().unwrap().is_empty());
    let remaining = folder.files();
    assert_eq!(remaining.len(), 2, "{remaining:?}");
    fails_with!(n.reopen(user).await, CoreError::NotFound);
}

#[test]
#[ignore = "needs the local server"]
fn locking_and_offline_old() {
    in_runtime(locking_and_offline(false));
}

#[test]
#[ignore = "needs the local server"]
fn locking_and_offline_new() {
    in_runtime(locking_and_offline(true));
}

#[test]
#[ignore = "needs the local server"]
fn the_session_renews_itself() {
    in_runtime(async {
        let c = register(true).await;
        let folder = Data::new();
        let n = folder.open();
        let s = Arc::new(log_in(&n, &local(), &c).await);

        // Expired according to the clock, with several requests at once.
        let file = s.test_account();
        file.change(|c| c.token.expires = 0).await.unwrap();
        let jobs: Vec<_> = (0..5)
            .map(|_| {
                let s = s.clone();
                tokio::spawn(async move { s.sync(true).await.unwrap() })
            })
            .collect();
        for t in jobs {
            t.await.unwrap();
        }
        assert!(file.get().await.token.expires > chrono::Utc::now().timestamp());

        // Voided by the server ahead of time.
        file.change(|c| c.token.access = "a.b.c".to_owned().into())
            .await
            .unwrap();
        s.sync(true).await.unwrap();

        // The renewal is no longer valid.
        file.change(|c| {
            c.token.expires = 0;
            c.token.credential = LoginCredential::Refresh("made-up".to_owned().into());
        })
        .await
        .unwrap();
        fails_with!(s.sync(true).await, CoreError::SessionExpired);
        fails_with!(
            s.create(new("x", login("y"))).await,
            CoreError::SessionExpired
        );
        // What was there can still be read.
        s.items().await.unwrap();
    });
}

#[test]
#[ignore = "needs the local server"]
fn logs_in_with_api_key() {
    in_runtime(async {
        let c = register(true).await;
        let (one, two) = (Data::new(), Data::new());
        let a = log_in(&one.open(), &local(), &c).await;
        let r = json!({ "masterPasswordHash": password_hash_of(&a, &c).await });
        let api = direct(&a, "POST", "/accounts/api-key", r).await;
        let (id, secret) = (
            format!("user.{}", a.user()),
            api["apiKey"].as_str().unwrap(),
        );
        let n = two.open();
        let s = local();
        fails_with!(
            n.log_in_with_api_key(&s, &id, "fake", &c.password).await,
            CoreError::Rejected(_)
        );
        let bad = n.log_in_with_api_key(&s, &id, secret, "wrong").await;
        fails_with!(bad, CoreError::WrongPassword);
        assert!(n.accounts().unwrap().is_empty());
        let b = n
            .log_in_with_api_key(&s, &id, secret, &c.password)
            .await
            .unwrap();
        a.create(new("from A", login("x"))).await.unwrap();
        b.test_account()
            .change(|c| c.token.expires = 0)
            .await
            .unwrap();
        b.sync(false).await.unwrap();
        assert_eq!(b.items().await.unwrap().items[0].view.name, "from A");
    });
}

#[test]
#[ignore = "needs the local server"]
fn two_step_with_app_and_remember_device() {
    in_runtime(async {
        let c = register(false).await;
        let (one, two) = (Data::new(), Data::new());
        let a = log_in(&one.open(), &local(), &c).await;
        let r = json!({ "masterPasswordHash": password_hash_of(&a, &c).await });
        let d = direct(&a, "POST", "/two-factor/get-authenticator", r).await;
        let seed = d["authenticator"]["key"].as_str().unwrap().to_owned();
        let code = |more: i64| {
            let when = chrono::Utc::now() + chrono::Duration::seconds(more);
            generate_totp(seed.clone(), Some(when)).unwrap().code
        };
        let r = json!({ "key": seed, "token": code(0), "userVerificationToken": d["userVerificationToken"] });
        direct(&a, "POST", "/two-factor/authenticator", r).await;

        let n = two.open();
        let Step::CodeNeeded(mut p) = n.log_in(&local(), &c.email, &c.password).await.unwrap()
        else {
            panic!("it should ask for a code")
        };
        assert_eq!(p.methods(), [TwoStepMethod::App, TwoStepMethod::Recovery]);
        fails_with!(
            p.reply_to(TwoStepMethod::App, "000000", false).await,
            CoreError::Rejected(_)
        );
        assert!(n.accounts().unwrap().is_empty());
        // The server does not accept the same code twice: the next period's is used.
        let good = code(30);
        let with_space = format!(" {} {} ", &good[..3], &good[3..]);
        let s = already_in(
            p.reply_to(TwoStepMethod::App, &with_space, true)
                .await
                .unwrap(),
        );
        s.log_out().await.unwrap();
        drop(s);
        // Remembered: it no longer asks on this device, and on another it does.
        let s = log_in(&n, &local(), &c).await;
        drop(s);
        let other = Data::new();
        let r = other
            .open()
            .log_in(&local(), &c.email, &c.password)
            .await
            .unwrap();
        assert!(matches!(r, Step::CodeNeeded(_)));
        // A permission that is no longer valid is forgotten and the code is asked for again.
        n.0.device
            .change(|e| {
                e.remembered
                    .values_mut()
                    .for_each(|v| *v = "x".to_owned().into())
            })
            .await
            .unwrap();
        let r = n.log_in(&local(), &c.email, &c.password).await.unwrap();
        assert!(matches!(r, Step::CodeNeeded(_)));
        assert!(n.0.device.get().await.remembered.is_empty());
    });
}

/// The six-digit code from the last email.
async fn code_from_mail() -> String {
    let mut before = String::new();
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let text = reqwest::get("http://127.0.0.1:2526")
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let code = text
            .split(|c: char| !c.is_ascii_alphanumeric())
            .find(|p| p.len() == 6 && p.bytes().all(|b| b.is_ascii_digit()));
        // Two equal readings: nothing is arriving any more.
        match code {
            Some(c) if c == before => return before,
            Some(c) => before = c.to_owned(),
            None => {}
        }
    }
    panic!("the email does not arrive")
}

#[test]
#[ignore = "needs the local server with email"]
fn two_step_by_email() {
    in_runtime(async {
        let root = "http://127.0.0.1:8088";
        let server = Server::own(root).unwrap();
        let c = register_at(root, true).await;
        let (one, two) = (Data::new(), Data::new());
        let a = log_in(&one.open(), &server, &c).await;
        let r = json!({ "masterPasswordHash": password_hash_of(&a, &c).await });
        let d = direct(&a, "POST", "/two-factor/get-email", r).await;
        let mut r =
            json!({ "email": c.email, "userVerificationToken": d["userVerificationToken"] });
        direct(&a, "POST", "/two-factor/send-email", r.clone()).await;
        r["token"] = code_from_mail().await.into();
        direct(&a, "PUT", "/two-factor/email", r).await;

        let n = two.open();
        let Step::CodeNeeded(mut p) = n.log_in(&server, &c.email, &c.password).await.unwrap()
        else {
            panic!("it should ask for a code")
        };
        assert_eq!(p.methods(), [TwoStepMethod::Email, TwoStepMethod::Recovery]);
        tokio::time::sleep(Duration::from_secs(1)).await;
        p.send_email().await.unwrap();
        fails_with!(
            p.reply_to(TwoStepMethod::Email, "000000", false).await,
            CoreError::Rejected(_)
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        let code = code_from_mail().await;
        let s = already_in(
            p.reply_to(TwoStepMethod::Email, &code, false)
                .await
                .unwrap(),
        );
        s.sync(true).await.unwrap();
    });
}

/// The local server does not do this check, so a middleman imitates it with the official one's
/// responses.
#[test]
#[ignore = "needs the local server"]
fn new_device_code() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    in_runtime(async {
        let c = register(false).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Server::own(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut a, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut read_data = Vec::new();
                    // One request per connection: enough for the login.
                    while a.read_buf(&mut read_data).await.unwrap() > 0 {
                        let text = String::from_utf8_lossy(&read_data).to_lowercase();
                        let Some((head, body)) = text.split_once("\r\n\r\n") else {
                            continue;
                        };
                        let length = head
                            .split("content-length: ")
                            .nth(1)
                            .map_or(0, |l| l.split("\r\n").next().unwrap().parse().unwrap());
                        if body.len() >= length {
                            break;
                        }
                    }
                    let text = String::from_utf8_lossy(&read_data);
                    let missing = |reason: &str| {
                        let r = json!({"error": "device_error", "error_description": "x",
                            "ErrorModel": {"Message": reason, "Object": "error"}});
                        let r = r.to_string();
                        format!(
                            "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\n\
                             content-length: {}\r\nconnection: close\r\n\r\n{r}",
                            r.len()
                        )
                    };
                    if text.contains("/connect/token") && !text.contains("newDeviceOtp=123456") {
                        let reason = if text.contains("newDeviceOtp=") {
                            "invalid new device otp"
                        } else {
                            "new device verification required"
                        };
                        a.write_all(missing(reason).as_bytes()).await.unwrap();
                        return;
                    }
                    let mut b = TcpStream::connect("127.0.0.1:8087").await.unwrap();
                    // The connection must not be reused, or we would not see the next request.
                    let text = text.replacen("\r\n", "\r\nconnection: close\r\n", 1);
                    b.write_all(text.as_bytes()).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                });
            }
        });
        let data = Data::new();
        let n = data.open();
        let Step::CodeNeeded(mut p) = n.log_in(&server, &c.email, &c.password).await.unwrap()
        else {
            panic!("it should ask for a code")
        };
        assert_eq!(p.methods(), [TwoStepMethod::NewDevice]);
        let bad = p.reply_to(TwoStepMethod::NewDevice, "000000", false).await;
        fails_with!(bad, CoreError::Rejected(_));
        let ok = p
            .reply_to(TwoStepMethod::NewDevice, "123456", false)
            .await
            .unwrap();
        assert!(!already_in(ok).locked());
    });
}

async fn another_device(new_encryption: bool) {
    let c = register(new_encryption).await;
    let (one, two) = (Data::new(), Data::new());
    let a = log_in(&one.open(), &local(), &c).await;
    a.create(new("secret_key", login("x"))).await.unwrap();
    let n = two.open();
    fails_with!(
        n.ask_other_device(&local(), &c.email).await,
        CoreError::Rejected(_)
    );
    log_in(&n, &local(), &c).await.log_out().await.unwrap();

    let p = n.ask_other_device(&local(), &c.email).await.unwrap();
    assert!(p.check().await.unwrap().is_none());
    let s = a.login_requests().await.unwrap();
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].fingerprint, p.fingerprint);
    assert_eq!(p.fingerprint.split('-').count(), 5);
    a.reply_with(&s[0], false).await.unwrap();
    // This server deletes the rejected request; the official one answers no.
    fails_with!(
        p.check().await,
        CoreError::Rejected(_) | CoreError::NotFound
    );

    let p = n.ask_other_device(&local(), &c.email).await.unwrap();
    let s = a.login_requests().await.unwrap();
    a.reply_with(&s[0], true).await.unwrap();
    let Some(Step::LoggedIn(b)) = p.check().await.unwrap() else {
        panic!("it should log in")
    };
    b.sync(false).await.unwrap();
    assert_eq!(b.items().await.unwrap().items[0].view.name, "secret_key");
    // Afterwards it is unlocked with the password, as always.
    b.lock().await;
    fails_with!(b.unlock("wrong").await, CoreError::WrongPassword);
    b.unlock(&c.password).await.unwrap();
}

#[test]
#[ignore = "needs the local server"]
fn logs_in_with_approval_from_another_device() {
    in_runtime(async {
        another_device(false).await;
        another_device(true).await;
    });
}

async fn wait_for(e: &mut Listener) -> Notification {
    tokio::time::timeout(Duration::from_secs(10), e.next())
        .await
        .expect("the notification does not arrive")
        .unwrap()
}

#[test]
#[ignore = "needs the local server"]
fn notifications_arrive_right_away() {
    in_runtime(async {
        let c = register(true).await;
        let (one, two) = (Data::new(), Data::new());
        let network = Cut::new().await;
        let a = log_in(&one.open(), &local(), &c).await;
        let n = two.open();
        let b = log_in(&n, &Server::own(&network.1).unwrap(), &c).await;
        let (mut ea, mut eb) = (a.listen().await, b.listen().await);
        assert_eq!(wait_for(&mut ea).await, Notification::Connected);
        assert_eq!(wait_for(&mut eb).await, Notification::Connected);
        b.sync(true).await.unwrap();

        let before = std::time::Instant::now();
        let e = a.create(new("new", login("x"))).await.unwrap();
        assert_eq!(wait_for(&mut eb).await, Notification::Changes);
        b.sync(true).await.unwrap();
        assert_eq!(b.items().await.unwrap().items.len(), 1);
        println!("from saving on A to seeing it on B: {:?}", before.elapsed());

        // What one does oneself does not come back as a notification.
        let own = tokio::time::timeout(Duration::from_millis(500), ea.next()).await;
        assert!(own.is_err(), "{own:?}");

        // If it is cut off, it comes back by itself.
        network.cut(true).await;
        assert_eq!(wait_for(&mut eb).await, Notification::Disconnected);
        network.cut(false).await;
        assert_eq!(wait_for(&mut eb).await, Notification::Connected);
        a.move_to_trash(vec![e.id.unwrap()]).await.unwrap();
        assert_eq!(wait_for(&mut eb).await, Notification::Changes);
        // This server does not say who did an operation on several items.
        assert_eq!(wait_for(&mut ea).await, Notification::Changes);

        let _p = n.ask_other_device(&local(), &c.email).await.unwrap();
        assert_eq!(wait_for(&mut ea).await, Notification::LoginRequested);

        // Close every session from somewhere else.
        while tokio::time::timeout(Duration::from_millis(500), eb.next())
            .await
            .is_ok()
        {}
        let r = json!({ "masterPasswordHash": password_hash_of(&a, &c).await });
        direct(&a, "POST", "/accounts/security-stamp", r).await;
        assert_eq!(wait_for(&mut eb).await, Notification::LogOut);
        fails_with!(b.sync(true).await, CoreError::SessionExpired);
    });
}

fn date(t: &str) -> Option<chrono::NaiveDate> {
    Some(t.parse().unwrap())
}

fn all_item_types() -> Vec<(&'static str, CipherViewType)> {
    let t = |t: &str| Some(format!("{t} ñ€🔐"));
    // Test key generated for this, it opens nothing.
    let ssh = bitwarden_ssh();
    vec![
        ("login", login("password ñ€🔐\"\\")),
        (
            "note",
            CipherViewType::SecureNote(SecureNoteView {
                r#type: SecureNoteType::Generic,
            }),
        ),
        (
            "card",
            CipherViewType::Card(CardView {
                cardholder_name: t("Cardholder"),
                exp_month: Some("9".into()),
                exp_year: Some("2031".into()),
                code: Some("000".into()),
                brand: Some("Visa".into()),
                number: Some("4000000000000000".into()),
            }),
        ),
        (
            "identity",
            CipherViewType::Identity(IdentityView {
                title: Some("Mx".into()),
                first_name: t("First"),
                middle_name: t("Second"),
                last_name: t("Surname"),
                address1: t("Street"),
                address2: t("Floor"),
                address3: t("Door"),
                city: t("City"),
                state: t("Province"),
                postal_code: Some("00000".into()),
                country: Some("ES".into()),
                company: t("Company"),
                email: Some("identity@example.test".into()),
                phone: Some("000".into()),
                ssn: Some("000".into()),
                username: t("user"),
                passport_number: Some("X0".into()),
                license_number: Some("L0".into()),
            }),
        ),
        ("ssh", CipherViewType::SshKey(ssh)),
        (
            "bank",
            CipherViewType::BankAccount(BankAccountView {
                bank_name: t("Bank"),
                name_on_account: t("Cardholder"),
                account_type: Some("checking".into()),
                account_number: Some("0001".into()),
                routing_number: Some("0002".into()),
                branch_number: Some("0003".into()),
                pin: Some("0000".into()),
                swift_code: Some("XXXXXXXX".into()),
                iban: Some("ES00".into()),
                bank_contact_phone: Some("000".into()),
            }),
        ),
        (
            "license",
            CipherViewType::DriversLicense(DriversLicenseView {
                first_name: t("First"),
                middle_name: t("Second"),
                last_name: t("Surname"),
                date_of_birth: date("1990-02-28"),
                license_number: Some("L0".into()),
                issuing_country: Some("ES".into()),
                issuing_state: t("Province"),
                issue_date: date("2020-01-01"),
                expiration_date: date("2030-12-31"),
                issuing_authority: t("Authority"),
                license_class: Some("B".into()),
            }),
        ),
        (
            "passport",
            CipherViewType::Passport(PassportView {
                surname: t("Surname"),
                given_name: t("First"),
                date_of_birth: date("1990-02-28"),
                sex: Some("X".into()),
                birth_place: t("City"),
                nationality: Some("ES".into()),
                issuing_country: Some("ES".into()),
                passport_number: Some("X0".into()),
                passport_type: Some("P".into()),
                national_identification_number: Some("000".into()),
                issuing_authority: t("Authority"),
                issue_date: date("2020-01-01"),
                expiration_date: date("2030-12-31"),
            }),
        ),
    ]
}

fn bitwarden_ssh() -> SshKeyView {
    SshKeyView {
        private_key: "made-up private key\nsecond line\n".into(),
        public_key: "ssh-ed25519 AAAA made-up".into(),
        fingerprint: "SHA256:made-up".into(),
    }
}

/// What a person sees, without the dates or the item's own key.
fn content(v: &CipherView) -> Value {
    let mut v = serde_json::to_value(v).unwrap();
    for remove in [
        "revisionDate",
        "creationDate",
        "key",
        "localData",
        "permissions",
        "deletedDate",
    ] {
        v.as_object_mut().unwrap().remove(remove);
    }
    // Depending on the encryption, what is empty arrives as an empty list, as null or not at all.
    v.as_object_mut()
        .unwrap()
        .retain(|_, v| !v.is_null() && *v != json!([]));
    v
}

fn equal(a: &CipherView, b: &CipherView, name: &str) {
    let (a, b) = (content(a), content(b));
    for field in a
        .as_object()
        .unwrap()
        .keys()
        .chain(b.as_object().unwrap().keys())
    {
        assert_eq!(a[field], b[field], "{name}: {field}");
    }
}

async fn everything_round_trips(new_encryption: bool) {
    let c = register(new_encryption).await;
    let (one, two) = (Data::new(), Data::new());
    let a = log_in(&one.open(), &local(), &c).await;
    let b = log_in(&two.open(), &local(), &c).await;
    let folder = a.create_folder("Banks ñ€🔐/Inside").await.unwrap();
    for (name, item_type) in all_item_types() {
        let mut p = new(&format!("{name} ñ€🔐"), item_type);
        p.folder_id = folder.id;
        p.favorite = true;
        p.reprompt = CipherRepromptType::Password;
        p.fields = [FieldType::Text, FieldType::Hidden, FieldType::Boolean]
            .into_iter()
            .map(|t| FieldView {
                name: Some(format!("field {t:?}")),
                value: Some(
                    if t == FieldType::Boolean {
                        "true"
                    } else {
                        "value ñ€🔐"
                    }
                    .into(),
                ),
                r#type: t,
                linked_id: None,
            })
            .collect();
        let created = match a.create(p).await {
            Ok(v) => v,
            Err(e) => {
                println!("{name}: this server does not support it ({e})");
                continue;
            }
        };
        let id = created.id.unwrap();
        b.sync(true).await.unwrap();
        let read_back = b.item(id).await.unwrap();
        assert_eq!(read_back.read_only, None, "{name}");
        equal(&read_back.view, &created, name);
        assert_eq!(read_back.view.folder_id, folder.id);

        // B changes it and A reads the same.
        let mut change = read_back.view.clone();
        change.name = format!("{name} changed");
        change.notes = None;
        change.favorite = false;
        change.fields.as_mut().unwrap().remove(0);
        change.folder_id = None;
        b.edit(&read_back.view, change.clone()).await.unwrap();
        a.sync(true).await.unwrap();
        let seen_by_a = a.item(id).await.unwrap().view;
        equal(&seen_by_a, &change, name);
        println!("{name}: ok");
    }

    // Password history.
    let list = a.items().await.unwrap();
    assert_eq!(list.unknown_items, 0);
    let v = list
        .items
        .into_iter()
        .find(|e| e.view.login.is_some())
        .unwrap()
        .view;
    let previous = v.login.as_ref().unwrap().password.clone().unwrap();
    let mut change = v.clone();
    change.login.as_mut().unwrap().password = Some("other".into());
    let saved = a.edit(&v, change).await.unwrap();
    assert_eq!(saved.password_history.unwrap()[0].password, previous);

    // Folders.
    let id = v.id.unwrap();
    let other = a.create_folder("Other").await.unwrap();
    a.move_to_folder(vec![id], other.id).await.unwrap();
    b.sync(true).await.unwrap();
    assert_eq!(b.item(id).await.unwrap().view.folder_id, other.id);
    b.rename_folder(&other, "With another name").await.unwrap();
    a.sync(true).await.unwrap();
    let names: Vec<_> = a
        .folders()
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.view.name)
        .collect();
    assert!(names.contains(&"With another name".to_owned()), "{names:?}");
    a.delete_folder(other.id.unwrap()).await.unwrap();
    b.sync(true).await.unwrap();
    assert_eq!(b.folders().await.unwrap().len(), 1);
    assert_eq!(b.item(id).await.unwrap().view.folder_id, None);

    // Trash. After each step it must still be possible to edit.
    assert!(a.delete_forever(vec![id]).await.is_err());
    a.move_to_trash(vec![id]).await.unwrap();
    b.sync(true).await.unwrap();
    assert!(b.item(id).await.unwrap().view.deleted_date.is_some());
    b.restore(vec![id]).await.unwrap();
    let v = b.item(id).await.unwrap().view;
    assert!(v.deleted_date.is_none());
    let mut change = v.clone();
    change.name = "after restoring".into();
    b.edit(&v, change).await.unwrap();
    b.move_to_trash(vec![id]).await.unwrap();
    b.delete_forever(vec![id]).await.unwrap();
    a.sync(true).await.unwrap();
    fails_with!(a.item(id).await, CoreError::NotFound);
    fails_with!(a.edit(&v, v.clone()).await, CoreError::NotFound);
}

#[test]
#[ignore = "needs the local server"]
fn everything_round_trips_old() {
    in_runtime(everything_round_trips(false));
}

#[test]
#[ignore = "needs the local server"]
fn everything_round_trips_new() {
    in_runtime(everything_round_trips(true));
}

#[test]
#[ignore = "needs the local server"]
fn a_change_from_another_device_is_not_overwritten() {
    in_runtime(async {
        let c = register(true).await;
        let (one, two) = (Data::new(), Data::new());
        let a = log_in(&one.open(), &local(), &c).await;
        let b = log_in(&two.open(), &local(), &c).await;
        let v = a.create(new("original", login("x"))).await.unwrap();
        let id = v.id.unwrap();
        b.sync(true).await.unwrap();
        let in_b = b.item(id).await.unwrap().view;
        let mut change = in_b.clone();
        change.name = "from B".into();
        // Right away: the server gives a second of margin, we give none.
        b.edit(&in_b, change).await.unwrap();
        let mut old = v.clone();
        old.name = "from A".into();
        fails_with!(a.edit(&v, old.clone()).await, CoreError::Conflict);
        // Not even syncing after opening the edit screen.
        a.sync(true).await.unwrap();
        fails_with!(a.edit(&v, old).await, CoreError::Conflict);
        // A already has B's version and can start from it.
        let v = a.item(id).await.unwrap().view;
        assert_eq!(v.name, "from B");
        let mut change = v.clone();
        change.name = "from A over B".into();
        a.edit(&v, change).await.unwrap();

        let f = a.create_folder("one").await.unwrap();
        b.sync(true).await.unwrap();
        b.rename_folder(&f, "from B").await.unwrap();
        fails_with!(a.rename_folder(&f, "from A").await, CoreError::Conflict);
        a.rename_folder(&a.folders().await.unwrap()[0].view, "from A")
            .await
            .unwrap();
    });
}

#[test]
#[ignore = "needs the local server"]
fn damaged_or_unknown_data_is_not_modified() {
    in_runtime(async {
        let c = register(false).await;
        let one = Data::new();
        let a = log_in(&one.open(), &local(), &c).await;
        let healthy = a
            .create(new("healthy", login("x")))
            .await
            .unwrap()
            .id
            .unwrap();
        let broken = a
            .create(new("broken", login("important")))
            .await
            .unwrap()
            .id
            .unwrap();
        // A field encrypted with another key: the user name is swapped for another account's.
        let other = register(false).await;
        let two = Data::new();
        let o = log_in(&two.open(), &local(), &other).await;
        let foreign = o
            .create(new("foreign", login("x")))
            .await
            .unwrap()
            .id
            .unwrap();
        let foreign = direct(&o, "GET", &format!("/ciphers/{foreign}"), Value::Null).await;
        let path = format!("/ciphers/{broken}");
        let mut raw = direct(&a, "GET", &path, Value::Null).await;
        raw["login"]["username"] = foreign["login"]["username"].clone();
        direct(&a, "PUT", &path, raw).await;

        a.sync(true).await.unwrap();
        let list = a.items().await.unwrap();
        assert_eq!(list.items.len(), 2);
        let e = a.item(broken).await.unwrap();
        // What can be read is shown.
        assert_eq!(e.view.name, "broken");
        assert!(e.read_only.is_some());
        fails_with!(
            a.edit(&e.view, e.view.clone()).await,
            CoreError::ReadOnly(_)
        );
        let intact = direct(&a, "GET", &path, Value::Null).await;
        assert_eq!(intact["login"]["username"], foreign["login"]["username"]);
        assert_eq!(a.item(healthy).await.unwrap().read_only, None);

        // An item of a type that does not exist yet does not hide the others, and it is reported.
        let mut r = direct(&a, "GET", "/sync?excludeDomains=true", Value::Null).await;
        r["ciphers"][0]["type"] = 99.into();
        let r: SyncResponseModel = serde_json::from_value(r).unwrap();
        a.save_vault(r, 1).await.unwrap();
        let list = a.items().await.unwrap();
        assert_eq!((list.items.len(), list.unknown_items), (1, 1));
        // And a response without items does not empty the copy.
        let empty: SyncResponseModel = serde_json::from_value(json!({"folders": []})).unwrap();
        assert!(a.save_vault(empty, 1).await.is_err());
        assert_eq!(a.items().await.unwrap().items.len(), 1);
    });
}

/// Timings with 1,000 items. The real ones come with `--release` and HTTPS; unoptimised they only
/// serve to compare.
#[test]
#[ignore = "needs the local server"]
fn timings_with_a_thousand_items() {
    in_runtime(async {
        let c = register(true).await;
        let data = Data::new();
        let n = data.open();
        let measures = |what: &str, t: std::time::Instant| println!("{what}: {:?}", t.elapsed());
        let t = std::time::Instant::now();
        let s = log_in(&n, &local(), &c).await;
        measures("login", t);
        s.create(new("one", login("x"))).await.unwrap();
        s.sync(true).await.unwrap();
        let one = s.store::<Cipher>().unwrap().list().await.unwrap().remove(0);
        let thousand = (0..1000)
            .map(|_| {
                let mut e = one.clone();
                let id = CipherId::new(uuid::Uuid::new_v4());
                e.id = Some(id);
                (id, e)
            })
            .collect();
        let t = std::time::Instant::now();
        s.store::<Cipher>()
            .unwrap()
            .replace_all(thousand)
            .await
            .unwrap();
        measures("save 1,000", t);
        let t = std::time::Instant::now();
        s.lock().await;
        measures("lock", t);
        let t = std::time::Instant::now();
        s.unlock(&c.password).await.unwrap();
        measures("unlock", t);
        let t = std::time::Instant::now();
        assert_eq!(s.items().await.unwrap().items.len(), 1000);
        measures("read and decrypt 1,000", t);
        let t = std::time::Instant::now();
        s.sync(false).await.unwrap();
        measures("ask whether there are changes", t);
    });
}

/// Folder shared with whoever drives the official app. See `tests/README.md`.
fn desk() -> PathBuf {
    std::env::var_os("BITOXIDE_OFFICIAL")
        .expect("BITOXIDE_OFFICIAL is missing")
        .into()
}

fn read_json(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(desk().join(name)).unwrap()).unwrap()
}

fn write_json(name: &str, v: &Value) {
    std::fs::write(desk().join(name), serde_json::to_vec_pretty(v).unwrap()).unwrap();
}

/// Leaves one of our items in the shape the official app exports.
fn like_the_official_one(v: &CipherView) -> Value {
    let mut v = content(v);
    let o = v.as_object_mut().unwrap();
    for only_ours in [
        "id",
        "edit",
        "viewPassword",
        "organizationUseTotp",
        "partial",
        "folderId",
        "collectionIds",
        "archivedDate",
    ] {
        o.remove(only_ours);
    }
    if let Some(l) = o.get_mut("login").and_then(Value::as_object_mut) {
        // The official export does not carry them.
        l.remove("passwordRevisionDate");
        l.remove("autofillOnPageLoad");
    }
    for h in o
        .get_mut("passwordHistory")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        // It stores milliseconds.
        let date: chrono::DateTime<chrono::Utc> =
            h["lastUsedDate"].as_str().unwrap().parse().unwrap();
        h["lastUsedDate"] = date
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
            .into();
    }
    for u in o
        .get_mut("login")
        .and_then(|l| l["uris"].as_array_mut())
        .into_iter()
        .flatten()
    {
        u.as_object_mut().unwrap().remove("uriChecksum");
    }
    if let Some(s) = o.get_mut("sshKey").and_then(Value::as_object_mut) {
        let fingerprint = s.remove("fingerprint").unwrap();
        s.insert("keyFingerprint".into(), fingerprint);
    }
    without_blanks(&mut v);
    v
}

fn without_blanks(v: &mut Value) {
    match v {
        Value::Object(o) => {
            o.values_mut().for_each(without_blanks);
            o.retain(|_, v| !v.is_null() && *v != json!([]) && *v != json!({}));
        }
        Value::Array(a) => a.iter_mut().for_each(without_blanks),
        _ => {}
    }
}

/// Compares, by name, a file from the official app with what we see.
async fn compare_with(file: &str, how_many: usize) {
    let c = read_json("account.json");
    let c = MadeUpAccount {
        email: c["email"].as_str().unwrap().into(),
        password: c["password"].as_str().unwrap().into(),
    };
    let data = Data::new();
    let s = log_in(&data.open(), &local(), &c).await;
    s.sync(true).await.unwrap();
    let list = s.items().await.unwrap();
    assert_eq!(list.unknown_items, 0);
    let folders = s.folders().await.unwrap();
    let theirs = read_json(file);
    let items = theirs["items"].as_array().unwrap();
    assert_eq!(items.len(), how_many);
    for item in items {
        let name = item["name"].as_str().unwrap();
        let e = list
            .items
            .iter()
            .find(|e| e.view.name == name)
            .unwrap_or_else(|| panic!("{name} is missing"));
        assert_eq!(e.read_only, None, "{name}");
        let folder = |id: &Value| {
            theirs["folders"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["id"] == *id)
                .map(|f| &f["name"])
        };
        let ours = folders
            .iter()
            .find(|c| c.view.id.is_some() && c.view.id == e.view.folder_id)
            .map(|c| json!(c.view.name));
        assert_eq!(folder(&item["folderId"]), ours.as_ref(), "{name}: folder");
        let mut official = item.clone();
        for remove in [
            "id",
            "folderId",
            "organizationId",
            "collectionIds",
            "revisionDate",
            "creationDate",
            "deletedDate",
            "archivedDate",
            "key",
        ] {
            official.as_object_mut().unwrap().remove(remove);
        }
        without_blanks(&mut official);
        assert_eq!(like_the_official_one(&e.view), official, "{name}");
        println!("{name}: same");
    }
}

#[test]
#[ignore = "step 1 of the test with the official app"]
fn official_1_prepare() {
    in_runtime(async {
        let c = register(std::env::var_os("BITOXIDE_OLD").is_none()).await;
        write_json(
            "account.json",
            &json!({ "email": c.email, "password": c.password }),
        );
        let data = Data::new();
        let s = log_in(&data.open(), &local(), &c).await;
        let folder = s.create_folder("Ours ñ€🔐").await.unwrap();
        for (name, item_type) in all_item_types() {
            let mut p = new(&format!("our {name} ñ€🔐"), item_type);
            p.folder_id = folder.id;
            p.favorite = name != "note";
            p.fields = vec![FieldView {
                name: Some("field ñ".into()),
                value: Some("value ñ€🔐".into()),
                r#type: FieldType::Hidden,
                linked_id: None,
            }];
            let v = s.create(p).await.unwrap();
            // Also what results from editing.
            let mut change = v.clone();
            change.notes = Some("edited ñ€🔐".into());
            if let Some(l) = change.login.as_mut() {
                l.password = Some("second ñ€🔐".into());
            }
            s.edit(&v, change).await.unwrap();
        }
        let deleted = s.create(new("in the trash", login("x"))).await.unwrap();
        s.move_to_trash(vec![deleted.id.unwrap()]).await.unwrap();
    });
}

#[test]
#[ignore = "step 2 of the test with the official app"]
fn official_2_reads_ours() {
    in_runtime(async {
        compare_with("exported.json", 8).await;
        // For the next step: the same types, with other data, and written by it.
        let mut v = read_json("exported.json");
        for i in v["items"].as_array_mut().unwrap() {
            i["name"] = i["name"].as_str().unwrap().replace("ours", "theirs").into();
            i["notes"] = "written by the official app ñ€🔐".into();
            i["favorite"] = false.into();
        }
        v["folders"][0]["name"] = "Theirs ñ€🔐".into();
        // Another folder, not the same one with another name.
        let id = v["folders"][0]["id"].as_str().unwrap().to_owned();
        let other = uuid::Uuid::new_v4().to_string();
        let v = serde_json::from_str(&v.to_string().replace(&id, &other)).unwrap();
        write_json("import.json", &v);
    });
}

#[test]
#[ignore = "step 3 of the test with the official app"]
fn official_3_we_read_theirs() {
    in_runtime(async {
        compare_with("import.json", 8).await;
    });
}

#[test]
#[ignore = "step 4 of the test with the official app"]
fn official_4_we_see_what_it_does() {
    in_runtime(async {
        let c = read_json("account.json");
        let c = MadeUpAccount {
            email: c["email"].as_str().unwrap().into(),
            password: c["password"].as_str().unwrap().into(),
        };
        let data = Data::new();
        let s = log_in(&data.open(), &local(), &c).await;
        s.sync(true).await.unwrap();
        let folders = s.folders().await.unwrap();
        let names: Vec<_> = folders.iter().map(|c| c.view.name.as_str()).collect();
        assert_eq!(names, ["Renamed by the official app"]);
        let list = s.items().await.unwrap().items;
        assert_eq!(list.len(), 17);
        for e in &list {
            let name = &e.view.name;
            let in_trash = name == "our note ñ€🔐";
            assert_eq!(e.view.deleted_date.is_some(), in_trash, "{name}");
            let theirs = name.starts_with("theirs");
            assert_eq!(
                e.view.folder_id,
                folders[0].view.id.filter(|_| theirs),
                "{name}"
            );
        }
    });
}

#[test]
#[ignore = "needs the local server"]
fn locking_beats_unlocking() {
    in_runtime(async {
        let c = register(true).await;
        let data = Data::new();
        let s = Arc::new(log_in(&data.open(), &local(), &c).await);
        s.lock().await;
        let (other, password) = (s.clone(), c.password.clone());
        let t = tokio::spawn(async move { other.unlock(&password).await });
        // It has time to start, not to finish.
        tokio::time::sleep(Duration::from_millis(50)).await;
        s.lock().await;
        fails_with!(t.await.unwrap(), CoreError::Locked);
        assert!(s.locked());
    });
}

async fn quick_unlock_with_pin(new_encryption: bool) {
    const PIN: &str = "48ñ1-made-up";
    let c = register(new_encryption).await;
    let folder = Data::new();
    let n = folder.open();
    let s = log_in(&n, &local(), &c).await;
    let user = s.user();
    let unlock_method = |at_start, ready| Some(UnlockMethod { at_start, ready });
    assert_eq!(s.unlock_methods().await, UnlockMethods::default());
    assert!(s.set_pin("123", false).await.is_err());
    fails_with!(s.unlock_with_pin(PIN).await, CoreError::NotFound);

    // Only while it stays open.
    s.set_pin(PIN, false).await.unwrap();
    assert_eq!(s.unlock_methods().await.pin, unlock_method(false, true));
    s.lock().await;
    fails_with!(s.set_pin(PIN, true).await, CoreError::Locked);
    fails_with!(s.unlock_with_pin("other").await, CoreError::WrongPin);
    assert!(s.locked());
    s.unlock_with_pin(PIN).await.unwrap();
    s.items().await.unwrap();
    drop(s);
    let s = n.reopen(user).await.unwrap();
    assert_eq!(s.unlock_methods().await.pin, unlock_method(false, false));
    fails_with!(s.unlock_with_pin(PIN).await, CoreError::NotFound);
    s.unlock(&c.password).await.unwrap();
    assert_eq!(s.unlock_methods().await.pin, unlock_method(false, true));
    s.lock().await;
    s.unlock_with_pin(PIN).await.unwrap();

    // Also on open. Failures are counted even if it is closed, and getting it right clears them.
    s.set_pin(PIN, true).await.unwrap();
    drop(s);
    for a in folder.files().iter().filter(|a| !a.ends_with("in-use")) {
        let disk = std::fs::read(a).unwrap();
        assert!(!disk.windows(PIN.len()).any(|v| v == PIN.as_bytes()));
    }
    for batch in [4, 5] {
        let mut s = n.reopen(user).await.unwrap();
        assert_eq!(s.unlock_methods().await.pin, unlock_method(true, true));
        for i in 1..=batch {
            if i == 3 {
                drop(s);
                s = n.reopen(user).await.unwrap();
            }
            match s.unlock_with_pin("bad").await {
                Err(CoreError::WrongPin) if i < 5 => {}
                Err(CoreError::PinExhausted) if i == 5 => {}
                r => panic!("attempt {i}: {:?}", r.err()),
            }
        }
        if batch == 4 {
            s.unlock_with_pin(PIN).await.unwrap();
        } else {
            assert!(s.locked());
            fails_with!(s.unlock_with_pin(PIN).await, CoreError::NotFound);
            assert_eq!(s.unlock_methods().await, UnlockMethods::default());
        }
        drop(s);
    }

    // Removing it really removes it.
    let s = n.reopen(user).await.unwrap();
    s.unlock(&c.password).await.unwrap();
    s.set_pin(PIN, true).await.unwrap();
    s.remove_pin().await.unwrap();
    s.lock().await;
    fails_with!(s.unlock_with_pin(PIN).await, CoreError::NotFound);
}

#[test]
#[ignore = "needs the local server"]
fn quick_unlock_with_pin_old() {
    in_runtime(quick_unlock_with_pin(false));
}

#[test]
#[ignore = "needs the local server"]
fn quick_unlock_with_pin_new() {
    in_runtime(quick_unlock_with_pin(true));
}

async fn quick_unlock_with_hello(new_encryption: bool) {
    use std::sync::atomic::Ordering::SeqCst;
    let c = register(new_encryption).await;
    let folder = Data::new();
    let n = folder.open();
    let s = log_in(&n, &local(), &c).await;
    let user = s.user();
    let h = Arc::new(TestHello::default());
    let says = |yes| {
        h.yes.store(yes, SeqCst);
        h.clone()
    };
    let t = || "test".to_owned();
    let unlock_method = |at_start, ready| Some(UnlockMethod { at_start, ready });
    for at_start in [false, true] {
        fails_with!(
            s.set_hello(says(false), t(), at_start).await,
            CoreError::Cancelled
        );
        assert_eq!(s.unlock_methods().await, UnlockMethods::default());
    }

    s.set_hello(says(true), t(), false).await.unwrap();
    s.lock().await;
    fails_with!(
        s.unlock_with_hello(says(false), t()).await,
        CoreError::Cancelled
    );
    assert!(s.locked());
    s.unlock_with_hello(says(true), t()).await.unwrap();
    s.items().await.unwrap();
    drop(s);
    let s = n.reopen(user).await.unwrap();
    assert_eq!(s.unlock_methods().await.hello, unlock_method(false, false));
    let times = h.times.load(SeqCst);
    fails_with!(
        s.unlock_with_hello(says(true), t()).await,
        CoreError::NotFound
    );
    assert_eq!(h.times.load(SeqCst), times, "it asked for nothing");
    s.unlock(&c.password).await.unwrap();
    assert_eq!(s.unlock_methods().await.hello, unlock_method(false, true));

    s.set_hello(says(true), t(), true).await.unwrap();
    drop(s);
    let s = n.reopen(user).await.unwrap();
    assert_eq!(s.unlock_methods().await.hello, unlock_method(true, true));
    fails_with!(
        s.unlock_with_hello(says(false), t()).await,
        CoreError::Cancelled
    );
    s.unlock_with_hello(says(true), t()).await.unwrap();
    s.items().await.unwrap();
    // From here on the one in memory already works.
    s.lock().await;
    s.unlock_with_hello(says(true), t()).await.unwrap();
    s.remove_hello().await.unwrap();
    s.lock().await;
    fails_with!(
        s.unlock_with_hello(says(true), t()).await,
        CoreError::NotFound
    );
    s.unlock(&c.password).await.unwrap();
}

#[test]
#[ignore = "needs the local server"]
fn quick_unlock_with_hello_old() {
    in_runtime(quick_unlock_with_hello(false));
}

#[test]
#[ignore = "needs the local server"]
fn quick_unlock_with_hello_new() {
    in_runtime(quick_unlock_with_hello(true));
}

/// Without any account: only made-up data is sent.
#[test]
#[ignore = "uses bitwarden.com"]
fn internet_rejects_made_up_data() {
    in_runtime(async {
        let data = Data::new();
        let n = data.open();
        for s in [Server::bitwarden_com(), Server::bitwarden_eu()] {
            let id = format!("user.{}", uuid::Uuid::new_v4());
            let r = n.log_in_with_api_key(&s, &id, "made-up", "made-up").await;
            match r {
                Err(CoreError::Rejected(m)) => assert_eq!(m, "invalid_client"),
                Err(e) => panic!("{e:?}"),
                Ok(_) => panic!("it logged in"),
            }
            let e =
                crate::notifications::connect(&format!("{}/hub", s.notifications), "a.b.c").await;
            let e = e.err().unwrap().to_string();
            assert!(e.contains("401"), "{e}");
        }
    });
}

/// The public channel, the one for "log in with another device", uses the same connection and needs
/// no account.
#[test]
#[ignore = "uses bitwarden.com"]
fn internet_notifications_connect() {
    in_runtime(async {
        for s in [Server::bitwarden_com(), Server::bitwarden_eu()] {
            let d = format!(
                "{}/anonymous-hub?Token={}",
                s.notifications,
                uuid::Uuid::new_v4()
            );
            let r = tokio::time::timeout(
                Duration::from_secs(20),
                crate::notifications::connect(&d, "a.b.c"),
            )
            .await;
            match r {
                Ok(Ok(_)) => println!("connects"),
                Ok(Err(e)) => panic!("{e:?}"),
                Err(_) => panic!("does not answer"),
            }
        }
    });
}

/// bitwarden.com answers a save with one date and then shows another almost equal.
#[test]
#[ignore = "needs the local server"]
fn an_almost_equal_date_is_not_a_conflict() {
    in_runtime(async {
        let c = register(true).await;
        let data = Data::new();
        let s = log_in(&data.open(), &local(), &c).await;
        let almost = chrono::TimeDelta::microseconds(1_700);
        for (name, item_type) in all_item_types() {
            let mut v = s.create(new(name, item_type)).await.unwrap();
            v.revision_date += almost;
            // What was being viewed is not what is there: even if the date matches, it is not
            // saved.
            let mut other = v.clone();
            other.notes = Some("was never there".into());
            fails_with!(s.edit(&other, other.clone()).await, CoreError::Conflict);
            let mut change = v.clone();
            change.name = format!("{name} 2");
            let v = s.edit(&v, change).await.unwrap();
            assert_eq!(v.name, format!("{name} 2"));
            // With more than a second there is no doubt.
            let mut far_away = v.clone();
            far_away.revision_date -= chrono::TimeDelta::milliseconds(1_100);
            fails_with!(
                s.edit(&far_away, far_away.clone()).await,
                CoreError::Conflict
            );
        }
        let mut f = s.create_folder("one").await.unwrap();
        f.revision_date += almost;
        let other = FolderView {
            id: f.id,
            name: "was never there".into(),
            revision_date: f.revision_date,
        };
        fails_with!(s.rename_folder(&other, "x").await, CoreError::Conflict);
        s.rename_folder(&f, "two").await.unwrap();
    });
}

#[test]
#[ignore = "needs the local server"]
fn generator_and_codes() {
    in_runtime(async {
        for new in [true, false] {
            let c = register(new).await;
            let data = Data::new();
            let n = data.open();
            let s = log_in(&n, &local(), &c).await;
            let recipe = || crate::PasswordGeneratorRequest {
                length: 20,
                special: true,
                ..Default::default()
            };
            let one = s.generate_password(recipe()).unwrap();
            assert_eq!(one.len(), 20);
            assert_ne!(one, s.generate_password(recipe()).unwrap());
            use crate::UsernameRecipe::*;
            let word = Word {
                capitalized: true,
                number: true,
            };
            assert!(!s.generate_username(word).await.unwrap().is_empty());
            let email = "me@example.test".into();
            let u = s.generate_username(PlusAddress { email }).await.unwrap();
            assert!(u.starts_with("me+") && u.ends_with("@example.test"), "{u}");
            let domain = "example.test".into();
            let u = s.generate_username(Domain { domain }).await.unwrap();
            assert!(u.ends_with("@example.test"), "{u}");
            for i in 0..3 {
                s.remember_generated_password(&format!("{one}{i}"))
                    .await
                    .unwrap();
            }
            assert_eq!(s.fingerprint().unwrap().split('-').count(), 5);
            // It survives a restart and cannot be seen with the vault locked.
            let user = s.user();
            drop(s);
            let s = n.reopen(user).await.unwrap();
            fails_with!(s.generated().await, CoreError::Locked);
            s.unlock(&c.password).await.unwrap();
            let g = s.generated().await.unwrap();
            assert_eq!(g.len(), 3);
            assert_eq!(g[0].password, format!("{one}2"));
            s.forget_generated().await.unwrap();
            assert!(s.generated().await.unwrap().is_empty());
        }
        let c = crate::code("JBSWY3DPEHPK3PXP").unwrap();
        assert!(c.code.len() == 6 && c.period == 30);
        let k = crate::create_ssh_key().unwrap();
        let other = crate::read_ssh_key(&k.private_key, None).unwrap();
        assert_eq!(k.fingerprint, other.fingerprint);
        assert_eq!(Server::bitwarden_eu().web(), "https://vault.bitwarden.eu");
        assert_eq!(local().web(), "http://127.0.0.1:8087");
        assert_eq!(local().name(), "127.0.0.1:8087");
    });
}

/// What was exported, sorted and without what depends on the account. Folders, by name.
fn exported(text: &str) -> Vec<Value> {
    let doc: Value = serde_json::from_str(text).unwrap();
    let folders = doc["folders"].as_array().unwrap();
    let mut items = doc["items"].as_array().unwrap().clone();
    for i in &mut items {
        let c = folders.iter().find(|c| c["id"] == i["folderId"]);
        i["folderId"] = c.map_or(Value::Null, |c| c["name"].clone());
        for no in ["id", "creationDate", "revisionDate"] {
            i.as_object_mut().unwrap().remove(no);
        }
        // The new encryption stores a "no" where the old one stores nothing.
        if i["login"]["httpAuthenticationEnabled"] == false {
            i["login"]["httpAuthenticationEnabled"] = Value::Null;
        }
        without_blanks(i);
    }
    items.sort_by_key(|i| i["name"].to_string());
    items
}

async fn read(s: &Session, text: &str, password: Option<&str>) -> Import {
    match s.read_import(text, password).await.unwrap() {
        Reading::Ready(i) => i,
        Reading::PasswordNeeded => panic!("asks for the password"),
    }
}

/// The eight kinds of item in the official app's tests, as an unencrypted file.
fn official_file() -> String {
    let data = include_str!("../tests/official/account-v1.json");
    let data: Value = serde_json::from_str(data).unwrap();
    let mut items = data["expected"]["ciphers"].clone();
    for i in items.as_array_mut().unwrap() {
        if let Some(k) = i["sshKey"].as_object_mut() {
            let fingerprint = k.remove("fingerprint").unwrap();
            k.insert("keyFingerprint".into(), fingerprint);
        }
    }
    json!({ "encrypted": false, "folders": data["expected"]["folders"], "items": items })
        .to_string()
}

async fn exports_round_trip(new_encryption: bool) {
    let (d, e) = (Data::new(), Data::new());
    let (a, b) = (
        register(new_encryption).await,
        register(!new_encryption).await,
    );
    let s = log_in(&d.open(), &local(), &a).await;
    let i = read(&s, &official_file(), None).await;
    assert_eq!(
        (i.items(), i.folders(), i.of_type(CipherType::Login)),
        (8, 1, 1)
    );
    let r = s.import(i, None).await.unwrap();
    assert_eq!(
        r,
        Imported {
            items: 8,
            ..Imported::default()
        }
    );
    let garbage = s.create(new("to the bin", login("x"))).await.unwrap();
    s.move_to_trash(vec![garbage.id.unwrap()]).await.unwrap();

    let json = s.export_vault(Format::Json).await.unwrap();
    assert_eq!((json.items, json.folders, json.up_to_date), (8, 1, true));
    let trash = LeftOut {
        trash: 1,
        ..LeftOut::default()
    };
    assert_eq!(json.left_out, trash);
    let everything = exported(&json.text);
    // The same as in the file, value by value.
    let expected = exported(&official_file());
    for (x, y) in everything.iter().zip(&expected) {
        let mut y = y.clone();
        // The official app does not export these.
        for no in [
            "edit",
            "viewPassword",
            "organizationUseTotp",
            "key",
            "partial",
            "collectionIds",
        ] {
            y.as_object_mut().unwrap().remove(no);
        }
        for f in ["creationDate", "lastUsedDate"] {
            assert_eq!(y["passwordHistory"][0][f], x["passwordHistory"][0][f]);
        }
        assert_eq!(*x, y, "{}", x["name"]);
    }

    // The export with a password opens in another account, and with another type of encryption.
    let backup = s.export_vault(Format::WithPassword("ñ from the file".to_owned().into()));
    let backup = backup.await.unwrap();
    assert!(!backup.text.contains("Bitwarden\"") && backup.text.contains("passwordProtected"));
    let t = log_in(&e.open(), &local(), &b).await;
    let r = t.read_import(&backup.text, None).await.unwrap();
    assert!(matches!(r, Reading::PasswordNeeded));
    let r = t.read_import(&backup.text, Some("other")).await;
    fails_with!(r, CoreError::BadFile(BadFile::Password));
    // `Important` already exists: it is not repeated.
    t.create_folder("Important").await.unwrap();
    let i = read(&t, &backup.text, Some("ñ from the file")).await;
    t.import(i, None).await.unwrap();
    assert_eq!(t.folders().await.unwrap().len(), 1);
    let other = t.export_vault(Format::Json).await.unwrap();
    assert_eq!(exported(&other.text), everything);

    // The restricted one only opens in its own.
    let theirs = s.export_vault(Format::AccountEncrypted).await.unwrap();
    assert_eq!((theirs.items, theirs.left_out), (8, trash));
    let r = t.read_import(&theirs.text, None).await;
    fails_with!(r, CoreError::BadFile(BadFile::OtherAccount));
    let i = read(&s, &theirs.text, None).await;
    assert_eq!((i.items(), i.skipped.len()), (8, 0));
    // Inside a chosen folder.
    let home = s.create_folder("Home").await.unwrap().id;
    s.import(i, home).await.unwrap();
    let double = exported(&s.export_vault(Format::Json).await.unwrap().text);
    assert_eq!(double.len(), 16);
    let count_in = |n: &str| double.iter().filter(|i| i["folderId"] == n).count();
    let with_folder = count_in("Important");
    assert_eq!(
        (count_in("Home/Important"), count_in("Home")),
        (with_folder, 8 - with_folder)
    );

    let csv = t.export_vault(Format::Csv).await.unwrap();
    assert_eq!((csv.items, csv.left_out.other_types), (2, 6));
    assert_eq!(read(&t, &csv.text, None).await.items(), 2);

    // What the server does not want: not a single item, and it says which one is wrong. Only
    // accounts with the old encryption have this limit.
    let (v, had) = if new_encryption { (&t, 8) } else { (&s, 17) };
    let long = json!({ "items": [
        { "type": 1, "name": "good" },
        { "type": 2, "name": "too long", "notes": "x".repeat(20_000) },
    ]});
    let i = read(v, &long.to_string(), None).await;
    match v.import(i, None).await {
        Err(CoreError::Rejected(m)) => assert!(m.contains("too long"), "{m}"),
        r => panic!("it should reject it: {r:?}"),
    }
    assert_eq!(v.items().await.unwrap().items.len(), had);
}

#[test]
#[ignore = "needs the local server"]
fn exports_round_trip_old() {
    in_runtime(exports_round_trip(false));
}

#[test]
#[ignore = "needs the local server"]
fn exports_round_trip_new() {
    in_runtime(exports_round_trip(true));
}

#[test]
#[ignore = "needs the local server"]
fn export_offline() {
    in_runtime(async {
        let d = Data::new();
        let c = register(false).await;
        let cut = Cut::new().await;
        let s = log_in(&d.open(), &Server::own(&cut.1).unwrap(), &c).await;
        s.create(new("one", login("x"))).await.unwrap();
        cut.cut(true).await;
        let e = s.export_vault(Format::Json).await.unwrap();
        assert_eq!((e.items, e.up_to_date), (1, false));
        let i = read(&s, &e.text, None).await;
        fails_with!(s.import(i, None).await, CoreError::Offline);
        s.lock().await;
        fails_with!(s.export_vault(Format::Json).await, CoreError::Locked);
        fails_with!(s.read_import(&e.text, None).await, CoreError::Locked);
    });
}

/// The server saves it but the answer is lost. Repeating it would duplicate everything.
#[test]
#[ignore = "needs the local server"]
fn import_and_lose_the_reply() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    in_runtime(async {
        let d = Data::new();
        let c = register(false).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = format!("http://{}", listener.local_addr().unwrap());
        let without_network = Arc::new(AtomicBool::new(false));
        let then_do = without_network.clone();
        tokio::spawn(async move {
            loop {
                let (a, _) = listener.accept().await.unwrap();
                let then_do = then_do.clone();
                tokio::spawn(async move {
                    let b = TcpStream::connect("127.0.0.1:8087").await.unwrap();
                    let (mut ar, mut aw) = a.into_split();
                    let (mut br, mut bw) = b.into_split();
                    let lose = Arc::new(AtomicBool::new(false));
                    let p = lose.clone();
                    tokio::spawn(async move {
                        let mut chunk = [0; 65536];
                        while let Ok(n @ 1..) = br.read(&mut chunk).await {
                            if p.load(Ordering::Relaxed) || aw.write_all(&chunk[..n]).await.is_err()
                            {
                                break;
                            }
                        }
                    });
                    let mut chunk = [0; 65536];
                    while let Ok(n @ 1..) = ar.read(&mut chunk).await {
                        let t = String::from_utf8_lossy(&chunk[..n]);
                        if t.contains("/ciphers/import") {
                            lose.store(true, Ordering::Relaxed);
                        } else if then_do.load(Ordering::Relaxed) {
                            return;
                        }
                        if bw.write_all(&chunk[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let s = log_in(&d.open(), &Server::own(&server).unwrap(), &c).await;
        let file = json!({ "items": [{ "type": 1, "name": "one" }] }).to_string();
        let i = read(&s, &file, None).await;
        let r = s.import(i, None).await.unwrap();
        assert_eq!(
            r,
            Imported {
                items: 1,
                ..Imported::default()
            }
        );
        assert_eq!(s.items().await.unwrap().items.len(), 1);
    });
}

#[test]
fn the_file_is_written_whole() {
    let d = Data::new();
    std::fs::create_dir_all(&d.0).unwrap();
    let path = d.0.join("backup ñ.json");
    for t in ["one", "other ñ€"] {
        save_file(&path, t).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), t);
    }
    assert!(save_file(&d.0.join("does/not/exist.json"), "x").is_err());
    // If it is not possible, nothing is left halfway.
    std::fs::create_dir(d.0.join("folder")).unwrap();
    assert!(save_file(&d.0.join("folder"), "secret").is_err());
    assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 2);
}

#[path = "tests/access.rs"]
mod access;
#[path = "tests/organizations.rs"]
mod organizations;
#[path = "tests/sharing.rs"]
mod sharing;

/// The browser extension, against a real account on the local server.
#[test]
#[ignore = "needs the local server"]
fn the_extension_asks_for_the_key() {
    in_runtime(async {
        let (d, c) = (Data::new(), register(true).await);
        let s = Arc::new(log_in(&d.open(), &local(), &c).await);
        let desk = Arc::new(extension::TestDeskForUi {
            session: Some(s),
            hello: Arc::default(),
            links: Default::default(),
        });
        let channel = channel_name(&d.0);
        let (theirs, app) = (channel.clone(), desk.clone());
        let server = tokio::spawn(async move { serve_browsers(&theirs, app).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        extension::check(desk, &channel, async |s| s.lock().await).await;
        server.abort();
    });
}

/// The OpenSSH programs that come with the system.
fn openssh(program: &str) -> String {
    if cfg!(windows) {
        format!(r"C:\Windows\System32\OpenSSH\{program}.exe")
    } else {
        format!("/usr/bin/{program}")
    }
}

/// With the real programs, and another channel name so as not to touch the system's.
#[test]
#[ignore = "needs the local server"]
fn real_ssh_uses_our_keys() {
    use std::sync::Mutex;

    struct SshGuard {
        session: Arc<Session>,
        says: AtomicBool,
        requested_ones: Mutex<Vec<SshRequest>>,
    }
    #[async_trait::async_trait]
    impl SshGate for SshGuard {
        async fn opened(&self) -> Vec<Arc<Session>> {
            vec![self.session.clone()]
        }
        async fn allow_it(&self, p: SshRequest) -> bool {
            self.requested_ones.lock().unwrap().push(p);
            self.says.load(Ordering::SeqCst)
        }
    }

    in_runtime(async {
        let (d, c) = (Data::new(), register(true).await);
        let s = Arc::new(log_in(&d.open(), &local(), &c).await);
        let path = |n: &str| d.0.join(n).to_string_lossy().into_owned();
        // An RSA one made by OpenSSH and another of ours.
        let done = std::process::Command::new(openssh("ssh-keygen"))
            .args([
                "-q",
                "-t",
                "rsa",
                "-b",
                "3072",
                "-N",
                "",
                "-f",
                &path("rsa"),
            ])
            .status();
        assert!(done.unwrap().success());
        let rsa = std::fs::read_to_string(path("rsa")).unwrap();
        let mut public_ones = Vec::new();
        for (name, k) in [
            ("the rsa one", read_ssh_key(&rsa, None).unwrap()),
            ("the ed25519 one", create_ssh_key().unwrap()),
        ] {
            public_ones.push(k.public_key.clone());
            s.create(new(name, CipherViewType::SshKey(k)))
                .await
                .unwrap();
        }
        // What signs has to be the agent.
        std::fs::remove_file(path("rsa")).unwrap();

        let channel = format!("{}-ssh", channel_name(&d.0));
        let guard = Arc::new(SshGuard {
            session: s.clone(),
            says: AtomicBool::new(true),
            requested_ones: Mutex::default(),
        });
        let agent = SshAgent::open(&channel).unwrap();
        assert!(SshAgent::open(&channel).is_err());
        let serving = tokio::spawn(agent.serve(guard.clone()));
        let pass = async |program: &str, data: &[&str]| {
            let mut o = std::process::Command::new(openssh(program));
            o.args(data).env("SSH_AUTH_SOCK", &channel);
            let r = tokio::task::spawn_blocking(move || o.output().unwrap())
                .await
                .unwrap();
            let text = [r.stdout, r.stderr].concat();
            (
                r.status.success(),
                String::from_utf8_lossy(&text).into_owned(),
            )
        };

        let (ok, list) = pass("ssh-add", &["-L"]).await;
        assert!(ok, "{list}");
        assert!(
            list.contains("the rsa one") && list.contains("the ed25519 one"),
            "{list}"
        );
        std::fs::write(path("text"), "hi").unwrap();
        for (i, (public_key, purpose)) in public_ones.iter().zip(["git", "file"]).enumerate() {
            std::fs::write(path("key.pub"), public_key).unwrap();
            let data = [
                "-Y",
                "sign",
                "-n",
                purpose,
                "-f",
                &path("key.pub"),
                &path("text"),
            ];
            let _ = std::fs::remove_file(path("text.sig"));
            let (ok, r) = pass("ssh-keygen", &data).await;
            assert!(ok, "{r}");
            // OpenSSH checks it.
            let signature = path("text.sig");
            let who = format!("me {public_key}\n");
            std::fs::write(path("who"), who).unwrap();
            let who_all = path("who");
            let data = [
                "-Y", "verify", "-f", &who_all, "-I", "me", "-n", purpose, "-s", &signature,
            ];
            let mut o = std::process::Command::new(openssh("ssh-keygen"));
            o.args(data)
                .stdin(std::fs::File::open(path("text")).unwrap());
            let r = o.output().unwrap();
            assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
            let p = guard.requested_ones.lock().unwrap()[i].clone();
            let program = p.program.unwrap();
            assert!(program.starts_with("ssh-keygen"), "{program}");
            assert_eq!(p.is_git, purpose == "git");
            // Without saying what it is for, only git is known to be from here.
            assert_eq!(p.from_here, p.is_git);
            assert!(!p.public_key.is_empty());
        }

        // If it says no, or the account is locked, there is no signature.
        let data = [
            "-Y",
            "sign",
            "-n",
            "file",
            "-f",
            &path("key.pub"),
            &path("text"),
        ];
        std::fs::remove_file(path("text.sig")).unwrap();
        guard.says.store(false, Ordering::SeqCst);
        assert!(!pass("ssh-keygen", &data).await.0);
        guard.says.store(true, Ordering::SeqCst);
        s.lock().await;
        let (_, list) = pass("ssh-add", &["-L"]).await;
        assert!(!list.contains("ssh-"), "{list}");
        assert!(!pass("ssh-keygen", &data).await.0);
        assert_eq!(guard.requested_ones.lock().unwrap().len(), 3);
        serving.abort();
    });
}

#[test]
#[ignore = "needs the local server"]
fn keepass_alias_and_export_with_attachments() {
    use keepass::{Database, DatabaseKey, db::fields};
    use std::io::Read;

    in_runtime(async {
        let (d, c) = (Data::new(), register(true).await);
        let s = log_in(&d.open(), &local(), &c).await;
        s.create(new("already there", login("x"))).await.unwrap();

        let mut db = Database::new();
        {
            let mut root = db.root_mut();
            let mut group = root.add_group();
            group.name = "Home".into();
            let mut e = group.add_entry();
            e.set_unprotected(fields::TITLE, "Company");
            e.set_unprotected(fields::USERNAME, "ann");
            e.set_protected(fields::PASSWORD, "s3creta");
        }
        let mut data = Vec::new();
        db.save(&mut data, DatabaseKey::new().with_password("opens"))
            .unwrap();
        if let Some(site) = std::env::var_os("SAVE_KDBX") {
            std::fs::write(site, &data).unwrap();
        }
        assert!(is_keepass(&data) && !is_keepass(b"PK"));
        fails_with!(
            s.import_keepass(data.clone().into(), "other").await,
            CoreError::BadFile(BadFile::Password)
        );
        let cut_off = data[..data.len() / 2].to_vec();
        fails_with!(
            s.import_keepass(cut_off.into(), "opens").await,
            CoreError::BadFile(_)
        );
        assert_eq!(s.items().await.unwrap().items.len(), 1);
        let r = s.import_keepass(data.into(), "opens").await.unwrap();
        assert_eq!((r.items, r.missing), (1, 0));
        let all = s.items().await.unwrap().items;
        let e = &all.iter().find(|e| e.view.name == "Company").unwrap().view;
        let l = e.login.as_ref().unwrap();
        assert_eq!(l.password.as_deref(), Some("s3creta"));
        assert_eq!(s.folders().await.unwrap()[0].view.name, "Home");

        // The export with attachments carries everything, an odd name included.
        let id = e.id.unwrap();
        s.attach(id, "photo ñ.png", b"\x89PNG data").await.unwrap();
        s.attach(id, "note.txt", b"hello").await.unwrap();
        let (done, zip) = s.export_with_attachments().await.unwrap();
        assert_eq!((done.items, done.left_out.with_attachments), (2, 0));
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(&*zip)).unwrap();
        let mut open = |n: &str| {
            let mut b = Vec::new();
            zip.by_name(n).unwrap().read_to_end(&mut b).unwrap();
            b
        };
        assert_eq!(
            open(&format!("attachments/{id}/photo ñ.png")),
            b"\x89PNG data"
        );
        assert_eq!(open(&format!("attachments/{id}/note.txt")), b"hello");
        let json = String::from_utf8(open("data.json")).unwrap();
        assert_eq!(read(&s, &json, None).await.items(), 2);

        // And it goes into another account with everything. There are two alike, with a file each.
        let twin = s.create(new("twin", login("x"))).await.unwrap().id.unwrap();
        let other = s.create(new("twin", login("x"))).await.unwrap().id.unwrap();
        s.attach(twin, "a.txt", b"a").await.unwrap();
        s.attach(other, "b.txt", b"b").await.unwrap();
        let (_, zip) = s.export_with_attachments().await.unwrap();
        assert!(is_archive(&zip));
        let (d, c) = (Data::new(), register(false).await);
        let t = log_in(&d.open(), &local(), &c).await;
        // One of the same name that was already there is not touched.
        t.create(new("Company", login("x"))).await.unwrap();
        let i = read_archive(&zip).unwrap();
        assert_eq!((i.items(), i.attachments()), (4, 4));
        let r = t.import(i.clone(), None).await.unwrap();
        assert_eq!((r.items, r.missing, r.attachments), (4, 0, 4), "{r:?}");
        assert!(r.lost.is_empty());
        let mut files = Vec::new();
        for e in t.items().await.unwrap().items {
            for a in e.view.attachments.into_iter().flatten() {
                let id = e.view.id.unwrap();
                let data = t.download_attachment(id, &a.id.unwrap()).await.unwrap();
                files.push((e.view.name.clone(), a.file_name.unwrap(), data.to_vec()));
            }
        }
        files.sort();
        let expected = [
            ("Company", "note.txt", &b"hello"[..]),
            ("Company", "photo ñ.png", b"\x89PNG data"),
            ("twin", "a.txt", b"a"),
            ("twin", "b.txt", b"b"),
        ];
        let expected = expected.map(|(a, b, c)| (a.to_owned(), b.to_owned(), c.to_vec()));
        assert_eq!(files, expected);
        let r = t.import(i.without_attachments(), None).await.unwrap();
        assert_eq!((r.items, r.attachments, r.lost.len()), (4, 0, 0));

        // The alias details are stored encrypted and cannot be seen while locked.
        assert!(s.alias().await.unwrap() == Alias::default());
        let a = Alias {
            service: AliasService::SimpleLogin,
            key: String::from("alias-key").into(),
            domain: String::new(),
            address: "https://alias.test".into(),
        };
        s.remember_alias(&a).await.unwrap();
        assert!(s.alias().await.unwrap() == a);
        assert!(!format!("{a:?}").contains("alias-key"));
        s.lock().await;
        fails_with!(s.alias().await, CoreError::Locked);
        fails_with!(s.import_keepass(vec![].into(), "").await, CoreError::Locked);
    });
}

/// Against a fake service: what has to arrive does arrive.
#[test]
#[ignore = "needs the local server"]
fn email_alias() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    in_runtime(async {
        let (d, c) = (Data::new(), register(true).await);
        let s = log_in(&d.open(), &local(), &c).await;
        for (state, works) in [("201 Created", true), ("401 No", false)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = format!("http://{}/", listener.local_addr().unwrap());
            let service = tokio::spawn(async move {
                let (mut c, _) = listener.accept().await.unwrap();
                let mut b = vec![0; 8192];
                let n = c.read(&mut b).await.unwrap();
                let body = r#"{"alias":"new@alias.test"}"#;
                let r = format!(
                    "HTTP/1.1 {state}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                c.write_all(r.as_bytes()).await.unwrap();
                String::from_utf8_lossy(&b[..n]).to_lowercase()
            });
            let a = Alias {
                service: AliasService::SimpleLogin,
                key: String::from("the-password").into(),
                address,
                ..Default::default()
            };
            let r = s.generate_username(UsernameRecipe::Alias(a)).await;
            let requested = service.await.unwrap();
            assert!(
                requested.starts_with("post /api/alias/random/new "),
                "{requested}"
            );
            assert!(requested.contains("the-password"));
            if works {
                assert_eq!(r.unwrap(), "new@alias.test");
            } else {
                fails_with!(r, CoreError::AliasKey);
            }
        }
    });
}

#[test]
fn each_alias_service_and_the_ssh_key_with_a_password() {
    for service in [
        AliasService::AddyIo,
        AliasService::DuckDuckGo,
        AliasService::Fastmail,
        AliasService::Firefox,
        AliasService::ForwardEmail,
        AliasService::SimpleLogin,
    ] {
        let a = Alias {
            service,
            ..Default::default()
        };
        // The SDK has to understand the request.
        crate::utils::alias_request(&a).unwrap();
    }
    let d = Data::new();
    std::fs::create_dir_all(&d.0).unwrap();
    let path = d.0.join("password").to_string_lossy().into_owned();
    let mut o = std::process::Command::new(openssh("ssh-keygen"));
    o.args(["-q", "-t", "ed25519", "-N", "opens", "-f", &path]);
    assert!(o.status().unwrap().success());
    let text = std::fs::read_to_string(&path).unwrap();
    fails_with!(read_ssh_key(&text, None), CoreError::KeyHasPassword);
    fails_with!(
        read_ssh_key(&text, Some("other".into())),
        CoreError::BadFile(BadFile::Password)
    );
    let k = read_ssh_key(&text, Some("opens".into())).unwrap();
    let public_key = std::fs::read_to_string(format!("{path}.pub")).unwrap();
    assert!(public_key.starts_with(k.public_key.trim()));
}
