//! Acts as the open program to test the real official extension: it creates a made-up account, sets
//! up a fake Windows Hello and waits for the browser. It says yes unless the file `say-no` is in
//! the folder:
//! `cargo run --features tests --example for_the_extension -- folder`

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{path::PathBuf, sync::Arc};

    use bitoxide_core::{Desktop, Engine, Hello, Server, Session, Step, UserId, test_accounts};

    const LOCAL: &str = "http://127.0.0.1:8087";

    struct FakeDesktop(PathBuf);
    impl Hello for FakeDesktop {
        fn available(&self) -> bool {
            true
        }
        fn confirm(&self, text: &str) -> bool {
            let yes = !self.0.join("say-no").exists();
            println!("question: {text}; answer: {yes}");
            yes
        }
        fn sign(&self, _: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
            None
        }
    }

    struct TestDesk(Arc<Session>, Arc<FakeDesktop>);
    #[async_trait::async_trait]
    impl Desktop for TestDesk {
        async fn account(&self, u: UserId) -> Option<(Arc<Session>, String)> {
            (self.0.user() == u).then(|| (self.0.clone(), "unlock the account".into()))
        }
        fn hello(&self) -> Arc<dyn Hello> {
            self.1.clone()
        }
        fn question(&self) -> String {
            "confirm".into()
        }
        fn link(&self, link: String) {
            println!("link: {link}");
        }
    }

    let folder: PathBuf = std::env::args()
        .nth(1)
        .ok_or("the folder is missing")?
        .into();
    std::fs::create_dir_all(&folder)?;
    let runtime = bitoxide_core::runtime()?;
    let job = runtime.spawn(async move {
        let (email, password) = test_accounts::made_up_account(LOCAL).await;
        let n = Engine::open(&folder).unwrap();
        let server = Server::own(LOCAL).unwrap();
        let Step::LoggedIn(s) = n.log_in(&server, &email, &password).await.unwrap() else {
            panic!("a new account does not ask for a code")
        };
        let hello = Arc::new(FakeDesktop(folder.clone()));
        s.set_hello(hello.clone(), "set it".into(), false)
            .await
            .unwrap();
        // With the account locked here, as it will be almost always.
        s.lock().await;
        let account = serde_json::json!({ "email": email, "password": password });
        std::fs::write(folder.join("account.json"), account.to_string()).unwrap();
        let channel = bitoxide_core::channel_name(&folder);
        bitoxide_core::serve_browsers(&channel, Arc::new(TestDesk(Arc::new(*s), hello))).await
    });
    Ok(runtime.block_on(job)??)
}
