//! Creates a made-up account, with something in it, on the test server of this computer, and saves
//! its data in the given file:
//! `cargo run --features tests --example made_up_account -- account.json`

use bitoxide_core::{Engine, Server, Step, test_accounts};

const LOCAL: &str = "http://127.0.0.1:8087";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let file = std::env::args().nth(1).ok_or("the file is missing")?;
    let data = std::env::temp_dir().join(format!("account-{}", uuid::Uuid::new_v4()));
    let folder = data.clone();
    let runtime = bitoxide_core::runtime()?;
    let job = runtime.spawn(async move {
        let (email, password) = test_accounts::made_up_account(LOCAL).await;
        let n = Engine::open(&folder).unwrap();
        let server = Server::own(LOCAL).unwrap();
        let Step::LoggedIn(s) = n.log_in(&server, &email, &password).await.unwrap() else {
            panic!("a new account does not ask for a code")
        };
        for i in 0..40 {
            let request = serde_json::from_value(serde_json::json!({
                "organizationId": null, "collectionIds": [], "folderId": null, "fields": [],
                "name": format!("Made-up site {i:02}"), "notes": null, "favorite": i % 9 == 0,
                "reprompt": 0,
                "type": { "login": {
                    "username": format!("user{i}@example.test"), "password": format!("password-{i}"),
                    "uris": [{ "uri": "https://example.test", "match": null, "uriChecksum": null }],
                    "totp": "JBSWY3DPEHPK3PXP"
                } }
            }));
            s.create(request.unwrap()).await.unwrap();
        }
        s.log_out().await.unwrap();
        serde_json::json!({ "email": email, "password": password, "server": LOCAL })
    });
    let account = runtime.block_on(job)?;
    std::fs::write(file, account.to_string())?;
    // The temporary folder belongs to this same program.
    let _ = std::fs::remove_dir_all(data);
    Ok(())
}
