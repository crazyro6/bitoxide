//! Checks the core with a bitwarden.com TEST account. It only touches what it creates, and deletes
//! it at the end. The API key and the password are typed here and are neither shown nor stored.
//!
//! `check_account <local server> <file>` does the same with a made-up account.

use std::{io::Write, time::Duration};

use bitoxide_core::{CoreError, Engine, Notification, Server, Session, Step, vault::*};

type CoreResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn main() -> CoreResult<()> {
    let runtime = bitoxide_core::runtime()?;
    let r = runtime.block_on(runtime.spawn(async {
        let folder = std::env::temp_dir().join(format!("check-{}", std::process::id()));
        let r = check(&Engine::open(&folder)?).await;
        let _ = std::fs::remove_dir_all(folder);
        r
    }))?;
    match &r {
        Ok(()) => println!("\nALL GOOD. You can close this window."),
        Err(e) => println!("\nFAILED: {e}\nCopy this message: it holds no secrets."),
    }
    r
}

fn ok(text: &str) {
    println!("  ok  {text}");
}

fn require(truth: bool, text: &str) -> CoreResult<()> {
    if truth { Ok(()) } else { Err(text.into()) }
}

fn is_hidden(text: &str) -> CoreResult<String> {
    let t = rpassword::prompt_password(text)?;
    require(
        !t.trim().is_empty(),
        "nothing was received; right-click to paste",
    )?;
    Ok(t)
}

async fn log_in(n: &Engine) -> CoreResult<Session> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [server, file] = args.as_slice() {
        let c = std::fs::read_to_string(file)?;
        let field = |name: &str| {
            let r = c
                .split(&format!("\"{name}\": \""))
                .nth(1)
                .and_then(|r| r.split('"').next());
            r.unwrap_or_default().to_owned()
        };
        let s = Server::own(server)?;
        return match n.log_in(&s, &field("email"), &field("password")).await? {
            Step::LoggedIn(s) => Ok(*s),
            Step::CodeNeeded(_) | Step::PasswordNeeded(_) => Err("asks for something else".into()),
        };
    }
    println!("Use only your bitwarden.com TEST account, never the real one.");
    println!("The API key is at vault.bitwarden.com > Settings > Security > Keys.\n");
    print!("client_id (starts with user.): ");
    std::io::stdout().flush()?;
    let mut id = String::new();
    std::io::stdin().read_line(&mut id)?;
    require(
        id.trim().starts_with("user."),
        "the client_id must start with user.",
    )?;
    let secret = is_hidden("client_secret (not shown): ")?;
    let password = is_hidden("Master password (not shown): ")?;
    println!();
    Ok(
        n.log_in_with_api_key(&Server::bitwarden_com(), &id, &secret, &password)
            .await?,
    )
}

async fn check(n: &Engine) -> CoreResult<()> {
    let s = log_in(n).await?;
    s.sync(true).await?;
    let before = s.items().await?;
    ok(&format!("log in and sync ({} items)", before.items.len()));
    require(
        before.unknown_items == 0,
        "there are items we do not understand",
    )?;

    let mut listener = s.listen().await;
    let a = tokio::time::timeout(Duration::from_secs(20), listener.next()).await;
    match a {
        Ok(Some(Notification::Connected)) => ok("real-time notifications connected"),
        _ => {
            println!("  WARNING  real-time notifications do not connect; carrying on with the rest")
        }
    }

    let mut created_items = Vec::new();
    let r = operations(&s, &mut created_items).await;
    // Whatever happens, what was created is deleted.
    let ids: Vec<_> = created_items
        .iter()
        .filter_map(|v: &CipherView| v.id)
        .collect();
    if !ids.is_empty() {
        s.move_to_trash(ids.clone()).await?;
        s.delete_forever(ids).await?;
        ok("trash and deletion of what was created");
    }
    r?;
    s.sync(true).await?;
    let remaining = s.items().await?.items.len();
    require(remaining == before.items.len(), "it was not left as it was")?;
    s.log_out().await?;
    ok("the account is left as it was");
    Ok(())
}

async fn operations(s: &Session, created_items: &mut Vec<CipherView>) -> CoreResult<()> {
    let item_types = [
        CipherViewType::Login(LoginView {
            username: Some("made.up.user".into()),
            password: Some("made-up-ñ€🔐".into()),
            password_revision_date: None,
            uris: None,
            totp: None,
            autofill_on_page_load: None,
            http_authentication_enabled: None,
            fido2_credentials: None,
        }),
        CipherViewType::SecureNote(SecureNoteView {
            r#type: SecureNoteType::Generic,
        }),
        CipherViewType::Card(CardView {
            cardholder_name: Some("Cardholder".into()),
            exp_month: Some("9".into()),
            exp_year: Some("2031".into()),
            code: Some("000".into()),
            brand: None,
            number: Some("4000000000000000".into()),
        }),
    ];
    for item_type in item_types {
        let v = s
            .create(CipherCreateRequest {
                organization_id: None,
                collection_ids: vec![],
                folder_id: None,
                name: "Check".into(),
                notes: Some("deletes itself".into()),
                favorite: false,
                reprompt: CipherRepromptType::None,
                r#type: item_type,
                fields: vec![],
                archived_date: None,
            })
            .await?;
        created_items.push(v.clone());
        s.sync(true).await?;
        let saved = s.item(v.id.ok_or("without id")?).await?.view;
        let difference = saved.revision_date - v.revision_date;
        println!(
            "  info  the saved date differs by {} microseconds",
            difference.num_microseconds().unwrap_or(i64::MAX)
        );
        let mut change = v.clone();
        change.name = "Check edited".into();
        s.edit(&v, change.clone()).await?;
        s.sync(true).await?;
        let read_back = s.item(v.id.ok_or("without id")?).await?;
        require(
            read_back.view.name == change.name,
            "the edit did not arrive",
        )?;
        require(read_back.read_only.is_none(), "it was left read-only")?;
        // The previous version can no longer be saved.
        match s.edit(&v, v.clone()).await {
            Err(CoreError::Conflict) => {}
            _ => return Err("a newer change could be overwritten".into()),
        }
    }
    ok("create, edit and protect newer changes (3 types)");
    let folder = s.create_folder("Check").await?;
    let r = s.rename_folder(&folder, "Check 2").await;
    s.delete_folder(folder.id.ok_or("without id")?).await?;
    r?;
    ok("folders");
    Ok(())
}
