//! Tests of archiving, attachments, Sends and several accounts at once.

use bitwarden_auth::send_access::{
    SendAccessCredentials, SendAccessTokenRequest, SendPasswordCredentials,
};
use bitwarden_core::key_management::SymmetricKeySlotId;
use bitwarden_crypto::{OctetStreamBytes, PrimitiveEncryptable};
use bitwarden_send::*;
use chrono::Utc;

use super::*;

/// Data that is not text and does not repeat.
fn bytes(count: usize) -> Vec<u8> {
    let mut n = 0x9e37_79b9_u32;
    let next_one = |_| {
        n ^= n << 13;
        n ^= n >> 17;
        n ^= n << 5;
        n as u8
    };
    (0..count).map(next_one).collect()
}

async fn view(s: &Session, id: CipherId) -> CipherView {
    s.item(id).await.unwrap().view
}

async fn attachments(s: &Session, id: CipherId) -> Vec<(String, String)> {
    let v = view(s, id).await.attachments.unwrap_or_default();
    let data = |a: AttachmentView| (a.id.unwrap(), a.file_name.unwrap());
    v.into_iter().map(data).collect()
}

async fn archive_and_attach(new_encryption: bool) {
    let c = register(new_encryption).await;
    let (one, two) = (Data::new(), Data::new());
    let a = log_in(&one.open(), &local(), &c).await;
    let b = log_in(&two.open(), &local(), &c).await;
    a.sync(false).await.unwrap();
    assert!(a.premium().await);
    let id = a.create(new("one", login("x"))).await.unwrap().id.unwrap();
    let other = a.create(new("two", login("x"))).await.unwrap().id.unwrap();

    // Archive.
    a.archive(vec![id, other]).await.unwrap();
    b.sync(false).await.unwrap();
    assert!(view(&b, id).await.archived_date.is_some());
    // Editing an archived item does not take it out of the archive.
    let before = view(&b, id).await;
    let mut after = before.clone();
    after.name = "switched".into();
    b.edit(&before, after).await.unwrap();
    a.sync(false).await.unwrap();
    let v = view(&a, id).await;
    assert!(v.archived_date.is_some() && v.name == "switched");
    b.unarchive(vec![id]).await.unwrap();
    a.sync(false).await.unwrap();
    assert!(view(&a, id).await.archived_date.is_none());
    assert!(view(&a, other).await.archived_date.is_some());

    // Attachments: empty, small and several megabytes, with odd names.
    let cases = [
        ("empty.txt", vec![]),
        ("ñandú 🔐.bin", bytes(33)),
        ("large.dat", bytes(5_000_001)),
    ];
    for (name, data) in &cases {
        a.attach(id, name, data).await.unwrap();
    }
    let repeated = a.attach(id, "empty.txt", b"x").await;
    fails_with!(repeated, CoreError::BadFile(BadFile::Repeated));
    b.sync(false).await.unwrap();
    let seen_ones = attachments(&b, id).await;
    assert_eq!(seen_ones.len(), 3);
    for (name, data) in &cases {
        let (attachment, _) = seen_ones.iter().find(|v| v.1 == *name).unwrap();
        assert_eq!(*b.download_attachment(id, attachment).await.unwrap(), *data);
    }
    // What the server has is encrypted.
    let path = format!("/ciphers/{id}/attachment/{}", seen_ones[0].0);
    let url = direct(&b, "GET", &path, Value::Null).await["url"].clone();
    let raw = reqwest::get(url.as_str().unwrap()).await.unwrap();
    let raw = raw.bytes().await.unwrap();
    let theirs = cases.iter().find(|c| c.0 == seen_ones[0].1).unwrap();
    assert!(raw.len() > theirs.1.len() && !raw.windows(16).any(|v| theirs.1.starts_with(v)));

    // Editing the item does not touch its attachments, and after changing them it can still be
    // edited.
    let before = view(&a, id).await;
    let mut after = before.clone();
    after.name = "again".into();
    a.edit(&before, after).await.unwrap();
    assert_eq!(attachments(&a, id).await.len(), 3);
    // The other device has an old version: first it is brought up to date.
    b.attach(id, "late.txt", b"x").await.unwrap();
    assert_eq!(view(&b, id).await.name, "again");
    for (attachment, _) in &seen_ones {
        b.delete_attachment(id, attachment).await.unwrap();
    }
    fails_with!(
        b.download_attachment(id, &seen_ones[0].0).await,
        CoreError::NotFound
    );
    a.sync(false).await.unwrap();
    let remaining = attachments(&a, id).await;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].1, "late.txt");

    // In the trash they cannot be changed, but they can be downloaded.
    a.move_to_trash(vec![id]).await.unwrap();
    fails_with!(a.attach(id, "n", b"x").await, CoreError::ReadOnly(_));
    let r = a.delete_attachment(id, &remaining[0].0).await;
    fails_with!(r, CoreError::ReadOnly(_));
    assert_eq!(
        *a.download_attachment(id, &remaining[0].0).await.unwrap(),
        b"x"
    );

    let large = vec![0; MAX_FILE as usize + 1];
    let r = a.attach(other, "huge", &large).await;
    fails_with!(r, CoreError::BadFile(BadFile::TooLarge));
    a.lock().await;
    fails_with!(a.attach(other, "n", b"x").await, CoreError::Locked);
    fails_with!(
        a.download_attachment(id, &remaining[0].0).await,
        CoreError::Locked
    );
}

#[test]
#[ignore = "needs the local server"]
fn archive_and_attach_old() {
    in_runtime(archive_and_attach(false));
}

#[test]
#[ignore = "needs the local server"]
fn archive_and_attach_new() {
    in_runtime(archive_and_attach(true));
}

/// Attachments from years ago have no key of their own.
#[test]
#[ignore = "needs the local server"]
fn a_very_old_attachment_is_read_and_renewed() {
    in_runtime(async {
        let c = register(false).await;
        let d = Data::new();
        let s = log_in(&d.open(), &local(), &c).await;
        let data = bytes(70_000);
        let (name, encrypted) = {
            let mut key_store = s.pm.0.internal.get_key_store().context();
            let key = SymmetricKeySlotId::User;
            let name = "old.bin".encrypt(&mut key_store, key).unwrap();
            let encrypted = OctetStreamBytes::from(data.clone())
                .encrypt(&mut key_store, key)
                .unwrap();
            (name.to_string(), encrypted.to_buffer().unwrap())
        };
        // The item has no key of its own either.
        let r = json!({ "type": 1, "name": name, "login": {} });
        let r = direct(&s, "POST", "/ciphers", r).await;
        let id: CipherId = r["id"].as_str().unwrap().parse().unwrap();
        let part = reqwest::multipart::Part::bytes(encrypted).file_name(name.clone());
        let r = reqwest::Client::new()
            .post(format!("{LOCAL}/api/ciphers/{id}/attachment"))
            .bearer_auth(s.tokens.get(None).await.unwrap().as_str())
            .multipart(
                reqwest::multipart::Form::new()
                    // This server requires a key. It is then removed from the local copy.
                    .text("key", name)
                    .part("data", part),
            )
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{:?}", r.text().await);
        s.sync(true).await.unwrap();
        let store = s.store::<Cipher>().unwrap();
        let mut without_key = store.get(id).await.unwrap().unwrap();
        without_key.attachments.as_mut().unwrap()[0].key = None;
        store.set(id, without_key).await.unwrap();
        let before = view(&s, id).await.attachments.unwrap().remove(0);
        assert!(before.key.is_none());
        let old_one = before.id.unwrap();
        assert_eq!(*s.download_attachment(id, &old_one).await.unwrap(), data);

        s.reencrypt(id, &old_one).await.unwrap();
        let now = view(&s, id).await.attachments.unwrap();
        assert_eq!(now.len(), 1);
        assert!(now[0].key.is_some());
        assert_eq!(now[0].file_name.as_deref(), Some("old.bin"));
        let new = now[0].id.clone().unwrap();
        assert_eq!(*s.download_attachment(id, &new).await.unwrap(), data);
    });
}

fn send_item(name: &str, what: SendViewType, auth: SendAuthType) -> SendAddRequest {
    SendAddRequest {
        name: name.into(),
        notes: Some("private note".into()),
        view_type: what,
        max_access_count: Some(5),
        disabled: false,
        hide_email: true,
        deletion_date: Utc::now() + chrono::TimeDelta::days(7),
        expiration_date: None,
        auth,
    }
}

fn text(t: &str) -> SendViewType {
    SendViewType::Text(SendTextView {
        text: Some(t.into()),
        hidden: true,
    })
}

fn file(name: &str) -> SendViewType {
    SendViewType::File(SendFileView {
        id: None,
        file_name: name.into(),
        size: None,
        size_name: None,
    })
}

/// Like whoever receives the link: they only know the link and, if there is one, the password.
async fn receive(link: &str, password: Option<&str>) -> Result<(SendAccessView, Vec<u8>), String> {
    let (root, rest) = link.split_once("/#/send/").unwrap();
    let (who, key) = rest.split_once('/').unwrap();
    let c = SendReceiveClient::new(Some(bitwarden_core::ClientSettings {
        identity_url: format!("{root}/identity"),
        api_url: format!("{root}/api"),
        ..Default::default()
    }));
    let permission = password.map(|p| {
        SendAccessCredentials::Password(SendPasswordCredentials {
            password_hash_b64: c.hash_send_password(key.into(), p.into()).unwrap(),
        })
    });
    let request = SendAccessTokenRequest {
        send_id: who.into(),
        send_access_credentials: permission,
    };
    let token = c.request_send_access_token(request).await;
    let token = token.map_err(|e| format!("{e:?}"))?.token;
    let r = c.access_send(token.clone()).await;
    let r = r.map_err(|e| format!("{e:?}"))?;
    let v = c.decrypt_send_access(key.into(), r).unwrap();
    let mut data = vec![];
    if let Some(f) = &v.file {
        let f = f.id.clone().unwrap();
        let r = c.get_file_download_data(token, f).await.unwrap();
        let encrypted = reqwest::get(r.url.unwrap()).await.unwrap();
        let encrypted = encrypted.bytes().await.unwrap();
        data = c.decrypt_send_access_file(key.into(), &encrypted).unwrap();
    }
    Ok((v, data))
}

async fn sends_round_trip(new_encryption: bool) {
    let c = register(new_encryption).await;
    let (one, two) = (Data::new(), Data::new());
    let a = log_in(&one.open(), &local(), &c).await;
    let b = log_in(&two.open(), &local(), &c).await;
    b.sync(false).await.unwrap();

    let t = "secret ñ€ 🔐\nline 2";
    let open = a
        .create_send(send_item("text", text(t), SendAuthType::None), None)
        .await
        .unwrap();
    let with_password = SendAuthType::Password {
        password: "password ñ".into(),
    };
    let data = bytes(3_000_001);
    let closed = a
        .create_send(
            send_item("file", file("mine.bin"), with_password),
            Some(data.clone()),
        )
        .await
        .unwrap();
    assert!(closed.view.has_password && !open.view.has_password);
    let (v, _) = receive(&open.link, None).await.unwrap();
    assert_eq!(v.name.as_deref(), Some("text"));
    assert_eq!(v.text.unwrap().text.as_deref(), Some(t));
    receive(&closed.link, None).await.unwrap_err();
    receive(&closed.link, Some("other")).await.unwrap_err();
    let (_, downloaded) = receive(&closed.link, Some("password ñ")).await.unwrap();
    assert_eq!(downloaded, data);

    // The other device sees them the same.
    b.sync(false).await.unwrap();
    let seen_ones = b.sends().await.unwrap();
    assert_eq!((seen_ones.sends.len(), seen_ones.unknown), (2, 0));
    for e in [&open, &closed] {
        let theirs = seen_ones.sends.iter().find(|v| v.view.id == e.view.id);
        let theirs = theirs.unwrap();
        assert_eq!(theirs.link, e.link);
        assert_eq!(theirs.view.notes.as_deref(), Some("private note"));
        assert!(theirs.read_only.is_none());
    }

    // Edit without touching the password.
    let change = |v: &SendView, name: &str, auth| SendEditRequest {
        name: name.into(),
        notes: v.notes.clone(),
        view_type: match &v.file {
            Some(f) => SendViewType::File(f.clone()),
            None => SendViewType::Text(v.text.clone().unwrap()),
        },
        max_access_count: v.max_access_count,
        disabled: v.disabled,
        hide_email: v.hide_email,
        deletion_date: v.deletion_date,
        expiration_date: v.expiration_date,
        auth,
    };
    let seen = |id| seen_ones.sends.iter().find(|e| e.view.id == id).unwrap();
    // Someone opening the link is not a change that can be overwritten.
    receive(&open.link, None).await.unwrap();
    let theirs = &seen(closed.view.id).view;
    let new = b
        .edit_send(theirs, change(theirs, "renamed", AuthEdit::Preserve))
        .await
        .unwrap();
    assert_eq!(new.link, closed.link);
    let (v, downloaded) = receive(&new.link, Some("password ñ")).await.unwrap();
    assert_eq!(v.name.as_deref(), Some("renamed"));
    assert_eq!(downloaded, data);
    // The first one still has the old version.
    let old_one = &closed.view;
    let r = a.edit_send(old_one, change(old_one, "overwritten", AuthEdit::Preserve));
    fails_with!(r.await, CoreError::Conflict);

    // Set a password on an open one and remove it from the other.
    let theirs = &seen(open.view.id).view;
    let auth = AuthEdit::Set {
        auth: SendAuthType::Password {
            password: "new".into(),
        },
    };
    let r = b.edit_send(theirs, change(theirs, "text", auth)).await;
    assert!(r.unwrap().view.has_password);
    receive(&open.link, None).await.unwrap_err();
    receive(&open.link, Some("new")).await.unwrap();
    let r = b.open_send_to_everyone(&new.view).await.unwrap();
    assert!(!r.view.has_password);
    receive(&new.link, None).await.unwrap();

    b.delete_send(open.view.id.unwrap()).await.unwrap();
    receive(&open.link, Some("new")).await.unwrap_err();
    // Deleted on one device and not on the other: it is not an error.
    a.delete_send(open.view.id.unwrap()).await.unwrap();
    a.sync(false).await.unwrap();
    assert_eq!(a.sends().await.unwrap().sends.len(), 1);

    // Nothing readable is left on disk, and nothing at all after logging out.
    for f in one.files().iter().filter(|a| !a.ends_with("in-use")) {
        let disk = std::fs::read(f).unwrap();
        let password = new.view.key.clone().unwrap();
        for t in ["renamed", "private note", password.as_str()] {
            let any = disk.windows(t.len()).any(|v| v == t.as_bytes());
            assert!(!any, "{t} unencrypted in {}", f.display());
        }
    }
    a.lock().await;
    fails_with!(a.sends().await, CoreError::Locked);
    a.log_out().await.unwrap();
    assert!(a.store::<Send>().unwrap().list().await.unwrap().is_empty());
}

#[test]
#[ignore = "needs the local server"]
fn sends_round_trip_old() {
    in_runtime(sends_round_trip(false));
}

#[test]
#[ignore = "needs the local server"]
fn sends_round_trip_new() {
    in_runtime(sends_round_trip(true));
}

/// A middleman that only answers file uploads badly.
async fn without_uploads() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut a, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                // One request per connection: the header that asks for it is added.
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(b) = a.read_u8().await else { return };
                    head.push(b);
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let (first, rest) = text.split_once("\r\n").unwrap();
                let upload = rest.to_lowercase().contains("multipart/form-data");
                if first.starts_with("POST") && upload {
                    let length = rest
                        .lines()
                        .find_map(|l| {
                            l.to_lowercase()
                                .strip_prefix("content-length: ")?
                                .parse()
                                .ok()
                        })
                        .unwrap_or(0);
                    let mut body = vec![0; length];
                    let _ = a.read_exact(&mut body).await;
                    let r = "HTTP/1.1 500 x\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    let _ = a.write_all(r.as_bytes()).await;
                    return;
                }
                let mut b = TcpStream::connect("127.0.0.1:8087").await.unwrap();
                let new = format!("{first}\r\nConnection: close\r\n{rest}");
                b.write_all(new.as_bytes()).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
            });
        }
    });
    address
}

#[test]
#[ignore = "needs the local server"]
fn a_failed_upload_leaves_nothing_half_done() {
    in_runtime(async {
        let c = register(true).await;
        let d = Data::new();
        let server = Server::own(&without_uploads().await).unwrap();
        let s = log_in(&d.open(), &server, &c).await;
        let id = s.create(new("x", login("y"))).await.unwrap().id.unwrap();
        assert!(s.attach(id, "a.bin", &bytes(9000)).await.is_err());
        let new = send_item("x", file("a.bin"), SendAuthType::None);
        assert!(s.create_send(new, Some(bytes(9000))).await.is_err());
        s.sync(true).await.unwrap();
        assert!(attachments(&s, id).await.is_empty());
        assert!(s.sends().await.unwrap().sends.is_empty());
        // It can be repeated the right way, and the item edited without a conflict.
        let before = view(&s, id).await;
        s.edit(&before, before.clone()).await.unwrap();
    });
}

#[test]
#[ignore = "needs the local server"]
fn share_offline() {
    in_runtime(async {
        let c = register(true).await;
        let d = Data::new();
        let network = Cut::new().await;
        let server = Server::own(&network.1).unwrap();
        let s = log_in(&d.open(), &server, &c).await;
        let id = s.create(new("x", login("y"))).await.unwrap().id.unwrap();
        let e = s.create_send(send_item("e", text("t"), SendAuthType::None), None);
        let e = e.await.unwrap();
        s.attach(id, "a.txt", b"hello").await.unwrap();
        let attachment = attachments(&s, id).await.remove(0).0;
        network.cut(true).await;
        fails_with!(s.archive(vec![id]).await, CoreError::Offline);
        fails_with!(s.unarchive(vec![id]).await, CoreError::Offline);
        fails_with!(s.attach(id, "b", b"x").await, CoreError::Offline);
        fails_with!(
            s.download_attachment(id, &attachment).await,
            CoreError::Offline
        );
        fails_with!(
            s.delete_attachment(id, &attachment).await,
            CoreError::Offline
        );
        let other = send_item("f", text("t"), SendAuthType::None);
        fails_with!(s.create_send(other, None).await, CoreError::Offline);
        let delete = s.delete_send(e.view.id.unwrap()).await;
        fails_with!(delete, CoreError::Offline);
        // Everything is as it was.
        network.cut(false).await;
        s.sync(true).await.unwrap();
        assert_eq!(s.sends().await.unwrap().sends.len(), 1);
        assert_eq!(attachments(&s, id).await.len(), 1);
        assert_eq!(
            *s.download_attachment(id, &attachment).await.unwrap(),
            b"hello"
        );
    });
}

/// Whoever already used the program does not have the Sends in their copy, and the server has not
/// changed.
#[test]
#[ignore = "needs the local server"]
fn sends_arrive_after_updating_the_program() {
    in_runtime(async {
        let c = register(true).await;
        let d = Data::new();
        let s = log_in(&d.open(), &local(), &c).await;
        let e = send_item("e", text("t"), SendAuthType::None);
        s.create_send(e, None).await.unwrap();
        s.sync(false).await.unwrap();
        let without = s.sync(false).await.unwrap();
        assert_eq!(without, SyncOutcome::NoChanges);
        s.store::<Send>().unwrap().remove_all().await.unwrap();
        let old = |c: &mut crate::storage::Account| {
            c.parts = 0;
            c.premium = false;
        };
        s.test_account().change(old).await.unwrap();
        let r = s.sync(false).await.unwrap();
        assert_eq!(r, SyncOutcome::Updated);
        assert_eq!(s.sends().await.unwrap().sends.len(), 1);
        assert!(s.premium().await);
    });
}

#[test]
#[ignore = "needs the local server"]
fn two_accounts_at_once_do_not_mix() {
    in_runtime(async {
        let (one, two) = (register(true).await, register(false).await);
        let d = Data::new();
        let n = d.open();
        let a = log_in(&n, &local(), &one).await;
        let b = log_in(&n, &local(), &two).await;
        a.create(new("from A", login("x"))).await.unwrap();
        b.create(new("from B", login("x"))).await.unwrap();
        let (x, y) = tokio::join!(a.sync(true), b.sync(true));
        x.unwrap();
        y.unwrap();
        a.lock().await;
        fails_with!(a.items().await, CoreError::Locked);
        let theirs_all = b.items().await.unwrap().items;
        assert_eq!(theirs_all.len(), 1);
        assert_eq!(theirs_all[0].view.name, "from B");
        fails_with!(a.unlock(&two.password).await, CoreError::WrongPassword);
        a.unlock(&one.password).await.unwrap();
        assert_eq!(a.items().await.unwrap().items[0].view.name, "from A");
        // Closing one leaves the other whole.
        a.log_out().await.unwrap();
        drop(a);
        let remaining = n.accounts().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].as_ref().unwrap().email, two.email);
        assert_eq!(b.items().await.unwrap().items.len(), 1);
        b.sync(true).await.unwrap();
    });
}

#[test]
fn the_link_depends_on_the_server() {
    let cases = [
        (Server::bitwarden_com(), "https://send.bitwarden.com/#"),
        (Server::bitwarden_eu(), "https://vault.bitwarden.eu/#/send/"),
        (
            Server::own("https://b.example.test/bw/").unwrap(),
            "https://b.example.test/bw/#/send/",
        ),
    ];
    for (s, base) in cases {
        assert_eq!(s.sends_web(), base);
    }
}
