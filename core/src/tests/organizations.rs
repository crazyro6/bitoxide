//! Organization tests: sharing, permissions, collections and policies.

use super::*;
use crate::test_accounts::Permissions;

async fn view(s: &Session, id: CipherId) -> CipherView {
    s.item(id).await.unwrap().view
}

fn key_of(v: &CipherView) -> Option<String> {
    v.login.as_ref().unwrap().password.clone()
}

async fn share(new_encryption: bool) {
    let (ca, cb) = (register(new_encryption).await, register(false).await);
    let (one, two) = (Data::new(), Data::new());
    let a = log_in(&one.open(), &local(), &ca).await;
    let b = log_in(&two.open(), &local(), &cb).await;
    a.sync(true).await.unwrap();
    b.sync(true).await.unwrap();
    assert!(a.organizations().await.is_empty());

    let o = test_accounts::organization(&a, "Made-up company").await;
    let reading = Permissions {
        read_only: true,
        ..Permissions::default()
    };
    o.add(&a, &b, &[(0, Permissions::default()), (1, reading)])
        .await;
    b.sync(true).await.unwrap();
    let orgs = b.organizations().await;
    assert_eq!(orgs.len(), 1);
    assert!(orgs[0].name == "Made-up company" && orgs[0].active);
    let names = |c: Vec<OrgCollection>| {
        let mut n: Vec<_> = c
            .into_iter()
            .map(|c| (c.view.name, c.view.read_only, c.damaged))
            .collect();
        n.sort();
        n
    };
    assert_eq!(
        names(b.collections().await.unwrap()),
        [
            ("Main".to_owned(), false, false),
            ("Team/Servers".to_owned(), true, false)
        ]
    );

    // Create directly in the organization.
    let mut n = new("everyone's", login("shared"));
    n.organization_id = Some(o.id);
    n.collection_ids = vec![o.collections[0]];
    let id = a.create(n).await.unwrap().id.unwrap();
    b.sync(true).await.unwrap();
    let v = view(&b, id).await;
    assert_eq!(key_of(&v).as_deref(), Some("shared"));
    assert_eq!(v.collection_ids, [o.collections[0]]);

    // What one member changes the other sees, and two changes at once do not overwrite each other.
    let for_app = view(&a, id).await;
    let mut d = v.clone();
    d.login.as_mut().unwrap().password = Some("switched".into());
    b.edit(&v, d).await.unwrap();
    let mut d = for_app.clone();
    d.name = "another name".into();
    assert!(matches!(
        a.edit(&for_app, d).await,
        Err(CoreError::Conflict)
    ));
    let v = view(&a, id).await;
    assert_eq!(key_of(&v).as_deref(), Some("switched"));
    let mut d = v.clone();
    d.name = "another name".into();
    a.edit(&v, d).await.unwrap();

    // Share one of its own, with an attachment and with password history.
    let id2 = a.create(new("mine", login("stale"))).await.unwrap();
    let mut d = id2.clone();
    d.login.as_mut().unwrap().password = Some("new".into());
    let v = a.edit(&id2, d).await.unwrap();
    let id2 = v.id.unwrap();
    a.attach(id2, "paper ñ.txt", b"content").await.unwrap();
    let v = view(&a, id2).await;
    assert!(a.share(&v, o.id, vec![]).await.is_err());
    a.share(&v, o.id, vec![o.collections[1]]).await.unwrap();
    a.sync(true).await.unwrap();
    b.sync(true).await.unwrap();
    for s in [&a, &b] {
        let v = view(s, id2).await;
        assert_eq!(v.organization_id, Some(o.id));
        assert_eq!(key_of(&v).as_deref(), Some("new"));
        assert_eq!(v.password_history.as_ref().unwrap()[0].password, "stale");
        let attachment = v.attachments.as_ref().unwrap()[0].id.clone().unwrap();
        assert_eq!(
            **s.download_attachment(id2, &attachment).await.unwrap(),
            *b"content"
        );
    }
    let v = view(&a, id2).await;
    assert!(a.share(&v, o.id, vec![o.collections[0]]).await.is_err());

    // In the second collection the member can only read.
    let e = b.item(id2).await.unwrap();
    assert!(e.read_only.is_some());
    let mut d = e.view.clone();
    d.name = "no".into();
    assert!(matches!(
        b.edit(&e.view, d).await,
        Err(CoreError::ReadOnly(_))
    ));
    // But the star and the folder are its own.
    let folder = b.create_folder("my own").await.unwrap().id;
    b.change_own_data(id2, folder, true).await.unwrap();
    b.sync(true).await.unwrap();
    a.sync(true).await.unwrap();
    let v = view(&b, id2).await;
    assert!(v.favorite && v.folder_id == folder);
    let v = view(&a, id2).await;
    assert!(!v.favorite && v.folder_id.is_none());

    // Change collections. The member cannot remove it from where it can only read.
    let v = a
        .put_in_collections(&v, o.collections.clone())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.collection_ids.len(), 2);
    b.sync(true).await.unwrap();
    let v = view(&b, id2).await;
    assert!(b.item(id2).await.unwrap().read_only.is_none());
    let v = b.put_in_collections(&v, vec![]).await.unwrap().unwrap();
    assert_eq!(v.collection_ids, [o.collections[1]]);
    a.sync(true).await.unwrap();
    assert_eq!(view(&a, id2).await.collection_ids, [o.collections[1]]);

    // Lock and unlock without a network: the organization's keys come back.
    b.lock().await;
    b.unlock(&cb.password).await.unwrap();
    assert_eq!(key_of(&view(&b, id).await).as_deref(), Some("switched"));

    // Trash.
    a.move_to_trash(vec![id]).await.unwrap();
    b.sync(true).await.unwrap();
    assert!(view(&b, id).await.deleted_date.is_some());
    a.restore(vec![id]).await.unwrap();
    assert!(view(&a, id).await.deleted_date.is_none());

    // A damaged key only locks its organization's things.
    let other = test_accounts::organization(&a, "Other").await;
    let mut n = new("the other one's", login("x"));
    n.organization_id = Some(other.id);
    n.collection_ids = vec![other.collections[0]];
    let id3 = a.create(n).await.unwrap().id.unwrap();
    a.sync(true).await.unwrap();
    a.test_account()
        .change(|c| c.organizations.corrupt(other.id))
        .await
        .unwrap();
    a.lock().await;
    a.unlock(&ca.password).await.unwrap();
    assert_eq!(key_of(&view(&a, id).await).as_deref(), Some("switched"));
    assert!(a.item(id3).await.is_err());
    let list = a.items().await.unwrap();
    assert_eq!((list.items.len(), list.unknown_items), (2, 1));
    // Syncing brings the good one and it opens again.
    a.sync(true).await.unwrap();
    assert!(a.item(id3).await.is_ok());
}

#[test]
#[ignore = "needs the local server"]
fn share_with_an_organization() {
    in_runtime(share(false));
}

#[test]
#[ignore = "needs the local server"]
fn share_with_an_organization_new_encryption() {
    in_runtime(share(true));
}

#[test]
#[ignore = "needs the local server"]
fn hidden_passwords_and_policies() {
    in_runtime(async {
        let (ca, cb) = (register(false).await, register(false).await);
        let (one, two) = (Data::new(), Data::new());
        let a = log_in(&one.open(), &local(), &ca).await;
        let b = log_in(&two.open(), &local(), &cb).await;
        a.sync(true).await.unwrap();
        let o = test_accounts::organization(&a, "With policies").await;
        let hide_passwords = Permissions {
            hide_passwords: true,
            ..Permissions::default()
        };
        o.add(&a, &b, &[(0, hide_passwords)]).await;
        let mut n = new("hides", login("secret_key"));
        n.organization_id = Some(o.id);
        n.collection_ids = vec![o.collections[0]];
        let id = a.create(n).await.unwrap().id.unwrap();
        b.sync(true).await.unwrap();
        let v = view(&b, id).await;
        assert!(!v.view_password && v.edit);
        // When editing something else, the password that is not visible is not lost.
        let mut d = v.clone();
        d.name = "with another name".into();
        b.edit(&v, d).await.unwrap();
        a.sync(true).await.unwrap();
        let v = view(&a, id).await;
        assert_eq!(v.name, "with another name");
        assert_eq!(key_of(&v).as_deref(), Some("secret_key"));

        assert_eq!(b.policies().await, Policies::default());
        o.policy(&a, 3, json!(null)).await;
        o.policy(&a, 5, json!(null)).await;
        o.policy(&a, 6, json!(null)).await;
        b.set_pin("4821", true).await.unwrap();
        o.policy(&a, 14, json!(null)).await;
        o.policy(&a, 7, json!({ "disableHideEmail": true })).await;
        o.policy(&a, 2, json!({ "minLength": 20, "useSpecial": true }))
            .await;
        a.sync(true).await.unwrap();
        b.sync(true).await.unwrap();
        let n = b.policies().await;
        assert_eq!(n.no_personal_items, Some(o.id));
        // The existing PIN is removed, and another cannot be set.
        assert_eq!(b.unlock_methods().await.pin, None);
        assert!(b.set_pin("4821", false).await.is_err());
        b.lock().await;
        assert!(b.unlock_with_pin("4821").await.is_err() && b.locked());
        b.unlock(&cb.password).await.unwrap();
        assert!(n.without_sends && n.sends_with_email);
        let g = n.generator.unwrap();
        assert!(g.min_length == Some(20) && g.use_special == Some(true));
        // Whoever runs the organization does not have those limits, except the generator's.
        let n = a.policies().await;
        assert!(n.no_personal_items.is_none() && !n.without_sends && n.lock_timeout.is_none());
        assert!(n.generator.is_some());
    });
}
