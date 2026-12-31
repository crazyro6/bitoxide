//! Without a server. The files in `tests/official` were not made by this program: `account-*` are
//! those of the official app's tests and `openssl-*` come from `encrypt_with_openssl.sh`.

use bitwarden_core::key_management::crypto::InitUserCryptoRequest;
use bitwarden_crypto::Kdf;
use bitwarden_pm::PasswordManagerClient;
use bitwarden_vault::{CipherType, CipherView};
use serde_json::{Value, json};

use super::{
    Import, Origin, Reason,
    export::{encrypt, to_csv},
    import::{decrypt, read_account_encrypted, read_plain, reasons},
    item_json, other_managers, read_text,
};
use crate::{CoreError, error::BadFile};

fn official(name: &str) -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/official/");
    std::fs::read_to_string(format!("{path}{name}")).unwrap()
}

fn bad(r: Result<impl Sized, CoreError>) -> BadFile {
    match r {
        Err(CoreError::BadFile(m)) => m,
        Err(f) => panic!("another failure: {f}"),
        Ok(_) => panic!("it was accepted"),
    }
}

/// Without what changes on import and without what is empty.
fn clean(v: &Value) -> Value {
    match v {
        Value::Object(o) => o
            .iter()
            .filter(|(c, _)| {
                ![
                    "id",
                    "folderId",
                    "organizationId",
                    "collectionIds",
                    "revisionDate",
                    "key",
                    "organizationUseTotp",
                    "edit",
                    "viewPassword",
                    "partial",
                    "secureNote",
                ]
                .contains(&c.as_str())
            })
            .map(|(c, v)| {
                let c = if c == "fingerprint" {
                    "keyFingerprint"
                } else {
                    c
                };
                let v = match v.as_str().map(str::parse::<chrono::DateTime<chrono::Utc>>) {
                    Some(Ok(f)) => json!(f),
                    _ => clean(v),
                };
                (c.to_owned(), v)
            })
            .filter(|(c, v)| c != "httpAuthenticationEnabled" || v == true)
            .filter(|(_, v)| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty))
            .collect(),
        Value::Array(a) => a.iter().map(clean).collect(),
        v => v.clone(),
    }
}

fn in_runtime<T: Send + 'static>(f: impl Future<Output = T> + Send + 'static) -> T {
    let m = crate::runtime().unwrap();
    m.block_on(m.spawn(f)).unwrap()
}

async fn official_account(data: &Value) -> PasswordManagerClient {
    let pm = PasswordManagerClient(bitwarden_core::Client::new(None));
    let r: InitUserCryptoRequest = serde_json::from_value(data["account"].clone()).unwrap();
    pm.0.crypto().initialize_user_crypto(r).await.unwrap();
    pm
}

#[test]
fn opens_exports_from_the_official_app() {
    for version in ["account-v1.json", "account-v2.json"] {
        let data: Value = serde_json::from_str(&official(version)).unwrap();
        let expected = data["expected"].clone();
        let (read_data, other) = in_runtime(async move {
            let pm = official_account(&data).await;
            let doc = &data["exportJson"];
            let read_data = read_account_encrypted(&pm, doc).await.unwrap();
            let mut foreign = doc.clone();
            foreign["encKeyValidation_DO_NOT_EDIT"] = doc["items"][0]["name"].clone();
            let pm = PasswordManagerClient(bitwarden_core::Client::new(None));
            (read_data, read_account_encrypted(&pm, &foreign).await)
        });
        assert_eq!(bad(other), BadFile::OtherAccount);
        assert_eq!(read_data.skipped, []);
        assert_eq!(read_data.folders, ["Important"]);
        let expected_ones = expected["ciphers"].as_array().unwrap();
        let with_folder =
            (0..expected_ones.len()).filter(|i| !expected_ones[*i]["folderId"].is_null());
        assert_eq!(
            read_data.relation,
            with_folder.map(|i| (i, 0)).collect::<Vec<_>>()
        );
        assert_eq!(read_data.items.len(), expected_ones.len());
        for (e, o) in read_data.items.iter().zip(expected_ones) {
            assert_eq!(
                clean(&item_json::to_json(e)),
                clean(o),
                "{version}: {}",
                e.name
            );
        }
    }
}

/// The eight kinds of item, with all their data.
fn a_bit_of_everything() -> Vec<CipherView> {
    let data: Value = serde_json::from_str(&official("account-v1.json")).unwrap();
    let doc = json!({ "items": data["expected"]["ciphers"] });
    let mut doc = doc;
    for e in doc["items"].as_array_mut().unwrap() {
        if let Some(k) = e["sshKey"].as_object_mut() {
            let fingerprint = k.remove("fingerprint").unwrap();
            k.insert("keyFingerprint".into(), fingerprint);
        }
    }
    let i = read_plain(&doc).unwrap();
    assert_eq!(i.skipped, []);
    i.items
}

#[test]
fn json_loses_nothing() {
    let all = a_bit_of_everything();
    assert_eq!(all.len(), 8);
    let doc = json!({ "items": all.iter().map(item_json::to_json).collect::<Vec<_>>() });
    let read_back = read_plain(&doc).unwrap();
    assert_eq!(read_back.skipped, []);
    for (a, b) in all.iter().zip(&read_back.items) {
        assert_eq!(clean(&item_json::to_json(a)), clean(&item_json::to_json(b)));
        // Nor what `item_json` does not write: if the SDK adds a value, this gives it away.
        let without_date = |v: &CipherView| clean(&serde_json::to_value(v).unwrap());
        assert_eq!(without_date(a), without_date(b));
    }
}

#[test]
fn opens_a_file_encrypted_with_openssl() {
    for a in ["openssl-pbkdf2.json", "openssl-argon2id.json"] {
        let text = official(a);
        assert_eq!(bad(decrypt(&text, "other")), BadFile::Password);
        assert_eq!(bad(decrypt(&text, "")), BadFile::Password);
        let plain = decrypt(&text, "made-up password ñ").unwrap();
        let i = read_plain(&serde_json::from_str(&plain).unwrap()).unwrap();
        assert_eq!(i.folders, ["Home/Network", "Home"]);
        assert_eq!(i.items[0].name, "Made with OpenSSL");
        let l = i.items[0].login.as_ref().unwrap();
        assert_eq!(l.password.as_deref(), Some("ñ€\"\\"));
    }
}

#[test]
fn password_encryption_round_trips() {
    let kdf = Kdf::PBKDF2 {
        iterations: 600_000.try_into().unwrap(),
    };
    let one = encrypt("ñ€ hello", "password", kdf.clone()).unwrap();
    assert_eq!(*decrypt(&one, "password").unwrap(), "ñ€ hello");
    // Each file has its own salt.
    assert_ne!(one, encrypt("ñ€ hello", "password", kdf.clone()).unwrap());
    assert!(!one.contains("hello"));
    assert!(encrypt("x", "", kdf).is_err());
    // A single character changed and it no longer opens.
    let mut doc: Value = serde_json::from_str(&one).unwrap();
    let data = doc["data"].as_str().unwrap().to_owned();
    let i = data.find('|').unwrap() + 3;
    let other = if &data[i..=i] == "A" { "B" } else { "A" };
    doc["data"] = format!("{}{other}{}", &data[..i], &data[i + 1..]).into();
    assert_eq!(bad(decrypt(&doc.to_string(), "password")), BadFile::Damaged);
}

#[test]
fn a_file_cannot_demand_unbounded_work() {
    let base: Value = serde_json::from_str(&official("openssl-argon2id.json")).unwrap();
    for (c, v) in [
        ("kdfMemory", json!(4_000_000)),
        ("kdfMemory", json!(1)),
        ("kdfIterations", json!(1_000_000)),
        ("kdfParallelism", json!(0)),
        ("kdfParallelism", json!(null)),
        ("kdfType", json!(7)),
        ("kdfIterations", json!(-1)),
    ] {
        let mut d = base.clone();
        d[c] = v;
        assert_eq!(bad(decrypt(&d.to_string(), "x")), BadFile::Encryption);
    }
}

#[test]
fn what_is_not_understood_is_reported() {
    let doc = json!({ "folders": [], "items": [
        { "type": 99, "name": "from the future" },
        { "type": 5, "name": "broken key", "sshKey": { "privateKey": "nothing" } },
        { "type": 1, "name": "odd website", "login": { "uris": "x" } },
        { "type": 1, "name": "", "notes": " ", "login": null, "deletedDate": "2026-01-01T00:00:00Z" },
        { "type": 3, "name": "year as a number", "card": { "expYear": 2030, "other": 1 } },
        { "type": 8, "name": "odd date", "passport": { "surname": "A", "issueDate": "yesterday" } },
    ]});
    let i = read_plain(&doc).unwrap();
    let reasons: Vec<_> = i
        .skipped
        .iter()
        .map(|o| (o.name.as_str(), &o.reason))
        .collect();
    assert_eq!(
        reasons,
        [
            ("from the future", &Reason::ItemType),
            ("broken key", &Reason::SshKeyPair),
            ("odd website", &Reason::Detail("uris".into())),
        ]
    );
    let [empty, card, passport] = &i.items[..] else {
        panic!()
    };
    assert_eq!((empty.name.as_str(), &empty.notes), ("--", &None));
    assert!(empty.login.is_some() && empty.deleted_date.is_none());
    assert_eq!(
        card.card.as_ref().unwrap().exp_year.as_deref(),
        Some("2030")
    );
    assert_eq!(
        passport.passport.as_ref().unwrap().surname.as_deref(),
        Some("A")
    );
    let c = &passport.fields.as_ref().unwrap()[0];
    assert_eq!(
        (c.name.as_deref(), c.value.as_deref()),
        (Some("issueDate"), Some("yesterday"))
    );
    assert_eq!(bad(read_plain(&json!({ "a": 1 }))), BadFile::Unknown);
}

fn read(text: &str, origin: Origin) -> Import {
    let i = other_managers::read(text).unwrap();
    assert_eq!(i.origin, origin);
    i
}

/// Name, user name, password, first website and notes.
fn data(e: &CipherView) -> [&str; 5] {
    let l = e.login.as_ref().unwrap();
    let web = l.uris.as_ref().and_then(|u| u[0].uri.as_deref());
    [
        &e.name,
        l.username.as_deref().unwrap_or("-"),
        l.password.as_deref().unwrap_or("-"),
        web.unwrap_or("-"),
        e.notes.as_deref().unwrap_or("-"),
    ]
}

/// The examples are the official app's.
#[test]
fn browsers() {
    let i = read(
        "name,url,username,password,note\r\nwww.example.com,https://www.example.com/,\
         username@example.com,fake-password,\"First line, with a comma\r\nSecond line with \
         \"\"quotes\"\"\"\r\n",
        Origin::Chrome,
    );
    assert_eq!(
        data(&i.items[0]),
        [
            "www.example.com",
            "username@example.com",
            "fake-password",
            "https://www.example.com/",
            "First line, with a comma\nSecond line with \"quotes\"",
        ]
    );
    let i = read(
        "name,url,username,password\n,android://N2H9MndUUUt3JuQ==@com.xyz.example.app.android/,\
         username@example.com,Qh6W4Wz55YGFNU",
        Origin::Chrome,
    );
    assert_eq!(
        data(&i.items[0]),
        [
            "com.xyz.example.app.android",
            "username@example.com",
            "Qh6W4Wz55YGFNU",
            "androidapp://com.xyz.example.app.android",
            "-",
        ]
    );
    let i = read(
        r#""url","username","password","httpRealm","formActionOrigin","guid","timeCreated"
"chrome://FirefoxAccounts","xxx","{""version"":1}","Firefox Accounts credentials",,"{x}","1"
"https://www.example.com:8443/login","foo"," bar ",,"","{d}","1612345678900"
"#,
        Origin::Firefox,
    );
    assert_eq!(i.items.len(), 1);
    assert_eq!(
        data(&i.items[0]),
        [
            "example.com",
            "foo",
            " bar ",
            "https://www.example.com:8443/login",
            "-"
        ]
    );
    let i = read(
        "Title,URL,Username,Password,Notes,OTPAuth\nexample.com (example_user),https://example.com,\
         example_user,example_p@ssword,\"Example note\nMore notes on new line\",\
         otpauth://totp/test?secret=examplesecret",
        Origin::Safari,
    );
    assert_eq!(data(&i.items[0])[4], "Example note\nMore notes on new line");
    let totp = i.items[0].login.as_ref().unwrap().totp.as_deref();
    assert_eq!(totp, Some("otpauth://totp/test?secret=examplesecret"));
    for t in ["", "a,b\n1,2", "this is nothing"] {
        assert_eq!(bad(other_managers::read(t)), BadFile::Unknown);
    }
}

/// Everything that fits in Bitwarden's CSV comes back the same.
#[test]
fn bitwarden_csv() {
    let mut all = a_bit_of_everything();
    all.retain(|e| matches!(e.r#type, CipherType::Login | CipherType::SecureNote));
    let l = all[0].login.as_mut().unwrap();
    l.uris.as_mut().unwrap()[0].uri = Some("https://a.test/?x=1,2&y=\"z\"".into());
    all[0].fields.as_mut().unwrap()[0].value = Some("two\nlines".into());
    all[1].notes = Some("=cmd|' /C calc'!A0\n\"ñ\", €".into());
    let text = to_csv(&all, |v| {
        v.login.is_some().then(|| "Home/Network, wifi".into())
    });
    let i = read(&text, Origin::Bitwarden);
    assert_eq!(i.folders, ["Home/Network, wifi", "Home"]);
    assert_eq!(i.relation, [(0, 0)]);
    for (a, b) in all.iter().zip(&i.items) {
        let (la, lb) = (a.login.as_ref(), b.login.as_ref());
        assert_eq!((&a.name, &a.notes, a.r#type), (&b.name, &b.notes, b.r#type));
        assert_eq!((a.favorite, a.reprompt), (b.favorite, b.reprompt));
        assert_eq!(a.archived_date, b.archived_date);
        let websites = |l: Option<&bitwarden_vault::LoginView>| -> Vec<_> {
            let u = l.and_then(|l| l.uris.clone()).into_iter().flatten();
            u.map(|u| u.uri).collect()
        };
        assert_eq!(websites(la), websites(lb));
        assert_eq!(la.map(|l| &l.totp), lb.map(|l| &l.totp));
        let fields = |v: &CipherView| -> Vec<_> {
            let f = v.fields.iter().flatten();
            f.map(|f| (f.name.clone(), f.value.clone().unwrap_or_default()))
                .collect()
        };
        assert_eq!(fields(a), fields(b));
    }
    // The minimum the official app accepts.
    let i = read(
        "name,type,notes\nTest Note,note,Some secure notes",
        Origin::Bitwarden,
    );
    assert_eq!(i.items[0].r#type, CipherType::SecureNote);
    let i = read(
        "collections,type,name,login_uri\na/b,login,x,example.com",
        Origin::Bitwarden,
    );
    assert_eq!(data(&i.items[0])[3], "http://example.com");
    assert_eq!(i.folders, ["a/b", "a"]);
}

fn fields(e: &CipherView) -> Vec<(&str, &str)> {
    e.fields
        .iter()
        .flatten()
        .map(|f| {
            (
                f.name.as_deref().unwrap_or(""),
                f.value.as_deref().unwrap_or(""),
            )
        })
        .collect()
}

/// The examples are the official app's.
#[test]
fn lastpass() {
    let i = read(
        "url,username,password,totp,extra,name,grouping,fav\n\
         http://example.com,someUser,myPassword,Y64VEVMBTSXCYIWRSHRNDZW62MPGVU2G,super secure notes,example.com,Work\\Web,1\n\
         http://sn,,,,\"NoteType:Bank Account\nLanguage:\nBank Name:Bank of the Shire\nAccount Type:Checking\nRouting Number:123456\nAccount Number:1234567890\nSWIFT Code:123\nIBAN Number:1234\nPin:1111\nBranch Address:1 Main Street, Bree\nBranch Phone:1112223333\nNotes:\none\n\ntwo: three\",Bank,(none),0\n\
         http://sn,,,,\"NoteType:Passport\nLanguage:en-US\nType:Shire Passport\nName:Bilbo Baggins\nCountry:The Shire\nNumber:1234567890\nSex:Male\nNationality:Shire-folk\nIssuing Authority:The Shire\nDate of Birth:September,22,2890\nIssued Date:June,19,2941\nExpiration Date:never\nNotes:\",Passport,,0\n\
         http://sn,,,,\"NoteType:Driver's License\nNumber:1234567890\nExpiration Date:September,22,2926\nLicense Class:D\nName:Bilbo Baggins\nState:Westfarthing\nCountry:The Shire\nDate of Birth:September,22,2890\nHeight:4'0\"\"\nNotes:\",Licence,,0\n\
         http://sn,,,,\"NoteType:Credit Card\nName on Card:John Doe\nType:\nNumber:4234567812345678\nSecurity Code:123\nStart Date:October,2017\nExpiration Date:June,2020\nNotes:some text\n\",Card,,0\n\
         http://sn,,,,only text: normal,Note,,0\n",
        Origin::LastPass,
    );
    assert_eq!(i.skipped, []);
    let [web, bank, passport, license, card, note] = &i.items[..] else {
        panic!()
    };
    assert_eq!(
        data(web),
        [
            "example.com",
            "someUser",
            "myPassword",
            "http://example.com",
            "super secure notes"
        ]
    );
    assert!(web.favorite && !bank.favorite);
    assert_eq!(i.folders, ["Work/Web", "Work"]);
    assert_eq!(i.relation, [(0, 0)]);

    let b = bank.bank_account.as_ref().unwrap();
    assert_eq!(b.bank_name.as_deref(), Some("Bank of the Shire"));
    assert_eq!(b.account_type.as_deref(), Some("checking"));
    assert_eq!(b.bank_contact_phone.as_deref(), Some("1112223333"));
    assert_eq!(fields(bank), [("Branch Address", "1 Main Street, Bree")]);
    assert_eq!(bank.notes.as_deref(), Some("\none\n\ntwo: three"));

    let p = passport.passport.as_ref().unwrap();
    assert_eq!(p.given_name.as_deref(), Some("Bilbo"));
    assert_eq!(p.surname.as_deref(), Some("Baggins"));
    assert_eq!(p.issue_date.unwrap().to_string(), "2941-06-19");
    assert_eq!(p.sex.as_deref(), Some("Male"));
    assert_eq!(
        fields(passport),
        [("Language", "en-US"), ("Expiration Date", "never")]
    );

    let c = license.drivers_license.as_ref().unwrap();
    assert_eq!(
        (c.first_name.as_deref(), c.last_name.as_deref()),
        (Some("Bilbo"), Some("Baggins"))
    );
    assert_eq!(c.date_of_birth.unwrap().to_string(), "2890-09-22");
    assert_eq!(fields(license), [("Height", "4'0\"")]);

    let t = card.card.as_ref().unwrap();
    assert_eq!(
        (t.exp_month.as_deref(), t.exp_year.as_deref()),
        (Some("6"), Some("2020"))
    );
    assert_eq!(t.brand.as_deref(), Some("Visa"));
    assert_eq!(fields(card), [("Start Date", "October,2017")]);
    assert_eq!(card.notes.as_deref(), Some("some text"));
    assert_eq!(note.r#type, CipherType::SecureNote);
    assert_eq!(note.notes.as_deref(), Some("only text: normal"));

    let i = read(
        "profilename,profilelanguage,title,firstname,lastname,zip,ccname,ccnum,ccexp,notes\n\
         Me,en,mr,Ann,Gill,28001,ANN GILL,5555555555554444,2027-04-01,hello\n\
         Card only,en,,,,,B,371449635398431,,\n",
        Origin::LastPass,
    );
    let item_types: Vec<_> = i.items.iter().map(|e| e.r#type).collect();
    assert_eq!(
        item_types,
        [CipherType::Card, CipherType::Identity, CipherType::Card]
    );
    let t = i.items[0].card.as_ref().unwrap();
    assert_eq!(
        (t.brand.as_deref(), t.exp_month.as_deref()),
        (Some("Mastercard"), Some("4"))
    );
    let p = i.items[1].identity.as_ref().unwrap();
    assert_eq!(
        (p.title.as_deref(), p.postal_code.as_deref()),
        (Some("Mr"), Some("28001"))
    );
}

#[test]
fn encodings() {
    let u16le: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain("ñ€".encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    for b in ["ñ€".as_bytes(), "\u{feff}ñ€".as_bytes(), &u16le] {
        assert_eq!(*read_text(b).unwrap(), "ñ€");
    }
    // Latin-1, truncated UTF-16 and a file that is not text.
    for b in [&[0xF1, b'a'][..], &u16le[..5], b"PK\0\0"] {
        assert_eq!(bad(read_text(b)), BadFile::Encoding);
    }
}

#[test]
fn the_rejection_names_the_item() {
    let names = ["One".to_owned(), "Two".to_owned()];
    let r = json!({"message": "The model state is invalid.", "validationErrors": {
        "Ciphers[1].Notes": ["The field Notes exceeds the maximum encrypted value length."],
    }});
    let m = reasons(&r.to_string(), &names);
    assert_eq!(
        m,
        "«Two»: The field Notes exceeds the maximum encrypted value length."
    );
    assert_eq!(
        reasons(r#"{"message":"something else"}"#, &names),
        "something else"
    );
}

#[test]
fn other_managers() {
    let i = read(
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\"\n\
         \"Root/Home/Power\",\"Company\",\"ann\",\"x\",\"https://power.test\",\"note\",\"ABC\",\"0\"\n\
         \"Root\",\"Loose\",\"ann\",\"y\",\"\",\"\",\"\",\"0\"\n",
        Origin::KeePassXc,
    );
    assert_eq!(i.folders, ["Home/Power", "Home"]);
    assert_eq!(i.relation, [(0, 0)]);
    assert_eq!(
        data(&i.items[0]),
        ["Company", "ann", "x", "https://power.test", "note"]
    );
    let i = read(
        "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
         Web,https://a.test,ann,x,otpauth://totp/a?secret=ABC,true,true,home;power,note\n",
        Origin::OnePassword,
    );
    let e = &i.items[0];
    assert!(e.favorite && e.archived_date.is_some());
    assert_eq!(
        e.fields.as_ref().unwrap()[0].value.as_deref(),
        Some("home;power")
    );
    let totp = e.login.as_ref().unwrap().totp.as_deref();
    assert_eq!(totp, Some("otpauth://totp/a?secret=ABC"));
    let i = read(
        "username,username2,username3,title,password,note,url,category,otpSecret\n\
         ann,ann2,,Web,x,note,https://a.test,Work,ABC\n",
        Origin::Dashlane,
    );
    let e = &i.items[0];
    assert_eq!(i.folders, ["Work"]);
    assert_eq!(e.login.as_ref().unwrap().totp.as_deref(), Some("ABC"));
    assert_eq!(e.fields.as_ref().unwrap()[0].value.as_deref(), Some("ann2"));
    let i = read(
        "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n\
         login,Web,\"https://a.test,https://b.test\",a@a.test,,x,note,,1,1,Personal\n\
         note,Note,,,,,hello,,1,1,Personal\n\
         creditCard,Card,,,,,{},,1,1,Personal\n",
        Origin::ProtonPass,
    );
    let l = i.items[0].login.as_ref().unwrap();
    assert_eq!(l.username.as_deref(), Some("a@a.test"));
    assert_eq!(l.uris.as_ref().unwrap().len(), 2);
    assert_eq!(i.items[1].r#type, CipherType::SecureNote);
    assert_eq!(i.skipped.len(), 1);
    // With cards inside it is not taken for one of Chrome's.
    let nord = "name,url,username,password,note,cardholdername,cardnumber\na,,b,c,,,1";
    assert_eq!(bad(other_managers::read(nord)), BadFile::Unknown);
}
