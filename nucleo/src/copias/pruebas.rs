//! Sin servidor. Los archivos de `pruebas/oficiales` no los ha hecho este programa: `cuenta-*` son
//! los de las pruebas de la app oficial y `openssl-*` salen de `con_openssl.sh`.

use bitwarden_core::key_management::crypto::InitUserCryptoRequest;
use bitwarden_crypto::Kdf;
use bitwarden_pm::PasswordManagerClient;
use bitwarden_vault::{CipherType, CipherView};
use serde_json::{Value, json};

use super::{
    Importacion, Motivo, Origen,
    exportar::{a_csv, cifrar},
    ficha,
    importar::{descifrar, leer_claro, leer_de_la_cuenta, motivos},
    leer_texto, programas,
};
use crate::{Fallo, fallo::ArchivoMalo};

fn oficial(nombre: &str) -> String {
    let ruta = concat!(env!("CARGO_MANIFEST_DIR"), "/pruebas/oficiales/");
    std::fs::read_to_string(format!("{ruta}{nombre}")).unwrap()
}

fn malo(r: Result<impl Sized, Fallo>) -> ArchivoMalo {
    match r {
        Err(Fallo::Archivo(m)) => m,
        Err(f) => panic!("otro fallo: {f}"),
        Ok(_) => panic!("lo ha dado por bueno"),
    }
}

/// Sin lo que cambia al importar y sin lo que esta vacio.
fn limpio(v: &Value) -> Value {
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
                    _ => limpio(v),
                };
                (c.to_owned(), v)
            })
            .filter(|(c, v)| c != "httpAuthenticationEnabled" || v == true)
            .filter(|(_, v)| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty))
            .collect(),
        Value::Array(a) => a.iter().map(limpio).collect(),
        v => v.clone(),
    }
}

fn en_motor<T: Send + 'static>(f: impl Future<Output = T> + Send + 'static) -> T {
    let m = crate::motor().unwrap();
    m.block_on(m.spawn(f)).unwrap()
}

async fn cuenta_oficial(datos: &Value) -> PasswordManagerClient {
    let pm = PasswordManagerClient(bitwarden_core::Client::new(None));
    let r: InitUserCryptoRequest = serde_json::from_value(datos["account"].clone()).unwrap();
    pm.0.crypto().initialize_user_crypto(r).await.unwrap();
    pm
}

#[test]
fn abre_las_copias_de_la_app_oficial() {
    for version in ["cuenta-v1.json", "cuenta-v2.json"] {
        let datos: Value = serde_json::from_str(&oficial(version)).unwrap();
        let esperado = datos["expected"].clone();
        let (leido, otra) = en_motor(async move {
            let pm = cuenta_oficial(&datos).await;
            let doc = &datos["exportJson"];
            let leido = leer_de_la_cuenta(&pm, doc).await.unwrap();
            let mut ajena = doc.clone();
            ajena["encKeyValidation_DO_NOT_EDIT"] = doc["items"][0]["name"].clone();
            let pm = PasswordManagerClient(bitwarden_core::Client::new(None));
            (leido, leer_de_la_cuenta(&pm, &ajena).await)
        });
        assert_eq!(malo(otra), ArchivoMalo::OtraCuenta);
        assert_eq!(leido.omitidas, []);
        assert_eq!(leido.carpetas, ["Important"]);
        let esperadas = esperado["ciphers"].as_array().unwrap();
        let con_carpeta = (0..esperadas.len()).filter(|i| !esperadas[*i]["folderId"].is_null());
        assert_eq!(
            leido.relacion,
            con_carpeta.map(|i| (i, 0)).collect::<Vec<_>>()
        );
        assert_eq!(leido.entradas.len(), esperadas.len());
        for (e, o) in leido.entradas.iter().zip(esperadas) {
            assert_eq!(
                limpio(&ficha::a_json(e)),
                limpio(o),
                "{version}: {}",
                e.name
            );
        }
    }
}

/// Las ocho clases de entrada, con todos sus datos.
fn de_todo() -> Vec<CipherView> {
    let datos: Value = serde_json::from_str(&oficial("cuenta-v1.json")).unwrap();
    let doc = json!({ "items": datos["expected"]["ciphers"] });
    let mut doc = doc;
    for e in doc["items"].as_array_mut().unwrap() {
        if let Some(k) = e["sshKey"].as_object_mut() {
            let huella = k.remove("fingerprint").unwrap();
            k.insert("keyFingerprint".into(), huella);
        }
    }
    let i = leer_claro(&doc).unwrap();
    assert_eq!(i.omitidas, []);
    i.entradas
}

#[test]
fn el_json_no_pierde_nada() {
    let todas = de_todo();
    assert_eq!(todas.len(), 8);
    let doc = json!({ "items": todas.iter().map(ficha::a_json).collect::<Vec<_>>() });
    let vuelta = leer_claro(&doc).unwrap();
    assert_eq!(vuelta.omitidas, []);
    for (a, b) in todas.iter().zip(&vuelta.entradas) {
        assert_eq!(limpio(&ficha::a_json(a)), limpio(&ficha::a_json(b)));
        // Tampoco lo que la ficha no escribe: si el SDK anade un dato, esto avisa.
        let sin_fecha = |v: &CipherView| limpio(&serde_json::to_value(v).unwrap());
        assert_eq!(sin_fecha(a), sin_fecha(b));
    }
}

#[test]
fn abre_un_archivo_cifrado_con_openssl() {
    for a in ["openssl-pbkdf2.json", "openssl-argon2id.json"] {
        let texto = oficial(a);
        assert_eq!(malo(descifrar(&texto, "otra")), ArchivoMalo::Clave);
        assert_eq!(malo(descifrar(&texto, "")), ArchivoMalo::Clave);
        let claro = descifrar(&texto, "clave inventada ñ").unwrap();
        let i = leer_claro(&serde_json::from_str(&claro).unwrap()).unwrap();
        assert_eq!(i.carpetas, ["Casa/Red", "Casa"]);
        assert_eq!(i.entradas[0].name, "Hecha con OpenSSL");
        let l = i.entradas[0].login.as_ref().unwrap();
        assert_eq!(l.password.as_deref(), Some("ñ€\"\\"));
    }
}

#[test]
fn el_cifrado_con_clave_va_y_vuelve() {
    let kdf = Kdf::PBKDF2 {
        iterations: 600_000.try_into().unwrap(),
    };
    let uno = cifrar("ñ€ hola", "clave", kdf.clone()).unwrap();
    assert_eq!(*descifrar(&uno, "clave").unwrap(), "ñ€ hola");
    // Cada archivo lleva su sal.
    assert_ne!(uno, cifrar("ñ€ hola", "clave", kdf.clone()).unwrap());
    assert!(!uno.contains("hola"));
    assert!(cifrar("x", "", kdf).is_err());
    // Un solo caracter cambiado y ya no se abre.
    let mut doc: Value = serde_json::from_str(&uno).unwrap();
    let datos = doc["data"].as_str().unwrap().to_owned();
    let i = datos.find('|').unwrap() + 3;
    let otra = if &datos[i..=i] == "A" { "B" } else { "A" };
    doc["data"] = format!("{}{otra}{}", &datos[..i], &datos[i + 1..]).into();
    assert_eq!(
        malo(descifrar(&doc.to_string(), "clave")),
        ArchivoMalo::Danado
    );
}

#[test]
fn un_archivo_no_puede_pedir_cualquier_esfuerzo() {
    let base: Value = serde_json::from_str(&oficial("openssl-argon2id.json")).unwrap();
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
        assert_eq!(malo(descifrar(&d.to_string(), "x")), ArchivoMalo::Cifrado);
    }
}

#[test]
fn lo_que_no_se_entiende_se_dice() {
    let doc = json!({ "folders": [], "items": [
        { "type": 99, "name": "del futuro" },
        { "type": 5, "name": "llave rota", "sshKey": { "privateKey": "nada" } },
        { "type": 1, "name": "web rara", "login": { "uris": "x" } },
        { "type": 1, "name": "", "notes": " ", "login": null, "deletedDate": "2026-01-01T00:00:00Z" },
        { "type": 3, "name": "ano en numero", "card": { "expYear": 2030, "otra": 1 } },
        { "type": 8, "name": "fecha rara", "passport": { "surname": "A", "issueDate": "ayer" } },
    ]});
    let i = leer_claro(&doc).unwrap();
    let motivos: Vec<_> = i
        .omitidas
        .iter()
        .map(|o| (o.nombre.as_str(), &o.motivo))
        .collect();
    assert_eq!(
        motivos,
        [
            ("del futuro", &Motivo::Tipo),
            ("llave rota", &Motivo::LlaveSsh),
            ("web rara", &Motivo::Dato("uris".into())),
        ]
    );
    let [vacia, tarjeta, pasaporte] = &i.entradas[..] else {
        panic!()
    };
    assert_eq!((vacia.name.as_str(), &vacia.notes), ("--", &None));
    assert!(vacia.login.is_some() && vacia.deleted_date.is_none());
    assert_eq!(
        tarjeta.card.as_ref().unwrap().exp_year.as_deref(),
        Some("2030")
    );
    assert_eq!(
        pasaporte.passport.as_ref().unwrap().surname.as_deref(),
        Some("A")
    );
    let c = &pasaporte.fields.as_ref().unwrap()[0];
    assert_eq!(
        (c.name.as_deref(), c.value.as_deref()),
        (Some("issueDate"), Some("ayer"))
    );
    assert_eq!(
        malo(leer_claro(&json!({ "a": 1 }))),
        ArchivoMalo::Desconocido
    );
}

fn leer(texto: &str, origen: Origen) -> Importacion {
    let i = programas::leer(texto).unwrap();
    assert_eq!(i.origen, origen);
    i
}

/// Nombre, usuario, contrasena, primera web y notas.
fn datos(e: &CipherView) -> [&str; 5] {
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

/// Los ejemplos son los de la app oficial.
#[test]
fn navegadores() {
    let i = leer(
        "name,url,username,password,note\r\nwww.example.com,https://www.example.com/,\
         username@example.com,fake-password,\"First line, with a comma\r\nSecond line with \
         \"\"quotes\"\"\"\r\n",
        Origen::Chrome,
    );
    assert_eq!(
        datos(&i.entradas[0]),
        [
            "www.example.com",
            "username@example.com",
            "fake-password",
            "https://www.example.com/",
            "First line, with a comma\nSecond line with \"quotes\"",
        ]
    );
    let i = leer(
        "name,url,username,password\n,android://N2H9MndUUUt3JuQ==@com.xyz.example.app.android/,\
         username@example.com,Qh6W4Wz55YGFNU",
        Origen::Chrome,
    );
    assert_eq!(
        datos(&i.entradas[0]),
        [
            "com.xyz.example.app.android",
            "username@example.com",
            "Qh6W4Wz55YGFNU",
            "androidapp://com.xyz.example.app.android",
            "-",
        ]
    );
    let i = leer(
        r#""url","username","password","httpRealm","formActionOrigin","guid","timeCreated"
"chrome://FirefoxAccounts","xxx","{""version"":1}","Firefox Accounts credentials",,"{x}","1"
"https://www.example.com:8443/entrar","foo"," bar ",,"","{d}","1612345678900"
"#,
        Origen::Firefox,
    );
    assert_eq!(i.entradas.len(), 1);
    assert_eq!(
        datos(&i.entradas[0]),
        [
            "example.com",
            "foo",
            " bar ",
            "https://www.example.com:8443/entrar",
            "-"
        ]
    );
    let i = leer(
        "Title,URL,Username,Password,Notes,OTPAuth\nexample.com (example_user),https://example.com,\
         example_user,example_p@ssword,\"Example note\nMore notes on new line\",\
         otpauth://totp/test?secret=examplesecret",
        Origen::Safari,
    );
    assert_eq!(
        datos(&i.entradas[0])[4],
        "Example note\nMore notes on new line"
    );
    let totp = i.entradas[0].login.as_ref().unwrap().totp.as_deref();
    assert_eq!(totp, Some("otpauth://totp/test?secret=examplesecret"));
    for t in ["", "a,b\n1,2", "esto no es nada"] {
        assert_eq!(malo(programas::leer(t)), ArchivoMalo::Desconocido);
    }
}

/// Todo lo que cabe en el CSV de Bitwarden vuelve igual.
#[test]
fn csv_de_bitwarden() {
    let mut todas = de_todo();
    todas.retain(|e| matches!(e.r#type, CipherType::Login | CipherType::SecureNote));
    let l = todas[0].login.as_mut().unwrap();
    l.uris.as_mut().unwrap()[0].uri = Some("https://a.test/?x=1,2&y=\"z\"".into());
    todas[0].fields.as_mut().unwrap()[0].value = Some("dos\nlineas".into());
    todas[1].notes = Some("=cmd|' /C calc'!A0\n\"ñ\", €".into());
    let texto = a_csv(&todas, |v| {
        v.login.is_some().then(|| "Casa/Red, wifi".into())
    });
    let i = leer(&texto, Origen::Bitwarden);
    assert_eq!(i.carpetas, ["Casa/Red, wifi", "Casa"]);
    assert_eq!(i.relacion, [(0, 0)]);
    for (a, b) in todas.iter().zip(&i.entradas) {
        let (la, lb) = (a.login.as_ref(), b.login.as_ref());
        assert_eq!((&a.name, &a.notes, a.r#type), (&b.name, &b.notes, b.r#type));
        assert_eq!((a.favorite, a.reprompt), (b.favorite, b.reprompt));
        assert_eq!(a.archived_date, b.archived_date);
        let webs = |l: Option<&bitwarden_vault::LoginView>| -> Vec<_> {
            let u = l.and_then(|l| l.uris.clone()).into_iter().flatten();
            u.map(|u| u.uri).collect()
        };
        assert_eq!(webs(la), webs(lb));
        assert_eq!(la.map(|l| &l.totp), lb.map(|l| &l.totp));
        let campos = |v: &CipherView| -> Vec<_> {
            let f = v.fields.iter().flatten();
            f.map(|f| (f.name.clone(), f.value.clone().unwrap_or_default()))
                .collect()
        };
        assert_eq!(campos(a), campos(b));
    }
    // El minimo que admite la app oficial.
    let i = leer(
        "name,type,notes\nTest Note,note,Some secure notes",
        Origen::Bitwarden,
    );
    assert_eq!(i.entradas[0].r#type, CipherType::SecureNote);
    let i = leer(
        "collections,type,name,login_uri\na/b,login,x,example.com",
        Origen::Bitwarden,
    );
    assert_eq!(datos(&i.entradas[0])[3], "http://example.com");
    assert_eq!(i.carpetas, ["a/b", "a"]);
}

fn campos(e: &CipherView) -> Vec<(&str, &str)> {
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

/// Los ejemplos son los de la app oficial.
#[test]
fn lastpass() {
    let i = leer(
        "url,username,password,totp,extra,name,grouping,fav\n\
         http://example.com,someUser,myPassword,Y64VEVMBTSXCYIWRSHRNDZW62MPGVU2G,super secure notes,example.com,Trabajo\\Web,1\n\
         http://sn,,,,\"NoteType:Bank Account\nLanguage:\nBank Name:Bank of the Shire\nAccount Type:Checking\nRouting Number:123456\nAccount Number:1234567890\nSWIFT Code:123\nIBAN Number:1234\nPin:1111\nBranch Address:1 Main Street, Bree\nBranch Phone:1112223333\nNotes:\nuna\n\ndos: tres\",Banco,(none),0\n\
         http://sn,,,,\"NoteType:Passport\nLanguage:en-US\nType:Shire Passport\nName:Bilbo Baggins\nCountry:The Shire\nNumber:1234567890\nSex:Male\nNationality:Shire-folk\nIssuing Authority:The Shire\nDate of Birth:September,22,2890\nIssued Date:June,19,2941\nExpiration Date:nunca\nNotes:\",Pasaporte,,0\n\
         http://sn,,,,\"NoteType:Driver's License\nNumber:1234567890\nExpiration Date:September,22,2926\nLicense Class:D\nName:Bilbo Baggins\nState:Westfarthing\nCountry:The Shire\nDate of Birth:September,22,2890\nHeight:4'0\"\"\nNotes:\",Carnet,,0\n\
         http://sn,,,,\"NoteType:Credit Card\nName on Card:John Doe\nType:\nNumber:4234567812345678\nSecurity Code:123\nStart Date:October,2017\nExpiration Date:June,2020\nNotes:some text\n\",Tarjeta,,0\n\
         http://sn,,,,solo texto: normal,Nota,,0\n",
        Origen::LastPass,
    );
    assert_eq!(i.omitidas, []);
    let [web, banco, pasaporte, carnet, tarjeta, nota] = &i.entradas[..] else {
        panic!()
    };
    assert_eq!(
        datos(web),
        [
            "example.com",
            "someUser",
            "myPassword",
            "http://example.com",
            "super secure notes"
        ]
    );
    assert!(web.favorite && !banco.favorite);
    assert_eq!(i.carpetas, ["Trabajo/Web", "Trabajo"]);
    assert_eq!(i.relacion, [(0, 0)]);

    let b = banco.bank_account.as_ref().unwrap();
    assert_eq!(b.bank_name.as_deref(), Some("Bank of the Shire"));
    assert_eq!(b.account_type.as_deref(), Some("checking"));
    assert_eq!(b.bank_contact_phone.as_deref(), Some("1112223333"));
    assert_eq!(campos(banco), [("Branch Address", "1 Main Street, Bree")]);
    assert_eq!(banco.notes.as_deref(), Some("\nuna\n\ndos: tres"));

    let p = pasaporte.passport.as_ref().unwrap();
    assert_eq!(p.given_name.as_deref(), Some("Bilbo"));
    assert_eq!(p.surname.as_deref(), Some("Baggins"));
    assert_eq!(p.issue_date.unwrap().to_string(), "2941-06-19");
    assert_eq!(p.sex.as_deref(), Some("Male"));
    assert_eq!(
        campos(pasaporte),
        [("Language", "en-US"), ("Expiration Date", "nunca")]
    );

    let c = carnet.drivers_license.as_ref().unwrap();
    assert_eq!(
        (c.first_name.as_deref(), c.last_name.as_deref()),
        (Some("Bilbo"), Some("Baggins"))
    );
    assert_eq!(c.date_of_birth.unwrap().to_string(), "2890-09-22");
    assert_eq!(campos(carnet), [("Height", "4'0\"")]);

    let t = tarjeta.card.as_ref().unwrap();
    assert_eq!(
        (t.exp_month.as_deref(), t.exp_year.as_deref()),
        (Some("6"), Some("2020"))
    );
    assert_eq!(t.brand.as_deref(), Some("Visa"));
    assert_eq!(campos(tarjeta), [("Start Date", "October,2017")]);
    assert_eq!(tarjeta.notes.as_deref(), Some("some text"));
    assert_eq!(nota.r#type, CipherType::SecureNote);
    assert_eq!(nota.notes.as_deref(), Some("solo texto: normal"));

    let i = leer(
        "profilename,profilelanguage,title,firstname,lastname,zip,ccname,ccnum,ccexp,notes\n\
         Yo,en,mr,Ana,Gil,28001,ANA GIL,5555555555554444,2027-04-01,hola\n\
         Solo tarjeta,en,,,,,B,371449635398431,,\n",
        Origen::LastPass,
    );
    let tipos: Vec<_> = i.entradas.iter().map(|e| e.r#type).collect();
    assert_eq!(
        tipos,
        [CipherType::Card, CipherType::Identity, CipherType::Card]
    );
    let t = i.entradas[0].card.as_ref().unwrap();
    assert_eq!(
        (t.brand.as_deref(), t.exp_month.as_deref()),
        (Some("Mastercard"), Some("4"))
    );
    let p = i.entradas[1].identity.as_ref().unwrap();
    assert_eq!(
        (p.title.as_deref(), p.postal_code.as_deref()),
        (Some("Mr"), Some("28001"))
    );
}

#[test]
fn codificaciones() {
    let u16le: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain("ñ€".encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    for b in ["ñ€".as_bytes(), "\u{feff}ñ€".as_bytes(), &u16le] {
        assert_eq!(*leer_texto(b).unwrap(), "ñ€");
    }
    // Latin-1, UTF-16 cortado y un archivo que no es texto.
    for b in [&[0xF1, b'a'][..], &u16le[..5], b"PK\0\0"] {
        assert_eq!(malo(leer_texto(b)), ArchivoMalo::Codificacion);
    }
}

#[test]
fn el_rechazo_dice_que_entrada_es() {
    let nombres = ["Una".to_owned(), "Dos".to_owned()];
    let r = json!({"message": "The model state is invalid.", "validationErrors": {
        "Ciphers[1].Notes": ["The field Notes exceeds the maximum encrypted value length."],
    }});
    let m = motivos(&r.to_string(), &nombres);
    assert_eq!(
        m,
        "«Dos»: The field Notes exceeds the maximum encrypted value length."
    );
    assert_eq!(motivos(r#"{"message":"otra cosa"}"#, &nombres), "otra cosa");
}

#[test]
fn otros_gestores() {
    let i = leer(
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\"\n\
         \"Root/Casa/Luz\",\"Compañía\",\"ana\",\"x\",\"https://luz.test\",\"nota\",\"ABC\",\"0\"\n\
         \"Root\",\"Suelta\",\"ana\",\"y\",\"\",\"\",\"\",\"0\"\n",
        Origen::KeePassXc,
    );
    assert_eq!(i.carpetas, ["Casa/Luz", "Casa"]);
    assert_eq!(i.relacion, [(0, 0)]);
    assert_eq!(
        datos(&i.entradas[0]),
        ["Compañía", "ana", "x", "https://luz.test", "nota"]
    );
    let i = leer(
        "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
         Web,https://a.test,ana,x,otpauth://totp/a?secret=ABC,true,true,casa;luz,nota\n",
        Origen::OnePassword,
    );
    let e = &i.entradas[0];
    assert!(e.favorite && e.archived_date.is_some());
    assert_eq!(
        e.fields.as_ref().unwrap()[0].value.as_deref(),
        Some("casa;luz")
    );
    let totp = e.login.as_ref().unwrap().totp.as_deref();
    assert_eq!(totp, Some("otpauth://totp/a?secret=ABC"));
    let i = leer(
        "username,username2,username3,title,password,note,url,category,otpSecret\n\
         ana,ana2,,Web,x,nota,https://a.test,Trabajo,ABC\n",
        Origen::Dashlane,
    );
    let e = &i.entradas[0];
    assert_eq!(i.carpetas, ["Trabajo"]);
    assert_eq!(e.login.as_ref().unwrap().totp.as_deref(), Some("ABC"));
    assert_eq!(e.fields.as_ref().unwrap()[0].value.as_deref(), Some("ana2"));
    let i = leer(
        "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n\
         login,Web,\"https://a.test,https://b.test\",a@a.test,,x,nota,,1,1,Personal\n\
         note,Nota,,,,,hola,,1,1,Personal\n\
         creditCard,Tarjeta,,,,,{},,1,1,Personal\n",
        Origen::ProtonPass,
    );
    let l = i.entradas[0].login.as_ref().unwrap();
    assert_eq!(l.username.as_deref(), Some("a@a.test"));
    assert_eq!(l.uris.as_ref().unwrap().len(), 2);
    assert_eq!(i.entradas[1].r#type, CipherType::SecureNote);
    assert_eq!(i.omitidas.len(), 1);
    // Con tarjetas dentro no se toma por uno de Chrome.
    let nord = "name,url,username,password,note,cardholdername,cardnumber\na,,b,c,,,1";
    assert_eq!(malo(programas::leer(nord)), ArchivoMalo::Desconocido);
}
