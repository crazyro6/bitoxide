//! Los CSV de navegadores y de otros gestores. Cada uno se reconoce por sus columnas.
//!
//! Sigue las reglas de los importadores de la app oficial, salvo donde esos pierden datos.

use bitwarden_vault::{CipherRepromptType, CipherType, CipherView, FieldView, LoginUriView};
use chrono::NaiveDate;
use serde_json::{Map, Value};

use super::{
    Motivo, Omitida,
    csv::{self, Fila, Tabla},
    ficha::{campo, parte, vacia},
    importar::{Importacion, Origen},
};
use crate::{Fallo, Resultado, fallo::ArchivoMalo};

pub(super) fn leer(texto: &str) -> Resultado<Importacion> {
    let t = csv::leer(texto)?;
    let mut i = Importacion::nueva(origen(&t).ok_or(Fallo::Archivo(ArchivoMalo::Desconocido))?);
    for f in &t.filas {
        match i.origen {
            Origen::Bitwarden => bitwarden(&mut i, f),
            Origen::Chrome => chrome(&mut i, f),
            Origen::Firefox => firefox(&mut i, f),
            Origen::Safari => safari(&mut i, f),
            Origen::OnePassword => onepassword(&mut i, f),
            Origen::Dashlane => dashlane(&mut i, f),
            Origen::KeePassXc => keepassxc(&mut i, f),
            Origen::ProtonPass => protonpass(&mut i, f),
            Origen::LastPass => lastpass(&mut i, f, t.tiene(&["profilename", "profilelanguage"])),
        }
    }
    i.omitidas.extend(t.sobran.iter().map(|l| Omitida {
        nombre: "--".into(),
        motivo: Motivo::Linea(*l),
    }));
    Ok(i)
}

fn origen(t: &Tabla) -> Option<Origen> {
    let de_bitwarden = [
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    ];
    if t.tiene(&["url", "username", "password", "extra", "name", "grouping"])
        || t.tiene(&["profilename", "profilelanguage"])
    {
        Some(Origen::LastPass)
    } else if t.tiene(&["group", "title", "username", "password", "url"]) {
        Some(Origen::KeePassXc)
    } else if t.tiene(&[
        "title", "url", "username", "password", "favorite", "archived",
    ]) {
        Some(Origen::OnePassword)
    } else if t.tiene(&["username", "username2", "title", "password", "url"]) {
        Some(Origen::Dashlane)
    } else if t.tiene(&["type", "name", "url", "username", "password", "createtime"]) {
        Some(Origen::ProtonPass)
    } else if t.tiene(&["cardnumber"]) {
        // NordPass y parecidos: lleva tarjetas, y como si fuera de Chrome se perderian.
        None
    } else if t.tiene(&["name"])
        && (de_bitwarden.iter().any(|c| t.tiene(&[c])) || t.tiene(&["type", "notes"]))
    {
        Some(Origen::Bitwarden)
    } else if t.tiene(&["username", "password", "httprealm"])
        && (t.tiene(&["url"]) || t.tiene(&["hostname"]))
    {
        Some(Origen::Firefox)
    } else if t.tiene(&["title", "url", "username", "password"]) {
        Some(Origen::Safari)
    } else if t.tiene(&["name", "url", "username", "password"]) {
        Some(Origen::Chrome)
    } else {
        None
    }
}

/// Un inicio de sesion con lo que tienen todos.
fn login(nombre: Option<String>, f: &Fila, webs: Vec<String>) -> CipherView {
    let mut e = vacia(CipherType::Login, nombre);
    if let Some(l) = &mut e.login {
        l.username = f.alguno(&["login_username", "username"]);
        l.password = f.alguno(&["login_password", "password"]);
        l.totp = f.alguno(&["login_totp", "totp", "otpauth"]);
        let webs: Vec<_> = webs
            .iter()
            .filter(|w| !w.trim().is_empty())
            .map(|w| LoginUriView {
                uri: Some(con_protocolo(w.trim())),
                r#match: None,
                uri_checksum: None,
            })
            .collect();
        l.uris = (!webs.is_empty()).then_some(webs);
    }
    e
}

fn con_protocolo(web: &str) -> String {
    if !web.contains("://") && web.contains('.') {
        format!("http://{web}")
    } else {
        web.to_owned()
    }
}

fn poner(i: &mut Importacion, e: CipherView, carpeta: Option<usize>) {
    let nombre = e.name.clone();
    i.poner(super::ficha::arreglar(e), &nombre, carpeta);
}

fn chrome(i: &mut Importacion, f: &Fila) {
    // Las de aplicaciones de Android llevan un codigo delante del nombre del paquete.
    let url = f.dato("url");
    let paquete = url
        .as_deref()
        .and_then(|u| u.strip_prefix("android://")?.split_once('@'))
        .map(|(_, p)| p.split('/').next().unwrap_or(p).to_owned());
    let web = paquete
        .as_ref()
        .map(|p| format!("androidapp://{p}"))
        .or(url);
    let mut e = login(f.dato("name").or(paquete), f, web.into_iter().collect());
    e.notes = f.dato("note");
    poner(i, e, None);
}

fn firefox(i: &mut Importacion, f: &Fila) {
    let url = f.alguno(&["url", "hostname"]);
    // Es la propia cuenta de Firefox, no una web.
    if url.as_deref() == Some("chrome://FirefoxAccounts") {
        return;
    }
    let nombre = url.as_deref().map(equipo);
    poner(i, login(nombre, f, url.into_iter().collect()), None);
}

/// `ejemplo.com` a partir de `https://www.ejemplo.com:8443/x`.
fn equipo(url: &str) -> String {
    let sin = url.split_once("://").map_or(url, |(_, r)| r);
    let sin = sin.split(['/', '?', '#']).next().unwrap_or(sin);
    let sin = sin.rsplit_once('@').map_or(sin, |(_, e)| e);
    let sin = match sin.rsplit_once(':') {
        Some((e, p)) if p.bytes().all(|b| b.is_ascii_digit()) => e,
        _ => sin,
    };
    sin.strip_prefix("www.").unwrap_or(sin).to_owned()
}

fn safari(i: &mut Importacion, f: &Fila) {
    let mut e = login(f.dato("title"), f, f.dato("url").into_iter().collect());
    e.notes = f.dato("notes");
    poner(i, e, None);
}

/// Pone un campo mas si hay algo que poner.
fn con_campo(e: &mut CipherView, nombre: &str, valor: Option<String>) {
    if let Some(v) = valor {
        e.fields.get_or_insert_default().push(campo(nombre, v));
    }
}

fn onepassword(i: &mut Importacion, f: &Fila) {
    let mut e = login(f.dato("title"), f, f.dato("url").into_iter().collect());
    e.notes = f.dato("notes");
    let si = |c| {
        f.dato(c)
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    };
    e.favorite = si("favorite");
    if si("archived") {
        e.archived_date = Some(e.creation_date);
    }
    con_campo(&mut e, "tags", f.dato("tags"));
    poner(i, e, None);
}

fn dashlane(i: &mut Importacion, f: &Fila) {
    let carpeta = f.dato("category").and_then(|c| i.carpeta(&c));
    let mut e = login(f.dato("title"), f, f.dato("url").into_iter().collect());
    if let Some(l) = &mut e.login {
        l.totp = f.alguno(&["otpurl", "otpsecret"]);
    }
    e.notes = f.dato("note");
    con_campo(&mut e, "username2", f.dato("username2"));
    con_campo(&mut e, "username3", f.dato("username3"));
    poner(i, e, carpeta);
}

fn keepassxc(i: &mut Importacion, f: &Fila) {
    let carpeta = f.dato("group").and_then(|g| {
        // La carpeta de arriba es el propio archivo.
        let g = g.strip_prefix("Root").unwrap_or(&g);
        i.carpeta(g)
    });
    let mut e = login(f.dato("title"), f, f.dato("url").into_iter().collect());
    e.notes = f.dato("notes");
    poner(i, e, carpeta);
}

fn protonpass(i: &mut Importacion, f: &Fila) {
    let carpeta = f.dato("vault").and_then(|c| i.carpeta(&c));
    let tipo = f.dato("type").unwrap_or_default().to_lowercase();
    let mut e = match tipo.as_str() {
        "login" => {
            let webs = f.dato("url").unwrap_or_default();
            let mut e = login(
                f.dato("name"),
                f,
                webs.split(',').map(str::to_owned).collect(),
            );
            let correo = f.dato("email");
            match &mut e.login {
                Some(l) if l.username.is_none() => l.username = correo,
                _ => con_campo(&mut e, "email", correo),
            }
            e
        }
        "note" => vacia(CipherType::SecureNote, f.dato("name")),
        // Las tarjetas y las identidades van dentro de la nota, en un formato suyo.
        _ => {
            i.omitidas.push(Omitida {
                nombre: f.dato("name").unwrap_or_else(|| "--".into()),
                motivo: Motivo::Tipo,
            });
            return;
        }
    };
    e.notes = f.dato("note");
    poner(i, e, carpeta);
}

fn bitwarden(i: &mut Importacion, f: &Fila) {
    // Los CSV de una organizacion traen colecciones, separadas por comas.
    let carpeta = f.dato("folder").or_else(|| {
        let c = f.dato("collections")?;
        Some(c.split(',').next()?.to_owned())
    });
    let carpeta = carpeta.and_then(|c| i.carpeta(&c));
    let nota = f
        .dato("type")
        .is_some_and(|t| t.eq_ignore_ascii_case("note"));
    let mut e = if nota {
        vacia(CipherType::SecureNote, f.dato("name"))
    } else {
        let webs = f.alguno(&["login_uri", "uri"]).unwrap_or_default();
        // Van en una sola casilla, como otra fila de CSV. Si no lo es, es una direccion suelta.
        let webs = match csv::registros(&webs) {
            Ok(r) => r.into_iter().flat_map(|(_, w)| w).collect(),
            Err(_) => vec![webs],
        };
        login(f.dato("name"), f, webs)
    };
    e.notes = f.dato("notes");
    e.favorite = f.dato("favorite").is_some_and(|v| v.trim() != "0");
    if f.dato("reprompt").is_some_and(|r| r.trim() != "0") {
        e.reprompt = CipherRepromptType::Password;
    }
    e.archived_date = f.dato("archiveddate").and_then(|d| d.trim().parse().ok());
    let mut campos: Vec<FieldView> = vec![];
    for linea in f.dato("fields").unwrap_or_default().lines() {
        match (linea.rsplit_once(": "), campos.last_mut()) {
            (Some((n, v)), _) => campos.push(campo(n, v.to_owned())),
            (None, _) if linea.trim().is_empty() => {}
            // Sigue el valor de antes, que tenia varias lineas.
            (None, Some(FieldView { value: Some(v), .. })) => {
                v.push('\n');
                v.push_str(linea);
            }
            (None, _) => campos.push(campo(linea.trim_end_matches(':'), String::new())),
        }
    }
    e.fields = (!campos.is_empty()).then_some(campos);
    poner(i, e, carpeta);
}

// ---------------------------------------------------------------------------------------------
// LastPass

fn lastpass(i: &mut Importacion, f: &Fila, formulario: bool) {
    if formulario {
        return lastpass_formulario(i, f);
    }
    let carpeta = f.dato("grouping").filter(|g| g != "(none)");
    let carpeta = carpeta.and_then(|c| i.carpeta(&c));
    let nombre = f.dato("name");
    let mut e = if f.dato("url").as_deref().map(str::trim) == Some("http://sn") {
        lastpass_nota(nombre, &f.dato("extra").unwrap_or_default())
    } else {
        let mut e = login(nombre, f, f.dato("url").into_iter().collect());
        e.notes = f.dato("extra");
        e
    };
    e.favorite = f.dato("fav").as_deref().map(str::trim) == Some("1");
    poner(i, e, carpeta);
}

fn objeto(pares: impl IntoIterator<Item = (&'static str, Option<String>)>) -> Value {
    let m: Map<String, Value> = pares
        .into_iter()
        .filter_map(|(c, v)| Some((c.to_owned(), v?.into())))
        .collect();
    Value::Object(m)
}

/// Pone en la entrada los datos propios de su tipo.
fn con_datos(e: &mut CipherView, datos: Value) {
    let v = Value::Object(Map::from_iter([("x".to_owned(), datos.clone())]));
    let claves: Vec<&str> = datos
        .as_object()
        .into_iter()
        .flatten()
        .map(|(c, _)| c.as_str())
        .collect();
    let c = &mut e.fields;
    // Las claves salen de las tablas de abajo, asi que solo podria fallar una errata.
    match e.r#type {
        CipherType::Card => e.card = parte(&v, "x", &claves, c).ok(),
        CipherType::Identity => e.identity = parte(&v, "x", &claves, c).ok(),
        CipherType::BankAccount => e.bank_account = parte(&v, "x", &claves, c).ok(),
        CipherType::Passport => e.passport = parte(&v, "x", &claves, c).ok(),
        CipherType::DriversLicense => e.drivers_license = parte(&v, "x", &claves, c).ok(),
        CipherType::Login | CipherType::SecureNote | CipherType::SshKey => {}
    }
}

fn marca(numero: &str) -> Option<&'static str> {
    let n: String = numero.chars().filter(char::is_ascii_digit).collect();
    let entre = |cifras: usize, desde: u32, hasta: u32| {
        let inicio = n.get(..cifras).and_then(|p| p.parse::<u32>().ok());
        inicio.is_some_and(|p| (desde..=hasta).contains(&p))
    };
    Some(if n.starts_with('4') {
        "Visa"
    } else if entre(2, 51, 55) || entre(4, 2221, 2720) {
        "Mastercard"
    } else if entre(2, 34, 34) || entre(2, 37, 37) {
        "Amex"
    } else if entre(4, 6011, 6011) || entre(2, 65, 65) || entre(3, 644, 649) {
        "Discover"
    } else if entre(3, 300, 305) || entre(2, 36, 36) || entre(2, 38, 38) {
        "Diners Club"
    } else if entre(4, 3528, 3589) {
        "JCB"
    } else {
        return None;
    })
}

fn lastpass_formulario(i: &mut Importacion, f: &Fila) {
    let nombre = f.dato("profilename");
    let persona = [
        "title",
        "firstname",
        "lastname",
        "address1",
        "phone",
        "username",
        "email",
    ];
    let tarjeta = || {
        let mut e = vacia(CipherType::Card, nombre.clone());
        let numero = f.dato("ccnum");
        let mut datos = vec![
            ("cardholderName", f.dato("ccname")),
            (
                "brand",
                numero.as_deref().and_then(marca).map(str::to_owned),
            ),
            ("number", numero),
            ("code", f.dato("cccsc")),
        ];
        match f.dato("ccexp").as_deref().map(|c| (c, c.split_once('-'))) {
            Some((_, Some((ano, mes)))) => {
                datos.push(("expYear", Some(ano.to_owned())));
                let mes = mes.split('-').next().unwrap_or(mes);
                datos.push(("expMonth", Some(mes.trim_start_matches('0').to_owned())));
            }
            Some((raro, None)) => e.fields = Some(vec![campo("ccexp", raro.to_owned())]),
            None => {}
        }
        con_datos(&mut e, objeto(datos));
        e.notes = f.dato("notes");
        e
    };
    if f.alguno(&persona).is_none() {
        return poner(i, tarjeta(), None);
    }
    if f.dato("ccnum").is_some() {
        poner(i, tarjeta(), None);
    }
    let mut e = vacia(CipherType::Identity, nombre.clone());
    let tratamiento = f.dato("title").map(|t| {
        let mut l = t.chars();
        l.next()
            .map_or_else(String::new, |p| p.to_uppercase().chain(l).collect())
    });
    let datos = [
        ("title", tratamiento),
        ("firstName", f.dato("firstname")),
        ("middleName", f.dato("middlename")),
        ("lastName", f.dato("lastname")),
        ("username", f.dato("username")),
        ("company", f.dato("company")),
        ("ssn", f.dato("ssn")),
        ("address1", f.dato("address1")),
        ("address2", f.dato("address2")),
        ("address3", f.dato("address3")),
        ("city", f.dato("city")),
        ("state", f.dato("state")),
        ("postalCode", f.dato("zip")),
        ("country", f.dato("country")),
        ("email", f.dato("email")),
        ("phone", f.dato("phone")),
    ];
    con_datos(&mut e, objeto(datos));
    e.notes = f.dato("notes");
    poner(i, e, None);
}

const LP_TARJETA: &[(&str, &str)] = &[
    ("Number", "number"),
    ("Name on Card", "cardholderName"),
    ("Security Code", "code"),
];
const LP_DIRECCION: &[(&str, &str)] = &[
    ("Title", "title"),
    ("First Name", "firstName"),
    ("Last Name", "lastName"),
    ("Middle Name", "middleName"),
    ("Company", "company"),
    ("Address 1", "address1"),
    ("Address 2", "address2"),
    ("Address 3", "address3"),
    ("City / Town", "city"),
    ("State", "state"),
    ("Zip / Postal Code", "postalCode"),
    ("Country", "country"),
    ("Email Address", "email"),
    ("Username", "username"),
];
const LP_BANCO: &[(&str, &str)] = &[
    ("Bank Name", "bankName"),
    ("Routing Number", "routingNumber"),
    ("Account Number", "accountNumber"),
    ("SWIFT Code", "swiftCode"),
    ("IBAN Number", "iban"),
    ("Pin", "pin"),
    ("Branch Phone", "bankContactPhone"),
];
const LP_PASAPORTE: &[(&str, &str)] = &[
    ("Type", "passportType"),
    ("Country", "issuingCountry"),
    ("Number", "passportNumber"),
    ("Sex", "sex"),
    ("Nationality", "nationality"),
    ("Issuing Authority", "issuingAuthority"),
];
const LP_CARNET: &[(&str, &str)] = &[
    ("Number", "licenseNumber"),
    ("License Class", "licenseClass"),
    ("State", "issuingState"),
    ("Country", "issuingCountry"),
];
const LP_FECHAS: &[(&str, &str)] = &[
    ("Date of Birth", "dateOfBirth"),
    ("Issued Date", "issueDate"),
    ("Expiration Date", "expirationDate"),
];

/// Las notas de LastPass con formato son lineas `Nombre:valor`, y al final `Notes:` y texto libre.
fn lastpass_nota(nombre: Option<String>, texto: &str) -> CipherView {
    let clase = texto
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("NoteType:"));
    let (tipo, tabla) = match clase.map(str::trim) {
        Some("Credit Card") => (CipherType::Card, LP_TARJETA),
        Some("Address") => (CipherType::Identity, LP_DIRECCION),
        Some("Bank Account") => (CipherType::BankAccount, LP_BANCO),
        Some("Passport") => (CipherType::Passport, LP_PASAPORTE),
        Some("Driver's License") => (CipherType::DriversLicense, LP_CARNET),
        _ => {
            let mut e = vacia(CipherType::SecureNote, nombre);
            e.notes = Some(texto.to_owned());
            return e;
        }
    };
    let mut e = vacia(tipo, nombre);
    let mut datos: Vec<(&'static str, Option<String>)> = vec![];
    let mut campos = vec![];
    let mut notas: Vec<String> = vec![];
    let mut resto = texto.lines().skip(1);
    for linea in resto.by_ref() {
        let Some((clave, v)) = linea.split_once(':') else {
            notas.extend((!linea.trim().is_empty()).then(|| linea.to_owned()));
            continue;
        };
        if clave == "Notes" {
            notas.push(v.to_owned());
            break;
        }
        if v.trim().is_empty() || (v == "," || v == ",,") {
            continue;
        }
        let con_fecha = matches!(tipo, CipherType::Passport | CipherType::DriversLicense);
        let directo = tabla.iter().find(|(c, _)| *c == clave).map(|(_, d)| *d);
        let de_fecha = LP_FECHAS.iter().find(|(c, _)| con_fecha && *c == clave);
        match (tipo, clave) {
            (CipherType::Card, "Expiration Date") => match caducidad(v) {
                Some((mes, ano)) => datos.extend([("expMonth", mes), ("expYear", ano)]),
                None => campos.push(campo(clave, v.to_owned())),
            },
            (CipherType::BankAccount, "Account Type") => {
                let t = clase_cuenta(v);
                datos.push(("accountType", Some(t.to_owned())));
                if t == "other" {
                    campos.push(campo(clave, v.to_owned()));
                }
            }
            (CipherType::Passport, "Name") => {
                let (n, a) = v.trim().rsplit_once(' ').unwrap_or((v, ""));
                datos.extend([("givenName", lleno(n)), ("surname", lleno(a))]);
            }
            (CipherType::DriversLicense, "Name") => {
                let mut p = v.trim().splitn(3, ' ');
                let (a, b, c) = (p.next(), p.next(), p.next());
                let (medio, final_) = if c.is_some() { (b, c) } else { (None, b) };
                datos.extend([
                    ("firstName", a.and_then(lleno)),
                    ("middleName", medio.and_then(lleno)),
                    ("lastName", final_.and_then(lleno)),
                ]);
            }
            _ if directo.is_some() => datos.push((directo.unwrap_or_default(), Some(v.to_owned()))),
            _ => match de_fecha.and_then(|(_, d)| Some((*d, dia(v)?))) {
                Some((d, f)) => datos.push((d, Some(f.to_string()))),
                None if v.len() > 200 => notas.push(linea.to_owned()),
                None => campos.push(campo(clave, v.to_owned())),
            },
        }
    }
    notas.extend(resto.map(str::to_owned));
    if tipo == CipherType::Card {
        let numero = datos
            .iter()
            .find(|d| d.0 == "number")
            .and_then(|d| d.1.as_deref());
        let marca = numero.and_then(marca).map(str::to_owned);
        datos.push(("brand", marca));
    }
    e.notes = Some(notas.join("\n").trim_end().to_owned());
    e.fields = (!campos.is_empty()).then_some(campos);
    con_datos(&mut e, objeto(datos));
    e
}

fn lleno(t: &str) -> Option<String> {
    (!t.trim().is_empty()).then(|| t.trim().to_owned())
}

/// 1 a 12, por el nombre en ingles.
fn mes(nombre: &str) -> Option<u32> {
    const MESES: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    let n = nombre.trim().to_lowercase();
    let i = MESES
        .iter()
        .position(|m| n.len() >= 3 && m.starts_with(&n))?;
    u32::try_from(i + 1).ok()
}

/// `June,2020`, con el mes o el ano en blanco si falta. Nada si no es una fecha.
fn caducidad(t: &str) -> Option<(Option<String>, Option<String>)> {
    let (m, a) = t.split_once(',')?;
    let m = match m.trim() {
        "" => None,
        m => Some(mes(m)?.to_string()),
    };
    Some((m, lleno(a)))
}

/// `June,20,2020`
fn dia(t: &str) -> Option<NaiveDate> {
    let mut p = t.split(',');
    let (m, d, a) = (p.next()?, p.next()?, p.next()?);
    NaiveDate::from_ymd_opt(a.trim().parse().ok()?, mes(m)?, d.trim().parse().ok()?)
}

fn clase_cuenta(t: &str) -> &'static str {
    const CLASES: [&str; 6] = [
        "checking",
        "savings",
        "certificateOfDeposit",
        "lineOfCredit",
        "investmentBrokerage",
        "moneyMarket",
    ];
    let t: String = t.chars().filter(|c| c.is_alphanumeric()).collect();
    let igual = CLASES.iter().find(|c| c.eq_ignore_ascii_case(&t));
    igual.copied().unwrap_or("other")
}
