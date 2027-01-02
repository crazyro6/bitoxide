//! The CSVs of browsers and other managers. Each one is recognised by its columns.
//!
//! It follows the rules of the official app's importers, except where those lose data.

use bitwarden_vault::{CipherRepromptType, CipherType, CipherView, FieldView, LoginUriView};
use chrono::NaiveDate;
use serde_json::{Map, Value};

use super::{
    Reason, Skipped,
    csv::{self, Row, Table},
    import::{Import, Origin},
    item_json::{empty, field, part},
};
use crate::{CoreError, CoreResult, error::BadFile};

pub(super) fn read(text: &str) -> CoreResult<Import> {
    let t = csv::read(text)?;
    let mut i = Import::new(origin(&t).ok_or(CoreError::BadFile(BadFile::Unknown))?);
    for f in &t.rows {
        match i.origin {
            Origin::Bitwarden => bitwarden(&mut i, f),
            Origin::Chrome => chrome(&mut i, f),
            Origin::Firefox => firefox(&mut i, f),
            Origin::Safari => safari(&mut i, f),
            Origin::OnePassword => onepassword(&mut i, f),
            Origin::Dashlane => dashlane(&mut i, f),
            Origin::KeePassXc => keepassxc(&mut i, f),
            Origin::ProtonPass => protonpass(&mut i, f),
            Origin::NordPass => nordpass(&mut i, f),
            Origin::LastPass => lastpass(&mut i, f, t.has(&["profilename", "profilelanguage"])),
        }
    }
    i.skipped.extend(t.long_lines.iter().map(|l| Skipped {
        name: "--".into(),
        reason: Reason::Line(*l),
    }));
    Ok(i)
}

fn origin(t: &Table) -> Option<Origin> {
    let is_bitwarden = [
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    ];
    if t.has(&["url", "username", "password", "extra", "name", "grouping"])
        || t.has(&["profilename", "profilelanguage"])
    {
        Some(Origin::LastPass)
    } else if t.has(&["group", "title", "username", "password", "url"]) {
        Some(Origin::KeePassXc)
    } else if t.has(&[
        "title", "url", "username", "password", "favorite", "archived",
    ]) {
        Some(Origin::OnePassword)
    } else if t.has(&["username", "username2", "title", "password", "url"]) {
        Some(Origin::Dashlane)
    } else if t.has(&["type", "name", "url", "username", "password", "createtime"]) {
        Some(Origin::ProtonPass)
    } else if t.has(&["type", "cardnumber", "full_name", "note"]) {
        Some(Origin::NordPass)
    } else if t.has(&["cardnumber"]) {
        // Something similar to NordPass: its cards would be lost if treated as Chrome's.
        None
    } else if t.has(&["name"])
        && (is_bitwarden.iter().any(|c| t.has(&[c])) || t.has(&["type", "notes"]))
    {
        Some(Origin::Bitwarden)
    } else if t.has(&["username", "password", "httprealm"])
        && (t.has(&["url"]) || t.has(&["hostname"]))
    {
        Some(Origin::Firefox)
    } else if t.has(&["title", "url", "username", "password"]) {
        Some(Origin::Safari)
    } else if t.has(&["name", "url", "username", "password"]) {
        Some(Origin::Chrome)
    } else {
        None
    }
}

/// A login with what they all have.
fn login(name: Option<String>, f: &Row, websites: Vec<String>) -> CipherView {
    let mut e = empty(CipherType::Login, name);
    if let Some(l) = &mut e.login {
        l.username = f.first_of(&["login_username", "username"]);
        l.password = f.first_of(&["login_password", "password"]);
        l.totp = f.first_of(&["login_totp", "totp", "otpauth"]);
        let websites: Vec<_> = websites
            .iter()
            .filter(|w| !w.trim().is_empty())
            .map(|w| LoginUriView {
                uri: Some(with_protocol(w.trim())),
                r#match: None,
                uri_checksum: None,
            })
            .collect();
        l.uris = (!websites.is_empty()).then_some(websites);
    }
    e
}

pub(super) fn with_protocol(web: &str) -> String {
    if !web.contains("://") && web.contains('.') {
        format!("http://{web}")
    } else {
        web.to_owned()
    }
}

fn put(i: &mut Import, e: CipherView, folder: Option<usize>) {
    let name = e.name.clone();
    i.put(super::item_json::fix(e), &name, folder);
}

fn chrome(i: &mut Import, f: &Row) {
    // Those of Android apps have a code in front of the package name.
    let url = f.datum("url");
    let package = url
        .as_deref()
        .and_then(|u| u.strip_prefix("android://")?.split_once('@'))
        .map(|(_, p)| p.split('/').next().unwrap_or(p).to_owned());
    let web = package
        .as_ref()
        .map(|p| format!("androidapp://{p}"))
        .or(url);
    let mut e = login(f.datum("name").or(package), f, web.into_iter().collect());
    e.notes = f.datum("note");
    put(i, e, None);
}

fn firefox(i: &mut Import, f: &Row) {
    let url = f.first_of(&["url", "hostname"]);
    // It is the Firefox account itself, not a website.
    if url.as_deref() == Some("chrome://FirefoxAccounts") {
        return;
    }
    let name = url.as_deref().map(host);
    put(i, login(name, f, url.into_iter().collect()), None);
}

/// `example.com` from `https://www.example.com:8443/x`.
fn host(url: &str) -> String {
    let without = url.split_once("://").map_or(url, |(_, r)| r);
    let without = without.split(['/', '?', '#']).next().unwrap_or(without);
    let without = without.rsplit_once('@').map_or(without, |(_, e)| e);
    let without = match without.rsplit_once(':') {
        Some((e, p)) if p.bytes().all(|b| b.is_ascii_digit()) => e,
        _ => without,
    };
    without.strip_prefix("www.").unwrap_or(without).to_owned()
}

fn safari(i: &mut Import, f: &Row) {
    let mut e = login(f.datum("title"), f, f.datum("url").into_iter().collect());
    e.notes = f.datum("notes");
    put(i, e, None);
}

/// Adds one more field if there is something to put in it.
fn with_field(e: &mut CipherView, name: &str, value: Option<String>) {
    if let Some(v) = value {
        e.fields.get_or_insert_default().push(field(name, v));
    }
}

fn onepassword(i: &mut Import, f: &Row) {
    let mut e = login(f.datum("title"), f, f.datum("url").into_iter().collect());
    e.notes = f.datum("notes");
    let yes = |c| {
        f.datum(c)
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    };
    e.favorite = yes("favorite");
    if yes("archived") {
        e.archived_date = Some(e.creation_date);
    }
    with_field(&mut e, "tags", f.datum("tags"));
    put(i, e, None);
}

fn dashlane(i: &mut Import, f: &Row) {
    let folder = f.datum("category").and_then(|c| i.folder(&c));
    let mut e = login(f.datum("title"), f, f.datum("url").into_iter().collect());
    if let Some(l) = &mut e.login {
        l.totp = f.first_of(&["otpurl", "otpsecret"]);
    }
    e.notes = f.datum("note");
    with_field(&mut e, "username2", f.datum("username2"));
    with_field(&mut e, "username3", f.datum("username3"));
    put(i, e, folder);
}

fn keepassxc(i: &mut Import, f: &Row) {
    let folder = f.datum("group").and_then(|g| {
        // The top folder is the file itself.
        let g = g.strip_prefix("Root").unwrap_or(&g);
        i.folder(g)
    });
    let mut e = login(f.datum("title"), f, f.datum("url").into_iter().collect());
    e.notes = f.datum("notes");
    put(i, e, folder);
}

fn protonpass(i: &mut Import, f: &Row) {
    let folder = f.datum("vault").and_then(|c| i.folder(&c));
    let item_type = f.datum("type").unwrap_or_default().to_lowercase();
    let mut e = match item_type.as_str() {
        "login" => {
            let websites = f.datum("url").unwrap_or_default();
            let mut e = login(
                f.datum("name"),
                f,
                websites.split(',').map(str::to_owned).collect(),
            );
            let email = f.datum("email");
            match &mut e.login {
                Some(l) if l.username.is_none() => l.username = email,
                _ => with_field(&mut e, "email", email),
            }
            e
        }
        "note" => empty(CipherType::SecureNote, f.datum("name")),
        // Cards and identities go inside the note, in a format of their own.
        _ => {
            i.skipped.push(Skipped {
                name: f.datum("name").unwrap_or_else(|| "--".into()),
                reason: Reason::ItemType,
            });
            return;
        }
    };
    e.notes = f.datum("note");
    put(i, e, folder);
}

fn nordpass(i: &mut Import, f: &Row) {
    let name = f.datum("name");
    let note = f.datum("note");
    let item_type = match f.datum("type").as_deref() {
        Some("password") => CipherType::Login,
        Some("credit_card") => CipherType::Card,
        Some("identity") => CipherType::Identity,
        Some("note") => CipherType::SecureNote,
        // A line with just the name of a folder.
        None if note.is_none()
            && f.first_of(&["username", "password", "cardnumber"])
                .is_none() =>
        {
            return;
        }
        _ => {
            i.skipped.push(Skipped {
                name: name.unwrap_or_else(|| "--".into()),
                reason: Reason::ItemType,
            });
            return;
        }
    };
    let folder = f.datum("folder").and_then(|c| i.folder(&c));
    let list = |column: &str| -> Result<Vec<Value>, Reason> {
        let Some(t) = f.datum(column) else {
            return Ok(vec![]);
        };
        serde_json::from_str(&t).map_err(|_| Reason::Detail(column.to_owned()))
    };
    let (more, custom) = match (list("additional_urls"), list("custom_fields")) {
        (Ok(m), Ok(c)) => (m, c),
        (Err(r), _) | (_, Err(r)) => {
            let name = name.unwrap_or_else(|| "--".into());
            return i.put(Err(r), &name, None);
        }
    };
    let mut e = if item_type == CipherType::Login {
        let more = more.iter().filter_map(Value::as_str).map(str::to_owned);
        login(name, f, f.datum("url").into_iter().chain(more).collect())
    } else {
        empty(item_type, name)
    };
    let text = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        v => v.to_string(),
    };
    for c in &custom {
        let mut new = field(&text(&c["label"]), text(&c["value"]));
        if c["type"].as_str() == Some("hidden") {
            new.r#type = bitwarden_vault::FieldType::Hidden;
        }
        e.fields.get_or_insert_default().push(new);
    }
    match item_type {
        CipherType::Card => {
            let number = f.datum("cardnumber");
            // `01 / 22`, or with the whole year.
            let expiry = f.datum("expirydate");
            let parts = expiry.as_deref().and_then(|d| d.split_once('/'));
            let parts = parts.map(|(m, y)| (m.trim().trim_start_matches('0'), y.trim()));
            let good = parts.filter(|(m, y)| {
                let digits = |t: &str| t.bytes().all(|b| b.is_ascii_digit());
                digits(m) && !m.is_empty() && digits(y) && matches!(y.len(), 2 | 4)
            });
            if good.is_none() {
                with_field(&mut e, "expirydate", expiry.clone());
            }
            let year = |y: &str| match y.len() {
                2 => format!("20{y}"),
                _ => y.to_owned(),
            };
            with_field(&mut e, "zipcode", f.datum("zipcode"));
            let data = [
                ("cardholderName", f.datum("cardholdername")),
                (
                    "brand",
                    number.as_deref().and_then(brand).map(str::to_owned),
                ),
                ("number", number),
                ("code", f.datum("cvc")),
                ("expMonth", good.map(|(m, _)| m.to_owned())),
                ("expYear", good.map(|(_, y)| year(y))),
            ];
            with_data(&mut e, object(data));
        }
        CipherType::Identity => {
            let full = f.datum("full_name").unwrap_or_default();
            let [first, middle, last] = super::onepassword::split_name(&full);
            let data = [
                ("firstName", first),
                ("middleName", middle),
                ("lastName", last),
                ("address1", f.datum("address1")),
                ("address2", f.datum("address2")),
                ("city", f.datum("city")),
                ("state", f.datum("state")),
                ("postalCode", f.datum("zipcode")),
                ("country", f.datum("country")),
                ("email", f.datum("email")),
                ("phone", f.datum("phone_number")),
            ];
            with_data(&mut e, object(data));
        }
        _ => {}
    }
    e.notes = note;
    put(i, e, folder);
}

fn bitwarden(i: &mut Import, f: &Row) {
    // An organization's CSVs carry collections, separated by commas.
    let folder = f.datum("folder").or_else(|| {
        let c = f.datum("collections")?;
        Some(c.split(',').next()?.to_owned())
    });
    let folder = folder.and_then(|c| i.folder(&c));
    let note = f
        .datum("type")
        .is_some_and(|t| t.eq_ignore_ascii_case("note"));
    let mut e = if note {
        empty(CipherType::SecureNote, f.datum("name"))
    } else {
        let websites = f.first_of(&["login_uri", "uri"]).unwrap_or_default();
        // They go in a single cell, like another CSV row. If it is not one, it is a lone address.
        let websites = match csv::records(&websites) {
            Ok(r) => r.into_iter().flat_map(|(_, w)| w).collect(),
            Err(_) => vec![websites],
        };
        login(f.datum("name"), f, websites)
    };
    e.notes = f.datum("notes");
    e.favorite = f.datum("favorite").is_some_and(|v| v.trim() != "0");
    if f.datum("reprompt").is_some_and(|r| r.trim() != "0") {
        e.reprompt = CipherRepromptType::Password;
    }
    e.archived_date = f.datum("archiveddate").and_then(|d| d.trim().parse().ok());
    let mut fields: Vec<FieldView> = vec![];
    for line in f.datum("fields").unwrap_or_default().lines() {
        match (line.rsplit_once(": "), fields.last_mut()) {
            (Some((n, v)), _) => fields.push(field(n, v.to_owned())),
            (None, _) if line.trim().is_empty() => {}
            // The previous value goes on: it had several lines.
            (None, Some(FieldView { value: Some(v), .. })) => {
                v.push('\n');
                v.push_str(line);
            }
            (None, _) => fields.push(field(line.trim_end_matches(':'), String::new())),
        }
    }
    e.fields = (!fields.is_empty()).then_some(fields);
    put(i, e, folder);
}

// ---------------------------------------------------------------------------------------------
// LastPass

fn lastpass(i: &mut Import, f: &Row, form: bool) {
    if form {
        return lastpass_form(i, f);
    }
    let folder = f.datum("grouping").filter(|g| g != "(none)");
    let folder = folder.and_then(|c| i.folder(&c));
    let name = f.datum("name");
    let mut e = if f.datum("url").as_deref().map(str::trim) == Some("http://sn") {
        lastpass_note(name, &f.datum("extra").unwrap_or_default())
    } else {
        let mut e = login(name, f, f.datum("url").into_iter().collect());
        e.notes = f.datum("extra");
        e
    };
    e.favorite = f.datum("fav").as_deref().map(str::trim) == Some("1");
    put(i, e, folder);
}

fn object(pairs: impl IntoIterator<Item = (&'static str, Option<String>)>) -> Value {
    let m: Map<String, Value> = pairs
        .into_iter()
        .filter_map(|(c, v)| Some((c.to_owned(), v?.into())))
        .collect();
    Value::Object(m)
}

/// Puts in the item the data specific to its type.
pub(super) fn with_data(e: &mut CipherView, data: Value) {
    let v = Value::Object(Map::from_iter([("x".to_owned(), data.clone())]));
    let keys: Vec<&str> = data
        .as_object()
        .into_iter()
        .flatten()
        .map(|(c, _)| c.as_str())
        .collect();
    let c = &mut e.fields;
    // The keys come from the tables below, so only a typo could fail.
    match e.r#type {
        CipherType::Card => e.card = part(&v, "x", &keys, c).ok(),
        CipherType::Identity => e.identity = part(&v, "x", &keys, c).ok(),
        CipherType::BankAccount => e.bank_account = part(&v, "x", &keys, c).ok(),
        CipherType::Passport => e.passport = part(&v, "x", &keys, c).ok(),
        CipherType::DriversLicense => e.drivers_license = part(&v, "x", &keys, c).ok(),
        CipherType::Login | CipherType::SecureNote | CipherType::SshKey => {}
    }
}

pub(super) fn brand(number: &str) -> Option<&'static str> {
    let n: String = number.chars().filter(char::is_ascii_digit).collect();
    let between = |digits: usize, start: u32, end: u32| {
        let prefix = n.get(..digits).and_then(|p| p.parse::<u32>().ok());
        prefix.is_some_and(|p| (start..=end).contains(&p))
    };
    Some(if n.starts_with('4') {
        "Visa"
    } else if between(2, 51, 55) || between(4, 2221, 2720) {
        "Mastercard"
    } else if between(2, 34, 34) || between(2, 37, 37) {
        "Amex"
    } else if between(4, 6011, 6011) || between(2, 65, 65) || between(3, 644, 649) {
        "Discover"
    } else if between(3, 300, 305) || between(2, 36, 36) || between(2, 38, 38) {
        "Diners Club"
    } else if between(4, 3528, 3589) {
        "JCB"
    } else {
        return None;
    })
}

fn lastpass_form(i: &mut Import, f: &Row) {
    let name = f.datum("profilename");
    let person = [
        "title",
        "firstname",
        "lastname",
        "address1",
        "phone",
        "username",
        "email",
    ];
    let card = || {
        let mut e = empty(CipherType::Card, name.clone());
        let number = f.datum("ccnum");
        let mut data = vec![
            ("cardholderName", f.datum("ccname")),
            (
                "brand",
                number.as_deref().and_then(brand).map(str::to_owned),
            ),
            ("number", number),
            ("code", f.datum("cccsc")),
        ];
        match f.datum("ccexp").as_deref().map(|c| (c, c.split_once('-'))) {
            Some((_, Some((year, month)))) => {
                data.push(("expYear", Some(year.to_owned())));
                let month = month.split('-').next().unwrap_or(month);
                data.push(("expMonth", Some(month.trim_start_matches('0').to_owned())));
            }
            Some((odd, None)) => e.fields = Some(vec![field("ccexp", odd.to_owned())]),
            None => {}
        }
        with_data(&mut e, object(data));
        e.notes = f.datum("notes");
        e
    };
    if f.first_of(&person).is_none() {
        return put(i, card(), None);
    }
    if f.datum("ccnum").is_some() {
        put(i, card(), None);
    }
    let mut e = empty(CipherType::Identity, name.clone());
    let honorific = f.datum("title").map(|t| {
        let mut l = t.chars();
        l.next()
            .map_or_else(String::new, |p| p.to_uppercase().chain(l).collect())
    });
    let data = [
        ("title", honorific),
        ("firstName", f.datum("firstname")),
        ("middleName", f.datum("middlename")),
        ("lastName", f.datum("lastname")),
        ("username", f.datum("username")),
        ("company", f.datum("company")),
        ("ssn", f.datum("ssn")),
        ("address1", f.datum("address1")),
        ("address2", f.datum("address2")),
        ("address3", f.datum("address3")),
        ("city", f.datum("city")),
        ("state", f.datum("state")),
        ("postalCode", f.datum("zip")),
        ("country", f.datum("country")),
        ("email", f.datum("email")),
        ("phone", f.datum("phone")),
    ];
    with_data(&mut e, object(data));
    e.notes = f.datum("notes");
    put(i, e, None);
}

const LP_CARD: &[(&str, &str)] = &[
    ("Number", "number"),
    ("Name on Card", "cardholderName"),
    ("Security Code", "code"),
];
const LP_ADDRESS: &[(&str, &str)] = &[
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
const LP_BANK: &[(&str, &str)] = &[
    ("Bank Name", "bankName"),
    ("Routing Number", "routingNumber"),
    ("Account Number", "accountNumber"),
    ("SWIFT Code", "swiftCode"),
    ("IBAN Number", "iban"),
    ("Pin", "pin"),
    ("Branch Phone", "bankContactPhone"),
];
const LP_PASSPORT: &[(&str, &str)] = &[
    ("Type", "passportType"),
    ("Country", "issuingCountry"),
    ("Number", "passportNumber"),
    ("Sex", "sex"),
    ("Nationality", "nationality"),
    ("Issuing Authority", "issuingAuthority"),
];
const LP_LICENCE: &[(&str, &str)] = &[
    ("Number", "licenseNumber"),
    ("License Class", "licenseClass"),
    ("State", "issuingState"),
    ("Country", "issuingCountry"),
];
const LP_DATES: &[(&str, &str)] = &[
    ("Date of Birth", "dateOfBirth"),
    ("Issued Date", "issueDate"),
    ("Expiration Date", "expirationDate"),
];

/// LastPass's formatted notes are `Name:value` lines, with `Notes:` and free text at the end.
fn lastpass_note(name: Option<String>, text: &str) -> CipherView {
    let kind = text
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("NoteType:"));
    let (item_type, table) = match kind.map(str::trim) {
        Some("Credit Card") => (CipherType::Card, LP_CARD),
        Some("Address") => (CipherType::Identity, LP_ADDRESS),
        Some("Bank Account") => (CipherType::BankAccount, LP_BANK),
        Some("Passport") => (CipherType::Passport, LP_PASSPORT),
        Some("Driver's License") => (CipherType::DriversLicense, LP_LICENCE),
        _ => {
            let mut e = empty(CipherType::SecureNote, name);
            e.notes = Some(text.to_owned());
            return e;
        }
    };
    let mut e = empty(item_type, name);
    let mut data: Vec<(&'static str, Option<String>)> = vec![];
    let mut fields = vec![];
    let mut notes_text: Vec<String> = vec![];
    let mut rest = text.lines().skip(1);
    for line in rest.by_ref() {
        let Some((key, v)) = line.split_once(':') else {
            notes_text.extend((!line.trim().is_empty()).then(|| line.to_owned()));
            continue;
        };
        if key == "Notes" {
            notes_text.push(v.to_owned());
            break;
        }
        if v.trim().is_empty() || (v == "," || v == ",,") {
            continue;
        }
        let with_date = matches!(item_type, CipherType::Passport | CipherType::DriversLicense);
        let direct = table.iter().find(|(c, _)| *c == key).map(|(_, d)| *d);
        let is_date = LP_DATES.iter().find(|(c, _)| with_date && *c == key);
        match (item_type, key) {
            (CipherType::Card, "Expiration Date") => match expiry(v) {
                Some((month, year)) => data.extend([("expMonth", month), ("expYear", year)]),
                None => fields.push(field(key, v.to_owned())),
            },
            (CipherType::BankAccount, "Account Type") => {
                let t = account_kind(v);
                data.push(("accountType", Some(t.to_owned())));
                if t == "other" {
                    fields.push(field(key, v.to_owned()));
                }
            }
            (CipherType::Passport, "Name") => {
                let (n, a) = v.trim().rsplit_once(' ').unwrap_or((v, ""));
                data.extend([("givenName", filled(n)), ("surname", filled(a))]);
            }
            (CipherType::DriversLicense, "Name") => {
                let mut p = v.trim().splitn(3, ' ');
                let (a, b, c) = (p.next(), p.next(), p.next());
                let (middle, end) = if c.is_some() { (b, c) } else { (None, b) };
                data.extend([
                    ("firstName", a.and_then(filled)),
                    ("middleName", middle.and_then(filled)),
                    ("lastName", end.and_then(filled)),
                ]);
            }
            _ if direct.is_some() => data.push((direct.unwrap_or_default(), Some(v.to_owned()))),
            _ => match is_date.and_then(|(_, d)| Some((*d, day(v)?))) {
                Some((d, f)) => data.push((d, Some(f.to_string()))),
                None if v.len() > 200 => notes_text.push(line.to_owned()),
                None => fields.push(field(key, v.to_owned())),
            },
        }
    }
    notes_text.extend(rest.map(str::to_owned));
    if item_type == CipherType::Card {
        let number = data
            .iter()
            .find(|d| d.0 == "number")
            .and_then(|d| d.1.as_deref());
        let brand = number.and_then(brand).map(str::to_owned);
        data.push(("brand", brand));
    }
    e.notes = Some(notes_text.join("\n").trim_end().to_owned());
    e.fields = (!fields.is_empty()).then_some(fields);
    with_data(&mut e, object(data));
    e
}

fn filled(t: &str) -> Option<String> {
    (!t.trim().is_empty()).then(|| t.trim().to_owned())
}

/// 1 to 12, by the English name.
fn month_number(name: &str) -> Option<u32> {
    const MONTHS: [&str; 12] = [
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
    let n = name.trim().to_lowercase();
    let i = MONTHS
        .iter()
        .position(|m| n.len() >= 3 && m.starts_with(&n))?;
    u32::try_from(i + 1).ok()
}

/// `June,2020`, with the month or the year blank if missing. Nothing if it is not a date.
fn expiry(t: &str) -> Option<(Option<String>, Option<String>)> {
    let (m, a) = t.split_once(',')?;
    let m = match m.trim() {
        "" => None,
        m => Some(month_number(m)?.to_string()),
    };
    Some((m, filled(a)))
}

/// `June,20,2020`
fn day(t: &str) -> Option<NaiveDate> {
    let mut p = t.split(',');
    let (m, d, a) = (p.next()?, p.next()?, p.next()?);
    NaiveDate::from_ymd_opt(
        a.trim().parse().ok()?,
        month_number(m)?,
        d.trim().parse().ok()?,
    )
}

fn account_kind(t: &str) -> &'static str {
    const KINDS: [&str; 6] = [
        "checking",
        "savings",
        "certificateOfDeposit",
        "lineOfCredit",
        "investmentBrokerage",
        "moneyMarket",
    ];
    let t: String = t.chars().filter(|c| c.is_alphanumeric()).collect();
    let same = KINDS.iter().find(|c| c.eq_ignore_ascii_case(&t));
    same.copied().unwrap_or("other")
}
