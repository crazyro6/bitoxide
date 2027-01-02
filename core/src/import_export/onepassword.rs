//! 1Password's `.1pux`. It follows the official app's importer, with two differences: the files go
//! in as attachments, and what has no place of its own is kept as a custom field.

use std::{collections::HashMap, sync::Arc};

use bitwarden_vault::{
    CipherRepromptType, CipherType, CipherView, FieldType, FieldView, LoginUriView,
    PasswordHistoryView, SshKeyView,
};
use chrono::{DateTime, Days, NaiveDate, Utc};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::{
    Reason, Skipped,
    archive::Loose,
    import::Import,
    item_json::{empty, fix},
    other_managers::{brand, with_data, with_protocol},
};
use crate::{CoreError, CoreResult, error::BadFile};

/// The files of the ZIP by their identifier, with the name they have in it.
pub(super) type Files = HashMap<String, (String, Arc<Zeroizing<Vec<u8>>>)>;

/// The identifier of a file, and the name its item gives it.
type FileOf = (String, Option<String>);

const DATABASE: &str = "102";
const SERVER: &str = "110";
const API_KEY: &str = "112";

fn type_of(category: &str) -> CipherType {
    match category {
        // Login, password, database, router, server and API credential.
        "001" | "005" | DATABASE | "109" | SERVER | API_KEY => CipherType::Login,
        "002" => CipherType::Card,
        // Identity, outdoor licence, membership, rewards and social security.
        "004" | "104" | "105" | "107" | "108" => CipherType::Identity,
        "101" => CipherType::BankAccount,
        "103" => CipherType::DriversLicense,
        "106" => CipherType::Passport,
        "114" => CipherType::SshKey,
        // Notes, documents, software licences, email accounts, medical records and what is new.
        _ => CipherType::SecureNote,
    }
}

fn array(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn filled(v: &Value) -> Option<String> {
    let t = match v {
        Value::String(s) => s.clone(),
        Value::Number(_) | Value::Bool(_) => v.to_string(),
        _ => return None,
    };
    (!t.trim().is_empty()).then_some(t)
}

pub(super) fn read(i: &mut Import, doc: &Value, files: &Files) -> CoreResult<()> {
    if !doc["accounts"].is_array() {
        return Err(CoreError::BadFile(BadFile::Unknown));
    }
    for account in array(&doc["accounts"]) {
        for v in array(&account["vaults"]).flat_map(|vault| array(&vault["items"])) {
            let name = filled(&v["overview"]["title"]).unwrap_or_else(|| "--".into());
            let (e, its_files) = item(v);
            if e.is_ok() {
                let position = i.items.len();
                for (id, its_name) in its_files {
                    match files.get(&id) {
                        Some((other, data)) => i.attachments.push(Loose {
                            item: position,
                            name: its_name.unwrap_or_else(|| other.clone()),
                            data: data.clone(),
                        }),
                        None => i.skipped.push(Skipped {
                            name: format!("{name}: {}", its_name.unwrap_or(id)),
                            reason: Reason::Attachment,
                        }),
                    }
                }
            }
            let folder = e
                .is_ok()
                .then(|| filled(&v["overview"]["tags"][0]))
                .flatten();
            let folder = folder.and_then(|t| i.folder(&t));
            i.put(e, &name, folder);
        }
    }
    Ok(())
}

/// What is being found out about an item.
struct Reader<'a> {
    category: &'a str,
    item_type: CipherType,
    /// The data specific to its type, with Bitwarden's names.
    data: Map<String, Value>,
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    websites: Vec<String>,
    fields: Vec<FieldView>,
    ssh_key: Option<String>,
    files: Vec<FileOf>,
    guarded: bool,
}

fn item(v: &Value) -> (Result<CipherView, Reason>, Vec<FileOf>) {
    let (details, overview) = (&v["details"], &v["overview"]);
    let category = v["categoryUuid"].as_str().unwrap_or_default();
    let mut r = Reader {
        category,
        item_type: type_of(category),
        data: Map::new(),
        username: None,
        password: filled(&details["password"]),
        totp: None,
        websites: array(&overview["urls"])
            .filter_map(|u| filled(&u["url"]))
            .collect(),
        fields: vec![],
        ssh_key: None,
        files: vec![],
        guarded: false,
    };
    if r.websites.is_empty() {
        r.websites.extend(filled(&overview["url"]));
    }
    for f in array(&details["loginFields"]) {
        r.login_field(f);
    }
    let history = history(&details["passwordHistory"]);
    for s in array(&details["sections"]) {
        for f in array(&s["fields"]) {
            r.field(f, filled(&s["title"]), &history);
        }
    }
    let document = &details["documentAttributes"];
    if let Some(id) = filled(&document["documentId"]) {
        r.files.push((id, filled(&document["fileName"])));
    }
    let tags: Vec<String> = array(&overview["tags"]).filter_map(filled).collect();
    if tags.len() > 1 {
        // The first one is its folder.
        r.add("tags", tags.join(", "), FieldType::Text);
    }

    let has_login = r.username.is_some() || r.password.is_some() || r.totp.is_some();
    let item_type = match r.item_type {
        // Like the official app: a login with nothing to log in with is a note, and the other way
        // round.
        CipherType::Login if !has_login && r.websites.is_empty() => CipherType::SecureNote,
        CipherType::SecureNote if has_login => CipherType::Login,
        t => t,
    };
    let mut e = empty(item_type, filled(&overview["title"]));
    if let Some(l) = &mut e.login {
        (l.username, l.password, l.totp) = (r.username, r.password, r.totp);
        let uris = r.websites.iter().map(|w| LoginUriView {
            uri: Some(with_protocol(w.trim())),
            r#match: None,
            uri_checksum: None,
        });
        l.uris = (!r.websites.is_empty()).then(|| uris.collect());
    } else {
        // They have no place in the other types.
        let loose = [
            ("username", r.username, FieldType::Text),
            ("password", r.password, FieldType::Hidden),
            ("totp", r.totp, FieldType::Hidden),
        ];
        for (name, value, kind) in loose {
            if let Some(v) = value {
                r.fields.push(new_field(name, v, kind));
            }
        }
        for w in r.websites {
            r.fields.push(new_field("url", w, FieldType::Text));
        }
    }
    e.fields = (!r.fields.is_empty()).then_some(r.fields);
    with_data(&mut e, Value::Object(r.data));
    if item_type == CipherType::SshKey {
        let Some(private_key) = r.ssh_key else {
            return (Err(Reason::SshKeyPair), r.files);
        };
        e.ssh_key = Some(SshKeyView {
            private_key,
            public_key: String::new(),
            fingerprint: String::new(),
        });
    }
    e.notes = filled(&details["notesPlain"]);
    e.password_history = (!history.is_empty()).then_some(history);
    e.favorite = v["favIndex"].as_i64().is_some_and(|n| n != 0);
    if r.guarded {
        e.reprompt = CipherRepromptType::Password;
    }
    if let Some(d) = moment(&v["createdAt"]) {
        e.creation_date = d;
    }
    if v["state"].as_str() == Some("archived") {
        e.archived_date = Some(Utc::now());
    }
    (fix(e), r.files)
}

/// In seconds, or in milliseconds in old exports.
fn moment(v: &Value) -> Option<DateTime<Utc>> {
    let n = v.as_i64()?;
    DateTime::from_timestamp(if n >= 1_000_000_000_000 { n / 1000 } else { n }, 0)
}

fn history(v: &Value) -> Vec<PasswordHistoryView> {
    let old = array(v).filter_map(|h| {
        Some(PasswordHistoryView {
            password: filled(&h["value"])?,
            last_used_date: moment(&h["time"])?,
        })
    });
    let mut old: Vec<_> = old.collect();
    old.sort_by_key(|h| std::cmp::Reverse(h.last_used_date));
    old
}

fn new_field(name: &str, value: String, kind: FieldType) -> FieldView {
    FieldView {
        name: Some(name.to_owned()),
        value: Some(value),
        r#type: kind,
        linked_id: None,
    }
}

/// `YYYYMM`, as a number.
fn month_and_year(v: &Value) -> Option<(i32, u32)> {
    let n = u32::try_from(v.as_u64()?).ok()?;
    let (year, month) = (n / 100, n % 100);
    ((1..=12).contains(&month) && year > 0).then_some((year as i32, month))
}

fn last_day(year: i32, month: u32) -> Option<NaiveDate> {
    let first = NaiveDate::from_ymd_opt(year, month, 1)?;
    first
        .checked_add_months(chrono::Months::new(1))?
        .checked_sub_days(Days::new(1))
}

/// First, middle and last, as the official app splits them.
pub(super) fn split_name(full: &str) -> [Option<String>; 3] {
    let parts: Vec<&str> = full.split_whitespace().collect();
    let text = |t: &str| Some(t.to_owned());
    match parts[..] {
        [] => [None, None, None],
        [first] => [text(first), None, None],
        [first, last] => [text(first), None, text(last)],
        [first, middle, ref rest @ ..] => [text(first), text(middle), Some(rest.join(" "))],
    }
}

impl Reader<'_> {
    fn add(&mut self, name: &str, value: String, kind: FieldType) {
        self.fields.push(new_field(name, value, kind));
    }

    /// Puts it in its place. If there is already something there, it says no.
    fn set(&mut self, key: &str, value: &str) -> bool {
        let free = !self.data.contains_key(key);
        if free {
            self.data.insert(key.to_owned(), value.into());
        }
        free
    }

    fn login_field(&mut self, f: &Value) {
        let Some(value) = filled(&f["value"]) else {
            return;
        };
        let place = match f["designation"].as_str() {
            Some("username") => &mut self.username,
            Some("password") => &mut self.password,
            _ => {
                let (value, kind) = match f["fieldType"].as_str() {
                    Some("P") => (value, FieldType::Hidden),
                    Some("C") => ("true".to_owned(), FieldType::Boolean),
                    _ => (value, FieldType::Text),
                };
                let name = filled(&f["name"]).or_else(|| filled(&f["id"]));
                return self.add(&name.unwrap_or_default(), value, kind);
            }
        };
        *place = Some(value);
    }

    fn field(&mut self, f: &Value, section: Option<String>, history: &[PasswordHistoryView]) {
        // A single pair: the kind of value and the value.
        let pair = f["value"].as_object().and_then(|o| o.iter().next());
        let Some((kind, value)) = pair.filter(|(_, v)| !v.is_null()) else {
            return;
        };
        let id = f["id"].as_str().unwrap_or_default();
        let title = filled(&f["title"]);
        let name = title.clone().or(section).unwrap_or_else(|| id.to_owned());
        let text = match kind.as_str() {
            "file" => {
                if let Some(id) = filled(&value["documentId"]) {
                    self.files.push((id, filled(&value["fileName"])));
                }
                return;
            }
            "sshKey" => {
                // The other copy of the key does not always have the same format.
                let key = filled(&value["metadata"]["privateKey"]);
                let key = key.or_else(|| filled(&value["privateKey"]));
                if self.item_type == CipherType::SshKey && self.ssh_key.is_none() {
                    self.ssh_key = key;
                } else if let Some(k) = key {
                    self.add(&name, k, FieldType::Hidden);
                }
                return;
            }
            "address" => return self.address(&name, value),
            "email" if value.is_object() => {
                if let Some(p) = filled(&value["provider"]) {
                    self.add("provider", p, FieldType::Text);
                }
                filled(&value["email_address"])
            }
            "date" => moment(value).map(|d| d.date_naive().to_string()),
            "monthYear" => match month_and_year(value) {
                Some((year, month)) => Some(format!("{year}-{month:02}")),
                None => filled(value),
            },
            // What is not known is kept as it came.
            _ if value.is_object() || value.is_array() => Some(value.to_string()),
            _ => filled(value),
        };
        let Some(text) = text else { return };
        let title = title.unwrap_or_default();
        if self.place(id, &title, kind, value, &text) {
            return;
        }
        if title == "password" && history.iter().any(|h| h.password == text) {
            return;
        }
        self.guarded |= f["guarded"].as_bool() == Some(true);
        let secret = matches!(kind.as_str(), "concealed" | "totp");
        let kind = if secret {
            FieldType::Hidden
        } else {
            FieldType::Text
        };
        self.add(&name, text, kind);
    }

    fn address(&mut self, name: &str, v: &Value) {
        let parts = [
            ("address1", "street"),
            ("city", "city"),
            ("state", "state"),
            ("postalCode", "zip"),
            ("country", "country"),
        ];
        let parts = parts.map(|(ours, theirs)| (ours, filled(&v[theirs])));
        let free = self.item_type == CipherType::Identity
            && !parts.iter().any(|p| self.data.contains_key(p.0));
        if free {
            for (key, value) in parts {
                if let Some(t) = value {
                    self.set(key, &t);
                }
            }
            return;
        }
        // A second address, or in an item without one: it stays whole.
        let all: Vec<String> = parts.into_iter().filter_map(|p| p.1).collect();
        if !all.is_empty() {
            self.add(name, all.join(", "), FieldType::Text);
        }
    }

    /// Whether it has a place of its own, and it was free.
    fn place(&mut self, id: &str, title: &str, kind: &str, value: &Value, text: &str) -> bool {
        match self.item_type {
            CipherType::Login => self.place_login(id, title, kind, text),
            CipherType::Card => match id {
                "ccnum" => {
                    if let Some(b) = brand(text) {
                        self.set("brand", b);
                    }
                    self.set("number", text)
                }
                "cvv" => self.set("code", text),
                "cardholder" => self.set("cardholderName", text),
                "expiry" => match month_and_year(value) {
                    Some((year, month)) => {
                        self.set("expMonth", &month.to_string());
                        self.set("expYear", &year.to_string())
                    }
                    None => false,
                },
                // The brand comes from the number.
                "type" => self.data.contains_key("brand"),
                _ => false,
            },
            CipherType::BankAccount => {
                let account = text.to_lowercase();
                let known = match &*account {
                    "checking" => "checking",
                    "savings" => "savings",
                    "loc" | "lineofcredit" => "lineOfCredit",
                    "money_market" | "moneymarket" => "moneyMarket",
                    "certificateofdeposit" => "certificateOfDeposit",
                    "investmentbrokerage" => "investmentBrokerage",
                    _ => "",
                };
                match id {
                    "bankName" => self.set("bankName", text),
                    "owner" => self.set("nameOnAccount", text),
                    "accountType" => !known.is_empty() && self.set("accountType", known),
                    "routingNo" => self.set("routingNumber", text),
                    "accountNo" => self.set("accountNumber", text),
                    "swift" => self.set("swiftCode", text),
                    "iban" => self.set("iban", text),
                    "telephonePin" => self.set("pin", text),
                    "branchPhone" => self.set("bankContactPhone", text),
                    _ => false,
                }
            }
            CipherType::Identity => self.place_identity(id, kind, text),
            CipherType::DriversLicense => match id {
                "fullname" => self.set_name(text, ["firstName", "middleName", "lastName"]),
                "birthdate" => self.set("dateOfBirth", text),
                "expiry_date" => self.set_expiration(value, text),
                "country" => self.set("issuingCountry", text),
                "state" => self.set("issuingState", text),
                "number" => self.set("licenseNumber", text),
                "class" => self.set("licenseClass", text),
                _ => false,
            },
            CipherType::Passport => match id {
                "fullname" => {
                    let [first, middle, last] = split_name(text);
                    let given = [first, middle].into_iter().flatten().collect::<Vec<_>>();
                    let free = self.set("givenName", &given.join(" "));
                    if let Some(l) = last.filter(|_| free) {
                        self.set("surname", &l);
                    }
                    free
                }
                "sex" => self.set("sex", text),
                "nationality" => self.set("nationality", text),
                "issuing_country" => self.set("issuingCountry", text),
                "issuing_authority" => self.set("issuingAuthority", text),
                "number" => self.set("passportNumber", text),
                "birthdate" => self.set("dateOfBirth", text),
                "birthplace" => self.set("birthPlace", text),
                "issue_date" => self.set("issueDate", text),
                "expiry_date" => self.set_expiration(value, text),
                "type" => self.set("passportType", text),
                _ => false,
            },
            CipherType::SecureNote | CipherType::SshKey => false,
        }
    }

    fn place_login(&mut self, id: &str, title: &str, kind: &str, text: &str) -> bool {
        let is = |n: &str| title == n || id == n;
        let place = match self.category {
            _ if is("username") => &mut self.username,
            _ if is("password") => &mut self.password,
            _ if id.starts_with("TOTP_") || kind == "totp" => &mut self.totp,
            API_KEY if is("credential") => &mut self.password,
            SERVER if id == "url" => return self.only_website(text),
            API_KEY if is("hostname") => return self.only_website(text),
            _ => return false,
        };
        let free = place.is_none();
        if free {
            *place = Some(text.to_owned());
        }
        free
    }

    fn only_website(&mut self, text: &str) -> bool {
        let free = self.websites.is_empty();
        if free {
            self.websites.push(text.to_owned());
        }
        free
    }

    fn place_identity(&mut self, id: &str, kind: &str, text: &str) -> bool {
        const NAME: [&str; 3] = ["firstName", "middleName", "lastName"];
        match (self.category, id) {
            (_, "firstname") => self.set("firstName", text),
            (_, "initial") => self.set("middleName", text),
            (_, "lastname") => self.set("lastName", text),
            (_, "defphone") | ("105", "phone") => self.set("phone", text),
            (_, "company") | ("105", "org_name") | ("107", "company_name") => {
                self.set("company", text)
            }
            (_, "username") => self.set("username", text),
            ("104" | "108", "name") | ("105" | "107", "member_name") => self.set_name(text, NAME),
            ("104", "country") => self.set("country", text),
            ("104", "state") => self.set("state", text),
            ("108", "number") => self.set("ssn", text),
            _ if id == "email" || kind == "email" => self.set("email", text),
            _ => false,
        }
    }

    fn set_name(&mut self, full: &str, keys: [&str; 3]) -> bool {
        if keys.iter().any(|k| self.data.contains_key(*k)) {
            return false;
        }
        for (key, part) in keys.into_iter().zip(split_name(full)) {
            if let Some(p) = part {
                self.set(key, &p);
            }
        }
        true
    }

    /// With only the month, it is good until its last day.
    fn set_expiration(&mut self, value: &Value, text: &str) -> bool {
        let day = month_and_year(value)
            .filter(|(year, _)| (1900..=2200).contains(year))
            .and_then(|(year, month)| last_day(year, month));
        match day {
            Some(d) => self.set("expirationDate", &d.to_string()),
            None => self.set("expirationDate", text),
        }
    }
}

#[cfg(test)]
#[test]
fn months_and_names() {
    use chrono::Datelike;
    assert_eq!(last_day(2024, 2).unwrap().day(), 29);
    assert_eq!(last_day(2023, 12).unwrap().to_string(), "2023-12-31");
    assert_eq!(month_and_year(&202213.into()), None);
    let [first, middle, last] = split_name(" Ana  María de la Cruz ");
    let all = [first, middle, last].map(Option::unwrap);
    assert_eq!(all, ["Ana", "María", "de la Cruz"]);
    assert_eq!(split_name("Ana")[2], None);
}
