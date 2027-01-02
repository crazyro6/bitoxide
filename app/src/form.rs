//! From an item to what is shown on screen, and from what is written on screen to the item.
//!
//! Rule: saving only touches what changed. Opening an item and saving it untouched must leave it
//! identical, even if it has values this program does not know.

use bitoxide_core::{
    CollectionId, OrganizationId,
    vault::{
        BankAccountView, CardView, CipherCreateRequest, CipherRepromptType, CipherType, CipherView,
        CipherViewType, DriversLicenseView, FieldType, FieldView, FolderId, IdentityView,
        LoginUriView, LoginView, PassportView, SecureNoteType, SecureNoteView, SshKeyView,
        UriMatchType,
    },
};
use chrono::{DateTime, Datelike, Local, NaiveDate, Utc};
use slint::{Model, ModelRc, SharedString, VecModel};

use crate::{Detail, FormField, FormSection, Section, texts::t};

/// Kinds of `Detail` and `FormField`. They go to the interface as they are.
pub const TEXT: i32 = 0;
pub const SECRET: i32 = 1;
pub const LONG_TEXT: i32 = 2;
pub const CODE: i32 = 3;
pub const WEB: i32 = 4;
pub const YES_NO: i32 = 5;
const LIST: i32 = 3;
const CHECKBOX: i32 = 4;
const FIXED: i32 = 5;

/// Order of the types in the menus and in the filter (0 is "all").
pub const ITEM_TYPES: [(CipherType, &str, &str); 8] = [
    (CipherType::Login, "typeLogin", "key"),
    (CipherType::Card, "typeCard", "card"),
    (CipherType::Identity, "typeIdentity", "identity"),
    (CipherType::SecureNote, "typeNote", "note"),
    (CipherType::SshKey, "typeSshKey", "console"),
    (CipherType::BankAccount, "typeBankAccount", "bank"),
    (CipherType::DriversLicense, "typeDriversLicense", "license"),
    (CipherType::Passport, "typePassport", "passport"),
];

pub fn type_position(item_type: CipherType) -> usize {
    ITEM_TYPES
        .iter()
        .position(|t| t.0 == item_type)
        .unwrap_or(0)
}

/// What can be chosen when writing an item.
#[derive(Default)]
pub struct Choices {
    pub folders: Vec<(FolderId, String)>,
    /// `None` is the account itself.
    pub owners: Vec<(Option<OrganizationId>, String)>,
    pub collections: Vec<(OrganizationId, CollectionId, String)>,
}

/// What can be changed in an item.
pub struct Draft {
    pub name: String,
    pub notes: Option<String>,
    pub folder: Option<FolderId>,
    pub favorite: bool,
    pub reprompt: CipherRepromptType,
    pub fields: Vec<FieldView>,
    pub data: CipherViewType,
    /// Who it will belong to. For an existing item it cannot be changed from the form.
    pub organization: Option<OrganizationId>,
    pub collections: Vec<CollectionId>,
    new: bool,
    /// Passwords and hidden fields can be neither seen nor changed.
    hide_passwords: bool,
}

/// A slot of the item that is written in one line of text.
enum Slot<'a> {
    Text(&'a mut Option<String>),
    Date(&'a mut Option<NaiveDate>),
}

struct FieldDefinition {
    label: &'static str,
    kind: i32,
    options: &'static [Choice],
    generates: &'static str,
    slot: fn(&mut CipherViewType) -> Option<Slot<'_>>,
}

/// The value that is saved and the text that is shown. A key that does not exist is shown as it is.
type Choice = (&'static str, &'static str);

struct Group {
    title: &'static str,
    fields: &'static [FieldDefinition],
}

macro_rules! field {
    (@slot $item_type:ident $c:ident $kind:ident) => {
        |d| match d {
            CipherViewType::$item_type(x) => Some(Slot::$kind(&mut x.$c)),
            _ => None,
        }
    };
    ($item_type:ident . $c:ident, $label:literal, date) => {
        FieldDefinition { label: $label, kind: TEXT, options: &[], generates: "", slot: field!(@slot $item_type $c Date) }
    };
    ($item_type:ident . $c:ident, $label:literal, $kind:expr) => {
        field!($item_type . $c, $label, $kind, &[], "")
    };
    ($item_type:ident . $c:ident, $label:literal, $kind:expr, $options:expr, $generates:literal) => {
        FieldDefinition { label: $label, kind: $kind, options: $options, generates: $generates, slot: field!(@slot $item_type $c Text) }
    };
}

const BRANDS: &[Choice] = &[
    ("Visa", "Visa"),
    ("Mastercard", "Mastercard"),
    ("Amex", "American Express"),
    ("Discover", "Discover"),
    ("Diners Club", "Diners Club"),
    ("JCB", "JCB"),
    ("Maestro", "Maestro"),
    ("UnionPay", "UnionPay"),
    ("RuPay", "RuPay"),
    ("Other", "other"),
];
const MONTHS: &[Choice] = &[
    ("1", "january"),
    ("2", "february"),
    ("3", "march"),
    ("4", "april"),
    ("5", "may"),
    ("6", "june"),
    ("7", "july"),
    ("8", "august"),
    ("9", "september"),
    ("10", "october"),
    ("11", "november"),
    ("12", "december"),
];
const ACCOUNTS: &[Choice] = &[
    ("checking", "bankAccountTypeChecking"),
    ("savings", "bankAccountTypeSavings"),
    (
        "certificateOfDeposit",
        "bankAccountTypeCertificateOfDeposit",
    ),
    ("lineOfCredit", "bankAccountTypeLineOfCredit"),
    ("investmentBrokerage", "bankAccountTypeInvestmentBrokerage"),
    ("moneyMarket", "bankAccountTypeMoneyMarket"),
    ("other", "bankAccountTypeOther"),
];

const LOGIN: &[Group] = &[Group {
    title: "loginCredentials",
    fields: &[
        field!(Login.username, "username", TEXT, &[], "user"),
        field!(Login.password, "password", SECRET, &[], "password"),
        field!(Login.totp, "authenticatorKey", SECRET),
    ],
}];
const CARD: &[Group] = &[Group {
    title: "cardDetails",
    fields: &[
        field!(Card.cardholder_name, "cardholderName", TEXT),
        field!(Card.number, "number", SECRET),
        field!(Card.brand, "brand", LIST, BRANDS, ""),
        field!(Card.exp_month, "expirationMonth", LIST, MONTHS, ""),
        field!(Card.exp_year, "expirationYear", TEXT),
        field!(Card.code, "securityCode", SECRET),
    ],
}];
const IDENTITY: &[Group] = &[
    Group {
        title: "personalDetails",
        fields: &[
            field!(Identity.title, "title", TEXT),
            field!(Identity.first_name, "firstName", TEXT),
            field!(Identity.middle_name, "middleName", TEXT),
            field!(Identity.last_name, "lastName", TEXT),
            field!(Identity.username, "username", TEXT, &[], "user"),
            field!(Identity.company, "company", TEXT),
        ],
    },
    Group {
        title: "identification",
        fields: &[
            field!(Identity.ssn, "ssn", SECRET),
            field!(Identity.passport_number, "passportNumber", SECRET),
            field!(Identity.license_number, "licenseNumber", SECRET),
        ],
    },
    Group {
        title: "contactInfo",
        fields: &[
            field!(Identity.email, "email", TEXT),
            field!(Identity.phone, "phone", TEXT),
        ],
    },
    Group {
        title: "address",
        fields: &[
            field!(Identity.address1, "address1", TEXT),
            field!(Identity.address2, "address2", TEXT),
            field!(Identity.address3, "address3", TEXT),
            field!(Identity.city, "cityTown", TEXT),
            field!(Identity.state, "stateProvince", TEXT),
            field!(Identity.postal_code, "zipPostalCode", TEXT),
            field!(Identity.country, "country", TEXT),
        ],
    },
];
const BANK: &[Group] = &[Group {
    title: "typeBankAccount",
    fields: &[
        field!(BankAccount.bank_name, "bankName", TEXT),
        field!(BankAccount.name_on_account, "nameOnAccount", TEXT),
        field!(
            BankAccount.account_type,
            "bankAccountType",
            LIST,
            ACCOUNTS,
            ""
        ),
        field!(BankAccount.account_number, "accountNumber", SECRET),
        field!(BankAccount.routing_number, "bankRouting", TEXT),
        field!(BankAccount.branch_number, "branchNumber", TEXT),
        field!(BankAccount.pin, "pin", SECRET),
        field!(BankAccount.swift_code, "swiftCode", TEXT),
        field!(BankAccount.iban, "iban", SECRET),
        field!(BankAccount.bank_contact_phone, "bankContactPhone", TEXT),
    ],
}];
const LICENCE: &[Group] = &[Group {
    title: "typeDriversLicense",
    fields: &[
        field!(DriversLicense.first_name, "firstName", TEXT),
        field!(DriversLicense.middle_name, "middleName", TEXT),
        field!(DriversLicense.last_name, "lastName", TEXT),
        field!(DriversLicense.license_number, "licenseNumber", SECRET),
        field!(DriversLicense.date_of_birth, "dateOfBirth", date),
        field!(DriversLicense.issuing_country, "issuingCountry", TEXT),
        field!(DriversLicense.issuing_state, "issuingState", TEXT),
        field!(DriversLicense.issuing_authority, "issuingAuthority", TEXT),
        field!(DriversLicense.issue_date, "issueDate", date),
        field!(DriversLicense.expiration_date, "expirationDate", date),
        field!(DriversLicense.license_class, "licenseClass", TEXT),
    ],
}];
const PASSPORT: &[Group] = &[Group {
    title: "typePassport",
    fields: &[
        field!(Passport.given_name, "givenName", TEXT),
        field!(Passport.surname, "lastName", TEXT),
        field!(Passport.date_of_birth, "dateOfBirth", date),
        field!(Passport.sex, "sex", TEXT),
        field!(Passport.birth_place, "birthPlace", TEXT),
        field!(Passport.nationality, "nationality", TEXT),
        field!(Passport.passport_number, "passportNumber", SECRET),
        field!(Passport.passport_type, "passportType", TEXT),
        field!(
            Passport.national_identification_number,
            "nationalIdentificationNumber",
            SECRET
        ),
        field!(Passport.issuing_country, "issuingCountry", TEXT),
        field!(Passport.issuing_authority, "issuingAuthority", TEXT),
        field!(Passport.issue_date, "issueDate", date),
        field!(Passport.expiration_date, "expirationDate", date),
    ],
}];

fn groups(item_type: CipherType) -> &'static [Group] {
    match item_type {
        CipherType::Login => LOGIN,
        CipherType::Card => CARD,
        CipherType::Identity => IDENTITY,
        CipherType::BankAccount => BANK,
        CipherType::DriversLicense => LICENCE,
        CipherType::Passport => PASSPORT,
        CipherType::SecureNote | CipherType::SshKey => &[],
    }
}

/// Fields of a type that another field can link to, with the number Bitwarden uses.
fn linkable(item_type: CipherType) -> &'static [(u32, &'static str)] {
    match item_type {
        CipherType::Login => &[(100, "username"), (101, "password")],
        CipherType::Card => &[
            (300, "cardholderName"),
            (301, "expirationMonth"),
            (302, "expirationYear"),
            (303, "securityCode"),
            (304, "brand"),
            (305, "number"),
        ],
        CipherType::Identity => &[
            (400, "title"),
            (416, "firstName"),
            (401, "middleName"),
            (417, "lastName"),
            (418, "fullName"),
            (413, "username"),
            (409, "company"),
            (412, "ssn"),
            (414, "passportNumber"),
            (415, "licenseNumber"),
            (410, "email"),
            (411, "phone"),
            (402, "address1"),
            (403, "address2"),
            (404, "address3"),
            (405, "cityTown"),
            (406, "stateProvince"),
            (407, "zipPostalCode"),
            (408, "country"),
        ],
        _ => &[],
    }
}

const MATCH_TYPES: [(Option<UriMatchType>, &str); 7] = [
    (None, "default"),
    (Some(UriMatchType::Domain), "baseDomain"),
    (Some(UriMatchType::Host), "host"),
    (Some(UriMatchType::StartsWith), "startsWith"),
    (Some(UriMatchType::RegularExpression), "regEx"),
    (Some(UriMatchType::Exact), "exact"),
    (Some(UriMatchType::Never), "never"),
];

fn data_of(v: &CipherView) -> Option<CipherViewType> {
    Some(match v.r#type {
        CipherType::Login => CipherViewType::Login(v.login.clone()?),
        CipherType::Card => CipherViewType::Card(v.card.clone()?),
        CipherType::Identity => CipherViewType::Identity(v.identity.clone()?),
        CipherType::SecureNote => CipherViewType::SecureNote(v.secure_note.clone()?),
        CipherType::SshKey => CipherViewType::SshKey(v.ssh_key.clone()?),
        CipherType::BankAccount => CipherViewType::BankAccount(v.bank_account.clone()?),
        CipherType::DriversLicense => CipherViewType::DriversLicense(v.drivers_license.clone()?),
        CipherType::Passport => CipherViewType::Passport(v.passport.clone()?),
    })
}

fn empty_data(item_type: CipherType) -> CipherViewType {
    match item_type {
        CipherType::Login => CipherViewType::Login(LoginView {
            username: None,
            password: None,
            password_revision_date: None,
            uris: Some(vec![empty_website()]),
            totp: None,
            autofill_on_page_load: None,
            http_authentication_enabled: None,
            fido2_credentials: None,
        }),
        CipherType::Card => CipherViewType::Card(CardView {
            cardholder_name: None,
            exp_month: None,
            exp_year: None,
            code: None,
            brand: None,
            number: None,
        }),
        CipherType::Identity => CipherViewType::Identity(IdentityView {
            title: None,
            first_name: None,
            middle_name: None,
            last_name: None,
            address1: None,
            address2: None,
            address3: None,
            city: None,
            state: None,
            postal_code: None,
            country: None,
            company: None,
            email: None,
            phone: None,
            ssn: None,
            username: None,
            passport_number: None,
            license_number: None,
        }),
        CipherType::SecureNote => CipherViewType::SecureNote(SecureNoteView {
            r#type: SecureNoteType::Generic,
        }),
        CipherType::SshKey => CipherViewType::SshKey(SshKeyView {
            private_key: String::new(),
            public_key: String::new(),
            fingerprint: String::new(),
        }),
        CipherType::BankAccount => CipherViewType::BankAccount(BankAccountView {
            bank_name: None,
            name_on_account: None,
            account_type: None,
            account_number: None,
            routing_number: None,
            branch_number: None,
            pin: None,
            swift_code: None,
            iban: None,
            bank_contact_phone: None,
        }),
        CipherType::DriversLicense => CipherViewType::DriversLicense(DriversLicenseView {
            first_name: None,
            middle_name: None,
            last_name: None,
            date_of_birth: None,
            license_number: None,
            issuing_country: None,
            issuing_state: None,
            issue_date: None,
            expiration_date: None,
            issuing_authority: None,
            license_class: None,
        }),
        CipherType::Passport => CipherViewType::Passport(PassportView {
            surname: None,
            given_name: None,
            date_of_birth: None,
            sex: None,
            birth_place: None,
            nationality: None,
            issuing_country: None,
            passport_number: None,
            passport_type: None,
            national_identification_number: None,
            issuing_authority: None,
            issue_date: None,
            expiration_date: None,
        }),
    }
}

fn empty_website() -> LoginUriView {
    LoginUriView {
        uri: Some(String::new()),
        r#match: None,
        uri_checksum: None,
    }
}

fn text_of(h: Slot<'_>) -> String {
    match h {
        Slot::Text(t) => t.clone().unwrap_or_default(),
        Slot::Date(f) => f
            .map(|f| f.format("%Y-%m-%d").to_string())
            .unwrap_or_default(),
    }
}

fn filled(t: &Option<String>) -> Option<&str> {
    t.as_deref().filter(|t| !t.is_empty())
}

fn model_id<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

fn long_date(f: DateTime<Utc>) -> String {
    f.with_timezone(&Local).format("%d/%m/%Y %H:%M").to_string()
}

// ---------------------------------------------------------------------------------------------
// Viewing

/// What is behind a value in the detail view, to copy it or open it.
pub fn value(v: &CipherView, key: &str) -> Option<String> {
    let mut parts = key.split('.');
    let what = parts.next()?;
    let n = parts.next().and_then(|n| n.parse::<usize>().ok());
    let login = v.login.as_ref();
    let r = match what {
        "d" => {
            let mut data = data_of(v)?;
            let d = groups(v.r#type).iter().flat_map(|g| g.fields).nth(n?)?;
            if d.label == "password" && !v.view_password {
                return None;
            }
            text_of((d.slot)(&mut data)?)
        }
        "uri" => login?.uris.as_ref()?.get(n?)?.uri.clone()?,
        "field" => {
            let c = v.fields.as_ref()?.get(n?)?;
            if c.r#type == FieldType::Hidden && !v.view_password {
                return None;
            }
            c.value.clone()?
        }
        "user" => match v.r#type {
            CipherType::Login => login?.username.clone()?,
            CipherType::Identity => v.identity.as_ref()?.username.clone()?,
            _ => return None,
        },
        "password" if v.view_password => login?.password.clone()?,
        "totp" => login?.totp.clone()?,
        "notes-text" => v.notes.clone()?,
        "private" => v.ssh_key.as_ref()?.private_key.clone(),
        "public-key" => v.ssh_key.as_ref()?.public_key.clone(),
        "fingerprint" => v.ssh_key.as_ref()?.fingerprint.clone(),
        _ => return None,
    };
    (!r.is_empty()).then_some(r)
}

/// What can be copied from an item without opening it: the key of each value and that of its name.
pub fn copy_choices(v: &CipherView) -> Vec<(String, &'static str)> {
    let mut all = Vec::new();
    if let Some(mut data) = data_of(v) {
        let fields = groups(v.r#type).iter().flat_map(|g| g.fields);
        for (n, d) in fields.enumerate() {
            let empty = (d.slot)(&mut data).is_none_or(|s| text_of(s).is_empty());
            if empty || d.kind == LIST || (d.label == "password" && !v.view_password) {
                continue;
            }
            all.push(match d.label {
                // The code is copied, not the key that generates it.
                "authenticatorKey" => ("totp".to_owned(), "verificationCodeTotp"),
                label => (format!("d.{n}"), label),
            });
        }
    }
    let others = [
        ("private", "sshPrivateKey"),
        ("public-key", "sshPublicKey"),
        ("fingerprint", "sshFingerprint"),
        ("notes-text", "notes"),
    ];
    let others = others
        .into_iter()
        .filter(|(key, _)| value(v, key).is_some());
    all.extend(others.map(|(key, label)| (key.to_owned(), label)));
    all
}

/// The key of the first website that the browser can open.
pub fn first_website(v: &CipherView) -> Option<String> {
    let mut uris = v.login.as_ref()?.uris.iter().flatten();
    let n = uris.position(|u| u.uri.as_deref().is_some_and(can_open))?;
    Some(format!("uri.{n}"))
}

/// A card is good until the end of its month.
pub fn card_expired(v: &CipherView, today: NaiveDate) -> bool {
    let Some(c) = &v.card else { return false };
    let number = |t: &Option<String>| filled(t)?.trim().parse::<i32>().ok();
    let Some(year) = number(&c.exp_year) else {
        return false;
    };
    let year = if year < 100 { year + 2000 } else { year };
    let month = number(&c.exp_month).filter(|m| (1..=12).contains(m));
    // Without a month, until the end of the year.
    (year, month.unwrap_or(12)) < (today.year(), today.month() as i32)
}

/// The detail view. Hidden values travel without their content until someone asks to see them.
pub fn detail(v: &CipherView, visible: &dyn Fn(&str) -> bool) -> Vec<Section> {
    let mut sections = Vec::new();
    let mut add = |title: &str, data: Vec<Detail>| {
        if !data.is_empty() {
            sections.push(Section {
                title: t(title).into(),
                data: model_id(data),
            });
        }
    };
    let datum = |key: String, label: String, value: &str, kind: i32| {
        let visible = visible(&key);
        Detail {
            value: if kind == CODE || (kind == SECRET && !visible) {
                SharedString::new()
            } else {
                value.into()
            },
            key: key.into(),
            label: label.into(),
            kind,
            visible,
            copyable: kind != YES_NO,
        }
    };

    if let Some(mut data) = data_of(v) {
        let mut n = 0;
        for g in groups(v.r#type) {
            let mut rows = Vec::new();
            for d in g.fields {
                let key = format!("d.{n}");
                n += 1;
                let Some(text) = (d.slot)(&mut data).map(text_of) else {
                    continue;
                };
                if text.is_empty() || (d.label == "password" && !v.view_password) {
                    continue;
                }
                if d.label == "authenticatorKey" {
                    let name = t("verificationCodeTotp");
                    rows.push(datum("totp".into(), name, "", CODE));
                    continue;
                }
                let show = d.options.iter().find(|o| o.0 == text);
                let show = show.map_or(text, |o| t(o.1));
                let kind = if d.kind == LIST { TEXT } else { d.kind };
                rows.push(datum(key, t(d.label), &show, kind));
            }
            add(g.title, rows);
        }
    }
    if let Some(k) = &v.ssh_key {
        let mut rows = vec![datum(
            "private".into(),
            t("sshPrivateKey"),
            &k.private_key,
            SECRET,
        )];
        rows.push(datum(
            "public-key".into(),
            t("sshPublicKey"),
            &k.public_key,
            TEXT,
        ));
        rows.push(datum(
            "fingerprint".into(),
            t("sshFingerprint"),
            &k.fingerprint,
            TEXT,
        ));
        rows.retain(|d| value(v, &d.key).is_some());
        add("typeSshKey", rows);
    }
    if let Some(l) = &v.login {
        let websites = l.uris.iter().flatten().enumerate();
        let rows = websites.filter_map(|(n, u)| {
            let uri = filled(&u.uri)?;
            let kind = if can_open(uri) { WEB } else { TEXT };
            Some(datum(format!("uri.{n}"), t("website"), uri, kind))
        });
        add("autofillOptions", rows.collect());
        let passkeys = l
            .fido2_credentials
            .iter()
            .flatten()
            .enumerate()
            .map(|(n, f)| {
                let text = format!("{} · {}", f.rp_id, long_date(f.creation_date));
                Detail {
                    copyable: false,
                    ..datum(format!("passkey.{n}"), t("typePasskey"), &text, TEXT)
                }
            });
        add("typePasskey", passkeys.collect());
    }
    if let Some(n) = filled(&v.notes) {
        add(
            "additionalOptions",
            vec![datum("notes-text".into(), t("notes"), n, LONG_TEXT)],
        );
    }
    let fields = v.fields.iter().flatten().enumerate();
    let fields = fields.filter(|c| v.view_password || c.1.r#type != FieldType::Hidden);
    let fields = fields.map(|(n, c)| {
        let key = format!("field.{n}");
        let name = c.name.clone().unwrap_or_default();
        let text = c.value.clone().unwrap_or_default();
        match c.r#type {
            FieldType::Text => datum(key, name, &text, TEXT),
            FieldType::Hidden => datum(key, name, &text, SECRET),
            FieldType::Boolean => {
                let yes = t(if text == "true" { "yes" } else { "no" });
                datum(key, name, &yes, YES_NO)
            }
            FieldType::Linked => {
                let id = c.linked_id.map(u32::from);
                let which = linkable(v.r#type).iter().find(|e| Some(e.0) == id);
                let which = which.map(|e| t(e.1)).unwrap_or_default();
                datum(
                    key,
                    name,
                    &format!("{} → {which}", t("cfTypeLinked")),
                    YES_NO,
                )
            }
        }
    });
    add("customFields", fields.collect());
    let mut history = vec![
        ("lastEdited", Some(v.revision_date)),
        ("dateCreated", Some(v.creation_date)),
    ];
    let change = v.login.as_ref().and_then(|l| l.password_revision_date);
    history.push(("datePasswordUpdated", change));
    let rows = history
        .into_iter()
        .filter_map(|(n, f)| Some(datum(format!("date.{n}"), t(n), &long_date(f?), YES_NO)));
    add("itemHistory", rows.collect());
    sections
}

/// Only web pages are opened: never programs or files, wherever the address comes from.
pub fn can_open(uri: &str) -> bool {
    web_address(uri).is_some()
}

/// The address ready for the browser. Without `http` in front, `https` is assumed.
pub fn web_address(uri: &str) -> Option<String> {
    let uri = uri.trim();
    let low = uri.to_ascii_lowercase();
    if uri
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '"')
    {
        return None;
    }
    if low.starts_with("https://") || low.starts_with("http://") {
        return Some(uri.to_owned());
    }
    // `mailto:`, `file:`, `androidapp:`... A port (`computer.lan:8080`) is not a scheme.
    let name = low.split(['/', '?', '#']).next()?;
    let (without_port, port) = name.split_once(':').unwrap_or((name, "0"));
    let is_port = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    let is_name = without_port.contains('.')
        && without_port
            .chars()
            .all(|c| c.is_alphanumeric() || c == '.' || c == '-');
    (is_port && is_name).then(|| format!("https://{uri}"))
}

// ---------------------------------------------------------------------------------------------
// Editing

/// A form field as it was left on screen.
pub struct Written {
    pub key: String,
    pub text: String,
    pub selected: i32,
    pub ticked: bool,
}

impl Draft {
    pub fn new(item_type: CipherType, folder: Option<FolderId>, favorite: bool) -> Self {
        Self {
            name: String::new(),
            notes: None,
            folder,
            favorite,
            reprompt: CipherRepromptType::None,
            fields: Vec::new(),
            data: empty_data(item_type),
            organization: None,
            collections: Vec::new(),
            new: true,
            hide_passwords: false,
        }
    }

    pub fn from_view(v: &CipherView) -> Self {
        Self {
            name: v.name.clone(),
            notes: v.notes.clone(),
            folder: v.folder_id,
            favorite: v.favorite,
            reprompt: v.reprompt,
            fields: v.fields.clone().unwrap_or_default(),
            data: data_of(v).unwrap_or_else(|| empty_data(v.r#type)),
            organization: v.organization_id,
            collections: v.collection_ids.clone(),
            new: false,
            hide_passwords: !v.view_password,
        }
    }

    /// A new item with the same contents as `v`, without its passkeys.
    pub fn copy_of(v: &CipherView) -> Self {
        let mut b = Self::from_view(v);
        b.new = true;
        b.name = format!("{} - {}", v.name, t("clone"));
        if let CipherViewType::Login(l) = &mut b.data {
            l.fido2_credentials = None;
            l.password_revision_date = None;
        }
        b
    }

    pub fn item_type(&self) -> CipherType {
        self.data.get_cipher_type()
    }

    /// What was written, on top of the original item. What was not touched stays as it was.
    pub fn on_top_of(&self, before: &CipherView) -> CipherView {
        let mut v = before.clone();
        v.name = self.name.clone();
        v.notes = self.notes.clone();
        v.folder_id = self.folder;
        v.favorite = self.favorite;
        v.reprompt = self.reprompt;
        if before.fields.is_some() || !self.fields.is_empty() {
            v.fields = Some(self.fields.clone());
        }
        // If its type's data was missing, it is only created when something was written in it.
        if data_of(before).is_none() && self.without_data() {
            return v;
        }
        match self.data.clone() {
            CipherViewType::Login(x) => v.login = Some(x),
            CipherViewType::Card(x) => v.card = Some(x),
            CipherViewType::Identity(x) => v.identity = Some(x),
            CipherViewType::SecureNote(x) => v.secure_note = Some(x),
            CipherViewType::SshKey(x) => v.ssh_key = Some(x),
            CipherViewType::BankAccount(x) => v.bank_account = Some(x),
            CipherViewType::DriversLicense(x) => v.drivers_license = Some(x),
            CipherViewType::Passport(x) => v.passport = Some(x),
        }
        v
    }

    fn without_data(&self) -> bool {
        let mut d = self.data.clone();
        let blanks = groups(self.item_type())
            .iter()
            .flat_map(|g| g.fields)
            .all(|c| (c.slot)(&mut d).map(text_of).unwrap_or_default().is_empty());
        let websites = match &self.data {
            CipherViewType::Login(l) => l.uris.iter().flatten().any(|u| filled(&u.uri).is_some()),
            _ => false,
        };
        blanks && !websites
    }

    pub fn request(&self) -> CipherCreateRequest {
        CipherCreateRequest {
            organization_id: self.organization,
            collection_ids: self.collections.clone(),
            folder_id: self.folder,
            name: self.name.clone(),
            notes: self.notes.clone(),
            favorite: self.favorite,
            reprompt: self.reprompt,
            r#type: self.data.clone(),
            fields: self.fields.clone(),
            archived_date: None,
        }
    }

    /// Before saving: drops the empty websites that were added and never filled in.
    pub fn clear(&mut self) {
        if let CipherViewType::Login(l) = &mut self.data
            && let Some(uris) = &mut l.uris
        {
            uris.retain(|u| u.uri_checksum.is_some() || filled(&u.uri).is_some());
            if uris.is_empty() {
                l.uris = None;
            }
        }
    }

    /// Moves what was written to the draft. If something is not valid, it says what.
    pub fn apply(&mut self, written: &[Written], choices: &Choices) -> Result<(), String> {
        for e in written {
            self.apply_one(e, choices)?;
        }
        Ok(())
    }

    fn apply_one(&mut self, e: &Written, choices: &Choices) -> Result<(), String> {
        let folders = &choices.folders;
        let parts: Vec<&str> = e.key.split('.').collect();
        let n = parts.get(1).and_then(|n| n.parse::<usize>().ok());
        let selected = usize::try_from(e.selected).unwrap_or(0);
        match (parts[0], n, parts.get(2).copied()) {
            ("name", ..) => self.name = e.text.clone(),
            ("notes-text", ..) => change(&mut self.notes, &e.text),
            ("favorite", ..) => self.favorite = e.ticked,
            ("reprompt", ..) => {
                if e.ticked != (self.reprompt != CipherRepromptType::None) {
                    self.reprompt = if e.ticked {
                        CipherRepromptType::Password
                    } else {
                        CipherRepromptType::None
                    };
                }
            }
            ("owner", ..) if self.new && selected != self.owner_position(choices) => {
                self.organization = choices.owners.get(selected).and_then(|d| d.0);
                self.collections = match self.chosen_collections(choices).as_slice() {
                    [single] => vec![single.0],
                    _ => Vec::new(),
                };
            }
            ("collection", ..) if self.new => {
                // Those of another organization, chosen before changing the owner, no longer count.
                let which = self.chosen_collections(choices).into_iter().map(|c| c.0);
                let which = which
                    .into_iter()
                    .find(|c| parts.get(1) == Some(&&*c.to_string()));
                if let Some(c) = which {
                    self.collections.retain(|x| *x != c);
                    if e.ticked {
                        self.collections.push(c);
                    }
                }
            }
            ("folder", ..) if selected != self.folder_position(folders) => {
                self.folder = selected
                    .checked_sub(1)
                    .and_then(|i| folders.get(i))
                    .map(|c| c.0);
            }
            ("d", Some(n), _) => {
                let d = groups(self.item_type())
                    .iter()
                    .flat_map(|g| g.fields)
                    .nth(n);
                let Some((d, slot)) = d.and_then(|d| Some((d, (d.slot)(&mut self.data)?))) else {
                    return Ok(());
                };
                match slot {
                    Slot::Text(h) if d.kind == LIST => {
                        let now = h.clone().unwrap_or_default();
                        let (values, position) = list_values(d.options, &now);
                        if selected != position {
                            let new = values.get(selected).cloned().unwrap_or_default();
                            change(h, &new);
                        }
                    }
                    Slot::Text(h) => change(h, &e.text),
                    Slot::Date(h) => {
                        let text = e.text.trim();
                        let new = if text.is_empty() {
                            None
                        } else {
                            Some(
                                read_date(text)
                                    .ok_or_else(|| format!("{}: {}", t(d.label), t("badDate")))?,
                            )
                        };
                        *h = new;
                    }
                }
            }
            ("uri", Some(n), what) => {
                let CipherViewType::Login(l) = &mut self.data else {
                    return Ok(());
                };
                let Some(u) = l.uris.as_mut().and_then(|u| u.get_mut(n)) else {
                    return Ok(());
                };
                if what == Some("m") {
                    if selected != match_position(u.r#match) {
                        u.r#match = MATCH_TYPES.get(selected).and_then(|c| c.0);
                    }
                } else {
                    change(&mut u.uri, &e.text);
                }
            }
            ("field", Some(n), what) => {
                let item_type = self.item_type();
                let Some(c) = self.fields.get_mut(n) else {
                    return Ok(());
                };
                match (what, c.r#type) {
                    (Some("n"), _) => change(&mut c.name, &e.text),
                    (_, FieldType::Boolean) => {
                        if e.ticked != (c.value.as_deref() == Some("true")) {
                            c.value = Some(e.ticked.to_string());
                        }
                    }
                    (_, FieldType::Linked) => {
                        if selected != link_position(item_type, c)
                            && let Some(which) = linkable(item_type).get(selected)
                        {
                            c.linked_id = serde_json::from_value(which.0.into()).ok();
                        }
                    }
                    _ => change(&mut c.value, &e.text),
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn folder_position(&self, folders: &[(FolderId, String)]) -> usize {
        folders
            .iter()
            .position(|c| Some(c.0) == self.folder)
            .map_or(0, |i| i + 1)
    }

    fn owner_position(&self, choices: &Choices) -> usize {
        let position = choices.owners.iter().position(|d| d.0 == self.organization);
        position.unwrap_or(0)
    }

    /// The collections of the chosen organization.
    fn chosen_collections(&self, choices: &Choices) -> Vec<(CollectionId, String)> {
        let all = choices.collections.iter();
        all.filter(|c| Some(c.0) == self.organization)
            .map(|c| (c.1, c.2.clone()))
            .collect()
    }

    /// The only section when the rest cannot be changed.
    pub fn own_data(&self, choices: &Choices, visible: &dyn Fn(&str) -> bool) -> FormSection {
        let all = self.sections(choices, visible);
        let mut first_section = all.into_iter().next().unwrap_or_default();
        let fields = first_section.fields.iter().filter(|c| c.key != "name");
        first_section.fields = model_id(fields.collect());
        first_section
    }

    pub fn add_website(&mut self) {
        if let CipherViewType::Login(l) = &mut self.data {
            l.uris.get_or_insert_default().push(empty_website());
        }
    }

    pub fn remove_website(&mut self, n: usize) {
        if let CipherViewType::Login(l) = &mut self.data
            && let Some(u) = &mut l.uris
            && n < u.len()
        {
            u.remove(n);
        }
    }

    /// `kind` is the position in [`types_of_field`].
    pub fn add_field(&mut self, kind: usize) {
        let r#type = match kind {
            1 => FieldType::Hidden,
            2 => FieldType::Boolean,
            3 => FieldType::Linked,
            _ => FieldType::Text,
        };
        let link = (r#type == FieldType::Linked)
            .then(|| linkable(self.item_type()).first())
            .flatten()
            .and_then(|e| serde_json::from_value(e.0.into()).ok());
        self.fields.push(FieldView {
            name: Some(String::new()),
            value: (r#type == FieldType::Boolean).then(|| "false".to_owned()),
            r#type,
            linked_id: link,
        });
    }

    pub fn remove_field(&mut self, n: usize) {
        if n < self.fields.len() {
            self.fields.remove(n);
        }
    }

    pub fn put_key(&mut self, k: SshKeyView) {
        if let CipherViewType::SshKey(x) = &mut self.data {
            *x = k;
        }
    }

    pub fn missing_ssh_key(&self) -> bool {
        matches!(&self.data, CipherViewType::SshKey(k) if k.private_key.is_empty())
    }

    /// The sections of the form.
    pub fn sections(&self, choices: &Choices, visible: &dyn Fn(&str) -> bool) -> Vec<FormSection> {
        let folders = &choices.folders;
        let base = |key: &str, label: String, kind: i32| FormField {
            key: key.into(),
            label: label.into(),
            value: SharedString::new(),
            kind,
            visible: visible(key),
            options: ModelRc::default(),
            selected: 0,
            ticked: false,
            generates: SharedString::new(),
            removable: false,
        };
        let text = |key: &str, label: String, kind: i32, value: &str| FormField {
            value: value.into(),
            ..base(key, label, kind)
        };
        let list = |key: &str, label: String, options: Vec<String>, selected: usize| FormField {
            options: model_id(options.into_iter().map(SharedString::from).collect()),
            selected: selected as i32,
            ..base(key, label, LIST)
        };
        let checkbox = |key: &str, label: String, ticked: bool| FormField {
            ticked,
            ..base(key, label, CHECKBOX)
        };
        let section = |title: &str, fields: Vec<FormField>, add: &str| FormSection {
            title: t(title).into(),
            fields: model_id(fields),
            add: add.into(),
        };

        let mut names = vec![t("noneFolder")];
        names.extend(folders.iter().map(|c| c.1.clone()));
        let position = self.folder_position(folders);
        let mut details = vec![
            text("name", t("name"), TEXT, &self.name),
            list("folder", t("folder"), names, position),
            checkbox("favorite", t("favorite"), self.favorite),
        ];
        // With a single possible owner, oneself, there is nothing to choose.
        if self.new && choices.owners.iter().any(|d| d.0.is_some()) {
            let names = choices.owners.iter().map(|d| d.1.clone()).collect();
            let position = self.owner_position(choices);
            details.push(list("owner", t("owner"), names, position));
            for (id, name) in self.chosen_collections(choices) {
                let ticked = self.collections.contains(&id);
                let name = format!("{}: {name}", t("sharedFolder"));
                details.push(checkbox(&format!("collection.{id}"), name, ticked));
            }
        }
        let mut all = vec![section("itemDetails", details, "")];

        let mut data = self.data.clone();
        let mut n = 0;
        for g in groups(self.item_type()) {
            let mut fields = Vec::new();
            for d in g.fields {
                let key = format!("d.{n}");
                n += 1;
                let Some(h) = (d.slot)(&mut data) else {
                    continue;
                };
                if self.hide_passwords && matches!(d.label, "password" | "authenticatorKey") {
                    continue;
                }
                let mut label = t(d.label);
                if matches!(h, Slot::Date(_)) {
                    label = format!("{label} ({})", t("dateFormat"));
                }
                let value = text_of(h);
                let mut c = if d.kind == LIST {
                    let (values, position) = list_values(d.options, &value);
                    let names = values.iter().map(|v| {
                        let known = d.options.iter().find(|o| o.0 == v);
                        match known {
                            Some(o) => t(o.1),
                            None if v.is_empty() => format!("-- {} --", t("select")),
                            None => v.clone(),
                        }
                    });
                    list(&key, label, names.collect(), position)
                } else {
                    text(&key, label, d.kind, &value)
                };
                c.generates = d.generates.into();
                fields.push(c);
            }
            all.push(section(g.title, fields, ""));
        }
        match &self.data {
            CipherViewType::SshKey(k) => {
                let mut fields = Vec::new();
                if !k.private_key.is_empty() {
                    fields.push(text("public-key", t("sshPublicKey"), FIXED, &k.public_key));
                    fields.push(text(
                        "fingerprint",
                        t("sshFingerprint"),
                        FIXED,
                        &k.fingerprint,
                    ));
                }
                all.push(section("typeSshKey", fields, "ssh"));
            }
            CipherViewType::Login(l) => {
                let mut fields = Vec::new();
                for (n, u) in l.uris.iter().flatten().enumerate() {
                    let value = u.uri.clone().unwrap_or_default();
                    let label = format!("{} {}", t("websiteUri"), n + 1);
                    let mut c = text(&format!("uri.{n}"), label, TEXT, &value);
                    c.removable = true;
                    fields.push(c);
                    let options = MATCH_TYPES.iter().map(|c| t(c.1)).collect();
                    let position = match_position(u.r#match);
                    let label = t("matchDetection");
                    fields.push(list(&format!("uri.{n}.m"), label, options, position));
                }
                all.push(section("autofillOptions", fields, "web"));
            }
            _ => {}
        }
        let notes = self.notes.clone().unwrap_or_default();
        all.push(section(
            "additionalOptions",
            vec![
                text("notes-text", t("notes"), LONG_TEXT, &notes),
                checkbox(
                    "reprompt",
                    t("passwordPrompt"),
                    self.reprompt != CipherRepromptType::None,
                ),
            ],
            "",
        ));
        let mut fields = Vec::new();
        for (n, f) in self.fields.iter().enumerate() {
            if self.hide_passwords && f.r#type == FieldType::Hidden {
                continue;
            }
            let name = f.name.clone().unwrap_or_default();
            let mut c = text(&format!("field.{n}.n"), t("fieldLabel"), TEXT, &name);
            c.removable = true;
            fields.push(c);
            let key = format!("field.{n}.v");
            let value = f.value.clone().unwrap_or_default();
            fields.push(match f.r#type {
                FieldType::Text => text(&key, t("cfTypeText"), TEXT, &value),
                FieldType::Hidden => text(&key, t("cfTypeHidden"), SECRET, &value),
                FieldType::Boolean => checkbox(&key, t("cfTypeCheckbox"), value == "true"),
                FieldType::Linked => {
                    let mut options: Vec<_> =
                        linkable(self.item_type()).iter().map(|e| t(e.1)).collect();
                    let position = link_position(self.item_type(), f);
                    if position == options.len() {
                        options.push(format!("-- {} --", t("select")));
                    }
                    list(&key, t("cfTypeLinked"), options, position)
                }
            });
        }
        all.push(section("customFields", fields, "field"));
        all
    }
}

/// Changes a text only if it differs. Empty is saved as absent.
fn change(slot: &mut Option<String>, new: &str) {
    if slot.as_deref().unwrap_or_default() != new {
        *slot = (!new.is_empty()).then(|| new.to_owned());
    }
}

/// The values of a list: none, the known ones, and whatever it already had even if unknown.
fn list_values(options: &[Choice], now: &str) -> (Vec<String>, usize) {
    let mut values = vec![String::new()];
    values.extend(options.iter().map(|o| o.0.to_owned()));
    if !values.iter().any(|v| v == now) {
        values.push(now.to_owned());
    }
    let position = values.iter().position(|v| v == now).unwrap_or(0);
    (values, position)
}

fn match_position(m: Option<UriMatchType>) -> usize {
    MATCH_TYPES.iter().position(|c| c.0 == m).unwrap_or(0)
}

/// One past the last if it links to something unknown.
fn link_position(item_type: CipherType, c: &FieldView) -> usize {
    let id = c.linked_id.map(u32::from);
    let all = linkable(item_type);
    all.iter()
        .position(|e| Some(e.0) == id)
        .unwrap_or(all.len())
}

fn read_date(text: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(text, "%Y-%m-%d")
        .or_else(|_| NaiveDate::parse_from_str(text, "%d/%m/%Y"))
        .ok()
        .filter(|f| (1..=9999).contains(&chrono::Datelike::year(f)))
}

/// Kinds of custom field. With nothing to link to, the linked field is not offered.
pub fn types_of_field(item_type: CipherType) -> Vec<String> {
    let mut v = vec![t("cfTypeText"), t("cfTypeHidden"), t("cfTypeCheckbox")];
    if !linkable(item_type).is_empty() {
        v.push(t("cfTypeLinked"));
    }
    v
}

/// The line below the name in the list.
pub fn subtitle(v: &CipherView) -> String {
    let join = |parts: &[&Option<String>]| {
        let parts: Vec<_> = parts.iter().filter_map(|p| filled(p)).collect();
        parts.join(" ")
    };
    match v.r#type {
        CipherType::Login => v.login.as_ref().and_then(|l| l.username.clone()),
        CipherType::Card => v.card.as_ref().map(|c| {
            let end: String = filled(&c.number)
                .map(|n| n.chars().filter(|c| !c.is_whitespace()).collect::<Vec<_>>())
                .filter(|n| n.len() > 4)
                .map(|n| format!("*{}", n[n.len() - 4..].iter().collect::<String>()))
                .unwrap_or_default();
            let parts = [c.brand.clone().unwrap_or_default(), end];
            parts
                .into_iter()
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        }),
        CipherType::Identity => v
            .identity
            .as_ref()
            .map(|i| join(&[&i.first_name, &i.last_name])),
        CipherType::SshKey => v.ssh_key.as_ref().map(|k| k.fingerprint.clone()),
        CipherType::BankAccount => v.bank_account.as_ref().and_then(|b| b.bank_name.clone()),
        CipherType::DriversLicense => v
            .drivers_license
            .as_ref()
            .map(|d| join(&[&d.first_name, &d.last_name])),
        CipherType::Passport => v
            .passport
            .as_ref()
            .map(|p| join(&[&p.given_name, &p.surname])),
        CipherType::SecureNote => None,
    }
    .unwrap_or_default()
}
