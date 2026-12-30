//! De una entrada a lo que se ve en pantalla, y de lo escrito en pantalla a la entrada.
//!
//! Regla: al guardar solo se toca lo que ha cambiado. Abrir una entrada y guardarla sin tocar nada
//! debe dejarla identica, tambien si trae valores que este programa no conoce.

use chrono::{DateTime, Local, NaiveDate, Utc};
use nucleo::{
    CollectionId, OrganizationId,
    boveda::{
        BankAccountView, CardView, CipherCreateRequest, CipherRepromptType, CipherType, CipherView,
        CipherViewType, DriversLicenseView, FieldType, FieldView, FolderId, IdentityView,
        LoginUriView, LoginView, PassportView, SecureNoteType, SecureNoteView, SshKeyView,
        UriMatchType,
    },
};
use slint::{Model, ModelRc, SharedString, VecModel};

use crate::{Campo, Dato, Seccion, SeccionForm, textos::t};

/// Clases de `Dato` y de `Campo`. Van tal cual a la interfaz.
pub const TEXTO: i32 = 0;
pub const OCULTO: i32 = 1;
pub const LARGO: i32 = 2;
pub const CODIGO: i32 = 3;
pub const WEB: i32 = 4;
pub const SI_NO: i32 = 5;
const LISTA: i32 = 3;
const MARCA: i32 = 4;
const FIJO: i32 = 5;

/// Orden de los tipos en los menus y en el filtro (el 0 es "todos").
pub const TIPOS: [(CipherType, &str, &str); 8] = [
    (CipherType::Login, "typeLogin", "llave"),
    (CipherType::Card, "typeCard", "tarjeta"),
    (CipherType::Identity, "typeIdentity", "persona"),
    (CipherType::SecureNote, "typeNote", "nota"),
    (CipherType::SshKey, "typeSshKey", "consola"),
    (CipherType::BankAccount, "typeBankAccount", "banco"),
    (CipherType::DriversLicense, "typeDriversLicense", "carnet"),
    (CipherType::Passport, "typePassport", "pasaporte"),
];

pub fn puesto_del_tipo(tipo: CipherType) -> usize {
    TIPOS.iter().position(|t| t.0 == tipo).unwrap_or(0)
}

/// Entre que se puede elegir al escribir una entrada.
#[derive(Default)]
pub struct Elegibles {
    pub carpetas: Vec<(FolderId, String)>,
    /// `None` es la propia cuenta.
    pub duenos: Vec<(Option<OrganizationId>, String)>,
    pub colecciones: Vec<(OrganizationId, CollectionId, String)>,
}

/// Lo que se puede cambiar de una entrada.
pub struct Borrador {
    pub nombre: String,
    pub notas: Option<String>,
    pub carpeta: Option<FolderId>,
    pub favorita: bool,
    pub reprompt: CipherRepromptType,
    pub campos: Vec<FieldView>,
    pub datos: CipherViewType,
    /// De quien sera. En una que ya existe no se cambia desde el formulario.
    pub organizacion: Option<OrganizationId>,
    pub colecciones: Vec<CollectionId>,
    nueva: bool,
    /// Las claves y los campos ocultos no se pueden ver ni cambiar.
    sin_claves: bool,
}

/// Un hueco de la entrada que se escribe en una linea de texto.
enum Hueco<'a> {
    Texto(&'a mut Option<String>),
    Fecha(&'a mut Option<NaiveDate>),
}

struct Definicion {
    etiqueta: &'static str,
    clase: i32,
    opciones: &'static [Opcion],
    genera: &'static str,
    hueco: fn(&mut CipherViewType) -> Option<Hueco<'_>>,
}

/// Valor que se guarda y texto que se ensena. Una clave que no existe se ensena tal cual.
type Opcion = (&'static str, &'static str);

struct Grupo {
    titulo: &'static str,
    campos: &'static [Definicion],
}

macro_rules! campo {
    (@hueco $tipo:ident $c:ident $clase:ident) => {
        |d| match d {
            CipherViewType::$tipo(x) => Some(Hueco::$clase(&mut x.$c)),
            _ => None,
        }
    };
    ($tipo:ident . $c:ident, $etiqueta:literal, fecha) => {
        Definicion { etiqueta: $etiqueta, clase: TEXTO, opciones: &[], genera: "", hueco: campo!(@hueco $tipo $c Fecha) }
    };
    ($tipo:ident . $c:ident, $etiqueta:literal, $clase:expr) => {
        campo!($tipo . $c, $etiqueta, $clase, &[], "")
    };
    ($tipo:ident . $c:ident, $etiqueta:literal, $clase:expr, $opciones:expr, $genera:literal) => {
        Definicion { etiqueta: $etiqueta, clase: $clase, opciones: $opciones, genera: $genera, hueco: campo!(@hueco $tipo $c Texto) }
    };
}

const MARCAS: &[Opcion] = &[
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
const MESES: &[Opcion] = &[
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
const CUENTAS: &[Opcion] = &[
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

const LOGIN: &[Grupo] = &[Grupo {
    titulo: "loginCredentials",
    campos: &[
        campo!(Login.username, "username", TEXTO, &[], "usuario"),
        campo!(Login.password, "password", OCULTO, &[], "clave"),
        campo!(Login.totp, "authenticatorKey", OCULTO),
    ],
}];
const TARJETA: &[Grupo] = &[Grupo {
    titulo: "cardDetails",
    campos: &[
        campo!(Card.cardholder_name, "cardholderName", TEXTO),
        campo!(Card.number, "number", OCULTO),
        campo!(Card.brand, "brand", LISTA, MARCAS, ""),
        campo!(Card.exp_month, "expirationMonth", LISTA, MESES, ""),
        campo!(Card.exp_year, "expirationYear", TEXTO),
        campo!(Card.code, "securityCode", OCULTO),
    ],
}];
const IDENTIDAD: &[Grupo] = &[
    Grupo {
        titulo: "personalDetails",
        campos: &[
            campo!(Identity.title, "title", TEXTO),
            campo!(Identity.first_name, "firstName", TEXTO),
            campo!(Identity.middle_name, "middleName", TEXTO),
            campo!(Identity.last_name, "lastName", TEXTO),
            campo!(Identity.username, "username", TEXTO, &[], "usuario"),
            campo!(Identity.company, "company", TEXTO),
        ],
    },
    Grupo {
        titulo: "identification",
        campos: &[
            campo!(Identity.ssn, "ssn", OCULTO),
            campo!(Identity.passport_number, "passportNumber", OCULTO),
            campo!(Identity.license_number, "licenseNumber", OCULTO),
        ],
    },
    Grupo {
        titulo: "contactInfo",
        campos: &[
            campo!(Identity.email, "email", TEXTO),
            campo!(Identity.phone, "phone", TEXTO),
        ],
    },
    Grupo {
        titulo: "address",
        campos: &[
            campo!(Identity.address1, "address1", TEXTO),
            campo!(Identity.address2, "address2", TEXTO),
            campo!(Identity.address3, "address3", TEXTO),
            campo!(Identity.city, "cityTown", TEXTO),
            campo!(Identity.state, "stateProvince", TEXTO),
            campo!(Identity.postal_code, "zipPostalCode", TEXTO),
            campo!(Identity.country, "country", TEXTO),
        ],
    },
];
const BANCO: &[Grupo] = &[Grupo {
    titulo: "typeBankAccount",
    campos: &[
        campo!(BankAccount.bank_name, "bankName", TEXTO),
        campo!(BankAccount.name_on_account, "nameOnAccount", TEXTO),
        campo!(
            BankAccount.account_type,
            "bankAccountType",
            LISTA,
            CUENTAS,
            ""
        ),
        campo!(BankAccount.account_number, "accountNumber", OCULTO),
        campo!(BankAccount.routing_number, "rutaBanco", TEXTO),
        campo!(BankAccount.branch_number, "branchNumber", TEXTO),
        campo!(BankAccount.pin, "pin", OCULTO),
        campo!(BankAccount.swift_code, "swiftCode", TEXTO),
        campo!(BankAccount.iban, "iban", OCULTO),
        campo!(BankAccount.bank_contact_phone, "bankContactPhone", TEXTO),
    ],
}];
const CARNET: &[Grupo] = &[Grupo {
    titulo: "typeDriversLicense",
    campos: &[
        campo!(DriversLicense.first_name, "firstName", TEXTO),
        campo!(DriversLicense.middle_name, "middleName", TEXTO),
        campo!(DriversLicense.last_name, "lastName", TEXTO),
        campo!(DriversLicense.license_number, "licenseNumber", OCULTO),
        campo!(DriversLicense.date_of_birth, "dateOfBirth", fecha),
        campo!(DriversLicense.issuing_country, "issuingCountry", TEXTO),
        campo!(DriversLicense.issuing_state, "issuingState", TEXTO),
        campo!(DriversLicense.issuing_authority, "issuingAuthority", TEXTO),
        campo!(DriversLicense.issue_date, "issueDate", fecha),
        campo!(DriversLicense.expiration_date, "expirationDate", fecha),
        campo!(DriversLicense.license_class, "licenseClass", TEXTO),
    ],
}];
const PASAPORTE: &[Grupo] = &[Grupo {
    titulo: "typePassport",
    campos: &[
        campo!(Passport.given_name, "nombrePila", TEXTO),
        campo!(Passport.surname, "lastName", TEXTO),
        campo!(Passport.date_of_birth, "dateOfBirth", fecha),
        campo!(Passport.sex, "sex", TEXTO),
        campo!(Passport.birth_place, "birthPlace", TEXTO),
        campo!(Passport.nationality, "nationality", TEXTO),
        campo!(Passport.passport_number, "passportNumber", OCULTO),
        campo!(Passport.passport_type, "passportType", TEXTO),
        campo!(
            Passport.national_identification_number,
            "nationalIdentificationNumber",
            OCULTO
        ),
        campo!(Passport.issuing_country, "issuingCountry", TEXTO),
        campo!(Passport.issuing_authority, "issuingAuthority", TEXTO),
        campo!(Passport.issue_date, "issueDate", fecha),
        campo!(Passport.expiration_date, "expirationDate", fecha),
    ],
}];

fn grupos(tipo: CipherType) -> &'static [Grupo] {
    match tipo {
        CipherType::Login => LOGIN,
        CipherType::Card => TARJETA,
        CipherType::Identity => IDENTIDAD,
        CipherType::BankAccount => BANCO,
        CipherType::DriversLicense => CARNET,
        CipherType::Passport => PASAPORTE,
        CipherType::SecureNote | CipherType::SshKey => &[],
    }
}

/// Campos propios de un tipo que otro campo puede enlazar, con el numero que usa Bitwarden.
fn enlazables(tipo: CipherType) -> &'static [(u32, &'static str)] {
    match tipo {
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

const COINCIDENCIAS: [(Option<UriMatchType>, &str); 7] = [
    (None, "default"),
    (Some(UriMatchType::Domain), "baseDomain"),
    (Some(UriMatchType::Host), "host"),
    (Some(UriMatchType::StartsWith), "startsWith"),
    (Some(UriMatchType::RegularExpression), "regEx"),
    (Some(UriMatchType::Exact), "exact"),
    (Some(UriMatchType::Never), "never"),
];

fn datos_de(v: &CipherView) -> Option<CipherViewType> {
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

fn datos_vacios(tipo: CipherType) -> CipherViewType {
    match tipo {
        CipherType::Login => CipherViewType::Login(LoginView {
            username: None,
            password: None,
            password_revision_date: None,
            uris: Some(vec![web_vacia()]),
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

fn web_vacia() -> LoginUriView {
    LoginUriView {
        uri: Some(String::new()),
        r#match: None,
        uri_checksum: None,
    }
}

fn texto_de(h: Hueco<'_>) -> String {
    match h {
        Hueco::Texto(t) => t.clone().unwrap_or_default(),
        Hueco::Fecha(f) => f
            .map(|f| f.format("%Y-%m-%d").to_string())
            .unwrap_or_default(),
    }
}

fn lleno(t: &Option<String>) -> Option<&str> {
    t.as_deref().filter(|t| !t.is_empty())
}

fn modelo<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

fn fecha_larga(f: DateTime<Utc>) -> String {
    f.with_timezone(&Local).format("%d/%m/%Y %H:%M").to_string()
}

// ---------------------------------------------------------------------------------------------
// Ver

/// Lo que hay detras de un dato del detalle, para copiarlo o abrirlo.
pub fn valor(v: &CipherView, clave: &str) -> Option<String> {
    let mut partes = clave.split('.');
    let que = partes.next()?;
    let n = partes.next().and_then(|n| n.parse::<usize>().ok());
    let login = v.login.as_ref();
    let r = match que {
        "d" => {
            let mut datos = datos_de(v)?;
            let d = grupos(v.r#type).iter().flat_map(|g| g.campos).nth(n?)?;
            if d.etiqueta == "password" && !v.view_password {
                return None;
            }
            texto_de((d.hueco)(&mut datos)?)
        }
        "uri" => login?.uris.as_ref()?.get(n?)?.uri.clone()?,
        "campo" => {
            let c = v.fields.as_ref()?.get(n?)?;
            if c.r#type == FieldType::Hidden && !v.view_password {
                return None;
            }
            c.value.clone()?
        }
        "usuario" => match v.r#type {
            CipherType::Login => login?.username.clone()?,
            CipherType::Identity => v.identity.as_ref()?.username.clone()?,
            _ => return None,
        },
        "clave" if v.view_password => login?.password.clone()?,
        "totp" => login?.totp.clone()?,
        "notas" => v.notes.clone()?,
        "privada" => v.ssh_key.as_ref()?.private_key.clone(),
        "publica" => v.ssh_key.as_ref()?.public_key.clone(),
        "huella" => v.ssh_key.as_ref()?.fingerprint.clone(),
        _ => return None,
    };
    (!r.is_empty()).then_some(r)
}

/// El detalle. Los datos ocultos van sin su valor hasta que se pide verlos.
pub fn detalle(v: &CipherView, visible: &dyn Fn(&str) -> bool) -> Vec<Seccion> {
    let mut secciones = Vec::new();
    let mut anadir = |titulo: &str, datos: Vec<Dato>| {
        if !datos.is_empty() {
            secciones.push(Seccion {
                titulo: t(titulo).into(),
                datos: modelo(datos),
            });
        }
    };
    let dato = |clave: String, etiqueta: String, valor: &str, clase: i32| {
        let visible = visible(&clave);
        Dato {
            valor: if clase == CODIGO || (clase == OCULTO && !visible) {
                SharedString::new()
            } else {
                valor.into()
            },
            clave: clave.into(),
            etiqueta: etiqueta.into(),
            clase,
            visible,
            copiable: clase != SI_NO,
        }
    };

    if let Some(mut datos) = datos_de(v) {
        let mut n = 0;
        for g in grupos(v.r#type) {
            let mut filas = Vec::new();
            for d in g.campos {
                let clave = format!("d.{n}");
                n += 1;
                let Some(texto) = (d.hueco)(&mut datos).map(texto_de) else {
                    continue;
                };
                if texto.is_empty() || (d.etiqueta == "password" && !v.view_password) {
                    continue;
                }
                if d.etiqueta == "authenticatorKey" {
                    let nombre = t("verificationCodeTotp");
                    filas.push(dato("totp".into(), nombre, "", CODIGO));
                    continue;
                }
                let ensenar = d.opciones.iter().find(|o| o.0 == texto);
                let ensenar = ensenar.map_or(texto, |o| t(o.1));
                let clase = if d.clase == LISTA { TEXTO } else { d.clase };
                filas.push(dato(clave, t(d.etiqueta), &ensenar, clase));
            }
            anadir(g.titulo, filas);
        }
    }
    if let Some(k) = &v.ssh_key {
        let mut filas = vec![dato(
            "privada".into(),
            t("sshPrivateKey"),
            &k.private_key,
            OCULTO,
        )];
        filas.push(dato(
            "publica".into(),
            t("sshPublicKey"),
            &k.public_key,
            TEXTO,
        ));
        filas.push(dato(
            "huella".into(),
            t("sshFingerprint"),
            &k.fingerprint,
            TEXTO,
        ));
        filas.retain(|d| valor(v, &d.clave).is_some());
        anadir("typeSshKey", filas);
    }
    if let Some(l) = &v.login {
        let webs = l.uris.iter().flatten().enumerate();
        let filas = webs.filter_map(|(n, u)| {
            let uri = lleno(&u.uri)?;
            let clase = if se_puede_abrir(uri) { WEB } else { TEXTO };
            Some(dato(format!("uri.{n}"), t("website"), uri, clase))
        });
        anadir("autofillOptions", filas.collect());
        let llaves = l
            .fido2_credentials
            .iter()
            .flatten()
            .enumerate()
            .map(|(n, f)| {
                let texto = format!("{} · {}", f.rp_id, fecha_larga(f.creation_date));
                Dato {
                    copiable: false,
                    ..dato(format!("passkey.{n}"), t("typePasskey"), &texto, TEXTO)
                }
            });
        anadir("typePasskey", llaves.collect());
    }
    if let Some(n) = lleno(&v.notes) {
        anadir(
            "additionalOptions",
            vec![dato("notas".into(), t("notes"), n, LARGO)],
        );
    }
    let campos = v.fields.iter().flatten().enumerate();
    let campos = campos.filter(|c| v.view_password || c.1.r#type != FieldType::Hidden);
    let campos = campos.map(|(n, c)| {
        let clave = format!("campo.{n}");
        let nombre = c.name.clone().unwrap_or_default();
        let texto = c.value.clone().unwrap_or_default();
        match c.r#type {
            FieldType::Text => dato(clave, nombre, &texto, TEXTO),
            FieldType::Hidden => dato(clave, nombre, &texto, OCULTO),
            FieldType::Boolean => {
                let si = t(if texto == "true" { "yes" } else { "no" });
                dato(clave, nombre, &si, SI_NO)
            }
            FieldType::Linked => {
                let id = c.linked_id.map(u32::from);
                let cual = enlazables(v.r#type).iter().find(|e| Some(e.0) == id);
                let cual = cual.map(|e| t(e.1)).unwrap_or_default();
                dato(
                    clave,
                    nombre,
                    &format!("{} → {cual}", t("cfTypeLinked")),
                    SI_NO,
                )
            }
        }
    });
    anadir("customFields", campos.collect());
    let mut historial = vec![
        ("lastEdited", Some(v.revision_date)),
        ("dateCreated", Some(v.creation_date)),
    ];
    let cambio = v.login.as_ref().and_then(|l| l.password_revision_date);
    historial.push(("datePasswordUpdated", cambio));
    let filas = historial
        .into_iter()
        .filter_map(|(n, f)| Some(dato(format!("fecha.{n}"), t(n), &fecha_larga(f?), SI_NO)));
    anadir("itemHistory", filas.collect());
    secciones
}

/// Solo se abren paginas: nunca programas ni archivos, venga de donde venga la direccion.
pub fn se_puede_abrir(uri: &str) -> bool {
    direccion_web(uri).is_some()
}

/// La direccion lista para el navegador. Sin `http` delante se entiende `https`.
pub fn direccion_web(uri: &str) -> Option<String> {
    let uri = uri.trim();
    let bajo = uri.to_ascii_lowercase();
    if uri
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '"')
    {
        return None;
    }
    if bajo.starts_with("https://") || bajo.starts_with("http://") {
        return Some(uri.to_owned());
    }
    // `mailto:`, `file:`, `androidapp:`... Un puerto (`equipo.lan:8080`) no es un esquema.
    let nombre = bajo.split(['/', '?', '#']).next()?;
    let (sin_puerto, puerto) = nombre.split_once(':').unwrap_or((nombre, "0"));
    let es_puerto = !puerto.is_empty() && puerto.bytes().all(|b| b.is_ascii_digit());
    let es_nombre = sin_puerto.contains('.')
        && sin_puerto
            .chars()
            .all(|c| c.is_alphanumeric() || c == '.' || c == '-');
    (es_puerto && es_nombre).then(|| format!("https://{uri}"))
}

// ---------------------------------------------------------------------------------------------
// Editar

/// Un campo del formulario tal como ha quedado en pantalla.
pub struct Escrito {
    pub clave: String,
    pub texto: String,
    pub elegida: i32,
    pub marcado: bool,
}

impl Borrador {
    pub fn nuevo(tipo: CipherType, carpeta: Option<FolderId>, favorita: bool) -> Self {
        Self {
            nombre: String::new(),
            notas: None,
            carpeta,
            favorita,
            reprompt: CipherRepromptType::None,
            campos: Vec::new(),
            datos: datos_vacios(tipo),
            organizacion: None,
            colecciones: Vec::new(),
            nueva: true,
            sin_claves: false,
        }
    }

    pub fn de(v: &CipherView) -> Self {
        Self {
            nombre: v.name.clone(),
            notas: v.notes.clone(),
            carpeta: v.folder_id,
            favorita: v.favorite,
            reprompt: v.reprompt,
            campos: v.fields.clone().unwrap_or_default(),
            datos: datos_de(v).unwrap_or_else(|| datos_vacios(v.r#type)),
            organizacion: v.organization_id,
            colecciones: v.collection_ids.clone(),
            nueva: false,
            sin_claves: !v.view_password,
        }
    }

    /// Una entrada nueva con lo mismo que `v`, sin sus claves de acceso.
    pub fn copia_de(v: &CipherView) -> Self {
        let mut b = Self::de(v);
        b.nueva = true;
        b.nombre = format!("{} - {}", v.name, t("clone"));
        if let CipherViewType::Login(l) = &mut b.datos {
            l.fido2_credentials = None;
            l.password_revision_date = None;
        }
        b
    }

    pub fn tipo(&self) -> CipherType {
        self.datos.get_cipher_type()
    }

    /// Lo escrito, sobre la entrada de partida. Lo que no se ha tocado queda como estaba.
    pub fn sobre(&self, antes: &CipherView) -> CipherView {
        let mut v = antes.clone();
        v.name = self.nombre.clone();
        v.notes = self.notas.clone();
        v.folder_id = self.carpeta;
        v.favorite = self.favorita;
        v.reprompt = self.reprompt;
        if antes.fields.is_some() || !self.campos.is_empty() {
            v.fields = Some(self.campos.clone());
        }
        // Si faltaban los datos de su tipo, solo se crean si se ha escrito algo en ellos.
        if datos_de(antes).is_none() && self.sin_datos() {
            return v;
        }
        match self.datos.clone() {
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

    fn sin_datos(&self) -> bool {
        let mut d = self.datos.clone();
        let vacios = grupos(self.tipo()).iter().flat_map(|g| g.campos).all(|c| {
            (c.hueco)(&mut d)
                .map(texto_de)
                .unwrap_or_default()
                .is_empty()
        });
        let webs = match &self.datos {
            CipherViewType::Login(l) => l.uris.iter().flatten().any(|u| lleno(&u.uri).is_some()),
            _ => false,
        };
        vacios && !webs
    }

    pub fn peticion(&self) -> CipherCreateRequest {
        CipherCreateRequest {
            organization_id: self.organizacion,
            collection_ids: self.colecciones.clone(),
            folder_id: self.carpeta,
            name: self.nombre.clone(),
            notes: self.notas.clone(),
            favorite: self.favorita,
            reprompt: self.reprompt,
            r#type: self.datos.clone(),
            fields: self.campos.clone(),
            archived_date: None,
        }
    }

    /// Antes de guardar: fuera las webs vacias que se anadieron y no se rellenaron.
    pub fn limpiar(&mut self) {
        if let CipherViewType::Login(l) = &mut self.datos
            && let Some(uris) = &mut l.uris
        {
            uris.retain(|u| u.uri_checksum.is_some() || lleno(&u.uri).is_some());
            if uris.is_empty() {
                l.uris = None;
            }
        }
    }

    /// Pasa lo escrito al borrador. Si algo no vale, dice que.
    pub fn aplicar(&mut self, escritos: &[Escrito], sitio: &Elegibles) -> Result<(), String> {
        for e in escritos {
            self.aplicar_uno(e, sitio)?;
        }
        Ok(())
    }

    fn aplicar_uno(&mut self, e: &Escrito, sitio: &Elegibles) -> Result<(), String> {
        let carpetas = &sitio.carpetas;
        let partes: Vec<&str> = e.clave.split('.').collect();
        let n = partes.get(1).and_then(|n| n.parse::<usize>().ok());
        let elegida = usize::try_from(e.elegida).unwrap_or(0);
        match (partes[0], n, partes.get(2).copied()) {
            ("nombre", ..) => self.nombre = e.texto.clone(),
            ("notas", ..) => cambiar(&mut self.notas, &e.texto),
            ("favorita", ..) => self.favorita = e.marcado,
            ("reprompt", ..) => {
                if e.marcado != (self.reprompt != CipherRepromptType::None) {
                    self.reprompt = if e.marcado {
                        CipherRepromptType::Password
                    } else {
                        CipherRepromptType::None
                    };
                }
            }
            ("dueno", ..) if self.nueva && elegida != self.puesto_dueno(sitio) => {
                self.organizacion = sitio.duenos.get(elegida).and_then(|d| d.0);
                self.colecciones = match self.suyas(sitio).as_slice() {
                    [unica] => vec![unica.0],
                    _ => Vec::new(),
                };
            }
            ("coleccion", ..) if self.nueva => {
                // Las de otra organizacion, elegidas antes de cambiar de dueno, ya no cuentan.
                let cual = self.suyas(sitio).into_iter().map(|c| c.0);
                let cual = cual
                    .into_iter()
                    .find(|c| partes.get(1) == Some(&&*c.to_string()));
                if let Some(c) = cual {
                    self.colecciones.retain(|x| *x != c);
                    if e.marcado {
                        self.colecciones.push(c);
                    }
                }
            }
            ("carpeta", ..) if elegida != self.puesto_carpeta(carpetas) => {
                self.carpeta = elegida
                    .checked_sub(1)
                    .and_then(|i| carpetas.get(i))
                    .map(|c| c.0);
            }
            ("d", Some(n), _) => {
                let d = grupos(self.tipo()).iter().flat_map(|g| g.campos).nth(n);
                let Some((d, hueco)) = d.and_then(|d| Some((d, (d.hueco)(&mut self.datos)?)))
                else {
                    return Ok(());
                };
                match hueco {
                    Hueco::Texto(h) if d.clase == LISTA => {
                        let ahora = h.clone().unwrap_or_default();
                        let (valores, puesto) = valores_lista(d.opciones, &ahora);
                        if elegida != puesto {
                            let nuevo = valores.get(elegida).cloned().unwrap_or_default();
                            cambiar(h, &nuevo);
                        }
                    }
                    Hueco::Texto(h) => cambiar(h, &e.texto),
                    Hueco::Fecha(h) => {
                        let texto = e.texto.trim();
                        let nueva =
                            if texto.is_empty() {
                                None
                            } else {
                                Some(leer_fecha(texto).ok_or_else(|| {
                                    format!("{}: {}", t(d.etiqueta), t("fechaMal"))
                                })?)
                            };
                        *h = nueva;
                    }
                }
            }
            ("uri", Some(n), que) => {
                let CipherViewType::Login(l) = &mut self.datos else {
                    return Ok(());
                };
                let Some(u) = l.uris.as_mut().and_then(|u| u.get_mut(n)) else {
                    return Ok(());
                };
                if que == Some("m") {
                    if elegida != puesto_coincidencia(u.r#match) {
                        u.r#match = COINCIDENCIAS.get(elegida).and_then(|c| c.0);
                    }
                } else {
                    cambiar(&mut u.uri, &e.texto);
                }
            }
            ("campo", Some(n), que) => {
                let tipo = self.tipo();
                let Some(c) = self.campos.get_mut(n) else {
                    return Ok(());
                };
                match (que, c.r#type) {
                    (Some("n"), _) => cambiar(&mut c.name, &e.texto),
                    (_, FieldType::Boolean) => {
                        if e.marcado != (c.value.as_deref() == Some("true")) {
                            c.value = Some(e.marcado.to_string());
                        }
                    }
                    (_, FieldType::Linked) => {
                        if elegida != puesto_enlace(tipo, c)
                            && let Some(cual) = enlazables(tipo).get(elegida)
                        {
                            c.linked_id = serde_json::from_value(cual.0.into()).ok();
                        }
                    }
                    _ => cambiar(&mut c.value, &e.texto),
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn puesto_carpeta(&self, carpetas: &[(FolderId, String)]) -> usize {
        carpetas
            .iter()
            .position(|c| Some(c.0) == self.carpeta)
            .map_or(0, |i| i + 1)
    }

    fn puesto_dueno(&self, sitio: &Elegibles) -> usize {
        let puesto = sitio.duenos.iter().position(|d| d.0 == self.organizacion);
        puesto.unwrap_or(0)
    }

    /// Las carpetas compartidas de la organizacion elegida.
    fn suyas(&self, sitio: &Elegibles) -> Vec<(CollectionId, String)> {
        let todas = sitio.colecciones.iter();
        todas
            .filter(|c| Some(c.0) == self.organizacion)
            .map(|c| (c.1, c.2.clone()))
            .collect()
    }

    /// La unica seccion cuando no se puede modificar lo demas.
    pub fn lo_propio(&self, sitio: &Elegibles, visible: &dyn Fn(&str) -> bool) -> SeccionForm {
        let todas = self.secciones(sitio, visible);
        let mut primera = todas.into_iter().next().unwrap_or_default();
        let campos = primera.campos.iter().filter(|c| c.clave != "nombre");
        primera.campos = modelo(campos.collect());
        primera
    }

    pub fn anadir_web(&mut self) {
        if let CipherViewType::Login(l) = &mut self.datos {
            l.uris.get_or_insert_default().push(web_vacia());
        }
    }

    pub fn quitar_web(&mut self, n: usize) {
        if let CipherViewType::Login(l) = &mut self.datos
            && let Some(u) = &mut l.uris
            && n < u.len()
        {
            u.remove(n);
        }
    }

    /// `clase` es el puesto en [`tipos_de_campo`].
    pub fn anadir_campo(&mut self, clase: usize) {
        let r#type = match clase {
            1 => FieldType::Hidden,
            2 => FieldType::Boolean,
            3 => FieldType::Linked,
            _ => FieldType::Text,
        };
        let enlace = (r#type == FieldType::Linked)
            .then(|| enlazables(self.tipo()).first())
            .flatten()
            .and_then(|e| serde_json::from_value(e.0.into()).ok());
        self.campos.push(FieldView {
            name: Some(String::new()),
            value: (r#type == FieldType::Boolean).then(|| "false".to_owned()),
            r#type,
            linked_id: enlace,
        });
    }

    pub fn quitar_campo(&mut self, n: usize) {
        if n < self.campos.len() {
            self.campos.remove(n);
        }
    }

    pub fn poner_llave(&mut self, k: SshKeyView) {
        if let CipherViewType::SshKey(x) = &mut self.datos {
            *x = k;
        }
    }

    pub fn sin_llave(&self) -> bool {
        matches!(&self.datos, CipherViewType::SshKey(k) if k.private_key.is_empty())
    }

    /// Las secciones del formulario.
    pub fn secciones(&self, sitio: &Elegibles, visible: &dyn Fn(&str) -> bool) -> Vec<SeccionForm> {
        let carpetas = &sitio.carpetas;
        let base = |clave: &str, etiqueta: String, clase: i32| Campo {
            clave: clave.into(),
            etiqueta: etiqueta.into(),
            valor: SharedString::new(),
            clase,
            visible: visible(clave),
            opciones: ModelRc::default(),
            elegida: 0,
            marcado: false,
            genera: SharedString::new(),
            quitable: false,
        };
        let texto = |clave: &str, etiqueta: String, clase: i32, valor: &str| Campo {
            valor: valor.into(),
            ..base(clave, etiqueta, clase)
        };
        let lista = |clave: &str, etiqueta: String, opciones: Vec<String>, elegida: usize| Campo {
            opciones: modelo(opciones.into_iter().map(SharedString::from).collect()),
            elegida: elegida as i32,
            ..base(clave, etiqueta, LISTA)
        };
        let marca = |clave: &str, etiqueta: String, marcado: bool| Campo {
            marcado,
            ..base(clave, etiqueta, MARCA)
        };
        let seccion = |titulo: &str, campos: Vec<Campo>, anadir: &str| SeccionForm {
            titulo: t(titulo).into(),
            campos: modelo(campos),
            anadir: anadir.into(),
        };

        let mut nombres = vec![t("noneFolder")];
        nombres.extend(carpetas.iter().map(|c| c.1.clone()));
        let puesto = self.puesto_carpeta(carpetas);
        let mut detalles = vec![
            texto("nombre", t("name"), TEXTO, &self.nombre),
            lista("carpeta", t("folder"), nombres, puesto),
            marca("favorita", t("favorite"), self.favorita),
        ];
        // Con un solo dueno posible, que es uno mismo, no hay nada que elegir.
        if self.nueva && sitio.duenos.iter().any(|d| d.0.is_some()) {
            let nombres = sitio.duenos.iter().map(|d| d.1.clone()).collect();
            let puesto = self.puesto_dueno(sitio);
            detalles.push(lista("dueno", t("owner"), nombres, puesto));
            for (id, nombre) in self.suyas(sitio) {
                let puesta = self.colecciones.contains(&id);
                let nombre = format!("{}: {nombre}", t("sharedFolder"));
                detalles.push(marca(&format!("coleccion.{id}"), nombre, puesta));
            }
        }
        let mut todas = vec![seccion("itemDetails", detalles, "")];

        let mut datos = self.datos.clone();
        let mut n = 0;
        for g in grupos(self.tipo()) {
            let mut campos = Vec::new();
            for d in g.campos {
                let clave = format!("d.{n}");
                n += 1;
                let Some(h) = (d.hueco)(&mut datos) else {
                    continue;
                };
                if self.sin_claves && matches!(d.etiqueta, "password" | "authenticatorKey") {
                    continue;
                }
                let mut etiqueta = t(d.etiqueta);
                if matches!(h, Hueco::Fecha(_)) {
                    etiqueta = format!("{etiqueta} ({})", t("formatoFecha"));
                }
                let valor = texto_de(h);
                let mut c = if d.clase == LISTA {
                    let (valores, puesto) = valores_lista(d.opciones, &valor);
                    let nombres = valores.iter().map(|v| {
                        let conocido = d.opciones.iter().find(|o| o.0 == v);
                        match conocido {
                            Some(o) => t(o.1),
                            None if v.is_empty() => format!("-- {} --", t("select")),
                            None => v.clone(),
                        }
                    });
                    lista(&clave, etiqueta, nombres.collect(), puesto)
                } else {
                    texto(&clave, etiqueta, d.clase, &valor)
                };
                c.genera = d.genera.into();
                campos.push(c);
            }
            todas.push(seccion(g.titulo, campos, ""));
        }
        match &self.datos {
            CipherViewType::SshKey(k) => {
                let mut campos = Vec::new();
                if !k.private_key.is_empty() {
                    campos.push(texto("publica", t("sshPublicKey"), FIJO, &k.public_key));
                    campos.push(texto("huella", t("sshFingerprint"), FIJO, &k.fingerprint));
                }
                todas.push(seccion("typeSshKey", campos, "ssh"));
            }
            CipherViewType::Login(l) => {
                let mut campos = Vec::new();
                for (n, u) in l.uris.iter().flatten().enumerate() {
                    let valor = u.uri.clone().unwrap_or_default();
                    let etiqueta = format!("{} {}", t("websiteUri"), n + 1);
                    let mut c = texto(&format!("uri.{n}"), etiqueta, TEXTO, &valor);
                    c.quitable = true;
                    campos.push(c);
                    let opciones = COINCIDENCIAS.iter().map(|c| t(c.1)).collect();
                    let puesto = puesto_coincidencia(u.r#match);
                    let etiqueta = t("matchDetection");
                    campos.push(lista(&format!("uri.{n}.m"), etiqueta, opciones, puesto));
                }
                todas.push(seccion("autofillOptions", campos, "web"));
            }
            _ => {}
        }
        let notas = self.notas.clone().unwrap_or_default();
        todas.push(seccion(
            "additionalOptions",
            vec![
                texto("notas", t("notes"), LARGO, &notas),
                marca(
                    "reprompt",
                    t("passwordPrompt"),
                    self.reprompt != CipherRepromptType::None,
                ),
            ],
            "",
        ));
        let mut campos = Vec::new();
        for (n, f) in self.campos.iter().enumerate() {
            if self.sin_claves && f.r#type == FieldType::Hidden {
                continue;
            }
            let nombre = f.name.clone().unwrap_or_default();
            let mut c = texto(&format!("campo.{n}.n"), t("fieldLabel"), TEXTO, &nombre);
            c.quitable = true;
            campos.push(c);
            let clave = format!("campo.{n}.v");
            let valor = f.value.clone().unwrap_or_default();
            campos.push(match f.r#type {
                FieldType::Text => texto(&clave, t("cfTypeText"), TEXTO, &valor),
                FieldType::Hidden => texto(&clave, t("cfTypeHidden"), OCULTO, &valor),
                FieldType::Boolean => marca(&clave, t("cfTypeCheckbox"), valor == "true"),
                FieldType::Linked => {
                    let mut opciones: Vec<_> =
                        enlazables(self.tipo()).iter().map(|e| t(e.1)).collect();
                    let puesto = puesto_enlace(self.tipo(), f);
                    if puesto == opciones.len() {
                        opciones.push(format!("-- {} --", t("select")));
                    }
                    lista(&clave, t("cfTypeLinked"), opciones, puesto)
                }
            });
        }
        todas.push(seccion("customFields", campos, "campo"));
        todas
    }
}

/// Cambia un texto solo si es distinto. Vacio se guarda como ausente.
fn cambiar(hueco: &mut Option<String>, nuevo: &str) {
    if hueco.as_deref().unwrap_or_default() != nuevo {
        *hueco = (!nuevo.is_empty()).then(|| nuevo.to_owned());
    }
}

/// Los valores de una lista: ninguno, los conocidos y el que ya tuviera aunque no se conozca.
fn valores_lista(opciones: &[Opcion], ahora: &str) -> (Vec<String>, usize) {
    let mut valores = vec![String::new()];
    valores.extend(opciones.iter().map(|o| o.0.to_owned()));
    if !valores.iter().any(|v| v == ahora) {
        valores.push(ahora.to_owned());
    }
    let puesto = valores.iter().position(|v| v == ahora).unwrap_or(0);
    (valores, puesto)
}

fn puesto_coincidencia(m: Option<UriMatchType>) -> usize {
    COINCIDENCIAS.iter().position(|c| c.0 == m).unwrap_or(0)
}

/// Uno mas que el ultimo si enlaza con algo que no se conoce.
fn puesto_enlace(tipo: CipherType, c: &FieldView) -> usize {
    let id = c.linked_id.map(u32::from);
    let todos = enlazables(tipo);
    todos
        .iter()
        .position(|e| Some(e.0) == id)
        .unwrap_or(todos.len())
}

fn leer_fecha(texto: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(texto, "%Y-%m-%d")
        .or_else(|_| NaiveDate::parse_from_str(texto, "%d/%m/%Y"))
        .ok()
        .filter(|f| (1..=9999).contains(&chrono::Datelike::year(f)))
}

/// Clases de campo personalizado. Sin nada que enlazar no se ofrece el campo enlazado.
pub fn tipos_de_campo(tipo: CipherType) -> Vec<String> {
    let mut v = vec![t("cfTypeText"), t("cfTypeHidden"), t("cfTypeCheckbox")];
    if !enlazables(tipo).is_empty() {
        v.push(t("cfTypeLinked"));
    }
    v
}

/// La linea de debajo del nombre en la lista.
pub fn subtitulo(v: &CipherView) -> String {
    let juntar = |partes: &[&Option<String>]| {
        let partes: Vec<_> = partes.iter().filter_map(|p| lleno(p)).collect();
        partes.join(" ")
    };
    match v.r#type {
        CipherType::Login => v.login.as_ref().and_then(|l| l.username.clone()),
        CipherType::Card => v.card.as_ref().map(|c| {
            let fin: String = lleno(&c.number)
                .map(|n| n.chars().filter(|c| !c.is_whitespace()).collect::<Vec<_>>())
                .filter(|n| n.len() > 4)
                .map(|n| format!("*{}", n[n.len() - 4..].iter().collect::<String>()))
                .unwrap_or_default();
            let partes = [c.brand.clone().unwrap_or_default(), fin];
            partes
                .into_iter()
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        }),
        CipherType::Identity => v
            .identity
            .as_ref()
            .map(|i| juntar(&[&i.first_name, &i.last_name])),
        CipherType::SshKey => v.ssh_key.as_ref().map(|k| k.fingerprint.clone()),
        CipherType::BankAccount => v.bank_account.as_ref().and_then(|b| b.bank_name.clone()),
        CipherType::DriversLicense => v
            .drivers_license
            .as_ref()
            .map(|d| juntar(&[&d.first_name, &d.last_name])),
        CipherType::Passport => v
            .passport
            .as_ref()
            .map(|p| juntar(&[&p.given_name, &p.surname])),
        CipherType::SecureNote => None,
    }
    .unwrap_or_default()
}
