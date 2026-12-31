//! Leer un archivo y meter sus entradas en la boveda.
//!
//! El archivo puede venir de cualquier sitio, asi que no se da nada por bueno. Lo que no se puede
//! leer se dice, entrada por entrada, antes de importar.

use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU32,
};

use bitwarden_api_api::models::{ImportCiphersRequestModel, Int32Int32KeyValuePair};
use bitwarden_api_base::AuthRequired;
use bitwarden_core::key_management::SymmetricKeySlotId;
use bitwarden_crypto::{Decryptable, EncString, Kdf, KeyDecryptable, PinKey};
use bitwarden_importers::{ImportError, ImportOptions};
use bitwarden_pm::PasswordManagerClient;
use bitwarden_vault::{Cipher, CipherId, CipherType, CipherView, Folder, FolderId, FolderView};
use chrono::Utc;
use serde_json::Value;
use zeroize::Zeroizing;

use super::{Motivo, Omitida, ficha, programas};
use crate::{
    Fallo, Resultado,
    fallo::ArchivoMalo::{self, Cifrado, Clave, Codificacion, Danado, Desconocido, OtraCuenta},
    sesion::Sesion,
};

/// De que programa es el archivo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origen {
    Bitwarden,
    /// Chrome y los que exportan igual: Edge, Brave, Opera, Vivaldi.
    Chrome,
    Firefox,
    Safari,
    LastPass,
    OnePassword,
    Dashlane,
    KeePassXc,
    ProtonPass,
}

/// Lo que se importaria. Todavia no se ha tocado la cuenta.
#[derive(Clone)]
pub struct Importacion {
    pub origen: Origen,
    pub(super) entradas: Vec<CipherView>,
    pub(super) carpetas: Vec<String>,
    /// Entrada y carpeta, por posicion.
    pub(super) relacion: Vec<(usize, usize)>,
    pub omitidas: Vec<Omitida>,
}

pub enum Lectura {
    Lista(Importacion),
    /// Hay que pedir la contrasena del archivo.
    FaltaClave,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Importado {
    pub entradas: usize,
    /// Las que el servidor ha aceptado pero no aparecen despues.
    pub faltan: usize,
}

const fn malo(m: ArchivoMalo) -> Fallo {
    Fallo::Archivo(m)
}

impl Importacion {
    pub(super) fn nueva(origen: Origen) -> Self {
        Self {
            origen,
            entradas: vec![],
            carpetas: vec![],
            relacion: vec![],
            omitidas: vec![],
        }
    }

    pub fn entradas(&self) -> usize {
        self.entradas.len()
    }

    pub fn carpetas(&self) -> usize {
        self.carpetas.len()
    }

    pub fn de_tipo(&self, tipo: CipherType) -> usize {
        self.entradas.iter().filter(|e| e.r#type == tipo).count()
    }

    pub(super) fn poner(
        &mut self,
        e: Result<CipherView, Motivo>,
        nombre: &str,
        carpeta: Option<usize>,
    ) {
        match e {
            Ok(e) => {
                let i = self.entradas.len();
                self.relacion.extend(carpeta.map(|c| (i, c)));
                self.entradas.push(e);
            }
            Err(motivo) => self.omitidas.push(Omitida {
                nombre: nombre.to_owned(),
                motivo,
            }),
        }
    }

    /// La posicion de la carpeta. Crea tambien las de encima: `a/b` necesita `a`.
    pub(super) fn carpeta(&mut self, nombre: &str) -> Option<usize> {
        let nombre: String = nombre
            .replace('\\', "/")
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        let nombre = nombre.trim().trim_matches('/');
        if nombre.is_empty() {
            return None;
        }
        let mut puesta = |n: &str| {
            let ya = self.carpetas.iter().position(|c| c == n);
            ya.unwrap_or_else(|| {
                self.carpetas.push(n.to_owned());
                self.carpetas.len() - 1
            })
        };
        let esta = puesta(nombre);
        for (i, _) in nombre.match_indices('/') {
            puesta(&nombre[..i]);
        }
        Some(esta)
    }
}

/// El texto de un archivo. Si la codificacion no esta clara se rechaza: con acentos mal leidos, las
/// contrasenas quedarian mal sin que nadie lo viera.
pub fn leer_texto(datos: &[u8]) -> Resultado<Zeroizing<String>> {
    let de_dos = |cual: fn([u8; 2]) -> u16| {
        let pares = datos[2..].chunks(2);
        let u: Option<Vec<u16>> = pares.map(|p| Some(cual(p.try_into().ok()?))).collect();
        String::from_utf16(&Zeroizing::new(u?)).ok()
    };
    let texto = match datos {
        [0xFF, 0xFE, ..] => de_dos(u16::from_le_bytes),
        [0xFE, 0xFF, ..] => de_dos(u16::from_be_bytes),
        [0xEF, 0xBB, 0xBF, d @ ..] | d => std::str::from_utf8(d).ok().map(str::to_owned),
    };
    texto
        .filter(|t| !t.contains('\0'))
        .map(Zeroizing::new)
        .ok_or(malo(Codificacion))
}

/// Como empiezan los archivos `.kdbx`.
pub fn es_de_keepass(datos: &[u8]) -> bool {
    datos.starts_with(&[0x03, 0xD9, 0xA2, 0x9A])
}

impl Sesion {
    /// Mete en la cuenta un archivo de KeePass. Lo abre y lo manda el SDK, todo en una peticion.
    pub async fn importar_keepass(
        &self,
        datos: Zeroizing<Vec<u8>>,
        clave: &str,
    ) -> Resultado<Importado> {
        self.exigir_abierta()?;
        let _turno = self.turno.lock().await;
        self.sincronizar_con_turno(true).await?;
        let antes = self.ids().await?;
        let opciones = ImportOptions {
            organization_id: None,
            target_folder: None,
            target_collection: None,
            restricted_types: vec![],
        };
        // shortcut: sin archivo de llave (`.key`); anadirlo si alguien lo usa.
        let r = self
            .pm
            .importers()
            .import_kdbx(datos.to_vec(), Some(clave.to_owned()), None, opciones)
            .await;
        let r = r.map_err(|e| match e {
            ImportError::KdbxWrongCredentials => malo(Clave),
            ImportError::KdbxInvalidFormat | ImportError::KdbxCorruptOrUnsupported => malo(Danado),
            ImportError::KdbxFileTooLarge => malo(ArchivoMalo::Grande),
            e => Fallo::de(e),
        });
        if matches!(
            r,
            Err(Fallo::Archivo(_) | Fallo::Rechazado(_) | Fallo::SesionCaducada)
        ) {
            return r.map(|_| Importado {
                entradas: 0,
                faltan: 0,
            });
        }
        // Como en `importar`: cuenta lo que ha quedado de verdad.
        let nuevas = match (&r, self.sincronizar_con_turno(true).await) {
            (_, Ok(_)) => self.ids().await?.difference(&antes).count(),
            (Ok(_), Err(f)) => return Err(f),
            (Err(_), Err(_)) => return Err(Fallo::Incierto),
        };
        let entradas = match r {
            Ok(r) => r.ciphers.iter().map(|c| c.count as usize).sum(),
            Err(f) if nuevas == 0 => return Err(f),
            Err(_) => nuevas,
        };
        Ok(Importado {
            entradas,
            faltan: entradas.saturating_sub(nuevas),
        })
    }

    /// Mira que hay en un archivo. No cambia nada.
    pub async fn leer_importacion(&self, texto: &str, clave: Option<&str>) -> Resultado<Lectura> {
        self.exigir_abierta()?;
        let texto = texto.trim();
        if !texto.starts_with('{') {
            return programas::leer(texto).map(Lectura::Lista);
        }
        let doc: Value = serde_json::from_str(texto).map_err(|_| malo(Danado))?;
        let si = |c: &str| doc[c].as_bool() == Some(true);
        if si("encrypted") && si("passwordProtected") {
            let Some(clave) = clave else {
                return Ok(Lectura::FaltaClave);
            };
            let claro = descifrar(texto, clave)?;
            let doc = serde_json::from_str(&claro).map_err(|_| malo(Danado))?;
            return leer_claro(&doc).map(Lectura::Lista);
        }
        if si("encrypted") {
            return leer_de_la_cuenta(&self.pm, &doc).await.map(Lectura::Lista);
        }
        leer_claro(&doc).map(Lectura::Lista)
    }

    /// Mete las entradas en la cuenta. O entran todas o ninguna: es una sola peticion.
    ///
    /// Con `destino`, lo que no tiene carpeta va a esa y las del archivo quedan dentro de ella.
    pub async fn importar(
        &self,
        i: Importacion,
        destino: Option<FolderId>,
    ) -> Resultado<Importado> {
        self.exigir_abierta()?;
        let _turno = self.turno.lock().await;
        self.sincronizar_con_turno(true).await?;
        let antes: HashSet<CipherId> = self.ids().await?;
        let Importacion {
            entradas,
            mut carpetas,
            mut relacion,
            ..
        } = i;
        let existentes = self.carpetas().await?;
        if let Some(id) = destino {
            let d = existentes
                .iter()
                .find(|c| c.vista.id == Some(id) && !c.danada);
            let d = &d.ok_or(Fallo::NoExiste)?.vista.name;
            for c in &mut carpetas {
                *c = format!("{d}/{c}");
            }
            let con_carpeta: HashSet<usize> = relacion.iter().map(|r| r.0).collect();
            let sueltas = (0..entradas.len()).filter(|e| !con_carpeta.contains(e));
            let posicion = carpetas.len();
            relacion.extend(sueltas.map(|e| (e, posicion)));
            carpetas.push(d.clone());
        }
        // Las que ya estan con ese nombre se aprovechan, en vez de repetirlas.
        let por_nombre: HashMap<&str, Option<FolderId>> = existentes
            .iter()
            .filter(|c| !c.danada)
            .map(|c| (c.vista.name.as_str(), c.vista.id))
            .collect();
        let nombres: Vec<String> = entradas.iter().map(|e| e.name.clone()).collect();
        let peticion = {
            let llaves = self.pm.0.internal.get_key_store();
            let folders = carpetas
                .iter()
                .map(|n| {
                    let f: Folder = llaves.encrypt(FolderView {
                        id: por_nombre.get(n.as_str()).copied().flatten(),
                        name: n.clone(),
                        revision_date: Utc::now(),
                    })?;
                    Ok((&f).into())
                })
                .collect::<Result<Vec<_>, bitwarden_crypto::CryptoError>>()
                .map_err(Fallo::de)?;
            let cifradas = self.pm.vault().ciphers().encrypt_list(entradas).await;
            let cifradas = cifradas.map_err(Fallo::de)?;
            let par = |(e, c): (usize, usize)| {
                Some(Int32Int32KeyValuePair {
                    key: Some(e.try_into().ok()?),
                    value: Some(c.try_into().ok()?),
                })
            };
            ImportCiphersRequestModel {
                folders: Some(folders),
                ciphers: Some(cifradas.into_iter().map(Into::into).collect()),
                folder_relationships: Some(relacion.into_iter().filter_map(par).collect()),
            }
        };
        let r = self.mandar_importacion(&peticion, &nombres).await;
        if matches!(r, Err(Fallo::Rechazado(_) | Fallo::SesionCaducada)) {
            return r.map(|()| Importado {
                entradas: 0,
                faltan: 0,
            });
        }
        // Se mira lo que ha quedado de verdad, tambien si se corto la conexion a medias.
        let sincronizada = self.sincronizar_con_turno(true).await;
        let nuevas = match (&r, sincronizada) {
            (_, Ok(_)) => self.ids().await?.difference(&antes).count(),
            (Ok(()), Err(f)) => return Err(f),
            (Err(_), Err(_)) => return Err(Fallo::Incierto),
        };
        match r {
            Err(f) if nuevas == 0 => Err(f),
            _ => Ok(Importado {
                entradas: nombres.len(),
                faltan: nombres.len().saturating_sub(nuevas),
            }),
        }
    }

    async fn ids(&self) -> Resultado<HashSet<CipherId>> {
        let todas = self.almacen::<Cipher>()?.list().await.map_err(Fallo::de)?;
        Ok(todas.into_iter().filter_map(|c| c.id).collect())
    }

    async fn mandar_importacion(
        &self,
        peticion: &ImportCiphersRequestModel,
        nombres: &[String],
    ) -> Resultado<()> {
        let r = self
            .configuracion()
            .api_config
            .request(http::Method::POST, "/ciphers/import")
            .with_extension(AuthRequired::Bearer)
            .json(peticion)
            .send()
            .await
            .map_err(Fallo::de)?;
        let estado = r.status();
        match estado.as_u16() {
            200..300 => Ok(()),
            401 => Err(Fallo::SesionCaducada),
            400..500 => {
                let texto = r.text().await.unwrap_or_default();
                Err(Fallo::Rechazado(motivos(&texto, nombres)))
            }
            // El servidor ha fallado: puede que ya lo hubiera guardado.
            _ => Err(anyhow::anyhow!("el servidor contesta {estado}").into()),
        }
    }
}

/// El servidor dice que entrada no le gusta por su posicion. Aqui se pone el nombre.
pub(super) fn motivos(texto: &str, nombres: &[String]) -> String {
    let r: Value = serde_json::from_str(texto).unwrap_or_default();
    let por_entrada: Vec<String> = r["validationErrors"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(donde, que)| {
            let i = donde.to_lowercase();
            let i = i
                .split_once("ciphers[")?
                .1
                .split_once(']')?
                .0
                .parse::<usize>();
            let que = match que {
                Value::Array(a) => a.first()?.as_str()?,
                q => q.as_str()?,
            };
            Some(format!("«{}»: {que}", nombres.get(i.ok()?)?))
        })
        .take(5)
        .collect();
    if por_entrada.is_empty() {
        crate::acceso::motivo_en_texto(texto)
    } else {
        por_entrada.join("\n")
    }
}

// ---------------------------------------------------------------------------------------------
// Archivos de Bitwarden

/// Descifra un archivo protegido con contrasena.
pub(super) fn descifrar(texto: &str, clave: &str) -> Resultado<Zeroizing<String>> {
    let doc: Value = serde_json::from_str(texto).map_err(|_| malo(Danado))?;
    let kdf = kdf(&doc).ok_or(malo(Cifrado))?;
    let sal = doc["salt"].as_str().ok_or(malo(Danado))?;
    let cifrado = |c: &str| -> Resultado<EncString> {
        let t = doc[c].as_str().ok_or(malo(Danado))?;
        t.parse().map_err(|_| malo(Danado))
    };
    let (prueba, datos) = (cifrado("encKeyValidation_DO_NOT_EDIT")?, cifrado("data")?);
    if clave.is_empty() {
        return Err(malo(Clave));
    }
    let llave = PinKey::derive(clave.as_bytes(), sal.as_bytes(), &kdf).map_err(Fallo::de)?;
    let _: String = prueba.decrypt_with_key(&llave).map_err(|_| malo(Clave))?;
    let claro: String = datos.decrypt_with_key(&llave).map_err(|_| malo(Danado))?;
    Ok(Zeroizing::new(claro))
}

/// Solo los ajustes que usan los clientes de Bitwarden. Con otros, un archivo malicioso podria
/// pedir toda la memoria del equipo.
fn kdf(doc: &Value) -> Option<Kdf> {
    let entre = |c: &str, minimo: u32, maximo: u32| {
        let n = u32::try_from(doc[c].as_u64()?).ok()?;
        NonZeroU32::new(n).filter(|_| (minimo..=maximo).contains(&n))
    };
    match doc["kdfType"].as_u64()? {
        0 => Some(Kdf::PBKDF2 {
            iterations: entre("kdfIterations", 5_000, 2_000_000)?,
        }),
        1 => Some(Kdf::Argon2id {
            iterations: entre("kdfIterations", 2, 10)?,
            memory: entre("kdfMemory", 16, 1024)?,
            parallelism: entre("kdfParallelism", 1, 16)?,
        }),
        _ => None,
    }
}

fn lista(doc: &Value, clave: &str) -> Vec<Value> {
    doc[clave].as_array().cloned().unwrap_or_default()
}

fn nombre(v: &Value) -> String {
    v["name"].as_str().unwrap_or("--").to_owned()
}

/// Las carpetas del archivo por su identificador. Las de una organizacion se llaman colecciones.
fn carpetas(
    i: &mut Importacion,
    doc: &Value,
    leer: impl Fn(&str) -> Option<String>,
) -> HashMap<String, usize> {
    let mut por_id = HashMap::new();
    for clave in ["folders", "collections"] {
        for c in lista(doc, clave) {
            let (Some(id), Some(n)) = (c["id"].as_str(), c["name"].as_str()) else {
                continue;
            };
            let Some(n) = leer(n) else {
                i.omitidas.push(Omitida {
                    nombre: "--".into(),
                    motivo: Motivo::Ilegible,
                });
                continue;
            };
            if let Some(p) = i.carpeta(&n) {
                por_id.insert(id.to_owned(), p);
            }
        }
    }
    por_id
}

fn su_carpeta(v: &Value, por_id: &HashMap<String, usize>) -> Option<usize> {
    let id = v["folderId"]
        .as_str()
        .or_else(|| v["collectionIds"][0].as_str())?;
    por_id.get(id).copied()
}

pub(super) fn leer_claro(doc: &Value) -> Resultado<Importacion> {
    if !doc["items"].is_array() {
        return Err(malo(Desconocido));
    }
    let mut i = Importacion::nueva(Origen::Bitwarden);
    let por_id = carpetas(&mut i, doc, |n| Some(n.to_owned()));
    for v in lista(doc, "items") {
        i.poner(ficha::de_json(&v), &nombre(&v), su_carpeta(&v, &por_id));
    }
    Ok(i)
}

pub(super) async fn leer_de_la_cuenta(
    pm: &PasswordManagerClient,
    doc: &Value,
) -> Resultado<Importacion> {
    if !doc["items"].is_array() {
        return Err(malo(Desconocido));
    }
    let abrir = |t: &str| -> Option<String> {
        let c: EncString = t.parse().ok()?;
        let mut ctx = pm.0.internal.get_key_store().context();
        c.decrypt(&mut ctx, SymmetricKeySlotId::User).ok()
    };
    let prueba = doc["encKeyValidation_DO_NOT_EDIT"].as_str();
    prueba.and_then(abrir).ok_or(malo(OtraCuenta))?;
    let mut i = Importacion::nueva(Origen::Bitwarden);
    let por_id = carpetas(&mut i, doc, abrir);
    for v in lista(doc, "items") {
        let e = descifrada(pm, &v).await;
        let nombre = v["name"].as_str().and_then(abrir);
        let nombre = nombre.unwrap_or_else(|| "--".into());
        i.poner(e, &nombre, su_carpeta(&v, &por_id));
    }
    Ok(i)
}

async fn descifrada(pm: &PasswordManagerClient, v: &Value) -> Result<CipherView, Motivo> {
    let c = ficha::cifrada_de_json(v)?;
    let webs = |l: Option<usize>| l.unwrap_or(0);
    let antes = webs(v["login"]["uris"].as_array().map(Vec::len));
    let r = pm.vault().ciphers().decrypt(c).await;
    let e = r.map_err(|_| Motivo::Ilegible)?;
    let ahora = webs(e.login.as_ref().and_then(|l| Some(l.uris.as_ref()?.len())));
    // El SDK quita sin avisar las direcciones que alguien ha cambiado.
    if ahora < antes {
        return Err(Motivo::Ilegible);
    }
    ficha::arreglar(e)
}
