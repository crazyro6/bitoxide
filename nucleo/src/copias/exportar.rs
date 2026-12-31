//! Sacar la boveda a un archivo, en los mismos formatos que la app oficial.
//!
//! La exportacion del SDK se calla lo que no sabe convertir (cuentas de banco, pasaportes…), y en
//! una copia de seguridad eso es perder datos. Aqui se cuenta todo lo que queda fuera, y la copia
//! cifrada se vuelve a abrir antes de darla por buena. El cifrado es el del SDK.

use std::{io::Write, num::NonZeroU32, path::Path};

use anyhow::Context;
use bitwarden_core::key_management::SymmetricKeySlotId;
use bitwarden_crypto::{Kdf, KeyEncryptable, PinKey, PrimitiveEncryptable, generate_random_bytes};
use bitwarden_encoding::B64;
use bitwarden_vault::{Cipher, CipherType, CipherView, Folder};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{csv, ficha, importar};
use crate::{Fallo, Resultado, sesion::Sesion};

pub enum Formato {
    Json,
    Csv,
    /// JSON cifrado con una contrasena elegida para el archivo. Se abre en cualquier cuenta.
    ConClave(Zeroizing<String>),
    /// JSON cifrado con la clave de esta cuenta. Solo se abre en ella.
    DeLaCuenta,
}

/// Lo que esta en la cuenta y no va en el archivo.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fuera {
    pub papelera: usize,
    pub de_organizacion: usize,
    /// Entradas y carpetas que este programa no sabe leer.
    pub no_entendidas: usize,
    /// Van en el archivo, pero sin los datos que no se pueden descifrar.
    pub incompletas: usize,
    /// Entradas con archivos adjuntos: va la entrada, no el adjunto.
    pub con_adjuntos: usize,
    /// Tipos que no caben en un CSV.
    pub otros_tipos: usize,
}

pub struct Exportacion {
    pub texto: Zeroizing<String>,
    pub entradas: usize,
    pub carpetas: usize,
    pub fuera: Fuera,
    /// Sin conexion se exporta la copia de este equipo, que puede no estar al dia.
    pub al_dia: bool,
}

impl Sesion {
    pub async fn exportar(&self, formato: Formato) -> Resultado<Exportacion> {
        self.exigir_abierta()?;
        let al_dia = match self.sincronizar(false).await {
            Ok(_) => true,
            Err(Fallo::SinConexion) => false,
            Err(f) => return Err(f),
        };
        let lista = self.entradas().await?;
        let mut fuera = Fuera {
            no_entendidas: lista.no_entendidas,
            ..Fuera::default()
        };
        let mut vistas = Vec::new();
        for e in lista.entradas {
            if e.vista.organization_id.is_some() || e.vista.partial {
                fuera.de_organizacion += 1;
            } else if e.vista.deleted_date.is_some() {
                fuera.papelera += 1;
            } else {
                fuera.incompletas += usize::from(e.danada());
                vistas.push(e.vista);
            }
        }
        let mut carpetas = Vec::new();
        for c in self.carpetas().await? {
            if c.danada {
                fuera.no_entendidas += 1;
            } else {
                carpetas.push(c.vista);
            }
        }
        if matches!(formato, Formato::Csv) {
            let cabe =
                |v: &CipherView| matches!(v.r#type, CipherType::Login | CipherType::SecureNote);
            fuera.otros_tipos = vistas.iter().filter(|v| !cabe(v)).count();
            vistas.retain(cabe);
        }
        let con_adjuntos = |v: &&CipherView| v.attachments.as_ref().is_some_and(|a| !a.is_empty());
        fuera.con_adjuntos = vistas.iter().filter(con_adjuntos).count();
        let claro = || -> Resultado<Zeroizing<String>> {
            let doc = json!({
                "encrypted": false,
                "folders": carpetas.iter()
                    .map(|c| json!({ "id": c.id, "name": c.name }))
                    .collect::<Vec<_>>(),
                "items": vistas.iter().map(ficha::a_json).collect::<Vec<_>>(),
            });
            a_texto(&doc)
        };
        let texto = match formato {
            Formato::Json => claro()?,
            Formato::Csv => {
                let nombre = |v: &CipherView| {
                    let id = v.folder_id?;
                    let c = carpetas.iter().find(|c| c.id == Some(id))?;
                    Some(c.name.clone())
                };
                a_csv(&vistas, nombre)
            }
            Formato::ConClave(clave) => {
                let claro = claro()?;
                let kdf = self.pm.0.internal.get_kdf().await.map_err(Fallo::de)?;
                let texto = cifrar(&claro, &clave, reforzar(kdf))?;
                // Una copia que no se puede volver a abrir es peor que ninguna.
                if *importar::descifrar(&texto, &clave)? != *claro {
                    return Err(anyhow::anyhow!("la copia cifrada no se abre bien").into());
                }
                texto
            }
            Formato::DeLaCuenta => {
                let texto = self.de_la_cuenta().await?;
                let leido = importar::leer_de_la_cuenta(&self.pm, &a_valor(&texto)?).await?;
                if leido.entradas.len() + leido.omitidas.len() != vistas.len()
                    || leido.omitidas.len() > fuera.incompletas
                {
                    return Err(anyhow::anyhow!("la copia cifrada no se abre bien").into());
                }
                texto
            }
        };
        Ok(Exportacion {
            texto,
            entradas: vistas.len(),
            carpetas: carpetas.len(),
            fuera,
            al_dia,
        })
    }

    /// Un ZIP sin cifrar con las entradas en JSON y sus adjuntos, como el de la app oficial.
    pub async fn exportar_con_adjuntos(&self) -> Resultado<(Exportacion, Zeroizing<Vec<u8>>)> {
        let mut e = self.exportar(Formato::Json).await?;
        e.fuera.con_adjuntos = 0;
        // shortcut: se junta entero en memoria; escribirlo a trozos si alguien tiene varios GB.
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opciones = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        let mut poner = |nombre: &str, datos: &[u8]| -> anyhow::Result<()> {
            zip.start_file(nombre, opciones)?;
            Ok(zip.write_all(datos)?)
        };
        poner("data.json", e.texto.as_bytes())?;
        for v in self.entradas().await?.entradas {
            let v = v.vista;
            if v.organization_id.is_some() || v.partial || v.deleted_date.is_some() {
                continue;
            }
            let Some(id) = v.id else { continue };
            let mut falta = v
                .attachment_decryption_failures
                .is_some_and(|a| !a.is_empty());
            let mut nombres = std::collections::HashSet::new();
            for a in v.attachments.into_iter().flatten() {
                let Some(suyo) = a.id else { continue };
                let datos = match self.bajar_adjunto(id, &suyo).await {
                    Ok(d) => d,
                    Err(Fallo::Archivo(_) | Fallo::NoExiste) => {
                        falta = true;
                        continue;
                    }
                    Err(f) => return Err(f),
                };
                let mut nombre = a.file_name.unwrap_or_default().replace(['/', '\\'], "_");
                if nombre.trim_matches('.').is_empty() || !nombres.insert(nombre.to_lowercase()) {
                    nombre = format!("{suyo}_{nombre}");
                }
                poner(&format!("attachments/{id}/{nombre}"), &datos)?;
            }
            e.fuera.con_adjuntos += usize::from(falta);
        }
        let zip = zip.finish().map_err(Fallo::de)?.into_inner();
        Ok((e, zip.into()))
    }

    /// Lo mismo que hay en el servidor, sin descifrarlo.
    async fn de_la_cuenta(&self) -> Resultado<Zeroizing<String>> {
        let cifradas = self.almacen::<Cipher>()?.list().await.map_err(Fallo::de)?;
        let carpetas = self.almacen::<Folder>()?.list().await.map_err(Fallo::de)?;
        let entendidas = self.entradas().await?.entradas;
        let entendidas: std::collections::HashSet<_> =
            entendidas.iter().filter_map(|e| e.vista.id).collect();
        let items = cifradas
            .iter()
            .filter(|c| {
                c.organization_id.is_none()
                    && c.deleted_date.is_none()
                    && c.partial_data.is_none()
                    && c.id.is_some_and(|id| entendidas.contains(&id))
            })
            .map(ficha::cifrada_a_json)
            .collect::<Result<Vec<_>, _>>()
            .map_err(Fallo::de)?;
        let prueba = uuid::Uuid::new_v4().to_string();
        let prueba = {
            let mut ctx = self.pm.0.internal.get_key_store().context();
            prueba
                .encrypt(&mut ctx, SymmetricKeySlotId::User)
                .map_err(Fallo::de)?
        };
        a_texto(&json!({
            "encrypted": true,
            "encKeyValidation_DO_NOT_EDIT": prueba.to_string(),
            "folders": carpetas.iter()
                .map(|c| json!({ "id": c.id, "name": c.name.to_string() }))
                .collect::<Vec<_>>(),
            "items": items,
        }))
    }
}

fn a_texto(v: &Value) -> Resultado<Zeroizing<String>> {
    serde_json::to_string_pretty(v)
        .map(Zeroizing::new)
        .map_err(Fallo::de)
}

fn a_valor(texto: &str) -> Resultado<Value> {
    serde_json::from_str(texto).map_err(Fallo::de)
}

/// La app oficial usa los ajustes de la cuenta. Los de una muy antigua se quedan cortos para un
/// archivo que puede acabar en cualquier sitio.
fn reforzar(kdf: Kdf) -> Kdf {
    const MINIMO: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
    match kdf {
        Kdf::PBKDF2 { iterations } => Kdf::PBKDF2 {
            iterations: iterations.max(MINIMO),
        },
        k => k,
    }
}

pub(super) fn cifrar(claro: &str, clave: &str, kdf: Kdf) -> Resultado<Zeroizing<String>> {
    if clave.is_empty() {
        return Err(anyhow::anyhow!("falta la contrasena del archivo").into());
    }
    let sal = B64::from(generate_random_bytes::<[u8; 16]>().as_slice()).to_string();
    // La sal es el texto en base64, no los bytes: asi lo hace la app oficial.
    let llave = PinKey::derive(clave.as_bytes(), sal.as_bytes(), &kdf).map_err(Fallo::de)?;
    let cifrar = |t: String| {
        t.encrypt_with_key(&llave)
            .map(|c| c.to_string())
            .map_err(Fallo::de)
    };
    let mut doc = json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": sal,
        "encKeyValidation_DO_NOT_EDIT": cifrar(uuid::Uuid::new_v4().to_string())?,
        "data": cifrar(claro.to_owned())?,
    });
    match kdf {
        Kdf::PBKDF2 { iterations } => {
            doc["kdfType"] = 0.into();
            doc["kdfIterations"] = iterations.get().into();
        }
        Kdf::Argon2id {
            iterations,
            memory,
            parallelism,
        } => {
            doc["kdfType"] = 1.into();
            doc["kdfIterations"] = iterations.get().into();
            doc["kdfMemory"] = memory.get().into();
            doc["kdfParallelism"] = parallelism.get().into();
        }
    }
    a_texto(&doc)
}

pub(super) fn a_csv(
    vistas: &[CipherView],
    carpeta: impl Fn(&CipherView) -> Option<String>,
) -> Zeroizing<String> {
    let mut texto = csv::escribir([
        "folder",
        "favorite",
        "type",
        "name",
        "notes",
        "fields",
        "reprompt",
        "archivedDate",
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    ]);
    for v in vistas {
        let campos: Vec<String> = v
            .fields
            .iter()
            .flatten()
            .map(|f| {
                let (n, v) = (f.name.as_deref(), f.value.as_deref());
                format!("{}: {}", n.unwrap_or_default(), v.unwrap_or_default())
            })
            .collect();
        let l = v.login.as_ref();
        let webs = l.and_then(|l| l.uris.as_ref()).into_iter().flatten();
        let webs = csv::escribir(webs.filter_map(|u| u.uri.as_deref()));
        let de_login = |f: fn(&bitwarden_vault::LoginView) -> &Option<String>| {
            l.and_then(|l| f(l).clone()).unwrap_or_default()
        };
        let archivada = v
            .archived_date
            .map(|f| f.to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        texto.push_str("\r\n");
        texto.push_str(&csv::escribir([
            carpeta(v).unwrap_or_default().as_str(),
            if v.favorite { "1" } else { "" },
            if l.is_some() { "login" } else { "note" },
            &v.name,
            v.notes.as_deref().unwrap_or_default(),
            &campos.join("\n"),
            &(v.reprompt as u8).to_string(),
            archivada.as_deref().unwrap_or_default(),
            &webs,
            &de_login(|l| &l.username),
            &de_login(|l| &l.password),
            &de_login(|l| &l.totp),
        ]));
    }
    Zeroizing::new(texto)
}

/// Escribe el archivo entero o no lo escribe, y comprueba lo que ha quedado en el disco.
pub fn guardar_archivo(ruta: &Path, contenido: impl AsRef<[u8]>) -> Resultado<()> {
    let contenido = contenido.as_ref();
    let nombre = ruta.file_name().context("falta el nombre del archivo")?;
    let mut provisional = nombre.to_owned();
    provisional.push(format!(".{}", uuid::Uuid::new_v4().simple()));
    let provisional = ruta.with_file_name(provisional);
    let escribir = || -> anyhow::Result<()> {
        let mut f = std::fs::File::create_new(&provisional)?;
        f.write_all(contenido)?;
        f.sync_all()?;
        drop(f);
        let escrito = Zeroizing::new(std::fs::read(&provisional)?);
        anyhow::ensure!(*escrito == contenido, "el disco no guarda bien el archivo");
        std::fs::rename(&provisional, ruta)?;
        Ok(())
    };
    escribir().map_err(|e| {
        let _ = std::fs::remove_file(&provisional);
        Fallo::de(e.context("no se puede escribir el archivo"))
    })
}
