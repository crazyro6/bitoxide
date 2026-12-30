//! Leer y escribir la boveda.
//!
//! Antes de guardar un cambio se pide al servidor la entrada tal como esta ahora. Si ha cambiado
//! en otro dispositivo, o si contiene algo que no sabriamos devolver igual, no se guarda.

use anyhow::Context;
use bitwarden_api_api::models::{
    CipherBulkArchiveRequestModel, CipherBulkUnarchiveRequestModel, CipherDetailsResponseModel,
    FolderResponseModel,
};
use bitwarden_api_base::AuthRequired;
use bitwarden_vault::{
    Cipher, CipherCreateRequest, CipherEditRequest, CipherId, CipherView, Folder,
    FolderAddEditRequest, FolderId, FolderView,
};
use chrono::{DateTime, TimeDelta, Utc};
use reqwest_middleware::RequestBuilder;
use serde_json::Value;

use crate::{Fallo, Resultado, sesion::Sesion};

/// Una entrada descifrada.
#[derive(Clone, Debug)]
pub struct Entrada {
    pub vista: CipherView,
    /// Por que no se puede modificar, si es el caso.
    pub solo_lectura: Option<&'static str>,
}

impl Entrada {
    /// No se puede modificar, pero si cambiar su carpeta y su estrella, que son de cada cual.
    pub fn solo_lo_propio(&self) -> bool {
        self.solo_lectura == Some(SIN_PERMISO)
    }

    /// Le faltan datos que no se pueden descifrar.
    pub(crate) fn danada(&self) -> bool {
        self.solo_lectura == Some(DANADA)
    }
}

#[derive(Debug)]
pub struct Carpeta {
    pub vista: FolderView,
    /// El nombre no se puede descifrar.
    pub danada: bool,
}

pub struct Lista {
    /// Todas, tambien las de la papelera (`deleted_date`).
    pub entradas: Vec<Entrada>,
    /// Entradas y carpetas que estan en el servidor y este programa no sabe leer.
    pub no_entendidas: usize,
}

const DANADA: &str = "tiene datos que no se pueden descifrar";
const PROTEGIDA: &str = "el servidor oculta parte de sus datos";
const SIN_PERMISO: &str = "no tienes permiso para modificarla";

pub(crate) fn motivo_solo_lectura(v: &CipherView) -> Option<&'static str> {
    if v.partial {
        Some(PROTEGIDA)
    } else if !v.edit {
        Some(SIN_PERMISO)
    } else if v
        .attachment_decryption_failures
        .as_ref()
        .is_some_and(|a| !a.is_empty())
    {
        Some(DANADA)
    } else {
        None
    }
}

impl Sesion {
    /// La boveda descifrada, desde la copia de este equipo. No usa la red.
    pub async fn entradas(&self) -> Resultado<Lista> {
        self.exigir_abierta()?;
        let r = self
            .pm
            .vault()
            .ciphers()
            .get_all()
            .await
            .map_err(Fallo::de)?;
        let mut entradas: Vec<Entrada> = r
            .successes
            .into_iter()
            .map(|vista| Entrada {
                solo_lectura: motivo_solo_lectura(&vista),
                vista,
            })
            .collect();
        let mut no_entendidas = self.no_entendidas().await;
        for danada in r.failures {
            match self.descifrar_lo_posible(&danada) {
                Some(e) => entradas.push(e),
                None => no_entendidas += 1,
            }
        }
        Ok(Lista {
            entradas,
            no_entendidas,
        })
    }

    pub async fn entrada(&self, id: CipherId) -> Resultado<Entrada> {
        self.exigir_abierta()?;
        let cifrada = self
            .almacen::<Cipher>()?
            .get(id)
            .await
            .map_err(Fallo::de)?
            .ok_or(Fallo::NoExiste)?;
        match self.pm.vault().ciphers().decrypt(cifrada.clone()).await {
            Ok(vista) => Ok(Entrada {
                solo_lectura: motivo_solo_lectura(&vista),
                vista,
            }),
            Err(e) => self.descifrar_lo_posible(&cifrada).ok_or(Fallo::de(e)),
        }
    }

    /// Lo que no se puede descifrar sale vacio, asi que nunca se puede modificar.
    fn descifrar_lo_posible(&self, cifrada: &Cipher) -> Option<Entrada> {
        let vista: CipherView = self.pm.0.internal.get_key_store().decrypt(cifrada).ok()?;
        Some(Entrada {
            solo_lectura: Some(motivo_solo_lectura(&vista).unwrap_or(DANADA)),
            vista,
        })
    }

    pub async fn crear(&self, nueva: CipherCreateRequest) -> Resultado<CipherView> {
        self.exigir_abierta()?;
        let _turno = self.turno.lock().await;
        self.pm
            .vault()
            .ciphers()
            .create(nueva)
            .await
            .map_err(Fallo::de)
    }

    /// Guarda `despues`, que parte de la version `antes`.
    ///
    /// Con [`Fallo::Conflicto`] la copia local ya tiene la version nueva del servidor, para que la
    /// interfaz pueda ensenar las dos.
    pub async fn editar(
        &self,
        antes: &CipherView,
        mut despues: CipherView,
    ) -> Resultado<CipherView> {
        self.exigir_abierta()?;
        if despues.id != antes.id
            || despues.r#type != antes.r#type
            || despues.organization_id != antes.organization_id
            || despues.revision_date != antes.revision_date
        {
            return Err(anyhow::anyhow!("el cambio no corresponde a esta entrada").into());
        }
        let _turno = self.turno.lock().await;
        let vista = self.sin_cambios(antes).await?;
        despues.revision_date = vista.revision_date;
        let cambio = CipherEditRequest::try_from(despues).map_err(Fallo::de)?;
        let ciphers = self.pm.vault().ciphers();
        ciphers.edit(cambio).await.map_err(Fallo::de)
    }

    /// Pide la entrada al servidor y comprueba que es la que se estaba viendo, que se entiende
    /// entera y que se puede modificar. Hay que tener el turno.
    pub(crate) async fn sin_cambios(&self, antes: &CipherView) -> Resultado<CipherView> {
        let id = antes.id.context("la entrada no tiene identificador")?;
        if let Some(m) = motivo_solo_lectura(antes) {
            return Err(Fallo::SoloLectura(m.into()));
        }
        let texto = self.pedir_entrada(id).await?;
        let actual = self.apuntar(id, sin_perder(&texto)?).await?;
        if !puede_ser_la_misma(actual.revision_date, antes.revision_date) {
            return Err(Fallo::Conflicto);
        }
        let ciphers = self.pm.vault().ciphers();
        // La misma version tiene que descifrarse entera, campo por campo.
        let vista = ciphers
            .decrypt(actual)
            .await
            .map_err(|_| Fallo::SoloLectura(DANADA.into()))?;
        if let Some(m) = motivo_solo_lectura(&vista) {
            return Err(Fallo::SoloLectura(m.into()));
        }
        if vista.revision_date != antes.revision_date && !mismo_contenido(&vista, antes)? {
            return Err(Fallo::Conflicto);
        }
        Ok(vista)
    }

    /// La entrada tal como la tiene ahora el servidor.
    async fn pedir_entrada(&self, id: CipherId) -> Resultado<String> {
        match self.pedir(&format!("/ciphers/{id}/details")).await {
            // No todos los servidores contestan 404 cuando ya no existe.
            Err(Fallo::Rechazado(m)) => {
                self.al_dia().await?;
                Err(match self.almacen::<Cipher>()?.get(id).await {
                    Ok(None) => Fallo::NoExiste,
                    _ => Fallo::Rechazado(m),
                })
            }
            r => r,
        }
    }

    /// Guarda en la copia local lo que acaba de decir el servidor.
    async fn apuntar(&self, id: CipherId, modelo: CipherDetailsResponseModel) -> Resultado<Cipher> {
        let mut actual = Cipher::try_from(modelo).map_err(Fallo::de)?;
        let almacen = self.almacen::<Cipher>()?;
        if let Some(local) = almacen.get(id).await.map_err(Fallo::de)? {
            actual.local_data = local.local_data;
        }
        almacen.set(id, actual.clone()).await.map_err(Fallo::de)?;
        Ok(actual)
    }

    /// Pone al dia una sola entrada.
    pub(crate) async fn refrescar(&self, id: CipherId) -> Resultado<()> {
        let texto = self.pedir_entrada(id).await?;
        let modelo = serde_json::from_str(&texto).map_err(Fallo::de)?;
        self.apuntar(id, modelo).await.map(drop)
    }

    /// Manda entradas a la papelera.
    pub async fn a_la_papelera(&self, ids: Vec<CipherId>) -> Resultado<()> {
        let _turno = self.turno.lock().await;
        let c = self.pm.vault().ciphers();
        c.soft_delete_many(ids, None).await.map_err(Fallo::de)?;
        self.al_dia().await
    }

    pub async fn restaurar(&self, ids: Vec<CipherId>) -> Resultado<()> {
        self.exigir_abierta()?;
        let _turno = self.turno.lock().await;
        let c = self.pm.vault().ciphers();
        c.restore_many(ids).await.map_err(Fallo::de)?;
        self.al_dia().await
    }

    /// Aparta entradas sin borrarlas. En bitwarden.com es de pago.
    pub async fn archivar(&self, ids: Vec<CipherId>) -> Resultado<()> {
        let _turno = self.turno.lock().await;
        let ids = ids.into_iter().map(Into::into).collect();
        self.configuracion()
            .api_client
            .ciphers_api()
            .put_archive_many(Some(CipherBulkArchiveRequestModel::new(ids)))
            .await
            .map_err(Fallo::de)?;
        self.al_dia().await
    }

    pub async fn desarchivar(&self, ids: Vec<CipherId>) -> Resultado<()> {
        let _turno = self.turno.lock().await;
        let ids = ids.into_iter().map(Into::into).collect();
        self.configuracion()
            .api_client
            .ciphers_api()
            .put_unarchive_many(Some(CipherBulkUnarchiveRequestModel::new(ids)))
            .await
            .map_err(Fallo::de)?;
        self.al_dia().await
    }

    /// Borra para siempre. No se puede deshacer, asi que solo admite lo que ya esta en la papelera.
    pub async fn borrar_para_siempre(&self, ids: Vec<CipherId>) -> Resultado<()> {
        let _turno = self.turno.lock().await;
        self.al_dia().await?;
        let almacen = self.almacen::<Cipher>()?;
        for id in &ids {
            let e = almacen
                .get(*id)
                .await
                .map_err(Fallo::de)?
                .ok_or(Fallo::NoExiste)?;
            if e.deleted_date.is_none() {
                return Err(anyhow::anyhow!("antes hay que mandarla a la papelera").into());
            }
        }
        let c = self.pm.vault().ciphers();
        c.delete_many(ids, None).await.map_err(Fallo::de)
    }

    /// Cambia entradas de carpeta. `None`: sin carpeta.
    pub async fn mover(&self, ids: Vec<CipherId>, carpeta: Option<FolderId>) -> Resultado<()> {
        let _turno = self.turno.lock().await;
        let c = self.pm.vault().ciphers();
        c.move_many(ids, carpeta).await.map_err(Fallo::de)?;
        self.al_dia().await
    }

    pub async fn carpetas(&self) -> Resultado<Vec<Carpeta>> {
        self.exigir_abierta()?;
        let todas = self.almacen::<Folder>()?.list().await.map_err(Fallo::de)?;
        let llaves = self.pm.0.internal.get_key_store();
        Ok(todas
            .into_iter()
            .map(|c| match llaves.decrypt(&c) {
                Ok(vista) => Carpeta {
                    vista,
                    danada: false,
                },
                Err(_) => Carpeta {
                    vista: FolderView {
                        id: c.id,
                        name: String::new(),
                        revision_date: c.revision_date,
                    },
                    danada: true,
                },
            })
            .collect())
    }

    pub async fn crear_carpeta(&self, nombre: &str) -> Resultado<FolderView> {
        self.exigir_abierta()?;
        let _turno = self.turno.lock().await;
        let peticion = FolderAddEditRequest {
            name: nombre.into(),
        };
        self.pm
            .vault()
            .folders()
            .create(peticion)
            .await
            .map_err(Fallo::de)
    }

    pub async fn renombrar_carpeta(
        &self,
        antes: &FolderView,
        nombre: &str,
    ) -> Resultado<FolderView> {
        self.exigir_abierta()?;
        let id = antes.id.context("la carpeta no tiene identificador")?;
        let _turno = self.turno.lock().await;
        let texto = self.pedir(&format!("/folders/{id}")).await?;
        let actual =
            Folder::try_from(sin_perder::<FolderResponseModel>(&texto)?).map_err(Fallo::de)?;
        let revision = actual.revision_date;
        let nombre_actual = {
            let llaves = self.pm.0.internal.get_key_store();
            let vista: Result<FolderView, _> = llaves.decrypt(&actual);
            vista.ok().map(|v| v.name)
        };
        self.almacen::<Folder>()?
            .set(id, actual)
            .await
            .map_err(Fallo::de)?;
        let misma = revision == antes.revision_date
            || (puede_ser_la_misma(revision, antes.revision_date)
                && nombre_actual.as_ref() == Some(&antes.name));
        if !misma {
            return Err(Fallo::Conflicto);
        }
        let peticion = FolderAddEditRequest {
            name: nombre.into(),
        };
        self.pm
            .vault()
            .folders()
            .edit(id, peticion)
            .await
            .map_err(Fallo::de)
    }

    /// Borra la carpeta. Sus entradas se quedan, sin carpeta.
    pub async fn borrar_carpeta(&self, id: FolderId) -> Resultado<()> {
        let _turno = self.turno.lock().await;
        self.configuracion()
            .api_client
            .folders_api()
            .delete(&id.to_string())
            .await
            .map_err(Fallo::de)?;
        self.al_dia().await
    }

    /// Estas operaciones cambian la fecha de las entradas en el servidor sin decir cual es, y sin
    /// ella la siguiente edicion pareceria un conflicto.
    pub(crate) async fn al_dia(&self) -> Resultado<()> {
        self.sincronizar_con_turno(true).await.map(drop)
    }

    async fn pedir(&self, ruta: &str) -> Resultado<String> {
        let peticion: RequestBuilder = self
            .configuracion()
            .api_config
            .request(http::Method::GET, ruta);
        let r = peticion
            .with_extension(AuthRequired::Bearer)
            .send()
            .await
            .map_err(Fallo::de)?;
        let estado = r.status();
        let texto = r.text().await.map_err(Fallo::de)?;
        match estado.as_u16() {
            200..300 => Ok(texto),
            401 => Err(Fallo::SesionCaducada),
            404 => Err(Fallo::NoExiste),
            _ => Err(Fallo::Rechazado(crate::acceso::motivo_en_texto(&texto))),
        }
    }
}

/// bitwarden.com no da siempre la misma fecha para la misma version: al guardar contesta con una y
/// despues ensena otra casi igual. Su servidor admite un segundo de diferencia. Nosotros, ademas,
/// exigimos que el contenido sea identico.
pub(crate) fn puede_ser_la_misma(a: DateTime<Utc>, b: DateTime<Utc>) -> bool {
    (a - b).abs() <= TimeDelta::seconds(1)
}

/// Compara todo lo que se perderia al guardar encima.
fn mismo_contenido(a: &CipherView, b: &CipherView) -> Resultado<bool> {
    let comparable = |v: &CipherView| -> Resultado<Value> {
        let mut v = serde_json::to_value(v).map_err(Fallo::de)?;
        if let Some(o) = v.as_object_mut() {
            for no_es_contenido in [
                "revisionDate",
                "creationDate",
                "localData",
                "permissions",
                "edit",
                "viewPassword",
                "organizationUseTotp",
            ] {
                o.remove(no_es_contenido);
            }
            let adjuntos = o.get_mut("attachments").and_then(Value::as_array_mut);
            for a in adjuntos.into_iter().flatten() {
                // La direccion de descarga cambia en cada respuesta.
                a.as_object_mut().map(|a| a.remove("url"));
            }
            // Lo vacio llega como lista vacia, como nulo o no llega.
            o.retain(|_, v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty));
        }
        Ok(v)
    };
    Ok(comparable(a)? == comparable(b)?)
}

/// Lee una respuesta y comprueba que al volver a escribirla no falta nada. Si el servidor manda un
/// campo que el SDK no conoce, guardar encima lo borraria.
fn sin_perder<T: serde::de::DeserializeOwned + serde::Serialize>(texto: &str) -> Resultado<T> {
    let original: Value = serde_json::from_str(texto).map_err(Fallo::de)?;
    let leido: T = serde_json::from_value(original.clone()).map_err(Fallo::de)?;
    let vuelta = serde_json::to_value(&leido).map_err(Fallo::de)?;
    match perdido(&original, &vuelta, "") {
        Some(campo) => Err(Fallo::SoloLectura(format!(
            "tiene un dato que esta version no conoce ({campo})"
        ))),
        None => Ok(leido),
    }
}

/// Copias en formato antiguo de datos que tambien van en otro campo.
const REPETIDOS: [&str; 1] = ["login.uri"];

fn perdido(antes: &Value, despues: &Value, ruta: &str) -> Option<String> {
    match (antes, despues) {
        (Value::Null, _) => None,
        (Value::Object(a), Value::Object(d)) => a.iter().find_map(|(k, v)| {
            let ruta = if ruta.is_empty() {
                k.clone()
            } else {
                format!("{ruta}.{k}")
            };
            if v.is_null() || REPETIDOS.contains(&ruta.as_str()) {
                return None;
            }
            match d.iter().find(|(otra, _)| otra.eq_ignore_ascii_case(k)) {
                Some((_, otro)) => perdido(v, otro, &ruta),
                None => Some(ruta),
            }
        }),
        (Value::Array(a), Value::Array(d)) if a.len() == d.len() => {
            a.iter().zip(d).find_map(|(x, y)| perdido(x, y, ruta))
        }
        (a, d) if a == d => None,
        _ => Some(ruta.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn leer(v: Value) -> Resultado<CipherDetailsResponseModel> {
        sin_perder(&v.to_string())
    }

    #[test]
    fn un_dato_desconocido_impide_guardar() {
        assert!(leer(json!({"type": 1, "name": "x", "login": {"username": "y"}})).is_ok());
        assert!(leer(json!({"type": 1, "nuevo": null})).is_ok());
        for v in [
            json!({"type": 1, "nuevo": "x"}),
            json!({"type": 1, "login": {"username": "y", "nuevo": 3}}),
            json!({"type": 1, "login": {"uris": [{"uri": "a"}, {"uri": "b", "nuevo": true}]}}),
            json!({"type": 1, "fields": [{"type": 0, "name": "a", "nuevo": {}}]}),
        ] {
            let e = leer(v).expect_err("debe fallar");
            assert!(
                matches!(&e, Fallo::SoloLectura(m) if m.contains("nuevo")),
                "{e}"
            );
        }
    }
}
