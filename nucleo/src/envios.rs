//! Bitwarden Send: textos y archivos que se comparten con un enlace.
//!
//! La clave de cada envio va en el enlace, detras de `#`, que el navegador no manda al servidor.

use anyhow::{Context, anyhow};
use bitwarden_send::{
    AuthType, FileUploadType, Send, SendAddRequest, SendEditRequest, SendId, SendType, SendView,
    SendViewType,
};

use crate::{Fallo, Resultado, adjuntos::exigir_tamano, servidor::exigir_segura, sesion::Sesion};

#[derive(Clone, Debug)]
pub struct Envio {
    pub vista: SendView,
    /// Lo que se manda a quien lo va a recibir. Lleva la clave: quien lo tiene, lo lee.
    pub enlace: String,
    /// Por que no se puede modificar, si es el caso.
    pub solo_lectura: Option<&'static str>,
}

pub struct Envios {
    pub envios: Vec<Envio>,
    pub no_entendidos: usize,
}

const DANADO: &str = "tiene datos que no se pueden descifrar";
const DE_ENTRADA: &str = "comparte una entrada, y eso aun no lo admitimos";

impl Sesion {
    /// Los envios de esta cuenta, desde la copia de este equipo. No usa la red.
    pub async fn envios(&self) -> Resultado<Envios> {
        self.exigir_abierta()?;
        let base = self.servidor().await.web_envios();
        let todos = self.almacen::<Send>()?.list().await.map_err(Fallo::de)?;
        let total = todos.len();
        let envios: Vec<_> = todos
            .iter()
            .filter_map(|e| self.descifrar_envio(e, &base))
            .collect();
        Ok(Envios {
            no_entendidos: self.envios_no_entendidos().await + total - envios.len(),
            envios,
        })
    }

    fn descifrar_envio(&self, e: &Send, base: &str) -> Option<Envio> {
        let vista: SendView = self.pm.0.internal.get_key_store().decrypt(e).ok()?;
        // El SDK deja vacio lo que no puede descifrar. Guardarlo asi lo borraria.
        let falta = vista.name.is_empty()
            || e.notes.is_some() != vista.notes.is_some()
            || e.text.is_some() != vista.text.is_some()
            || e.file.is_some() != vista.file.is_some()
            || e.text.as_ref().is_some_and(|t| t.text.is_some())
                != vista.text.as_ref().is_some_and(|t| t.text.is_some());
        let solo_lectura = if vista.r#type == SendType::Item {
            Some(DE_ENTRADA)
        } else if falta {
            Some(DANADO)
        } else {
            None
        };
        let quien = vista.access_id.as_deref().unwrap_or_default();
        let clave = vista.key.as_deref().unwrap_or_default();
        Some(Envio {
            enlace: format!("{base}{quien}/{clave}"),
            solo_lectura,
            vista,
        })
    }

    async fn envio_de(&self, vista: &SendView) -> Resultado<Envio> {
        let id = vista.id.context("el envio no tiene identificador")?;
        let e = self.almacen::<Send>()?.get(id).await.map_err(Fallo::de)?;
        let base = self.servidor().await.web_envios();
        let e = e.ok_or(Fallo::NoExiste)?;
        self.descifrar_envio(&e, &base)
            .ok_or_else(|| anyhow!("no se puede descifrar el envio").into())
    }

    /// Crea un envio. Los de archivo llevan su contenido; si no se puede subir, no queda nada.
    pub async fn crear_envio(
        &self,
        nuevo: SendAddRequest,
        archivo: Option<Vec<u8>>,
    ) -> Resultado<Envio> {
        self.exigir_abierta()?;
        let de_archivo = matches!(nuevo.view_type, SendViewType::File(_));
        if de_archivo != archivo.is_some() {
            return Err(anyhow!("el envio y su contenido no corresponden").into());
        }
        let _turno = self.turno.lock().await;
        let envios = self.pm.sends();
        let Some(archivo) = archivo else {
            let vista = envios.create(nuevo).await.map_err(Fallo::de)?;
            return self.envio_de(&vista).await;
        };
        exigir_tamano(&archivo)?;
        let r = envios
            .create_file_send(nuevo, archivo)
            .await
            .map_err(Fallo::de)?;
        let id = r.send.id.context("el envio no tiene identificador")?;
        let segura = match r.file_upload_type {
            FileUploadType::Azure => exigir_segura(&r.url),
            FileUploadType::Direct => Ok(()),
        };
        let subida = match segura {
            Ok(()) => envios
                .upload_send_file(
                    id,
                    r.file_id,
                    r.encrypted_file_name,
                    r.file_upload_type,
                    r.url,
                    r.encrypted_file_buffer,
                )
                .await
                .map_err(Fallo::de),
            e => e,
        };
        if let Err(e) = subida {
            let _ = self.quitar_envio(id).await;
            return Err(e);
        }
        self.envio_de(&r.send).await
    }

    /// Guarda los cambios de un envio, que parten de la version `antes`.
    ///
    /// Con [`Fallo::Conflicto`] la copia local ya tiene la version nueva del servidor.
    pub async fn editar_envio(
        &self,
        antes: &SendView,
        cambio: SendEditRequest,
    ) -> Resultado<Envio> {
        self.exigir_abierta()?;
        let id = antes.id.context("el envio no tiene identificador")?;
        let _turno = self.turno.lock().await;
        self.sin_cambios_de_otro(id, antes).await?;
        let vista = self.pm.sends().edit(id, cambio).await.map_err(Fallo::de)?;
        self.envio_de(&vista).await
    }

    /// Pide el envio al servidor y comprueba que es el que se estaba viendo.
    async fn sin_cambios_de_otro(&self, id: SendId, antes: &SendView) -> Resultado<()> {
        let actual = match self.pm.sends().fetch(id).await.map_err(Fallo::de) {
            // Ha caducado, o lo han borrado en otro equipo.
            Err(Fallo::NoExiste) => {
                let _ = self.almacen::<Send>()?.remove(id).await;
                return Err(Fallo::NoExiste);
            }
            r => r?,
        };
        let base = String::new();
        let ahora = self
            .descifrar_envio(&actual, &base)
            .ok_or(Fallo::SoloLectura(DANADO.into()))?;
        if let Some(m) = ahora.solo_lectura {
            return Err(Fallo::SoloLectura(m.into()));
        }
        if !mismo_envio(&ahora.vista, antes) {
            return Err(Fallo::Conflicto);
        }
        Ok(())
    }

    /// Quita la contrasena o la lista de correos: cualquiera con el enlace podra verlo.
    pub async fn abrir_envio_a_todos(&self, antes: &SendView) -> Resultado<Envio> {
        self.exigir_abierta()?;
        let id = antes.id.context("el envio no tiene identificador")?;
        let _turno = self.turno.lock().await;
        if antes.auth_type == AuthType::Email {
            let c = self.configuracion();
            let r = c
                .api_client
                .sends_api()
                .put_remove_auth(&id.to_string())
                .await;
            let e = Send::try_from(r.map_err(Fallo::de)?).map_err(Fallo::de)?;
            self.almacen::<Send>()?
                .set(id, e)
                .await
                .map_err(Fallo::de)?;
            return self.envio_de(antes).await;
        }
        let vista = self.pm.sends().remove_password(id).await;
        self.envio_de(&vista.map_err(Fallo::de)?).await
    }

    pub async fn borrar_envio(&self, id: SendId) -> Resultado<()> {
        let _turno = self.turno.lock().await;
        self.quitar_envio(id).await
    }

    /// No usa el borrado del SDK: si falla, lo deja apuntado para mas tarde sin decirlo.
    async fn quitar_envio(&self, id: SendId) -> Resultado<()> {
        let c = self.configuracion();
        let r = c.api_client.sends_api().delete(&id.to_string()).await;
        match r.map_err(Fallo::de) {
            // Ya no estaba.
            Ok(()) | Err(Fallo::NoExiste) => {}
            e => return e,
        }
        let almacen = self.almacen::<Send>()?;
        almacen.remove(id).await.map_err(Fallo::de)
    }
}

/// Compara lo que se puede modificar. La fecha no sirve: algunos servidores la cambian cada vez que
/// alguien abre el enlace.
fn mismo_envio(a: &SendView, b: &SendView) -> bool {
    let texto = |v: &SendView| v.text.as_ref().map(|t| (t.text.clone(), t.hidden));
    let archivo = |v: &SendView| v.file.as_ref().map(|f| f.file_name.clone());
    a.name == b.name
        && a.notes == b.notes
        && a.key == b.key
        && a.has_password == b.has_password
        && texto(a) == texto(b)
        && archivo(a) == archivo(b)
        && a.max_access_count == b.max_access_count
        && a.disabled == b.disabled
        && a.hide_email == b.hide_email
        && a.deletion_date == b.deletion_date
        && a.expiration_date == b.expiration_date
        && a.emails == b.emails
        && a.auth_type == b.auth_type
}
