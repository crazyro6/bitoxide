//! Archivos adjuntos. Se cifran aqui, con su propia clave, y se suben ya cifrados.

use anyhow::{Context, anyhow};
use bitwarden_api_base::{AuthRequired, process_with_empty_response, urlencode};
use bitwarden_vault::{
    AttachmentFileUploadType, AttachmentView, Cipher, CipherId, CipherView,
    CreateAttachmentRequest, CreatedAttachment,
};
use zeroize::Zeroizing;

use crate::{
    Fallo, Resultado, entradas::motivo_solo_lectura, fallo::ArchivoMalo, servidor::exigir_segura,
    sesion::Sesion,
};

/// Lo que admite Bitwarden por archivo, tambien en los envios: 500 MB.
pub const MAXIMO_ARCHIVO: u64 = 524_288_000;

pub(crate) fn exigir_tamano(contenido: &[u8]) -> Resultado<()> {
    if contenido.len() as u64 > MAXIMO_ARCHIVO {
        return Err(Fallo::Archivo(ArchivoMalo::Grande));
    }
    Ok(())
}

impl Sesion {
    async fn con_vista(&self, id: CipherId) -> Resultado<(Cipher, CipherView)> {
        let vista = self.entrada(id).await?.vista;
        let cifrada = self.almacen::<Cipher>()?.get(id).await;
        Ok((cifrada.map_err(Fallo::de)?.ok_or(Fallo::NoExiste)?, vista))
    }

    /// La entrada, si se le pueden poner y quitar adjuntos.
    async fn modificable(&self, id: CipherId) -> Resultado<(Cipher, CipherView)> {
        let (cifrada, vista) = self.con_vista(id).await?;
        if let Some(m) = motivo_solo_lectura(&vista) {
            return Err(Fallo::SoloLectura(m.into()));
        }
        if vista.deleted_date.is_some() {
            return Err(Fallo::SoloLectura("esta en la papelera".into()));
        }
        Ok((cifrada, vista))
    }

    /// Cifra un archivo y lo sube. Si algo falla, en la entrada no queda nada a medias.
    pub async fn adjuntar(&self, id: CipherId, nombre: &str, contenido: &[u8]) -> Resultado<()> {
        self.exigir_abierta()?;
        exigir_tamano(contenido)?;
        let _turno = self.turno.lock().await;
        // La clave de la entrada puede haber cambiado en otro equipo, y no todos los servidores lo
        // comprueban.
        self.refrescar(id).await?;
        let (cifrada, vista) = self.modificable(id).await?;
        let repetido = |a: &AttachmentView| a.file_name.as_deref() == Some(nombre);
        if vista.attachments.iter().flatten().any(repetido) {
            return Err(Fallo::Archivo(ArchivoMalo::Repetido));
        }
        let revision = cifrada.revision_date;
        let adjuntos = self.pm.vault().attachments();
        let datos = AttachmentView {
            id: None,
            url: None,
            size: None,
            size_name: None,
            file_name: Some(nombre.into()),
            key: None,
        };
        let r = adjuntos
            .encrypt_buffer(cifrada, datos, contenido)
            .map_err(Fallo::de)?;
        let peticion = CreateAttachmentRequest {
            key: r.attachment.key.context("falta la clave del adjunto")?,
            file_name: r.attachment.file_name.context("falta el nombre")?,
            file_size: r.contents.len() as u64,
            last_known_revision_date: revision,
        };
        let hueco = adjuntos
            .create_attachment(id, peticion)
            .await
            .map_err(Fallo::de)?;
        let subida = self.subir_adjunto(id, &hueco, r.contents).await;
        if subida.is_err() {
            // Sin su archivo, el adjunto no sirve.
            let _ = adjuntos.delete_attachment(id, hueco.attachment_id).await;
        }
        // Lo de despues solo pone al dia la copia local. Que falle no cambia lo que ha pasado.
        let _ = self.al_dia().await;
        subida
    }

    async fn subir_adjunto(
        &self,
        id: CipherId,
        hueco: &CreatedAttachment,
        cifrado: Vec<u8>,
    ) -> Resultado<()> {
        let c = self.configuracion();
        let cliente = &c.api_config.client;
        let peticion = match hueco.file_upload_type {
            AttachmentFileUploadType::Azure => {
                exigir_segura(&hueco.upload_url)?;
                let mut p = cliente
                    .put(&hueco.upload_url)
                    .header("x-ms-blob-type", "BlockBlob")
                    .header("content-type", "application/octet-stream");
                // La version con la que el servidor ha firmado la direccion.
                let url = reqwest::Url::parse(&hueco.upload_url).map_err(Fallo::de)?;
                if let Some((_, v)) = url.query_pairs().find(|(k, _)| k == "sv") {
                    p = p.header("x-ms-version", v.into_owned());
                }
                p.body(cifrado)
            }
            AttachmentFileUploadType::Direct => {
                let url = format!(
                    "{}/ciphers/{id}/attachment/{}",
                    c.api_config.base_path,
                    urlencode(&hueco.attachment_id)
                );
                let nombre = hueco.cifrado_del_nombre();
                let parte = reqwest::multipart::Part::bytes(cifrado)
                    .file_name(nombre)
                    .mime_str("application/octet-stream")
                    .map_err(Fallo::de)?;
                cliente
                    .post(url)
                    .with_extension(AuthRequired::Bearer)
                    .multipart(reqwest::multipart::Form::new().part("data", parte))
            }
        };
        process_with_empty_response(peticion)
            .await
            .map_err(Fallo::de)
    }

    /// Descarga y descifra un adjunto.
    pub async fn bajar_adjunto(
        &self,
        id: CipherId,
        adjunto: &str,
    ) -> Resultado<Zeroizing<Vec<u8>>> {
        self.exigir_abierta()?;
        let (cifrada, vista) = self.con_vista(id).await?;
        let datos = vista
            .attachments
            .into_iter()
            .flatten()
            .find(|a| a.id.as_deref() == Some(adjunto))
            .ok_or(Fallo::NoExiste)?;
        let adjuntos = self.pm.vault().attachments();
        let url = adjuntos
            .get_attachment_download_url(id, adjunto.into(), None)
            .await
            .map_err(Fallo::de)?;
        let cifrado = self.descargar(&url).await?;
        // Si llega cortado o cambiado, no se puede descifrar.
        adjuntos
            .decrypt_buffer(cifrada, datos, &cifrado)
            .map(Zeroizing::new)
            .map_err(|_| Fallo::Archivo(ArchivoMalo::Danado))
    }

    /// Sin la ficha de la cuenta: la direccion ya lleva su propio permiso.
    async fn descargar(&self, url: &str) -> Resultado<Vec<u8>> {
        exigir_segura(url)?;
        let c = self.configuracion();
        let r = c.api_config.client.get(url).send().await;
        let r = r.map_err(Fallo::de)?;
        match r.status().as_u16() {
            200..300 => {}
            404 => return Err(Fallo::NoExiste),
            n => return Err(anyhow!("el servidor no entrega el archivo ({n})").into()),
        }
        // Un corte a mitad del archivo.
        let datos = r.bytes().await.map_err(|_| Fallo::SinConexion)?;
        Ok(datos.into())
    }

    pub async fn borrar_adjunto(&self, id: CipherId, adjunto: &str) -> Resultado<()> {
        self.exigir_abierta()?;
        let _turno = self.turno.lock().await;
        self.modificable(id).await?;
        let adjuntos = self.pm.vault().attachments();
        let r = adjuntos.delete_attachment(id, adjunto.into()).await;
        let _ = self.al_dia().await;
        r.map(drop).map_err(Fallo::de)
    }

    /// Vuelve a cifrar con clave propia un adjunto muy antiguo.
    pub async fn renovar_adjunto(&self, id: CipherId, adjunto: &str) -> Resultado<()> {
        self.exigir_abierta()?;
        let _turno = self.turno.lock().await;
        self.refrescar(id).await?;
        self.recifrar(id, adjunto).await
    }

    pub(crate) async fn recifrar(&self, id: CipherId, adjunto: &str) -> Resultado<()> {
        self.modificable(id).await?;
        let adjuntos = self.pm.vault().attachments();
        let r = adjuntos.upgrade_attachment(id, adjunto.into()).await;
        let _ = self.al_dia().await;
        r.map(drop).map_err(Fallo::de)
    }
}

trait Hueco {
    fn cifrado_del_nombre(&self) -> String;
}

impl Hueco for CreatedAttachment {
    /// Como lo manda la app oficial: el nombre del archivo tambien va cifrado.
    fn cifrado_del_nombre(&self) -> String {
        let todos = self.cipher.attachments.iter().flatten();
        todos
            .filter(|a| a.id.as_deref() == Some(&self.attachment_id))
            .find_map(|a| a.file_name.as_ref().map(ToString::to_string))
            .unwrap_or_else(|| "data".into())
    }
}
