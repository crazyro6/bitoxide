//! Archivar, adjuntos y envios (Bitwarden Send).

use std::{future::Future, path::PathBuf, rc::Rc, sync::Arc};

use chrono::{DateTime, TimeDelta, Utc};
use nucleo::{
    ArchivoMalo, Envio, Envios, Fallo, Resultado, Sesion,
    boveda::{AttachmentView, CipherId},
    envio::{
        AuthEdit, AuthType, SendAddRequest, SendAuthType, SendEditRequest, SendFileView,
        SendTextView, SendType, SendViewType,
    },
};
use slint::{Model, ModelRc, SharedString, VecModel};
use zeroize::Zeroizing;

use crate::{
    Adjunto, FilaEnvio,
    app::App,
    boveda::sin_acentos,
    copias::{con, lineas},
    sistema::{self, Elegir},
    textos::{self, t},
};

/// Horas hasta que se borra un envio.
const PLAZOS: [i64; 7] = [1, 24, 2 * 24, 3 * 24, 7 * 24, 14 * 24, 30 * 24];
const PLAZO_NORMAL: i32 = 4;

const CUALQUIERA: i32 = 0;
const CON_CORREO: i32 = 1;
const CON_CLAVE: i32 = 2;

/// El envio que se esta creando o modificando.
pub struct EnvioAbierto {
    /// `None` si es nuevo.
    pub antes: Option<Envio>,
    archivo: Option<PathBuf>,
    /// Como estaba el formulario al abrirlo, para saber si hay cambios.
    huella: String,
}

async fn leer_archivo(ruta: PathBuf) -> Resultado<Zeroizing<Vec<u8>>> {
    let leer = move || {
        medir(&ruta)?;
        let datos = std::fs::read(&ruta).map_err(|e| Fallo::Otro(e.into()))?;
        Ok(Zeroizing::new(datos))
    };
    let r = tokio::task::spawn_blocking(leer).await;
    r.map_err(|e| Fallo::Otro(e.into()))?
}

fn medir(ruta: &std::path::Path) -> Resultado<u64> {
    let datos = std::fs::metadata(ruta).map_err(|e| Fallo::Otro(e.into()))?;
    if datos.len() > nucleo::MAXIMO_ARCHIVO {
        return Err(Fallo::Archivo(ArchivoMalo::Grande));
    }
    Ok(datos.len())
}

fn peso(bytes: u64) -> String {
    let b = bytes as f64;
    match bytes {
        0..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{:.1} KB", b / 1024.),
        _ => format!("{:.1} MB", b / 1_048_576.),
    }
}

fn nombre_de(ruta: &std::path::Path) -> String {
    let nombre = ruta.file_name().unwrap_or_default();
    nombre.to_string_lossy().into_owned()
}

fn hora(f: DateTime<Utc>) -> String {
    let f = f.with_timezone(&chrono::Local);
    f.format("%d/%m/%Y %H:%M").to_string()
}

/// Separados por comas, espacios o lineas. `None` si alguno no parece un correo.
fn correos(texto: &str) -> Option<Vec<String>> {
    let trozos = texto.split(|c: char| c == ',' || c == ';' || c.is_whitespace());
    let todos: Vec<String> = trozos
        .filter(|c| !c.is_empty())
        .map(str::to_lowercase)
        .collect();
    let bien = |c: &String| {
        c.split_once('@')
            .is_some_and(|(a, b)| !a.is_empty() && b.contains('.') && !b.contains('@'))
    };
    (!todos.is_empty() && todos.iter().all(bien)).then_some(todos)
}

impl App {
    /// Como `con_sesion`, para lo que puede tardar: tapa la ventana hasta que acaba.
    fn con_calma<T, F>(
        &self,
        titulo: &str,
        trabajo: impl FnOnce(Arc<Sesion>) -> F,
        luego: impl FnOnce(&Rc<App>, T) + 'static,
    ) where
        T: Send + 'static,
        F: Future<Output = Resultado<T>> + Send + 'static,
    {
        let Some(s) = self.sesion() else { return };
        self.trabajando(titulo);
        self.ver(|e| e.set_problema("".into()));
        self.tarea(trabajo(s), |app, r| {
            app.ver(|e| {
                e.set_ocupado(false);
                e.set_dialogo("".into());
            });
            match r {
                Ok(r) => luego(app, r),
                Err(f) => app.problema(&f),
            }
        });
    }

    fn sin_premium(&self) -> bool {
        let falta = !self.ver(|e| e.get_premium());
        if falta {
            self.ver(|e| e.set_problema(t("premiumRequiredDesc").into()));
        }
        falta
    }

    // -----------------------------------------------------------------------------------------
    // Archivar

    pub fn archivar(&self) {
        let Some(id) = self.id_abierta() else { return };
        if self.sin_premium() {
            return;
        }
        let texto = "archiveItemDialogContent";
        self.preguntar("archiveItem", texto, "archiveVerb", false, move |app| {
            app.con_sesion(
                move |s| async move { s.archivar(vec![id]).await },
                |app, ()| app.hecho("itemArchiveToast"),
            );
        });
    }

    pub fn desarchivar(&self) {
        let Some(id) = self.id_abierta() else { return };
        self.con_sesion(
            move |s| async move { s.desarchivar(vec![id]).await },
            |app, ()| app.hecho("itemUnarchivedToast"),
        );
    }

    // -----------------------------------------------------------------------------------------
    // Adjuntos

    pub fn poner_adjuntos(&self, adjuntos: Option<&Vec<AttachmentView>>) {
        let filas = adjuntos.into_iter().flatten().filter_map(|a| {
            Some(Adjunto {
                id: a.id.as_ref()?.into(),
                nombre: a.file_name.as_deref().unwrap_or_default().into(),
                peso: a.size_name.as_deref().unwrap_or_default().into(),
                antiguo: a.key.is_none(),
            })
        });
        let filas = ModelRc::new(VecModel::from_iter(filas));
        self.ver(|e| e.set_adjuntos(filas));
    }

    fn adjunto(&self, id: &str) -> Option<(CipherId, Adjunto)> {
        let de = self.id_abierta()?;
        let a = self.ver(|e| e.get_adjuntos()).iter().find(|a| a.id == id)?;
        Some((de, a))
    }

    pub fn adjunto_anadir(&self) {
        let Some(id) = self.id_abierta() else { return };
        if self.sin_premium() {
            return;
        }
        self.ver(|e| e.set_problema("".into()));
        let subir = move |app: &Rc<App>, ruta: PathBuf| {
            // Mientras se elegia el archivo se ha pasado a otra entrada.
            if app.id_abierta() != Some(id) {
                return;
            }
            let trabajo = move |s: Arc<Sesion>| async move {
                let nombre = nombre_de(&ruta);
                let datos = leer_archivo(ruta).await?;
                s.adjuntar(id, &nombre, &datos).await
            };
            app.con_calma("addAttachment", trabajo, |app, ()| {
                app.recargar();
                app.avisar(&t("attachmentSaved"));
            });
        };
        self.elegir(Elegir::Cualquiera, subir, |_| {});
    }

    pub fn adjunto_bajar(&self, adjunto: SharedString) {
        let Some((id, a)) = self.adjunto(&adjunto) else {
            return;
        };
        let nombre = sistema::nombre_seguro(&a.nombre);
        let extension = nombre.rsplit_once('.').map(|(_, e)| e.to_owned());
        let que = Elegir::Guardar {
            nombre,
            extension: extension.unwrap_or_default(),
        };
        self.ver(|e| e.set_problema("".into()));
        let bajar = move |app: &Rc<App>, ruta: PathBuf| {
            let trabajo = move |s: Arc<Sesion>| async move {
                let datos = s.bajar_adjunto(id, &adjunto).await?;
                nucleo::guardar_archivo(&ruta, &datos)
            };
            app.con_calma("download", trabajo, |app, ()| {
                app.avisar(&t("adjuntoBajado"));
            });
        };
        self.elegir(que, bajar, |_| {});
    }

    pub fn adjunto_borrar(&self, adjunto: SharedString) {
        let Some((id, _)) = self.adjunto(&adjunto) else {
            return;
        };
        let texto = "deleteAttachmentConfirmation";
        self.preguntar("deleteAttachment", texto, "delete", true, move |app| {
            app.con_sesion(
                move |s| async move { s.borrar_adjunto(id, &adjunto).await },
                |app, ()| {
                    app.recargar();
                    app.avisar(&t("deletedAttachment"));
                },
            );
        });
    }

    pub fn adjunto_renovar(&self, adjunto: SharedString) {
        let Some((id, _)) = self.adjunto(&adjunto) else {
            return;
        };
        let trabajo = move |s: Arc<Sesion>| async move { s.renovar_adjunto(id, &adjunto).await };
        self.con_calma("fixEncryption", trabajo, |app, ()| {
            app.recargar();
            app.avisar(&t("attachmentSaved"));
        });
    }

    // -----------------------------------------------------------------------------------------
    // Envios: la lista

    pub fn recibir_envios(&self, e: Envios) {
        let mut envios = e.envios;
        envios.sort_by_key(|e| sin_acentos(&e.vista.name));
        *self.envios.borrow_mut() = envios;
        self.ver(|v| v.set_envios_no_entendidos(e.no_entendidos as i32));
        self.poner_envios();
        // El que se esta viendo se pone al dia, salvo que se perdiera algo escrito.
        let abierto = self.id_envio();
        if let Some(id) = abierto
            && !self.hay_cambios()
        {
            let fecha = |e: &Envio| e.vista.revision_date;
            let antes = self.envio_abierto.borrow().as_ref().and_then(|e| {
                let a = e.antes.as_ref()?;
                Some(fecha(a))
            });
            match self.envio(&id) {
                Some(e) if Some(fecha(&e)) == antes => {}
                Some(e) => self.abrir_envio(Some(e), false),
                None => self.soltar_panel(),
            }
        }
    }

    pub fn poner_envios(&self) {
        let texto = sin_acentos(self.ver(|e| e.get_texto_envios()).trim());
        let palabras: Vec<&str> = texto.split_whitespace().collect();
        let ahora = Utc::now();
        let envios = self.envios.borrow();
        let filas = envios.iter().filter_map(|e| {
            let v = &e.vista;
            let nombre = sin_acentos(&v.name);
            if !palabras.iter().all(|p| nombre.contains(p)) {
                return None;
            }
            let mut detalle = format!("{}: {}", t("seBorra"), hora(v.deletion_date));
            let avisos = [
                (v.has_password, "conClave"),
                (v.auth_type == AuthType::Email, "specificPeople"),
                (v.expiration_date.is_some_and(|f| f <= ahora), "expired"),
                (
                    v.max_access_count.is_some_and(|m| v.access_count >= m),
                    "maxAccessCountReached",
                ),
                (v.disabled, "disabled"),
            ];
            for (_, a) in avisos.iter().filter(|a| a.0) {
                detalle += &format!(" · {}", t(a));
            }
            Some(FilaEnvio {
                id: v.id?.to_string().into(),
                nombre: (&v.name).into(),
                detalle: detalle.into(),
                de_archivo: v.r#type == SendType::File,
            })
        });
        let filas = ModelRc::new(VecModel::from_iter(filas));
        self.ver(|e| e.set_envios(filas));
    }

    fn envio(&self, id: &str) -> Option<Envio> {
        let envios = self.envios.borrow();
        let e = envios
            .iter()
            .find(|e| e.vista.id.is_some_and(|i| i.to_string() == id));
        e.cloned()
    }

    fn id_envio(&self) -> Option<String> {
        let abierto = self.envio_abierto.borrow();
        let antes = abierto.as_ref()?.antes.as_ref()?;
        Some(antes.vista.id?.to_string())
    }

    pub fn envio_copiar(&self, id: SharedString) {
        if let Some(e) = self.envio(&id) {
            self.copiar(&e.enlace);
        }
    }

    pub fn envio_borrar(&self, id: SharedString) {
        let Some(id_envio) = self.envio(&id).and_then(|e| e.vista.id) else {
            return;
        };
        let texto = "deleteSendPermanentConfirmation";
        self.preguntar("deleteSend", texto, "delete", true, move |app| {
            app.con_sesion(
                move |s| async move { s.borrar_envio(id_envio).await },
                move |app, ()| {
                    if app.id_envio().as_deref() == Some(&*id) {
                        app.soltar_panel();
                    }
                    app.recargar();
                    app.avisar(&t("deletedSend"));
                },
            );
        });
    }

    // -----------------------------------------------------------------------------------------
    // Envios: el formulario

    pub fn envio_nuevo(&self, de_archivo: bool) {
        if self.impedido(|n| n.sin_envios, "sendDisabledWarning") {
            return;
        }
        self.si_no_hay_cambios(move |app| {
            app.soltar_panel();
            app.ver(|e| {
                e.set_seccion("envios".into());
                e.set_envio_de_archivo(de_archivo);
            });
            if !de_archivo || !app.sin_premium() {
                app.abrir_envio(None, de_archivo);
            }
        });
    }

    pub fn envio_ver(&self, id: SharedString) {
        if self.id_envio().as_deref() == Some(&*id) {
            return;
        }
        self.si_no_hay_cambios(move |app| {
            app.soltar_panel();
            if let Some(e) = app.envio(&id) {
                app.abrir_envio(Some(e), false);
            }
        });
    }

    fn abrir_envio(&self, antes: Option<Envio>, de_archivo: bool) {
        let mut plazos: Vec<String> = PLAZOS
            .iter()
            .map(|h| match h {
                1 => t("oneHour"),
                24 => t("oneDay"),
                h => con("nDias", (h / 24) as usize),
            })
            .collect();
        if let Some(e) = &antes {
            plazos.insert(0, hora(e.vista.deletion_date));
        }
        let v = antes.as_ref().map(|a| &a.vista);
        let texto = v.and_then(|v| v.text.as_ref());
        let archivo = v.and_then(|v| v.file.as_ref()).map(|f| {
            let peso = f.size_name.as_deref().unwrap_or_default();
            format!("{} ({peso})", f.file_name)
        });
        let quien = v.map_or(CUALQUIERA, |v| match v.auth_type {
            AuthType::Email => CON_CORREO,
            _ if v.has_password => CON_CLAVE,
            _ => CUALQUIERA,
        });
        self.ver(|e| {
            e.set_problema("".into());
            e.set_conflicto(false);
            e.set_titulo_panel(
                t(if v.is_some() {
                    "editSend"
                } else {
                    "createSend"
                })
                .into(),
            );
            e.set_elegida(
                v.and_then(|v| v.id)
                    .map_or_else(SharedString::default, |i| i.to_string().into()),
            );
            e.set_envio_enlace(
                antes
                    .as_ref()
                    .map(|a| &*a.enlace)
                    .unwrap_or_default()
                    .into(),
            );
            e.set_envio_de_archivo(v.map_or(de_archivo, |v| v.r#type == SendType::File));
            e.set_envio_solo_lectura(
                antes
                    .as_ref()
                    .and_then(|a| a.solo_lectura)
                    .map(|m| {
                        t(if m.contains("entrada") {
                            "envioDeEntrada"
                        } else {
                            "soloLecturaDanada"
                        })
                    })
                    .unwrap_or_default()
                    .into(),
            );
            // Los que ya hay solo se pueden copiar y borrar.
            if e.get_sin_envios() {
                e.set_envio_solo_lectura(t("sendDisabledWarning").into());
            }
            e.set_envio_nombre(v.map(|v| &*v.name).unwrap_or_default().into());
            let contenido = texto.and_then(|t| t.text.as_deref());
            e.set_envio_texto(contenido.unwrap_or_default().into());
            e.set_envio_oculto(texto.is_some_and(|t| t.hidden));
            e.set_envio_archivo(archivo.unwrap_or_default().into());
            e.set_envio_plazos(lineas(plazos));
            e.set_envio_plazo(if v.is_some() { 0 } else { PLAZO_NORMAL });
            e.set_envio_quien(quien);
            e.set_envio_protegido(quien);
            e.set_envio_correos(v.map(|v| v.emails.join(", ")).unwrap_or_default().into());
            e.set_envio_clave("".into());
            let maximo = v.and_then(|v| v.max_access_count).map(|m| m.to_string());
            e.set_envio_maximo(maximo.unwrap_or_default().into());
            e.set_envio_usos(v.map_or(0, |v| v.access_count) as i32);
            let ocultar = v.is_some_and(|v| v.hide_email) && !e.get_envio_con_correo();
            e.set_envio_ocultar_correo(ocultar);
            let nota = v.and_then(|v| v.notes.as_deref());
            e.set_envio_nota(nota.unwrap_or_default().into());
            e.set_panel("envio".into());
        });
        *self.envio_abierto.borrow_mut() = Some(EnvioAbierto {
            antes,
            archivo: None,
            huella: String::new(),
        });
        let huella = self.huella_envio();
        if let Some(e) = &mut *self.envio_abierto.borrow_mut() {
            e.huella = huella;
        }
    }

    fn huella_envio(&self) -> String {
        let archivo = self
            .envio_abierto
            .borrow()
            .as_ref()
            .and_then(|e| e.archivo.clone());
        self.ver(|e| {
            format!(
                "{archivo:?}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}",
                e.get_envio_nombre(),
                e.get_envio_texto(),
                e.get_envio_oculto(),
                e.get_envio_plazo(),
                e.get_envio_quien(),
                e.get_envio_correos(),
                e.get_envio_clave(),
                e.get_envio_maximo(),
                e.get_envio_ocultar_correo(),
                e.get_envio_nota(),
            )
        })
    }

    pub fn envio_con_cambios(&self) -> bool {
        let antes = self
            .envio_abierto
            .borrow()
            .as_ref()
            .map(|e| e.huella.clone());
        antes.is_some_and(|a| a != self.huella_envio())
    }

    pub fn envio_elegir(&self) {
        self.elegir(
            Elegir::Cualquiera,
            |app, ruta| match medir(&ruta) {
                Ok(bytes) => {
                    if let Some(e) = &mut *app.envio_abierto.borrow_mut() {
                        let nombre = format!("{} ({})", nombre_de(&ruta), peso(bytes));
                        app.ver(|v| {
                            v.set_envio_archivo(nombre.into());
                            v.set_problema("".into());
                        });
                        e.archivo = Some(ruta);
                    }
                }
                Err(f) => app.problema(&f),
            },
            |_| {},
        );
    }

    /// Lo que falta o esta mal en el formulario, o quien va a poder verlo.
    fn revisar_envio(
        &self,
        nuevo: bool,
        archivo: bool,
    ) -> Result<Option<SendAuthType>, &'static str> {
        self.ver(|e| {
            if e.get_envio_nombre().trim().is_empty() {
                return Err("nameRequired");
            }
            if e.get_envio_de_archivo() {
                if nuevo && !archivo {
                    return Err("selectFile");
                }
            } else if e.get_envio_texto().is_empty() {
                return Err("faltaTexto");
            }
            let maximo = e.get_envio_maximo();
            let maximo = maximo.trim();
            if !maximo.is_empty() && !maximo.parse::<i32>().is_ok_and(|n| n > 0) {
                return Err("maximoMal");
            }
            let (quien, antes) = (e.get_envio_quien(), e.get_envio_protegido());
            match quien {
                CON_CORREO => {
                    if !e.get_premium() {
                        return Err("premiumRequiredDesc");
                    }
                    let emails = correos(&e.get_envio_correos()).ok_or("correosMal")?;
                    Ok(Some(SendAuthType::Emails { emails }))
                }
                // La contrasena que tenia no se puede ver, solo quitar.
                CON_CLAVE if antes == CON_CLAVE => Ok(None),
                CON_CLAVE if e.get_envio_clave().is_empty() => Err("faltaClaveEnvio"),
                CON_CLAVE => Ok(Some(SendAuthType::Password {
                    password: e.get_envio_clave().into(),
                })),
                _ if nuevo => Ok(Some(SendAuthType::None)),
                _ => Ok(None),
            }
        })
    }

    pub fn envio_guardar(&self) {
        let (ocupado, conflicto) = self.ver(|e| (e.get_ocupado(), e.get_conflicto()));
        if ocupado || conflicto {
            return;
        }
        let (antes, archivo) = match &*self.envio_abierto.borrow() {
            Some(e) => (e.antes.clone(), e.archivo.clone()),
            None => return,
        };
        if antes.is_some() && !self.envio_con_cambios() {
            return self.soltar_panel();
        }
        let auth = match self.revisar_envio(antes.is_none(), archivo.is_some()) {
            Ok(a) => a,
            Err(f) => return self.ver(|e| e.set_problema(t(f).into())),
        };
        let nuevo = self.ver(|e| {
            let nota = e.get_envio_nota();
            let plazo = usize::try_from(e.get_envio_plazo()).unwrap_or(0);
            // Al modificar, la primera opcion es dejar la fecha que tenia.
            let borrado = match &antes {
                Some(a) if plazo == 0 => a.vista.deletion_date,
                Some(_) => Utc::now() + TimeDelta::hours(PLAZOS[plazo - 1]),
                None => Utc::now() + TimeDelta::hours(PLAZOS[plazo]),
            };
            let contenido = if e.get_envio_de_archivo() {
                let suyo = antes.as_ref().and_then(|a| a.vista.file.clone());
                SendViewType::File(suyo.unwrap_or(SendFileView {
                    id: None,
                    file_name: archivo.as_deref().map(nombre_de).unwrap_or_default(),
                    size: None,
                    size_name: None,
                }))
            } else {
                SendViewType::Text(SendTextView {
                    text: Some(e.get_envio_texto().into()),
                    hidden: e.get_envio_oculto(),
                })
            };
            SendAddRequest {
                name: e.get_envio_nombre().trim().into(),
                notes: (!nota.is_empty()).then(|| nota.into()),
                view_type: contenido,
                max_access_count: e.get_envio_maximo().trim().parse().ok(),
                disabled: antes.as_ref().is_some_and(|a| a.vista.disabled),
                hide_email: e.get_envio_ocultar_correo(),
                deletion_date: borrado,
                expiration_date: Some(borrado),
                auth: auth.clone().unwrap_or(SendAuthType::None),
            }
        });
        let Some(antes) = antes else {
            let trabajo = move |s: Arc<Sesion>| async move {
                let datos = match archivo {
                    Some(ruta) => Some(leer_archivo(ruta).await?.to_vec()),
                    None => None,
                };
                s.crear_envio(nuevo, datos).await
            };
            return self.con_calma("createSend", trabajo, |app, e| {
                app.envio_guardado(e, "createdSend");
            });
        };
        let mut fecha = nuevo.expiration_date;
        if nuevo.deletion_date == antes.vista.deletion_date {
            fecha = antes.vista.expiration_date;
        }
        let cambio = SendEditRequest {
            name: nuevo.name,
            notes: nuevo.notes,
            view_type: nuevo.view_type,
            max_access_count: nuevo.max_access_count,
            disabled: nuevo.disabled,
            hide_email: nuevo.hide_email,
            deletion_date: nuevo.deletion_date,
            expiration_date: fecha,
            auth: auth.map_or(AuthEdit::Preserve, |auth| AuthEdit::Set { auth }),
        };
        self.con_sesion(
            move |s| async move { s.editar_envio(&antes.vista, cambio).await },
            |app, e| app.envio_guardado(e, "editedSend"),
        );
    }

    /// Se queda abierto, con su enlace a la vista para copiarlo.
    fn envio_guardado(&self, e: Envio, aviso: &str) {
        self.abrir_envio(Some(e), false);
        self.recargar();
        self.avisar(&t(aviso));
    }

    /// Quita la contrasena o la lista de correos.
    pub fn envio_abrir_a_todos(&self) {
        self.si_no_hay_cambios(|app| {
            let antes = {
                let abierto = app.envio_abierto.borrow();
                abierto.as_ref().and_then(|e| e.antes.clone())
            };
            let Some(antes) = antes else { return };
            let titulo = if antes.vista.has_password {
                "removePassword"
            } else {
                "quitarCorreos"
            };
            app.preguntar(titulo, "abrirATodos", "remove", true, move |app| {
                app.con_sesion(
                    move |s| async move { s.abrir_envio_a_todos(&antes.vista).await },
                    |app, e| app.envio_guardado(e, "editedSend"),
                );
            });
        });
    }

    /// Tras un conflicto: se ensena el envio como lo dejo el otro equipo.
    pub fn envio_ver_nuevo(&self) {
        let Some(id) = self.id_envio() else { return };
        self.con_sesion(
            |s| async move { s.envios().await },
            move |app, e| {
                app.soltar_panel();
                app.recibir_envios(e);
                match app.envio(&id) {
                    Some(e) => app.abrir_envio(Some(e), false),
                    None => app.avisar(&textos::fallo(&Fallo::NoExiste)),
                }
            },
        );
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn los_correos_se_separan_y_se_revisan() {
        let c = correos(" Ana@Example.test, eva@example.test;\nluz@example.test ");
        assert_eq!(
            c.unwrap().join(" "),
            "ana@example.test eva@example.test luz@example.test"
        );
        for mal in [
            "",
            " , ",
            "ana",
            "ana@",
            "@example.test",
            "ana@casa",
            "a@b.c, eva",
        ] {
            assert!(correos(mal).is_none(), "{mal}");
        }
    }
}
