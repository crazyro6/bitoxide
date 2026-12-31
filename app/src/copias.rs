//! Exportar la caja fuerte a un archivo e importar los de otros programas.

use std::{path::PathBuf, rc::Rc, sync::Arc};

use nucleo::{
    Fallo, Formato, Fuera, Importacion, Lectura, Motivo, Origen, Resultado,
    boveda::{CipherType, FolderId},
};
use slint::{ModelRc, SharedString, VecModel};
use zeroize::Zeroizing;

use crate::{
    app::App,
    sistema::{self, Elegir},
    textos::{self, t},
};

/// Un archivo de contrasenas no llega ni de lejos.
const MAXIMO: u64 = 100 * 1024 * 1024;

const TIPOS: [(CipherType, &str); 8] = [
    (CipherType::Login, "typeLogin"),
    (CipherType::Card, "typeCard"),
    (CipherType::Identity, "typeIdentity"),
    (CipherType::SecureNote, "typeNote"),
    (CipherType::SshKey, "typeSshKey"),
    (CipherType::BankAccount, "typeBankAccount"),
    (CipherType::DriversLicense, "typeDriversLicense"),
    (CipherType::Passport, "typePassport"),
];

/// El archivo que se esta importando.
pub struct Importando {
    ruta: PathBuf,
    texto: Arc<Zeroizing<String>>,
    lista: Option<Importacion>,
    /// Un archivo de KeePass, que se abre y se importa de una vez.
    keepass: Option<Zeroizing<Vec<u8>>>,
}

/// El texto `clave` con el numero en su sitio.
pub fn con(clave: &str, n: usize) -> String {
    t(clave).replace("$N$", &n.to_string())
}

pub fn lineas(l: Vec<String>) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from_iter(l.into_iter().map(Into::into)))
}

fn motivo(m: &Motivo) -> String {
    match m {
        Motivo::Tipo => t("importSkipReasonUnsupportedType"),
        Motivo::LlaveSsh => t("importSkipReasonSshKeyParse"),
        Motivo::Ilegible => t("motivoIlegible"),
        Motivo::Dato(d) => format!("{} ({d})", t("motivoDato")),
        Motivo::Linea(l) => con("motivoLinea", *l),
    }
}

fn de_quien(o: Origen) -> String {
    match o {
        Origen::Bitwarden => "Bitwarden".into(),
        Origen::Chrome => t("origenChrome"),
        Origen::Firefox => "Firefox".into(),
        Origen::Safari => "Safari".into(),
        Origen::LastPass => "LastPass".into(),
        Origen::OnePassword => "1Password".into(),
        Origen::Dashlane => "Dashlane".into(),
        Origen::KeePassXc => "KeePassXC".into(),
        Origen::ProtonPass => "Proton Pass".into(),
    }
}

/// Lo que esta en la cuenta y no en el archivo, en frases.
fn lo_que_falta(f: &Fuera) -> Vec<String> {
    [
        (f.no_entendidas, "fueraNoEntendidas"),
        (f.incompletas, "fueraIncompletas"),
        (f.con_adjuntos, "fueraAdjuntos"),
        (f.de_organizacion, "fueraOrganizacion"),
        (f.papelera, "fueraPapelera"),
        (f.otros_tipos, "fueraTipos"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, c)| con(c, n))
    .collect()
}

impl App {
    /// Elige un archivo con la ventana de Windows. `luego` no se llama si se cancela.
    pub fn elegir(
        &self,
        que: Elegir,
        luego: impl FnOnce(&Rc<App>, PathBuf) + 'static,
        si_no: impl FnOnce(&Rc<App>) + 'static,
    ) {
        let en_pruebas = self.webs_abiertas.borrow().is_some();
        let de_prueba = self.archivo_de_prueba.borrow_mut().take();
        let ventana = sistema::ventana_activa();
        let elegir = async move {
            if en_pruebas {
                return de_prueba;
            }
            // Espera a la persona: no puede ocupar un hilo de los de trabajar.
            let hilo = tokio::task::spawn_blocking(move || sistema::elegir_archivo(ventana, &que));
            hilo.await.ok().flatten()
        };
        self.tarea(elegir, |app, r| match r {
            Some(ruta) => luego(app, ruta),
            None => si_no(app),
        });
    }

    fn resultado(&self, titulo: &str, bien: bool, texto: Vec<String>) {
        self.ver(|e| {
            e.set_ocupado(false);
            e.set_problema("".into());
            e.set_resultado_titulo(t(titulo).into());
            e.set_resultado_bien(bien);
            e.set_resultado(lineas(texto));
            e.set_dialogo("resultado".into());
        });
    }

    pub fn trabajando(&self, titulo: &str) {
        self.ver(|e| {
            e.set_ocupado(true);
            e.set_resultado_titulo(t(titulo).into());
            e.set_dialogo("trabajando".into());
        });
    }

    // -----------------------------------------------------------------------------------------
    // Exportar

    pub fn exportar_abrir(&self) {
        if self.impedido(|n| n.sin_exportar, "personalVaultExportPolicyInEffect") {
            return;
        }
        self.ver(|e| {
            e.set_problema("".into());
            e.set_exportar_formato(0);
            e.set_exportar_tipo(0);
            e.set_dialogo("exportar".into());
        });
    }

    pub fn exportar(&self, clave: SharedString, repetida: SharedString) {
        let (formato, tipo) = self.ver(|e| (e.get_exportar_formato(), e.get_exportar_tipo()));
        let formato = match (formato, tipo) {
            (0, 0) if clave.is_empty() => {
                return self.ver(|e| e.set_problema(t("faltaClaveArchivo").into()));
            }
            (0, 0) if clave != repetida => {
                let m = t("filePasswordConfirmationMismatch");
                return self.ver(|e| e.set_problema(m.into()));
            }
            (0, 0) => Formato::ConClave(clave.to_string().into()),
            (0, _) => Formato::DeLaCuenta,
            (1, _) => Formato::Json,
            (2, _) => Formato::Csv,
            _ => return self.exportar_tras_clave(None),
        };
        self.exportar_tras_clave(Some(formato));
    }

    /// `None` es el ZIP con los adjuntos.
    fn exportar_tras_clave(&self, formato: Option<Formato>) {
        *self.tras_clave.borrow_mut() = Some(Box::new(move |app| app.exportar_a(formato)));
        self.ver(|e| {
            e.set_problema("".into());
            e.set_dialogo("clave".into());
        });
    }

    fn exportar_a(&self, formato: Option<Formato>) {
        let (cifrado, extension) = match formato {
            Some(Formato::ConClave(_) | Formato::DeLaCuenta) => (true, "json"),
            Some(Formato::Json) => (false, "json"),
            Some(Formato::Csv) => (false, "csv"),
            None => (false, "zip"),
        };
        let hoy = chrono::Local::now().format("%Y%m%d%H%M%S");
        let nombre = t(if cifrado {
            "archivoCifrado"
        } else {
            "archivoSinCifrar"
        });
        let que = Elegir::Guardar {
            nombre: format!("{nombre}_{hoy}.{extension}"),
            extension: extension.into(),
        };
        self.trabajando("exportarTitulo");
        let escribir = move |app: &Rc<App>, ruta: PathBuf| {
            let Some(s) = app.sesion() else { return };
            let destino = ruta.clone();
            let trabajo = async move {
                let e = match formato {
                    Some(formato) => {
                        let e = s.exportar(formato).await?;
                        nucleo::guardar_archivo(&destino, &e.texto)?;
                        e
                    }
                    None => {
                        let (e, zip) = s.exportar_con_adjuntos().await?;
                        nucleo::guardar_archivo(&destino, &zip)?;
                        e
                    }
                };
                Ok((e.entradas, e.carpetas, e.fuera, e.al_dia))
            };
            app.tarea(trabajo, move |app, r: Resultado<_>| match r {
                Ok((entradas, carpetas, fuera, al_dia)) => {
                    let mut l = vec![
                        ruta.display().to_string(),
                        format!(
                            "{} · {}",
                            con("nEntradas", entradas),
                            con("nCarpetas", carpetas)
                        ),
                    ];
                    if !al_dia {
                        l.push(t("exportadaSinConexion"));
                    }
                    let falta = lo_que_falta(&fuera);
                    if !falta.is_empty() {
                        l.push(t("noVaEnElArchivo"));
                        l.extend(falta.into_iter().map(|f| format!("•  {f}")));
                    }
                    l.push(t(if cifrado {
                        "guardaLaClave"
                    } else {
                        "exportUnencryptedWarningDesc"
                    }));
                    app.resultado("exportSuccess", true, l);
                }
                Err(f) => app.fallo_copias("noExportado", &f),
            });
        };
        self.elegir(que, escribir, App::soltar_copias);
    }

    /// Deja la pantalla como estaba antes de abrir estos dialogos.
    fn soltar_copias(self: &Rc<Self>) {
        self.importando.take();
        self.ver(|e| e.set_ocupado(false));
        self.cancelar();
    }

    fn fallo_copias(&self, titulo: &str, f: &Fallo) {
        if matches!(f, Fallo::SesionCaducada | Fallo::Bloqueada) {
            return self.problema(f);
        }
        self.resultado(titulo, false, vec![textos::fallo(f)]);
    }

    // -----------------------------------------------------------------------------------------
    // Importar

    pub fn importar_abrir(&self) {
        let norma = "personalOwnershipPolicyInEffectImports";
        if self.impedido(|n| n.nada_personal.is_some(), norma) {
            return;
        }
        self.importando.take();
        self.ver(|e| {
            e.set_problema("".into());
            e.set_importar_paso(0);
            e.set_importar_archivo("".into());
            e.set_dialogo("importar".into());
        });
    }

    pub fn importar_elegir(&self) {
        self.ver(|e| {
            e.set_ocupado(true);
            e.set_problema("".into());
        });
        self.elegir(
            Elegir::Abrir,
            |app, ruta| {
                let de = ruta.clone();
                let leer = async move {
                    let mal = |e: std::io::Error| Fallo::Otro(e.into());
                    if std::fs::metadata(&de).map_err(mal)?.len() > MAXIMO {
                        return Err(Fallo::Archivo(nucleo::ArchivoMalo::Desconocido));
                    }
                    let datos = Zeroizing::new(std::fs::read(&de).map_err(mal)?);
                    if nucleo::es_de_keepass(&datos) {
                        return Ok((Zeroizing::default(), Some(datos)));
                    }
                    Ok((nucleo::leer_texto(&datos)?, None))
                };
                app.tarea(leer, |app, r| match r {
                    Ok((texto, keepass)) => {
                        let de_keepass = keepass.is_some();
                        let nombre = ruta.file_name().unwrap_or_default().to_string_lossy();
                        app.ver(|e| e.set_importar_archivo(nombre.as_ref().into()));
                        *app.importando.borrow_mut() = Some(Importando {
                            ruta,
                            texto: Arc::new(texto),
                            lista: None,
                            keepass,
                        });
                        if de_keepass {
                            return app.ver(|e| {
                                e.set_ocupado(false);
                                e.set_importar_paso(1);
                            });
                        }
                        app.importar_leer(None);
                    }
                    Err(f) => app.importar_mal(&f),
                });
            },
            |app| app.ver(|e| e.set_ocupado(false)),
        );
    }

    fn importar_mal(&self, f: &Fallo) {
        self.ver(|e| e.set_ocupado(false));
        self.problema(f);
    }

    pub fn importar_clave(&self, clave: SharedString) {
        if clave.is_empty() {
            return self.ver(|e| e.set_problema(t("faltaClaveArchivo").into()));
        }
        let clave = Zeroizing::new(String::from(clave));
        let keepass = self
            .importando
            .borrow()
            .as_ref()
            .and_then(|i| i.keepass.clone());
        let Some(datos) = keepass else {
            return self.importar_leer(Some(clave));
        };
        self.con_sesion(
            |s| async move { s.importar_keepass(datos, &clave).await },
            |app, r| {
                app.recargar();
                app.importado(r, 0);
            },
        );
    }

    fn importado(&self, r: nucleo::Importado, omitidas: usize) {
        let archivo = self.importando.take().map(|i| i.ruta.display().to_string());
        let mut l = vec![con("nImportadas", r.entradas)];
        if omitidas > 0 {
            l.push(con("nOmitidas", omitidas));
        }
        if r.faltan > 0 {
            l.push(con("importadasFaltan", r.faltan));
        }
        let archivo = archivo.unwrap_or_default();
        l.push(t("importDeleteFileTip").replace("$FILENAME$", &archivo));
        self.resultado("importSuccess", r.faltan == 0, l);
    }

    fn importar_leer(&self, clave: Option<Zeroizing<String>>) {
        let texto = self.importando.borrow().as_ref().map(|i| i.texto.clone());
        let Some(texto) = texto else { return };
        self.con_sesion(
            |s| async move {
                let clave = clave.as_deref().map(String::as_str);
                s.leer_importacion(&texto, clave).await
            },
            |app, r| match r {
                Lectura::FaltaClave => app.ver(|e| e.set_importar_paso(1)),
                Lectura::Lista(l) => app.importar_resumen(l),
            },
        );
    }

    fn importar_resumen(&self, l: Importacion) {
        let mut resumen = vec![format!(
            "{} · {} · {}",
            de_quien(l.origen),
            con("nEntradas", l.entradas()),
            con("nCarpetas", l.carpetas())
        )];
        let tipos = TIPOS.iter().map(|(tipo, n)| (l.de_tipo(*tipo), n));
        let tipos = tipos.filter(|(n, _)| *n > 0);
        resumen.extend(tipos.map(|(n, c)| format!("•  {}: {n}", t(c))));
        let omitidas = l.omitidas.iter();
        let omitidas = omitidas.map(|o| match &o.motivo {
            m @ Motivo::Linea(_) => motivo(m),
            m => format!("{}: {}", o.nombre, motivo(m)),
        });
        let mut destinos = vec![t("importarSinDestino")];
        destinos.extend(self.carpetas_sanas().into_iter().map(|(_, n)| n));
        self.ver(|e| {
            e.set_importar_resumen(lineas(resumen));
            e.set_importar_omitidas(lineas(omitidas.collect()));
            e.set_importar_destinos(lineas(destinos));
            e.set_importar_destino(0);
            e.set_importar_cuantas(i32::try_from(l.entradas()).unwrap_or(i32::MAX));
            e.set_importar_paso(2);
        });
        if let Some(i) = &mut *self.importando.borrow_mut() {
            i.lista = Some(l);
        }
    }

    fn carpetas_sanas(&self) -> Vec<(FolderId, String)> {
        let c = self.carpetas.borrow();
        let sanas = c.iter().filter(|c| !c.danada);
        sanas.map(|c| (c.id, c.nombre.clone())).collect()
    }

    pub fn importar(&self) {
        let elegida = usize::try_from(self.ver(|e| e.get_importar_destino())).unwrap_or(0);
        let nombre = self.ver(|e| {
            use slint::Model;
            e.get_importar_destinos().row_data(elegida)
        });
        // Por el nombre que se ve: la lista pudo cambiar mientras tanto.
        let destino = (elegida > 0).then(|| {
            let c = self.carpetas_sanas();
            let igual = |c: &&(FolderId, String)| Some(c.1.as_str()) == nombre.as_deref();
            c.iter().find(igual).map(|c| c.0)
        });
        if destino == Some(None) {
            return self.problema(&Fallo::NoExiste);
        }
        let i = self.importando.borrow();
        let Some(lista) = i.as_ref().and_then(|i| i.lista.clone()) else {
            return;
        };
        drop(i);
        let Some(s) = self.sesion() else { return };
        let omitidas = lista.omitidas.len();
        self.trabajando("importingTitle");
        let trabajo = async move { s.importar(lista, destino.flatten()).await };
        self.tarea(trabajo, move |app, r| {
            // Aunque falle puede haber cambiado algo.
            app.recargar();
            match r {
                Ok(r) => app.importado(r, omitidas),
                Err(f) => {
                    app.importando.take();
                    app.fallo_copias("importError", &f);
                }
            }
        });
    }
}
