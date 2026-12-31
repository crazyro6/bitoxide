//! Entrar, segundo paso, permiso de otro dispositivo, bloqueo y avisos del servidor.

use std::{rc::Rc, sync::Arc, time::Duration};

use nucleo::{Aviso, Fallo, Metodo, Nucleo, Paso, Servidor, Sesion, Sincronizacion};
use slint::{ModelRc, SharedString, VecModel};
use tokio::sync::Mutex;

use crate::{app::App, sistema, textos, textos::t};

impl App {
    pub fn abrir_datos(&self) {
        let nucleo = match Nucleo::abrir(&self.carpeta) {
            Ok(n) => n,
            Err(f) => {
                self.pantalla("error");
                return self.problema(&f);
            }
        };
        let cuentas = nucleo.cuentas();
        *self.nucleo.borrow_mut() = Some(nucleo);
        self.escuchar_al_navegador();
        self.poner_ssh();
        self.poner_autoescritura();
        self.buscar_version(false);
        let (buenas, malas): (Vec<_>, Vec<_>) = match cuentas {
            Ok(c) => c.into_iter().partition(Result::is_ok),
            Err(f) => {
                self.pantalla("error");
                return self.problema(&f);
            }
        };
        let buenas: Vec<_> = buenas.into_iter().flatten().collect();
        let ninguna = buenas.is_empty();
        self.poner_guardadas(buenas);
        if !malas.is_empty() {
            let texto = t("cuentaIlegible");
            if ninguna {
                self.ver(|e| e.set_problema(texto.into()));
            } else {
                self.avisar(&texto);
            }
        }
    }

    pub fn pantalla(&self, cual: &str) {
        self.ver(|e| {
            e.set_ocupado(false);
            e.set_problema("".into());
            e.set_pantalla(cual.into());
        });
    }

    pub fn datos_cuenta(&self, correo: &str, servidor: &Servidor) {
        self.ver(|e| {
            e.set_correo(correo.into());
            e.set_servidor(servidor.nombre().into());
            e.set_usuario_correo(correo.into());
        });
        *self.servidor.borrow_mut() = Some(servidor.clone());
    }

    fn servidor_elegido(&self) -> Option<Servidor> {
        let (donde, direccion) = self.ver(|e| (e.get_donde(), e.get_direccion()));
        let servidor = match donde {
            0 => Ok(Servidor::bitwarden_com()),
            1 => Ok(Servidor::bitwarden_eu()),
            _ => Servidor::propio(&direccion),
        };
        {
            let mut a = self.ajustes.borrow_mut();
            a.donde = donde;
            a.direccion = direccion.into();
        }
        match servidor {
            Ok(s) => Some(s),
            Err(_) => {
                self.ver(|e| e.set_problema(t("direccionMal").into()));
                None
            }
        }
    }

    fn empezar_a_entrar(&self) -> Option<(Nucleo, Servidor)> {
        let servidor = self.servidor_elegido()?;
        let nucleo = self.nucleo.borrow().clone()?;
        self.ver(|e| {
            e.set_problema("".into());
            e.set_ocupado(true);
        });
        *self.servidor.borrow_mut() = Some(servidor.clone());
        Some((nucleo, servidor))
    }

    pub fn falta(&self, clave: &str) {
        self.ver(|e| e.set_problema(t(clave).into()));
    }

    fn falta_y_libre(&self, clave: &str) {
        self.ver(|e| e.set_ocupado(false));
        self.falta(clave);
    }

    pub fn entrar(&self, quien: SharedString, secreto: SharedString, clave: SharedString) {
        let con_api = self.ver(|e| e.get_con_que()) == 1;
        if quien.trim().is_empty() || (con_api && secreto.trim().is_empty()) {
            return self.falta(if con_api {
                "faltaClaveApi"
            } else {
                "emailRequired"
            });
        }
        if clave.is_empty() {
            return self.falta("masterPasswordRequired");
        }
        let Some((nucleo, servidor)) = self.empezar_a_entrar() else {
            return;
        };
        if con_api {
            let trabajo = async move {
                let s = nucleo.entrar_con_clave_api(&servidor, &quien, &secreto, &clave);
                Ok(Paso::Dentro(Box::new(s.await?)))
            };
            self.tarea(trabajo, App::tras_paso);
        } else {
            self.ver(|e| e.set_correo(quien.trim().into()));
            if self.ya_anadida(&quien, &servidor) {
                return self.falta_y_libre("cuentaYaAnadida");
            }
            let trabajo = async move { nucleo.entrar(&servidor, quien.trim(), &clave).await };
            self.tarea(trabajo, App::tras_paso);
        }
    }

    fn tras_paso(app: &Rc<App>, r: Result<Paso, Fallo>) {
        app.ver(|e| e.set_ocupado(false));
        match r {
            Ok(Paso::Dentro(s)) => app.dentro(Arc::new(*s)),
            Ok(Paso::FaltaCodigo(p)) => {
                app.pantalla("codigo");
                app.poner_metodos(p.metodos());
                *app.pendiente.borrow_mut() = Some(Arc::new(Mutex::new(*p)));
                app.cambiar_metodo();
            }
            Ok(Paso::FaltaClave(p)) => {
                app.pantalla("clave");
                *app.por_abrir.borrow_mut() = Some(Arc::new(*p));
            }
            // Con la clave API no se sabe de quien es hasta el final.
            Err(Fallo::EnUso) => app.falta("cuentaYaAnadida"),
            Err(f) => app.problema(&f),
        }
    }

    fn poner_metodos(&self, metodos: &[Metodo]) {
        let nombres = metodos.iter().map(|m| {
            SharedString::from(t(match m {
                Metodo::App => "enterTheCodeFromYourAuthenticatorApp",
                Metodo::Correo => "metodoCorreo",
                Metodo::YubiKey => "metodoYubiKey",
                Metodo::Llave => "securityKeyWebAuthn",
                Metodo::Duo => "metodoDuo",
                Metodo::DuoEmpresa => "metodoDuoEmpresa",
                Metodo::Recuperacion => "recoveryCodeTitle",
                Metodo::DispositivoNuevo => "metodoDispositivoNuevo",
            }))
        });
        let nombres = ModelRc::new(VecModel::from(nombres.collect::<Vec<_>>()));
        self.ver(|e| {
            e.set_metodos(nombres);
            e.set_metodo(0);
        });
    }

    pub fn metodo(&self) -> usize {
        usize::try_from(self.ver(|e| e.get_metodo())).unwrap_or(0)
    }

    /// Al elegir el correo como metodo, o al pedir que se mande otra vez, el servidor lo manda.
    pub fn cambiar_metodo(&self) {
        let Some(p) = self.pendiente.borrow().clone() else {
            return;
        };
        let puesto = self.metodo();
        let trabajo = async move {
            let p = p.lock().await;
            let metodo = p.metodos().get(puesto).copied();
            let r = match metodo {
                Some(Metodo::Correo) => p.enviar_correo().await,
                _ => Ok(()),
            };
            (metodo, r)
        };
        self.tarea(trabajo, |app, (metodo, r)| {
            let correo = metodo == Some(Metodo::Correo);
            app.ver(|e| {
                e.set_metodo_correo(correo);
                e.set_metodo_llave(metodo == Some(Metodo::Llave));
                let duo = [Metodo::Duo, Metodo::DuoEmpresa]
                    .map(Some)
                    .contains(&metodo);
                e.set_metodo_duo(duo);
                e.set_metodo_recuperacion(metodo == Some(Metodo::Recuperacion));
            });
            match r {
                Ok(()) if correo => app.avisar(&t("correoEnviado")),
                Ok(()) => {}
                Err(f) => app.problema(&f),
            }
        });
    }

    pub fn responder(&self, codigo: SharedString, recordar: bool) {
        let Some(p) = self.pendiente.borrow().clone() else {
            return;
        };
        if codigo.trim().is_empty() {
            return self.falta("verificationCodeRequired");
        }
        self.ver(|e| {
            e.set_ocupado(true);
            e.set_problema("".into());
        });
        let puesto = self.metodo();
        let trabajo = async move {
            let mut p = p.lock().await;
            let Some(metodo) = p.metodos().get(puesto).copied() else {
                return Err(Fallo::NoExiste);
            };
            let r = p.responder(metodo, &codigo, recordar).await?;
            Ok((r, p.metodos().to_vec()))
        };
        self.tarea(trabajo, App::tras_codigo);
    }

    fn tras_codigo(app: &Rc<App>, r: Result<(Option<Paso>, Vec<Metodo>), Fallo>) {
        app.ver(|e| e.set_ocupado(false));
        match r {
            Ok((Some(paso), _)) => App::tras_paso(app, Ok(paso)),
            // Falta otro mas: pasa si a la vez hay segundo paso y equipo nuevo.
            Ok((None, metodos)) => {
                app.poner_metodos(&metodos);
                app.ver(|e| e.set_problema(t("faltaOtroCodigo").into()));
                app.cambiar_metodo();
            }
            Err(f) => app.problema(&f),
        }
    }

    /// La ventana para tocar la llave es de Windows: aqui solo se espera.
    pub fn usar_llave(&self, recordar: bool) {
        let Some(p) = self.pendiente.borrow().clone() else {
            return;
        };
        self.ver(|e| {
            e.set_ocupado(true);
            e.set_problema("".into());
        });
        let en_pruebas = self.en_pruebas();
        let ventana = sistema::ventana_activa();
        let trabajo = async move {
            let mut p = p.lock().await;
            let peticion = p.pedir_llave().await?;
            let para_firmar = peticion.clone();
            let firmar = move || sistema::firmar_con_llave(ventana, &para_firmar);
            let firma = if en_pruebas {
                None
            } else {
                // Espera a la persona: no puede ocupar un hilo de los de trabajar.
                tokio::task::spawn_blocking(firmar).await.ok().flatten()
            };
            let Some(firma) = firma else { return Ok(None) };
            let r = p.responder_llave(&peticion, &firma, recordar).await?;
            Ok(Some((r, p.metodos().to_vec())))
        };
        self.tarea(trabajo, |app, r| match r {
            Ok(Some(r)) => App::tras_codigo(app, Ok(r)),
            Ok(None) => app.falta_y_libre("webauthnCancelOrTimeout"),
            Err(f) => App::tras_codigo(app, Err(f)),
        });
    }

    /// Entrar con la cuenta de la empresa: sigue en el navegador y la respuesta vuelve sola.
    pub fn usar_sso(&self, correo: SharedString) {
        if correo.trim().is_empty() {
            return self.falta("emailRequired");
        }
        let Some((nucleo, servidor)) = self.empezar_a_entrar() else {
            return;
        };
        self.ver(|e| e.set_correo(correo.trim().into()));
        if self.ya_anadida(&correo, &servidor) {
            return self.falta_y_libre("cuentaYaAnadida");
        }
        let trabajo = async move { nucleo.entrar_con_sso(&servidor, &correo).await };
        self.tarea(trabajo, |app, r| {
            let entrada = match r {
                Ok(e) => e,
                Err(f) => {
                    app.ver(|e| e.set_ocupado(false));
                    return app.problema(&f);
                }
            };
            app.pantalla("navegador");
            app.ver(|e| e.set_web_navegador(entrada.direccion.clone().into()));
            app.navegador(&entrada.direccion);
            let espera = app.tarea(entrada.esperar(), App::tras_paso);
            *app.espera.borrow_mut() = Some(espera);
        });
    }

    pub fn abrir_con_clave(&self, clave: SharedString) {
        let Some(p) = self.por_abrir.borrow().clone() else {
            return;
        };
        if clave.is_empty() {
            return self.falta("masterPasswordRequired");
        }
        self.ver(|e| {
            e.set_ocupado(true);
            e.set_problema("".into());
        });
        self.tarea(async move { p.abrir(&clave).await }, |app, r| {
            App::tras_paso(app, r.map(|s| Paso::Dentro(Box::new(s))));
        });
    }

    pub fn pedir_permiso(&self, correo: SharedString) {
        if correo.trim().is_empty() {
            return self.falta("emailRequired");
        }
        let Some((nucleo, servidor)) = self.empezar_a_entrar() else {
            return;
        };
        self.ver(|e| e.set_correo(correo.trim().into()));
        if self.ya_anadida(&correo, &servidor) {
            return self.falta_y_libre("cuentaYaAnadida");
        }
        let trabajo = async move {
            nucleo
                .pedir_a_otro_dispositivo(&servidor, correo.trim())
                .await
        };
        self.tarea(trabajo, |app, r| {
            let peticion = match r {
                Ok(p) => p,
                Err(f) => {
                    app.ver(|e| e.set_ocupado(false));
                    return app.problema(&f);
                }
            };
            app.pantalla("permiso");
            app.ver(|e| e.set_huella(peticion.huella.clone().into()));
            let espera = async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    match peticion.comprobar().await {
                        Ok(None) | Err(Fallo::SinConexion) => {}
                        Ok(Some(paso)) => return Ok(paso),
                        Err(f) => return Err(f),
                    }
                }
            };
            *app.espera.borrow_mut() = Some(app.tarea(espera, App::tras_paso));
        });
    }

    /// Deja de intentar entrar.
    pub fn volver(&self) {
        self.limpiar();
        self.pantalla("entrar");
    }

    pub fn desbloquear(&self, clave: SharedString) {
        if clave.is_empty() {
            return self.falta("masterPasswordRequired");
        }
        self.con_sesion(
            |s| async move { s.desbloquear(&clave).await },
            |app, ()| app.ya_abierta(),
        );
    }

    /// La boveda esta abierta: se ensena lo que hay en este equipo y se buscan cambios.
    pub fn dentro(&self, s: Arc<Sesion>) {
        self.pendiente.take();
        self.por_abrir.take();
        self.espera.take();
        self.actividad.set(sistema::reloj());
        let usuario = s.usuario();
        *self.sesion.borrow_mut() = Some(s.clone());
        self.apuntar_sesion(&s);
        self.poner_cuentas();
        self.ajustes.borrow_mut().ultima = usuario.to_string();
        // Al volver a una cuenta que seguia abierta, ya se la esta escuchando.
        if !self.escuchando(usuario) {
            self.escuchar(&s);
        }
        let datos = async move { (s.correo().await, s.servidor().await) };
        self.tarea(datos, move |app, (correo, servidor)| {
            app.datos_cuenta(&correo, &servidor);
            app.apuntar_datos(usuario, &correo, &servidor);
        });
        self.guardar_ajustes();
        self.pantalla("boveda");
        self.recargar();
        self.sincronizar(false);
        self.mirar_solicitudes();
    }

    pub fn al_avisar(&self, aviso: Aviso) {
        match aviso {
            Aviso::Conectado | Aviso::Cambios => self.sincronizar(false),
            Aviso::Desconectado => self.ver(|e| e.set_sin_conexion(true)),
            Aviso::CerrarSesion => self.sesion_caducada(),
            Aviso::PideEntrar => self.mirar_solicitudes(),
        }
    }

    pub fn sincronizar_a_mano(&self) {
        self.sincronizar(true);
    }

    pub fn sincronizar(&self, a_mano: bool) {
        let Some(s) = self.sesion() else { return };
        self.tarea(
            async move { s.sincronizar(a_mano).await },
            move |app, r| match r {
                Ok(Sincronizacion::HayQueDesbloquear) => {
                    app.bloquear();
                    app.ver(|e| e.set_problema(t("claveCambiada").into()));
                }
                Ok(r) => {
                    app.ver(|e| e.set_sin_conexion(false));
                    if r == Sincronizacion::Actualizada {
                        app.recargar();
                    }
                    app.poner_hora();
                    if a_mano {
                        app.avisar(&t("syncingComplete"));
                    }
                }
                Err(Fallo::SinConexion) => {
                    app.ver(|e| e.set_sin_conexion(true));
                    if a_mano {
                        app.avisar(&t("falloConexion"));
                    }
                }
                Err(Fallo::SesionCaducada) => app.sesion_caducada(),
                Err(Fallo::Bloqueada) => {}
                Err(f) => app.avisar(&format!("{}: {}", t("syncingFailed"), textos::fallo(&f))),
            },
        );
    }

    pub fn poner_hora(&self) {
        let Some(s) = self.sesion() else { return };
        self.tarea(async move { s.sincronizada().await }, |app, f| {
            let hora = f.map(|f| {
                let f = f.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M");
                format!("{} {f}", t("ultimaSincronizacion"))
            });
            app.ver(|e| e.set_sincronizada(hora.unwrap_or_default().into()));
        });
    }

    /// Primero desaparece de la pantalla y luego se borran las claves.
    pub fn bloquear(&self) {
        let Some(s) = self.sesion() else { return };
        self.limpiar();
        self.callar(s.usuario());
        self.pantalla_bloqueo(&s);
        self.tarea(async move { s.bloquear().await }, |app, ()| {
            app.poner_cuentas();
        });
    }

    pub fn pedir_cerrar_sesion(&self) {
        self.preguntar("logOut", "logOutConfirmation", "logOut", true, |app| {
            app.cerrar_sesion("");
        });
    }

    pub fn sesion_caducada(&self) {
        self.cerrar_sesion("falloCaducada");
    }

    pub fn cerrar_sesion(&self, motivo: &'static str) {
        let Some(s) = self.sesion.take() else { return };
        self.limpiar();
        self.quitar_cuenta(s.usuario());
        self.pantalla("cargando");
        let trabajo = async move { s.cerrar_sesion().await };
        self.tarea(trabajo, move |app, r| {
            let texto = match r {
                Err(f) => textos::fallo(&f),
                Ok(()) if motivo.is_empty() => String::new(),
                Ok(()) => t(motivo),
            };
            app.a_la_siguiente(&texto);
        });
    }
}
