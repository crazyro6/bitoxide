//! Varias cuentas a la vez: cambiar de una a otra, anadir, y lo que pasa en las que no se ven.

use std::{rc::Rc, sync::Arc, time::Duration};

use nucleo::{Aviso, Bloqueo, Fallo, Servidor, Sesion, Sincronizacion, UserId};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use tokio::task::AbortHandle;

use crate::{
    CuentaVista,
    app::App,
    sistema::Momento,
    textos::{self, t},
};

/// Las mismas que la app oficial.
const MAXIMO: usize = 5;

/// Una cuenta de este equipo.
pub struct Cuenta {
    pub usuario: UserId,
    pub correo: String,
    servidor: Option<Servidor>,
    /// `None` hasta que se entra en ella por primera vez desde que se abrio el programa.
    pub sesion: Option<Arc<Sesion>>,
    escucha: Option<AbortHandle>,
    /// Lo mas tarde que la dejan bloquear sus organizaciones.
    limite: Option<Bloqueo>,
}

impl Drop for Cuenta {
    fn drop(&mut self) {
        self.callar();
    }
}

impl Cuenta {
    fn callar(&mut self) {
        if let Some(e) = self.escucha.take() {
            e.abort();
        }
    }
}

impl App {
    /// Las cuentas guardadas, al abrir el programa. Se empieza en la ultima que se uso.
    pub fn poner_guardadas(&self, guardadas: Vec<nucleo::CuentaGuardada>) {
        let mut cuentas: Vec<_> = guardadas
            .into_iter()
            .map(|c| Cuenta {
                usuario: c.usuario,
                correo: c.correo,
                servidor: Some(c.servidor),
                sesion: None,
                escucha: None,
                limite: None,
            })
            .collect();
        cuentas.sort_by(|a, b| a.correo.cmp(&b.correo));
        let ultima = self.ajustes.borrow().ultima.clone();
        let elegida = cuentas
            .iter()
            .find(|c| c.usuario.to_string() == ultima)
            .or(cuentas.first())
            .map(|c| c.usuario);
        *self.cuentas.borrow_mut() = cuentas;
        self.poner_cuentas();
        match elegida {
            Some(u) => self.activar(u),
            None => self.pantalla("entrar"),
        }
    }

    fn activa(&self) -> Option<UserId> {
        self.sesion.borrow().as_ref().map(|s| s.usuario())
    }

    pub fn poner_cuentas(&self) {
        let activa = self.activa();
        let cuentas = self.cuentas.borrow();
        let vistas = cuentas.iter().map(|c| CuentaVista {
            id: c.usuario.to_string().into(),
            correo: (&c.correo).into(),
            servidor: c
                .servidor
                .as_ref()
                .map(Servidor::nombre)
                .unwrap_or_default()
                .into(),
            abierta: c.sesion.as_ref().is_some_and(|s| !s.bloqueada()),
            activa: Some(c.usuario) == activa,
        });
        let vistas = ModelRc::new(VecModel::from_iter(vistas));
        self.ver(|e| {
            e.set_cuentas(vistas);
            e.set_caben_mas(cuentas.len() < MAXIMO);
        });
    }

    /// Pasa a otra cuenta. La que se deja sigue abierta hasta que le toque bloquearse.
    fn activar(&self, usuario: UserId) {
        self.limpiar();
        self.sesion.take();
        let (sesion, correo, servidor) = {
            let cuentas = self.cuentas.borrow();
            let Some(c) = cuentas.iter().find(|c| c.usuario == usuario) else {
                return self.pantalla("entrar");
            };
            (c.sesion.clone(), c.correo.clone(), c.servidor.clone())
        };
        if let Some(s) = &servidor {
            self.datos_cuenta(&correo, s);
        }
        self.ajustes.borrow_mut().ultima = usuario.to_string();
        if let Some(s) = sesion {
            return self.ensenar_cuenta(s);
        }
        let Some(nucleo) = self.nucleo.borrow().clone() else {
            return;
        };
        self.pantalla("cargando");
        self.tarea(
            async move { nucleo.reabrir(usuario).await },
            move |app, r| match r {
                Ok(s) => {
                    let s = Arc::new(s);
                    app.apuntar_sesion(&s);
                    app.ensenar_cuenta(s);
                }
                Err(f) => {
                    // Desde ahi se puede volver, pero a otra que quiza si se abra.
                    let cuentas = app.cuentas.borrow();
                    let otra = cuentas.iter().find(|c| c.usuario != usuario);
                    app.anterior.set(otra.map(|c| c.usuario));
                    drop(cuentas);
                    app.poner_cuentas();
                    app.pantalla("entrar");
                    app.problema(&f);
                }
            },
        );
    }

    fn ensenar_cuenta(&self, s: Arc<Sesion>) {
        if s.bloqueada() {
            *self.sesion.borrow_mut() = Some(s.clone());
            self.poner_cuentas();
            self.pantalla_bloqueo(&s);
        } else {
            self.dentro(s);
        }
    }

    /// Guarda la sesion en la lista de cuentas, anadiendo la cuenta si es nueva.
    pub fn apuntar_sesion(&self, s: &Arc<Sesion>) {
        let mut cuentas = self.cuentas.borrow_mut();
        let usuario = s.usuario();
        match cuentas.iter_mut().find(|c| c.usuario == usuario) {
            Some(c) => c.sesion = Some(s.clone()),
            None => cuentas.push(Cuenta {
                usuario,
                correo: String::new(),
                servidor: None,
                sesion: Some(s.clone()),
                escucha: None,
                limite: None,
            }),
        }
    }

    pub fn apuntar_datos(&self, usuario: UserId, correo: &str, servidor: &Servidor) {
        for c in &mut *self.cuentas.borrow_mut() {
            if c.usuario == usuario {
                c.correo = correo.into();
                c.servidor = Some(servidor.clone());
            }
        }
        let mut cuentas = self.cuentas.borrow_mut();
        cuentas.sort_by(|a, b| a.correo.cmp(&b.correo));
        drop(cuentas);
        self.poner_cuentas();
    }

    /// Si ya esta en este equipo, no hace falta preguntar al servidor.
    pub fn ya_anadida(&self, correo: &str, servidor: &Servidor) -> bool {
        self.cuentas.borrow().iter().any(|c| {
            c.correo.eq_ignore_ascii_case(correo.trim()) && c.servidor.as_ref() == Some(servidor)
        })
    }

    pub fn cuenta_cambiar(&self, id: SharedString) {
        let Ok(usuario) = id.parse::<UserId>() else {
            return;
        };
        if self.activa() == Some(usuario) {
            return;
        }
        self.si_no_hay_cambios(move |app| app.activar(usuario));
    }

    pub fn cuenta_anadir(&self) {
        if self.cuentas.borrow().len() >= MAXIMO {
            return self.avisar(&t("accountSwitcherLimitReached"));
        }
        self.si_no_hay_cambios(|app| {
            app.anterior.set(app.activa());
            app.limpiar();
            app.sesion.take();
            app.poner_cuentas();
            app.ver(|e| e.set_correo("".into()));
            app.pantalla("entrar");
        });
    }

    /// Deja de anadir una cuenta y vuelve a la que habia.
    pub fn cuenta_volver(&self) {
        let anterior = self.anterior.take();
        let u = {
            let cuentas = self.cuentas.borrow();
            let esta = cuentas.iter().find(|c| Some(c.usuario) == anterior);
            esta.or(cuentas.first()).map(|c| c.usuario)
        };
        if let Some(u) = u {
            self.activar(u);
        }
    }

    /// Deja de recibir avisos de una cuenta.
    pub fn callar(&self, usuario: UserId) {
        for c in &mut *self.cuentas.borrow_mut() {
            if c.usuario == usuario {
                c.callar();
            }
        }
    }

    pub fn limitar_cuenta(&self, usuario: UserId, limite: Option<Bloqueo>) {
        for c in &mut *self.cuentas.borrow_mut() {
            if c.usuario == usuario {
                c.limite = limite;
            }
        }
    }

    /// Bloquea las cuentas que llevan demasiado tiempo quietas.
    pub fn caducar(&self, quieto: Duration) {
        let elegidos = self.ajustes.borrow().minutos();
        self.bloquear_si(|limite| {
            let minutos = match (elegidos, limite.and_then(|l| l.minutos)) {
                (Some(a), Some(b)) => a.min(b),
                (a, b) => match a.or(b) {
                    Some(m) => m,
                    None => return false,
                },
            };
            quieto >= Duration::from_secs(minutos.max(1) * 60)
        });
    }

    /// Bloquea las cuentas que tienen que hacerlo cuando a Windows le pasa esto.
    pub fn con_windows(&self, momento: Momento) {
        let elegido = self.ajustes.borrow().momento() == Some(momento);
        self.bloquear_si(|limite| {
            elegido || (momento == Momento::Bloqueado && limite.is_some_and(|l| l.con_windows))
        });
    }

    /// Bloquea, o cierra si asi se ha elegido, las cuentas abiertas a las que les toca. Se le da lo
    /// que piden sus organizaciones.
    fn bloquear_si(&self, le_toca: impl Fn(Option<Bloqueo>) -> bool) {
        let cerrar = self.ajustes.borrow().al_bloquear == 1;
        let (mut a_bloquear, mut a_cerrar) = (Vec::new(), Vec::new());
        for c in &*self.cuentas.borrow() {
            if c.sesion.as_ref().is_none_or(|s| s.bloqueada()) {
                continue;
            }
            if le_toca(c.limite) {
                if cerrar || c.limite.is_some_and(|l| l.cerrar_sesion) {
                    a_cerrar.push(c.usuario);
                } else {
                    a_bloquear.push(c.usuario);
                }
            }
        }
        if !a_bloquear.is_empty() {
            self.bloquear_cuentas(&a_bloquear);
        }
        for u in a_cerrar {
            if self.activa() == Some(u) {
                self.cerrar_sesion("");
            } else {
                self.cerrar_de_fondo(u, "cerradaPorTiempo");
            }
        }
    }

    pub fn bloquear_todas(&self) {
        let todas: Vec<_> = self.cuentas.borrow().iter().map(|c| c.usuario).collect();
        self.bloquear_cuentas(&todas);
    }

    fn bloquear_cuentas(&self, cuales: &[UserId]) {
        let activa = self.activa();
        let mut otras = Vec::new();
        for c in &mut *self.cuentas.borrow_mut() {
            if Some(c.usuario) != activa
                && cuales.contains(&c.usuario)
                && let Some(s) = c.sesion.as_ref().filter(|s| !s.bloqueada())
            {
                otras.push(s.clone());
                c.callar();
            }
        }
        // Primero la que se ve.
        let vista = self.sesion();
        if vista.is_some_and(|s| !s.bloqueada() && cuales.contains(&s.usuario())) {
            self.bloquear();
        }
        if !otras.is_empty() {
            let trabajo = async move {
                for s in otras {
                    s.bloquear().await;
                }
            };
            self.tarea(trabajo, |app, ()| app.poner_cuentas());
        }
    }

    /// Quita la cuenta de la lista. Devuelve su sesion, si la tenia.
    pub fn quitar_cuenta(&self, usuario: UserId) -> Option<Arc<Sesion>> {
        let mut cuentas = self.cuentas.borrow_mut();
        let puesto = cuentas.iter().position(|c| c.usuario == usuario)?;
        cuentas.remove(puesto).sesion.take()
    }

    /// Tras cerrar una sesion se pasa a otra cuenta, si la hay.
    pub fn a_la_siguiente(&self, motivo: &str) {
        let siguiente = {
            let cuentas = self.cuentas.borrow();
            let abierta = |c: &&Cuenta| c.sesion.as_ref().is_some_and(|s| !s.bloqueada());
            let c = cuentas.iter().find(abierta).or(cuentas.first());
            c.map(|c| c.usuario)
        };
        self.poner_cuentas();
        match siguiente {
            Some(u) => {
                self.activar(u);
                if !motivo.is_empty() {
                    self.avisar(motivo);
                }
            }
            None => {
                self.pantalla("entrar");
                self.ver(|e| e.set_problema(motivo.into()));
            }
        }
    }

    /// Recibe los avisos del servidor de una cuenta mientras este desbloqueada, se vea o no.
    pub fn escuchar(&self, s: &Arc<Sesion>) {
        let usuario = s.usuario();
        let ventana = self.ventana().as_weak();
        let s = s.clone();
        let trabajo = async move {
            let mut escucha = s.escuchar().await;
            while let Some(aviso) = escucha.siguiente().await {
                // Pasan de uno en uno al hilo de la ventana, y esperan alli su turno.
                let r = ventana.upgrade_in_event_loop(move |_| {
                    App::actual(|app| app.al_avisar_de(usuario, aviso));
                });
                if r.is_err() {
                    return;
                }
            }
        };
        let tarea = self.tarea(trabajo, |_, ()| {});
        for c in &mut *self.cuentas.borrow_mut() {
            if c.usuario == usuario {
                c.callar();
                c.escucha = Some(tarea.clone());
            }
        }
    }

    pub fn escuchando(&self, usuario: UserId) -> bool {
        let cuentas = self.cuentas.borrow();
        let c = cuentas.iter().find(|c| c.usuario == usuario);
        c.and_then(|c| c.escucha.as_ref())
            .is_some_and(|e| !e.is_finished())
    }

    fn al_avisar_de(&self, usuario: UserId, aviso: Aviso) {
        let s = {
            let cuentas = self.cuentas.borrow();
            let c = cuentas.iter().find(|c| c.usuario == usuario);
            c.and_then(|c| c.sesion.clone())
        };
        // Se ha cerrado o bloqueado mientras el aviso esperaba.
        let Some(s) = s.filter(|s| !s.bloqueada()) else {
            return;
        };
        if self.activa() == Some(usuario) {
            return self.al_avisar(aviso);
        }
        match aviso {
            Aviso::CerrarSesion => self.cerrar_de_fondo(usuario, "falloCaducada"),
            Aviso::Conectado | Aviso::Cambios => {
                self.tarea(
                    async move {
                        let r = s.sincronizar(false).await;
                        (r, s.normas().await.bloqueo)
                    },
                    move |app, (r, limite)| match r {
                        Err(Fallo::SesionCaducada) => {
                            app.cerrar_de_fondo(usuario, "falloCaducada");
                        }
                        Ok(Sincronizacion::HayQueDesbloquear) => {
                            app.callar(usuario);
                            app.poner_cuentas();
                        }
                        Ok(_) => app.limitar_cuenta(usuario, limite),
                        Err(_) => {}
                    },
                );
            }
            // Se ve al pasar a esa cuenta.
            Aviso::PideEntrar | Aviso::Desconectado => {}
        }
    }

    /// Cierra la sesion de una cuenta que no se esta viendo.
    fn cerrar_de_fondo(&self, usuario: UserId, motivo: &str) {
        let correo = {
            let cuentas = self.cuentas.borrow();
            let c = cuentas.iter().find(|c| c.usuario == usuario);
            c.map(|c| c.correo.clone()).unwrap_or_default()
        };
        let Some(s) = self.quitar_cuenta(usuario) else {
            return;
        };
        self.poner_cuentas();
        self.avisar(&format!("{correo}: {}", t(motivo)));
        self.tarea(
            async move { s.cerrar_sesion().await },
            |app: &Rc<App>, r| {
                if let Err(f) = r {
                    app.avisar(&textos::fallo(&f));
                }
            },
        );
    }
}
