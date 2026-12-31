//! Estado del programa y lo comun a todas las pantallas.
//!
//! Todo esto vive en el hilo de la ventana. El trabajo (red, cifrado) va a los hilos del motor y
//! vuelve aqui al terminar.

use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    future::Future,
    path::PathBuf,
    rc::Rc,
    sync::Arc,
    time::Duration,
};

use nucleo::{
    Entrada, Envio, Fallo, Nucleo, Pendiente, PorAbrir, Resultado, Servidor, Sesion, Solicitud,
    UserId,
    boveda::{CipherId, CipherView, FolderId},
};
#[cfg(unix)]
use slint::winit_030::WinitWindowAccessor;
use slint::{
    CloseRequestResponse, ComponentHandle, Global, ModelRc, SharedString, Timer, TimerMode,
    VecModel, platform::WindowEvent,
};
use tokio::{runtime::Handle, sync::Mutex, task::AbortHandle};

use crate::{
    Acciones, Bandeja, Estado, Textos, Ventana,
    ajustes::{Ajustes, Hueco},
    boveda::Resumen,
    compartir::EnvioAbierto,
    copias::Importando,
    cuentas::Cuenta,
    formulario::Borrador,
    organizaciones::Compartido,
    sistema,
    sistema::Portapapeles,
    textos,
    textos::t,
};

pub struct App {
    yo: std::rc::Weak<App>,
    ventana: slint::Weak<Ventana>,
    pub motor: Handle,
    pub carpeta: PathBuf,
    pub ajustes: RefCell<Ajustes>,
    pub portapapeles: RefCell<Portapapeles>,
    pub nucleo: RefCell<Option<Nucleo>>,
    pub sesion: RefCell<Option<Arc<Sesion>>>,
    pub pendiente: RefCell<Option<Arc<Mutex<Pendiente>>>>,
    /// Los iconos ya pedidos. Sin imagen, si no ha llegado o no tiene.
    pub iconos: RefCell<HashMap<String, slint::Image>>,
    pub pocos_a_la_vez: Arc<tokio::sync::Semaphore>,
    /// Lo que "llega" en las pruebas.
    #[cfg(test)]
    pub icono_de_prueba: RefCell<Option<Vec<u8>>>,
    #[cfg(test)]
    pub hello_de_prueba: Arc<nucleo::HelloDePrueba>,
    /// Tras el SSO, a falta de la contrasena maestra.
    pub por_abrir: RefCell<Option<Arc<PorAbrir>>>,
    /// Todas las de este equipo, tambien la que se ve.
    pub cuentas: RefCell<Vec<Cuenta>>,
    /// La que se veia antes de anadir otra.
    pub anterior: Cell<Option<UserId>>,
    /// Espera de permiso, que se cancela al cambiar de pantalla.
    pub espera: RefCell<Option<AbortHandle>>,
    /// Se espera la respuesta de Duo, y si despues hay que recordar este equipo.
    pub duo: Cell<Option<bool>>,
    pub servidor: RefCell<Option<Servidor>>,

    pub lista: RefCell<Vec<Resumen>>,
    pub carpetas: RefCell<Vec<CarpetaVista>>,
    pub abierta: RefCell<Option<Abierta>>,
    pub edicion: RefCell<Option<Edicion>>,
    pub visibles: RefCell<HashSet<String>>,
    pub pregunta: RefCell<Option<Pregunta>>,
    /// Lo que se hara cuando se confirme la contrasena maestra.
    pub tras_clave: RefCell<Option<Pregunta>>,
    /// Una clave SSH pegada a la que le falta la contrasena.
    pub llave_por_abrir: RefCell<Option<zeroize::Zeroizing<String>>>,
    pub carpeta_editada: Cell<Option<FolderId>>,
    pub generador_para: RefCell<String>,
    pub ultima_generada: RefCell<Option<slint::SharedString>>,
    pub solicitud: RefCell<Option<Solicitud>>,
    pub importando: RefCell<Option<Importando>>,
    pub envios: RefCell<Vec<Envio>>,
    pub envio_abierto: RefCell<Option<EnvioAbierto>>,
    pub compartido: RefCell<Compartido>,

    /// Cambia al bloquear o cerrar: lo que llegue de antes se tira.
    pub epoca: Cell<u64>,
    pub actividad: Cell<Duration>,
    /// Para no ensenar un resultado del generador que ya se ha quedado viejo.
    pub tanda: Cell<u32>,
    /// En las pruebas, las paginas se apuntan aqui en vez de abrirse.
    pub webs_abiertas: RefCell<Option<Vec<String>>>,
    /// En las pruebas, el archivo que se elige.
    pub archivo_de_prueba: RefCell<Option<PathBuf>>,
    /// Escala que hemos puesto y la parte de ella que es zoom.
    escala: Cell<f32>,
    zoom_puesto: Cell<f32>,
    /// El icono junto al reloj. No esta en las pruebas.
    pub bandeja: RefCell<Option<Bandeja>>,
    /// Lo ultimo que se le ha dicho a Windows sobre las capturas.
    capturas: Cell<Option<bool>>,
    /// El agente SSH, si esta puesto.
    pub agente: RefCell<Option<AbortHandle>>,
    /// El atajo que tiene Windows ahora, como en los ajustes.
    pub autoescritura: Cell<i32>,
    /// La version nueva que se ha encontrado.
    pub novedad: RefCell<Option<nucleo::Novedad>>,
    /// Al salir, abrir la version que se acaba de poner.
    #[cfg(windows)]
    pub volver_a_empezar: Cell<bool>,
    reloj: Timer,
    aviso: Timer,
    pub vaciar: Timer,
}

thread_local! {
    static ACTUAL: RefCell<std::rc::Weak<App>> = const { RefCell::new(std::rc::Weak::new()) };
}

pub type Pregunta = Box<dyn FnOnce(&Rc<App>)>;

#[derive(Clone)]
pub struct CarpetaVista {
    pub id: FolderId,
    pub nombre: String,
    pub danada: bool,
}

/// La entrada que se ve a la derecha.
pub struct Abierta {
    pub id: CipherId,
    pub entrada: Entrada,
}

pub struct Edicion {
    /// `None` si es nueva.
    pub antes: Option<CipherView>,
    pub borrador: Borrador,
    /// Solo se puede cambiar la carpeta y la estrella.
    pub solo_lo_propio: bool,
    /// Como estaba el formulario al abrirlo, para saber si hay cambios.
    pub huella: String,
}

impl App {
    pub fn nueva(ventana: &Ventana, motor: Handle, carpeta: PathBuf, en_pruebas: bool) -> Rc<Self> {
        let ajustes = Ajustes::leer(&carpeta);
        let app = Rc::new_cyclic(|yo| Self {
            yo: yo.clone(),
            ventana: ventana.as_weak(),
            motor,
            carpeta,
            ajustes: RefCell::new(ajustes),
            portapapeles: RefCell::new(Portapapeles::nuevo(en_pruebas)),
            nucleo: RefCell::default(),
            sesion: RefCell::default(),
            pendiente: RefCell::default(),
            por_abrir: RefCell::default(),
            iconos: RefCell::default(),
            pocos_a_la_vez: Arc::new(tokio::sync::Semaphore::new(6)),
            #[cfg(test)]
            icono_de_prueba: RefCell::default(),
            #[cfg(test)]
            hello_de_prueba: Arc::default(),
            cuentas: RefCell::default(),
            anterior: Cell::default(),
            espera: RefCell::default(),
            duo: Cell::default(),
            servidor: RefCell::default(),
            lista: RefCell::default(),
            carpetas: RefCell::default(),
            abierta: RefCell::default(),
            edicion: RefCell::default(),
            visibles: RefCell::default(),
            pregunta: RefCell::default(),
            tras_clave: RefCell::default(),
            llave_por_abrir: RefCell::default(),
            carpeta_editada: Cell::default(),
            generador_para: RefCell::default(),
            ultima_generada: RefCell::default(),
            solicitud: RefCell::default(),
            importando: RefCell::default(),
            envios: RefCell::default(),
            envio_abierto: RefCell::default(),
            compartido: RefCell::default(),
            epoca: Cell::new(0),
            actividad: Cell::new(sistema::reloj()),
            tanda: Cell::new(0),
            webs_abiertas: RefCell::new(en_pruebas.then(Vec::new)),
            archivo_de_prueba: RefCell::default(),
            escala: Cell::new(0.),
            zoom_puesto: Cell::new(1.),
            bandeja: RefCell::default(),
            capturas: Cell::default(),
            agente: RefCell::default(),
            autoescritura: Cell::default(),
            novedad: RefCell::default(),
            #[cfg(windows)]
            volver_a_empezar: Cell::default(),
            reloj: Timer::default(),
            aviso: Timer::default(),
            vaciar: Timer::default(),
        });
        app.conectar_acciones(ventana);
        ACTUAL.with(|a| *a.borrow_mut() = Rc::downgrade(&app));
        app
    }

    /// Para lo que llega de otros hilos, que no pueden guardar la app.
    pub fn actual(f: impl FnOnce(&Rc<App>)) {
        if let Some(app) = ACTUAL.with(|a| a.borrow().upgrade()) {
            f(&app);
        }
    }

    pub fn yo(&self) -> Rc<Self> {
        self.yo.upgrade().expect("la app sigue viva")
    }

    pub fn ventana(&self) -> Ventana {
        self.ventana.upgrade().expect("la ventana sigue viva")
    }

    /// Hace algo con el estado que ve la interfaz.
    pub fn ver<R>(&self, f: impl FnOnce(Estado<'_>) -> R) -> R {
        let v = self.ventana();
        f(Estado::get(&v))
    }

    pub fn sesion(&self) -> Option<Arc<Sesion>> {
        self.sesion.borrow().clone()
    }

    /// Prepara textos y ajustes, y ensena la primera pantalla.
    pub fn empezar(&self) {
        let v = self.ventana();
        Textos::get(&v).on_traducir(|clave, _| t(&clave).into());
        let yo = self.yo.clone();
        crate::Webs::get(&v).on_icono(move |sitio, _| {
            let app = yo.upgrade();
            app.map_or_else(slint::Image::default, |a| a.icono_de(&sitio))
        });
        self.ver(|e| {
            e.set_version(env!("CARGO_PKG_VERSION").into());
            let a = self.ajustes.borrow();
            e.set_ajuste_idioma(a.idioma);
            e.set_ajuste_tema(a.tema);
            e.set_ajuste_bloqueo(a.bloqueo);
            e.set_ajuste_minutos(a.minutos as i32);
            e.set_ajuste_al_bloquear(a.al_bloquear);
            e.set_ajuste_iconos(a.iconos);
            e.set_ajuste_portapapeles(a.portapapeles);
            e.set_ajuste_minimizar(a.minimizar_al_copiar);
            e.set_ajuste_segundo_plano(a.en_segundo_plano);
            e.set_ajuste_capturas(a.capturas);
            e.set_ajuste_ssh(a.ssh);
            e.set_ajuste_autoescritura(a.autoescritura);
            e.set_en_windows(cfg!(windows));
            e.set_en_linux(cfg!(target_os = "linux"));
            e.set_ajuste_actualizaciones(a.actualizaciones);
            e.set_actualizable(crate::instalar::se_puede_actualizar());
            e.set_ajuste_inicio(!self.en_pruebas() && sistema::empieza_con_el_equipo());
            e.set_encima(a.encima);
            e.set_donde(a.donde.clamp(0, 2));
            e.set_con_que(i32::from(a.donde < 2));
            e.set_direccion(a.direccion.clone().into());
        });
        self.poner_generador();
        self.poner_idioma();
        let yo = self.yo.clone();
        v.window().on_close_requested(move || match yo.upgrade() {
            Some(app) if !app.ajustes.borrow().en_segundo_plano => {
                app.cerrar();
                CloseRequestResponse::KeepWindowShown
            }
            _ => CloseRequestResponse::HideWindow,
        });
        let yo = self.yo.clone();
        self.reloj
            .start(TimerMode::Repeated, Duration::from_millis(500), move || {
                if let Some(app) = yo.upgrade() {
                    app.tic();
                }
            });
        self.abrir_datos();
    }

    /// Abre la ventana donde estaba, siempre entera dentro de la pantalla.
    pub fn colocar_ventana(&self) {
        let (antes, maximizada) = {
            let a = self.ajustes.borrow();
            (a.hueco, a.maximizada)
        };
        let v = self.ventana();
        if let Some(h) = sistema::hueco_visible(antes) {
            let tamano = {
                // Windows quita el alto del menu al ponerlo.
                let alto = h.alto + sistema::alto_del_menu();
                slint::PhysicalSize::new(h.ancho as u32, alto as u32)
            };
            v.window().set_size(tamano);
            let sitio = slint::PhysicalPosition::new(h.x, h.y);
            v.window().set_position(sitio);
        }
        v.window().set_maximized(maximizada);
    }

    fn recordar_ventana(&self) {
        let v = self.ventana();
        let w = v.window();
        if !w.is_visible() || w.is_minimized() {
            return;
        }
        let mut a = self.ajustes.borrow_mut();
        a.maximizada = w.is_maximized();
        if !a.maximizada {
            let (sitio, tamano) = (w.position(), w.size());
            a.hueco = Some(Hueco {
                x: sitio.x,
                y: sitio.y,
                ancho: tamano.width as i32,
                alto: tamano.height as i32,
            });
        }
    }

    pub fn en_pruebas(&self) -> bool {
        self.webs_abiertas.borrow().is_some()
    }

    /// Ensena el icono junto al reloj, con sus textos, o lo quita.
    pub fn poner_bandeja(&self) {
        if let Some(b) = &*self.bandeja.borrow() {
            b.set_ayuda(t("nombreApp").into());
            b.set_mostrar(t("show").into());
            b.set_salir(t("salir").into());
            b.set_puesto(self.ajustes.borrow().en_segundo_plano);
        }
    }

    pub fn estrenar_bandeja(&self, b: Bandeja) {
        let yo = self.yo.clone();
        b.on_abrir(move || {
            if let Some(app) = yo.upgrade() {
                app.traer();
            }
        });
        let yo = self.yo.clone();
        b.on_cerrar(move || {
            if let Some(app) = yo.upgrade() {
                app.cerrar();
            }
        });
        *self.bandeja.borrow_mut() = Some(b);
        self.poner_bandeja();
    }

    /// Pone la ventana delante, este escondida, minimizada o detras de otras.
    pub fn traer(&self) {
        let v = self.ventana();
        if let Err(e) = v.show() {
            return eprintln!("no se puede ensenar la ventana: {e}");
        }
        v.window().set_minimized(false);
        #[cfg(windows)]
        if let Some(h) = self.manejador() {
            sistema::poner_delante(h);
        }
        #[cfg(unix)]
        v.window().with_winit_window(|w| w.focus_window());
    }

    /// Como llama Windows a nuestra ventana; en los demas no hace falta. No tiene nombre hasta que arranca el bucle.
    #[cfg(any(windows, not(test)))]
    pub fn manejador(&self) -> Option<isize> {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let ventana = self.ventana().window().window_handle();
        match ventana.window_handle().ok()?.as_raw() {
            RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
            _ => None,
        }
    }

    pub fn poner_capturas(&self) {
        let si = self.ajustes.borrow().capturas;
        if self.capturas.get() == Some(si) {
            return;
        }
        #[cfg(windows)]
        let hecho = self
            .manejador()
            .is_some_and(|h| sistema::permitir_capturas(h, si));
        // En Linux no hay forma de impedirlas, y la opcion no sale.
        #[cfg(unix)]
        let hecho = self
            .ventana()
            .window()
            .with_winit_window(|w| w.set_content_protected(!si))
            .is_some();
        if hecho {
            self.capturas.set(Some(si));
        }
    }

    pub fn al_salir(&self, motor: &tokio::runtime::Runtime) {
        self.guardar_ajustes();
        self.portapapeles.borrow_mut().vaciar();
        self.sesion.take();
        let abiertas: Vec<_> = self
            .cuentas
            .take()
            .iter_mut()
            .filter_map(|c| c.sesion.take())
            .collect();
        motor.block_on(async move {
            for s in abiertas {
                s.bloquear().await;
            }
        });
    }

    pub fn poner_idioma(&self) {
        let idioma = self.ajustes.borrow().idioma;
        textos::poner_idioma(idioma);
        let v = self.ventana();
        let textos = Textos::get(&v);
        textos.set_idioma(textos.get_idioma() + 1);
        let nombres = textos::idiomas().into_iter().map(SharedString::from);
        let nombres = ModelRc::new(VecModel::from(nombres.collect::<Vec<_>>()));
        self.ver(|e| {
            e.set_idiomas(nombres);
            e.set_ajuste_idioma(idioma);
        });
        self.poner_opciones();
        self.poner_bandeja();
        v.invoke_poner_tema(self.ajustes.borrow().tema);
    }

    pub fn guardar_ajustes(&self) {
        // Si no se ha abierto la carpeta de datos, puede ser de otra copia que esta en marcha.
        if self.nucleo.borrow().is_none() {
            return;
        }
        self.leer_generador();
        self.ver(|e| self.ajustes.borrow_mut().encima = e.get_encima());
        if let Err(e) = self.ajustes.borrow().guardar(&self.carpeta) {
            self.avisar(&format!("{} {e}", t("falloAjustes")));
        }
    }

    /// Hace `trabajo` en los hilos del motor y `luego` aqui. Si entre medias se bloquea o se
    /// cierra la sesion, el resultado se tira.
    pub fn tarea<T: Send + 'static>(
        &self,
        trabajo: impl Future<Output = T> + Send + 'static,
        luego: impl FnOnce(&Rc<App>, T) + 'static,
    ) -> AbortHandle {
        let hilo = self.motor.spawn(trabajo);
        let cancelar = hilo.abort_handle();
        let (yo, epoca) = (self.yo.clone(), self.epoca.get());
        let espera = async move {
            let r = hilo.await;
            let Some(app) = yo.upgrade().filter(|a| a.epoca.get() == epoca) else {
                return;
            };
            match r {
                Ok(r) => luego(&app, r),
                Err(e) if e.is_cancelled() => {}
                Err(_) => {
                    // Sin el texto del fallo: podria llevar datos.
                    app.ver(|e| e.set_ocupado(false));
                    app.problema(&Fallo::Otro(
                        std::io::Error::other(t("falloInterno")).into(),
                    ));
                }
            }
        };
        slint::spawn_local(espera).expect("la ventana sigue abierta");
        cancelar
    }

    /// Como `tarea`, con la sesion abierta, el boton de espera y los errores en pantalla.
    pub fn con_sesion<T, F>(
        &self,
        trabajo: impl FnOnce(Arc<Sesion>) -> F,
        luego: impl FnOnce(&Rc<App>, T) + 'static,
    ) where
        T: Send + 'static,
        F: Future<Output = Resultado<T>> + Send + 'static,
    {
        let Some(s) = self.sesion() else { return };
        self.ver(|e| {
            e.set_ocupado(true);
            e.set_problema("".into());
        });
        self.tarea(trabajo(s), |app, r| {
            app.ver(|e| e.set_ocupado(false));
            match r {
                Ok(r) => luego(app, r),
                Err(f) => app.problema(&f),
            }
        });
    }

    pub fn problema(&self, f: &Fallo) {
        match f {
            Fallo::SesionCaducada => return self.sesion_caducada(),
            Fallo::PinAgotado => return self.pin_agotado(),
            Fallo::Bloqueada if self.ver(|e| e.get_pantalla()) == "boveda" => {
                return self.bloquear();
            }
            Fallo::Conflicto => self.ver(|e| e.set_conflicto(true)),
            _ => {}
        }
        self.ver(|e| e.set_problema(textos::fallo(f).into()));
    }

    /// Mensaje corto que se va solo.
    pub fn avisar(&self, texto: &str) {
        self.ver(|e| e.set_aviso(texto.into()));
        let yo = self.yo.clone();
        self.aviso
            .start(TimerMode::SingleShot, Duration::from_secs(4), move || {
                if let Some(app) = yo.upgrade() {
                    app.ver(|e| e.set_aviso("".into()));
                }
            });
    }

    pub fn preguntar(
        &self,
        titulo: &str,
        texto: &str,
        boton: &str,
        peligro: bool,
        si: impl FnOnce(&Rc<App>) + 'static,
    ) {
        *self.pregunta.borrow_mut() = Some(Box::new(si));
        self.ver(|e| {
            e.set_pregunta_titulo(t(titulo).into());
            e.set_pregunta_texto(t(texto).into());
            e.set_pregunta_boton(t(boton).into());
            e.set_pregunta_peligro(peligro);
            e.set_dialogo("pregunta".into());
        });
    }

    /// Se ha pulsado Ctrl+C sobre un texto a la vista. Lo copia Slint, que no sabe vaciarlo despues.
    pub fn copiado_a_mano(&self) {
        let antes = self.portapapeles.borrow_mut().leer();
        let yo = self.yo.clone();
        Timer::single_shot(Duration::from_millis(100), move || {
            let Some(app) = yo.upgrade() else { return };
            let ahora = app.portapapeles.borrow_mut().leer();
            if let Some(texto) = ahora.filter(|a| Some(a) != antes.as_ref()) {
                app.al_portapapeles(&texto);
            }
        });
    }

    /// Lo copia y deja puesto cuando se vacia. Devuelve si ha podido.
    fn al_portapapeles(&self, texto: &str) -> bool {
        let r = self.portapapeles.borrow_mut().copiar(texto);
        if let Err(e) = r {
            self.avisar(&format!("{} {e}", t("falloPortapapeles")));
            return false;
        }
        let segundos = self.ajustes.borrow().segundos();
        match segundos {
            Some(s) => self.vaciar_en(Duration::from_secs(s)),
            None => self.vaciar.stop(),
        }
        true
    }

    pub fn copiar(&self, texto: &str) {
        if !self.al_portapapeles(texto) {
            return;
        }
        self.avisar(&t("copiado"));
        if self.ajustes.borrow().minimizar_al_copiar {
            self.ventana().window().set_minimized(true);
        }
    }

    fn vaciar_en(&self, plazo: Duration) {
        let yo = self.yo.clone();
        self.vaciar.start(TimerMode::SingleShot, plazo, move || {
            let Some(app) = yo.upgrade() else { return };
            app.portapapeles.borrow_mut().vaciar();
            if app.portapapeles.borrow().pendiente() {
                app.vaciar_en(Duration::from_secs(1));
            }
        });
    }

    /// Dos veces por segundo.
    fn tic(&self) {
        self.poner_codigo();
        if self.ventana().window().scale_factor() != self.escala.get() {
            self.aplicar_zoom();
        }
        self.poner_capturas();
        self.vigilar_inactividad(sistema::reloj(), sistema::sin_tocar());
        if sistema::equipo_quieto() >= Duration::from_secs(5 * 60) {
            self.con_windows(sistema::Momento::Inactivo);
        }
        self.recordar_ventana();
    }

    /// `sin_tocar` es `None` si nuestra ventana no esta delante: eso no cuenta como actividad.
    pub fn vigilar_inactividad(&self, ahora: Duration, sin_tocar: Option<Duration>) {
        if let Some(quieto) = sin_tocar {
            let ultima = ahora.saturating_sub(quieto);
            self.actividad.set(self.actividad.get().max(ultima));
        }
        self.caducar(ahora.saturating_sub(self.actividad.get()));
    }

    pub fn cambiar_zoom(&self, paso: i32) {
        const PASOS: [u32; 9] = [70, 80, 90, 100, 110, 125, 150, 175, 200];
        let mut a = self.ajustes.borrow_mut();
        a.zoom = match paso {
            0 => 100,
            1 => *PASOS.iter().find(|p| **p > a.zoom).unwrap_or(&200),
            _ => *PASOS.iter().rev().find(|p| **p < a.zoom).unwrap_or(&70),
        };
        let zoom = a.zoom;
        drop(a);
        self.aplicar_zoom();
        self.avisar(&format!("{} {zoom} %", t("zoom")));
        self.guardar_ajustes();
    }

    /// El zoom es una escala sobre la de Windows. Si esta cambia (otro monitor), se repite.
    fn aplicar_zoom(&self) {
        let v = self.ventana();
        let w = v.window();
        let (ahora, puesta) = (w.scale_factor(), self.escala.get());
        let anterior = if (ahora - puesta).abs() < 0.001 {
            self.zoom_puesto.get()
        } else {
            1.
        };
        let zoom = self.ajustes.borrow().zoom.clamp(70, 200) as f32 / 100.;
        let nueva = ahora / anterior * zoom;
        if (nueva - ahora).abs() > 0.001 {
            let fisico = w.size();
            w.dispatch_event(WindowEvent::ScaleFactorChanged {
                scale_factor: nueva,
            });
            w.dispatch_event(WindowEvent::Resized {
                size: fisico.to_logical(nueva),
            });
            w.request_redraw();
        }
        self.escala.set(nueva);
        self.zoom_puesto.set(zoom);
    }

    fn conectar_acciones(self: &Rc<Self>, ventana: &Ventana) {
        let a = Acciones::get(ventana);
        // Cada accion de la interfaz llama a un metodo con el mismo nombre.
        macro_rules! conectar {
            ($($en:ident => $metodo:ident($($p:ident),*)),* $(,)?) => {$(
                let yo = Rc::downgrade(self);
                a.$en(move |$($p),*| {
                    if let Some(app) = yo.upgrade() {
                        app.$metodo($($p),*);
                    }
                });
            )*};
        }
        conectar! {
            on_entrar => entrar(quien, secreto, clave),
            on_pedir_permiso => pedir_permiso(correo),
            on_volver => volver(),
            on_abrir_navegador => abrir_navegador(),
            on_usar_sso => usar_sso(correo),
            on_abrir_con_clave => abrir_con_clave(clave),
            on_usar_llave => usar_llave(recordar),
            on_usar_duo => usar_duo(recordar),
            on_reemplazar => reemplazar(),
            on_deshacer_reemplazo => deshacer_reemplazo(),
            on_responder => responder(codigo, recordar),
            on_enviar_correo => cambiar_metodo(),
            on_desbloquear => desbloquear(clave),
            on_desbloquear_con_pin => desbloquear_con_pin(pin),
            on_desbloquear_con_hello => desbloquear_con_hello(),
            on_cambiar_pin => cambiar_pin(),
            on_poner_pin => poner_pin(pin, al_abrir),
            on_cambiar_hello => cambiar_hello(),
            on_cerrar_sesion => pedir_cerrar_sesion(),
            on_bloquear => bloquear(),
            on_filtrar => filtrar(),
            on_ir_a => ir_a(seccion),
            on_ver => ver_entrada(id),
            on_cerrar_panel => cerrar_panel(),
            on_sincronizar => sincronizar_a_mano(),
            on_copiar => copiar_dato(clave),
            on_copiar_de => copiar_de(id, que),
            on_mostrar => mostrar(clave),
            on_abrir => abrir(clave),
            on_abrir_web => abrir_web(parte),
            on_nueva => nueva_entrada(tipo),
            on_editar => editar(),
            on_guardar => guardar(),
            on_descartar => cerrar_panel(),
            on_anadir => anadir(seccion, clase),
            on_quitar => quitar(seccion, puesto),
            on_llave_nueva => llave_nueva(),
            on_llave_pegada => llave_pegada(),
            on_llave_con_clave => llave_con_clave(clave),
            on_alias_crear => alias_crear(),
            on_copiado_a_mano => copiado_a_mano(),
            on_a_la_papelera => a_la_papelera(),
            on_restaurar => restaurar(),
            on_borrar => borrar(),
            on_ver_nueva => ver_nueva(),
            on_carpeta_nueva => carpeta_nueva(),
            on_carpeta_renombrar => carpeta_renombrar(id),
            on_carpeta_borrar => carpeta_borrar(id),
            on_carpeta_guardar => carpeta_guardar(nombre),
            on_carpeta_ver => carpeta_ver(id),
            on_confirmar => confirmar(),
            on_cancelar => cancelar(),
            on_dar_clave => dar_clave(clave),
            on_generador => abrir_generador(para, clave),
            on_generar => generar(),
            on_copiar_generado => copiar_generado(),
            on_usar_generado => usar_generado(),
            on_ver_generadas => ver_generadas(),
            on_ver_antiguas => ver_antiguas(),
            on_borrar_generadas => borrar_generadas(),
            on_copiar_texto => copiar_texto(texto),
            on_ver_ajustes => ver_ajustes(),
            on_buscar_version => buscar_version(a_mano),
            on_actualizar => actualizar(),
            on_guardar_ajustes => cambiar_ajustes(),
            on_cambiar_inicio => cambiar_inicio(),
            on_ver_huella => ver_huella(),
            on_contestar => contestar(si),
            on_exportar_abrir => exportar_abrir(),
            on_exportar => exportar(clave, repetida),
            on_importar_abrir => importar_abrir(),
            on_importar_elegir => importar_elegir(),
            on_importar_clave => importar_clave(clave),
            on_importar => importar(),
            on_clonar => clonar(),
            on_dueno_cambiado => dueno_cambiado(),
            on_compartir_abrir => compartir_abrir(),
            on_compartir_organizacion => compartir_organizacion(),
            on_compartir_guardar => compartir_guardar(),
            on_archivar => archivar(),
            on_desarchivar => desarchivar(),
            on_adjunto_anadir => adjunto_anadir(),
            on_adjunto_bajar => adjunto_bajar(id),
            on_adjunto_borrar => adjunto_borrar(id),
            on_adjunto_renovar => adjunto_renovar(id),
            on_filtrar_envios => poner_envios(),
            on_envio_nuevo => envio_nuevo(de_archivo),
            on_envio_ver => envio_ver(id),
            on_envio_copiar => envio_copiar(id),
            on_envio_borrar => envio_borrar(id),
            on_envio_elegir => envio_elegir(),
            on_envio_guardar => envio_guardar(),
            on_envio_abrir_a_todos => envio_abrir_a_todos(),
            on_cuenta_cambiar => cuenta_cambiar(id),
            on_cuenta_anadir => cuenta_anadir(),
            on_cuenta_volver => cuenta_volver(),
            on_bloquear_todas => bloquear_todas(),
            on_zoom => cambiar_zoom(paso),
            on_pantalla_completa => pantalla_completa(),
            on_minimizar => minimizar(),
            on_cerrar => cerrar(),
        }
    }
}
