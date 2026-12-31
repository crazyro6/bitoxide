//! Lo que llega del navegador: la extension oficial, que pide la clave de una cuenta, y los enlaces
//! `bitwarden://`. Y el boton para que lleguen aqui en vez de a la app oficial.

use std::sync::Arc;

use nucleo::{Escritorio, Hello, Metodo, Sesion, UserId, codigo_de_duo};

use crate::{app::App, reemplazo::Reemplazo, textos::t};

pub struct Puente {
    #[cfg(test)]
    pub hello: Arc<nucleo::HelloDePrueba>,
}

/// Hace algo en el hilo de la interfaz y espera la respuesta.
pub async fn en_la_app<T: Send + 'static>(
    f: impl FnOnce(&std::rc::Rc<App>) -> Option<T> + Send + 'static,
) -> Option<T> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let encargo = move || App::actual(|app| drop(tx.send(f(app))));
    slint::invoke_from_event_loop(encargo).ok()?;
    rx.await.ok()?
}

#[async_trait::async_trait]
impl Escritorio for Puente {
    async fn cuenta(&self, usuario: UserId) -> Option<(Arc<Sesion>, String)> {
        // shortcut: una cuenta que no se ha mirado desde que se abrio el programa cuenta como que no
        // esta; abrirla aqui si alguien usa la extension con varias.
        en_la_app(move |app| {
            let cuentas = app.cuentas.borrow();
            let c = cuentas.iter().find(|c| c.usuario == usuario)?;
            Some((
                c.sesion.clone()?,
                format!("{} {}", t("navegadorPide"), c.correo),
            ))
        })
        .await
    }

    /// La pregunta sale delante de lo que tenga la persona, que es el navegador.
    fn hello(&self) -> Arc<dyn Hello> {
        #[cfg(test)]
        return self.hello.clone();
        #[cfg(not(test))]
        Arc::new(nucleo::HelloDelEquipo(crate::sistema::ventana_activa()))
    }

    fn texto(&self) -> String {
        t("navegadorConfirma")
    }

    fn enlace(&self, enlace: String) {
        let _ = slint::invoke_from_event_loop(move || {
            App::actual(|app| {
                #[cfg(unix)]
                if enlace == crate::sistema::ENSENAR {
                    return app.traer();
                }
                app.llega_enlace(&enlace);
            });
        });
    }
}

impl App {
    /// Escucha siempre: sin Windows Hello puesto en una cuenta no hay nada que dar, y con el, decide
    /// la persona cada vez.
    pub fn escuchar_al_navegador(&self) {
        let canal = nucleo::nombre_de_canal(&self.carpeta);
        let puente = Arc::new(Puente {
            #[cfg(test)]
            hello: self.hello_de_prueba.clone(),
        });
        self.motor.spawn(async move {
            if let Err(e) = nucleo::atender_navegadores(&canal, puente).await {
                eprintln!("no se puede hablar con el navegador: {e}");
            }
        });
    }

    fn reemplazo(&self) -> std::io::Result<Reemplazo> {
        #[cfg(test)]
        return Err(std::io::ErrorKind::Unsupported.into());
        #[cfg(not(test))]
        Reemplazo::nuevo(&self.carpeta)
    }

    pub fn poner_reemplazo(&self) {
        let (puesto, atras) = self
            .reemplazo()
            .map_or((false, false), |r| (r.puesto(), r.se_puede_deshacer()));
        self.ver(|e| {
            e.set_reemplazo_puesto(puesto);
            e.set_reemplazo_atras(atras);
        });
    }

    pub fn reemplazar(&self) {
        self.preguntar(
            "reemplazar",
            "reemplazarExplica",
            "reemplazar",
            false,
            |app| app.cambiar_reemplazo(Reemplazo::poner, "reemplazoHecho"),
        );
    }

    pub fn deshacer_reemplazo(&self) {
        self.cambiar_reemplazo(Reemplazo::deshacer, "reemplazoDeshecho");
    }

    fn cambiar_reemplazo(&self, que: fn(&Reemplazo) -> std::io::Result<()>, hecho: &str) {
        match self.reemplazo().and_then(|r| que(&r)) {
            Ok(()) => self.avisar(&t(hecho)),
            Err(e) => self.avisar(&format!("{} {e}", t("falloAjustes"))),
        }
        self.poner_reemplazo();
    }

    /// Sigue en la pagina de Duo, y vuelve por un enlace.
    pub fn usar_duo(&self, recordar: bool) {
        let Some(p) = self.pendiente.borrow().clone() else {
            return;
        };
        // Sin los enlaces, la respuesta iria a la app oficial.
        if !self.en_pruebas() && !self.reemplazo().is_ok_and(|r| r.puesto()) {
            return self.preguntar(
                "reemplazar",
                "duoEnlaces",
                "reemplazar",
                false,
                move |app| {
                    app.cambiar_reemplazo(Reemplazo::poner, "reemplazoHecho");
                    if app.reemplazo().is_ok_and(|r| r.puesto()) {
                        app.usar_duo(recordar);
                    }
                },
            );
        }
        self.ver(|e| {
            e.set_ocupado(true);
            e.set_problema("".into());
        });
        let puesto = self.metodo();
        let trabajo = async move {
            let mut p = p.lock().await;
            let metodo = p.metodos().get(puesto).copied();
            p.pedir_duo(metodo.unwrap_or(Metodo::Duo)).await
        };
        self.tarea(trabajo, move |app, r| {
            app.ver(|e| e.set_ocupado(false));
            match r {
                Ok(pagina) => {
                    app.duo.set(Some(recordar));
                    app.navegador(&pagina);
                }
                Err(f) => app.problema(&f),
            }
        });
    }

    /// Cualquier pagina puede abrir uno: solo se hace caso al que se esperaba.
    pub fn llega_enlace(&self, enlace: &str) {
        if self.ver(|e| e.get_pantalla()) != "codigo" {
            return;
        }
        if let Some(codigo) = codigo_de_duo(enlace)
            && let Some(recordar) = self.duo.take()
        {
            self.responder(codigo.into(), recordar);
        }
    }
}
