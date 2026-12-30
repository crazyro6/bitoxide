//! Abrir la cuenta con un PIN o con Windows Hello: la pantalla de bloqueo y sus ajustes.

use std::sync::Arc;

use nucleo::{Hello, MINIMO_PIN, Resultado, Sesion};
use slint::SharedString;

use crate::{app::App, textos::t};

impl App {
    #[cfg(not(test))]
    fn hello(&self) -> Arc<dyn Hello> {
        Arc::new(nucleo::HelloDeWindows(self.manejador().unwrap_or(0)))
    }

    #[cfg(test)]
    fn hello(&self) -> Arc<dyn Hello> {
        self.hello_de_prueba.clone()
    }

    /// Ensena la pantalla de bloqueo, y en cuanto se sabe, con lo que tenga puesto la cuenta.
    pub fn pantalla_bloqueo(&self, s: &Arc<Sesion>) {
        self.ver(|e| {
            e.set_bloqueo_con("clave".into());
            e.set_bloqueo_pin(false);
            e.set_bloqueo_hello(false);
        });
        self.pantalla("bloqueo");
        let s = s.clone();
        self.tarea(async move { s.formas().await }, |app, f| {
            let pin = f.pin.is_some_and(|p| p.lista);
            let hello = f.hello.is_some_and(|h| h.lista);
            app.ver(|e| {
                e.set_bloqueo_pin(pin);
                e.set_bloqueo_hello(hello);
                if hello {
                    e.set_bloqueo_con("hello".into());
                } else if pin {
                    e.set_bloqueo_con("pin".into());
                }
            });
        });
    }

    pub fn desbloquear_con_pin(&self, pin: SharedString) {
        if pin.is_empty() {
            return self.falta("pinRequired");
        }
        self.con_sesion(
            |s| async move { s.desbloquear_con_pin(&pin).await },
            |app, ()| app.ya_abierta(),
        );
    }

    pub fn desbloquear_con_hello(&self) {
        let hello = self.hello();
        self.con_sesion(
            |s| async move { s.desbloquear_con_hello(hello, t("helloTexto")).await },
            |app, ()| app.ya_abierta(),
        );
    }

    /// Lo que tiene puesto la cuenta abierta, para los ajustes.
    pub fn poner_atajos(&self) {
        let permitido = !self.compartido.borrow().normas.sin_pin;
        self.ver(|e| e.set_ajuste_pin_permitido(permitido));
        let Some(s) = self.sesion() else { return };
        let hello = self.hello();
        self.tarea(
            async move { (s.formas().await, hello.disponible()) },
            |app, (f, hay)| {
                app.ver(|e| {
                    e.set_ajuste_pin(f.pin.is_some());
                    e.set_ajuste_hello(f.hello.is_some());
                    e.set_ajuste_hello_reinicio(f.hello.is_none_or(|h| !h.al_abrir));
                    e.set_hay_hello(hay || f.hello.is_some());
                });
            },
        );
    }

    /// Cambia un atajo desde los ajustes. Salga bien o mal, las casillas dicen lo que hay.
    fn cambiar_atajo<F>(&self, trabajo: impl FnOnce(Arc<Sesion>) -> F)
    where
        F: Future<Output = Resultado<()>> + Send + 'static,
    {
        let Some(s) = self.sesion() else { return };
        self.ver(|e| {
            e.set_ocupado(true);
            e.set_problema("".into());
        });
        self.tarea(trabajo(s), |app, r| {
            app.ver(|e| e.set_ocupado(false));
            if let Err(f) = r {
                app.problema(&f);
            }
            app.poner_atajos();
        });
    }

    pub fn cambiar_pin(&self) {
        if self.ver(|e| e.get_ajuste_pin()) {
            self.ver(|e| {
                e.set_problema("".into());
                e.set_dialogo("pin".into());
            });
        } else {
            self.cambiar_atajo(|s| async move { s.quitar_pin().await });
        }
    }

    pub fn poner_pin(&self, pin: SharedString, al_abrir: bool) {
        if pin.chars().count() < MINIMO_PIN {
            return self.falta("pinCorto");
        }
        self.con_sesion(
            move |s| async move { s.poner_pin(&pin, al_abrir).await },
            |app, ()| app.ver_ajustes(),
        );
    }

    pub fn cambiar_hello(&self) {
        let (si, reinicio) = self.ver(|e| (e.get_ajuste_hello(), e.get_ajuste_hello_reinicio()));
        let hello = self.hello();
        self.cambiar_atajo(move |s| async move {
            if si {
                s.poner_hello(hello, t("helloTexto"), !reinicio).await
            } else {
                s.quitar_hello().await
            }
        });
    }

    /// Tras cinco PIN malos.
    pub fn pin_agotado(&self) {
        self.cerrar_sesion("tooManyInvalidPinEntryAttemptsLoggingOut");
    }

    pub fn ya_abierta(&self) {
        if let Some(s) = self.sesion() {
            self.dentro(s);
        }
    }
}
