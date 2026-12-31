//! La version portatil y las versiones nuevas. En Windows el programa se instala y se cambia el solo;
//! en Linux y en Mac lo hace el paquete, y aqui solo se avisa.

use std::path::PathBuf;

use nucleo::Novedad;

use crate::{app::App, textos::t};

#[cfg(windows)]
mod en_windows;
#[cfg(windows)]
pub use en_windows::*;

/// Donde se publican las versiones.
const SITIO: &str = "https://github.com/crazyro6/rustwarden/releases/latest/download/";
#[cfg(unix)]
const PAGINA: &str = "https://github.com/crazyro6/rustwarden/releases/latest";
/// Clave publica de quien firma las versiones. Mientras este vacia, no se buscan.
const FIRMA: &str = include_str!("../firma.pub");

/// El archivo que abre la persona.
fn este_programa() -> std::io::Result<PathBuf> {
    #[cfg(windows)]
    return std::env::current_exe();
    #[cfg(unix)]
    crate::sistema::programa()
}

/// La carpeta `data` que hay junto al programa, si es la version portatil.
pub fn datos_al_lado() -> Option<PathBuf> {
    let datos = este_programa().ok()?.parent()?.join("data");
    datos.is_dir().then_some(datos)
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn se_puede_actualizar() -> bool {
    !FIRMA.trim().is_empty()
}

impl App {
    /// `a_mano` si lo ha pedido la persona: entonces se le dice tambien que no hay nada.
    pub fn buscar_version(&self, a_mano: bool) {
        if !se_puede_actualizar() || (!a_mano && !self.ajustes.borrow().actualizaciones) {
            return;
        }
        self.tarea(
            nucleo::buscar_novedad(SITIO, FIRMA, VERSION),
            move |app, r| match r {
                Ok(Some(n)) => app.hay_novedad(n),
                Ok(None) if a_mano => app.avisar(&t("actualizarAlDia")),
                Err(e) if a_mano => app.problema(&e),
                // shortcut: solo se mira al abrir el programa y a mano; cada dia si la gente lo deja semanas abierto.
                _ => {}
            },
        );
    }

    fn hay_novedad(&self, n: Novedad) {
        let texto = format!("{} {}", t("actualizarHay"), n.version);
        self.ver(|e| e.set_version_nueva(texto.into()));
        *self.novedad.borrow_mut() = Some(n);
    }

    /// Lleva a la pagina de donde se baja.
    #[cfg(unix)]
    pub fn actualizar(&self) {
        self.navegador(PAGINA);
    }

    /// Baja la version nueva, la pone y vuelve a empezar.
    #[cfg(windows)]
    pub fn actualizar(&self) {
        self.si_no_hay_cambios(|app: &std::rc::Rc<App>| {
            let Some(n) = app.novedad.take() else { return };
            app.ver(|e| {
                e.set_ocupado(true);
                e.set_problema("".into());
            });
            let trabajo = async move {
                let programa = n.bajar().await;
                (n, programa)
            };
            app.tarea(trabajo, |app, (n, programa)| {
                app.ver(|e| e.set_ocupado(false));
                *app.novedad.borrow_mut() = Some(n);
                let puesto = programa.and_then(|p| {
                    let yo = std::env::current_exe();
                    yo.and_then(|yo| poner_programa(&yo, &p))
                        .map_err(|e| nucleo::Fallo::Otro(e.into()))
                });
                match puesto {
                    Ok(()) => {
                        app.volver_a_empezar.set(true);
                        let _ = slint::quit_event_loop();
                    }
                    Err(e) => app.problema(&e),
                }
            });
        });
    }
}
