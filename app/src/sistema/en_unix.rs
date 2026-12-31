//! Lo que es igual en Linux y en Mac.

use std::{
    fs::{File, TryLockError},
    io,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use slint::{
    ComponentHandle,
    winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent},
};

/// Lo que una segunda copia le dice a la que ya esta abierta.
pub const ENSENAR: &str = "ensenar";

/// La app oficial tampoco escribe en otros programas en estos sistemas: la opcion no sale.
pub fn poner_atajo(letra: Option<u8>) -> bool {
    letra.is_none()
}

/// Aqui las preguntas del sistema no van sobre una ventana.
pub fn ventana_activa() -> isize {
    0
}

pub fn alto_del_menu() -> i32 {
    0
}

/// La coloca el sistema, que no deja que quede fuera de la pantalla.
pub fn hueco_visible(antes: Option<super::Hueco>) -> Option<super::Hueco> {
    antes.filter(|h| h.ancho > 0 && h.alto > 0)
}

/// Si ya hay otra copia con esta carpeta, le pide que ensene su ventana. Devuelve si la hay.
pub fn despertar_a_la_otra(carpeta: &Path) -> bool {
    /// Mientras este programa siga abierto, ningun otro usa la carpeta.
    static NUESTRA: OnceLock<File> = OnceLock::new();
    let cerrojo = match File::create(carpeta.join("abierta")) {
        Ok(c) => c,
        // Se vera al abrir los datos, que es donde se puede explicar.
        Err(_) => return false,
    };
    if !matches!(cerrojo.try_lock(), Err(TryLockError::WouldBlock)) {
        let _ = NUESTRA.set(cerrojo);
        return false;
    }
    let canal = nucleo::nombre_de_canal(carpeta);
    let Ok(motor) = nucleo::motor() else {
        return true;
    };
    // Puede estar aun arrancando.
    for _ in 0..30 {
        if motor
            .block_on(nucleo::mandar_enlace(&canal, ENSENAR))
            .is_ok()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

/// La ultima vez que se ha tocado nuestra ventana.
static TOCADA: Mutex<Option<Instant>> = Mutex::new(None);

/// Apunta cuando se toca la ventana, para el bloqueo por inactividad.
pub fn atender_a(ventana: &crate::Ventana) {
    ventana.window().on_winit_window_event(|_, que| {
        let tocada = matches!(
            que,
            WindowEvent::KeyboardInput { .. }
                | WindowEvent::CursorMoved { .. }
                | WindowEvent::MouseInput { .. }
                | WindowEvent::MouseWheel { .. }
                | WindowEvent::Touch(_)
                | WindowEvent::Focused(true)
        );
        if tocada && let Ok(mut t) = TOCADA.lock() {
            *t = Some(Instant::now());
        }
        EventResult::Propagate
    });
}

/// Tiempo desde la ultima tecla o movimiento de raton en nuestra ventana.
pub fn sin_tocar() -> Option<Duration> {
    Some(TOCADA.lock().ok()?.as_ref()?.elapsed())
}

/// Tiempo que lleva encendido el equipo. Cuenta tambien el suspendido.
pub fn reloj() -> Duration {
    const CUAL: libc::clockid_t = if cfg!(target_os = "linux") {
        // `CLOCK_BOOTTIME`, que no esta en Mac: alli el monotono ya cuenta el tiempo suspendido.
        7
    } else {
        libc::CLOCK_MONOTONIC
    };
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` vive durante la llamada.
    unsafe { libc::clock_gettime(CUAL, &mut t) };
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

/// El archivo que hay que abrir para abrir este programa.
pub fn programa() -> io::Result<PathBuf> {
    let yo = std::env::current_exe()?;
    // Dentro de un AppImage, el programa esta en una carpeta que desaparece al cerrarlo.
    let suyo = |v| std::env::var_os(v).map(PathBuf::from);
    match (suyo("APPIMAGE"), suyo("APPDIR")) {
        (Some(archivo), Some(dentro)) if yo.starts_with(&dentro) => Ok(archivo),
        _ => Ok(yo),
    }
}

/// Escribe un archivo, y su carpeta si no esta.
pub fn escribir_archivo(ruta: &Path, texto: &str) -> io::Result<()> {
    if let Some(c) = ruta.parent() {
        std::fs::create_dir_all(c)?;
    }
    std::fs::write(ruta, texto)
}

/// Borra un archivo. Que no este no es un fallo.
pub fn borrar_archivo(ruta: &Path) -> io::Result<()> {
    match std::fs::remove_file(ruta) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

pub fn empieza_con_el_equipo() -> bool {
    super::archivo_de_inicio().is_ok_and(|a| a.exists())
}

pub fn empezar_con_el_equipo(si: bool) -> io::Result<()> {
    let archivo = super::archivo_de_inicio()?;
    if !si {
        return borrar_archivo(&archivo);
    }
    let programa = programa()?;
    escribir_archivo(
        &archivo,
        &super::ficha_de_inicio(&programa.to_string_lossy()),
    )
}

/// La carpeta del usuario.
pub fn casa() -> io::Result<PathBuf> {
    let casa = std::env::var_os("HOME").filter(|c| !c.is_empty());
    casa.map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "falta HOME"))
}

/// Espera a que se elija un archivo. En Linux solo la llama [`super::elegir_aparte`].
#[cfg(any(not(test), target_os = "macos"))]
pub fn elegir_aqui(que: &super::Elegir) -> Option<PathBuf> {
    use super::Elegir;
    let d = rfd::FileDialog::new();
    match que {
        Elegir::Abrir => d
            .add_filter("JSON, CSV", &["json", "csv"])
            .add_filter("*", &["*"])
            .pick_file(),
        Elegir::Cualquiera => d.pick_file(),
        Elegir::Guardar { nombre, extension } => {
            let d = d.set_file_name(nombre);
            if extension.is_empty() {
                d.save_file()
            } else {
                d.add_filter(extension, &[extension]).save_file()
            }
        }
    }
}

/// Firma con una llave de seguridad conectada por USB, y espera a que la persona la conecte y la
/// toque. `None` si no lo hace a tiempo o la llave no es de la cuenta.
// shortcut: sin el PIN de la llave, que Bitwarden no pide para el segundo paso, y sin las antiguas que
// solo hablan U2F; pedirlo si algun servidor lo exige.
pub fn firmar_con_llave(_: isize, p: &nucleo::PeticionLlave) -> Option<nucleo::FirmaLlave> {
    use ctap_hid_fido2::{Cfg, FidoKeyHid, fidokey::GetAssertionArgsBuilder, get_fidokey_devices};
    let fin = Instant::now() + Duration::from_millis(p.espera_ms.into());
    let conectadas = loop {
        let hay = get_fidokey_devices();
        if !hay.is_empty() {
            break hay;
        }
        if Instant::now() > fin {
            return None;
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    let mut cfg = Cfg::init();
    cfg.keep_alive_msg.clear();
    // Ella misma hace el resumen de los datos.
    let mut pide = GetAssertionArgsBuilder::new(&p.sitio, p.datos.as_bytes());
    if p.persona != nucleo::Persona::Siempre {
        pide = pide.without_pin_and_uv();
    }
    for id in &p.llaves {
        pide = pide.add_credential_id(id);
    }
    let pide = pide.build();
    // La que no es de la cuenta contesta que no.
    conectadas.into_iter().find_map(|llave| {
        let r =
            FidoKeyHid::new(&[llave.param], &cfg).and_then(|l| l.get_assertion_with_args(&pide));
        let firma = r
            .inspect_err(|e| eprintln!("la llave de seguridad no firma: {e}"))
            .ok()?
            .into_iter()
            .next()?;
        // Con una sola llave en la lista, algunas no repiten cual es.
        let llave = match firma.credential_id {
            id if id.is_empty() => p.llaves.first()?.clone(),
            id => id,
        };
        Some(nucleo::FirmaLlave {
            llave,
            autenticador: firma.auth_data,
            firma: firma.signature,
        })
    })
}

/// Una ventana nuestra con la pregunta, delante de las demas.
#[cfg(not(test))]
pub fn preguntar_en_una_ventana(titulo: &str, texto: &str) -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    let (titulo, texto) = (titulo.to_owned(), texto.to_owned());
    let ensenar = move || {
        let v = match crate::Pregunta::new() {
            Ok(v) => v,
            Err(e) => return eprintln!("no se puede preguntar: {e}"),
        };
        v.set_titulo(titulo.into());
        v.set_texto(texto.into());
        v.set_si(crate::textos::t("yes").into());
        v.set_no(crate::textos::t("no").into());
        // La ventana se guarda en su propia respuesta, y se suelta al contestar.
        let viva = std::rc::Rc::new(std::cell::RefCell::new(Some(v.clone_strong())));
        let contestar = {
            let viva = viva.clone();
            move |si: bool| {
                let _ = tx.send(si);
                if let Some(v) = viva.take() {
                    let _ = v.hide();
                }
            }
        };
        let cerrar = contestar.clone();
        v.window().on_close_requested(move || {
            cerrar(false);
            slint::CloseRequestResponse::HideWindow
        });
        v.on_contestar(contestar);
        if let Err(e) = v.show() {
            eprintln!("no se puede preguntar: {e}");
            viva.take();
        }
    };
    if slint::invoke_from_event_loop(ensenar).is_err() {
        return false;
    }
    // Si la ventana desaparece sin contestar, es que no.
    rx.recv().unwrap_or(false)
}

/// Con una carpeta larga y otra corta, y sin tocar nada del usuario.
#[cfg(test)]
#[test]
fn una_segunda_copia_no_se_abre() {
    let carpeta = std::env::temp_dir().join(format!("app-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&carpeta).unwrap();
    assert!(!despertar_a_la_otra(&carpeta));
    // Un cerrojo se puede pedir dos veces desde el mismo programa: cuenta como otra copia.
    let otra = File::create(carpeta.join("abierta")).unwrap();
    assert!(matches!(otra.try_lock(), Err(TryLockError::WouldBlock)));
    std::fs::remove_dir_all(&carpeta).unwrap();
}
