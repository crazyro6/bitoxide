//! Lo propio de Mac.

use std::{
    io,
    path::{Path, PathBuf},
    ptr::NonNull,
    time::Duration,
};

use block2::RcBlock;
use objc2::{AnyThread, define_class, msg_send, rc::Retained, sel};
use objc2_app_kit::{
    NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceWillSleepNotification,
};
use objc2_foundation::{
    NSAppleEventDescriptor, NSAppleEventManager, NSDistributedNotificationCenter, NSLocale,
    NSNotification, NSNotificationCenter, NSObject, NSString, ns_string,
};

use super::{ESCONDIDO, Momento, casa};
use crate::app::App;

/// Como se llama el programa para el sistema. El de `paquetes/mac/Info.plist`.
pub const NOMBRE: &str = "io.github.crazyro6.bitoxide";

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGEventSourceSecondsSinceLastEventType(estado: i32, que: u32) -> f64;
}

/// Tiempo sin que nadie toque el equipo.
pub fn equipo_quieto() -> Duration {
    // SAFETY: solo recibe numeros: el estado de los aparatos (1) y cualquier cosa que les pase.
    let s = unsafe { CGEventSourceSecondsSinceLastEventType(1, u32::MAX) };
    Duration::try_from_secs_f64(s).unwrap_or_default()
}

/// Se llama desde el hilo de la interfaz, y los avisos llegan a ese mismo hilo.
pub fn vigilar_el_equipo(_: &Path) {
    let equipo = NSWorkspace::sharedWorkspace().notificationCenter();
    let todos = NSDistributedNotificationCenter::defaultCenter();
    // SAFETY: son nombres fijos del sistema.
    let (duerme, vuelve) = unsafe {
        (
            NSWorkspaceWillSleepNotification,
            NSWorkspaceDidWakeNotification,
        )
    };
    avisar_de(&equipo, duerme, Momento::Suspendido);
    // Al volver se repite, por si no dio tiempo al suspender.
    avisar_de(&equipo, vuelve, Momento::Suspendido);
    let bloqueo = ns_string!("com.apple.screenIsLocked");
    avisar_de(&todos, bloqueo, Momento::Bloqueado);
    recibir_enlaces();
    // Otra vez con el programa ya en marcha: al arrancar, el sistema pone lo suyo encima.
    let _ = slint::invoke_from_event_loop(recibir_enlaces);
}

fn avisar_de(centro: &NSNotificationCenter, nombre: &NSString, que: Momento) {
    let f = RcBlock::new(move |_: NonNull<NSNotification>| App::actual(|a| a.con_windows(que)));
    // SAFETY: lo que hace no sale de este hilo, que es donde se avisa.
    let visto =
        unsafe { centro.addObserverForName_object_queue_usingBlock(Some(nombre), None, None, &f) };
    // Dura lo que el programa.
    std::mem::forget(visto);
}

const fn letras(t: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*t)
}

define_class!(
    // SAFETY: `NSObject` no pide nada a quien hereda de el, y no hay `Drop`.
    #[unsafe(super(NSObject))]
    #[name = "BitoxideAvisos"]
    struct Avisos;

    impl Avisos {
        /// Han abierto un enlace `bitwarden://`.
        #[unsafe(method(enlace:contesta:))]
        fn enlace(&self, que: &NSAppleEventDescriptor, _: &NSAppleEventDescriptor) {
            let enlace = que.paramDescriptorForKeyword(letras(b"----"));
            if let Some(e) = enlace.and_then(|e| e.stringValue()) {
                App::actual(|a| a.llega_enlace(&e.to_string()));
            }
        }

        /// Han pulsado su icono con el programa ya abierto.
        #[unsafe(method(abrir:contesta:))]
        fn abrir(&self, _: &NSAppleEventDescriptor, _: &NSAppleEventDescriptor) {
            App::actual(|a| a.traer());
        }
    }
);

fn recibir_enlaces() {
    let avisos = Avisos::alloc().set_ivars(());
    // SAFETY: es el `init` de `NSObject`.
    let avisos: Retained<Avisos> = unsafe { msg_send![super(avisos), init] };
    let gestor = NSAppleEventManager::sharedAppleEventManager();
    // SAFETY: los dos metodos existen y reciben lo que da el sistema.
    unsafe {
        gestor.setEventHandler_andSelector_forEventClass_andEventID(
            &avisos,
            sel!(enlace:contesta:),
            letras(b"GURL"),
            letras(b"GURL"),
        );
        gestor.setEventHandler_andSelector_forEventClass_andEventID(
            &avisos,
            sel!(abrir:contesta:),
            letras(b"aevt"),
            letras(b"rapp"),
        );
    }
    // El gestor no lo guarda. Dura lo que el programa.
    std::mem::forget(avisos);
}

pub fn elegir_archivo(_: isize, que: &super::Elegir) -> Option<PathBuf> {
    super::en_unix::elegir_aqui(que)
}

pub fn archivo_de_inicio() -> io::Result<PathBuf> {
    Ok(casa()?.join(format!("Library/LaunchAgents/{NOMBRE}.plist")))
}

pub fn ficha_de_inicio(programa: &str) -> String {
    let programa = programa.replace('&', "&amp;").replace('<', "&lt;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{NOMBRE}</string>
<key>ProgramArguments</key><array><string>{programa}</string><string>{ESCONDIDO}</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
"#
    )
}

/// El primer idioma de los elegidos, como `es-ES`.
pub fn idioma() -> String {
    let todos = NSLocale::preferredLanguages();
    todos
        .firstObject()
        .map_or_else(String::new, |l| l.to_string())
}

/// Abre una pagina en el navegador. `web` ya ha pasado por `direccion_web`.
pub fn abrir_web(web: &str) {
    debug_assert!(web.starts_with("https://") || web.starts_with("http://"));
    match std::process::Command::new("/usr/bin/open").arg(web).spawn() {
        // Que no quede a medias en la lista de procesos.
        Ok(mut p) => drop(std::thread::spawn(move || p.wait())),
        Err(e) => eprintln!("no se puede abrir el navegador: {e}"),
    }
}
