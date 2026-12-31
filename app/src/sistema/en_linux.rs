//! Lo propio de Linux: casi todo se le pregunta al escritorio por D-Bus.

use std::{
    ffi::OsString,
    io,
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use futures_util::StreamExt;
use zbus::{Connection, MatchRule, MessageStream, message::Type, zvariant::OwnedFd};

use super::{ESCONDIDO, Elegir, Momento, casa, en_la_app};

/// Como se llama el programa para el escritorio.
pub const NOMBRE: &str = "io.github.crazyro6.bitoxide";
const SESIONES: &str = "org.freedesktop.login1";
const GESTOR: &str = "org.freedesktop.login1.Manager";
const RUTA: &str = "/org/freedesktop/login1";

/// Milisegundos sin que nadie toque el equipo.
static QUIETO: AtomicU64 = AtomicU64::new(0);

pub fn equipo_quieto() -> Duration {
    Duration::from_millis(QUIETO.load(Ordering::Relaxed))
}

/// En un hilo que espera a lo que diga el escritorio.
pub fn vigilar_el_equipo(_: &Path) {
    std::thread::spawn(|| {
        let motor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let Ok(motor) = motor else { return };
        motor.block_on(async {
            // Si falta uno de los dos, el otro sigue sirviendo.
            let (a, b) = tokio::join!(vigilar_la_pantalla(), vigilar_el_sueno());
            for e in [a.err(), b.err()].into_iter().flatten() {
                eprintln!("no se puede vigilar el equipo: {e}");
            }
        });
    });
}

/// El bloqueo de la pantalla y el tiempo sin tocar nada.
async fn vigilar_la_pantalla() -> zbus::Result<()> {
    let bus = Connection::session().await?;
    // GNOME, KDE y los demas lo dicen igual, cada uno con su nombre.
    let regla = MatchRule::builder()
        .msg_type(Type::Signal)
        .member("ActiveChanged")?
        .build();
    let mut avisos = MessageStream::for_match_rule(regla, &bus, None).await?;
    let mut cada = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            m = avisos.next() => {
                let Some(m) = m else { return Ok(()) };
                let m = m?;
                let suyo = m.header().interface().is_some_and(|i| i.ends_with(".ScreenSaver"));
                if suyo && m.body().deserialize::<bool>().unwrap_or(false) {
                    // Puede tardar hasta un segundo, y aqui no hay nada mas que hacer.
                    en_la_app(|app| app.con_windows(Momento::Bloqueado));
                }
            }
            _ = cada.tick() => QUIETO.store(sin_nadie(&bus).await.unwrap_or(0), Ordering::Relaxed),
        }
    }
}

/// Milisegundos desde que alguien toco el equipo. `None` si este escritorio no lo dice.
// shortcut: GNOME, KDE y cualquiera con X11; los demas de Wayland, con `ext-idle-notify`, si alguien lo pide.
async fn sin_nadie(bus: &Connection) -> Option<u64> {
    let r = bus
        .call_method(
            Some("org.gnome.Mutter.IdleMonitor"),
            "/org/gnome/Mutter/IdleMonitor/Core",
            Some("org.gnome.Mutter.IdleMonitor"),
            "GetIdletime",
            &(),
        )
        .await;
    if let Ok(r) = r {
        return r.body().deserialize().ok();
    }
    if std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return en_x11().ok();
    }
    let r = bus
        .call_method(
            Some("org.freedesktop.ScreenSaver"),
            "/org/freedesktop/ScreenSaver",
            Some("org.freedesktop.ScreenSaver"),
            "GetSessionIdleTime",
            &(),
        )
        .await;
    // KDE lo da en milisegundos.
    r.ok()?.body().deserialize::<u32>().ok().map(u64::from)
}

fn en_x11() -> Result<u64, Box<dyn std::error::Error>> {
    use x11rb::{connection::Connection, protocol::screensaver::ConnectionExt};
    let (x, pantalla) = x11rb::connect(None)?;
    let raiz = x.setup().roots.get(pantalla).ok_or("sin pantalla")?.root;
    Ok(x.screensaver_query_info(raiz)?
        .reply()?
        .ms_since_user_input
        .into())
}

/// Al suspender, pide un momento para bloquear antes.
async fn vigilar_el_sueno() -> zbus::Result<()> {
    let bus = Connection::system().await?;
    let regla = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(SESIONES)?
        .interface(GESTOR)?
        .member("PrepareForSleep")?
        .build();
    let mut avisos = MessageStream::for_match_rule(regla, &bus, None).await?;
    let mut _espera = esperanos(&bus).await;
    while let Some(m) = avisos.next().await {
        let se_duerme: bool = m?.body().deserialize()?;
        // Al volver se repite, por si no dio tiempo.
        en_la_app(|app| app.con_windows(Momento::Suspendido));
        _espera = if se_duerme {
            None
        } else {
            esperanos(&bus).await
        };
    }
    Ok(())
}

/// Mientras viva, el equipo espera un poco antes de suspenderse.
async fn esperanos(bus: &Connection) -> Option<OwnedFd> {
    let datos = ("sleep", "Bitoxide", "Lock the vault", "delay");
    let r = bus
        .call_method(Some(SESIONES), RUTA, Some(GESTOR), "Inhibit", &datos)
        .await;
    r.ok()?.body().deserialize().ok()
}

/// Asi se arranca este programa para que solo ensene la ventana de elegir archivos.
pub const ELEGIR: &str = "--elegir";

/// El escritorio no se la ensena a un programa que cierra su memoria a los demas, como este: la pide
/// otra copia, que no tiene nada que esconder, y que dice por su salida lo que se ha elegido.
pub fn elegir_archivo(_: isize, que: &Elegir) -> Option<PathBuf> {
    let mut orden = std::process::Command::new(std::env::current_exe().ok()?);
    orden.arg(ELEGIR);
    match que {
        Elegir::Abrir => orden.arg("abrir"),
        Elegir::Cualquiera => orden.arg("cualquiera"),
        Elegir::Guardar { nombre, extension } => orden.args(["guardar", nombre, extension]),
    };
    let r = orden
        .stderr(std::process::Stdio::inherit())
        .output()
        .inspect_err(|e| eprintln!("no se puede elegir un archivo: {e}"))
        .ok()?;
    let ruta = PathBuf::from(OsString::from_vec(r.stdout));
    (r.status.success() && ruta.is_absolute()).then_some(ruta)
}

/// Lo que hace esa otra copia.
#[cfg(not(test))]
pub fn elegir_aparte(mut datos: impl Iterator<Item = OsString>) -> io::Result<()> {
    let mut dato = || {
        datos
            .next()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    };
    let que = match dato().as_str() {
        "abrir" => Elegir::Abrir,
        "guardar" => Elegir::Guardar {
            nombre: dato(),
            extension: dato(),
        },
        _ => Elegir::Cualquiera,
    };
    let ruta = super::en_unix::elegir_aqui(&que).unwrap_or_default();
    io::Write::write_all(&mut io::stdout(), &ruta.into_os_string().into_vec())
}

pub fn archivo_de_inicio() -> io::Result<PathBuf> {
    Ok(casa()?.join(format!(".config/autostart/{NOMBRE}.desktop")))
}

pub fn ficha_de_inicio(programa: &str) -> String {
    let orden = para_escritorio(programa);
    format!(
        "[Desktop Entry]\nType=Application\nName=Bitoxide\nExec={orden} {ESCONDIDO}\nIcon={NOMBRE}\n"
    )
}

/// Una ruta dentro de `Exec`, con sus comillas.
pub fn para_escritorio(ruta: &str) -> String {
    let mut r = String::from("\"");
    for c in ruta.chars() {
        match c {
            '"' | '`' | '$' => r.extend(['\\', '\\', c]),
            '\\' => r.push_str(r"\\\\"),
            '%' => r.push_str("%%"),
            c => r.push(c),
        }
    }
    r + "\""
}

/// El idioma del escritorio, como `es-ES`.
pub fn idioma() -> String {
    let l = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find(|v| !v.is_empty())
        .unwrap_or_default();
    let l = l.split(['.', '@']).next().unwrap_or_default();
    l.replace('_', "-")
}

/// Abre una pagina en el navegador. `web` ya ha pasado por `direccion_web`.
pub fn abrir_web(web: &str) {
    debug_assert!(web.starts_with("https://") || web.starts_with("http://"));
    match std::process::Command::new("xdg-open").arg(web).spawn() {
        // Que no quede a medias en la lista de procesos.
        Ok(mut p) => drop(std::thread::spawn(move || p.wait())),
        Err(e) => eprintln!("no se puede abrir el navegador: {e}"),
    }
}

#[cfg(test)]
#[test]
fn las_rutas_raras_no_rompen_la_orden() {
    assert_eq!(para_escritorio("/opt/a b/x"), "\"/opt/a b/x\"");
    assert_eq!(para_escritorio("/a%u"), "\"/a%%u\"");
    assert_eq!(para_escritorio("/a\"$"), r#""/a\\"\\$""#);
    assert!(ficha_de_inicio("/x").contains("\nExec=\"/x\" --segundo-plano\n"));
}
