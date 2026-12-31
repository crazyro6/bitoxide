//! Polkit: el escritorio pide la contrasena del usuario, o la huella si la tiene puesta.
//!
//! Polkit solo dice si o no. Lo que cierra la cuenta esta en el llavero, que cualquier programa del
//! usuario puede leer: por eso la interfaz avisa antes de dejarlo puesto al volver a abrir.

use std::{
    collections::HashMap,
    io::Write,
    process::{Command, Stdio},
};

use zbus::{Connection, zvariant::Value};
use zeroize::Zeroizing;

use super::{Hello, HelloDelEquipo, firma};
use crate::utiles::esperar;

/// La de `paquetes/linux/io.github.crazyro6.bitoxide.policy`.
const PERMISO: &str = "io.github.crazyro6.bitoxide.unlock";
const SITIO: &str = "org.freedesktop.PolicyKit1";
const CONTESTA: &str = "org.freedesktop.PolicyKit1.Authority";
const RUTA: &str = "/org/freedesktop/PolicyKit1/Authority";
/// Que pueda preguntar a la persona.
const PREGUNTANDO: u32 = 1;

/// El `.deb` lo instala. A quien usa el AppImage se le instala la primera vez que lo activa.
const FICHA: &str = include_str!("../../../paquetes/linux/io.github.crazyro6.bitoxide.policy");
const SITIO_DE_LA_FICHA: &str = "/usr/share/polkit-1/actions/io.github.crazyro6.bitoxide.policy";

impl Hello for HelloDelEquipo {
    /// Si hay polkit.
    fn disponible(&self) -> bool {
        esperar(instalado()).is_ok()
    }

    /// Polkit ensena el texto de su permiso, no el nuestro.
    fn confirmar(&self, _: &str) -> bool {
        let confirmar = async {
            if !instalado().await? {
                instalar()?;
            }
            preguntar().await
        };
        esperar(confirmar).unwrap_or_else(|e| {
            eprintln!("no se puede preguntar a polkit: {e}");
            false
        })
    }

    fn firmar(&self, reto: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.confirmar("").then(|| firma(reto))?
    }
}

/// Si polkit conoce el permiso.
async fn instalado() -> anyhow::Result<bool> {
    type Accion = (
        String,
        String,
        String,
        String,
        String,
        String,
        u32,
        u32,
        u32,
        HashMap<String, String>,
    );
    let bus = Connection::system().await?;
    let r = bus
        .call_method(Some(SITIO), RUTA, Some(CONTESTA), "EnumerateActions", &"")
        .await?;
    let todas: Vec<Accion> = r.body().deserialize()?;
    Ok(todas.iter().any(|a| a.0 == PERMISO))
}

/// El escritorio pide la contrasena de administrador, como la app oficial en el mismo caso.
fn instalar() -> anyhow::Result<()> {
    let mut p = Command::new("pkexec")
        .args(["tee", SITIO_DE_LA_FICHA])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    // Al soltarlo se cierra, y `tee` acaba.
    if let Some(mut dentro) = p.stdin.take() {
        dentro.write_all(FICHA.as_bytes())?;
    }
    anyhow::ensure!(p.wait()?.success(), "no se ha instalado el permiso");
    Ok(())
}

async fn preguntar() -> anyhow::Result<bool> {
    let bus = Connection::system().await?;
    // Por el nombre en el bus y no por el numero de proceso, que otro podria reutilizar.
    let quien = bus.unique_name().map(|n| n.to_string()).unwrap_or_default();
    let quien = (
        "system-bus-name",
        HashMap::from([("name", Value::from(quien))]),
    );
    let nada = HashMap::<&str, &str>::new();
    let r = bus
        .call_method(
            Some(SITIO),
            RUTA,
            Some(CONTESTA),
            "CheckAuthorization",
            &(quien, PERMISO, nada, PREGUNTANDO, ""),
        )
        .await?;
    let (si, ..): (bool, bool, HashMap<String, String>) = r.body().deserialize()?;
    Ok(si)
}
