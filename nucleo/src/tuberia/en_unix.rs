//! Un archivo de tipo `socket` en la carpeta de datos, que solo abre su dueno.

use std::{
    io,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
};

use tokio::net::{UnixListener, UnixStream};

/// Lo mas largo que admite la ruta de un canal, en Mac.
const MAXIMO_RUTA: usize = 103;

pub type Canal = UnixStream;

pub struct Tuberia {
    ruta: PathBuf,
    oido: UnixListener,
}

impl Tuberia {
    /// Falla si otro programa atiende ya en ese sitio.
    pub fn abrir(nombre: &str) -> io::Result<Self> {
        let ruta = PathBuf::from(nombre);
        if let Ok(m) = ruta.symlink_metadata() {
            // Un archivo cualquiera no se pisa. De un programa que se cerro mal queda el suyo.
            if !m.file_type().is_socket() || std::os::unix::net::UnixStream::connect(&ruta).is_ok()
            {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            std::fs::remove_file(&ruta)?;
        }
        let oido = UnixListener::bind(&ruta)?;
        std::fs::set_permissions(&ruta, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self { ruta, oido })
    }

    pub async fn aceptar(&mut self) -> io::Result<UnixStream> {
        loop {
            let (canal, _) = self.oido.accept().await?;
            // Falla si el otro ya se ha ido: no es motivo para dejar de atender.
            if es_nuestro(&canal).unwrap_or(false) {
                return Ok(canal);
            }
        }
    }
}

impl Drop for Tuberia {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.ruta);
    }
}

/// Si al otro lado esta el mismo usuario.
fn es_nuestro(canal: &UnixStream) -> io::Result<bool> {
    // SAFETY: no recibe nada y no falla.
    Ok(canal.peer_cred()?.uid() == unsafe { libc::geteuid() })
}

/// El archivo del programa que esta al otro lado, sin la carpeta.
pub fn programa_del_otro_lado(canal: &UnixStream) -> Option<String> {
    let ruta = programa(canal.peer_cred().ok()?.pid()?)?;
    Some(ruta.file_name()?.to_string_lossy().into_owned())
}

#[cfg(target_os = "linux")]
fn programa(proceso: i32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{proceso}/exe")).ok()
}

#[cfg(target_os = "macos")]
fn programa(proceso: i32) -> Option<PathBuf> {
    let mut ruta = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: el hueco es del tamano que se dice.
    let n = unsafe { libc::proc_pidpath(proceso, ruta.as_mut_ptr().cast(), ruta.len() as u32) };
    ruta.truncate(usize::try_from(n).ok().filter(|n| *n > 0)?);
    Some(String::from_utf8(ruta).ok()?.into())
}

/// Donde pone el agente quien quiera usarlo, con `SSH_AUTH_SOCK`. Como la app oficial, con otro nombre.
pub fn canal_ssh() -> String {
    let casa = std::env::var("HOME").unwrap_or_default();
    format!("{casa}/.bitoxide-ssh-agent.sock")
}

pub fn nombre_de_canal(carpeta: &Path) -> String {
    let dentro = carpeta.join("canal").to_string_lossy().into_owned();
    // Sitio de sobra para lo que le pongan detras.
    if dentro.len() + 10 <= MAXIMO_RUTA {
        return dentro;
    }
    format!("/tmp/bitoxide-{}", super::resumen(carpeta))
}

pub async fn conectar(nombre: &str) -> io::Result<UnixStream> {
    let canal = UnixStream::connect(nombre).await?;
    // En `/tmp` puede escribir cualquiera.
    if es_nuestro(&canal)? {
        Ok(canal)
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}
