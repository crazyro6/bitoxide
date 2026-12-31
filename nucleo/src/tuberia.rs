//! Canales por los que otros programas de este equipo hablan con el nuestro.

use std::{io, path::Path};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(unix)]
mod en_unix;
#[cfg(windows)]
mod en_windows;
#[cfg(unix)]
use en_unix as sistema;
#[cfg(windows)]
use en_windows as sistema;

pub(crate) use sistema::{Canal, Tuberia, conectar, programa_del_otro_lado};
/// El canal de la copia del programa que usa esa carpeta de datos, y el del agente SSH.
pub use sistema::{canal_ssh, nombre_de_canal};

/// Como la app oficial. Un mensaje mayor es basura.
const MAXIMO: usize = 1024 * 1024;

/// Una carpeta, en pocas letras.
fn resumen(carpeta: &Path) -> String {
    let carpeta = carpeta.canonicalize().unwrap_or(carpeta.to_path_buf());
    let resumen = Sha256::digest(carpeta.to_string_lossy().as_bytes());
    resumen[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// Lo que hace el programa cuando lo arranca un navegador: pasar los mensajes, cifrados, de uno a
/// otro. Termina cuando se va cualquiera de los dos.
pub async fn hacer_de_puente(canal: &str) -> io::Result<()> {
    let (mut del_programa, mut al_programa) = tokio::io::split(conectar(canal).await?);
    let (mut dentro, mut fuera) = (tokio::io::stdin(), tokio::io::stdout());
    tokio::select! {
        r = tokio::io::copy(&mut dentro, &mut al_programa) => r?,
        r = tokio::io::copy(&mut del_programa, &mut fuera) => r?,
    };
    Ok(())
}

/// Un mensaje va precedido de su tamano, como los del navegador. `None` si ya no hay mas.
pub(crate) async fn leer(de: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut tamano = [0; 4];
    match de.read_exact(&mut tamano).await {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        r => r?,
    };
    let n = u32::from_le_bytes(tamano) as usize;
    if n > MAXIMO {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut cuerpo = vec![0; n];
    de.read_exact(&mut cuerpo).await?;
    Ok(Some(cuerpo))
}

pub(crate) async fn escribir(a: &mut (impl AsyncWrite + Unpin), cuerpo: &[u8]) -> io::Result<()> {
    let tamano = u32::try_from(cuerpo.len()).map_err(io::Error::other)?;
    a.write_all(&tamano.to_le_bytes()).await?;
    a.write_all(cuerpo).await?;
    a.flush().await
}
