//! Canales con nombre de Windows, por los que otros programas de este equipo hablan con el nuestro.
//! Solo puede abrirlos quien ha iniciado la sesion de Windows, y nunca desde otro equipo.

use std::{
    ffi::c_void, io, os::windows::io::AsRawHandle, path::Path, ptr::null_mut, time::Duration,
};

use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions,
    },
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_PIPE_BUSY, LocalFree},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
    System::{
        Pipes::GetNamedPipeClientProcessId,
        Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW},
    },
};

/// Como la app oficial. Un mensaje mayor es basura.
const MAXIMO: usize = 1024 * 1024;

pub struct Tuberia {
    nombre: String,
    libre: NamedPipeServer,
}

impl Tuberia {
    /// Falla si otro programa ya tiene ese nombre.
    pub fn abrir(nombre: &str) -> io::Result<Self> {
        Ok(Self {
            libre: crear(nombre, true)?,
            nombre: nombre.to_owned(),
        })
    }

    pub async fn aceptar(&mut self) -> io::Result<NamedPipeServer> {
        self.libre.connect().await?;
        let nueva = crear(&self.nombre, false)?;
        Ok(std::mem::replace(&mut self.libre, nueva))
    }
}

fn crear(nombre: &str, primera: bool) -> io::Result<NamedPipeServer> {
    // Todo para el dueno y nada para los demas.
    let permisos: Vec<u16> = "D:P(A;;GA;;;OW)\0".encode_utf16().collect();
    let mut descriptor = null_mut();
    // SAFETY: el texto termina en cero; Windows reserva el descriptor y se suelta abajo.
    let r = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            permisos.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    };
    if r == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut atributos = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let atributos: *mut c_void = (&raw mut atributos).cast();
    // SAFETY: los atributos y el descriptor viven durante la llamada, que los copia.
    unsafe {
        let r = ServerOptions::new()
            .first_pipe_instance(primera)
            .reject_remote_clients(true)
            .pipe_mode(PipeMode::Byte)
            .create_with_security_attributes_raw(nombre, atributos);
        LocalFree(descriptor);
        r
    }
}

/// El archivo del programa que esta al otro lado, sin la carpeta.
pub(crate) fn programa_del_otro_lado(canal: &NamedPipeServer) -> Option<String> {
    let (mut proceso, mut ruta) = (0, vec![0u16; 1024]);
    let mut largo = ruta.len() as u32;
    // SAFETY: el canal esta abierto, los punteros son a variables vivas y `largo` es el del hueco.
    let r = unsafe {
        if GetNamedPipeClientProcessId(canal.as_raw_handle(), &mut proceso) == 0 {
            return None;
        }
        let abierto = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, proceso);
        if abierto.is_null() {
            return None;
        }
        let r = QueryFullProcessImageNameW(abierto, 0, ruta.as_mut_ptr(), &mut largo);
        CloseHandle(abierto);
        r
    };
    let ruta = String::from_utf16_lossy(&ruta[..largo as usize]);
    let nombre = Path::new(&ruta).file_name()?.to_string_lossy().into_owned();
    (r != 0).then_some(nombre)
}

/// El canal de la copia del programa que usa esa carpeta de datos.
pub fn nombre_de_canal(carpeta: &Path) -> String {
    let carpeta = carpeta.canonicalize().unwrap_or(carpeta.to_path_buf());
    let resumen = Sha256::digest(carpeta.to_string_lossy().as_bytes());
    let resumen: String = resumen[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!(r"\\.\pipe\cliente-no-oficial-{resumen}")
}

pub(crate) async fn conectar(nombre: &str) -> io::Result<NamedPipeClient> {
    loop {
        match ClientOptions::new().open(nombre) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            r => return r,
        }
    }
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
