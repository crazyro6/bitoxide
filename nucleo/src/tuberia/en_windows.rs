//! Canales con nombre. Solo puede abrirlos quien ha iniciado la sesion, y nunca desde otro equipo.

use std::{
    ffi::c_void, io, os::windows::io::AsRawHandle, path::Path, ptr::null_mut, time::Duration,
};

use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions,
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

pub type Canal = NamedPipeServer;

/// Donde buscan el agente `ssh`, `git` y los demas en Windows.
pub fn canal_ssh() -> String {
    r"\\.\pipe\openssh-ssh-agent".into()
}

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
pub fn programa_del_otro_lado(canal: &NamedPipeServer) -> Option<String> {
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

pub fn nombre_de_canal(carpeta: &Path) -> String {
    format!(r"\\.\pipe\bitoxide-{}", super::resumen(carpeta))
}

pub async fn conectar(nombre: &str) -> io::Result<NamedPipeClient> {
    loop {
        match ClientOptions::new().open(nombre) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            r => return r,
        }
    }
}
