//! Nucleo de Bitoxide: cuenta, boveda y avisos, sin interfaz.
//!
//! Toda la criptografia de la boveda es la del SDK oficial. Lo propio es entrar (el login del SDK
//! no admite segundo paso), guardar la cuenta en este equipo, comprobar cada cambio antes de
//! enviarlo y recibir los avisos del servidor.
//!
//! El SDK instala un asignador que borra la memoria al soltarla, tambien la de la interfaz.
//!
//! Las operaciones necesitan mas pila de la que da Windows por defecto: hay que lanzarlas en
//! [`motor`].

mod acceso;
mod actualizar;
mod adjuntos;
#[cfg(any(test, feature = "pruebas"))]
pub mod alta;
mod atajos;
mod avisos;
mod copias;
mod entradas;
mod envios;
mod extension;
mod fallo;
mod fichas;
mod guardado;
mod hello;
mod iconos;
mod llave;
#[cfg(unix)]
mod llavero;
mod nucleo;
mod organizaciones;
#[cfg(test)]
mod pruebas;
mod servidor;
mod sesion;
mod ssh;
mod sso;
mod tuberia;
mod utiles;

pub use acceso::{Metodo, Paso, Pendiente, PeticionAcceso, Solicitud, codigo_de_duo};
pub use actualizar::{Novedad, buscar_novedad};
pub use adjuntos::MAXIMO_ARCHIVO;
pub use atajos::{Forma, Formas, MINIMO_PIN};
pub use avisos::{Aviso, Escucha};
pub use bitwarden_collections::collection::CollectionId;
use bitwarden_core::DeviceType;
pub use bitwarden_core::{OrganizationId, UserId};
pub use bitwarden_policies::{PasswordGeneratorPolicyData, PasswordGeneratorType};
pub use bitwarden_send as envio;
pub use bitwarden_vault as boveda;
pub use copias::{
    Exportacion, Formato, Fuera, Importacion, Importado, Lectura, Motivo, Omitida, Origen,
    es_de_keepass, guardar_archivo, leer_texto,
};
pub use entradas::{Carpeta, Entrada, Lista};
pub use envios::{Envio, Envios};
pub use extension::{Escritorio, atender_navegadores, mandar_enlace};
pub use fallo::{ArchivoMalo, Fallo, Resultado};
#[cfg(unix)]
pub use guardado::blindar;
#[cfg(any(test, feature = "pruebas"))]
pub use hello::HelloDePrueba;
pub use hello::{Hello, HelloDelEquipo};
pub use iconos::sitio_de;
pub use llave::{FirmaLlave, Persona, PeticionLlave};
pub use nucleo::{CuentaGuardada, Nucleo};
pub use organizaciones::{
    Bloqueo, Coleccion, Normas, Organizacion, se_puede_borrar, se_puede_restaurar,
};
pub use servidor::Servidor;
pub use sesion::{Sesion, Sincronizacion};
pub use ssh::{AgenteSsh, GuardaSsh, PeticionSsh};
pub use sso::{EntradaSso, PorAbrir};
pub use tuberia::{canal_ssh, hacer_de_puente, nombre_de_canal};
pub use utiles::{
    Alias, Codigo, PassphraseGeneratorRequest, PasswordGeneratorRequest, RecetaUsuario,
    ServicioAlias, codigo, crear_llave_ssh, leer_llave_ssh,
};

/// Nos presentamos como lo que somos, no como la app oficial.
const NOMBRE: &str = "Cliente no oficial";
const AGENTE: &str = concat!("bitoxide/", env!("CARGO_PKG_VERSION"));
/// Version de servidor con la que se ha probado.
const VERSION_PROBADA: &str = "2026.12.0";
/// Provisional: hay que pedir a Bitwarden un identificador propio.
const CLIENTE: &str = "desktop";
/// Programa de escritorio en este sistema, y el numero que le da el servidor.
const TIPO_DISPOSITIVO: (DeviceType, &str) = if cfg!(windows) {
    (DeviceType::WindowsDesktop, "6")
} else if cfg!(target_os = "macos") {
    (DeviceType::MacOsDesktop, "7")
} else {
    (DeviceType::LinuxDesktop, "8")
};

/// Hilos con la pila que necesitan las operaciones del SDK. Las tareas se lanzan con `spawn`.
pub fn motor() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()
}
