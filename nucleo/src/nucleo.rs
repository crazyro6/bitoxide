//! Carpeta de datos y cuentas guardadas.

use std::{
    collections::HashSet,
    fs::{File, TryLockError},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::Context;
use bitwarden_core::{
    Client, ClientBuilder, ClientSettings, UserId, auth::auth_tokens::TokenHandler,
};
use bitwarden_state::registry::StateRegistry;

use crate::{
    AGENTE, Fallo, Resultado, Servidor, VERSION_PROBADA,
    guardado::{Archivo, Cuenta, Equipo},
    sesion::Sesion,
};

/// Punto de entrada. Solo puede haber uno abierto por carpeta.
#[derive(Clone)]
pub struct Nucleo(pub(crate) Arc<Interior>);

pub(crate) struct Interior {
    carpeta: PathBuf,
    pub equipo: Archivo<Equipo>,
    pub dispositivo: String,
    abiertas: Mutex<HashSet<UserId>>,
    /// Mientras viva, ningun otro programa puede abrir la misma carpeta.
    _cerrojo: File,
}

/// Una cuenta con la que ya se ha entrado en este equipo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CuentaGuardada {
    pub usuario: UserId,
    pub correo: String,
    pub servidor: Servidor,
}

impl Nucleo {
    pub fn abrir(carpeta: &Path) -> Resultado<Self> {
        let cuentas = carpeta.join("cuentas");
        std::fs::create_dir_all(&cuentas).context("no se puede crear la carpeta de datos")?;
        #[cfg(unix)]
        std::fs::set_permissions(carpeta, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .context("no se puede cerrar la carpeta de datos a los demas")?;
        let cerrojo = File::create(carpeta.join("en-uso")).context("no se puede escribir")?;
        match cerrojo.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Fallo::EnUso),
            Err(TryLockError::Error(e)) => return Err(Fallo::de(e)),
        }
        limpiar(&cuentas).context("no se puede leer la carpeta de datos")?;
        let ruta = carpeta.join("equipo.bin");
        let equipo = if ruta.exists() {
            Archivo::abrir(ruta)?
        } else {
            Archivo::crear(
                ruta,
                Equipo {
                    dispositivo: uuid::Uuid::new_v4(),
                    recordados: Default::default(),
                },
            )?
        };
        let dispositivo = equipo.valor_inicial(|e| e.dispositivo.to_string());
        Ok(Self(Arc::new(Interior {
            carpeta: cuentas,
            equipo,
            dispositivo,
            abiertas: Mutex::default(),
            _cerrojo: cerrojo,
        })))
    }

    /// Cuentas guardadas. Una que no se puede leer se devuelve como error, no se oculta.
    pub fn cuentas(&self) -> Resultado<Vec<Resultado<CuentaGuardada>>> {
        let mut todas = Vec::new();
        for archivo in std::fs::read_dir(&self.0.carpeta).map_err(Fallo::de)? {
            let ruta = archivo.map_err(Fallo::de)?.path();
            if ruta.extension().is_some_and(|e| e == "bin") {
                todas.push(Archivo::<Cuenta>::abrir(ruta).map_err(Fallo::de).map(|a| {
                    a.valor_inicial(|c| CuentaGuardada {
                        usuario: c.usuario,
                        correo: c.correo.clone(),
                        servidor: c.servidor.clone(),
                    })
                }));
            }
        }
        Ok(todas)
    }

    /// Abre una cuenta guardada, bloqueada y sin usar la red.
    pub async fn reabrir(&self, usuario: UserId) -> Resultado<Sesion> {
        let reserva = self.0.reservar(usuario)?;
        let ruta = self.0.ruta(usuario);
        if !ruta.exists() {
            return Err(Fallo::NoExiste);
        }
        Sesion::montar(self.0.clone(), Arc::new(Archivo::abrir(ruta)?), reserva).await
    }
}

/// Impide abrir dos veces la misma cuenta.
pub(crate) struct Reserva {
    interior: Arc<Interior>,
    usuario: UserId,
    olvidar: AtomicBool,
}

impl Reserva {
    /// Al soltarla se borrara la base de datos de la cuenta.
    pub fn olvidar(&self) {
        self.olvidar.store(true, Ordering::Relaxed);
    }
}

impl Drop for Reserva {
    fn drop(&mut self) {
        if *self.olvidar.get_mut() {
            borrar_boveda(&self.interior.carpeta, &self.usuario.to_string());
        }
        self.interior.abiertas().remove(&self.usuario);
    }
}

fn borrar_boveda(carpeta: &Path, usuario: &str) {
    for fin in ["sqlite", "sqlite-wal", "sqlite-shm"] {
        // Si no se puede ahora, se repite al arrancar.
        let _ = std::fs::remove_file(carpeta.join(format!("{usuario}.{fin}")));
    }
}

/// Borra las bovedas de cuentas que ya no estan, por si el programa se cerro a medias.
fn limpiar(carpeta: &Path) -> std::io::Result<()> {
    for archivo in std::fs::read_dir(carpeta)? {
        let ruta = archivo?.path();
        if ruta.extension().is_some_and(|e| e == "sqlite")
            && !ruta.with_extension("bin").exists()
            && let Some(usuario) = ruta.file_stem().and_then(|n| n.to_str())
            && uuid::Uuid::parse_str(usuario).is_ok()
        {
            borrar_boveda(carpeta, usuario);
        }
    }
    Ok(())
}

impl Interior {
    fn abiertas(&self) -> std::sync::MutexGuard<'_, HashSet<UserId>> {
        self.abiertas.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn reservar(self: &Arc<Self>, usuario: UserId) -> Resultado<Reserva> {
        if !self.abiertas().insert(usuario) {
            return Err(Fallo::EnUso);
        }
        Ok(Reserva {
            interior: self.clone(),
            usuario,
            olvidar: AtomicBool::new(false),
        })
    }

    pub fn ruta(&self, usuario: UserId) -> PathBuf {
        self.carpeta.join(format!("{usuario}.bin"))
    }

    pub fn carpeta(&self) -> &Path {
        &self.carpeta
    }

    pub fn cliente(
        &self,
        servidor: &Servidor,
        fichas: Arc<dyn TokenHandler>,
        datos: StateRegistry,
    ) -> Client {
        ClientBuilder::new()
            .with_settings(ClientSettings {
                identity_url: servidor.identidad.clone(),
                api_url: servidor.api.clone(),
                user_agent: AGENTE.into(),
                device_type: crate::TIPO_DISPOSITIVO.0,
                device_identifier: Some(self.dispositivo.clone()),
                bitwarden_client_version: Some(VERSION_PROBADA.into()),
                ..Default::default()
            })
            .with_token_handler(fichas)
            .with_state(datos)
            .build()
    }
}
