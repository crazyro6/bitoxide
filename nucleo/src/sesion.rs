//! Una cuenta abierta en este equipo: bloquear, desbloquear y sincronizar.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context, anyhow};
use bitwarden_api_api::models::SyncResponseModel;
use bitwarden_core::{
    UserId,
    client::{ApiConfigurations, encryption_settings::EncryptionSettingsError},
    key_management::{
        LocalUserDataKeyState,
        account_cryptographic_state::WrappedAccountCryptographicState,
        crypto::{InitUserCryptoMethod, InitUserCryptoRequest},
    },
};
use bitwarden_crypto::CryptoError;
use bitwarden_crypto_sync_handler::CryptoSyncData;
use bitwarden_pm::{PasswordManagerClient, UnlockError, UnlockMethod};
use bitwarden_send::{Send, SendId};
use bitwarden_state::{
    DatabaseConfiguration, PersistedValueItem,
    registry::StateRegistry,
    repository::{Repository, RepositoryItem, RepositoryMigrationStep::Add, RepositoryMigrations},
};
use bitwarden_vault::{Cipher, CipherId, Folder, FolderId};
use chrono::{DateTime, Utc};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::{
    Fallo, Resultado,
    acceso::identidad,
    atajos::EnMemoria,
    fichas::{Fichas, Portero},
    guardado::{Archivo, Cuenta},
    nucleo::{Interior, Reserva},
    organizaciones::Organizaciones,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sincronizacion {
    SinCambios,
    Actualizada,
    /// Las claves de la cuenta han cambiado y la boveda se ha bloqueado.
    HayQueDesbloquear,
}

/// Sube cuando la copia local empieza a guardar algo nuevo. 1: envios y si la cuenta es de pago.
/// 2: organizaciones.
const PARTES: u32 = 2;

pub struct Sesion {
    pub(crate) pm: PasswordManagerClient,
    pub(crate) fichas: Arc<Fichas>,
    pub(crate) cuenta: Arc<Archivo<Cuenta>>,
    interior: Arc<Interior>,
    usuario: UserId,
    /// Sincronizar y escribir a la vez podria quitar de la copia local lo recien guardado.
    pub(crate) turno: Mutex<()>,
    /// Cuantas veces se ha pedido bloquear.
    pub(crate) bloqueos: AtomicU64,
    pub(crate) en_memoria: Mutex<EnMemoria>,
    /// La ultima: al soltarla, la base de datos ya esta cerrada.
    reserva: Reserva,
}

impl Sesion {
    /// Prepara una cuenta guardada, bloqueada.
    pub(crate) async fn montar(
        interior: Arc<Interior>,
        cuenta: Arc<Archivo<Cuenta>>,
        reserva: Reserva,
    ) -> Resultado<Self> {
        let (usuario, servidor) = cuenta.valor_inicial(|c| (c.usuario, c.servidor.clone()));
        let datos = StateRegistry::new_with_db(
            DatabaseConfiguration::Sqlite {
                db_name: usuario.to_string(),
                folder_path: interior.carpeta().to_path_buf(),
            },
            tablas(),
        )
        .await
        .map_err(Fallo::de)?;
        let fichas = Arc::new(Fichas::default());
        // La renovacion usa un cliente aparte, para no pasar por si misma.
        fichas.activar(
            cuenta.clone(),
            identidad(&interior.cliente_suelto(&servidor)),
            interior.dispositivo.clone(),
        );
        let cliente = interior.cliente(&servidor, Arc::new(Portero(fichas.clone())), datos);
        // Que un campo danado sea un error visible y no un hueco que luego se guarde vacio.
        cliente
            .flags()
            .load(HashMap::from([(
                "pm-34500-strict-cipher-decryption".into(),
                true,
            )]))
            .await;
        if !cliente.flags().get().await.strict_cipher_decryption {
            return Err(anyhow!("no se puede activar el descifrado estricto").into());
        }
        Ok(Self {
            pm: PasswordManagerClient(cliente),
            fichas,
            cuenta,
            interior,
            usuario,
            turno: Mutex::new(()),
            bloqueos: AtomicU64::new(0),
            en_memoria: Mutex::default(),
            reserva,
        })
    }

    /// Guarda una cuenta en la que se acaba de entrar y abre su boveda. Si la contrasena no es
    /// correcta, en el equipo queda lo mismo que habia.
    pub(crate) async fn nueva(
        interior: Arc<Interior>,
        cuenta: Cuenta,
        metodo: InitUserCryptoMethod,
    ) -> Resultado<Self> {
        let reserva = interior.reservar(cuenta.usuario)?;
        // Primero en memoria: hasta saber que la contrasena vale no se escribe nada.
        let prueba = PasswordManagerClient(interior.cliente_suelto(&cuenta.servidor));
        abrir_boveda(&prueba, &cuenta, metodo).await?;
        let llave = prueba
            .crypto()
            .get_user_encryption_key()
            .await
            .map_err(Fallo::de)?;
        prueba.unlock().lock().await;

        let ruta = interior.ruta(cuenta.usuario);
        let sesion = Self::montar(
            interior,
            Arc::new(Archivo::crear(ruta, cuenta.clone())?),
            reserva,
        )
        .await?;
        let metodo = InitUserCryptoMethod::DecryptedKey {
            decrypted_user_key: llave.to_string(),
        };
        abrir_boveda(&sesion.pm, &cuenta, metodo).await?;
        Ok(sesion)
    }

    pub fn usuario(&self) -> UserId {
        self.usuario
    }

    pub async fn correo(&self) -> String {
        self.cuenta.ver().await.correo.clone()
    }

    pub async fn sincronizada(&self) -> Option<DateTime<Utc>> {
        self.cuenta.ver().await.sincronizada
    }

    pub(crate) async fn no_entendidas(&self) -> usize {
        self.cuenta.ver().await.no_entendidas
    }

    pub(crate) async fn envios_no_entendidos(&self) -> usize {
        self.cuenta.ver().await.envios_no_entendidos
    }

    /// Si la cuenta puede usar lo que en bitwarden.com es de pago: archivar, adjuntos y envios de
    /// archivos. Quien decide es el servidor; esto solo sirve para explicarlo antes.
    pub async fn premium(&self) -> bool {
        self.cuenta.ver().await.premium
    }

    pub(crate) async fn de_organizaciones(&self) -> Organizaciones {
        self.cuenta.ver().await.organizaciones.clone()
    }

    pub(crate) async fn lista_generadas(&self) -> Vec<bitwarden_vault::PasswordHistory> {
        self.cuenta.ver().await.generadas.clone()
    }

    pub(crate) async fn cambiar_generadas(
        &self,
        cambio: impl FnOnce(&mut Vec<bitwarden_vault::PasswordHistory>),
    ) -> Resultado<()> {
        Ok(self.cuenta.cambiar(|c| cambio(&mut c.generadas)).await?)
    }

    pub async fn servidor(&self) -> crate::Servidor {
        self.cuenta.ver().await.servidor.clone()
    }

    pub(crate) async fn direccion_avisos(&self) -> String {
        self.cuenta.ver().await.servidor.avisos.clone()
    }

    #[cfg(test)]
    pub(crate) fn cuenta_de_prueba(&self) -> &Archivo<Cuenta> {
        &self.cuenta
    }

    pub(crate) fn dispositivo(&self) -> &str {
        &self.interior.dispositivo
    }

    pub(crate) fn configuracion(&self) -> Arc<ApiConfigurations> {
        self.pm.0.internal.get_api_configurations()
    }

    pub(crate) fn almacen<T: RepositoryItem>(&self) -> Resultado<Arc<dyn Repository<T>>> {
        self.pm.platform().state().get::<T>().map_err(Fallo::de)
    }

    pub fn bloqueada(&self) -> bool {
        !self.pm.is_unlocked()
    }

    pub(crate) fn exigir_abierta(&self) -> Resultado<()> {
        if self.bloqueada() {
            return Err(Fallo::Bloqueada);
        }
        Ok(())
    }

    /// Borra las claves de la memoria. No espera a nada, ni a una sincronizacion en marcha.
    pub async fn bloquear(&self) {
        self.bloqueos.fetch_add(1, Ordering::SeqCst);
        self.pm.unlock().lock().await;
    }

    /// No necesita conexion.
    pub async fn desbloquear(&self, clave: &str) -> Resultado<()> {
        if !self.bloqueada() {
            return Ok(());
        }
        let bloqueos = self.bloqueos.load(Ordering::SeqCst);
        let metodo = con_clave(&*self.cuenta.ver().await, clave);
        self.abrir_con(bloqueos, metodo).await
    }

    /// `bloqueos` son los que habia antes de empezar a preguntar a la persona.
    pub(crate) async fn abrir_con(
        &self,
        bloqueos: u64,
        metodo: InitUserCryptoMethod,
    ) -> Resultado<()> {
        if !self.bloqueada() {
            return Ok(());
        }
        let cuenta = self.cuenta.ver().await.clone();
        let pin = match &metodo {
            InitUserCryptoMethod::PinEnvelope { pin, .. } => Some(Zeroizing::new(pin.clone())),
            _ => None,
        };
        abrir_boveda(&self.pm, &cuenta, metodo).await?;
        // La cuenta ya esta abierta: si esto falla, solo se pierde el atajo de la proxima vez.
        let _ = self.preparar_atajos(pin.as_ref().map(|p| p.as_str())).await;
        // Si mientras tanto se ha pedido bloquear, gana bloquear.
        if self.bloqueos.load(Ordering::SeqCst) != bloqueos {
            self.bloquear().await;
            return Err(Fallo::Bloqueada);
        }
        Ok(())
    }

    /// Comprueba la contrasena sin cambiar nada, para las entradas que la vuelven a pedir.
    pub async fn comprobar_clave(&self, clave: &str) -> Resultado<()> {
        let cuenta = self.cuenta.ver().await.clone();
        let aparte = PasswordManagerClient(self.interior.cliente_suelto(&cuenta.servidor));
        let r = abrir_boveda(&aparte, &cuenta, con_clave(&cuenta, clave)).await;
        aparte.unlock().lock().await;
        r
    }

    /// Trae los cambios del servidor. Con `siempre` no pregunta antes si los hay.
    pub async fn sincronizar(&self, siempre: bool) -> Resultado<Sincronizacion> {
        let _turno = self.turno.lock().await;
        self.sincronizar_con_turno(siempre).await
    }

    pub(crate) async fn sincronizar_con_turno(&self, siempre: bool) -> Resultado<Sincronizacion> {
        // Se pregunta antes de descargar: si algo cambia entre medias, se vera la proxima vez.
        let revision = self
            .configuracion()
            .api_client
            .accounts_api()
            .get_account_revision_date()
            .await
            .map_err(Fallo::de)?;
        if revision < 0 {
            return Err(Fallo::SesionCaducada);
        }
        let igual = {
            let c = self.cuenta.ver().await;
            c.revision == Some(revision) && c.partes == PARTES
        };
        if !siempre && igual {
            self.cuenta
                .cambiar(|c| c.sincronizada = Some(Utc::now()))
                .await?;
            return Ok(Sincronizacion::SinCambios);
        }
        let r = self
            .configuracion()
            .api_client
            .sync_api()
            .get(Some(false))
            .await
            .map_err(Fallo::de)?;
        let bloquear = self.guardar_cuenta(&r).await?;
        self.guardar_boveda(r, revision).await?;
        if bloquear {
            self.bloquear().await;
            return Ok(Sincronizacion::HayQueDesbloquear);
        }
        Ok(Sincronizacion::Actualizada)
    }

    /// Guarda los datos para desbloquear. Devuelve si las claves abiertas ya no sirven.
    async fn guardar_cuenta(&self, r: &SyncResponseModel) -> Resultado<bool> {
        let perfil = r
            .profile
            .as_deref()
            .context("el servidor no envia el perfil")?;
        if perfil.id != Some(self.usuario.into()) {
            return Err(anyhow!("el servidor envia los datos de otra cuenta").into());
        }
        let claves = CryptoSyncData::try_from(r).map_err(Fallo::de)?;
        let ahora = self.cuenta.ver().await.clone();
        let sello = perfil.security_stamp.clone();
        if ahora.sello.is_some() && sello.is_some() && ahora.sello != sello {
            return Err(Fallo::SesionCaducada);
        }
        let es_nuevo = |e: &WrappedAccountCryptographicState| {
            matches!(e, WrappedAccountCryptographicState::V2 { .. })
        };
        let estado = claves.account_cryptographic_state;
        let mut subir = false;
        if let Some(e) = &estado {
            if es_nuevo(&ahora.estado) && !es_nuevo(e) {
                return Err(anyhow!(
                    "el servidor intenta volver a un cifrado mas antiguo: no se acepta"
                )
                .into());
            }
            subir = es_nuevo(e) && !es_nuevo(&ahora.estado);
        }
        let descifrado = claves.user_decryption;
        let organizaciones = Organizaciones::de(r);
        if !self.bloqueada() {
            organizaciones.abrir(&self.pm).await;
        }
        let en_prueba = perfil
            .premium_trial_end_date
            .as_deref()
            .is_some_and(|f| DateTime::parse_from_rfc3339(f).is_ok_and(|f| f > Utc::now()));
        let premium = perfil.premium == Some(true)
            || perfil.premium_from_organization == Some(true)
            || en_prueba;
        self.cuenta
            .cambiar(|c| {
                c.sello = sello.or(c.sello.take());
                c.premium = premium;
                if organizaciones.normas().sin_pin {
                    c.atajos.pin = None;
                }
                c.organizaciones = organizaciones;
                if let Some(e) = estado {
                    c.estado = e;
                }
                if let Some(d) = descifrado {
                    if let Some(desbloqueo) = d.master_password_unlock {
                        c.desbloqueo = desbloqueo;
                    }
                    c.subida = d.v2_upgrade_token;
                }
                // Si falla lo que sigue, la proxima sincronizacion lo repite entero.
                c.revision = None;
            })
            .await?;
        Ok(subir)
    }

    pub(crate) async fn guardar_boveda(
        &self,
        r: SyncResponseModel,
        revision: i64,
    ) -> Resultado<()> {
        // Una respuesta sin lista no es una boveda vacia.
        let entradas = r.ciphers.context("el servidor no envia las entradas")?;
        let carpetas = r.folders.context("el servidor no envia las carpetas")?;
        // Un servidor puede no tener envios. Entonces se deja lo que haya.
        let envios = r.sends;
        let total = entradas.len() + carpetas.len();
        let entradas: Vec<(CipherId, Cipher)> = entradas
            .into_iter()
            .filter_map(|e| Cipher::try_from(e).ok())
            .filter_map(|e| Some((e.id?, e)))
            .collect();
        let carpetas: Vec<(FolderId, Folder)> = carpetas
            .into_iter()
            .filter_map(|c| Folder::try_from(c).ok())
            .filter_map(|c| Some((c.id?, c)))
            .collect();
        // Lo que no se entiende no se oculta: se cuenta y se avisa.
        let no_entendidas = total - entradas.len() - carpetas.len();
        self.almacen::<Cipher>()?
            .replace_all(entradas)
            .await
            .map_err(Fallo::de)?;
        self.almacen::<Folder>()?
            .replace_all(carpetas)
            .await
            .map_err(Fallo::de)?;
        let mut envios_no_entendidos = 0;
        if let Some(todos) = envios {
            let total = todos.len();
            let envios: Vec<(SendId, Send)> = todos
                .into_iter()
                .filter_map(|e| Send::try_from(e).ok())
                .filter_map(|e| Some((e.id?, e)))
                .collect();
            envios_no_entendidos = total - envios.len();
            self.almacen::<Send>()?
                .replace_all(envios)
                .await
                .map_err(Fallo::de)?;
        }
        self.cuenta
            .cambiar(|c| {
                c.no_entendidas = no_entendidas;
                c.envios_no_entendidos = envios_no_entendidos;
                c.partes = PARTES;
                c.revision = Some(revision);
                c.sincronizada = Some(Utc::now());
            })
            .await?;
        Ok(())
    }

    /// Cierra la sesion y borra de este equipo todo lo de esta cuenta. El archivo de la boveda,
    /// ya vacio, desaparece al soltar la sesion.
    pub async fn cerrar_sesion(&self) -> Resultado<()> {
        self.bloquear().await;
        let _turno = self.turno.lock().await;
        self.reserva.olvidar();
        *self.en_memoria.lock().await = EnMemoria::default();
        // Primero las fichas, que son lo que da acceso.
        let fichas = std::fs::remove_file(self.interior.ruta(self.usuario));
        self.almacen::<Cipher>()?
            .remove_all()
            .await
            .map_err(Fallo::de)?;
        self.almacen::<Folder>()?
            .remove_all()
            .await
            .map_err(Fallo::de)?;
        self.almacen::<Send>()?
            .remove_all()
            .await
            .map_err(Fallo::de)?;
        match fichas {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Fallo::de(e)),
            _ => Ok(()),
        }
    }
}

/// Tablas de la copia local. La lista del SDK no trae `LocalUserDataKeyState`, que su propio
/// desbloqueo necesita. Solo se puede ampliar por el final: el orden es la version.
fn tablas() -> RepositoryMigrations {
    RepositoryMigrations::new(vec![
        Add(Cipher::data()),
        Add(Folder::data()),
        Add(PersistedValueItem::data()),
        Add(LocalUserDataKeyState::data()),
        Add(Send::data()),
    ])
}

fn con_clave(cuenta: &Cuenta, clave: &str) -> InitUserCryptoMethod {
    InitUserCryptoMethod::MasterPasswordUnlock {
        password: clave.to_owned(),
        master_password_unlock: cuenta.desbloqueo.clone(),
    }
}

async fn abrir_boveda(
    pm: &PasswordManagerClient,
    cuenta: &Cuenta,
    metodo: InitUserCryptoMethod,
) -> Resultado<()> {
    let con_contrasena = matches!(metodo, InitUserCryptoMethod::MasterPasswordUnlock { .. });
    pm.unlock()
        .unlock(UnlockMethod::Legacy(InitUserCryptoRequest {
            user_id: Some(cuenta.usuario),
            kdf_params: cuenta.desbloqueo.kdf.clone(),
            email: cuenta.correo.clone(),
            account_cryptographic_state: cuenta.estado.clone(),
            method: metodo,
            upgrade_token: cuenta.subida.clone(),
        }))
        .await
        .map_err(|e| match e {
            // Con la contrasena mala no se puede abrir la clave de la cuenta.
            UnlockError::EncryptionSettings(EncryptionSettingsError::Crypto(
                CryptoError::Decrypt,
            )) if con_contrasena => Fallo::ClaveIncorrecta,
            UnlockError::EncryptionSettings(EncryptionSettingsError::WrongPin) => {
                Fallo::PinIncorrecto
            }
            e => Fallo::de(e),
        })?;
    cuenta.organizaciones.abrir(pm).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Los datos de quien ya usaba la version sin envios se tienen que poder abrir.
    #[tokio::test]
    async fn una_copia_local_antigua_se_abre_con_la_tabla_nueva() {
        let carpeta = std::env::temp_dir().join(format!("nucleo-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&carpeta).unwrap();
        let abrir = |tablas| {
            let donde = DatabaseConfiguration::Sqlite {
                db_name: "copia".into(),
                folder_path: carpeta.clone(),
            };
            StateRegistry::new_with_db(donde, tablas)
        };
        let id = FolderId::new(uuid::Uuid::new_v4());
        let carpeta_guardada = Folder {
            id: Some(id),
            name: "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                .parse()
                .unwrap(),
            revision_date: Utc::now(),
        };
        let antes = RepositoryMigrations::new(vec![
            Add(Cipher::data()),
            Add(Folder::data()),
            Add(PersistedValueItem::data()),
            Add(LocalUserDataKeyState::data()),
        ]);
        let vieja = abrir(antes).await.unwrap();
        let folders = vieja.get::<Folder>().unwrap();
        folders.set(id, carpeta_guardada).await.unwrap();
        drop((folders, vieja));

        let nueva = abrir(tablas()).await.unwrap();
        assert_eq!(
            nueva.get::<Folder>().unwrap().list().await.unwrap().len(),
            1
        );
        assert!(
            nueva
                .get::<Send>()
                .unwrap()
                .list()
                .await
                .unwrap()
                .is_empty()
        );
        drop(nueva);
        std::fs::remove_dir_all(carpeta).unwrap();
    }
}
