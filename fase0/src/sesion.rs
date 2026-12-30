//! Sesion contra un servidor compatible con Bitwarden, usando el SDK oficial.

use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bitwarden_api_api::models::SyncResponseModel;
use bitwarden_core::{
    Client, ClientBuilder, ClientSettings, DeviceType, UserId,
    auth::{ClientManagedTokenHandler, ClientManagedTokens},
    key_management::{
        MasterPasswordAuthenticationData,
        account_cryptographic_state::WrappedAccountCryptographicState,
        crypto::{InitUserCryptoMethod, InitUserCryptoRequest},
    },
};
use bitwarden_pm::PasswordManagerClient;
use bitwarden_state::repository::Repository;
use bitwarden_sync::{SyncClient, SyncHandler, SyncHandlerError, SyncRequest};
use bitwarden_vault::{Cipher, CipherId};

use crate::acceso::{self, Acceso, ClaveApi, Codigo};

/// Nos presentamos como lo que somos, no como la app oficial.
const AGENTE: &str = "fase0-cliente-no-oficial/0.1.0";
/// Version de servidor y clientes con la que se ha probado.
const VERSION_PROBADA: &str = "2026.12.0";

#[derive(Default)]
struct Fichas(RwLock<Option<String>>);

impl std::fmt::Debug for Fichas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Fichas(oculto)")
    }
}

#[async_trait::async_trait]
impl ClientManagedTokens for Fichas {
    async fn get_access_token(&self) -> Option<String> {
        self.0.read().ok()?.clone()
    }
}

/// El SDK no guarda las entradas al sincronizar; lo hacemos nosotros.
struct GuardarEntradas(Arc<dyn Repository<Cipher>>);

#[async_trait::async_trait]
impl SyncHandler for GuardarEntradas {
    async fn on_sync(&self, r: &SyncResponseModel) -> Result<(), SyncHandlerError> {
        let mut entradas: Vec<(CipherId, Cipher)> = Vec::new();
        for modelo in r.ciphers.iter().flatten() {
            // Una entrada que no se entiende es un error visible, nunca se descarta en silencio.
            let entrada = Cipher::try_from(modelo.clone())?;
            let id = entrada.id.ok_or("entrada sin identificador")?;
            entradas.push((id, entrada));
        }
        self.0.replace_all(entradas).await?;
        Ok(())
    }
}

/// Direcciones de un servidor.
#[derive(Clone)]
pub struct Servidor {
    pub identidad: String,
    pub api: String,
}

impl Servidor {
    pub fn propio(raiz: &str) -> Self {
        Self {
            identidad: format!("{raiz}/identity"),
            api: format!("{raiz}/api"),
        }
    }

    pub fn bitwarden_com() -> Self {
        Self {
            identidad: "https://identity.bitwarden.com".into(),
            api: "https://api.bitwarden.com".into(),
        }
    }
}

pub struct Sesion {
    pub pm: PasswordManagerClient,
    pub cifrado_nuevo: bool,
    pub usuario: UserId,
    sync: SyncClient,
    fichas: Arc<Fichas>,
    servidor: Servidor,
}

impl Sesion {
    pub async fn entrar(
        servidor: &Servidor,
        dispositivo: &str,
        correo: &str,
        clave: &str,
        pedir: &mut dyn FnMut(Codigo) -> Result<String>,
    ) -> Result<Self> {
        let (cliente, fichas) = Self::cliente(servidor, dispositivo);
        let dentro = acceso::entrar(&cliente, dispositivo, correo, clave, pedir).await?;
        Self::abrir(servidor, cliente, fichas, dentro, clave).await
    }

    pub async fn entrar_con_api(
        servidor: &Servidor,
        dispositivo: &str,
        api: &ClaveApi,
        clave: &str,
    ) -> Result<Self> {
        let (cliente, fichas) = Self::cliente(servidor, dispositivo);
        let dentro = acceso::entrar_con_api(&cliente, dispositivo, api).await?;
        Self::abrir(servidor, cliente, fichas, dentro, clave).await
    }

    fn cliente(servidor: &Servidor, dispositivo: &str) -> (Client, Arc<Fichas>) {
        let fichas = Arc::new(Fichas::default());
        let cliente = ClientBuilder::new()
            .with_settings(ClientSettings {
                identity_url: servidor.identidad.clone(),
                api_url: servidor.api.clone(),
                user_agent: AGENTE.into(),
                device_type: DeviceType::WindowsDesktop,
                device_identifier: Some(dispositivo.into()),
                bitwarden_client_version: Some(VERSION_PROBADA.into()),
                ..Default::default()
            })
            .with_token_handler(ClientManagedTokenHandler::new(fichas.clone()))
            .build();
        (cliente, fichas)
    }

    /// Descifra la boveda en este equipo con la contrasena maestra.
    async fn abrir(
        servidor: &Servidor,
        cliente: Client,
        fichas: Arc<Fichas>,
        dentro: Acceso,
        clave: &str,
    ) -> Result<Self> {
        let (usuario, correo) = usuario_de(&dentro.ficha)?;
        *fichas.0.write().map_err(|_| anyhow!("fichas bloqueadas"))? = Some(dentro.ficha);
        let cifrado_nuevo = matches!(dentro.estado, WrappedAccountCryptographicState::V2 { .. });

        cliente
            .crypto()
            .initialize_user_crypto(InitUserCryptoRequest {
                user_id: Some(usuario),
                kdf_params: dentro.desbloqueo.kdf.clone(),
                email: correo,
                account_cryptographic_state: dentro.estado,
                method: InitUserCryptoMethod::MasterPasswordUnlock {
                    password: clave.into(),
                    master_password_unlock: dentro.desbloqueo,
                },
                upgrade_token: None,
            })
            .await
            .context("no se puede abrir la boveda: revisa la contrasena maestra")?;

        let pm = PasswordManagerClient(cliente);
        let sync = pm.sync();
        sync.register_sync_handler(Arc::new(GuardarEntradas(pm.0.platform().state().get()?)));
        Ok(Self {
            pm,
            cifrado_nuevo,
            usuario,
            sync,
            fichas,
            servidor: servidor.clone(),
        })
    }

    pub async fn sincronizar(&self) -> Result<()> {
        self.sync
            .sync(SyncRequest {
                force: true,
                exclude_subdomains: None,
            })
            .await?;
        Ok(())
    }

    /// Activa el 2FA por app en la cuenta local y devuelve su semilla.
    pub async fn activar_2fa(&self, correo: &str, clave: &str) -> Result<String> {
        let kdf = self.pm.0.auth().prelogin(correo.into()).await?;
        let resumen = MasterPasswordAuthenticationData::derive(clave, &kdf, correo)?
            .master_password_authentication_hash
            .to_string();
        let ficha = self.fichas.get_access_token().await.context("sin sesion")?;
        let http = reqwest::Client::new();
        let datos: serde_json::Value = http
            .post(format!(
                "{}/two-factor/get-authenticator",
                self.servidor.api
            ))
            .bearer_auth(&ficha)
            .json(&serde_json::json!({ "masterPasswordHash": resumen }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let semilla = datos["authenticator"]["key"]
            .as_str()
            .context("sin semilla")?
            .to_owned();
        let codigo = bitwarden_vault::generate_totp(semilla.clone(), None)?.code;
        http.post(format!("{}/two-factor/authenticator", self.servidor.api))
            .bearer_auth(&ficha)
            .json(&serde_json::json!({ "key": semilla, "token": codigo, "userVerificationToken": datos["userVerificationToken"] }))
            .send()
            .await?
            .error_for_status()?;
        Ok(semilla)
    }

    /// Pide la clave API de la cuenta local.
    pub async fn clave_api(&self, correo: &str, clave: &str) -> Result<ClaveApi> {
        let kdf = self.pm.0.auth().prelogin(correo.into()).await?;
        let resumen = MasterPasswordAuthenticationData::derive(clave, &kdf, correo)?
            .master_password_authentication_hash
            .to_string();
        let ficha = self.fichas.get_access_token().await.context("sin sesion")?;
        let datos: serde_json::Value = reqwest::Client::new()
            .post(format!("{}/accounts/api-key", self.servidor.api))
            .bearer_auth(&ficha)
            .json(&serde_json::json!({ "masterPasswordHash": resumen }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let (usuario, _) = usuario_de(&ficha)?;
        Ok(ClaveApi {
            id: format!("user.{usuario}"),
            secreto: datos["apiKey"].as_str().context("sin clave API")?.into(),
        })
    }

    /// Lo que guarda el servidor, sin descifrar.
    pub async fn en_bruto(&self) -> Result<String> {
        let ficha = self.fichas.get_access_token().await.context("sin sesion")?;
        Ok(reqwest::Client::new()
            .get(format!("{}/sync", self.servidor.api))
            .bearer_auth(ficha)
            .header("Device-Type", "6")
            .header("Bitwarden-Client-Version", VERSION_PROBADA)
            .header(reqwest::header::USER_AGENT, AGENTE)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?)
    }
}

fn usuario_de(ficha: &str) -> Result<(UserId, String)> {
    let cuerpo = ficha.split('.').nth(1).context("ficha no valida")?;
    let datos: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(cuerpo)?)?;
    let id: uuid::Uuid = datos["sub"]
        .as_str()
        .context("ficha sin usuario")?
        .parse()?;
    let correo = datos["email"].as_str().context("ficha sin correo")?;
    Ok((UserId::new(id), correo.to_lowercase()))
}
