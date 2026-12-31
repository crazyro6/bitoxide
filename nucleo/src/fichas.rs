//! Pone la ficha de acceso en cada peticion y la renueva cuando caduca.

use std::sync::{Arc, OnceLock};

use anyhow::{Context, anyhow};
use bitwarden_api_base::{AuthRequired, Configuration};
use bitwarden_core::{auth::auth_tokens::TokenHandler, key_management::KeySlotIds};
use bitwarden_crypto::KeyStore;
use bitwarden_state::registry::StateRegistry;
use chrono::Utc;
use reqwest_middleware::{Middleware, Next};
use serde_json::Value;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::{
    Fallo,
    acceso::{campo, pedir_ficha},
    guardado::{Archivo, Credencial, Cuenta, Ficha},
};

/// Se renueva un poco antes, para que no caduque a mitad de una peticion.
const MARGEN: i64 = 5 * 60;

#[derive(Default)]
pub(crate) struct Fichas {
    dentro: OnceLock<Dentro>,
    /// Una sola renovacion a la vez: usar dos veces la misma puede cerrar la sesion.
    turno: Mutex<()>,
}

struct Dentro {
    cuenta: Arc<Archivo<Cuenta>>,
    identidad: Configuration,
    dispositivo: String,
}

impl Fichas {
    pub fn activar(
        &self,
        cuenta: Arc<Archivo<Cuenta>>,
        identidad: Configuration,
        dispositivo: String,
    ) {
        let _ = self.dentro.set(Dentro {
            cuenta,
            identidad,
            dispositivo,
        });
    }

    /// Devuelve una ficha valida. `rechazada` es la que el servidor acaba de no aceptar.
    pub async fn dar(&self, rechazada: Option<&str>) -> anyhow::Result<Zeroizing<String>> {
        let _turno = self.turno.lock().await;
        let d = self.dentro.get().context("no hay sesion")?;
        let actual = d.cuenta.ver().await.ficha.clone();
        let vale = match rechazada {
            Some(r) => actual.acceso.as_str() != r,
            None => Utc::now().timestamp() < actual.caduca - MARGEN,
        };
        if vale {
            return Ok(actual.acceso.clone());
        }
        let datos: Vec<(&str, &str)> = match &actual.credencial {
            Credencial::Renovacion(r) => vec![
                ("grant_type", "refresh_token"),
                ("client_id", crate::CLIENTE),
                ("refresh_token", r),
            ],
            Credencial::ClaveApi { id, secreto } => {
                datos_clave_api(id, secreto, &d.dispositivo).to_vec()
            }
        };
        let (estado, r) = pedir_ficha(&d.identidad, &datos).await?;
        // Un cortafuegos por el camino tambien contesta 403, pero no con un error del servidor.
        let lo_dice_el_servidor = campo(&r, "error").is_some();
        if estado.is_client_error()
            && estado != http::StatusCode::TOO_MANY_REQUESTS
            && lo_dice_el_servidor
        {
            return Err(Fallo::SesionCaducada.into());
        }
        if !estado.is_success() {
            return Err(anyhow!("el servidor no renueva la sesion ({estado})"));
        }
        let nueva = leer_ficha(&r, Some(&actual.credencial))?;
        let acceso = nueva.acceso.clone();
        d.cuenta.cambiar(|c| c.ficha = nueva).await?;
        Ok(acceso)
    }
}

pub(crate) fn datos_clave_api<'a>(
    id: &'a str,
    secreto: &'a str,
    dispositivo: &'a str,
) -> [(&'a str, &'a str); 7] {
    [
        ("grant_type", "client_credentials"),
        ("scope", "api"),
        ("client_id", id),
        ("client_secret", secreto),
        ("deviceType", crate::TIPO_DISPOSITIVO.1),
        ("deviceIdentifier", dispositivo),
        ("deviceName", crate::NOMBRE),
    ]
}

/// Lee la ficha de una respuesta. El servidor no siempre manda otra renovacion: entonces sirve la
/// anterior.
pub(crate) fn leer_ficha(r: &Value, anterior: Option<&Credencial>) -> anyhow::Result<Ficha> {
    let texto = |n: &str| campo(r, n).and_then(Value::as_str).map(str::to_owned);
    let credencial = match (texto("refresh_token"), anterior) {
        (_, Some(api @ Credencial::ClaveApi { .. })) => api.clone(),
        (Some(r), _) => Credencial::Renovacion(r.into()),
        (None, Some(a)) => a.clone(),
        (None, None) => return Err(anyhow!("el servidor no permite renovar la sesion")),
    };
    Ok(Ficha {
        acceso: texto("access_token").context("falta la ficha")?.into(),
        caduca: Utc::now().timestamp()
            + campo(r, "expires_in")
                .and_then(Value::as_i64)
                .context("falta la caducidad")?,
        credencial,
    })
}

/// Conecta las fichas con el SDK.
pub(crate) struct Portero(pub Arc<Fichas>);

#[async_trait::async_trait]
impl TokenHandler for Portero {
    fn initialize_middleware(
        &self,
        _: &StateRegistry,
        _: Configuration,
        _: KeyStore<KeySlotIds>,
    ) -> Arc<dyn Middleware> {
        Arc::new(Self(self.0.clone()))
    }

    /// Solo lo usa el login del SDK, que no empleamos.
    async fn set_tokens(&self, _: String, _: Option<String>, _: u64) {}
}

#[async_trait::async_trait]
impl Middleware for Portero {
    async fn handle(
        &self,
        mut peticion: reqwest::Request,
        ext: &mut http::Extensions,
        resto: Next<'_>,
    ) -> reqwest_middleware::Result<reqwest::Response> {
        if !matches!(ext.get::<AuthRequired>(), Some(AuthRequired::Bearer)) {
            return resto.run(peticion, ext).await;
        }
        let ficha = self.0.dar(None).await?;
        let copia = peticion.try_clone();
        poner(&mut peticion, &ficha)?;
        let respuesta = resto.clone().run(peticion, ext).await?;
        // Puede que el servidor la haya anulado antes de tiempo: se prueba una vez con otra.
        match copia {
            Some(mut copia) if respuesta.status() == http::StatusCode::UNAUTHORIZED => {
                let otra = self.0.dar(Some(&ficha)).await?;
                poner(&mut copia, &otra)?;
                resto.run(copia, ext).await
            }
            _ => Ok(respuesta),
        }
    }
}

fn poner(peticion: &mut reqwest::Request, ficha: &str) -> anyhow::Result<()> {
    peticion
        .headers_mut()
        .insert(http::header::AUTHORIZATION, cabecera(ficha)?);
    Ok(())
}

pub(crate) fn cabecera(ficha: &str) -> anyhow::Result<http::HeaderValue> {
    let mut v = http::HeaderValue::from_str(&format!("Bearer {ficha}"))
        .context("el servidor ha dado una ficha no valida")?;
    v.set_sensitive(true);
    Ok(v)
}
