//! Direcciones de los servidores compatibles.

use anyhow::{Context, anyhow, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};

use crate::Resultado;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Servidor {
    pub identidad: String,
    pub api: String,
    pub avisos: String,
}

impl Servidor {
    pub fn bitwarden_com() -> Self {
        Self::oficial("com")
    }

    pub fn bitwarden_eu() -> Self {
        Self::oficial("eu")
    }

    fn oficial(fin: &str) -> Self {
        Self {
            identidad: format!("https://identity.bitwarden.{fin}"),
            api: format!("https://api.bitwarden.{fin}"),
            avisos: format!("https://notifications.bitwarden.{fin}"),
        }
    }

    /// Servidor propio, por ejemplo `https://boveda.example.test`. Sin cifrado solo se admite
    /// este mismo equipo.
    pub fn propio(raiz: &str) -> Resultado<Self> {
        Ok(Self::leer(raiz)?)
    }

    fn leer(raiz: &str) -> anyhow::Result<Self> {
        let raiz = raiz.trim().trim_end_matches('/');
        let url = Url::parse(raiz).context("la direccion del servidor no es valida")?;
        ensure!(
            segura(&url),
            "la direccion del servidor debe empezar por https://"
        );
        ensure!(
            url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "la direccion del servidor lleva datos de mas"
        );
        Ok(Self {
            identidad: format!("{raiz}/identity"),
            api: format!("{raiz}/api"),
            avisos: format!("{raiz}/notifications"),
        })
    }
}

/// Con cifrado, o de este mismo equipo en las compilaciones de prueba. El SDK solo usa http en
/// ellas; aqui se dice antes y mas claro.
fn segura(url: &Url) -> bool {
    let aqui = cfg!(debug_assertions)
        && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    url.scheme() == "https" || (url.scheme() == "http" && aqui)
}

/// Para las direcciones de archivos que da el servidor.
pub(crate) fn exigir_segura(url: &str) -> Resultado<()> {
    let bien = Url::parse(url).is_ok_and(|u| segura(&u));
    if !bien {
        return Err(anyhow!("el servidor da una direccion sin cifrar para el archivo").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solo_admite_direcciones_seguras() {
        for buena in [
            "https://boveda.example.test",
            "https://example.test:8443/bw/",
            "http://127.0.0.1:8087",
            "http://localhost:8087",
        ] {
            assert!(Servidor::propio(buena).is_ok(), "{buena}");
        }
        for mala in [
            "http://boveda.example.test",
            "http://127.0.0.1.example.test",
            "http://localhost@example.test",
            "https://usuario:x@example.test",
            "https://example.test/?a=1",
            "ftp://example.test",
            "example.test",
            "",
        ] {
            assert!(Servidor::propio(mala).is_err(), "{mala}");
        }
        assert!(exigir_segura("https://archivos.example.test/a?b=c").is_ok());
        assert!(exigir_segura("http://archivos.example.test/a?b=c").is_err());
        assert!(exigir_segura("/relativa").is_err());
    }
}
