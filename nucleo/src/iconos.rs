//! Iconos de los sitios, del mismo servidor que usa la app oficial. Al pedirlos, ese servidor sabe
//! que sitios tiene la cuenta: por eso se pueden quitar en los ajustes, y no se piden los de la
//! red de casa o del trabajo.

use bitwarden_api_base::Configuration;
use reqwest::Url;

use crate::{Resultado, Servidor, Sesion, servidor::exigir_segura};

/// Los de Bitwarden pesan unos pocos KB.
const MAXIMO: usize = 256 * 1024;
/// Nombres que solo valen dentro de una red.
const DE_DENTRO: [&str; 12] = [
    "local",
    "localhost",
    "lan",
    "home",
    "internal",
    "intranet",
    "corp",
    "private",
    "arpa",
    "test",
    "onion",
    "i2p",
];

/// El nombre del sitio de una entrada, si es de internet.
pub fn sitio_de(web: &str) -> Option<String> {
    let web = web.trim();
    let url = if web.contains("://") {
        Url::parse(web).ok()?
    } else {
        Url::parse(&format!("http://{web}")).ok()?
    };
    // `domain` descarta las direcciones con numeros.
    let sitio = url.domain()?.trim_end_matches('.');
    let (_, fin) = sitio.rsplit_once('.')?;
    let bien = matches!(url.scheme(), "http" | "https") && !DE_DENTRO.contains(&fin);
    bien.then(|| sitio.to_owned())
}

impl Servidor {
    fn iconos(&self) -> String {
        match &*self.web() {
            "https://vault.bitwarden.com" => "https://icons.bitwarden.net".into(),
            "https://vault.bitwarden.eu" => "https://icons.bitwarden.eu".into(),
            web => format!("{web}/icons"),
        }
    }
}

impl Sesion {
    /// La imagen de un sitio dado por [`sitio_de`], tal como llega. `None` si no tiene.
    pub async fn icono(&self, sitio: &str) -> Resultado<Option<Vec<u8>>> {
        let url = format!("{}/{sitio}/icon.png", self.servidor().await.iconos());
        bajar(&self.configuracion().api_config, &url).await
    }
}

async fn bajar(conf: &Configuration, url: &str) -> Resultado<Option<Vec<u8>>> {
    exigir_segura(url)?;
    // Sin la ficha de la cuenta.
    let r = conf.client.get(url).send().await;
    let mut r = r.map_err(crate::Fallo::de)?;
    if !r.status().is_success() {
        return Ok(None);
    }
    let mut datos = Vec::new();
    while let Some(trozo) = r.chunk().await.map_err(crate::Fallo::de)? {
        if datos.len() + trozo.len() > MAXIMO {
            return Ok(None);
        }
        datos.extend_from_slice(&trozo);
    }
    Ok((!datos.is_empty()).then_some(datos))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn solo_se_piden_los_de_internet() {
        for (web, sitio) in [
            ("https://github.com/a?b#c", "github.com"),
            ("http://usuario:x@WWW.Example.com:8080/", "www.example.com"),
            ("example.com/entrar", "example.com"),
            ("https://ñandú.example", "xn--and-6ma2c.example"),
        ] {
            assert_eq!(sitio_de(web).as_deref(), Some(sitio), "{web}");
        }
        for web in [
            "",
            "localhost",
            "http://router/",
            "https://192.168.1.1",
            "https://[fe80::1]/",
            "https://nas.local",
            "https://intranet.empresa.lan.",
            "https://boveda.example.test",
            "http://abc.onion",
            "androidapp://com.example.app",
            "ssh://example.com",
            "no es una web",
        ] {
            assert_eq!(sitio_de(web), None, "{web}");
        }
    }

    #[test]
    fn cada_servidor_tiene_los_suyos() {
        let propio = Servidor::propio("https://boveda.example.test/bw").unwrap();
        for (s, web) in [
            (Servidor::bitwarden_com(), "https://icons.bitwarden.net"),
            (Servidor::bitwarden_eu(), "https://icons.bitwarden.eu"),
            (propio, "https://boveda.example.test/bw/icons"),
        ] {
            assert_eq!(s.iconos(), web);
        }
    }

    #[test]
    fn sin_ficha_y_sin_pasarse_de_tamano() {
        crate::motor().unwrap().block_on(async {
            let oido = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let raiz = format!("http://{}", oido.local_addr().unwrap());
            tokio::spawn(async move {
                loop {
                    let (mut c, _) = oido.accept().await.unwrap();
                    let mut b = vec![0; 8192];
                    let n = c.read(&mut b).await.unwrap();
                    let p = String::from_utf8_lossy(&b[..n]).to_lowercase();
                    assert!(!p.contains("authorization"), "{p}");
                    let cuantos = match &p[..8] {
                        "get /bie" => 10,
                        "get /gra" => MAXIMO + 1,
                        _ => 0,
                    };
                    let estado = if cuantos == 0 { "404 no" } else { "200 si" };
                    let r = format!("HTTP/1.1 {estado}\r\nconnection: close\r\n\r\n");
                    let _ = c.write_all(r.as_bytes()).await;
                    let _ = c.write_all(&vec![7; cuantos]).await;
                }
            });
            let cliente = bitwarden_core::Client::new(None);
            let conf = cliente.internal.get_api_configurations();
            let pedir = async |que: &str| bajar(&conf.api_config, &format!("{raiz}/{que}")).await;
            assert_eq!(pedir("bien").await.unwrap(), Some(vec![7; 10]));
            assert_eq!(pedir("grande").await.unwrap(), None);
            assert_eq!(pedir("nada").await.unwrap(), None);
            assert!(
                bajar(&conf.api_config, "http://example.com/x")
                    .await
                    .is_err()
            );
        });
    }
}
