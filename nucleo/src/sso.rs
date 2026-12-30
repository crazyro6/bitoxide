//! Entrar con la cuenta de la empresa (SSO). Se identifica uno en el navegador y la respuesta
//! vuelve a este equipo por `http://localhost`, una de las dos vias de la app oficial. La otra es
//! `bitwarden://`, que en este equipo es suya.
//!
//! Otro programa podria leer esa respuesta, pero sola no sirve: falta el verificador, que no sale
//! de aqui hasta que se pide la ficha al servidor (PKCE).

use std::{sync::Arc, time::Duration};

use anyhow::Context;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Url;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use zeroize::Zeroizing;

use crate::{
    Fallo, Paso, Resultado, Servidor, Sesion,
    acceso::{Apertura, abrir},
    nucleo::{Interior, Nucleo},
};

/// Los unicos que admite el servidor.
const PUERTOS: std::ops::RangeInclusive<u16> = 8065..=8070;
/// Lo que espera la app oficial.
const PLAZO: Duration = Duration::from_secs(5 * 60);

/// Un login que sigue en el navegador.
pub struct EntradaSso {
    interior: Arc<Interior>,
    servidor: Servidor,
    correo: String,
    oido: TcpListener,
    vuelta: String,
    estado: String,
    verificador: Zeroizing<String>,
    /// La pagina que hay que abrir.
    pub direccion: String,
}

/// El servidor ya nos conoce, pero la boveda solo la abre la contrasena maestra.
pub struct PorAbrir {
    pub(crate) interior: Arc<Interior>,
    pub(crate) servidor: Servidor,
    pub(crate) respuesta: serde_json::Value,
}

impl PorAbrir {
    /// Si la contrasena no es correcta se puede volver a intentar.
    pub async fn abrir(&self, clave: &str) -> Resultado<Sesion> {
        let apertura = Apertura::Clave(clave.to_owned().into());
        abrir(
            &self.interior,
            &self.servidor,
            &self.respuesta,
            None,
            apertura,
        )
        .await
    }
}

impl Nucleo {
    /// Prepara el login. Hay que abrir [`EntradaSso::direccion`] en el navegador y esperar.
    pub async fn entrar_con_sso(&self, servidor: &Servidor, correo: &str) -> Resultado<EntradaSso> {
        let mut hueco = None;
        for puerto in PUERTOS {
            if let Ok(o) = TcpListener::bind(("127.0.0.1", puerto)).await {
                hueco = Some((o, puerto));
                break;
            }
        }
        let (oido, puerto) = hueco.ok_or(Fallo::SinPuerto)?;
        let vuelta = format!("http://localhost:{puerto}");
        let correo = correo.trim().to_lowercase();
        let (estado, verificador) = (al_azar(), Zeroizing::new(al_azar()));
        let reto = URL_SAFE_NO_PAD.encode(Sha256::digest(verificador.as_bytes()));
        let mut datos = Url::parse("http://x/").context("direccion")?;
        datos
            .query_pairs_mut()
            .append_pair("clientId", crate::CLIENTE)
            .append_pair("redirectUri", &vuelta)
            .append_pair("state", &estado)
            .append_pair("codeChallenge", &reto)
            .append_pair("email", &correo);
        // La web lee estos datos con las reglas de una direccion, donde `+` no es un espacio.
        let datos = datos.query().unwrap_or_default().replace('+', "%20");
        Ok(EntradaSso {
            interior: self.0.clone(),
            servidor: servidor.clone(),
            correo,
            oido,
            vuelta,
            estado,
            verificador,
            direccion: format!("{}/#/sso?{datos}", servidor.web()),
        })
    }
}

impl EntradaSso {
    /// Espera a que se termine en el navegador.
    pub async fn esperar(self) -> Resultado<Paso> {
        let espera = tokio::time::timeout(PLAZO, codigo_de_vuelta(&self.oido, &self.estado));
        let codigo = espera.await.map_err(|_| Fallo::Tarde)??;
        let texto = |t: &str| Zeroizing::new(t.to_owned());
        let datos = vec![
            ("grant_type", texto("authorization_code")),
            ("code", codigo),
            ("code_verifier", self.verificador),
            ("redirect_uri", texto(&self.vuelta)),
        ];
        let cliente = self.interior.cliente_suelto(&self.servidor);
        self.interior
            .empezar(
                cliente,
                &self.servidor,
                self.correo,
                datos,
                Apertura::Preguntar,
                false,
            )
            .await
    }
}

/// Texto que no se puede adivinar, de 96 letras y cifras.
fn al_azar() -> String {
    (0..3)
        .map(|_| uuid::Uuid::new_v4().simple().to_string())
        .collect()
}

/// Atiende al navegador hasta que llega la respuesta de nuestro login. Lo demas se rechaza sin
/// dejar de esperar: cualquier pagina abierta puede llamar a este puerto.
async fn codigo_de_vuelta(oido: &TcpListener, estado: &str) -> Resultado<Zeroizing<String>> {
    let (listo, mut llega) = mpsc::channel(1);
    let estado: Arc<str> = estado.into();
    loop {
        tokio::select! {
            Some(c) = llega.recv() => return Ok(c),
            nueva = oido.accept() => {
                let Ok((conexion, _)) = nueva else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let (listo, estado) = (listo.clone(), estado.clone());
                // Los navegadores abren conexiones que no usan: no pueden hacer esperar a la buena.
                tokio::spawn(async move {
                    let plazo = Duration::from_secs(10);
                    let r = tokio::time::timeout(plazo, atender(conexion, &estado)).await;
                    if let Ok(Some(c)) = r {
                        let _ = listo.send(c).await;
                    }
                });
            }
        }
    }
}

async fn atender(mut conexion: TcpStream, estado: &str) -> Option<Zeroizing<String>> {
    let mut leido = Zeroizing::new(vec![0; 16 * 1024]);
    let mut n = 0;
    while !leido[..n].windows(4).any(|v| v == b"\r\n\r\n") {
        let mas = conexion.read(&mut leido[n..]).await.ok()?;
        if mas == 0 {
            return None;
        }
        n += mas;
    }
    let peticion = str::from_utf8(&leido[..n]).ok()?;
    let codigo = leer_vuelta(peticion, estado);
    let (cabecera, frase) = if codigo.is_some() {
        (
            "200 OK",
            "Ya puedes cerrar esta p&aacute;gina y volver al programa.<br>\
             You can close this page and go back to the app.",
        )
    } else {
        ("404 Not Found", "No es la respuesta que se esperaba.")
    };
    let pagina = format!("<!doctype html><title>Cliente no oficial</title><p>{frase}</p>");
    let respuesta = format!(
        "HTTP/1.1 {cabecera}\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\n\
         cache-control: no-store\r\nreferrer-policy: no-referrer\r\n\
         content-security-policy: default-src 'none'\r\nconnection: close\r\n\r\n{pagina}",
        pagina.len()
    );
    // Aunque el navegador se vaya sin leerla, el codigo ya vale.
    let _ = conexion.write_all(respuesta.as_bytes()).await;
    let _ = conexion.shutdown().await;
    codigo
}

/// El codigo que trae la peticion del navegador, si es para nosotros.
fn leer_vuelta(peticion: &str, estado: &str) -> Option<Zeroizing<String>> {
    let mut linea = peticion.lines().next()?.split(' ');
    if linea.next() != Some("GET") {
        return None;
    }
    let camino = linea.next().filter(|c| c.starts_with('/'))?;
    let url = Url::parse(&format!("http://localhost{camino}")).ok()?;
    let dato = |nombre: &str| {
        let mut todos = url.query_pairs().filter(|(k, _)| k == nombre);
        let uno = todos.next()?.1;
        todos.next().is_none().then_some(uno)
    };
    // La web anade al estado de que organizacion es.
    let suyo = dato("state")?;
    let suyo = suyo.split("_identifier=").next()?;
    let codigo = dato("code")?;
    (url.path() == "/" && suyo == estado && !codigo.is_empty()).then(|| codigo.into_owned().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solo_vale_la_respuesta_de_nuestro_login() {
        let leer = |camino: &str| {
            let p = format!("GET {camino} HTTP/1.1\r\nhost: localhost:8065\r\n\r\n");
            leer_vuelta(&p, "abc123").map(|c| c.to_string())
        };
        for buena in [
            "/?code=a%2Bb&state=abc123",
            "/?code=a%2Bb&state=abc123_identifier=empresa&scope=api&iss=x",
        ] {
            assert_eq!(leer(buena).as_deref(), Some("a+b"), "{buena}");
        }
        for mala in [
            "/",
            "/favicon.ico",
            "/?code=a",
            "/?code=a&state=abc",
            "/?code=a&state=abc1234",
            "/?code=a&state=",
            "/?code=&state=abc123",
            "/?state=abc123",
            "/?code=a&code=b&state=abc123",
            "/otra?code=a&state=abc123",
            "http://localhost/?code=a&state=abc123",
        ] {
            assert_eq!(leer(mala), None, "{mala}");
        }
        assert!(leer_vuelta("POST /?code=a&state=abc123 HTTP/1.1\r\n\r\n", "abc123").is_none());
        assert!(leer_vuelta("", "abc123").is_none());
    }

    #[test]
    fn el_azar_cumple_lo_que_pide_pkce() {
        let (a, b) = (al_azar(), al_azar());
        assert!(a != b && a.len() == 96 && a.bytes().all(|c| c.is_ascii_alphanumeric()));
    }
}
