//! Buscar una version nueva y bajarla. Solo se da por buena la que ha firmado quien publica.
//!
//! La firma es la de `ssh-keygen -Y sign`, y la comprueba la misma pieza que lee las claves SSH. Va
//! firmado `version.json`, que dice la version y el resumen del programa: asi nadie puede colar una
//! version antigua haciendola pasar por nueva.

use anyhow::{Context, bail, ensure};
use reqwest::{Client, Url};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use ssh_key::{PublicKey, SshSig};

use crate::{Fallo, Resultado};

/// Para que una firma hecha para otra cosa no valga aqui.
const PARA: &str = "actualizacion";
const MAXIMO_FICHA: usize = 64 * 1024;
const MAXIMO_PROGRAMA: usize = 300 * 1024 * 1024;

#[derive(Deserialize)]
struct Ficha {
    version: String,
    archivo: String,
    sha256: String,
}

/// Una version mas nueva que esta, con la firma ya comprobada.
pub struct Novedad {
    pub version: String,
    archivo: Url,
    sha256: String,
    http: Client,
}

/// Mira en `sitio`, que acaba en `/`, si hay algo mas nuevo que `actual`.
pub async fn buscar_novedad(sitio: &str, clave: &str, actual: &str) -> Resultado<Option<Novedad>> {
    buscar(sitio, clave, actual).await.map_err(Fallo::Otro)
}

async fn buscar(sitio: &str, clave: &str, actual: &str) -> anyhow::Result<Option<Novedad>> {
    let clave = PublicKey::from_openssh(clave.trim()).context("la clave de firma no vale")?;
    let sitio = Url::parse(sitio)?;
    let http = bitwarden_api_base::new_http_client_builder()
        .user_agent(crate::AGENTE)
        .https_only(sitio.scheme() == "https")
        // GitHub reparte los archivos desde otra direccion.
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()?;
    let ficha = bajar(&http, sitio.join("version.json")?, MAXIMO_FICHA).await?;
    let firma = bajar(&http, sitio.join("version.json.sig")?, MAXIMO_FICHA).await?;
    let firma = SshSig::from_pem(&firma).context("la firma no se entiende")?;
    clave
        .verify(PARA, &ficha, &firma)
        .context("la firma de la version nueva no es buena")?;
    let ficha: Ficha = serde_json::from_slice(&ficha)?;
    if numeros(&ficha.version)? <= numeros(actual)? {
        return Ok(None);
    }
    Ok(Some(Novedad {
        version: ficha.version,
        archivo: sitio.join(&ficha.archivo)?,
        sha256: ficha.sha256,
        http,
    }))
}

impl Novedad {
    /// El programa nuevo, si es el que se firmo.
    pub async fn bajar(&self) -> Resultado<Vec<u8>> {
        let r = bajar(&self.http, self.archivo.clone(), MAXIMO_PROGRAMA).await;
        let programa = r.map_err(Fallo::Otro)?;
        let resumen: String = Sha256::digest(&programa)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if resumen != self.sha256.to_lowercase() {
            return Err(Fallo::Otro(anyhow::anyhow!(
                "la version nueva ha llegado mal"
            )));
        }
        Ok(programa)
    }
}

async fn bajar(http: &Client, de: Url, maximo: usize) -> anyhow::Result<Vec<u8>> {
    let mut r = http.get(de).send().await?.error_for_status()?;
    let mut todo = Vec::new();
    while let Some(trozo) = r.chunk().await? {
        ensure!(todo.len() + trozo.len() <= maximo, "ocupa demasiado");
        todo.extend_from_slice(&trozo);
    }
    Ok(todo)
}

fn numeros(version: &str) -> anyhow::Result<[u32; 3]> {
    let partes: Result<Vec<u32>, _> = version.split('.').map(str::parse).collect();
    match partes.ok().and_then(|p| p.try_into().ok()) {
        Some(n) => Ok(n),
        None => bail!("la version «{version}» no se entiende"),
    }
}

#[cfg(test)]
mod pruebas {
    use std::{collections::HashMap, sync::Arc, sync::Mutex};

    use ssh_key::{HashAlg, LineEnding, PrivateKey};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    type Archivos = Arc<Mutex<HashMap<&'static str, Vec<u8>>>>;

    async fn servir(archivos: Archivos) -> String {
        let oido = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sitio = format!("http://{}/", oido.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut c, _)) = oido.accept().await {
                let mut b = vec![0; 4096];
                let n = c.read(&mut b).await.unwrap();
                let pide = String::from_utf8_lossy(&b[..n]).into_owned();
                let ruta = pide.split(' ').nth(1).unwrap_or("/")[1..].to_owned();
                let r = archivos.lock().unwrap().get(&*ruta).cloned();
                let estado = if r.is_some() { "200 OK" } else { "404 No" };
                let cuerpo = r.unwrap_or_default();
                let cabeza = format!(
                    "HTTP/1.1 {estado}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    cuerpo.len()
                );
                let _ = c.write_all(&[cabeza.as_bytes(), &cuerpo].concat()).await;
            }
        });
        sitio
    }

    #[test]
    fn solo_vale_lo_nuevo_y_firmado() {
        crate::motor().unwrap().block_on(async {
            let archivos = Archivos::default();
            let sitio = servir(archivos.clone()).await;
            let suya =
                PrivateKey::from_openssh(crate::crear_llave_ssh().unwrap().private_key).unwrap();
            let otra =
                PrivateKey::from_openssh(crate::crear_llave_ssh().unwrap().private_key).unwrap();
            let publica = suya.public_key().to_openssh().unwrap();
            let resumen: String = Sha256::digest(b"programa")
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let ficha = |v: &str| {
                format!(r#"{{"version":"{v}","archivo":"a.exe","sha256":"{resumen}"}}"#)
                    .into_bytes()
            };
            let poner = |ficha: Vec<u8>, firmado: &[u8], con: &PrivateKey, para: &str| {
                let f = con.sign(para, HashAlg::Sha512, firmado).unwrap();
                let f = f.to_pem(LineEnding::LF).unwrap().into_bytes();
                let mut a = archivos.lock().unwrap();
                a.insert("version.json", ficha);
                a.insert("version.json.sig", f);
            };
            let buscar = async || buscar_novedad(&sitio, &publica, "1.2.3").await;

            assert!(buscar().await.is_err());
            for (version, hay) in [("1.2.3", false), ("1.2.2", false), ("1.10.0", true)] {
                poner(ficha(version), &ficha(version), &suya, PARA);
                assert_eq!(buscar().await.unwrap().is_some(), hay, "{version}");
            }
            // Lo que ha firmado otro, para otra cosa, o cambiado despues.
            let (vieja, nueva) = (ficha("1.0.0"), ficha("2.0.0"));
            poner(nueva.clone(), &nueva, &otra, PARA);
            assert!(buscar().await.is_err());
            poner(nueva.clone(), &nueva, &suya, "git");
            assert!(buscar().await.is_err());
            poner(nueva.clone(), &vieja, &suya, PARA);
            assert!(buscar().await.is_err());

            poner(nueva.clone(), &nueva, &suya, PARA);
            let n = buscar().await.unwrap().unwrap();
            assert_eq!(n.version, "2.0.0");
            assert!(n.bajar().await.is_err());
            archivos.lock().unwrap().insert("a.exe", b"otro".to_vec());
            assert!(n.bajar().await.is_err());
            archivos
                .lock()
                .unwrap()
                .insert("a.exe", b"programa".to_vec());
            assert_eq!(n.bajar().await.unwrap(), b"programa");
        });
    }
}
