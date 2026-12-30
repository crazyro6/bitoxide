//! Segundo paso con una llave de seguridad (WebAuthn). Aqui se prepara lo que hay que firmar y se
//! escribe la respuesta; hablar con la llave es cosa de Windows y lo hace la interfaz.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::Url;
use serde_json::{Value, json};

use crate::acceso::campo;

/// Lo que tiene que firmar la llave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeticionLlave {
    /// El sitio para el que se registro la llave.
    pub sitio: String,
    /// El JSON que se firma, tal cual.
    pub datos: String,
    /// Los numeros de las llaves de la cuenta.
    pub llaves: Vec<Vec<u8>>,
    /// Pide ademas el PIN o la huella: siempre, si se puede o nunca.
    pub persona: Persona,
    pub espera_ms: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Persona {
    Siempre,
    SiSePuede,
    Nunca,
}

/// Lo que ha contestado la llave.
#[derive(Clone, Debug)]
pub struct FirmaLlave {
    pub llave: Vec<u8>,
    pub autenticador: Vec<u8>,
    pub firma: Vec<u8>,
}

/// `opciones` es lo que manda el servidor y `web` la direccion de su boveda web.
///
/// Un navegador solo deja firmar para el sitio que se esta viendo. Aqui no hay navegador que lo
/// impida, asi que se comprueba: si no, un servidor malicioso podria pedir una firma para otro.
pub(crate) fn preparar(opciones: &Value, web: &str) -> Result<PeticionLlave> {
    let web = Url::parse(web)?;
    let equipo = web.host_str().context("servidor sin nombre")?;
    let texto = |n: &str| campo(opciones, n).and_then(Value::as_str);
    let sitio = texto("rpId").unwrap_or(equipo).to_owned();
    let suyo = equipo == sitio
        || (sitio.contains('.')
            && web.domain().is_some()
            && equipo
                .strip_suffix(&*sitio)
                .is_some_and(|r| r.ends_with('.')));
    ensure!(suyo, "el servidor pide una firma para otro sitio: {sitio}");
    let reto = texto("challenge").context("falta el reto de la llave")?;
    // Se vuelve a escribir: el JSON que se firma no puede llevar nada que no sea esto.
    let reto = URL_SAFE_NO_PAD.encode(leer(reto)?);
    let llaves = campo(opciones, "allowCredentials")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| campo(c, "id")?.as_str())
        .map(leer)
        .collect::<Result<Vec<_>>>()?;
    if llaves.is_empty() {
        bail!("el servidor no dice que llaves tiene la cuenta");
    }
    let origen = web.origin().ascii_serialization();
    let datos = format!(
        r#"{{"type":"webauthn.get","challenge":"{reto}","origin":{},"crossOrigin":false}}"#,
        json!(origen)
    );
    Ok(PeticionLlave {
        sitio,
        datos,
        llaves,
        persona: match texto("userVerification") {
            Some("required") => Persona::Siempre,
            Some("discouraged") => Persona::Nunca,
            _ => Persona::SiSePuede,
        },
        espera_ms: campo(opciones, "timeout")
            .and_then(Value::as_u64)
            .and_then(|t| u32::try_from(t).ok())
            .map_or(60_000, |t| t.clamp(15_000, 300_000)),
    })
}

/// Admite las dos formas de base64, con relleno o sin el.
fn leer(t: &str) -> Result<Vec<u8>> {
    let t = t.trim_end_matches('=').replace('+', "-").replace('/', "_");
    Ok(URL_SAFE_NO_PAD.decode(t)?)
}

/// La respuesta, con la misma forma que la de la web oficial.
pub(crate) fn escribir(p: &PeticionLlave, f: &FirmaLlave) -> String {
    let b = |d: &[u8]| URL_SAFE_NO_PAD.encode(d);
    json!({
        "id": b(&f.llave),
        "rawId": b(&f.llave),
        "type": "public-key",
        "extensions": {},
        "response": {
            "authenticatorData": b(&f.autenticador),
            "clientDataJson": b(p.datos.as_bytes()),
            "signature": b(&f.firma),
        }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solo_firma_para_el_sitio_del_servidor() {
        let pedir = |sitio: &str, web: &str| {
            let o =
                json!({"rpId": sitio, "challenge": "QUJD", "allowCredentials": [{"id": "AQI"}]});
            preparar(&o, web)
        };
        for (sitio, web) in [
            ("bitwarden.com", "https://vault.bitwarden.com"),
            ("vault.bitwarden.com", "https://vault.bitwarden.com"),
            ("boveda.example.test", "https://boveda.example.test/bw"),
            ("localhost", "http://localhost:8087"),
        ] {
            assert_eq!(pedir(sitio, web).unwrap().sitio, sitio);
        }
        for (sitio, web) in [
            ("bitwarden.com", "https://malo.example.test"),
            ("bitwarden.com", "https://vaultbitwarden.com"),
            ("com", "https://vault.bitwarden.com"),
            ("", "https://vault.bitwarden.com"),
            (".com", "https://vault.bitwarden.com"),
            ("otro.vault.bitwarden.com", "https://vault.bitwarden.com"),
            ("0.1", "http://127.0.0.1:8087"),
        ] {
            assert!(pedir(sitio, web).is_err(), "{sitio} {web}");
        }
    }

    #[test]
    fn prepara_lo_mismo_que_un_navegador() {
        let o = json!({
            "Challenge": "+/8=", "timeout": 1, "userVerification": "discouraged",
            "allowCredentials": [{"id": "AQI", "type": "public-key"}, {"id": "Aw=="}],
        });
        let p = preparar(&o, "https://vault.example.test:8443/x/").unwrap();
        assert_eq!(
            p.datos,
            r#"{"type":"webauthn.get","challenge":"-_8","origin":"https://vault.example.test:8443","crossOrigin":false}"#
        );
        assert_eq!(p.llaves, [vec![1, 2], vec![3]]);
        assert_eq!((p.persona, p.espera_ms), (Persona::Nunca, 15_000));
        assert_eq!(p.sitio, "vault.example.test");
        for mala in [
            json!({"challenge": "AA", "allowCredentials": []}),
            json!({"allowCredentials": [{"id": "AQI"}]}),
            json!({"challenge": "¡", "allowCredentials": [{"id": "AQI"}]}),
        ] {
            assert!(preparar(&mala, "https://a.example.test").is_err());
        }
    }
}
