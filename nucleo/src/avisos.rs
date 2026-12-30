//! Avisos del servidor en tiempo real. El SDK no los trae: es SignalR sobre WebSocket.
//!
//! Un aviso solo dice que algo ha cambiado. Los datos se piden siempre por la via normal.

use std::{io::Cursor, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use reqwest::Upgraded;
use rmpv::Value;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
    },
};

use crate::{AGENTE, fichas::cabecera, sesion::Sesion};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Aviso {
    /// Conexion lista. Hay que sincronizar por si algo cambio mientras no la habia.
    Conectado,
    Desconectado,
    /// Algo ha cambiado: hay que sincronizar.
    Cambios,
    /// El servidor ha cerrado las sesiones de la cuenta.
    CerrarSesion,
    /// Otro dispositivo pide entrar.
    PideEntrar,
}

/// Recibe avisos mientras viva.
pub struct Escucha {
    avisos: mpsc::Receiver<Aviso>,
    tarea: JoinHandle<()>,
}

impl Escucha {
    pub async fn siguiente(&mut self) -> Option<Aviso> {
        self.avisos.recv().await
    }
}

impl Drop for Escucha {
    fn drop(&mut self) {
        self.tarea.abort();
    }
}

/// El servidor corta a los 30 segundos de silencio.
const LATIDO: Duration = Duration::from_secs(15);
const SILENCIO: Duration = Duration::from_secs(45);
const ESPERA_CONEXION: Duration = Duration::from_secs(30);
/// Un aviso es pequeno: uno enorme es un error o un abuso.
const TAMANO_MAXIMO: usize = 1 << 20;
/// Separador del saludo de SignalR.
const FIN: char = '\u{1e}';

type Canal = WebSocketStream<Upgraded>;

impl Sesion {
    /// Empieza a escuchar. Si se corta, vuelve a intentarlo solo.
    pub async fn escuchar(&self) -> Escucha {
        let fichas = self.fichas.clone();
        let direccion = format!("{}/hub", self.direccion_avisos().await);
        let dispositivo = self.dispositivo().to_owned();
        let (salida, avisos) = mpsc::channel(32);
        let tarea = tokio::spawn(async move {
            let mut fallos = 0;
            while !salida.is_closed() {
                let conexion = async {
                    let ficha = fichas.dar(None).await?;
                    conectar(&direccion, &ficha).await
                };
                if let Ok(Ok(mut canal)) = timeout(ESPERA_CONEXION, conexion).await {
                    fallos = 0;
                    if salida.send(Aviso::Conectado).await.is_err() {
                        return;
                    }
                    let _ = atender(&mut canal, &dispositivo, &salida).await;
                    if salida.send(Aviso::Desconectado).await.is_err() {
                        return;
                    }
                }
                sleep(espera(fallos)).await;
                fallos += 1;
            }
        });
        Escucha { avisos, tarea }
    }
}

/// Cada vez mas despacio hasta 5 minutos, y con azar para que no vuelvan todos a la vez.
fn espera(fallos: u32) -> Duration {
    let tope = 2_000_u64.saturating_mul(1 << fallos.min(8)).min(300_000);
    let azar = u64::from(uuid::Uuid::new_v4().as_fields().0);
    Duration::from_millis(tope / 2 + azar % (tope / 2))
}

/// La ficha va en la cabecera, no en la direccion, para que no quede en ningun registro.
pub(crate) async fn conectar(direccion: &str, ficha: &str) -> Result<Canal> {
    // WebSocket necesita HTTP/1.1. El cliente del SDK ofrece siempre HTTP/2 al cifrar la conexion, y
    // con `http1_only` no basta: hay que darle un TLS que no lo ofrezca. Por lo demas es el mismo.
    let base = bitwarden_api_base::new_http_client_builder();
    let cifrado = rustls::crypto::CryptoProvider::get_default().context("falta el cifrado TLS")?;
    let mut tls = rustls::ClientConfig::builder_with_provider(cifrado.clone())
        .with_safe_default_protocol_versions()?
        .with_platform_verifier()?
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let http = base
        .tls_backend_preconfigured(tls)
        .http1_only()
        .user_agent(AGENTE)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let llave = generate_key();
    let r = http
        .get(direccion)
        .header(http::header::AUTHORIZATION, cabecera(ficha)?)
        .header(http::header::CONNECTION, "Upgrade")
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .header(http::header::SEC_WEBSOCKET_KEY, &llave)
        .send()
        .await?;
    ensure!(
        r.status() == http::StatusCode::SWITCHING_PROTOCOLS,
        "el servidor no ofrece avisos ({})",
        r.status()
    );
    let esperada = derive_accept_key(llave.as_bytes());
    ensure!(
        r.headers()
            .get(http::header::SEC_WEBSOCKET_ACCEPT)
            .is_some_and(|v| v.as_bytes() == esperada.as_bytes()),
        "respuesta de avisos no valida"
    );
    let ajustes = WebSocketConfig::default()
        .max_message_size(Some(TAMANO_MAXIMO))
        .max_frame_size(Some(TAMANO_MAXIMO));
    let mut canal =
        WebSocketStream::from_raw_socket(r.upgrade().await?, Role::Client, Some(ajustes)).await;
    let saludo = format!("{{\"protocol\":\"messagepack\",\"version\":1}}{FIN}");
    canal.send(Message::text(saludo)).await?;
    loop {
        let r = canal.next().await.context("sin respuesta al saludo")??;
        if matches!(r, Message::Ping(_) | Message::Pong(_)) {
            continue;
        }
        let datos = r.into_data();
        let texto = std::str::from_utf8(&datos)?.trim_end_matches(FIN);
        let r: serde_json::Value = serde_json::from_str(texto)?;
        ensure!(r.get("error").is_none(), "el servidor rechaza los avisos");
        return Ok(canal);
    }
}

async fn atender(canal: &mut Canal, yo: &str, salida: &mpsc::Sender<Aviso>) -> Result<()> {
    let mut latido = tokio::time::interval(LATIDO);
    let mut ultimo = Instant::now();
    loop {
        tokio::select! {
            _ = latido.tick() => {
                ensure!(ultimo.elapsed() < SILENCIO, "el servidor no contesta");
                // Mensaje 6 de SignalR: seguimos aqui.
                canal.send(Message::binary(vec![2_u8, 0x91, 6])).await?;
            }
            r = canal.next() => {
                let r = r.context("conexion cerrada")??;
                ultimo = Instant::now();
                match r {
                    Message::Binary(b) => {
                        for m in mensajes(&b)? {
                            if let Some(a) = leer(&m, yo)? {
                                salida.send(a).await?;
                            }
                        }
                    }
                    Message::Close(_) => bail!("conexion cerrada"),
                    _ => {}
                }
            }
        }
    }
}

/// Separa los mensajes: cada uno lleva delante su longitud, en grupos de 7 bits.
fn mensajes(mut b: &[u8]) -> Result<Vec<Value>> {
    let mut todos = Vec::new();
    while !b.is_empty() {
        let (mut largo, mut i) = (0_usize, 0);
        loop {
            let x = *b.get(i).context("aviso cortado")?;
            ensure!(i < 5, "aviso no valido");
            largo |= usize::from(x & 0x7f) << (7 * i);
            i += 1;
            if x & 0x80 == 0 {
                break;
            }
        }
        let fin = i.checked_add(largo).context("aviso no valido")?;
        let cuerpo = b.get(i..fin).context("aviso cortado")?;
        todos.push(rmpv::decode::read_value_with_max_depth(
            &mut Cursor::new(cuerpo),
            32,
        )?);
        b = &b[fin..];
    }
    Ok(todos)
}

fn leer(m: &Value, yo: &str) -> Result<Option<Aviso>> {
    let partes = m.as_array().context("aviso no valido")?;
    match partes.first().and_then(Value::as_u64) {
        Some(1) => {}
        Some(7) => bail!("el servidor cierra la conexion"),
        _ => return Ok(None),
    }
    if partes.get(3).and_then(Value::as_str) != Some("ReceiveMessage") {
        return Ok(None);
    }
    let Some(datos) = partes
        .get(4)
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    else {
        return Ok(None);
    };
    let campo = |nombre: &str| {
        datos
            .as_map()?
            .iter()
            .find(|(k, _)| k.as_str().is_some_and(|k| k.eq_ignore_ascii_case(nombre)))
            .map(|(_, v)| v)
    };
    let tipo = campo("Type").and_then(Value::as_u64);
    let mio = campo("ContextId").and_then(Value::as_str) == Some(yo);
    Ok(match tipo {
        // Cerrar sesion se obedece siempre, tambien si lo ha provocado este equipo.
        Some(11) => Some(Aviso::CerrarSesion),
        _ if mio => None,
        Some(15) => Some(Aviso::PideEntrar),
        Some(0..=10 | 12..=14 | 17..=19) => Some(Aviso::Cambios),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aviso(tipo: u64, quien: Option<&str>) -> Vec<u8> {
        let v = Value::Array(vec![
            1.into(),
            Value::Map(vec![]),
            Value::Nil,
            "ReceiveMessage".into(),
            Value::Array(vec![Value::Map(vec![
                ("ContextId".into(), quien.map_or(Value::Nil, Into::into)),
                ("Type".into(), tipo.into()),
                (
                    "Payload".into(),
                    Value::Map(vec![("Id".into(), "x".repeat(200).into())]),
                ),
            ])]),
        ]);
        let mut cuerpo = Vec::new();
        rmpv::encode::write_value(&mut cuerpo, &v).unwrap();
        assert!(cuerpo.len() > 127 && cuerpo.len() < 1 << 14);
        let mut b = vec![
            (cuerpo.len() & 0x7f) as u8 | 0x80,
            (cuerpo.len() >> 7) as u8,
        ];
        b.extend(cuerpo);
        b
    }

    #[test]
    fn entiende_varios_avisos_juntos() {
        let mut b = aviso(0, Some("otro"));
        b.extend([2, 0x91, 6]);
        b.extend(aviso(5, Some("yo")));
        b.extend(aviso(11, Some("yo")));
        b.extend(aviso(15, None));
        b.extend(aviso(99, None));
        let leidos: Vec<_> = mensajes(&b)
            .unwrap()
            .iter()
            .map(|m| leer(m, "yo").unwrap())
            .collect();
        assert_eq!(
            leidos,
            [
                Some(Aviso::Cambios),
                None,
                None,
                Some(Aviso::CerrarSesion),
                Some(Aviso::PideEntrar),
                None
            ]
        );
    }

    #[test]
    fn los_avisos_rotos_son_un_error() {
        let bueno = aviso(0, None);
        assert!(mensajes(&bueno[..bueno.len() - 1]).is_err());
        assert!(mensajes(&[0xff; 9]).is_err());
        assert!(mensajes(&[0x80]).is_err());
        let hondo: Vec<u8> = [100].into_iter().chain([0x91; 99]).chain([1]).collect();
        assert!(mensajes(&hondo).is_err());
    }

    #[test]
    fn la_espera_crece_con_un_tope() {
        for (fallos, tope) in [(0, 2_000), (3, 16_000), (50, 300_000)] {
            let e = espera(fallos).as_millis();
            assert!(e >= tope / 2 && e < tope, "{e}");
        }
    }
}
