//! Real-time notifications from the server. The SDK does not have them: it is SignalR over
//! WebSocket.
//!
//! A notification only says that something changed. The data is always requested the normal way.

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

use crate::{USER_AGENT, session::Session, tokens::header};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notification {
    /// Connection ready. A sync is needed in case something changed while there was none.
    Connected,
    Disconnected,
    /// Something changed: a sync is needed.
    Changes,
    /// The server closed the account's sessions.
    LogOut,
    /// Another device asks to log in.
    LoginRequested,
}

/// Receives notifications while it lives.
pub struct Listener {
    notifications: mpsc::Receiver<Notification>,
    job: JoinHandle<()>,
}

impl Listener {
    pub async fn next(&mut self) -> Option<Notification> {
        self.notifications.recv().await
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.job.abort();
    }
}

/// The server hangs up after 30 seconds of silence.
const HEARTBEAT: Duration = Duration::from_secs(15);
const SILENCE: Duration = Duration::from_secs(45);
const CONNECT_WAIT: Duration = Duration::from_secs(30);
/// A notification is small: a huge one is an error or abuse.
const MAX_SIZE: usize = 1 << 20;
/// Separator of SignalR's greeting.
const SEPARATOR: char = '\u{1e}';

type Channel = WebSocketStream<Upgraded>;

impl Session {
    /// Starts listening. If it is cut off, it tries again by itself.
    pub async fn listen(&self) -> Listener {
        let tokens = self.tokens.clone();
        let address = format!("{}/hub", self.notifications_address().await);
        let device_id = self.device_id().to_owned();
        let (output, notifications) = mpsc::channel(32);
        let job = tokio::spawn(async move {
            let mut failures = 0;
            while !output.is_closed() {
                let connection = async {
                    let token = tokens.get(None).await?;
                    connect(&address, &token).await
                };
                if let Ok(Ok(mut channel)) = timeout(CONNECT_WAIT, connection).await {
                    failures = 0;
                    if output.send(Notification::Connected).await.is_err() {
                        return;
                    }
                    let _ = serve(&mut channel, &device_id, &output).await;
                    if output.send(Notification::Disconnected).await.is_err() {
                        return;
                    }
                }
                sleep(wait(failures)).await;
                failures += 1;
            }
        });
        Listener { notifications, job }
    }
}

/// Slower each time up to 5 minutes, and at random so that they do not all come back at once.
fn wait(failures: u32) -> Duration {
    let cap = 2_000_u64.saturating_mul(1 << failures.min(8)).min(300_000);
    let randomness = u64::from(uuid::Uuid::new_v4().as_fields().0);
    Duration::from_millis(cap / 2 + randomness % (cap / 2))
}

/// The token goes in the header, not in the address, so that it stays out of every log.
pub(crate) async fn connect(address: &str, token: &str) -> Result<Channel> {
    // WebSocket needs HTTP/1.1. The SDK's client always offers HTTP/2 when encrypting the
    // connection, and `http1_only` is not enough: it must be given a TLS that does not offer it.
    // Otherwise it is the same.
    let base = bitwarden_api_base::new_http_client_builder();
    let encrypted =
        rustls::crypto::CryptoProvider::get_default().context("TLS encryption is missing")?;
    let mut tls = rustls::ClientConfig::builder_with_provider(encrypted.clone())
        .with_safe_default_protocol_versions()?
        .with_platform_verifier()?
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let http = base
        .tls_backend_preconfigured(tls)
        .http1_only()
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let key = generate_key();
    let r = http
        .get(address)
        .header(http::header::AUTHORIZATION, header(token)?)
        .header(http::header::CONNECTION, "Upgrade")
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .header(http::header::SEC_WEBSOCKET_KEY, &key)
        .send()
        .await?;
    ensure!(
        r.status() == http::StatusCode::SWITCHING_PROTOCOLS,
        "the server does not offer notifications ({})",
        r.status()
    );
    let expected = derive_accept_key(key.as_bytes());
    ensure!(
        r.headers()
            .get(http::header::SEC_WEBSOCKET_ACCEPT)
            .is_some_and(|v| v.as_bytes() == expected.as_bytes()),
        "invalid notifications response"
    );
    let settings = WebSocketConfig::default()
        .max_message_size(Some(MAX_SIZE))
        .max_frame_size(Some(MAX_SIZE));
    let mut channel =
        WebSocketStream::from_raw_socket(r.upgrade().await?, Role::Client, Some(settings)).await;
    let greeting = format!("{{\"protocol\":\"messagepack\",\"version\":1}}{SEPARATOR}");
    channel.send(Message::text(greeting)).await?;
    loop {
        let r = channel.next().await.context("no reply to the greeting")??;
        if matches!(r, Message::Ping(_) | Message::Pong(_)) {
            continue;
        }
        let data = r.into_data();
        let text = std::str::from_utf8(&data)?.trim_end_matches(SEPARATOR);
        let r: serde_json::Value = serde_json::from_str(text)?;
        ensure!(
            r.get("error").is_none(),
            "the server rejects the notifications"
        );
        return Ok(channel);
    }
}

async fn serve(channel: &mut Channel, me: &str, output: &mpsc::Sender<Notification>) -> Result<()> {
    let mut heartbeat = tokio::time::interval(HEARTBEAT);
    let mut last_one = Instant::now();
    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                ensure!(last_one.elapsed() < SILENCE, "the server does not answer");
                // SignalR message 6: still here.
                channel.send(Message::binary(vec![2_u8, 0x91, 6])).await?;
            }
            r = channel.next() => {
                let r = r.context("connection closed")??;
                last_one = Instant::now();
                match r {
                    Message::Binary(b) => {
                        for m in messages(&b)? {
                            if let Some(a) = read(&m, me)? {
                                output.send(a).await?;
                            }
                        }
                    }
                    Message::Close(_) => bail!("connection closed"),
                    _ => {}
                }
            }
        }
    }
}

/// Splits the messages: each one is preceded by its length, in groups of 7 bits.
fn messages(mut b: &[u8]) -> Result<Vec<Value>> {
    let mut all = Vec::new();
    while !b.is_empty() {
        let (mut length, mut i) = (0_usize, 0);
        loop {
            let x = *b.get(i).context("truncated notification")?;
            ensure!(i < 5, "invalid notification");
            length |= usize::from(x & 0x7f) << (7 * i);
            i += 1;
            if x & 0x80 == 0 {
                break;
            }
        }
        let end = i.checked_add(length).context("invalid notification")?;
        let body = b.get(i..end).context("truncated notification")?;
        all.push(rmpv::decode::read_value_with_max_depth(
            &mut Cursor::new(body),
            32,
        )?);
        b = &b[end..];
    }
    Ok(all)
}

fn read(m: &Value, me: &str) -> Result<Option<Notification>> {
    let parts = m.as_array().context("invalid notification")?;
    match parts.first().and_then(Value::as_u64) {
        Some(1) => {}
        Some(7) => bail!("the server closes the connection"),
        _ => return Ok(None),
    }
    if parts.get(3).and_then(Value::as_str) != Some("ReceiveMessage") {
        return Ok(None);
    }
    let Some(data) = parts
        .get(4)
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    else {
        return Ok(None);
    };
    let field = |name: &str| {
        data.as_map()?
            .iter()
            .find(|(k, _)| k.as_str().is_some_and(|k| k.eq_ignore_ascii_case(name)))
            .map(|(_, v)| v)
    };
    let item_type = field("Type").and_then(Value::as_u64);
    let mine = field("ContextId").and_then(Value::as_str) == Some(me);
    Ok(match item_type {
        // A log out is always obeyed, also if this device caused it.
        Some(11) => Some(Notification::LogOut),
        _ if mine => None,
        Some(15) => Some(Notification::LoginRequested),
        Some(0..=10 | 12..=14 | 17..=19) => Some(Notification::Changes),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(item_type: u64, who: Option<&str>) -> Vec<u8> {
        let v = Value::Array(vec![
            1.into(),
            Value::Map(vec![]),
            Value::Nil,
            "ReceiveMessage".into(),
            Value::Array(vec![Value::Map(vec![
                ("ContextId".into(), who.map_or(Value::Nil, Into::into)),
                ("Type".into(), item_type.into()),
                (
                    "Payload".into(),
                    Value::Map(vec![("Id".into(), "x".repeat(200).into())]),
                ),
            ])]),
        ]);
        let mut body = Vec::new();
        rmpv::encode::write_value(&mut body, &v).unwrap();
        assert!(body.len() > 127 && body.len() < 1 << 14);
        let mut b = vec![(body.len() & 0x7f) as u8 | 0x80, (body.len() >> 7) as u8];
        b.extend(body);
        b
    }

    #[test]
    fn parses_several_messages_together() {
        let mut b = notice(0, Some("other"));
        b.extend([2, 0x91, 6]);
        b.extend(notice(5, Some("me")));
        b.extend(notice(11, Some("me")));
        b.extend(notice(15, None));
        b.extend(notice(99, None));
        let read_ones: Vec<_> = messages(&b)
            .unwrap()
            .iter()
            .map(|m| read(m, "me").unwrap())
            .collect();
        assert_eq!(
            read_ones,
            [
                Some(Notification::Changes),
                None,
                None,
                Some(Notification::LogOut),
                Some(Notification::LoginRequested),
                None
            ]
        );
    }

    #[test]
    fn broken_notifications_are_an_error() {
        let good = notice(0, None);
        assert!(messages(&good[..good.len() - 1]).is_err());
        assert!(messages(&[0xff; 9]).is_err());
        assert!(messages(&[0x80]).is_err());
        let deep: Vec<u8> = [100].into_iter().chain([0x91; 99]).chain([1]).collect();
        assert!(messages(&deep).is_err());
    }

    #[test]
    fn the_wait_grows_up_to_a_limit() {
        for (failures, cap) in [(0, 2_000), (3, 16_000), (50, 300_000)] {
            let e = wait(failures).as_millis();
            assert!(e >= cap / 2 && e < cap, "{e}");
        }
    }
}
