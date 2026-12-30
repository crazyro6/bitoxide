//! Conexion con la extension oficial del navegador, en el papel de la app de escritorio.
//!
//! El navegador arranca este programa y habla con el por la entrada y la salida estandar. El
//! cifrado del canal es el del SDK: aqui solo se transportan y se contestan los mensajes.
//!
//! PROTOTIPO: entrega la clave sin preguntar. La app debera pedir Windows Hello antes. Por eso
//! solo acepta una cuenta inventada del servidor local.

use std::{collections::HashMap, convert::Infallible, sync::Arc};

use anyhow::{Context, Result, ensure};
use bitwarden_core::UserId;
use bitwarden_crypto::SymmetricCryptoKey;
use bitwarden_ipc::{
    CommunicationBackend, CommunicationBackendReceiver, HostId, InMemorySessionRepository,
    IncomingMessage, IpcClient, IpcClientExt, IpcClientImpl, NoiseCryptoProvider, OutgoingMessage,
    RpcHandler, RpcRequest, RpcRequestInfo, Source,
    discover::{DiscoverHandler, DiscoverResponse},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, broadcast, mpsc},
};

use crate::sesion::{Servidor, Sesion};

/// El navegador no envia mensajes mayores; un tamano superior indica una entrada corrupta.
const MAXIMO: usize = 64 * 1024 * 1024;

/// Cuenta inventada con la que se prueba.
#[derive(Serialize, Deserialize)]
pub struct Cuenta {
    pub correo: String,
    pub clave: String,
}

/// Transporte: mensajes JSON precedidos de su longitud.
struct Navegador {
    salida: mpsc::Sender<Value>,
    entrada: broadcast::Sender<IncomingMessage>,
}

struct Lector(Mutex<broadcast::Receiver<IncomingMessage>>);

impl CommunicationBackend for Navegador {
    type SendError = Infallible;
    type Receiver = Lector;

    async fn send(&self, m: OutgoingMessage) -> Result<(), Infallible> {
        let sobre = json!({
            "type": "forwarded-bitwarden-ipc-message",
            "message": { "destination": m.destination, "payload": m.payload, "topic": m.topic },
            "originalSource": Source::DesktopRenderer,
        });
        // Si la salida se ha cerrado, el navegador se ha ido y el programa esta terminando.
        let _ = self.salida.send(sobre).await;
        Ok(())
    }

    async fn subscribe(&self) -> Lector {
        Lector(Mutex::new(self.entrada.subscribe()))
    }
}

impl CommunicationBackendReceiver for Lector {
    type ReceiveError = Infallible;

    async fn receive(&self) -> Result<IncomingMessage, Infallible> {
        loop {
            match self.0.lock().await.recv().await {
                Ok(m) => return Ok(m),
                Err(broadcast::error::RecvError::Lagged(n)) => eprintln!("se pierden {n} mensajes"),
                Err(broadcast::error::RecvError::Closed) => std::future::pending().await,
            }
        }
    }
}

// Estas peticiones existen en el SDK, pero solo para WebAssembly. Mismos nombres y campos.

#[derive(Serialize, Deserialize)]
struct PedirEstado {
    user_id: UserId,
}

#[derive(Serialize, Deserialize)]
enum Estado {
    Available,
    UnlockNeeded,
    HardwareUnavailable,
    NotEnabled,
}

impl RpcRequest for PedirEstado {
    type Response = Estado;
    const NAME: &str = "GetBiometricsStatus";
}

#[derive(Serialize, Deserialize)]
struct PedirDesbloqueo {
    user_id: UserId,
}

#[derive(Serialize, Deserialize)]
struct Desbloqueo {
    user_key: Option<SymmetricCryptoKey>,
}

impl RpcRequest for PedirDesbloqueo {
    type Response = Desbloqueo;
    const NAME: &str = "UnlockBiometrics";
}

struct Biometria {
    usuario: UserId,
    clave: SymmetricCryptoKey,
}

struct Estados(Arc<Biometria>);
struct Desbloqueos(Arc<Biometria>);

impl RpcHandler for Estados {
    type Request = PedirEstado;

    async fn handle(&self, p: PedirEstado, _: RpcRequestInfo) -> Estado {
        let nuestra = p.user_id == self.0.usuario;
        eprintln!("la extension pregunta por la biometria; cuenta conocida: {nuestra}");
        if nuestra {
            Estado::Available
        } else {
            Estado::NotEnabled
        }
    }
}

impl RpcHandler for Desbloqueos {
    type Request = PedirDesbloqueo;

    async fn handle(&self, p: PedirDesbloqueo, _: RpcRequestInfo) -> Desbloqueo {
        let nuestra = p.user_id == self.0.usuario;
        eprintln!("la extension pide desbloquear; se entrega la clave: {nuestra}");
        Desbloqueo {
            user_key: nuestra.then(|| self.0.clave.clone()),
        }
    }
}

pub async fn atender(servidor: &Servidor, cuenta: &Cuenta) -> Result<()> {
    let sesion = Sesion::entrar(
        servidor,
        &uuid::Uuid::new_v4().to_string(),
        &cuenta.correo,
        &cuenta.clave,
        &mut |c| anyhow::bail!("codigo inesperado: {c:?}"),
    )
    .await?;
    let clave = sesion.pm.0.crypto().get_user_encryption_key().await?;
    let datos = Arc::new(Biometria {
        usuario: sesion.usuario,
        clave: SymmetricCryptoKey::try_from(clave)?,
    });

    let (salida, mut pendientes) = mpsc::channel::<Value>(64);
    let (entrada, _) = broadcast::channel(256);
    let cliente = IpcClientImpl::new(
        NoiseCryptoProvider::new(),
        Navegador {
            salida: salida.clone(),
            entrada: entrada.clone(),
        },
        InMemorySessionRepository::new(HashMap::new()),
    );
    cliente
        .register_rpc_handler(DiscoverHandler::new(DiscoverResponse {
            version: env!("CARGO_PKG_VERSION").into(),
        }))
        .await;
    cliente.register_rpc_handler(Estados(datos.clone())).await;
    cliente.register_rpc_handler(Desbloqueos(datos)).await;
    cliente.start(None).await?;

    let escritor = tokio::spawn(async move {
        let mut fuera = tokio::io::stdout();
        while let Some(m) = pendientes.recv().await {
            let cuerpo = serde_json::to_vec(&m)?;
            fuera
                .write_all(&u32::try_from(cuerpo.len())?.to_ne_bytes())
                .await?;
            fuera.write_all(&cuerpo).await?;
            fuera.flush().await?;
        }
        anyhow::Ok(())
    });
    salida.send(json!({ "command": "connected" })).await?;
    eprintln!("conectado con el navegador");

    let mut dentro = tokio::io::stdin();
    let mut tamano = [0_u8; 4];
    while dentro.read_exact(&mut tamano).await.is_ok() {
        let n = u32::from_ne_bytes(tamano) as usize;
        ensure!(n <= MAXIMO, "mensaje demasiado grande");
        let mut cuerpo = vec![0; n];
        dentro
            .read_exact(&mut cuerpo)
            .await
            .context("mensaje cortado")?;
        let m: Value = serde_json::from_slice(&cuerpo).context("mensaje no valido")?;
        if m["type"] != "bitwarden-ipc-message" {
            eprintln!("se ignora un mensaje de otro tipo");
            continue;
        }
        let m = &m["message"];
        // Falla solo si nadie escucha, y el cliente del SDK esta suscrito desde `start`.
        let _ = entrada.send(IncomingMessage {
            payload: serde_json::from_value(m["payload"].clone())?,
            destination: serde_json::from_value(m["destination"].clone())?,
            source: Source::BrowserBackground { id: HostId::Id(1) },
            topic: serde_json::from_value(m["topic"].clone())?,
        });
    }
    eprintln!("el navegador ha cerrado la conexion");
    escritor.abort();
    Ok(())
}
