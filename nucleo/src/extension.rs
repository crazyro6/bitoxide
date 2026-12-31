//! La extension oficial del navegador, que se desbloquea con Windows Hello a traves de la app de
//! escritorio. El cifrado de la conversacion es el del SDK: aqui solo se transporta y se contesta.
//!
//! La clave de una cuenta no sale sin que la persona diga que si en la pregunta de Windows.

use std::{collections::HashMap, convert::Infallible, sync::Arc};

use bitwarden_core::UserId;
use bitwarden_crypto::SymmetricCryptoKey;
use bitwarden_ipc::{
    CommunicationBackend, CommunicationBackendReceiver, HostId, InMemorySessionRepository,
    IncomingMessage, IpcClient, IpcClientExt, IpcClientImpl, NoiseCryptoProvider, OutgoingMessage,
    RpcHandler, RpcRequest, RpcRequestInfo, Source,
    discover::{DiscoverHandler, DiscoverResponse},
};
use bitwarden_threading::cancellation_token::CancellationToken;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Mutex, broadcast, mpsc},
};

use crate::{
    Hello, Sesion,
    tuberia::{Tuberia, conectar, escribir, leer},
};

/// Lo que se le pide a la interfaz.
#[async_trait::async_trait]
pub trait Escritorio: Send + Sync + 'static {
    /// La cuenta, si esta en este programa, y lo que se le dira a la persona.
    async fn cuenta(&self, usuario: UserId) -> Option<(Arc<Sesion>, String)>;
    fn hello(&self) -> Arc<dyn Hello>;
    /// Una pregunta sin cuenta: la extension quiere saber si quien esta delante es quien dice.
    fn texto(&self) -> String;
    /// Un enlace `bitwarden://` que ha abierto Windows.
    fn enlace(&self, enlace: String);
}

/// No se amontonan preguntas de Windows, vengan del navegador que vengan.
static PREGUNTANDO: Mutex<()> = Mutex::const_new(());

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
        // Falla solo si el navegador se ha ido.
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
                // Los perdidos los vuelve a pedir la extension.
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => std::future::pending().await,
            }
        }
    }
}

// Estas peticiones estan en el SDK, pero solo para WebAssembly. Mismos nombres y campos.

#[derive(Serialize, Deserialize)]
struct PedirEstado {
    user_id: UserId,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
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
struct PedirLlave {
    user_id: UserId,
}

#[derive(Serialize, Deserialize)]
struct Llave {
    user_key: Option<SymmetricCryptoKey>,
}

impl RpcRequest for PedirLlave {
    type Response = Llave;
    const NAME: &str = "UnlockBiometrics";
}

#[derive(Serialize, Deserialize)]
struct PedirConfirmar;

impl RpcRequest for PedirConfirmar {
    type Response = bool;
    const NAME: &str = "AuthenticateBiometrics";
}

struct Estados(Arc<dyn Escritorio>);
struct Llaves(Arc<dyn Escritorio>);
struct Confirmaciones(Arc<dyn Escritorio>);

impl RpcHandler for Estados {
    type Request = PedirEstado;

    async fn handle(&self, p: PedirEstado, _: RpcRequestInfo) -> Estado {
        let Some((s, _)) = self.0.cuenta(p.user_id).await else {
            return Estado::NotEnabled;
        };
        let forma = s.formas().await.hello;
        let hello = self.0.hello();
        let hay = tokio::task::spawn_blocking(move || hello.disponible()).await;
        match forma {
            None => Estado::NotEnabled,
            Some(_) if !hay.unwrap_or(false) => Estado::HardwareUnavailable,
            Some(f) if f.lista => Estado::Available,
            Some(_) => Estado::UnlockNeeded,
        }
    }
}

impl RpcHandler for Llaves {
    type Request = PedirLlave;

    async fn handle(&self, p: PedirLlave, _: RpcRequestInfo) -> Llave {
        let llave = async {
            let _una = PREGUNTANDO.try_lock().ok()?;
            let (s, texto) = self.0.cuenta(p.user_id).await?;
            let llave = s.llave_con_hello(self.0.hello(), texto).await.ok()?;
            SymmetricCryptoKey::try_from(llave.to_string()).ok()
        };
        Llave {
            user_key: llave.await,
        }
    }
}

impl RpcHandler for Confirmaciones {
    type Request = PedirConfirmar;

    async fn handle(&self, _: PedirConfirmar, _: RpcRequestInfo) -> bool {
        let Ok(_una) = PREGUNTANDO.try_lock() else {
            return false;
        };
        let (hello, texto) = (self.0.hello(), self.0.texto());
        let si = tokio::task::spawn_blocking(move || hello.confirmar(&texto)).await;
        si.unwrap_or(false)
    }
}

/// Atiende a los navegadores hasta que se cancele la tarea.
pub async fn atender_navegadores(canal: &str, app: Arc<dyn Escritorio>) -> std::io::Result<()> {
    let mut tuberia = Tuberia::abrir(canal)?;
    // Al cancelar esta tarea se cancelan tambien las conversaciones.
    let mut todas = tokio::task::JoinSet::new();
    loop {
        let una = tuberia.aceptar().await?;
        while todas.try_join_next().is_some() {}
        todas.spawn(conversar(una, app.clone()));
    }
}

async fn conversar(
    canal: impl AsyncRead + AsyncWrite + Send + 'static,
    app: Arc<dyn Escritorio>,
) -> anyhow::Result<()> {
    let (mut dentro, mut fuera) = tokio::io::split(canal);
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
    cliente.register_rpc_handler(Estados(app.clone())).await;
    cliente.register_rpc_handler(Llaves(app.clone())).await;
    let confirmaciones = Confirmaciones(app.clone());
    cliente.register_rpc_handler(confirmaciones).await;
    let fin = CancellationToken::new();
    let _al_salir = fin.clone().drop_guard();
    cliente.start(Some(fin)).await?;
    salida.send(json!({ "command": "connected" })).await?;

    let leer_todo = async {
        while let Some(m) = leer(&mut dentro).await? {
            let mut m: Value = serde_json::from_slice(&m)?;
            if let Some(enlace) = m["enlace"].as_str() {
                app.enlace(enlace.to_owned());
                salida.send(json!({ "enlace": true })).await?;
                continue;
            }
            if m["type"] != "bitwarden-ipc-message" {
                continue;
            }
            let mut m = m["message"].take();
            // Falla solo si nadie escucha, y el cliente del SDK escucha desde `start`.
            let _ = entrada.send(IncomingMessage {
                payload: serde_json::from_value(m["payload"].take())?,
                destination: serde_json::from_value(m["destination"].take())?,
                // Cada conversacion tiene su cliente: basta con un numero cualquiera.
                source: Source::BrowserBackground { id: HostId::Id(1) },
                topic: serde_json::from_value(m["topic"].take())?,
            });
        }
        anyhow::Ok(())
    };
    let escribir_todo = async {
        while let Some(m) = pendientes.recv().await {
            escribir(&mut fuera, &serde_json::to_vec(&m)?).await?;
        }
        anyhow::Ok(())
    };
    tokio::select! {
        r = leer_todo => r,
        r = escribir_todo => r,
    }
}

/// Le pasa un enlace `bitwarden://` a la copia del programa que ya esta abierta.
pub async fn mandar_enlace(canal: &str, enlace: &str) -> std::io::Result<()> {
    let mut canal = conectar(canal).await?;
    let m = json!({ "enlace": enlace }).to_string();
    escribir(&mut canal, m.as_bytes()).await?;
    // Cerrar antes de que lo lea lo perderia. Antes de contestar, saluda como a un navegador.
    while let Some(m) = leer(&mut canal).await? {
        if serde_json::from_slice::<Value>(&m)?["enlace"] == true {
            return Ok(());
        }
    }
    Err(std::io::ErrorKind::UnexpectedEof.into())
}

#[cfg(test)]
pub(crate) use pruebas::{Mesa as MesaDePrueba, comprobar};

#[cfg(test)]
mod pruebas {
    use std::sync::{Mutex as Cerrojo, atomic::Ordering::SeqCst};

    use bitwarden_ipc::Endpoint;

    use super::*;
    use crate::HelloDePrueba;

    /// Lo que envia la extension, por el mismo canal y con el cifrado del SDK.
    struct Extension(mpsc::Sender<Value>, broadcast::Sender<IncomingMessage>);

    impl CommunicationBackend for Extension {
        type SendError = Infallible;
        type Receiver = Lector;

        async fn send(&self, m: OutgoingMessage) -> Result<(), Infallible> {
            let m = json!({ "type": "bitwarden-ipc-message", "message": {
                "destination": m.destination, "payload": m.payload, "topic": m.topic } });
            let _ = self.0.send(m).await;
            Ok(())
        }

        async fn subscribe(&self) -> Lector {
            Lector(Mutex::new(self.1.subscribe()))
        }
    }

    pub async fn extension(canal: &str) -> impl IpcClient + use<> {
        let (mut dentro, mut fuera) = tokio::io::split(conectar(canal).await.unwrap());
        let (salida, mut pendientes) = mpsc::channel::<Value>(64);
        let (entrada, _) = broadcast::channel(256);
        let cliente = IpcClientImpl::new(
            NoiseCryptoProvider::new(),
            Extension(salida, entrada.clone()),
            InMemorySessionRepository::new(HashMap::new()),
        );
        cliente.start(None).await.unwrap();
        tokio::spawn(async move {
            while let Some(m) = pendientes.recv().await {
                escribir(&mut fuera, m.to_string().as_bytes())
                    .await
                    .unwrap();
            }
        });
        let hola = leer(&mut dentro).await.unwrap().unwrap();
        assert_eq!(hola, br#"{"command":"connected"}"#);
        tokio::spawn(async move {
            while let Ok(Some(m)) = leer(&mut dentro).await {
                let mut m: Value = serde_json::from_slice(&m).unwrap();
                assert_eq!(m["type"], "forwarded-bitwarden-ipc-message");
                let mut de_ella = |campo: &str| m["message"][campo].take();
                let _ = entrada.send(IncomingMessage {
                    payload: serde_json::from_value(de_ella("payload")).unwrap(),
                    destination: serde_json::from_value(de_ella("destination")).unwrap(),
                    source: Source::DesktopRenderer,
                    topic: serde_json::from_value(de_ella("topic")).unwrap(),
                });
            }
        });
        cliente
    }

    pub struct Mesa {
        pub sesion: Option<Arc<Sesion>>,
        pub hello: Arc<HelloDePrueba>,
        pub enlaces: Cerrojo<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Escritorio for Mesa {
        async fn cuenta(&self, u: UserId) -> Option<(Arc<Sesion>, String)> {
            let s = self.sesion.clone().filter(|s| s.usuario() == u)?;
            Some((s, "prueba".into()))
        }
        fn hello(&self) -> Arc<dyn Hello> {
            self.hello.clone()
        }
        fn texto(&self) -> String {
            "prueba".into()
        }
        fn enlace(&self, enlace: String) {
            self.enlaces.lock().unwrap().push(enlace);
        }
    }

    pub async fn pedir<P>(c: &impl IpcClient, p: P) -> P::Response
    where
        P: RpcRequest<Response: Send> + Send,
    {
        let fin = CancellationToken::new();
        c.request(p, Endpoint::DesktopRenderer, Some(fin))
            .await
            .unwrap()
    }

    /// Todo lo que necesita la prueba con una cuenta, que esta con las que usan el servidor.
    pub async fn comprobar(mesa: Arc<Mesa>, canal: &str, cerrar: impl AsyncFn(&Sesion)) {
        let s = mesa.sesion.clone().unwrap();
        let user_id = s.usuario();
        let c = extension(canal).await;
        let estado = async || pedir(&c, PedirEstado { user_id }).await;
        let llave = async || pedir(&c, PedirLlave { user_id }).await.user_key;
        let dice = |si| mesa.hello.si.store(si, SeqCst);

        // Sin Windows Hello puesto no se pregunta ni sale nada.
        dice(true);
        assert_eq!(estado().await, Estado::NotEnabled);
        assert!(llave().await.is_none());
        assert_eq!(mesa.hello.veces.load(SeqCst), 0);

        s.poner_hello(mesa.hello.clone(), "x".into(), false)
            .await
            .unwrap();
        cerrar(&s).await;
        assert_eq!(estado().await, Estado::Available);
        dice(false);
        assert!(llave().await.is_none());
        dice(true);
        let suya = llave().await.unwrap();
        // Darsela a la extension no abre la cuenta aqui.
        assert!(s.bloqueada());
        s.desbloquear_con_hello(mesa.hello.clone(), "x".into())
            .await
            .unwrap();
        let buena = s
            .llave_con_hello(mesa.hello.clone(), "x".into())
            .await
            .unwrap();
        assert!(suya == SymmetricCryptoKey::try_from(buena.to_string()).unwrap());

        // Otra cuenta, que no esta aqui.
        let user_id = UserId::new(uuid::Uuid::new_v4());
        let veces = mesa.hello.veces.load(SeqCst);
        assert_eq!(pedir(&c, PedirEstado { user_id }).await, Estado::NotEnabled);
        assert!(pedir(&c, PedirLlave { user_id }).await.user_key.is_none());
        assert_eq!(mesa.hello.veces.load(SeqCst), veces);
    }

    #[test]
    fn preguntas_enlaces_y_mensajes_raros() {
        crate::motor().unwrap().block_on(async {
            let mesa = Arc::new(Mesa {
                sesion: None,
                hello: Arc::default(),
                enlaces: Cerrojo::default(),
            });
            let canal = format!(r"\\.\pipe\nucleo-prueba-{}", uuid::Uuid::new_v4());
            let (suyo, app) = (canal.clone(), mesa.clone());
            let servidor =
                tokio::spawn(async move { atender_navegadores(&suyo, app).await.unwrap() });
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            // Nadie mas puede quedarse con el nombre.
            assert!(Tuberia::abrir(&canal).is_err());

            let c = extension(&canal).await;
            assert!(!pedir(&c, PedirConfirmar).await);
            mesa.hello.si.store(true, SeqCst);
            assert!(pedir(&c, PedirConfirmar).await);
            assert_eq!(mesa.hello.veces.load(SeqCst), 2);

            mandar_enlace(&canal, "bitwarden://prueba").await.unwrap();
            assert_eq!(*mesa.enlaces.lock().unwrap(), ["bitwarden://prueba"]);

            // Un mensaje roto o enorme corta esa conversacion y ninguna mas.
            for malo in [&b"\x03\0\0\0{{{"[..], b"\xff\xff\xff\xff"] {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut otra = conectar(&canal).await.unwrap();
                otra.write_all(malo).await.unwrap();
                let mut todo = Vec::new();
                let _ = otra.read_to_end(&mut todo).await;
            }
            assert!(pedir(&c, PedirConfirmar).await);

            // Al cancelar la tarea se van todas.
            servidor.abort();
            let _ = servidor.await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            assert!(conectar(&canal).await.is_err());
        });
    }
}
