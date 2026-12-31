//! The official browser extension, which is unlocked with Windows Hello through the desktop app.
//! The conversation is encrypted by the SDK: here it is only carried and answered.
//!
//! An account's key does not leave unless the person says yes to the system's question.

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
    Hello, Session,
    pipe::{Pipe, connect, read, write},
};

/// What the core needs from the UI.
#[async_trait::async_trait]
pub trait Desktop: Send + Sync + 'static {
    /// The account, if it is in this program, and what the person will be told.
    async fn account(&self, user: UserId) -> Option<(Arc<Session>, String)>;
    fn hello(&self) -> Arc<dyn Hello>;
    /// A question without an account: the extension wants to know whether the person is who they
    /// say.
    fn question(&self) -> String;
    /// A `bitwarden://` link opened by the system.
    fn link(&self, link: String);
}

/// System questions do not pile up, whichever browser they come from.
static ASKING: Mutex<()> = Mutex::const_new(());

struct Browser {
    output: mpsc::Sender<Value>,
    incoming: broadcast::Sender<IncomingMessage>,
}

struct Reader(Mutex<broadcast::Receiver<IncomingMessage>>);

impl CommunicationBackend for Browser {
    type SendError = Infallible;
    type Receiver = Reader;

    async fn send(&self, m: OutgoingMessage) -> Result<(), Infallible> {
        let envelope = json!({
            "type": "forwarded-bitwarden-ipc-message",
            "message": { "destination": m.destination, "payload": m.payload, "topic": m.topic },
            "originalSource": Source::DesktopRenderer,
        });
        // It only fails if the browser is gone.
        let _ = self.output.send(envelope).await;
        Ok(())
    }

    async fn subscribe(&self) -> Reader {
        Reader(Mutex::new(self.incoming.subscribe()))
    }
}

impl CommunicationBackendReceiver for Reader {
    type ReceiveError = Infallible;

    async fn receive(&self) -> Result<IncomingMessage, Infallible> {
        loop {
            match self.0.lock().await.recv().await {
                Ok(m) => return Ok(m),
                // The extension asks again for lost messages.
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => std::future::pending().await,
            }
        }
    }
}

// These requests are in the SDK, but only for WebAssembly. Same names and fields.

#[derive(Serialize, Deserialize)]
struct StatusRequest {
    user_id: UserId,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
enum State {
    Available,
    UnlockNeeded,
    HardwareUnavailable,
    NotEnabled,
}

impl RpcRequest for StatusRequest {
    type Response = State;
    const NAME: &str = "GetBiometricsStatus";
}

#[derive(Serialize, Deserialize)]
struct UserKeyRequest {
    user_id: UserId,
}

#[derive(Serialize, Deserialize)]
struct UserKeyReply {
    user_key: Option<SymmetricCryptoKey>,
}

impl RpcRequest for UserKeyRequest {
    type Response = UserKeyReply;
    const NAME: &str = "UnlockBiometrics";
}

#[derive(Serialize, Deserialize)]
struct ConfirmRequest;

impl RpcRequest for ConfirmRequest {
    type Response = bool;
    const NAME: &str = "AuthenticateBiometrics";
}

struct States(Arc<dyn Desktop>);
struct UserKeys(Arc<dyn Desktop>);
struct Confirmations(Arc<dyn Desktop>);

impl RpcHandler for States {
    type Request = StatusRequest;

    async fn handle(&self, p: StatusRequest, _: RpcRequestInfo) -> State {
        let Some((s, _)) = self.0.account(p.user_id).await else {
            return State::NotEnabled;
        };
        let unlock_method = s.unlock_methods().await.hello;
        let hello = self.0.hello();
        let any = tokio::task::spawn_blocking(move || hello.available()).await;
        match unlock_method {
            None => State::NotEnabled,
            Some(_) if !any.unwrap_or(false) => State::HardwareUnavailable,
            Some(f) if f.ready => State::Available,
            Some(_) => State::UnlockNeeded,
        }
    }
}

impl RpcHandler for UserKeys {
    type Request = UserKeyRequest;

    async fn handle(&self, p: UserKeyRequest, _: RpcRequestInfo) -> UserKeyReply {
        let key = async {
            let _one = ASKING.try_lock().ok()?;
            let (s, text) = self.0.account(p.user_id).await?;
            let key = s.key_with_hello(self.0.hello(), text).await.ok()?;
            SymmetricCryptoKey::try_from(key.to_string()).ok()
        };
        UserKeyReply {
            user_key: key.await,
        }
    }
}

impl RpcHandler for Confirmations {
    type Request = ConfirmRequest;

    async fn handle(&self, _: ConfirmRequest, _: RpcRequestInfo) -> bool {
        let Ok(_one) = ASKING.try_lock() else {
            return false;
        };
        let (hello, text) = (self.0.hello(), self.0.question());
        let yes = tokio::task::spawn_blocking(move || hello.confirm(&text)).await;
        yes.unwrap_or(false)
    }
}

/// Serves the browsers until the task is cancelled.
pub async fn serve_browsers(channel: &str, app: Arc<dyn Desktop>) -> std::io::Result<()> {
    let mut pipe = Pipe::open(channel)?;
    // Cancelling this task also cancels the conversations.
    let mut all = tokio::task::JoinSet::new();
    loop {
        let one = pipe.accept().await?;
        while all.try_join_next().is_some() {}
        all.spawn(converse(one, app.clone()));
    }
}

async fn converse(
    channel: impl AsyncRead + AsyncWrite + Send + 'static,
    app: Arc<dyn Desktop>,
) -> anyhow::Result<()> {
    let (mut reader, mut writer) = tokio::io::split(channel);
    let (output, mut outgoing) = mpsc::channel::<Value>(64);
    let (incoming, _) = broadcast::channel(256);
    let client = IpcClientImpl::new(
        NoiseCryptoProvider::new(),
        Browser {
            output: output.clone(),
            incoming: incoming.clone(),
        },
        InMemorySessionRepository::new(HashMap::new()),
    );
    client
        .register_rpc_handler(DiscoverHandler::new(DiscoverResponse {
            version: env!("CARGO_PKG_VERSION").into(),
        }))
        .await;
    client.register_rpc_handler(States(app.clone())).await;
    client.register_rpc_handler(UserKeys(app.clone())).await;
    let confirmations = Confirmations(app.clone());
    client.register_rpc_handler(confirmations).await;
    let stop = CancellationToken::new();
    let _on_exit = stop.clone().drop_guard();
    client.start(Some(stop)).await?;
    output.send(json!({ "command": "connected" })).await?;

    let read_all = async {
        while let Some(m) = read(&mut reader).await? {
            let mut m: Value = serde_json::from_slice(&m)?;
            if let Some(link) = m["link"].as_str() {
                app.link(link.to_owned());
                output.send(json!({ "link": true })).await?;
                continue;
            }
            if m["type"] != "bitwarden-ipc-message" {
                continue;
            }
            let mut m = m["message"].take();
            // It only fails if nobody listens, and the SDK client listens from `start`.
            let _ = incoming.send(IncomingMessage {
                payload: serde_json::from_value(m["payload"].take())?,
                destination: serde_json::from_value(m["destination"].take())?,
                // Each conversation has its client: any number will do.
                source: Source::BrowserBackground { id: HostId::Id(1) },
                topic: serde_json::from_value(m["topic"].take())?,
            });
        }
        anyhow::Ok(())
    };
    let write_all_values = async {
        while let Some(m) = outgoing.recv().await {
            write(&mut writer, &serde_json::to_vec(&m)?).await?;
        }
        anyhow::Ok(())
    };
    tokio::select! {
        r = read_all => r,
        r = write_all_values => r,
    }
}

/// Passes a `bitwarden://` link to the copy of the program that is already open.
pub async fn send_link_to_app(channel: &str, link: &str) -> std::io::Result<()> {
    let mut channel = connect(channel).await?;
    let m = json!({ "link": link }).to_string();
    write(&mut channel, m.as_bytes()).await?;
    // Closing before it is read would lose it. Before answering, it greets us like a browser.
    while let Some(m) = read(&mut channel).await? {
        if serde_json::from_slice::<Value>(&m)?["link"] == true {
            return Ok(());
        }
    }
    Err(std::io::ErrorKind::UnexpectedEof.into())
}

#[cfg(test)]
pub(crate) use tests::{TestDesk as TestDeskForUi, check};

#[cfg(test)]
mod tests {
    use std::sync::{Mutex as LockFile, atomic::Ordering::SeqCst};

    use bitwarden_ipc::Endpoint;

    use super::*;
    use crate::TestHello;

    /// What the extension sends, over the same channel and with the SDK's encryption.
    struct Extension(mpsc::Sender<Value>, broadcast::Sender<IncomingMessage>);

    impl CommunicationBackend for Extension {
        type SendError = Infallible;
        type Receiver = Reader;

        async fn send(&self, m: OutgoingMessage) -> Result<(), Infallible> {
            let m = json!({ "type": "bitwarden-ipc-message", "message": {
                "destination": m.destination, "payload": m.payload, "topic": m.topic } });
            let _ = self.0.send(m).await;
            Ok(())
        }

        async fn subscribe(&self) -> Reader {
            Reader(Mutex::new(self.1.subscribe()))
        }
    }

    pub async fn extension(channel: &str) -> impl IpcClient + use<> {
        let (mut reader, mut writer) = tokio::io::split(connect(channel).await.unwrap());
        let (output, mut outgoing) = mpsc::channel::<Value>(64);
        let (incoming, _) = broadcast::channel(256);
        let client = IpcClientImpl::new(
            NoiseCryptoProvider::new(),
            Extension(output, incoming.clone()),
            InMemorySessionRepository::new(HashMap::new()),
        );
        client.start(None).await.unwrap();
        tokio::spawn(async move {
            while let Some(m) = outgoing.recv().await {
                write(&mut writer, m.to_string().as_bytes()).await.unwrap();
            }
        });
        let hi = read(&mut reader).await.unwrap().unwrap();
        assert_eq!(hi, br#"{"command":"connected"}"#);
        tokio::spawn(async move {
            while let Ok(Some(m)) = read(&mut reader).await {
                let mut m: Value = serde_json::from_slice(&m).unwrap();
                assert_eq!(m["type"], "forwarded-bitwarden-ipc-message");
                let mut its_own = |field: &str| m["message"][field].take();
                let _ = incoming.send(IncomingMessage {
                    payload: serde_json::from_value(its_own("payload")).unwrap(),
                    destination: serde_json::from_value(its_own("destination")).unwrap(),
                    source: Source::DesktopRenderer,
                    topic: serde_json::from_value(its_own("topic")).unwrap(),
                });
            }
        });
        client
    }

    pub struct TestDesk {
        pub session: Option<Arc<Session>>,
        pub hello: Arc<TestHello>,
        pub links: LockFile<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Desktop for TestDesk {
        async fn account(&self, u: UserId) -> Option<(Arc<Session>, String)> {
            let s = self.session.clone().filter(|s| s.user() == u)?;
            Some((s, "test".into()))
        }
        fn hello(&self) -> Arc<dyn Hello> {
            self.hello.clone()
        }
        fn question(&self) -> String {
            "test".into()
        }
        fn link(&self, link: String) {
            self.links.lock().unwrap().push(link);
        }
    }

    pub async fn ask<P>(c: &impl IpcClient, p: P) -> P::Response
    where
        P: RpcRequest<Response: Send> + Send,
    {
        let stop = CancellationToken::new();
        c.request(p, Endpoint::DesktopRenderer, Some(stop))
            .await
            .unwrap()
    }

    /// Everything the test with an account needs, which lives with those that use the server.
    pub async fn check(desk: Arc<TestDesk>, channel: &str, close: impl AsyncFn(&Session)) {
        let s = desk.session.clone().unwrap();
        let user_id = s.user();
        let c = extension(channel).await;
        let state = async || ask(&c, StatusRequest { user_id }).await;
        let key = async || ask(&c, UserKeyRequest { user_id }).await.user_key;
        let says = |yes| desk.hello.yes.store(yes, SeqCst);

        // Without Windows Hello set up nothing is asked and nothing gets out.
        says(true);
        assert_eq!(state().await, State::NotEnabled);
        assert!(key().await.is_none());
        assert_eq!(desk.hello.times.load(SeqCst), 0);

        s.set_hello(desk.hello.clone(), "x".into(), false)
            .await
            .unwrap();
        close(&s).await;
        assert_eq!(state().await, State::Available);
        says(false);
        assert!(key().await.is_none());
        says(true);
        let theirs = key().await.unwrap();
        // Giving it to the extension does not unlock the account here.
        assert!(s.locked());
        s.unlock_with_hello(desk.hello.clone(), "x".into())
            .await
            .unwrap();
        let good = s
            .key_with_hello(desk.hello.clone(), "x".into())
            .await
            .unwrap();
        assert!(theirs == SymmetricCryptoKey::try_from(good.to_string()).unwrap());

        // Another account, which is not here.
        let user_id = UserId::new(uuid::Uuid::new_v4());
        let times = desk.hello.times.load(SeqCst);
        assert_eq!(ask(&c, StatusRequest { user_id }).await, State::NotEnabled);
        assert!(ask(&c, UserKeyRequest { user_id }).await.user_key.is_none());
        assert_eq!(desk.hello.times.load(SeqCst), times);
    }

    #[test]
    fn questions_links_and_odd_messages() {
        crate::runtime().unwrap().block_on(async {
            let desk = Arc::new(TestDesk {
                session: None,
                hello: Arc::default(),
                links: LockFile::default(),
            });
            let channel = format!(r"\\.\pipe\core-test-{}", uuid::Uuid::new_v4());
            let (theirs, app) = (channel.clone(), desk.clone());
            let server = tokio::spawn(async move { serve_browsers(&theirs, app).await.unwrap() });
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            // Nobody else can take the name.
            assert!(Pipe::open(&channel).is_err());

            let c = extension(&channel).await;
            assert!(!ask(&c, ConfirmRequest).await);
            desk.hello.yes.store(true, SeqCst);
            assert!(ask(&c, ConfirmRequest).await);
            assert_eq!(desk.hello.times.load(SeqCst), 2);

            send_link_to_app(&channel, "bitwarden://test")
                .await
                .unwrap();
            assert_eq!(*desk.links.lock().unwrap(), ["bitwarden://test"]);

            // A broken or huge message cuts that conversation and no other.
            for bad in [&b"\x03\0\0\0{{{"[..], b"\xff\xff\xff\xff"] {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut other = connect(&channel).await.unwrap();
                other.write_all(bad).await.unwrap();
                let mut everything = Vec::new();
                let _ = other.read_to_end(&mut everything).await;
            }
            assert!(ask(&c, ConfirmRequest).await);

            // Cancelling the task takes them all away.
            server.abort();
            let _ = server.await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            assert!(connect(&channel).await.is_err());
        });
    }
}
