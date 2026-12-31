//! SSH agent: other programs on this computer use the SSH keys of the unlocked accounts without
//! seeing them. It signs here, with the same component as the official app, and only if the person
//! says yes each time.
//!
//! The protocol is OpenSSH's (draft-ietf-sshm-ssh-agent). Only the essentials are served: listing
//! the keys and signing. The rest is rejected, and programs know how to carry on without it.

use std::sync::Arc;

use bitwarden_vault::{CipherView, SshKeyView};
use signature::Signer;
use ssh_key::{HashAlg, PrivateKey, PublicKey, Signature};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::{
    Session,
    pipe::{Channel, Pipe, program_on_the_other_side},
};

/// Like the official app.
const MAX: usize = 256 * 1024;

const FAILURE: u8 = 5;
const REQUEST_KEYS: u8 = 11;
const KEYS: u8 = 12;
const REQUEST_SIGNATURE: u8 = 13;
const SIGNING_KEY: u8 = 14;
const WITH_SHA256: u32 = 2;
const WITH_SHA512: u32 = 4;

/// Who wants to sign and with what.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshRequest {
    pub key: String,
    /// The program's name, if known.
    pub program: Option<String>,
    /// It signs something for git, and not a connection.
    pub is_git: bool,
}

/// What is asked of the interface.
#[async_trait::async_trait]
pub trait SshGate: Send + Sync + 'static {
    /// The unlocked accounts. If there are none, it can wait for the person to unlock one.
    async fn opened(&self) -> Vec<Arc<Session>>;
    async fn allow_it(&self, p: SshRequest) -> bool;
}

pub struct SshAgent(Pipe);

impl SshAgent {
    /// Fails if another agent already has the place: the system's or the official app's.
    pub fn open(channel: &str) -> std::io::Result<Self> {
        Pipe::open(channel).map(Self)
    }

    /// Serves until the task is cancelled.
    pub async fn serve(mut self, app: Arc<dyn SshGate>) -> std::io::Result<()> {
        // Cancelling this task also cancels the conversations.
        let mut all = tokio::task::JoinSet::new();
        loop {
            let one: Channel = self.0.accept().await?;
            while all.try_join_next().is_some() {}
            let program = program_on_the_other_side(&one);
            all.spawn(converse(one, program, app.clone()));
        }
    }
}

async fn converse(
    mut channel: impl AsyncRead + AsyncWrite + Unpin,
    program: Option<String>,
    app: Arc<dyn SshGate>,
) -> std::io::Result<()> {
    loop {
        let n = channel.read_u32().await? as usize;
        if n > MAX {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let mut request = vec![0; n];
        channel.read_exact(&mut request).await?;
        let r = reply_with(&request, &program, &*app).await;
        let r = r.unwrap_or_else(|| vec![FAILURE]);
        let mut everything = Vec::with_capacity(r.len() + 4);
        put(&mut everything, &r);
        channel.write_all(&everything).await?;
    }
}

/// `None` if it cannot or the person does not want to.
async fn reply_with(
    request: &[u8],
    program: &Option<String>,
    app: &dyn SshGate,
) -> Option<Vec<u8>> {
    let (what, mut rest) = request.split_first()?;
    match *what {
        REQUEST_KEYS => {
            let keys = keys(app).await;
            let mut r = vec![KEYS];
            r.extend(u32::try_from(keys.len()).ok()?.to_be_bytes());
            for (public_key, name, _) in keys {
                put(&mut r, &public_key);
                put(&mut r, name.as_bytes());
            }
            Some(r)
        }
        REQUEST_SIGNATURE => {
            let requested = remove(&mut rest)?;
            let data = remove(&mut rest)?;
            let how = u32::from_be_bytes(rest.try_into().ok()?);
            let keys = keys(app).await;
            let (_, key, private) = keys.into_iter().find(|(p, ..)| p == requested)?;
            let p = SshRequest {
                key,
                program: program.clone(),
                is_git: is_for_git(data),
            };
            if !app.allow_it(p).await {
                return None;
            }
            let mut r = vec![SIGNING_KEY];
            put(&mut r, &sign(&private, data, how)?);
            Some(r)
        }
        _ => None,
    }
}

type SshKeyEntry = (Vec<u8>, String, Zeroizing<String>);

async fn keys(app: &dyn SshGate) -> Vec<SshKeyEntry> {
    let mut all = Vec::new();
    for s in app.opened().await {
        // It may have been locked in between: then it has none.
        let Ok(l) = s.items().await else { continue };
        all.extend(l.items.into_iter().filter_map(|e| ssh_key_entry(e.view)));
    }
    all
}

fn ssh_key_entry(v: CipherView) -> Option<SshKeyEntry> {
    let SshKeyView {
        private_key,
        public_key,
        ..
    } = v.ssh_key.filter(|_| v.deleted_date.is_none())?;
    let public_key = PublicKey::from_openssh(&public_key).ok()?;
    Some((public_key.to_bytes().ok()?, v.name, private_key.into()))
}

fn sign(private: &str, data: &[u8], how: u32) -> Option<Vec<u8>> {
    let private = PrivateKey::from_openssh(private).ok()?;
    let signature: Signature = match private.key_data().rsa() {
        Some(rsa) => {
            // Without saying which, it would be SHA-1, which is no longer valid.
            let hash = match how {
                c if c & WITH_SHA512 != 0 => HashAlg::Sha512,
                c if c & WITH_SHA256 != 0 => HashAlg::Sha256,
                _ => return None,
            };
            (rsa, Some(hash)).try_sign(data).ok()?
        }
        None => private.try_sign(data).ok()?,
    };
    signature.try_into().ok()
}

/// What is signed for git starts like this (PROTOCOL.sshsig).
fn is_for_git(data: &[u8]) -> bool {
    data.strip_prefix(b"SSHSIG")
        .is_some_and(|mut rest| remove(&mut rest) == Some(b"git"))
}

/// A chunk is preceded by its size.
fn remove<'a>(from: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (n, rest) = from.split_first_chunk()?;
    let (chunk, rest) = rest.split_at_checked(u32::from_be_bytes(*n) as usize)?;
    *from = rest;
    Some(chunk)
}

fn put(to: &mut Vec<u8>, chunk: &[u8]) {
    // Everything sent fits: what is received does not exceed `MAX`, and the keys are small.
    to.extend((chunk.len() as u32).to_be_bytes());
    to.extend(chunk);
}

#[cfg(test)]
#[test]
fn signs_only_what_it_understands() {
    use signature::Verifier;
    let k = crate::create_ssh_key().unwrap();
    let public_key = PublicKey::from_openssh(&k.public_key).unwrap();
    let signature = Signature::try_from(&*sign(&k.private_key, b"hello", 0).unwrap()).unwrap();
    public_key.key_data().verify(b"hello", &signature).unwrap();
    assert!(
        public_key
            .key_data()
            .verify(b"something else", &signature)
            .is_err()
    );
    assert_eq!(sign("not a key", b"hello", 0), None);

    let mut data = b"SSHSIG".to_vec();
    put(&mut data, b"git");
    assert!(is_for_git(&data));
    assert!(!is_for_git(b"SSHSIG\0\0\0\x09git"));
    assert!(!is_for_git(b""));
    let mut bad: &[u8] = &[0xff, 0xff, 0xff, 0xff, 1];
    assert_eq!(remove(&mut bad), None);
}
