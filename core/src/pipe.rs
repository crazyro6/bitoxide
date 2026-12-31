//! Channels through which other programs on this computer talk to ours.

use std::{io, path::Path};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(unix)]
mod on_unix;
#[cfg(windows)]
mod on_windows;
#[cfg(unix)]
use on_unix as system;
#[cfg(windows)]
use on_windows as system;

pub(crate) use system::{Channel, Pipe, connect, program_on_the_other_side};
/// The channel of the copy of the program that uses that data folder, and the SSH agent's.
pub use system::{channel_name, ssh_channel};

/// Like the official app. A larger message is garbage.
const MAX: usize = 1024 * 1024;

/// Short hash of a folder path.
fn folder_hash(folder: &Path) -> String {
    let folder = folder.canonicalize().unwrap_or(folder.to_path_buf());
    let hash = Sha256::digest(folder.to_string_lossy().as_bytes());
    hash[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// What the program does when a browser starts it: pass the encrypted messages from one to the
/// other. It ends when either of them leaves.
pub async fn act_as_bridge(channel: &str) -> io::Result<()> {
    let (mut from_program, mut to_the_program) = tokio::io::split(connect(channel).await?);
    let (mut reader, mut writer) = (tokio::io::stdin(), tokio::io::stdout());
    tokio::select! {
        r = tokio::io::copy(&mut reader, &mut to_the_program) => r?,
        r = tokio::io::copy(&mut from_program, &mut writer) => r?,
    };
    Ok(())
}

/// A message is preceded by its size, like the browser's. `None` if there are no more.
pub(crate) async fn read(from: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut size = [0; 4];
    match from.read_exact(&mut size).await {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        r => r?,
    };
    let n = u32::from_le_bytes(size) as usize;
    if n > MAX {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; n];
    from.read_exact(&mut body).await?;
    Ok(Some(body))
}

pub(crate) async fn write(to: &mut (impl AsyncWrite + Unpin), body: &[u8]) -> io::Result<()> {
    let size = u32::try_from(body.len()).map_err(io::Error::other)?;
    to.write_all(&size.to_le_bytes()).await?;
    to.write_all(body).await?;
    to.flush().await
}
