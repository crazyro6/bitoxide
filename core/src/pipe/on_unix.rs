//! A `socket` file in the data folder, which only its owner opens.

use std::{
    io,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
};

use tokio::net::{UnixListener, UnixStream};

/// The longest path a channel supports, on Mac.
const MAX_PATH_LENGTH: usize = 103;

pub type Channel = UnixStream;

pub struct Pipe {
    path: PathBuf,
    listener: UnixListener,
}

impl Pipe {
    /// Fails if another program is already serving at that place.
    pub fn open(name: &str) -> io::Result<Self> {
        let path = PathBuf::from(name);
        if let Ok(m) = path.symlink_metadata() {
            // An ordinary file is not overwritten. A program that was closed badly leaves its own
            // behind.
            if !m.file_type().is_socket() || std::os::unix::net::UnixStream::connect(&path).is_ok()
            {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            std::fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self { path, listener })
    }

    pub async fn accept(&mut self) -> io::Result<UnixStream> {
        loop {
            let (channel, _) = self.listener.accept().await?;
            // It fails if the other has already left: that is no reason to stop serving.
            if is_ours(&channel).unwrap_or(false) {
                return Ok(channel);
            }
        }
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Whether the same user is on the other side.
fn is_ours(channel: &UnixStream) -> io::Result<bool> {
    // SAFETY: it receives nothing and does not fail.
    Ok(channel.peer_cred()?.uid() == unsafe { libc::geteuid() })
}

/// The file of the program on the other side, without the folder.
pub fn program_on_the_other_side(channel: &UnixStream) -> Option<String> {
    let path = program(channel.peer_cred().ok()?.pid()?)?;
    Some(path.file_name()?.to_string_lossy().into_owned())
}

#[cfg(target_os = "linux")]
fn program(pid: i32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

#[cfg(target_os = "macos")]
fn program(pid: i32) -> Option<PathBuf> {
    let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer has the size it is said to have.
    let n = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
    path.truncate(usize::try_from(n).ok().filter(|n| *n > 0)?);
    Some(String::from_utf8(path).ok()?.into())
}

/// Where the agent is put for whoever wants to use it, with `SSH_AUTH_SOCK`. Like the official app,
/// under another name.
pub fn ssh_channel() -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    format!("{home}/.bitoxide-ssh-agent.sock")
}

pub fn channel_name(folder: &Path) -> String {
    let inside = folder.join("channel").to_string_lossy().into_owned();
    // Room to spare for whatever is added after it.
    if inside.len() + 10 <= MAX_PATH_LENGTH {
        return inside;
    }
    format!("/tmp/bitoxide-{}", super::folder_hash(folder))
}

pub async fn connect(name: &str) -> io::Result<UnixStream> {
    let channel = UnixStream::connect(name).await?;
    // Anyone can write in `/tmp`.
    if is_ours(&channel)? {
        Ok(channel)
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}
