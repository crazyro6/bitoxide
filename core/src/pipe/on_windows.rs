//! Named pipes. Only whoever has signed in can open them, and never from another computer.

use std::{
    ffi::c_void, io, os::windows::io::AsRawHandle, path::Path, ptr::null_mut, time::Duration,
};

use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_PIPE_BUSY, LocalFree},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
    System::{
        Pipes::GetNamedPipeClientProcessId,
        Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW},
    },
};

pub type Channel = NamedPipeServer;

/// Where `ssh`, `git` and the rest look for the agent on Windows.
pub fn ssh_channel() -> String {
    r"\\.\pipe\openssh-ssh-agent".into()
}

pub struct Pipe {
    name: String,
    free: NamedPipeServer,
}

impl Pipe {
    /// Fails if another program already has that name.
    pub fn open(name: &str) -> io::Result<Self> {
        Ok(Self {
            free: create(name, true)?,
            name: name.to_owned(),
        })
    }

    pub async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        self.free.connect().await?;
        let new = create(&self.name, false)?;
        Ok(std::mem::replace(&mut self.free, new))
    }
}

fn create(name: &str, first: bool) -> io::Result<NamedPipeServer> {
    // Everything for the owner and nothing for anyone else.
    let permissions: Vec<u16> = "D:P(A;;GA;;;OW)\0".encode_utf16().collect();
    let mut descriptor = null_mut();
    // SAFETY: the string ends in zero; Windows allocates the descriptor and it is freed below.
    let r = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            permissions.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    };
    if r == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let attributes: *mut c_void = (&raw mut attributes).cast();
    // SAFETY: the attributes and the descriptor live through the call, which copies them.
    unsafe {
        let r = ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .pipe_mode(PipeMode::Byte)
            .create_with_security_attributes_raw(name, attributes);
        LocalFree(descriptor);
        r
    }
}

/// The file of the program on the other side, without the folder.
pub fn program_on_the_other_side(channel: &NamedPipeServer) -> Option<String> {
    let (mut pid, mut path) = (0, vec![0u16; 1024]);
    let mut length = path.len() as u32;
    // SAFETY: the pipe is open, the pointers are to live variables and `length` is the buffer's.
    let r = unsafe {
        if GetNamedPipeClientProcessId(channel.as_raw_handle(), &mut pid) == 0 {
            return None;
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let r = QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut length);
        CloseHandle(process);
        r
    };
    let path = String::from_utf16_lossy(&path[..length as usize]);
    let name = Path::new(&path).file_name()?.to_string_lossy().into_owned();
    (r != 0).then_some(name)
}

pub fn channel_name(folder: &Path) -> String {
    format!(r"\\.\pipe\bitoxide-{}", super::folder_hash(folder))
}

pub async fn connect(name: &str) -> io::Result<NamedPipeClient> {
    loop {
        match ClientOptions::new().open(name) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            r => return r,
        }
    }
}
