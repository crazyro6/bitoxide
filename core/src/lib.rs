//! Bitoxide's core: account, vault and notifications, without an interface.
//!
//! All the vault's cryptography is the official SDK's. What is ours is logging in (the SDK's login
//! does not support two-step login), storing the account on this device, checking every change
//! before sending it and receiving the server's notifications.
//!
//! The SDK installs an allocator that erases memory when it is freed, the interface's included.
//!
//! The operations need more stack than Windows gives by default: they must be started on
//! [`runtime`].

mod attachments;
mod breaches;
mod engine;
mod error;
mod extension;
mod hello;
mod icons;
mod import_export;
mod items;
#[cfg(unix)]
mod keyring;
mod login;
mod notifications;
mod organizations;
mod pipe;
mod quick_unlock;
mod security_key;
mod sends;
mod server;
mod session;
mod ssh;
mod sso;
mod storage;
#[cfg(any(test, feature = "tests"))]
pub mod test_accounts;
#[cfg(test)]
mod tests;
mod tokens;
mod update;
mod utils;

pub use attachments::MAX_FILE;
pub use bitwarden_collections::collection::CollectionId;
use bitwarden_core::DeviceType;
pub use bitwarden_core::{OrganizationId, UserId};
pub use bitwarden_policies::{PasswordGeneratorPolicyData, PasswordGeneratorType};
pub use bitwarden_send as send_item;
pub use bitwarden_vault as vault;
pub use engine::{Engine, SavedAccount};
pub use error::{BadFile, CoreError, CoreResult};
pub use extension::{Desktop, send_link_to_app, serve_browsers};
#[cfg(any(test, feature = "tests"))]
pub use hello::TestHello;
pub use hello::{Hello, SystemHello};
pub use icons::site_of;
pub use import_export::{
    Export, Format, Import, Imported, LeftOut, Origin, Reading, Reason, Skipped, is_archive,
    is_keepass, read_archive, read_text, save_file,
};
pub use items::{ItemList, VaultFolder, VaultItem};
pub use login::{AccessRequest, LoginRequest, Pending, Step, TwoStepMethod, duo_code};
pub use notifications::{Listener, Notification};
pub use organizations::{
    LockTimeout, OrgCollection, Organization, Policies, can_delete, can_restore,
};
pub use pipe::{act_as_bridge, channel_name, ssh_channel};
pub use quick_unlock::{MIN_PIN, UnlockMethod, UnlockMethods};
pub use security_key::{KeyChallenge, KeySignature, UserVerification};
pub use sends::{SendItem, Sends};
pub use server::Server;
pub use session::{Session, SyncOutcome};
pub use ssh::{SshAgent, SshGate, SshRequest};
pub use sso::{SsoLogin, ToUnlock};
#[cfg(unix)]
pub use storage::harden_process;
pub use update::{NewVersion, find_update};
pub use utils::{
    Alias, AliasService, Code, PassphraseGeneratorRequest, PasswordGeneratorRequest,
    UsernameRecipe, code, create_ssh_key, read_ssh_key,
};

/// We introduce ourselves as what we are, not as the official app.
const NAME: &str = "Unofficial client";
const USER_AGENT: &str = concat!("bitoxide/", env!("CARGO_PKG_VERSION"));
/// Server version it was tested with.
const TESTED_VERSION: &str = "2026.12.0";
/// Temporary: Bitwarden must be asked for an identifier of our own.
const CLIENT: &str = "desktop";
/// Desktop program on this system, and the number the server gives it.
const DEVICE_TYPE: (DeviceType, &str) = if cfg!(windows) {
    (DeviceType::WindowsDesktop, "6")
} else if cfg!(target_os = "macos") {
    (DeviceType::MacOsDesktop, "7")
} else {
    (DeviceType::LinuxDesktop, "8")
};

/// Threads with the stack the SDK's operations need. Tasks are started with `spawn`.
pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()
}
