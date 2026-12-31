//! Generator, one-time codes, SSH keys and other pieces the interface needs from the SDK.

use bitwarden_vault::{PasswordHistory, PasswordHistoryView, SshKeyView};
use chrono::Utc;

use crate::{BadFile, CoreError, CoreResult, Server, session::Session};

use bitwarden_core::key_management::SymmetricKeySlotId;
use bitwarden_crypto::{Decryptable, EncString, PrimitiveEncryptable};
pub use bitwarden_generators::{PassphraseGeneratorRequest, PasswordGeneratorRequest};
use bitwarden_generators::{UsernameError, UsernameGeneratorRequest};
use bitwarden_ssh::error::SshKeyImportError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

/// Kind of user name to generate.
#[derive(Clone, Debug)]
pub enum UsernameRecipe {
    Word {
        capitalized: bool,
        number: bool,
    },
    /// `me+something@example.test`, from `me@example.test`.
    PlusAddress {
        email: String,
    },
    /// Random address at one's own domain.
    Domain {
        domain: String,
    },
    /// Really creates a new address at a service that forwards the email.
    Alias(Alias),
}

/// The alias services the SDK supports, in the order they are shown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AliasService {
    #[default]
    AddyIo,
    DuckDuckGo,
    Fastmail,
    Firefox,
    ForwardEmail,
    SimpleLogin,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alias {
    pub service: AliasService,
    pub key: Zeroizing<String>,
    /// Only Addy.io and Forward Email.
    pub domain: String,
    /// Only Addy.io and SimpleLogin, which can be self-hosted.
    pub address: String,
}

impl std::fmt::Debug for Alias {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Alias({:?})", self.service)
    }
}

impl Alias {
    fn request(&self) -> serde_json::Value {
        let (key, domain) = (&*self.key, &self.domain);
        let address = self.address.trim_end_matches('/');
        let service = match self.service {
            AliasService::AddyIo => {
                json!({ "addyIo": { "api_token": key, "domain": domain, "base_url": address } })
            }
            AliasService::DuckDuckGo => json!({ "duckDuckGo": { "token": key } }),
            AliasService::Fastmail => json!({ "fastmail": { "api_token": key } }),
            AliasService::Firefox => json!({ "firefox": { "api_token": key } }),
            AliasService::ForwardEmail => {
                json!({ "forwardEmail": { "api_token": key, "domain": domain } })
            }
            AliasService::SimpleLogin => {
                json!({ "simpleLogin": { "api_key": key, "base_url": address } })
            }
        };
        json!({ "forwarded": { "service": service, "website": null } })
    }
}

/// Generated passwords remembered per account.
const MAX_GENERATED: usize = 200;

/// A one-time code and how long it lasts.
pub struct Code {
    pub code: String,
    pub period: u32,
}

/// Computes the current code. Accepts the key alone, `otpauth://` and `steam://`.
pub fn code(key: &str) -> CoreResult<Code> {
    let r = bitwarden_vault::generate_totp(key.to_owned(), None).map_err(CoreError::wrap)?;
    Ok(Code {
        code: r.code,
        period: r.period,
    })
}

/// New SSH key, of the Ed25519 type.
pub fn create_ssh_key() -> CoreResult<SshKeyView> {
    let algorithm = bitwarden_ssh::generator::KeyAlgorithm::Ed25519;
    bitwarden_ssh::generator::generate_sshkey(algorithm)
        .map(ssh_view)
        .map_err(CoreError::wrap)
}

/// Reads an SSH private key, for example the one on the clipboard.
pub fn read_ssh_key(text: &str, password: Option<String>) -> CoreResult<SshKeyView> {
    bitwarden_ssh::import::import_key(text.to_owned(), password)
        .map(ssh_view)
        .map_err(|e| match e {
            SshKeyImportError::PasswordRequired => CoreError::KeyHasPassword,
            SshKeyImportError::WrongPassword => CoreError::BadFile(BadFile::Password),
            e => CoreError::wrap(e),
        })
}

fn ssh_view(k: bitwarden_ssh::SshKeyData) -> SshKeyView {
    SshKeyView {
        private_key: k.private_key,
        public_key: k.public_key,
        fingerprint: k.fingerprint,
    }
}

impl Session {
    pub fn generate_password(&self, recipe: PasswordGeneratorRequest) -> CoreResult<String> {
        self.pm
            .generator()
            .password(recipe)
            .map_err(CoreError::wrap)
    }

    pub fn generate_passphrase(&self, recipe: PassphraseGeneratorRequest) -> CoreResult<String> {
        self.pm
            .generator()
            .passphrase(recipe)
            .map_err(CoreError::wrap)
    }

    pub async fn generate_username(&self, recipe: UsernameRecipe) -> CoreResult<String> {
        // The SDK does not export one of the types needed to build the request by hand.
        let recipe = match recipe {
            UsernameRecipe::Word {
                capitalized,
                number,
            } => {
                json!({ "word": { "capitalize": capitalized, "include_number": number } })
            }
            UsernameRecipe::PlusAddress { email } => {
                json!({ "subaddress": { "type": "random", "email": email } })
            }
            UsernameRecipe::Domain { domain } => {
                json!({ "catchall": { "type": "random", "domain": domain } })
            }
            UsernameRecipe::Alias(a) => a.request(),
        };
        let recipe: UsernameGeneratorRequest =
            serde_json::from_value(recipe).map_err(CoreError::wrap)?;
        self.pm
            .generator()
            .username(recipe)
            .await
            .map_err(|e| match e {
                UsernameError::InvalidApiKey => CoreError::AliasKey,
                e => CoreError::wrap(e),
            })
    }

    /// The alias service details used last time in this account.
    pub async fn alias(&self) -> CoreResult<Alias> {
        self.require_open()?;
        let Some(encrypted) = self.account.get().await.alias.clone() else {
            return Ok(Alias::default());
        };
        let encrypted: EncString = encrypted.parse().map_err(CoreError::wrap)?;
        let mut ctx = self.pm.0.internal.get_key_store().context();
        let plain: String = encrypted
            .decrypt(&mut ctx, SymmetricKeySlotId::User)
            .map_err(CoreError::wrap)?;
        serde_json::from_str(&Zeroizing::new(plain)).map_err(CoreError::wrap)
    }

    pub async fn remember_alias(&self, a: &Alias) -> CoreResult<()> {
        self.require_open()?;
        let plain = Zeroizing::new(serde_json::to_string(a).map_err(CoreError::wrap)?);
        let encrypted: EncString = {
            let mut ctx = self.pm.0.internal.get_key_store().context();
            plain
                .as_str()
                .encrypt(&mut ctx, SymmetricKeySlotId::User)
                .map_err(CoreError::wrap)?
        };
        self.account
            .change(|c| c.alias = Some(encrypted.to_string()))
            .await
            .map_err(CoreError::Other)
    }

    /// Saves a generated password, encrypted with the account's key.
    pub async fn remember_generated_password(&self, text: &str) -> CoreResult<()> {
        self.require_open()?;
        let encrypted = self
            .pm
            .vault()
            .password_history()
            .encrypt(PasswordHistoryView {
                password: text.to_owned(),
                last_used_date: Utc::now(),
            })
            .map_err(CoreError::wrap)?;
        self.change_generated(|g| {
            g.insert(0, encrypted);
            g.truncate(MAX_GENERATED);
        })
        .await
    }

    /// The passwords generated on this device, from newest to oldest.
    pub async fn generated(&self) -> CoreResult<Vec<PasswordHistoryView>> {
        self.require_open()?;
        let encrypted_ones: Vec<PasswordHistory> = self.generated_list().await;
        self.pm
            .vault()
            .password_history()
            .decrypt_list(encrypted_ones)
            .map_err(CoreError::wrap)
    }

    pub async fn forget_generated(&self) -> CoreResult<()> {
        self.change_generated(Vec::clear).await
    }

    /// Phrase that identifies the account, to compare it with another device's.
    pub fn fingerprint(&self) -> CoreResult<String> {
        self.require_open()?;
        self.pm
            .0
            .platform()
            .user_fingerprint(self.user().to_string())
            .map_err(CoreError::wrap)
    }
}

impl Server {
    /// Address of the server's website.
    pub fn web(&self) -> String {
        for tld in ["com", "eu"] {
            if self.identity == format!("https://identity.bitwarden.{tld}") {
                return format!("https://vault.bitwarden.{tld}");
            }
        }
        self.identity.trim_end_matches("/identity").to_owned()
    }

    /// Where a Send is opened. The access ID and key still have to be appended.
    pub(crate) fn sends_web(&self) -> String {
        let web = self.web();
        if web == "https://vault.bitwarden.com" {
            return "https://send.bitwarden.com/#".into();
        }
        format!("{web}/#/send/")
    }

    /// `bitwarden.com`, or the host name if it is a self-hosted server.
    pub fn name(&self) -> String {
        let web = self.web();
        let without = web.split("://").nth(1).unwrap_or(&web);
        without.trim_start_matches("vault.").to_owned()
    }

    /// bitwarden.com and bitwarden.eu, where the password alone is not enough yet.
    pub fn is_official(&self) -> bool {
        self.web().starts_with("https://vault.bitwarden.")
            && self.identity.starts_with("https://identity.bitwarden.")
    }
}

#[cfg(test)]
pub(crate) fn alias_request(a: &Alias) -> CoreResult<UsernameGeneratorRequest> {
    serde_json::from_value(a.request()).map_err(CoreError::wrap)
}

/// Waits for something that talks to the desktop, from any thread.
#[cfg(target_os = "linux")]
pub(crate) fn wait_for<T: Send>(
    future: impl Future<Output = anyhow::Result<T>> + Send,
) -> anyhow::Result<T> {
    // On a separate thread: it may be called from one that already serves tasks, where waiting is
    // not possible.
    std::thread::scope(|s| {
        let thread = s.spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(future)
        });
        thread
            .join()
            .unwrap_or_else(|_| anyhow::bail!("failed to talk to the system"))
    })
}
