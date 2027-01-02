//! Errors the interface has to tell apart. The rest arrive as `Other`.

use bitwarden_api_base::ApiError;

const EXPIRED: &str = "the session has expired: log in again";

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// It has an attachment without its own key, and cannot be shared like that.
    #[error("its old attachments must be renewed first")]
    OldAttachment,
    #[error("the master password is not correct")]
    WrongPassword,
    /// Rejected, and the server did not say how this account is really encrypted: either something is
    /// wrong, or it was worked out with settings that are not the account's.
    #[error("the login was rejected, and the server hid the account's encryption settings")]
    HiddenSettings,
    #[error("the PIN is not correct")]
    WrongPin,
    /// Too many wrong PINs: it is no longer accepted and the account must be logged out.
    #[error("too many PIN attempts")]
    PinExhausted,
    /// The email alias service does not accept the key.
    #[error("the alias service key is not valid")]
    AliasKey,
    /// The SSH key is protected with a password that was not given.
    #[error("the SSH key has a password")]
    KeyHasPassword,
    /// The person said no, or the system did not recognise them.
    #[error("the system has not confirmed who you are")]
    Cancelled,
    /// The account is unlocked with another device or with a company key server.
    #[error("the account has no master password")]
    NoMasterPassword,
    #[error("nobody answered in time")]
    TooLate,
    #[error("there is no free port for the browser's reply")]
    NoPort,
    #[error("the vault is locked")]
    Locked,
    #[error("no connection to the server")]
    Offline,
    #[error("the server certificate is not valid: {0}")]
    Certificate(String),
    #[error("{EXPIRED}")]
    SessionExpired,
    #[error("it changed on another device: review it before saving")]
    Conflict,
    #[error("it cannot be changed without risking data loss: {0}")]
    ReadOnly(String),
    #[error("it no longer exists")]
    NotFound,
    #[error("the data is already open in another window of the program")]
    InUse,
    #[error("the server rejects it: {0}")]
    Rejected(String),
    #[error("the file is not usable: {0:?}")]
    BadFile(BadFile),
    /// The connection was cut while importing and what happened could not be checked.
    #[error("it is unknown whether it was imported: check before trying again")]
    Uncertain,
    #[error("{0:#}")]
    Other(anyhow::Error),
}

/// What is wrong with a file someone wants to import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadFile {
    /// It is not from any program we can read.
    Unknown,
    /// It is not text, or uses an old encoding.
    Encoding,
    /// A line of the CSV is wrong.
    Line(usize),
    Password,
    /// The encryption settings are outside what Bitwarden uses.
    Encryption,
    /// It is encrypted with another account's key.
    OtherAccount,
    Damaged,
    /// It is over what Bitwarden allows.
    TooLarge,
    /// The item already has an attachment with that name.
    Repeated,
}

impl CoreError {
    /// Translates an error from the SDK or the network.
    pub(crate) fn wrap(e: impl Into<anyhow::Error>) -> Self {
        let e = match e.into().downcast::<Self>() {
            Ok(own) => return own,
            Err(e) => e,
        };
        let response = e.chain().find_map(|c| match c.downcast_ref::<ApiError>()? {
            ApiError::Response(r) => Some((r.status.as_u16(), r.message.clone())),
            _ => None,
        });
        // Some SDK errors hide the original, so the text is checked as well.
        let text = format!("{e:#}");
        match response {
            Some((401, _)) => return Self::SessionExpired,
            Some((404, _)) => return Self::NotFound,
            Some((_, m)) => return Self::Rejected(crate::login::reason_as_text(&m)),
            None => {}
        }
        if text.contains(EXPIRED) {
            Self::SessionExpired
        } else if text.contains("invalid peer certificate") {
            Self::Certificate(text)
        } else if text.contains("error sending request") {
            Self::Offline
        } else {
            Self::Other(e)
        }
    }
}

impl From<anyhow::Error> for CoreError {
    fn from(e: anyhow::Error) -> Self {
        Self::wrap(e)
    }
}

pub type CoreResult<T> = Result<T, CoreError>;
