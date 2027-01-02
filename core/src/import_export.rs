//! Exporting the vault to a file and importing those of other programs.

mod archive;
mod csv;
mod export;
mod import;
mod item_json;
mod onepassword;
mod other_managers;
#[cfg(test)]
mod tests;

pub use archive::{is_archive, read_archive};
pub use export::{Export, Format, LeftOut, save_file};
pub use import::{Import, Imported, Origin, Reading, is_keepass, read_text};

/// An item in the file that will not be imported, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub name: String,
    pub reason: Reason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// An item type this version does not know.
    ItemType,
    SshKeyPair,
    /// It cannot be decrypted.
    Unreadable,
    /// This value is not understood.
    Detail(String),
    /// A file that goes with an item: it is missing or too large.
    Attachment,
    /// The line has more values than columns.
    Line(usize),
}
