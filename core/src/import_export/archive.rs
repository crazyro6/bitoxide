//! Exports that are a ZIP: Bitwarden's with attachments and 1Password's `.1pux`.
//!
//! The file can come from anywhere: it is never unpacked to disk, the names inside are only names,
//! and what it may take up once decompressed has a limit.

use std::{
    collections::HashMap,
    io::{Cursor, Read},
    sync::Arc,
};

use serde_json::Value;
use zeroize::Zeroizing;

use super::{
    Reason, Skipped,
    import::{Import, Origin, read_plain, read_text},
    onepassword,
};
use crate::{CoreError, CoreResult, MAX_FILE, error::BadFile};

/// The list of items. No real one comes near.
const MAX_LIST: u64 = 200 * 1024 * 1024;
/// All the attachments together, which are kept in memory.
const MAX_TOTAL: u64 = 2 * 1024 * 1024 * 1024;

/// A file that goes with an item.
#[derive(Clone)]
pub(super) struct Loose {
    /// The position of its item.
    pub item: usize,
    pub name: String,
    pub data: Arc<Zeroizing<Vec<u8>>>,
}

/// How ZIP files start.
pub fn is_archive(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04")
}

/// Looks at what it contains. It changes nothing.
pub fn read_archive(data: &[u8]) -> CoreResult<Import> {
    let damaged = || CoreError::BadFile(BadFile::Damaged);
    let mut zip = zip::ZipArchive::new(Cursor::new(data)).map_err(|_| damaged())?;
    let list = ["export.data", "data.json"];
    let list = list.into_iter().find(|n| zip.index_for_name(n).is_some());
    let list = list.ok_or(CoreError::BadFile(BadFile::Unknown))?;
    let text = {
        let file = zip.by_name(list).map_err(|_| damaged())?;
        read(file, MAX_LIST)?.ok_or(CoreError::BadFile(BadFile::TooLarge))?
    };
    let doc: Value = serde_json::from_str(&read_text(&text)?).map_err(|_| damaged())?;

    let mut files = Vec::new();
    let mut too_large = Vec::new();
    let mut total = 0;
    for n in 0..zip.len() {
        let file = zip.by_index(n).map_err(|_| damaged())?;
        let path = file.name().replace('\\', "/");
        let parts: Vec<&str> = path.split('/').collect();
        // Whose it is, and its name.
        let (owner, name) = match parts[..] {
            _ if file.is_dir() => continue,
            ["attachments", id, name] if list == "data.json" => (id, name),
            ["files", name] if list == "export.data" => name.split_once("__").unwrap_or((name, "")),
            _ => continue,
        };
        let (owner, name) = (owner.to_owned(), name.to_owned());
        let room = MAX_FILE.min(MAX_TOTAL - total);
        match read(file, room)? {
            Some(data) => {
                total += data.len() as u64;
                files.push((owner, name, Arc::new(data)));
            }
            None => too_large.push(name),
        }
    }

    let mut i = if list == "data.json" {
        if doc["encrypted"].as_bool() == Some(true) {
            return Err(CoreError::BadFile(BadFile::Unknown));
        }
        let (mut i, by_id) = read_plain(&doc)?;
        for (owner, name, data) in files {
            // Those of an item that is not imported go with it, and that is already said.
            if let Some(item) = by_id.get(&owner).copied() {
                i.attachments.push(Loose { item, name, data });
            }
        }
        i
    } else {
        let files: HashMap<_, _> = files.into_iter().map(|(id, n, d)| (id, (n, d))).collect();
        let mut i = Import::new(Origin::OnePassword);
        onepassword::read(&mut i, &doc, &files)?;
        i
    };
    i.skipped.extend(too_large.into_iter().map(|name| Skipped {
        name,
        reason: Reason::Attachment,
    }));
    Ok(i)
}

/// `None` if it takes up more than that, whatever the ZIP says it does.
fn read(file: impl Read, max: u64) -> CoreResult<Option<Zeroizing<Vec<u8>>>> {
    let mut data = Zeroizing::new(Vec::new());
    file.take(max + 1)
        .read_to_end(&mut data)
        .map_err(|_| CoreError::BadFile(BadFile::Damaged))?;
    Ok((data.len() as u64 <= max).then_some(data))
}
