//! Read one verified file/member without extracting files, executing commands or changing receipts.

use sha2::{Digest, Sha256};
use std::{
    error::Error,
    fs::{self, File, Metadata},
    io::{Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

/// Bytes and current identities from one stable read. Original receipt hashes remain separate.
#[derive(Debug)]
pub struct Page {
    /// Hash of the opened file, including the entire archive when selecting a member.
    pub observed_sha256: String,
    /// Original member spelling supplied by the archive.
    pub member: Option<String>,
    /// Hash of the selected member, absent for an ordinary file.
    pub member_sha256: Option<String>,
    /// Full byte length of the selected file/member.
    pub total_bytes: u64,
    /// Requested byte offset.
    pub offset: u64,
    /// Bounded original bytes; the caller fits the final serialized response to its budget.
    pub bytes: Vec<u8>,
}

fn plain_file(root: &Path, relative: &str) -> Result<PathBuf> {
    if root.canonicalize()? != root
        || relative.is_empty()
        || relative.contains('\\')
        || relative.split('/').any(|p| matches!(p, "" | "." | ".."))
    {
        return Err("evidence needs a canonical root and exact relative path".into());
    }
    let mut path = root.to_path_buf();
    for part in Path::new(relative).components() {
        let Component::Normal(name) = part else {
            return Err("evidence path escapes its root".into());
        };
        path.push(name);
        if fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err("evidence path cannot follow symbolic links".into());
        }
    }
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() {
        return Err("evidence must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err("evidence cannot share hard-linked storage".into());
        }
    }
    Ok(path)
}

fn same_file(left: &Metadata, right: &Metadata) -> bool {
    if !left.is_file()
        || !right.is_file()
        || left.len() != right.len()
        || left.modified().ok() != right.modified().ok()
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        left.dev() == right.dev()
            && left.ino() == right.ino()
            && left.nlink() == right.nlink()
            && left.mtime_nsec() == right.mtime_nsec()
            && left.ctime() == right.ctime()
            && left.ctime_nsec() == right.ctime_nsec()
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn member_name(name: &str) -> Result<&str> {
    let normalized = name.strip_prefix("./").unwrap_or(name);
    if normalized.is_empty()
        || normalized.contains('\\')
        || normalized.split('/').any(|p| matches!(p, "" | "." | ".."))
        || !Path::new(normalized).components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(
            "archive member must be a plain relative file, with only an optional leading ./".into(),
        );
    }
    Ok(normalized)
}

fn stream(mut reader: impl Read, offset: u64, maximum: usize) -> Result<(String, u64, Vec<u8>)> {
    let mut hash = Sha256::new();
    let mut total = 0_u64;
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 16384];
    loop {
        let length = reader.read(&mut buffer)?;
        if length == 0 {
            break;
        }
        hash.update(&buffer[..length]);
        let end = total.checked_add(length as u64).ok_or("evidence size overflow")?;
        if end > offset && bytes.len() < maximum {
            let start = usize::try_from(offset.saturating_sub(total)).unwrap_or(length).min(length);
            let count = (length - start).min(maximum - bytes.len());
            bytes.extend_from_slice(&buffer[start..start + count]);
        }
        total = end;
    }
    if offset > total {
        return Err("evidence offset exceeds its byte length".into());
    }
    Ok((format!("{:x}", hash.finalize()), total, bytes))
}

/// Read only the selected file/member. `original` is program-derived receipt evidence; `expected`
/// is the prior page's observed identity and cannot grant access or replace the original digest.
pub fn read(
    root: &Path,
    relative: &str,
    member: Option<&str>,
    original: Option<&str>,
    expected: Option<&str>,
    offset: u64,
    maximum: usize,
) -> Result<Page> {
    if maximum == 0 || offset > 0 && expected.is_none() {
        return Err("paged evidence needs a positive budget and the prior observed sha256".into());
    }
    let selected = member.map(member_name).transpose()?;
    let path = plain_file(root, relative)?;
    let before = fs::symlink_metadata(&path)?;
    let mut file = File::open(&path)?;
    if !same_file(&before, &file.metadata()?) {
        return Err("evidence changed while opening".into());
    }
    let (observed_sha256, file_size, file_bytes) = stream(
        &mut file,
        if member.is_none() { offset } else { 0 },
        if member.is_none() { maximum } else { 0 },
    )?;
    if original.is_some_and(|hash| hash != observed_sha256)
        || expected.is_some_and(|hash| hash != observed_sha256)
    {
        return Err("evidence content differs from the original receipt or previous page".into());
    }
    let mut page = Page {
        observed_sha256,
        member: None,
        member_sha256: None,
        total_bytes: file_size,
        offset,
        bytes: file_bytes,
    };
    if let Some(selected) = selected {
        file.seek(SeekFrom::Start(0))?;
        let mut archive = tar::Archive::new(&mut file);
        let mut found = false;
        for entry in archive.entries_with_seek()? {
            let mut entry = entry?;
            let raw = entry.path_bytes();
            let Ok(name) = std::str::from_utf8(&raw) else { continue };
            if member_name(name).ok() != Some(selected) {
                continue;
            }
            if found {
                return Err("archive contains duplicate selected members".into());
            }
            if !entry.header().entry_type().is_file() || entry.link_name_bytes().is_some() {
                return Err("selected archive member must be a regular file, not a link".into());
            }
            let name = name.to_owned();
            let (hash, total, bytes) = stream(&mut entry, offset, maximum)?;
            if total != entry.size() {
                return Err("archive member length differs from its header".into());
            }
            page.member = Some(name);
            page.member_sha256 = Some(hash);
            page.total_bytes = total;
            page.bytes = bytes;
            found = true;
        }
        if !found {
            return Err("requested archive member is absent".into());
        }
    }
    if plain_file(root, relative)? != path
        || !same_file(&before, &file.metadata()?)
        || !same_file(&before, &fs::symlink_metadata(&path)?)
    {
        return Err("evidence changed during the read".into());
    }
    Ok(page)
}
