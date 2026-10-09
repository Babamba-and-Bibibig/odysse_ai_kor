//! Filesystem acquisition stays outside the application/domain value contracts.
mod boundaries;
mod segments;
use super::{read_turns, target_thread, target_turn};
pub use boundaries::CapturedTokenBoundary;
use std::collections::BTreeMap;
use std::fs::{self, File, Metadata};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use ody_application::ports::token_ledger_reader::{
    SelectedTokenDiscoveryItem, SelectedTokenDiscoveryRequest, SelectedTokenReader,
    SelectedTokenSnapshot, TokenLedgerReadError as Error, TokenLedgerReadResult as ReadResult,
};
use ody_domain::canonical_evidence::Sha256Digest;
use ody_domain::operational_token_usage::OperationalTokenUsage;
const MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TREE_ENTRIES: usize = 100_000;
const UNAVAILABLE: Error = Error::source_unavailable();
const AMBIGUOUS: Error = Error::source_ambiguous();
const UNSAFE: Error = Error::source_unsafe_or_changed();

/// Reads already provided turn totals from the official Codex sessions directory.
#[derive(Debug, Clone)]
pub struct CodexRolloutTokenReader {
    sessions_root: PathBuf,
}
impl CodexRolloutTokenReader {
    /// Validates the source directory without modifying provider files.
    pub fn new(sessions_root: impl AsRef<Path>) -> ReadResult<Self> {
        plain_directory(sessions_root.as_ref(), UNAVAILABLE)?;
        let sessions_root = fs::canonicalize(sessions_root.as_ref()).map_err(|_| UNAVAILABLE)?;
        plain_directory(&sessions_root, UNSAFE)?;
        Ok(Self { sessions_root })
    }
    fn read_items(&self, items: &[SelectedTokenDiscoveryItem]) -> SelectedTokenSnapshot {
        let mut grouped: BTreeMap<&str, Vec<&SelectedTokenDiscoveryItem>> = BTreeMap::new();
        for item in items {
            grouped.entry(target_thread(item)).or_default().push(item);
        }
        let values = grouped
            .into_iter()
            .map(|(thread, items)| {
                let result = locate_exact(&self.sessions_root, thread)
                    .and_then(|path| read_prefix(&path, None))
                    .and_then(|(bytes, _)| read_turns(&bytes, &items));
                (thread, result)
            })
            .collect::<BTreeMap<_, _>>();
        SelectedTokenSnapshot::new(
            items
                .iter()
                .map(|item| {
                    let value = values[target_thread(item)]
                        .as_ref()
                        .map_err(|error| *error)
                        .and_then(|turns| {
                            turns.get(target_turn(item)).copied().unwrap_or(Err(Error::token()))
                        });
                    (item.target().clone(), value)
                })
                .collect(),
        )
    }
}
impl SelectedTokenReader for CodexRolloutTokenReader {
    fn read_selected_token_snapshot(
        &self,
        request: &SelectedTokenDiscoveryRequest,
    ) -> ReadResult<SelectedTokenSnapshot> {
        Ok(self.read_items(request.items()))
    }
}

fn locate_exact(sessions_root: &Path, thread_id: &str) -> ReadResult<PathBuf> {
    if !valid_uuid(thread_id) {
        return Err(UNSAFE);
    }
    let suffix = format!("-{thread_id}.jsonl");
    let mut count = 0;
    let mut found = None;
    walk_dates(sessions_root, 0, &suffix, &mut count, &mut found)?;
    found.ok_or(UNAVAILABLE)
}

fn walk_dates(
    directory: &Path,
    depth: u8,
    suffix: &str,
    count: &mut usize,
    found: &mut Option<PathBuf>,
) -> ReadResult<()> {
    plain_directory(directory, UNSAFE)?;
    let entries = fs::read_dir(directory).map_err(|_| UNAVAILABLE)?;
    for entry in entries {
        *count = count.checked_add(1).filter(|count| *count <= MAX_TREE_ENTRIES).ok_or(UNSAFE)?;
        let entry = entry.map_err(|_| UNSAFE)?;
        let path = entry.path();
        let metadata = unsafe_metadata(&path)?;
        if depth < 3 {
            let name = entry.file_name();
            let valid_name = name.to_str().is_some_and(|name| valid_date_component(depth, name));
            if !metadata.file_type().is_dir() || !valid_name {
                return Err(UNSAFE);
            }
            walk_dates(&path, depth + 1, suffix, count, found)?;
            continue;
        }
        if !metadata.file_type().is_file() {
            return Err(UNSAFE);
        }
        let file_name = entry.file_name();
        let name = file_name.to_str().ok_or(UNSAFE)?;
        if name.ends_with(suffix) {
            if found.replace(path).is_some() {
                return Err(AMBIGUOUS);
            }
        }
    }
    Ok(())
}

fn valid_date_component(depth: u8, value: &str) -> bool {
    let digits = value.bytes().all(|byte| byte.is_ascii_digit());
    match depth {
        0 => value.len() == 4 && digits,
        1 => value.len() == 2 && digits && ("01"..="12").contains(&value),
        2 => value.len() == 2 && digits && ("01"..="31").contains(&value),
        _ => false,
    }
}

pub(super) fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SourceIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    length: u64,
    modified: SystemTime,
}

fn source_identity(metadata: &Metadata) -> ReadResult<SourceIdentity> {
    Ok(SourceIdentity {
        #[cfg(unix)]
        device: metadata.dev(),
        #[cfg(unix)]
        inode: metadata.ino(),
        length: metadata.len(),
        modified: metadata.modified().map_err(|_| UNSAFE)?,
    })
}

fn opened_identity(file: &File) -> ReadResult<SourceIdentity> {
    source_identity(&file.metadata().map_err(|_| UNSAFE)?)
}

fn unsafe_metadata(path: &Path) -> ReadResult<Metadata> {
    fs::symlink_metadata(path).map_err(|_| UNSAFE)
}

fn read_stable(path: &Path) -> ReadResult<(Vec<u8>, SourceIdentity)> {
    let before_metadata = unsafe_metadata(path)?;
    if !before_metadata.file_type().is_file() || before_metadata.len() > MAX_SOURCE_BYTES {
        return Err(UNSAFE);
    }
    let before = source_identity(&before_metadata)?;
    let mut file = File::open(path).map_err(|_| UNSAFE)?;
    if opened_identity(&file)? != before {
        return Err(UNSAFE);
    }
    let capacity = usize::try_from(before.length).map_err(|_| UNSAFE)?;
    let mut bytes = Vec::with_capacity(capacity);
    (&mut file).take(MAX_SOURCE_BYTES + 1).read_to_end(&mut bytes).map_err(|_| UNSAFE)?;
    if opened_identity(&file)? != before
        || source_identity(&unsafe_metadata(path)?)? != before
        || u64::try_from(bytes.len()).ok() != Some(before.length)
    {
        return Err(UNSAFE);
    }
    Ok((bytes, before))
}

fn same_file(left: SourceIdentity, right: SourceIdentity) -> bool {
    #[cfg(unix)]
    {
        left.device == right.device && left.inode == right.inode
    }
    #[cfg(not(unix))]
    {
        left == right
    }
}

fn read_prefix(path: &Path, length: Option<u64>) -> ReadResult<(Vec<u8>, SourceIdentity)> {
    let metadata = unsafe_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(UNSAFE);
    }
    let before = source_identity(&metadata)?;
    let limit = length.unwrap_or(before.length);
    if limit > MAX_SOURCE_BYTES || before.length < limit {
        return Err(UNSAFE);
    }
    let mut file = File::open(path).map_err(|_| UNSAFE)?;
    if !same_file(opened_identity(&file)?, before) {
        return Err(UNSAFE);
    }
    let mut bytes = Vec::new();
    (&mut file).take(limit).read_to_end(&mut bytes).map_err(|_| UNSAFE)?;
    if bytes.len() as u64 != limit
        || !same_file(opened_identity(&file)?, before)
        || !same_file(source_identity(&unsafe_metadata(path)?)?, before)
    {
        return Err(UNSAFE);
    }
    Ok((bytes, before))
}

fn plain_directory(path: &Path, error: Error) -> ReadResult<()> {
    let plain = fs::symlink_metadata(path).map_err(|_| error)?.file_type().is_dir();
    plain.then_some(()).ok_or(error)
}
