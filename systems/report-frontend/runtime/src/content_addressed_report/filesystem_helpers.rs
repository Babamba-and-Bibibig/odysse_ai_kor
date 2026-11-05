use std::fs::{self, File};
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ody_domain::canonical_evidence::Sha256Digest;

use crate::private_filesystem::{create_directory, create_file};
use crate::project_report_runtime::{ProjectReportRuntimeError, ProjectReportRuntimeResult};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

pub(super) fn exact_names(directory: &Path, expected: &[&str]) -> ProjectReportRuntimeResult<()> {
    let mut observed = fs::read_dir(directory)?
        .map(|entry| {
            entry?
                .file_name()
                .into_string()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 report name"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    observed.sort();
    let mut expected = expected.iter().map(ToString::to_string).collect::<Vec<_>>();
    expected.sort();
    if observed != expected {
        return Err(integrity(format!(
            "report directory has partial or extra entries: {}",
            directory.display()
        )));
    }
    Ok(())
}

pub(super) fn verify_hash(
    path: &Path,
    maximum: Option<usize>,
    expected: Sha256Digest,
) -> ProjectReportRuntimeResult<Vec<u8>> {
    let bytes = read_plain(path, maximum)?;
    let observed = Sha256Digest::of_payload(&bytes);
    if observed != expected {
        return Err(integrity(format!("report hash mismatch for {}", path.display())));
    }
    Ok(bytes)
}

pub(super) fn read_plain(
    path: &Path,
    maximum: Option<usize>,
) -> ProjectReportRuntimeResult<Vec<u8>> {
    let before = fs::symlink_metadata(path)?;
    require_file_metadata(&before, "report file")?;
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    let maximum = maximum.map(u64::try_from).transpose()
        .map_err(|_| invalid("report file byte limit is not representable"))?;
    if !opened.is_file() || !same_file_identity(&before, &opened) || maximum.is_some_and(|limit| opened.len() > limit) {
        return Err(unsafe_path(format!(
            "report file changed identity or is not a bounded regular file: {}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    if let Some(maximum) = maximum {
        Read::by_ref(&mut file).take(maximum.saturating_add(1)).read_to_end(&mut bytes)?;
    } else {
        file.read_to_end(&mut bytes)?;
    }
    let byte_length = u64::try_from(bytes.len()).map_err(|_| invalid("report byte count overflow"))?;
    if bytes.is_empty()
        || maximum.is_some_and(|limit| byte_length > limit)
    {
        return Err(invalid(format!(
            "report file is empty or exceeds its byte limit: {}",
            path.display()
        )));
    }
    let after = fs::symlink_metadata(path)?;
    require_file_metadata(&after, "report file after readback")?;
    if !same_file_identity(&opened, &after) {
        return Err(unsafe_path(format!(
            "report file changed identity during readback: {}",
            path.display()
        )));
    }
    Ok(bytes)
}

pub(super) fn write_new(path: &Path, bytes: &[u8]) -> ProjectReportRuntimeResult<()> {
    let mut file = create_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn ensure_directory(
    path: &Path,
    parent: &Path,
    label: &str,
) -> ProjectReportRuntimeResult<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => require_directory(path, label),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            create_directory(path)?;
            require_directory(path, label)?;
            sync_directory(parent)
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) fn require_directory(path: &Path, label: &str) -> ProjectReportRuntimeResult<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(unsafe_path(format!("{label} must be one plain directory")));
    }
    Ok(())
}

pub(super) fn require_file(path: &Path, label: &str) -> ProjectReportRuntimeResult<()> {
    let metadata = fs::symlink_metadata(path)?;
    require_file_metadata(&metadata, label)
}

fn require_file_metadata(metadata: &fs::Metadata, label: &str) -> ProjectReportRuntimeResult<()> {
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(unsafe_path(format!("{label} must be one plain regular file")));
    }
    Ok(())
}

#[cfg(unix)]
fn same_file_identity(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    left.dev() == right.dev() && left.ino() == right.ino() && left.len() == right.len()
}

#[cfg(not(unix))]
fn same_file_identity(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.len() == right.len() && left.modified().ok() == right.modified().ok()
}

pub(super) fn path_exists(path: &Path) -> ProjectReportRuntimeResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn sync_directory(path: &Path) -> ProjectReportRuntimeResult<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

pub(super) struct OwnedStage {
    pub(super) path: PathBuf,
    armed: bool,
}

impl OwnedStage {
    pub(super) fn create(parent: &Path) -> ProjectReportRuntimeResult<Self> {
        for _ in 0..64 {
            let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(".stage-{}-{sequence}", std::process::id()));
            match create_directory(&path) {
                Ok(()) => return Ok(Self { path, armed: true }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(protocol("cannot allocate a unique publication staging directory"))
    }

    pub(super) fn cleanup(&mut self) -> ProjectReportRuntimeResult<()> {
        require_directory(&self.path, "owned publication staging directory")?;
        fs::remove_dir_all(&self.path)?;
        self.armed = false;
        if let Some(parent) = self.path.parent() {
            sync_directory(parent)?;
        }
        Ok(())
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for OwnedStage {
    fn drop(&mut self) {
        if self.armed && require_directory(&self.path, "owned staging cleanup").is_ok() {
            let _ = fs::remove_dir_all(&self.path);
            if let Some(parent) = self.path.parent() {
                let _ = sync_directory(parent);
            }
        }
    }
}

pub(super) struct OwnedFile {
    pub(super) path: PathBuf,
    armed: bool,
}

impl OwnedFile {
    pub(super) fn write(
        parent: &Path,
        prefix: &str,
        bytes: &[u8],
    ) -> ProjectReportRuntimeResult<Self> {
        for _ in 0..64 {
            let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!("{prefix}-{}-{sequence}", std::process::id()));
            match create_file(&path) {
                Ok(mut file) => {
                    let guard = Self { path, armed: true };
                    file.write_all(bytes)?;
                    file.sync_all()?;
                    return Ok(guard);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(protocol("cannot allocate a unique current-pointer staging file"))
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for OwnedFile {
    fn drop(&mut self) {
        if self.armed && require_file(&self.path, "owned pointer cleanup").is_ok() {
            let _ = fs::remove_file(&self.path);
            if let Some(parent) = self.path.parent() {
                let _ = sync_directory(parent);
            }
        }
    }
}

fn invalid(message: impl Into<String>) -> ProjectReportRuntimeError {
    ProjectReportRuntimeError::InvalidInput(message.into())
}

pub(super) fn unsafe_path(message: impl Into<String>) -> ProjectReportRuntimeError {
    ProjectReportRuntimeError::UnsafePath(message.into())
}

pub(super) fn integrity(message: impl Into<String>) -> ProjectReportRuntimeError {
    ProjectReportRuntimeError::Integrity(message.into())
}

fn protocol(message: impl Into<String>) -> ProjectReportRuntimeError {
    ProjectReportRuntimeError::Protocol(message.into())
}
