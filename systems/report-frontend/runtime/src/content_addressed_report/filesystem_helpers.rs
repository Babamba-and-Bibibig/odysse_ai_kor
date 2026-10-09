use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ody_domain::canonical_evidence::Sha256Digest;

use crate::project_report_runtime::{ProjectReportRuntimeError, ProjectReportRuntimeResult};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

pub(super) fn exact_names(directory: &Path, expected: &[&str]) -> ProjectReportRuntimeResult<()> {
    let mut observed = fs::read_dir(directory)?
        .map(|entry| {
            entry?
                .file_name()
                .into_string()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "보고서 이름이 UTF-8이 아닙니다"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    observed.sort();
    let mut expected = expected.iter().map(ToString::to_string).collect::<Vec<_>>();
    expected.sort();
    if observed != expected {
        return Err(integrity(format!(
            "보고서 디렉터리에 누락되거나 추가된 항목이 있습니다: {}",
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
        return Err(integrity(format!("{}의 보고서 해시가 일치하지 않습니다", path.display())));
    }
    Ok(bytes)
}

pub(super) fn read_plain(
    path: &Path,
    maximum: Option<usize>,
) -> ProjectReportRuntimeResult<Vec<u8>> {
    let before = fs::symlink_metadata(path)?;
    require_file_metadata(&before, "보고서 파일")?;
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    let maximum = maximum.map(u64::try_from).transpose()
        .map_err(|_| invalid("보고서 파일 바이트 한도를 표현할 수 없습니다"))?;
    if !opened.is_file() || !same_file_identity(&before, &opened) || maximum.is_some_and(|limit| opened.len() > limit) {
        return Err(unsafe_path(format!(
            "보고서 파일 식별 정보가 변경됐거나 크기 제한 내 일반 파일이 아닙니다: {}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    if let Some(maximum) = maximum {
        Read::by_ref(&mut file).take(maximum.saturating_add(1)).read_to_end(&mut bytes)?;
    } else {
        file.read_to_end(&mut bytes)?;
    }
    let byte_length = u64::try_from(bytes.len()).map_err(|_| invalid("보고서 바이트 개수 범위 초과"))?;
    if bytes.is_empty()
        || maximum.is_some_and(|limit| byte_length > limit)
    {
        return Err(invalid(format!(
            "보고서 파일이 비어 있거나 바이트 한도를 초과합니다: {}",
            path.display()
        )));
    }
    let after = fs::symlink_metadata(path)?;
    require_file_metadata(&after, "재조회 후 보고서 파일")?;
    if !same_file_identity(&opened, &after) {
        return Err(unsafe_path(format!(
            "재조회 중 보고서 파일 식별 정보가 변경됐습니다: {}",
            path.display()
        )));
    }
    Ok(bytes)
}

pub(super) fn write_new(path: &Path, bytes: &[u8]) -> ProjectReportRuntimeResult<()> {
    let mut file = OpenOptions::new().create_new(true).write(true).open(path)?;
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
            fs::create_dir(path)?;
            require_directory(path, label)?;
            sync_directory(parent)
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) fn require_directory(path: &Path, label: &str) -> ProjectReportRuntimeResult<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(unsafe_path(format!("{label}은 일반 디렉터리 하나여야 합니다")));
    }
    Ok(())
}

pub(super) fn require_file(path: &Path, label: &str) -> ProjectReportRuntimeResult<()> {
    let metadata = fs::symlink_metadata(path)?;
    require_file_metadata(&metadata, label)
}

fn require_file_metadata(metadata: &fs::Metadata, label: &str) -> ProjectReportRuntimeResult<()> {
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(unsafe_path(format!("{label}은 일반 파일 하나여야 합니다")));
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
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path, armed: true }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(protocol("고유한 게시본 준비 디렉터리를 할당할 수 없습니다"))
    }

    pub(super) fn cleanup(&mut self) -> ProjectReportRuntimeResult<()> {
        require_directory(&self.path, "소유한 게시본 준비 디렉터리")?;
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
        if self.armed && require_directory(&self.path, "소유한 준비 영역 정리").is_ok() {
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
            match OpenOptions::new().create_new(true).write(true).open(&path) {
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
        Err(protocol("고유한 현재 포인터 준비 파일을 할당할 수 없습니다"))
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for OwnedFile {
    fn drop(&mut self) {
        if self.armed && require_file(&self.path, "소유한 포인터 정리").is_ok() {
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
