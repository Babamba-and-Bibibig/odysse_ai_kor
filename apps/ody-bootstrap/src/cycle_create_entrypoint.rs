//! Prepares one empty canonical cycle for actual Codex hook binding.

use std::error::Error;
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

type CliResult<T> = Result<T, Box<dyn Error + Send + Sync>>;


pub(crate) fn prepare_empty_cycle(repository_root: &Path, cycle_id: &str) -> CliResult<PathBuf> {
    validate_cycle_id(cycle_id)?;
    let database_path = ensure_cycle_database(repository_root, cycle_id)?;
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(&database_path, cycle_id)?;
    if !snapshot.records().is_empty() {
        return Err("cycle create only accepts an empty prepared canonical database".into());
    }
    Ok(database_path)
}

fn ensure_cycle_database(repository_root: &Path, cycle_id: &str) -> CliResult<PathBuf> {
    let ody_root = repository_root.join(".xavi");
    ensure_plain_directory(&ody_root)?;
    let cycles_root = ody_root.join("cycles");
    ensure_plain_directory(&cycles_root)?;
    let cycle_directory = cycles_root.join(cycle_id);
    ensure_plain_directory(&cycle_directory)?;
    let database_path = cycle_directory.join("canonical.sqlite3");
    match fs::symlink_metadata(&database_path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err("canonical database path must be absent or one plain file".into());
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let _store =
                ody_evidence_db::CanonicalEvidenceStoreFactory.create_new(&database_path)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(fs::canonicalize(database_path)?)
}

fn ensure_plain_directory(path: &Path) -> CliResult<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(format!("cycle state path must be one plain directory: {}", path.display()).into())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(false);
            #[cfg(unix)]
            builder.mode(0o700);
            builder.create(path)?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

fn validate_cycle_id(value: &str) -> CliResult<()> {
    if value.trim().is_empty()
        || value != value.trim()
        || value.contains(['/', '\\', '\0'])
        || value == "."
        || value == ".."
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err("cycle identity must be non-blank and path-safe".into());
    }
    Ok(())
}
