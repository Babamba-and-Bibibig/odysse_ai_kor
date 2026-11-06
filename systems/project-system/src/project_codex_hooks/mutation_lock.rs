//! Kernel ownership plus a legacy-compatible marker. No elapsed-time stale-lock guesses.
use super::*;
use crate::project_codex_hook_config::{random_token, sync_directory, write_new_private_file};
use fs2::FileExt;
use std::collections::HashSet;
use std::sync::{Condvar, LazyLock, Mutex};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

static PROCESS_LOCK: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(|| Mutex::new(HashSet::new()));
static PROCESS_CHANGED: Condvar = Condvar::new();
const MARKER: &str = "ody.hook-mutation-lease.v1:";

pub(super) struct ProjectHookMutationLock {
    _lease: File,
    _process: ProcessReservation,
    path: PathBuf,
    marker: Vec<u8>,
}

struct ProcessReservation(PathBuf);
impl ProcessReservation {
    fn acquire(root: &Path, wait: bool) -> ProjectCodexHooksResult<Self> {
        let mut roots = PROCESS_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while roots.contains(root) {
            if !wait { return Err(busy("in-process owner")); }
            roots = PROCESS_CHANGED.wait(roots).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        roots.insert(root.to_owned());
        Ok(Self(root.to_owned()))
    }
}
impl Drop for ProcessReservation {
    fn drop(&mut self) {
        PROCESS_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&self.0);
        PROCESS_CHANGED.notify_all();
    }
}

fn busy(owner: &str) -> ProjectCodexHooksError {
    ProjectCodexHooksError { kind: ProjectCodexHooksErrorKind::MutationBusy,
        detail: format!("another hook setup, rebind, disable, or rollback mutation is already in progress ({owner})") }
}

fn private_file(path: &Path) -> ProjectCodexHooksResult<fs::Metadata> {
    let metadata = fs::symlink_metadata(path).map_err(unavailable)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(invalid_state("hook mutation lease must be one plain file"));
    }
    #[cfg(unix)]
    if metadata.nlink() != 1 || metadata.mode() & 0o077 != 0
        || metadata.uid() != fs::metadata(path.parent().unwrap()).map_err(unavailable)?.uid()
    {
        return Err(invalid_state("hook mutation lease must be private and singly linked"));
    }
    Ok(metadata)
}

impl ProjectHookMutationLock {
    pub(super) fn acquire(root: &Path) -> ProjectCodexHooksResult<Self> {
        Self::with_process(root, ProcessReservation::acquire(root, true)?)
    }

    /// Recovery must never wait for another in-process preparation to finish.
    pub(super) fn try_acquire(root: &Path) -> ProjectCodexHooksResult<Self> {
        Self::with_process(root, ProcessReservation::acquire(root, false)?)
    }

    fn with_process(root: &Path, process: ProcessReservation) -> ProjectCodexHooksResult<Self> {
        let directory = root.join(".xavi");
        // This inode is persistent: unlinking it could split kernel ownership between processes.
        let lease_path = directory.join(".codex-hooks-mutation.lease");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let lease = match options.open(&lease_path) {
            Ok(file) => { file.sync_all().map_err(unavailable)?; sync_directory(&directory)?; file }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                private_file(&lease_path)?;
                OpenOptions::new().read(true).write(true).open(&lease_path).map_err(unavailable)?
            }
            Err(error) => return Err(unavailable(error)),
        };
        let metadata = private_file(&lease_path)?;
        #[cfg(unix)]
        {
            let opened = lease.metadata().map_err(unavailable)?;
            if (metadata.dev(), metadata.ino()) != (opened.dev(), opened.ino()) {
                return Err(invalid_state("hook mutation lease changed while opening"));
            }
        }
        match lease.try_lock_exclusive() {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Err(busy("kernel lease owner")),
            Err(error) => return Err(unavailable(error)),
        }
        let path = directory.join(".codex-hooks-mutation.lock");
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                // Only a complete marker from this lease protocol can prove abandoned ownership.
                let bytes = read_plain_file(&path, 256).map_err(|_| busy("unreadable legacy marker"))?;
                let known = std::str::from_utf8(&bytes).ok().and_then(|s| s.strip_prefix(MARKER))
                    .is_some_and(|nonce| require_hex("mutation nonce", nonce).is_ok());
                if !known { return Err(busy("unrecognized legacy marker")); }
                private_file(&path)?;
                fs::remove_file(&path).map_err(unavailable)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(unavailable(error)),
        }
        let nonce = random_token()?;
        let marker = format!("{MARKER}{nonce}").into_bytes();
        let temporary = directory.join(format!(".hook-mutation-{nonce}"));
        write_new_private_file(&temporary, &marker, 0o600)?;
        let published = fs::hard_link(&temporary, &path);
        let _ = fs::remove_file(&temporary);
        match published {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Err(busy("marker publication race")),
            Err(error) => return Err(unavailable(error)),
        }
        let guard = Self { _process: process, _lease: lease, path, marker };
        sync_directory(&directory)?;
        Ok(guard)
    }
}

impl Drop for ProjectHookMutationLock {
    fn drop(&mut self) {
        if read_plain_file(&self.path, 256).is_ok_and(|bytes| bytes == self.marker) {
            let _ = fs::remove_file(&self.path);
        }
        // Other threads may fork between open and close. Explicit unlock releases our
        // completed ownership even while a child briefly retains a duplicated descriptor.
        let _ = FileExt::unlock(&self._lease);
    }
}
