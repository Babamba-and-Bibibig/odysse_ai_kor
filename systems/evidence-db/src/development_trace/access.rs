//! Each SQLite operation owns a short lock independently of its connection lifetime.

use fs2::FileExt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

thread_local! {
    static DEADLINE: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
}

/// Bound all supplementary lock waits for one hook, including later operations on the same thread.
#[must_use]
pub struct TraceAccessBudget(Option<std::time::Instant>, std::marker::PhantomData<std::rc::Rc<()>>);

impl TraceAccessBudget {
    /// Starts a thread-local deadline. Nested callers retain the earliest deadline.
    pub fn new(duration: std::time::Duration) -> Self {
        let end = std::time::Instant::now() + duration;
        let old = DEADLINE
            .with(|slot| slot.replace(Some(slot.get().map_or(end, |prior| prior.min(end)))));
        Self(old, std::marker::PhantomData)
    }
}

impl Drop for TraceAccessBudget {
    fn drop(&mut self) {
        DEADLINE.with(|slot| slot.set(self.0));
    }
}

pub(super) fn hook_budget_active() -> bool {
    DEADLINE.with(|slot| slot.get().is_some())
}

pub(super) struct Guard(File);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

fn locked(file: File, exclusive: bool) -> io::Result<Guard> {
    if let Some(deadline) = DEADLINE.with(|slot| slot.get()) {
        loop {
            let result = if exclusive {
                FileExt::try_lock_exclusive(&file)
            } else {
                FileExt::try_lock_shared(&file)
            };
            match result {
                Ok(()) => break,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(io::Error::new(
                            ErrorKind::TimedOut,
                            "supplementary observation lock exceeded this hook’s budget",
                        ));
                    }
                    std::thread::sleep(remaining.min(std::time::Duration::from_millis(2)));
                }
                Err(e) => return Err(e),
            }
        }
    } else if exclusive {
        FileExt::lock_exclusive(&file)?;
    } else {
        FileExt::lock_shared(&file)?;
    }
    Ok(Guard(file))
}

fn lock_path(db: &Path) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push(".access-lock");
    name.into()
}

fn open_lock(path: &Path, create: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    if create {
        options.write(true).create(true);
    }
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options.open(path)
}

fn check_file(file: &File, path: &Path) -> io::Result<()> {
    let meta = file.metadata()?;
    let named = fs::symlink_metadata(path)?;
    if !meta.is_file() || !named.is_file() {
        return Err(io::Error::other("trace access lock must be a regular file"));
    }
    #[cfg(unix)]
    if meta.nlink() != 1
        || meta.mode() & 0o077 != 0
        || (meta.dev(), meta.ino()) != (named.dev(), named.ino())
    {
        return Err(io::Error::other("trace access lock is not private or was replaced"));
    }
    Ok(())
}

fn directory(path: &Path) -> io::Result<File> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x02000000); // FILE_FLAG_BACKUP_SEMANTICS for a directory handle.
    }
    options.open(parent)
}

pub(super) fn acquire(db: &Path, exclusive: bool) -> io::Result<Guard> {
    let path = lock_path(db);
    let file = match open_lock(&path, false) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // A legacy reader never creates a lock file. The first writer waits
            // for its directory read lock before publishing the permanent lock.
            let parent = locked(directory(db)?, exclusive)?;
            let f = match open_lock(&path, exclusive) {
                Ok(f) => f,
                Err(e) if !exclusive && e.kind() == ErrorKind::NotFound => return Ok(parent),
                Err(e) => return Err(e),
            };
            let guard = locked(f, exclusive)?;
            check_file(&guard.0, &path)?;
            return Ok(guard);
        }
        Err(e) => return Err(e),
    };
    let guard = locked(file, exclusive)?;
    check_file(&guard.0, &path)?;
    Ok(guard)
}
