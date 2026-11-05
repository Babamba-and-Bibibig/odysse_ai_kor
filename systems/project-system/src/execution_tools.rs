//! Execution-file lookup shared by input capture, scope checks and the managed runner.
//! It inspects only the supplied path or ordered PATH candidates; it never runs a tool.

use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};

/// Both names are needed: shims and virtual environments can depend on the invoked path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Executable {
    /// Absolute invocation path, retaining its final symlink and executable name.
    pub invocation: PathBuf,
    /// Actual file whose bytes are captured as verification input.
    pub target: PathBuf,
}

impl Executable {
    /// Rechecks the link immediately before use without another PATH selection.
    pub fn check_target(&self) -> Result<(), String> {
        let current = inspect(self.invocation.clone())?;
        if current != *self {
            return Err(format!("execution tool changed: {}", self.invocation.display()));
        }
        Ok(())
    }
}

fn inspect(invocation: PathBuf) -> Result<Executable, String> {
    let target = invocation
        .canonicalize()
        .map_err(|error| format!("cannot resolve executable {}: {error}", invocation.display(),))?;
    let metadata = fs::metadata(&target)
        .map_err(|error| format!("cannot inspect executable {}: {error}", invocation.display(),))?;
    if !metadata.is_file() {
        return Err(format!("executable is not a regular file: {}", invocation.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(format!(
                "executable has no execution permission: {}",
                invocation.display()
            ));
        }
    }
    Ok(Executable { invocation, target })
}

/// Resolves literal paths or a name in the caller's explicit PATH. Relative PATH entries,
/// including empty entries, use `cwd`. No ambient PATH, HOME or installation prefix is added.
pub fn resolve(
    cwd: &Path,
    program: &str,
    search_path: Option<&OsStr>,
) -> Result<Executable, String> {
    if program.is_empty() || program.contains('\0') || !cwd.is_absolute() {
        return Err("executable lookup requires a nonempty literal program and absolute cwd".into());
    }
    let supplied = Path::new(program);
    if supplied.is_absolute() {
        return inspect(supplied.to_path_buf());
    }
    if program.contains('/') || search_path.is_none() {
        return inspect(cwd.join(supplied));
    }
    let mut unusable = None;
    for directory in std::env::split_paths(search_path.expect("checked explicit PATH")) {
        let candidate =
            if directory.is_absolute() { directory } else { cwd.join(directory) }.join(program);
        match inspect(candidate.clone()) {
            Ok(executable) => return Ok(executable),
            Err(error) => {
                if fs::symlink_metadata(&candidate)
                    .map_or_else(|error| error.kind() != std::io::ErrorKind::NotFound, |_| true)
                {
                    unusable = Some(error);
                }
            }
        }
    }
    Err(unusable
        .unwrap_or_else(|| format!("executable {program:?} was not found in the explicit PATH")))
}

/// Reuse an already resolved invocation when checking the host-selected tool identity.
pub(crate) fn matches_path_tool(
    executable: &Executable,
    cwd: &Path,
    name: &str,
    search_path: Option<&OsStr>,
) -> bool {
    let Some(search_path) = search_path else { return false };
    resolve(cwd, name, Some(search_path))
        .is_ok_and(|selected| same_file(&executable.target, &selected.target))
}

pub(crate) fn same_file(a: &Path, b: &Path) -> bool {
    if a.canonicalize().ok().zip(b.canonicalize().ok()).is_some_and(|(a, b)| a == b) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (fs::metadata(a), fs::metadata(b)) {
            return a.dev() == b.dev() && a.ino() == b.ino();
        }
    }
    false
}
