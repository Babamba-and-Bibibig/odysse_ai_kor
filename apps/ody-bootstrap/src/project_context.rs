//! Read-only project and canonical-cycle context resolution for surviving CLI adapters.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ody_application::services::control_boundary_service::ControlBoundaryService;

type ContextResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

const BOOTSTRAP_MARKER_PATHS: [&str; 6] = [
    "Cargo.toml",
    "Cargo.lock",
    "starter.md",
    "JOB_CYCLE_FLOW.md",
    "apps/ody-bootstrap/Cargo.toml",
    "systems/project-system/Cargo.toml",
];

#[cfg(test)]
thread_local! {
    static TEST_EXECUTABLE: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

pub(crate) fn current_executable() -> std::io::Result<PathBuf> {
    #[cfg(test)]
    if let Some(executable) = TEST_EXECUTABLE.with(|stored| stored.borrow().clone()) {
        return Ok(executable);
    }
    std::env::current_exe()
}

#[cfg(test)]
pub(crate) fn with_test_executable<T>(executable: &Path, action: impl FnOnce() -> T) -> T {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            TEST_EXECUTABLE.with(|stored| {
                stored.borrow_mut().take();
            });
        }
    }
    TEST_EXECUTABLE.with(|stored| {
        assert!(stored.borrow_mut().replace(executable.to_path_buf()).is_none());
    });
    let _guard = Guard;
    action()
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct VerifiedBootstrapRoot {
    path: PathBuf,
}

impl VerifiedBootstrapRoot {
    pub(crate) fn as_path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ProjectRoot {
    path: PathBuf,
}

impl ProjectRoot {
    pub(crate) fn as_path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct VerifiedProjectRoots {
    bootstrap_root: VerifiedBootstrapRoot,
    project_root: ProjectRoot,
}

impl VerifiedProjectRoots {
    pub(crate) fn bootstrap_root(&self) -> &VerifiedBootstrapRoot {
        &self.bootstrap_root
    }

    pub(crate) fn project_root(&self) -> &ProjectRoot {
        &self.project_root
    }
}

pub(crate) fn resolve_bootstrap_root(input: &str) -> ContextResult<VerifiedBootstrapRoot> {
    let executable = current_executable()
        .map_err(|error| format!("현재 실행파일을 확인할 수 없습니다: {error}"))?;
    resolve_bootstrap_root_for_executable(input, &executable)
}

/// An installed hook is identified by its canonical root and receipt-backed
/// executable, never by mutable source or documentation filenames.
pub(crate) fn resolve_installed_bootstrap_root(input: &str) -> ContextResult<VerifiedBootstrapRoot> {
    let executable = current_executable()
        .map_err(|error| format!("현재 실행파일을 확인할 수 없습니다: {error}"))?;
    resolve_bootstrap_location(input, &executable)
}

pub(crate) fn resolve_installed_project_roots(input: &str) -> ContextResult<VerifiedProjectRoots> {
    resolve_project_roots_from_bootstrap(resolve_installed_bootstrap_root(input)?)
}

/// First setup still requires the source checkout. Existing installation
/// management validates the receipt in ProjectCodexHookManager instead, so a
/// candidate can be planned before renamed release files have been applied.
pub(crate) fn resolve_hook_management_root(input: &str) -> ContextResult<VerifiedBootstrapRoot> {
    let root = resolve_installed_bootstrap_root(input)?;
    let receipt = root.as_path().join(".xavi/codex-hooks/receipt.json");
    match fs::symlink_metadata(receipt) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            for relative_path in BOOTSTRAP_MARKER_PATHS {
                require_bootstrap_marker(root.as_path(), relative_path)?;
            }
        }
        Err(error) => return Err(error.into()),
        Ok(_) => {} // The manager must validate the receipt before any operation.
    }
    Ok(root)
}

#[cfg(test)]
pub(crate) fn resolve_bootstrap_root_with_executable(
    input: &str,
    executable: &Path,
) -> ContextResult<VerifiedBootstrapRoot> {
    resolve_bootstrap_root_for_executable(input, executable)
}

fn resolve_bootstrap_root_for_executable(
    input: &str,
    executable: &Path,
) -> ContextResult<VerifiedBootstrapRoot> {
    let root = resolve_bootstrap_location(input, executable)?;
    for relative_path in BOOTSTRAP_MARKER_PATHS {
        require_bootstrap_marker(root.as_path(), relative_path)?;
    }
    Ok(root)
}

fn resolve_bootstrap_location(
    input: &str,
    executable: &Path,
) -> ContextResult<VerifiedBootstrapRoot> {
    let bootstrap_path = fs::canonicalize(input)
        .map_err(|error| format!("cannot resolve BootstrapRoot path {input:?}: {error}"))?;
    require_named_plain_directory(&bootstrap_path, "BootstrapRoot")?;
    require_exact_git_top_level(&bootstrap_path, "BootstrapRoot")?;

    let ody_path = bootstrap_path.join(".xavi");
    require_named_plain_directory(&ody_path, "BootstrapRoot .xavi 디렉터리")?;
    let executable_path = fs::canonicalize(executable).map_err(|error| {
        format!("cannot resolve current executable path {}: {error}", executable.display())
    })?;
    require_named_plain_file(&executable_path, "현재 실행파일")?;
    let development_bin_root = bootstrap_path.join("target");
    let installed_bin_root = bootstrap_path.join(".xavi/codex-hooks/bin");
    if !is_strict_descendant(&executable_path, &development_bin_root)
        && !is_strict_descendant(&executable_path, &installed_bin_root)
    {
        return Err(format!(
            "current executable must resolve below BootstrapRoot/target or BootstrapRoot/.xavi/codex-hooks/bin: {}",
            executable_path.display()
        )
        .into());
    }

    Ok(VerifiedBootstrapRoot { path: bootstrap_path })
}

pub(crate) fn resolve_project_roots(input: &str) -> ContextResult<VerifiedProjectRoots> {
    resolve_project_roots_from_bootstrap(resolve_bootstrap_root(input)?)
}

#[cfg(test)]
pub(crate) fn resolve_project_roots_with_executable(
    input: &str,
    executable: &Path,
) -> ContextResult<VerifiedProjectRoots> {
    resolve_project_roots_from_bootstrap(resolve_bootstrap_root_with_executable(input, executable)?)
}

fn resolve_project_roots_from_bootstrap(
    bootstrap_root: VerifiedBootstrapRoot,
) -> ContextResult<VerifiedProjectRoots> {
    let expected_project_path = bootstrap_root.as_path().join("project");
    require_named_plain_directory(&expected_project_path, "ProjectRoot")?;
    let project_path = fs::canonicalize(&expected_project_path).map_err(|error| {
        format!(
            "cannot resolve exact BootstrapRoot/project directory {}: {error}",
            expected_project_path.display()
        )
    })?;
    if project_path != expected_project_path {
        return Err(format!(
            "ProjectRoot must resolve to the exact BootstrapRoot/project path: expected {}, resolved {}",
            expected_project_path.display(),
            project_path.display()
        )
        .into());
    }
    if project_path == bootstrap_root.as_path() {
        return Err("ProjectRoot must be canonically distinct from BootstrapRoot".into());
    }
    require_named_plain_directory(&project_path.join(".git"), "ProjectRoot .git directory")?;
    require_exact_git_top_level(&project_path, "ProjectRoot")?;

    Ok(VerifiedProjectRoots { bootstrap_root, project_root: ProjectRoot { path: project_path } })
}

pub(crate) fn resolve_cycle_context(
    bootstrap_root: &Path,
    project_root: &Path,
    restart_pointer: &str,
) -> ContextResult<(PathBuf, String)> {
    if restart_pointer.trim().is_empty() {
        return Err("--restart-pointer must be omitted or contain a non-blank value".into());
    }
    resolve_restart_pointer(bootstrap_root, project_root, restart_pointer)
}

fn resolve_restart_pointer(
    bootstrap_root: &Path,
    project_root: &Path,
    restart_pointer: &str,
) -> ContextResult<(PathBuf, String)> {
    let (database, cycle_id) = restart_pointer
        .rsplit_once('#')
        .ok_or("restart pointer must be '<database-path>#<cycle-id>'")?;
    if database.trim().is_empty()
        || cycle_id.trim().is_empty()
        || cycle_id.contains(['/', '\\', '\0'])
        || cycle_id != cycle_id.trim()
    {
        return Err("restart pointer contains an invalid database path or cycle identity".into());
    }
    let supplied_database = Path::new(database);
    if !supplied_database.is_absolute() {
        return Err("restart pointer database path must be absolute".into());
    }
    let ody_directory = bootstrap_root.join(".xavi");
    let state_root = ody_directory.join("cycles");
    let cycle_directory = state_root.join(cycle_id);
    for directory in [&ody_directory, &state_root, &cycle_directory] {
        require_plain_directory(directory)?;
    }
    let expected_database = cycle_directory.join("canonical.sqlite3");
    let metadata = fs::symlink_metadata(&expected_database)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("restart pointer 정식 데이터베이스 must be one plain file".into());
    }
    let supplied_database = fs::canonicalize(supplied_database)?;
    let expected_database = fs::canonicalize(expected_database)?;
    if supplied_database != expected_database || !expected_database.starts_with(bootstrap_root) {
        return Err("restart pointer does not match the selected BootstrapRoot and cycle".into());
    }
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(&expected_database, cycle_id)?;
    if !snapshot.records().is_empty() {
        let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
        if authority.repository_root() != path_text(project_root, "ProjectRoot")? {
            return Err(
                "restart pointer recovery authority differs from the derived ProjectRoot".into()
            );
        }
    }
    Ok((expected_database, cycle_id.to_owned()))
}

fn require_exact_git_top_level(path: &Path, field: &str) -> ContextResult<()> {
    let output = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|error| format!("cannot inspect {field} Git top-level: {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "{field} must be the top-level of a Git worktree: {}",
            detail.trim_end()
        )
        .into());
    }
    let reported = std::str::from_utf8(&output.stdout)
        .map_err(|error| format!("{field} Git top-level is not valid UTF-8: {error}"))?;
    let reported = reported.trim_end_matches(['\r', '\n']);
    if reported.is_empty() || reported.contains(['\r', '\n']) {
        return Err(format!("git returned an invalid {field} top-level path").into());
    }
    let reported = fs::canonicalize(reported)
        .map_err(|error| format!("cannot resolve reported {field} Git top-level: {error}"))?;
    if reported != path {
        return Err(format!(
            "{field} must be the exact Git top-level: supplied {}, reported {}",
            path.display(),
            reported.display()
        )
        .into());
    }
    Ok(())
}

fn require_bootstrap_marker(root: &Path, relative_path: &str) -> ContextResult<()> {
    // A code-only recipient update preserves the user's previous document name.
    // Fall back only for absence; a present invalid current path must still fail.
    let relative_path = if relative_path == "JOB_CYCLE_FLOW.md"
        && matches!(fs::symlink_metadata(root.join(relative_path)), Err(error)
            if error.kind() == std::io::ErrorKind::NotFound)
    {
        "WORKFLOW.md"
    } else {
        relative_path
    };
    let marker_path = root.join(relative_path);
    require_named_plain_file(&marker_path, &format!("BootstrapRoot marker {relative_path:?}"))?;
    let resolved_path = fs::canonicalize(&marker_path).map_err(|error| {
        format!("cannot resolve BootstrapRoot marker {}: {error}", marker_path.display())
    })?;
    if resolved_path != marker_path {
        return Err(format!(
            "BootstrapRoot marker must resolve to its exact direct path: expected {}, resolved {}",
            marker_path.display(),
            resolved_path.display()
        )
        .into());
    }
    Ok(())
}

fn require_named_plain_directory(path: &Path, field: &str) -> ContextResult<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect {field} {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(
            format!("{field} must be one plain non-symlink directory: {}", path.display()).into()
        );
    }
    Ok(())
}

fn require_named_plain_file(path: &Path, field: &str) -> ContextResult<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect {field} {}: {error}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "{field} must be one plain non-symlink regular file: {}",
            path.display()
        )
        .into());
    }
    Ok(())
}

fn is_strict_descendant(path: &Path, root: &Path) -> bool {
    path.strip_prefix(root).is_ok_and(|relative| !relative.as_os_str().is_empty())
}

fn require_plain_directory(path: &Path) -> ContextResult<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!(
            "프로젝트 싸이클 state 경로는 일반 디렉터리 하나여야 합니다: {}",
            path.display()
        )
        .into());
    }
    Ok(())
}

fn path_text<'a>(path: &'a Path, field: &str) -> ContextResult<&'a str> {
    path.to_str().ok_or_else(|| format!("{field} must be valid UTF-8").into())
}
