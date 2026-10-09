//! Bootstrap-owned persistence for one explicit, filesystem-safe project name.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write as _};
use std::path::{Component, Path, PathBuf};

const STATE_DIRECTORY: &str = ".xavi";
const PROJECTS_DIRECTORY: &str = "projects";
const PROJECT_DIRECTORY: &str = "project";
const SESSIONS_DIRECTORY: &str = "sessions";
const CYCLES_DIRECTORY: &str = "cycles";
const PROFILE_FILE: &str = "profile.json";
const HTML_REPORT_DIRECTORY: &str = "html-report";
const LEGACY_PROJECT_REPORT_DIRECTORY: &str = "project-report";
const STAGED_PROJECT_DIRECTORY: &str = ".project-profile-stage";
const MAX_PROFILE_BYTES: usize = 64 * 1024;

/// Exact wire-format identifier for a Bootstrap-owned project profile.
pub const PROJECT_PROFILE_FORMAT_IDENTIFIER: &str = "xavi.bootstrap-project-profile.v1";

/// Result type for Bootstrap-owned project-profile connection.
pub type ProjectProfileResult<T> = Result<T, ProjectProfileError>;

/// Outcome of connecting one exact project name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectConnectDisposition {
    /// A new profile directory was readback-verified and committed.
    Connected,
    /// The exact same canonical profile was already durable; no write occurred.
    AlreadyConnected,
}

/// Failure while validating or committing a Bootstrap-owned project profile.
#[derive(Debug)]
pub enum ProjectProfileError {
    /// The caller supplied a value outside the exact v1 contract.
    InvalidInput(String),
    /// A path or filesystem object was aliased, non-plain, or outside its owned boundary.
    UnsafePath(String),
    /// A different project name is already connected.
    Conflict(String),
    /// Existing or staged bytes do not exactly satisfy the v1 profile contract.
    Integrity(String),
    /// A filesystem operation failed.
    Io(io::Error),
}

impl fmt::Display for ProjectProfileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(message) => {
                write!(formatter, "프로젝트 프로필 입력이 올바르지 않습니다: {message}")
            }
            Self::UnsafePath(message) => {
                write!(formatter, "프로젝트 프로필 경로가 안전하지 않습니다: {message}")
            }
            Self::Conflict(message) => write!(formatter, "프로젝트 프로필 충돌: {message}"),
            Self::Integrity(message) => {
                write!(formatter, "프로젝트 프로필 무결성 실패: {message}")
            }
            Self::Io(error) => write!(formatter, "프로젝트 프로필 입출력 실패: {error}"),
        }
    }
}

impl std::error::Error for ProjectProfileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InvalidInput(_)
            | Self::UnsafePath(_)
            | Self::Conflict(_)
            | Self::Integrity(_) => None,
        }
    }
}

impl From<io::Error> for ProjectProfileError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProjectProfileV1 {
    format_identifier: String,
    bootstrap_root: String,
    project_root: String,
    project_name: String,
}

impl ProjectProfileV1 {
    fn expected(roots: &ProjectRoots, project_name: &str) -> ProjectProfileResult<Self> {
        Ok(Self {
            format_identifier: PROJECT_PROFILE_FORMAT_IDENTIFIER.to_owned(),
            bootstrap_root: path_text(&roots.bootstrap_root, "정식 BootstrapRoot")?.to_owned(),
            project_root: path_text(&roots.project_root, "정식 ProjectRoot")?.to_owned(),
            project_name: project_name.to_owned(),
        })
    }

    fn encode(&self) -> ProjectProfileResult<Vec<u8>> {
        let format_identifier = encode_json_string(&self.format_identifier)?;
        let bootstrap_root = encode_json_string(&self.bootstrap_root)?;
        let project_root = encode_json_string(&self.project_root)?;
        let project_name = encode_json_string(&self.project_name)?;
        Ok(format!(
            "{{\"format_identifier\":{format_identifier},\"bootstrap_root\":{bootstrap_root},\
             \"project_root\":{project_root},\"project_name\":{project_name}}}\n"
        )
        .into_bytes())
    }

    fn decode(bytes: &[u8]) -> ProjectProfileResult<Self> {
        let value: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|error| integrity(format!("프로필이 올바른 UTF-8 JSON이 아닙니다: {error}")))?;
        let object =
            value.as_object().ok_or_else(|| integrity("프로필 JSON은 객체 하나여야 합니다"))?;
        let expected_fields =
            ["format_identifier", "bootstrap_root", "project_root", "project_name"];
        if object.len() != expected_fields.len()
            || expected_fields.iter().any(|field| !object.contains_key(*field))
        {
            return Err(integrity("프로필 JSON에는 v1 필드 네 개만 있어야 합니다"));
        }
        let profile = Self {
            format_identifier: json_string_field(object, "format_identifier")?.to_owned(),
            bootstrap_root: json_string_field(object, "bootstrap_root")?.to_owned(),
            project_root: json_string_field(object, "project_root")?.to_owned(),
            project_name: json_string_field(object, "project_name")?.to_owned(),
        };
        if profile.format_identifier != PROJECT_PROFILE_FORMAT_IDENTIFIER {
            return Err(integrity("프로필 형식 식별자가 정확한 v1이 아닙니다"));
        }
        if !is_valid_project_name(&profile.project_name) {
            return Err(integrity("저장된 프로젝트 이름이 정확한 v1 경로 안전 ASCII가 아닙니다"));
        }
        if profile.encode()? != bytes {
            return Err(integrity("프로필 바이트가 정확한 정식 v1 인코딩이 아닙니다"));
        }
        Ok(profile)
    }
}

struct ProjectRoots {
    bootstrap_root: PathBuf,
    project_root: PathBuf,
}

impl ProjectRoots {
    fn resolve(bootstrap_root: &Path) -> ProjectProfileResult<Self> {
        let bootstrap_root = require_exact_canonical_directory(bootstrap_root, "BootstrapRoot")?;
        let project_root = bootstrap_root.join(PROJECT_DIRECTORY);
        let project_root = require_exact_canonical_directory(&project_root, "ProjectRoot")?;
        if project_root.parent() != Some(bootstrap_root.as_path()) {
            return Err(unsafe_path("ProjectRoot가 BootstrapRoot/project의 직속 하위 경로가 아닙니다"));
        }
        Ok(Self { bootstrap_root, project_root })
    }
}

/// Returns the automatic Bootstrap-owned state root for the canonical `ProjectRoot`.
///
/// The project name is always the canonical `ProjectRoot` basename. This function is read-only:
/// it validates the Bootstrap and Project roots but does not require or create `.xavi` state.
pub fn automatic_project_state_root(
    bootstrap_root: impl AsRef<Path>,
) -> ProjectProfileResult<PathBuf> {
    let roots = ProjectRoots::resolve(bootstrap_root.as_ref())?;
    let project_name = automatic_project_name(&roots)?;
    Ok(roots.bootstrap_root.join(STATE_DIRECTORY).join(PROJECTS_DIRECTORY).join(project_name))
}

/// Resolves an existing automatic Bootstrap-owned project state root without mutation.
pub fn resolve_automatic_project_state_root(
    bootstrap_root: impl AsRef<Path>,
) -> ProjectProfileResult<PathBuf> {
    let roots = ProjectRoots::resolve(bootstrap_root.as_ref())?;
    let expected = automatic_project_state_root(&roots.bootstrap_root)?;
    let state_root = require_direct_canonical_directory(
        &roots.bootstrap_root.join(STATE_DIRECTORY),
        &roots.bootstrap_root,
        "BootstrapRoot .xavi 디렉터리",
    )?;
    let projects_root = require_direct_canonical_directory(
        &state_root.join(PROJECTS_DIRECTORY),
        &state_root,
        "BootstrapRoot 프로젝트 디렉터리",
    )?;
    let project_root = require_direct_canonical_directory(
        &expected,
        &projects_root,
        "자동 프로젝트 상태 디렉터리",
    )?;
    Ok(project_root)
}

/// Creates or exactly reuses the automatic Stage 9 report directory for one session and cycle.
///
/// The resulting layout is
/// `.xavi/projects/<ProjectRoot basename>/sessions/<session>/cycles/<cycle>/html-report`.
/// No state is written inside `ProjectRoot`.
pub fn ensure_automatic_cycle_html_report_root(
    bootstrap_root: impl AsRef<Path>,
    project_root: impl AsRef<Path>,
    runtime_session_id: &str,
    triggering_cycle_id: &str,
) -> ProjectProfileResult<PathBuf> {
    validate_hierarchy_component("실행 세션 식별 정보", runtime_session_id)?;
    validate_hierarchy_component("해당 싸이클 식별 정보", triggering_cycle_id)?;
    let roots = ProjectRoots::resolve(bootstrap_root.as_ref())?;
    require_exact_project_root(&roots, project_root.as_ref())?;
    let project_name = automatic_project_name(&roots)?;

    let state_root = ensure_owned_directory(
        &roots.bootstrap_root.join(STATE_DIRECTORY),
        &roots.bootstrap_root,
        "BootstrapRoot .xavi 디렉터리",
    )?;
    let projects_root = ensure_owned_directory(
        &state_root.join(PROJECTS_DIRECTORY),
        &state_root,
        "BootstrapRoot 프로젝트 디렉터리",
    )?;
    let project_state_root = ensure_owned_directory(
        &projects_root.join(project_name),
        &projects_root,
        "자동 프로젝트 상태 디렉터리",
    )?;
    let sessions_root = ensure_owned_directory(
        &project_state_root.join(SESSIONS_DIRECTORY),
        &project_state_root,
        "프로젝트 세션 디렉터리",
    )?;
    let session_root = ensure_owned_directory(
        &sessions_root.join(runtime_session_id),
        &sessions_root,
        "실행 세션 디렉터리",
    )?;
    let cycles_root = ensure_owned_directory(
        &session_root.join(CYCLES_DIRECTORY),
        &session_root,
        "세션 싸이클 디렉터리",
    )?;
    let cycle_root = ensure_owned_directory(
        &cycles_root.join(triggering_cycle_id),
        &cycles_root,
        "작업싸이클 디렉터리",
    )?;
    ensure_owned_directory(
        &cycle_root.join(HTML_REPORT_DIRECTORY),
        &cycle_root,
        "싸이클 html-report 디렉터리",
    )
}

/// Resolves one existing automatic Stage 9 report directory without mutation.
pub fn resolve_automatic_cycle_html_report_root(
    bootstrap_root: impl AsRef<Path>,
    project_root: impl AsRef<Path>,
    runtime_session_id: &str,
    triggering_cycle_id: &str,
) -> ProjectProfileResult<PathBuf> {
    validate_hierarchy_component("실행 세션 식별 정보", runtime_session_id)?;
    validate_hierarchy_component("해당 싸이클 식별 정보", triggering_cycle_id)?;
    let roots = ProjectRoots::resolve(bootstrap_root.as_ref())?;
    require_exact_project_root(&roots, project_root.as_ref())?;
    let project_state_root = resolve_automatic_project_state_root(&roots.bootstrap_root)?;
    let sessions_root = require_direct_canonical_directory(
        &project_state_root.join(SESSIONS_DIRECTORY),
        &project_state_root,
        "프로젝트 세션 디렉터리",
    )?;
    let session_root = require_direct_canonical_directory(
        &sessions_root.join(runtime_session_id),
        &sessions_root,
        "실행 세션 디렉터리",
    )?;
    let cycles_root = require_direct_canonical_directory(
        &session_root.join(CYCLES_DIRECTORY),
        &session_root,
        "세션 싸이클 디렉터리",
    )?;
    let cycle_root = require_direct_canonical_directory(
        &cycles_root.join(triggering_cycle_id),
        &cycles_root,
        "작업싸이클 디렉터리",
    )?;
    require_direct_canonical_directory(
        &cycle_root.join(HTML_REPORT_DIRECTORY),
        &cycle_root,
        "싸이클 html-report 디렉터리",
    )
}

/// Validates one existing Bootstrap-owned report root for read-only compatibility.
///
/// Accepted roots are the automatic project/session/cycle hierarchy, the historical
/// `.xavi/project-report` root, and an exact legacy connected-project profile root. This function
/// never creates, copies, moves, or repairs report state.
pub(crate) fn resolve_existing_report_root_for_read(
    bootstrap_root: impl AsRef<Path>,
    report_root: impl AsRef<Path>,
) -> ProjectProfileResult<PathBuf> {
    let roots = ProjectRoots::resolve(bootstrap_root.as_ref())?;
    let report_root =
        require_exact_canonical_directory(report_root.as_ref(), "기존 보고서 루트")?;
    let state_root = require_direct_canonical_directory(
        &roots.bootstrap_root.join(STATE_DIRECTORY),
        &roots.bootstrap_root,
        "BootstrapRoot .xavi 디렉터리",
    )?;

    let legacy_report_root = state_root.join(LEGACY_PROJECT_REPORT_DIRECTORY);
    if report_root == legacy_report_root {
        return require_direct_canonical_directory(
            &legacy_report_root,
            &state_root,
            "기존 형식 프로젝트 보고서 디렉터리",
        );
    }

    let projects_root = require_direct_canonical_directory(
        &state_root.join(PROJECTS_DIRECTORY),
        &state_root,
        "BootstrapRoot 프로젝트 디렉터리",
    )?;
    let relative = report_root.strip_prefix(&projects_root).map_err(|_| {
        unsafe_path("기존 보고서 루트가 Bootstrap 소유 보고서 루트 밖에 있습니다")
    })?;
    let components = relative.components().collect::<Vec<_>>();
    let automatic_project_name = automatic_project_name(&roots)?;
    if let [
        Component::Normal(project_name),
        Component::Normal(sessions),
        Component::Normal(runtime_session_id),
        Component::Normal(cycles),
        Component::Normal(triggering_cycle_id),
        Component::Normal(html_report),
    ] = components.as_slice()
    {
        if *project_name == automatic_project_name
            && *sessions == SESSIONS_DIRECTORY
            && *cycles == CYCLES_DIRECTORY
            && *html_report == HTML_REPORT_DIRECTORY
        {
            let runtime_session_id = runtime_session_id.to_str().ok_or_else(|| {
                unsafe_path("자동 보고서 세션 식별 정보가 올바른 UTF-8이 아닙니다")
            })?;
            let triggering_cycle_id = triggering_cycle_id
                .to_str()
                .ok_or_else(|| unsafe_path("자동 보고서 싸이클 식별 정보가 올바른 UTF-8이 아닙니다"))?;
            return resolve_automatic_cycle_html_report_root(
                &roots.bootstrap_root,
                &roots.project_root,
                runtime_session_id,
                triggering_cycle_id,
            );
        }
    }

    if let [Component::Normal(project_name), Component::Normal(html_report)] = components.as_slice()
        && *html_report == HTML_REPORT_DIRECTORY
    {
        let project_name = project_name
            .to_str()
            .ok_or_else(|| unsafe_path("기존 형식 프로젝트 이름이 올바른 UTF-8이 아닙니다"))?;
        validate_project_name(project_name)?;
        let profile_root = projects_root.join(project_name);
        let expected = ProjectProfileV1::expected(&roots, project_name)?;
        verify_project_directory(&profile_root, &expected)?;
        if report_root != profile_root.join(HTML_REPORT_DIRECTORY) {
            return Err(unsafe_path("기존 형식 프로젝트 html-report가 정확한 프로필 하위 경로가 아닙니다"));
        }
        return Ok(report_root);
    }

    Err(unsafe_path("기존 보고서 루트가 허용된 Bootstrap 소유 배치와 다릅니다"))
}

fn automatic_project_name(roots: &ProjectRoots) -> ProjectProfileResult<&str> {
    let project_name = roots
        .project_root
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| unsafe_path("정식 ProjectRoot에 UTF-8 기본 이름이 없습니다"))?;
    validate_project_name(project_name)?;
    Ok(project_name)
}

fn require_exact_project_root(
    roots: &ProjectRoots,
    project_root: &Path,
) -> ProjectProfileResult<()> {
    let project_root = require_exact_canonical_directory(project_root, "ProjectRoot")?;
    if project_root != roots.project_root {
        return Err(unsafe_path(
            "ProjectRoot가 정식 BootstrapRoot/project 디렉터리와 다릅니다",
        ));
    }
    Ok(())
}

fn validate_hierarchy_component(label: &str, value: &str) -> ProjectProfileResult<()> {
    let mut components = Path::new(value).components();
    if !matches!(components.next(), Some(Component::Normal(component)) if component == value)
        || components.next().is_some()
    {
        return Err(ProjectProfileError::InvalidInput(format!(
            "{label}은 비어 있지 않은 안전한 단일 경로 요소여야 합니다"
        )));
    }
    Ok(())
}

fn require_direct_canonical_directory(
    path: &Path,
    parent: &Path,
    label: &str,
) -> ProjectProfileResult<PathBuf> {
    if path.parent() != Some(parent) {
        return Err(unsafe_path(format!("{label}은 정확한 직속 하위 경로가 아닙니다")));
    }
    require_exact_canonical_directory(path, label)
}

/// Connects one exact project name to a canonical BootstrapRoot.
///
/// The sole durable commit is `BootstrapRoot/.xavi/projects/<project-name>`. Exact replay is
/// read-only and returns [`ProjectConnectDisposition::AlreadyConnected`]; a different existing
/// name is rejected without mutation.
///
/// # Errors
///
/// Returns an error for a non-canonical root, invalid name, conflicting prior connection,
/// non-plain or unknown owned entry, non-canonical profile bytes, or filesystem failure.
pub fn connect_project(
    bootstrap_root: impl AsRef<Path>,
    project_name: &str,
) -> ProjectProfileResult<ProjectConnectDisposition> {
    validate_project_name(project_name)?;
    let roots = ProjectRoots::resolve(bootstrap_root.as_ref())?;
    let expected = ProjectProfileV1::expected(&roots, project_name)?;

    let state_root = ensure_owned_directory(
        &roots.bootstrap_root.join(STATE_DIRECTORY),
        &roots.bootstrap_root,
        "BootstrapRoot .xavi 디렉터리",
    )?;
    let projects_root = ensure_owned_directory(
        &state_root.join(PROJECTS_DIRECTORY),
        &state_root,
        "BootstrapRoot 프로젝트 디렉터리",
    )?;

    if let Some(existing_name) = inspect_existing_connection(&projects_root, &roots)? {
        return disposition_for_existing(&existing_name, project_name);
    }

    commit_new_project(&projects_root, &roots, &expected)
}

/// Resolves the exact `html-report` root owned by the sole connected project profile.
///
/// This boundary is read-only. It accepts only the canonical `BootstrapRoot`, its direct plain
/// `project/` directory, the direct plain `.xavi/projects/` registry, exactly one path-safe project
/// directory, and canonical profile bytes matching the Bootstrap root, project root, and directory
/// name.
///
/// # Errors
///
/// Returns an error when any required object is missing, aliased, malformed, conflicting, or when
/// the registry does not contain exactly one connected project.
pub fn resolve_connected_project_html_report_root(
    bootstrap_root: impl AsRef<Path>,
) -> ProjectProfileResult<PathBuf> {
    let roots = ProjectRoots::resolve(bootstrap_root.as_ref())?;
    let state_root =
        require_exact_canonical_directory(&roots.bootstrap_root.join(STATE_DIRECTORY), ".xavi")?;
    if state_root.parent() != Some(roots.bootstrap_root.as_path()) {
        return Err(unsafe_path(".xavi가 BootstrapRoot의 직속 하위 경로가 아닙니다"));
    }
    let projects_root = require_exact_canonical_directory(
        &state_root.join(PROJECTS_DIRECTORY),
        "프로젝트 등록부",
    )?;
    if projects_root.parent() != Some(state_root.as_path()) {
        return Err(unsafe_path("프로젝트 등록부가 .xavi/projects의 직속 하위 경로가 아닙니다"));
    }
    let project_name = inspect_existing_connection(&projects_root, &roots)?
        .ok_or_else(|| integrity("프로젝트 등록부에는 연결된 프로젝트가 정확히 하나여야 합니다"))?;
    let profile_root = projects_root.join(project_name);
    if profile_root.parent() != Some(projects_root.as_path()) {
        return Err(unsafe_path("프로젝트 프로필이 등록부의 직속 하위 경로가 아닙니다"));
    }
    let html_report_root = require_exact_canonical_directory(
        &profile_root.join(HTML_REPORT_DIRECTORY),
        "프로젝트 html-report 디렉터리",
    )?;
    if html_report_root.parent() != Some(profile_root.as_path()) {
        return Err(unsafe_path("html-report가 프로젝트 프로필의 직속 하위 경로가 아닙니다"));
    }
    Ok(html_report_root)
}

fn commit_new_project(
    projects_root: &Path,
    roots: &ProjectRoots,
    expected: &ProjectProfileV1,
) -> ProjectProfileResult<ProjectConnectDisposition> {
    let mut stage = OwnedStage::create(projects_root)?;
    if let Some(existing_name) =
        inspect_existing_connection_ignoring_owned_stage(projects_root, roots, &stage)?
    {
        stage.cleanup()?;
        return disposition_for_existing(&existing_name, &expected.project_name);
    }

    let html_report = stage.path.join(HTML_REPORT_DIRECTORY);
    fs::create_dir(&html_report)?;
    require_exact_canonical_directory(&html_report, "준비된 html-report 디렉터리")?;
    sync_directory(&html_report)?;
    write_new_profile(&stage.path.join(PROFILE_FILE), &expected.encode()?)?;
    sync_directory(&stage.path)?;
    verify_fresh_stage_directory(&stage.path, expected)?;

    let final_root = projects_root.join(&expected.project_name);
    if let Err(rename_error) = fs::rename(&stage.path, &final_root) {
        if fs::symlink_metadata(&final_root).is_ok() {
            verify_project_directory(&final_root, expected)?;
            stage.cleanup()?;
            return Ok(ProjectConnectDisposition::AlreadyConnected);
        }
        return Err(rename_error.into());
    }
    stage.disarm();
    sync_directory(&projects_root)?;
    verify_project_directory(&final_root, expected)?;
    require_exact_names(projects_root, &[expected.project_name.as_str()])?;
    Ok(ProjectConnectDisposition::Connected)
}

fn disposition_for_existing(
    existing_name: &str,
    requested_name: &str,
) -> ProjectProfileResult<ProjectConnectDisposition> {
    if existing_name == requested_name {
        Ok(ProjectConnectDisposition::AlreadyConnected)
    } else {
        Err(ProjectProfileError::Conflict(format!(
            "BootstrapRoot는 요청한 {requested_name:?}가 아니라 이미 {existing_name:?}로 연결됐습니다"
        )))
    }
}

fn inspect_existing_connection(
    projects_root: &Path,
    roots: &ProjectRoots,
) -> ProjectProfileResult<Option<String>> {
    inspect_existing_connection_except(projects_root, roots, None)
}

fn inspect_existing_connection_ignoring_owned_stage(
    projects_root: &Path,
    roots: &ProjectRoots,
    owned_stage: &OwnedStage,
) -> ProjectProfileResult<Option<String>> {
    inspect_existing_connection_except(projects_root, roots, Some(&owned_stage.path))
}

fn inspect_existing_connection_except(
    projects_root: &Path,
    roots: &ProjectRoots,
    ignored_owned_stage: Option<&Path>,
) -> ProjectProfileResult<Option<String>> {
    let mut entries = fs::read_dir(projects_root)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());

    let mut names = Vec::with_capacity(entries.len());
    for entry in entries {
        let path = entry.path();
        if ignored_owned_stage.is_some_and(|ignored| path.as_os_str() == ignored.as_os_str()) {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| unsafe_path("프로젝트 등록부에 UTF-8이 아닌 알 수 없는 항목이 있습니다"))?;
        if !is_valid_project_name(&name) {
            return Err(unsafe_path(format!(
                "프로젝트 등록부에 알 수 없는 항목이 있습니다: {}",
                entry.path().display()
            )));
        }
        let expected = ProjectProfileV1::expected(roots, &name)?;
        verify_project_directory(&path, &expected)?;
        names.push(name);
    }
    if names.len() > 1 {
        return Err(integrity("프로젝트 등록부에 연결된 프로젝트는 최대 하나여야 합니다"));
    }
    Ok(names.pop())
}

fn verify_project_directory(
    directory: &Path,
    expected: &ProjectProfileV1,
) -> ProjectProfileResult<()> {
    verify_project_directory_with_report_state(directory, expected, false)
}

fn verify_fresh_stage_directory(
    directory: &Path,
    expected: &ProjectProfileV1,
) -> ProjectProfileResult<()> {
    verify_project_directory_with_report_state(directory, expected, true)
}

fn verify_project_directory_with_report_state(
    directory: &Path,
    expected: &ProjectProfileV1,
    require_empty_html_report: bool,
) -> ProjectProfileResult<()> {
    require_exact_canonical_directory(directory, "프로젝트 프로필 디렉터리")?;
    require_exact_names(directory, &[HTML_REPORT_DIRECTORY, PROFILE_FILE])?;
    let html_report = directory.join(HTML_REPORT_DIRECTORY);
    require_exact_canonical_directory(&html_report, "프로젝트 html-report 디렉터리")?;
    if require_empty_html_report {
        require_exact_names(&html_report, &[])?;
    }
    let observed = ProjectProfileV1::decode(&read_plain_profile(&directory.join(PROFILE_FILE))?)?;
    if &observed != expected {
        return Err(integrity("저장된 프로젝트 프로필이 정확한 경로 식별 정보와 다릅니다"));
    }
    Ok(())
}

fn validate_project_name(value: &str) -> ProjectProfileResult<()> {
    if is_valid_project_name(value) {
        Ok(())
    } else {
        Err(ProjectProfileError::InvalidInput(
            "--project-name은 UTF-8 1..=64바이트이며 ^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$와 정확히 일치해야 합니다"
                .to_owned(),
        ))
    }
}

fn is_valid_project_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes.first().is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && bytes.last().is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

fn ensure_owned_directory(
    path: &Path,
    parent: &Path,
    label: &str,
) -> ProjectProfileResult<PathBuf> {
    if path.parent() != Some(parent) {
        return Err(unsafe_path(format!("{label}은 정확한 직속 하위 경로가 아닙니다")));
    }
    match fs::symlink_metadata(path) {
        Ok(_) => require_exact_canonical_directory(path, label),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match fs::create_dir(path) {
                Ok(()) => sync_directory(parent)?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            require_exact_canonical_directory(path, label)
        }
        Err(error) => Err(error.into()),
    }
}

fn require_exact_canonical_directory(path: &Path, label: &str) -> ProjectProfileResult<PathBuf> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(unsafe_path(format!("{label}은 정규화된 절대 경로여야 합니다")));
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(unsafe_path(format!("{label}은 일반 디렉터리 하나여야 합니다")));
    }
    let canonical = fs::canonicalize(path)?;
    if canonical.as_os_str() != path.as_os_str() {
        return Err(unsafe_path(format!("{label}은 정확한 정식 경로로 제공해야 합니다")));
    }
    Ok(canonical)
}

fn require_exact_names(directory: &Path, expected: &[&str]) -> ProjectProfileResult<()> {
    let mut observed = fs::read_dir(directory)?
        .map(|entry| {
            entry?
                .file_name()
                .into_string()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "UTF-8이 아닌 소유 항목"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    observed.sort();
    let mut expected = expected.iter().map(ToString::to_string).collect::<Vec<_>>();
    expected.sort();
    if observed != expected {
        return Err(integrity(format!(
            "소유 디렉터리에 누락되거나 알 수 없는 항목이 있습니다: {}",
            directory.display()
        )));
    }
    Ok(())
}

fn write_new_profile(path: &Path, bytes: &[u8]) -> ProjectProfileResult<()> {
    let mut file = OpenOptions::new().create_new(true).write(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn read_plain_profile(path: &Path) -> ProjectProfileResult<Vec<u8>> {
    let before = fs::symlink_metadata(path)?;
    require_plain_file_metadata(&before, "프로젝트 프로필")?;
    let mut file = File::open(path)?;
    let opened = file.metadata()?;
    let maximum = u64::try_from(MAX_PROFILE_BYTES)
        .map_err(|_| integrity("프로필 바이트 한도를 표현할 수 없습니다"))?;
    if !opened.is_file() || !same_file_identity(&before, &opened) || opened.len() > maximum {
        return Err(unsafe_path("프로젝트 프로필 식별 정보가 변경됐거나 크기 제한 내 일반 파일이 아닙니다"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(maximum + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || u64::try_from(bytes.len()).unwrap_or(u64::MAX) > maximum {
        return Err(integrity("프로젝트 프로필이 비어 있거나 바이트 한도를 초과합니다"));
    }
    let after = fs::symlink_metadata(path)?;
    require_plain_file_metadata(&after, "재조회 후 프로젝트 프로필")?;
    if !same_file_identity(&opened, &after) {
        return Err(unsafe_path("재조회 중 프로젝트 프로필 식별 정보가 변경됐습니다"));
    }
    Ok(bytes)
}

fn require_plain_file_metadata(metadata: &fs::Metadata, label: &str) -> ProjectProfileResult<()> {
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

fn encode_json_string(value: &str) -> ProjectProfileResult<String> {
    serde_json::to_string(value)
        .map_err(|error| integrity(format!("프로필 문자열 인코딩 실패: {error}")))
}

fn json_string_field<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> ProjectProfileResult<&'a str> {
    object
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| integrity(format!("프로필 필드 {field:?}는 문자열 하나여야 합니다")))
}

fn path_text<'a>(path: &'a Path, label: &str) -> ProjectProfileResult<&'a str> {
    path.to_str().ok_or_else(|| unsafe_path(format!("{label}은 올바른 UTF-8이어야 합니다")))
}

fn sync_directory(path: &Path) -> ProjectProfileResult<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

fn unsafe_path(message: impl Into<String>) -> ProjectProfileError {
    ProjectProfileError::UnsafePath(message.into())
}

fn integrity(message: impl Into<String>) -> ProjectProfileError {
    ProjectProfileError::Integrity(message.into())
}

struct OwnedStage {
    path: PathBuf,
    parent: PathBuf,
    armed: bool,
}

impl OwnedStage {
    fn create(parent: &Path) -> ProjectProfileResult<Self> {
        let path = parent.join(STAGED_PROJECT_DIRECTORY);
        match fs::create_dir(&path) {
            Ok(()) => {
                require_exact_canonical_directory(&path, "준비된 프로젝트 프로필 디렉터리")?;
                Ok(Self { path, parent: parent.to_path_buf(), armed: true })
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                Err(unsafe_path("프로젝트 등록부에 기존 준비 항목 또는 알 수 없는 항목이 있습니다"))
            }
            Err(error) => Err(error.into()),
        }
    }

    fn cleanup(&mut self) -> ProjectProfileResult<()> {
        cleanup_stage_directory(&self.path)?;
        self.armed = false;
        sync_directory(&self.parent)
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for OwnedStage {
    fn drop(&mut self) {
        if self.armed && cleanup_stage_directory(&self.path).is_ok() {
            let _ = sync_directory(&self.parent);
        }
    }
}

fn cleanup_stage_directory(path: &Path) -> ProjectProfileResult<()> {
    require_exact_canonical_directory(path, "소유한 준비 프로젝트 디렉터리")?;
    let mut has_profile = false;
    let mut has_html_report = false;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| unsafe_path("소유한 준비 영역에 UTF-8이 아닌 알 수 없는 항목이 있습니다"))?;
        match name.as_str() {
            PROFILE_FILE => {
                let metadata = fs::symlink_metadata(entry.path())?;
                require_plain_file_metadata(&metadata, "준비된 프로젝트 프로필")?;
                has_profile = true;
            }
            HTML_REPORT_DIRECTORY => {
                require_exact_canonical_directory(
                    &entry.path(),
                    "준비된 프로젝트 html-report 디렉터리",
                )?;
                require_exact_names(&entry.path(), &[])?;
                has_html_report = true;
            }
            _ => {
                return Err(unsafe_path(format!(
                    "소유한 준비 영역에 알 수 없는 항목이 있습니다: {}",
                    entry.path().display()
                )));
            }
        }
    }
    if has_profile {
        fs::remove_file(path.join(PROFILE_FILE))?;
    }
    if has_html_report {
        fs::remove_dir(path.join(HTML_REPORT_DIRECTORY))?;
    }
    fs::remove_dir(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new() -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("test clock must follow the Unix epoch")
                .as_nanos();
            let candidate = std::env::temp_dir()
                .join(format!("ody-project-profile-{}-{unique}", std::process::id()));
            fs::create_dir(&candidate).expect("isolated project-profile test root must be created");
            Self(
                fs::canonicalize(candidate)
                    .expect("isolated project-profile test root must canonicalize"),
            )
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn snapshot(directory: &Path) -> Vec<(PathBuf, bool, Vec<u8>)> {
        fn collect(root: &Path, directory: &Path, output: &mut Vec<(PathBuf, bool, Vec<u8>)>) {
            let mut entries = fs::read_dir(directory)
                .expect("snapshot directory must read")
                .collect::<Result<Vec<_>, _>>()
                .expect("snapshot entries must read");
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let path = entry.path();
                let relative = path
                    .strip_prefix(root)
                    .expect("snapshot entry must remain under root")
                    .to_path_buf();
                let metadata = fs::symlink_metadata(&path).expect("snapshot metadata must read");
                if metadata.is_dir() {
                    output.push((relative, true, Vec::new()));
                    collect(root, &path, output);
                } else {
                    output.push((
                        relative,
                        false,
                        fs::read(&path).expect("snapshot file must read"),
                    ));
                }
            }
        }

        let mut output = Vec::new();
        collect(directory, directory, &mut output);
        output
    }

    #[test]
    fn automatic_report_root_follows_project_session_cycle_hierarchy() {
        let temporary = TestRoot::new();
        let bootstrap_root = temporary.0.join("bootstrap");
        let project_root = bootstrap_root.join(PROJECT_DIRECTORY);
        fs::create_dir(&bootstrap_root).expect("BootstrapRoot must create");
        fs::create_dir(&project_root).expect("ProjectRoot must create");
        let bootstrap_root = fs::canonicalize(bootstrap_root).expect("BootstrapRoot must resolve");
        let project_root = fs::canonicalize(project_root).expect("ProjectRoot must resolve");

        let report_root = ensure_automatic_cycle_html_report_root(
            &bootstrap_root,
            &project_root,
            "runtime-session-9",
            "cycle-3",
        )
        .expect("automatic report hierarchy must create");
        assert_eq!(
            report_root,
            bootstrap_root.join(
                ".xavi/projects/project/sessions/runtime-session-9/cycles/cycle-3/html-report"
            )
        );
        assert_eq!(
            resolve_automatic_cycle_html_report_root(
                &bootstrap_root,
                &project_root,
                "runtime-session-9",
                "cycle-3",
            )
            .expect("automatic report hierarchy must resolve"),
            report_root
        );
        assert!(
            fs::read_dir(&project_root).expect("ProjectRoot must remain readable").next().is_none()
        );
    }

    #[test]
    fn connect_owns_exact_safe_project_directory_and_rejects_aliases_without_mutation() {
        let temporary = TestRoot::new();
        let bootstrap_root = temporary.0.join("bootstrap");
        let project_root = bootstrap_root.join(PROJECT_DIRECTORY);
        let report_root = bootstrap_root.join(STATE_DIRECTORY).join("project-report");
        fs::create_dir(&bootstrap_root).expect("BootstrapRoot must create");
        fs::create_dir(&project_root).expect("ProjectRoot must create");
        fs::create_dir(bootstrap_root.join(STATE_DIRECTORY)).expect(".xavi must create");
        fs::create_dir(&report_root).expect("existing project-report must create");
        let report_sentinel = report_root.join("sentinel.bin");
        fs::write(&report_sentinel, b"existing-report-bytes")
            .expect("existing report sentinel must write");
        let bootstrap_root =
            fs::canonicalize(bootstrap_root).expect("BootstrapRoot must canonicalize");
        let project_root = fs::canonicalize(project_root).expect("ProjectRoot must canonicalize");
        let project_name = "rust_neovim_practice";
        let roots = ProjectRoots::resolve(&bootstrap_root).expect("project roots must resolve");
        let projects_root = ensure_owned_directory(
            &bootstrap_root.join(STATE_DIRECTORY).join(PROJECTS_DIRECTORY),
            &bootstrap_root.join(STATE_DIRECTORY),
            "BootstrapRoot 프로젝트 디렉터리",
        )
        .expect("empty projects registry must create");
        assert_eq!(
            inspect_existing_connection(&projects_root, &roots)
                .expect("initial project observation must succeed"),
            None
        );

        assert_eq!(
            connect_project(&bootstrap_root, project_name).expect("first connect must commit"),
            ProjectConnectDisposition::Connected
        );
        let connected_root =
            bootstrap_root.join(STATE_DIRECTORY).join(PROJECTS_DIRECTORY).join(project_name);
        let profile_path = connected_root.join(PROFILE_FILE);
        let expected_profile = format!(
            "{{\"format_identifier\":\"xavi.bootstrap-project-profile.v1\",\
             \"bootstrap_root\":{},\"project_root\":{},\"project_name\":{}}}\n",
            serde_json::to_string(bootstrap_root.to_str().expect("BootstrapRoot must be UTF-8"))
                .expect("BootstrapRoot must encode"),
            serde_json::to_string(project_root.to_str().expect("ProjectRoot must be UTF-8"))
                .expect("ProjectRoot must encode"),
            serde_json::to_string(project_name).expect("project name must encode"),
        );
        assert_eq!(
            fs::read(&profile_path).expect("profile must read"),
            expected_profile.as_bytes()
        );
        assert!(
            fs::read_dir(connected_root.join(HTML_REPORT_DIRECTORY))
                .expect("html-report must read")
                .next()
                .is_none()
        );
        assert!(
            fs::read_dir(&project_root).expect("ProjectRoot must remain readable").next().is_none()
        );
        assert_eq!(
            fs::read(&report_sentinel).expect("existing report sentinel must read"),
            b"existing-report-bytes"
        );

        let future_report = connected_root.join(HTML_REPORT_DIRECTORY).join("future-report.html");
        fs::write(&future_report, b"future-report-bytes")
            .expect("future report content must write");
        let before_replay = snapshot(&bootstrap_root);

        let different_name = "different-project";
        let different_expected = ProjectProfileV1::expected(&roots, different_name)
            .expect("different expected profile must build");
        let race_conflict = commit_new_project(&projects_root, &roots, &different_expected)
            .expect_err(
                "stale empty observation must conflict after the first project became durable",
            );
        assert!(matches!(race_conflict, ProjectProfileError::Conflict(_)));
        assert_eq!(snapshot(&bootstrap_root), before_replay);
        assert_eq!(
            fs::read(&future_report).expect("future report must survive race recheck"),
            b"future-report-bytes"
        );

        assert_eq!(
            connect_project(&bootstrap_root, project_name).expect("exact replay must read"),
            ProjectConnectDisposition::AlreadyConnected
        );
        assert_eq!(snapshot(&bootstrap_root), before_replay);

        let conflict = connect_project(&bootstrap_root, different_name)
            .expect_err("different second name must conflict");
        assert!(matches!(conflict, ProjectProfileError::Conflict(_)));
        assert_eq!(snapshot(&bootstrap_root), before_replay);
        assert_eq!(
            fs::read(&future_report).expect("future report must survive replay and conflict"),
            b"future-report-bytes"
        );

        let stale_stage = projects_root.join(STAGED_PROJECT_DIRECTORY);
        fs::create_dir(&stale_stage).expect("external stale stage must create");
        let before_stale_stage = snapshot(&bootstrap_root);
        let stale_stage_error = connect_project(&bootstrap_root, project_name)
            .expect_err("external stale stage must fail closed");
        assert!(matches!(stale_stage_error, ProjectProfileError::UnsafePath(_)));
        assert_eq!(snapshot(&bootstrap_root), before_stale_stage);
        fs::remove_dir(&stale_stage).expect("external stale stage must remove");
        assert_eq!(snapshot(&bootstrap_root), before_replay);

        for alias in [
            "Rust_neovim_practice".to_owned(),
            "rust_neovim_practice ".to_owned(),
            "rust.neovim.practice".to_owned(),
            "-rust".to_owned(),
            "rust-".to_owned(),
            "러스트".to_owned(),
            "a".repeat(65),
        ] {
            let error = connect_project(&bootstrap_root, &alias)
                .expect_err("non-exact project-name alias must be rejected");
            assert!(matches!(error, ProjectProfileError::InvalidInput(_)));
            assert_eq!(snapshot(&bootstrap_root), before_replay);
        }

        let bootstrap_text = bootstrap_root.to_str().expect("BootstrapRoot must be UTF-8");
        let separator = std::path::MAIN_SEPARATOR;
        for lexical_alias in [
            bootstrap_root.join("."),
            PathBuf::from(format!("{bootstrap_text}{separator}")),
            PathBuf::from(format!("{bootstrap_text}{separator}{separator}")),
        ] {
            let error = connect_project(&lexical_alias, project_name)
                .expect_err("lexical BootstrapRoot alias must be rejected");
            assert!(matches!(error, ProjectProfileError::UnsafePath(_)));
            assert_eq!(snapshot(&bootstrap_root), before_replay);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let symlink_alias = temporary.0.join("bootstrap-alias");
            symlink(&bootstrap_root, &symlink_alias)
                .expect("BootstrapRoot symlink alias must create");
            let error = connect_project(&symlink_alias, project_name)
                .expect_err("symlink BootstrapRoot alias must be rejected");
            assert!(matches!(error, ProjectProfileError::UnsafePath(_)));
            assert_eq!(snapshot(&bootstrap_root), before_replay);
        }

        let mut noncanonical = b" ".to_vec();
        noncanonical.extend_from_slice(expected_profile.as_bytes());
        assert!(ProjectProfileV1::decode(&noncanonical).is_err());
        assert!(
            ProjectProfileV1::decode(
                br#"{"format_identifier":"xavi.bootstrap-project-profile.v1","bootstrap_root":"/b","project_root":"/b/project","project_name":7}"#,
            )
            .is_err()
        );
        assert!(
            ProjectProfileV1::decode(
                br#"{"format_identifier":"xavi.bootstrap-project-profile.v1","bootstrap_root":"/b","project_root":"/b/project","project_name":"p","extra":"no"}"#,
            )
            .is_err()
        );
    }
}
