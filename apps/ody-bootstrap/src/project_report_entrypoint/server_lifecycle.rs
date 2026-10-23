use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::fd::AsFd as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fs2::FileExt as _;
use ody_domain::canonical_close::{
    Stage10ReportAccessObservationV1, Stage10ReportAccessUnavailableCodeV1,
};
use ody_domain::canonical_evidence::Sha256Digest;
use ody_report_frontend::ProjectDevelopmentReportRenderer;
use ody_report_runtime::content_addressed_report::ContentAddressedProjectReportStore;
use ody_report_runtime::project_profile::{
    automatic_project_state_root, resolve_automatic_project_state_root,
};
use ody_report_runtime::project_report_runtime::{
    FixedProjectReportFrontendBundle, PERSISTENT_REPORT_READINESS_PROTOCOL,
    PersistentProjectReportSelection, PersistentProjectReportServer,
};

use super::{ChromePrivateBrowserLauncher, CliResult, PrivateBrowserLauncher, trust};
use crate::project_context::resolve_project_roots;
use crate::{CliOptions, json_string};

const PROJECT_STATE_DIRECTORY: &str = ".xavi";
const SERVER_DIRECTORY: &str = "server";
const LIFECYCLE_HANDOFF_V1: &str = "stdin-directory-lock-v1";
const LEGACY_REPORT_READINESS_PROTOCOL_V2: &str = "xavi-persistent-report-readiness-v2";
const STATE_FILE: &str = "state";
const STATE_HEADER: &str = "xavi-project-report-server-v1";
const MAX_STATE_BYTES: usize = 512;
const MAX_HTTP_RESPONSE_BYTES: u64 = 64 * 1024;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);
const START_WAIT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_SERVER_ERROR_DETAIL_BYTES: usize = 16_384;

static INSTANCE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

pub(super) struct ReportLifecycleGuard {
    file: File,
    bootstrap_root: PathBuf,
    lock_root: PathBuf,
    unlock_on_drop: bool,
}

impl ReportLifecycleGuard {
    pub(super) fn acquire(bootstrap_root: &Path) -> CliResult<Self> {
        let lock_root = lifecycle_lock_root(bootstrap_root)?;
        let file = open_lifecycle_lock_directory(&lock_root)?;
        try_lock_lifecycle(&file)?;
        validate_open_lifecycle_lock(&lock_root, &file)?;
        Ok(Self {
            file,
            bootstrap_root: bootstrap_root.to_path_buf(),
            lock_root,
            unlock_on_drop: false,
        })
    }

    #[cfg(unix)]
    fn from_worker_handoff(bootstrap_root: &Path) -> CliResult<Self> {
        let stdin = std::io::stdin();
        let file = File::from(stdin.as_fd().try_clone_to_owned()?);
        Self::from_handoff_file(bootstrap_root, file)
    }

    fn from_handoff_file(bootstrap_root: &Path, file: File) -> CliResult<Self> {
        let lock_root = lifecycle_lock_root(bootstrap_root)?;
        validate_open_lifecycle_lock(&lock_root, &file)?;
        try_lock_lifecycle(&file)?;
        validate_open_lifecycle_lock(&lock_root, &file)?;
        Ok(Self {
            file,
            bootstrap_root: bootstrap_root.to_path_buf(),
            lock_root,
            unlock_on_drop: true,
        })
    }

    #[cfg(not(unix))]
    fn from_worker_handoff(_bootstrap_root: &Path) -> CliResult<Self> {
        Err("보고서 수명주기 잠금 인계에는 Unix 파일 서술자 상속이 필요합니다".into())
    }

    fn handoff_stdio(&self) -> CliResult<Stdio> {
        Ok(Stdio::from(self.file.try_clone()?))
    }

    fn require_root(&self, bootstrap_root: &Path) -> CliResult<()> {
        if self.bootstrap_root != bootstrap_root {
            return Err("보고서 수명주기 보호가 다른 BootstrapRoot에 속합니다".into());
        }
        validate_open_lifecycle_lock(&self.lock_root, &self.file)
    }

    fn release(mut self) -> CliResult<()> {
        fs2::FileExt::unlock(&self.file)?;
        self.unlock_on_drop = false;
        Ok(())
    }
}

impl Drop for ReportLifecycleGuard {
    fn drop(&mut self) {
        if self.unlock_on_drop {
            let _ = fs2::FileExt::unlock(&self.file);
        }
    }
}

pub(super) fn run(command: &str, args: &[String]) -> CliResult<()> {
    match command {
        "start" => start(args),
        "status" => status(args),
        "stop" => stop(args),
        "open" => open(args),
        "__server-worker" => worker(args),
        _ => Err(format!("지원하지 않는 프로젝트 보고서 명령: {command:?}").into()),
    }
}

type CurrentBinding = (String, Sha256Digest);

/// Checks the actual caller's network permissions before a new FinalClose starts its effect.
/// The temporary socket is never published and does not touch report or server state.
pub(crate) fn require_report_execution_environment() -> CliResult<()> {
    let probe = || -> std::io::Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let _connection = TcpStream::connect(listener.local_addr()?)?;
        Ok(())
    };
    probe().map_err(|error| {
        format!(
            "실행 전에 FinalClose 보고서 서버 환경을 사용할 수 없습니다: {error}. FinalClose와 서버 작업 모두 시작되지 않았습니다. 도구 샌드박스가 루프백 접근을 제한하면 exec_command에 sandbox_permissions=require_escalated와 justification을 지정하고 현재 작업으로 새 도구 호출을 제출하세요. 저장된 접근 결과를 바꾸려고 이미 완료된 FinalClose를 재실행하지 마세요."
        )
        .into()
    })
}

fn read_current_binding(
    bootstrap_root: &Path,
    _project_root: &Path,
    required_cycle_id: Option<&str>,
) -> CliResult<CurrentBinding> {
    let (id, digest) = ContentAddressedProjectReportStore::new(bootstrap_root)?
        .project_current_binding(required_cycle_id)?;
    Ok((id.to_string(), digest))
}

pub(super) fn acquire_stage10_report_access(
    bootstrap_root: &Path,
    project_root: &Path,
    bootstrap_root_argument: &str,
    required_cycle_id: &str,
    expected_publication_id: &str,
    expected_current_pointer_sha256: Sha256Digest,
) -> CliResult<Stage10ReportAccessObservationV1> {
    acquire_stage10_report_access_with(
        required_cycle_id,
        expected_publication_id,
        expected_current_pointer_sha256,
        |cycle_id| read_current_binding(bootstrap_root, project_root, cycle_id),
        || ensure_started(bootstrap_root, project_root, bootstrap_root_argument, 0),
    )
}

fn acquire_stage10_report_access_with(
    required_cycle_id: &str,
    expected_publication_id: &str,
    expected_current_pointer_sha256: Sha256Digest,
    mut read_current: impl FnMut(Option<&str>) -> CliResult<CurrentBinding>,
    mut ensure_server_started: impl FnMut() -> CliResult<(ServerState, bool)>,
) -> CliResult<Stage10ReportAccessObservationV1> {
    if let Some(observation) = verify_current_pair(
        "pre-start",
        required_cycle_id,
        expected_publication_id,
        expected_current_pointer_sha256,
        &mut read_current,
    )? {
        return Ok(observation);
    }
    let (state, _) = match ensure_server_started() {
        Ok(started) => started,
        Err(error) => {
            return server_lifecycle_unavailable(error.to_string(), expected_publication_id);
        }
    };
    if let Some(observation) = verify_current_pair(
        "post-start",
        required_cycle_id,
        expected_publication_id,
        expected_current_pointer_sha256,
        &mut read_current,
    )? {
        return Ok(observation);
    }
    Ok(Stage10ReportAccessObservationV1::ready(
        state.index_url(),
        expected_publication_id,
        expected_current_pointer_sha256,
    )?)
}

fn verify_current_pair(
    phase: &str,
    required_cycle_id: &str,
    expected_publication_id: &str,
    expected_current_pointer_sha256: Sha256Digest,
    read_current: &mut impl FnMut(Option<&str>) -> CliResult<CurrentBinding>,
) -> CliResult<Option<Stage10ReportAccessObservationV1>> {
    let reads = [read_current(Some(required_cycle_id)), read_current(None)];
    if reads.iter().filter_map(|read| read.as_ref().ok()).any(|binding| {
        binding.0 != expected_publication_id || binding.1 != expected_current_pointer_sha256
    }) {
        return unavailable(
            Stage10ReportAccessUnavailableCodeV1::CurrentBindingChanged,
            format!("{phase} 필수 싸이클 또는 최신 Current 연결이 예상 FinalClose 연결과 다릅니다"),
            expected_publication_id,
        )
        .map(Some);
    }
    if let Some(error) = reads.into_iter().find_map(Result::err) {
        return unavailable(
            Stage10ReportAccessUnavailableCodeV1::CurrentUnavailable,
            error.to_string(),
            expected_publication_id,
        )
        .map(Some);
    }
    Ok(None)
}

fn server_lifecycle_unavailable(
    raw_detail: String,
    expected_publication_id: &str,
) -> CliResult<Stage10ReportAccessObservationV1> {
    if raw_detail.len() <= MAX_SERVER_ERROR_DETAIL_BYTES {
        return unavailable(
            Stage10ReportAccessUnavailableCodeV1::ServerLifecycleUnavailable,
            raw_detail,
            expected_publication_id,
        );
    }
    let detail_sha256 = Sha256Digest::of_payload(raw_detail.as_bytes());
    unavailable(
        Stage10ReportAccessUnavailableCodeV1::ServerErrorDetailOversize,
        format!(
            "서버 수명주기 오류 상세가 {MAX_SERVER_ERROR_DETAIL_BYTES}바이트를 초과했습니다: byte_length={} sha256={detail_sha256}",
            raw_detail.len()
        ),
        expected_publication_id,
    )
}

fn unavailable(
    stable_code: Stage10ReportAccessUnavailableCodeV1,
    exact_detail: String,
    expected_publication_id: &str,
) -> CliResult<Stage10ReportAccessObservationV1> {
    Ok(Stage10ReportAccessObservationV1::unavailable(
        stable_code,
        exact_detail,
        expected_publication_id,
    )?)
}

fn start(args: &[String]) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "port"])?;
    let bootstrap_root_argument = options.required_non_blank("repo-root")?;
    let port = parse_port(options.value("port"))?;
    let roots = resolve_project_roots(bootstrap_root_argument)?;
    let (state, reused) = ensure_started(
        roots.bootstrap_root().as_path(),
        roots.project_root().as_path(),
        bootstrap_root_argument,
        port,
    )?;
    print_running(&state, reused);
    Ok(())
}

fn status(args: &[String]) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root"])?;
    let roots = resolve_project_roots(options.required_non_blank("repo-root")?)?;
    let Some(server_root) = existing_server_directory(roots.bootstrap_root().as_path())? else {
        println!("{{\"status\":\"stopped\",\"reason\":\"no_operational_state\"}}");
        return Ok(());
    };
    match read_state(&server_root)? {
        StateRead::Missing => {
            println!("{{\"status\":\"stopped\",\"reason\":\"no_operational_state\"}}");
        }
        StateRead::Malformed(detail) => {
            println!(
                "{{\"status\":\"stopped\",\"reason\":\"stale_operational_state\",\"detail\":{}}}",
                json_string(&detail)
            );
        }
        StateRead::Valid(state) => {
            let expected = expected_server_identity()?;
            match probe_health(&state, &expected) {
                Probe::Ready => print_running(&state, true),
                Probe::OwnedUnavailable => println!(
                    "{{\"status\":\"unavailable\",\"reason\":\"current_publication_unavailable\",\"instance_id\":{},\"pid\":{}}}",
                    json_string(&state.instance_id),
                    state.pid
                ),
                Probe::LegacyV1 | Probe::LegacyV2 => println!(
                    "{{\"status\":\"unavailable\",\"reason\":\"legacy_readiness_protocol\",\"instance_id\":{},\"pid\":{}}}",
                    json_string(&state.instance_id),
                    state.pid
                ),
                Probe::WorkerVersionMismatch { executable_sha256, frontend_asset_version } => {
                    println!(
                        "{{\"status\":\"unavailable\",\"reason\":\"worker_version_mismatch\",\"instance_id\":{},\"pid\":{},\"expected_executable_sha256\":{},\"observed_executable_sha256\":{},\"expected_frontend_asset_version\":{},\"observed_frontend_asset_version\":{}}}",
                        json_string(&state.instance_id),
                        state.pid,
                        json_string(&expected.executable_sha256_text),
                        json_string(&executable_sha256),
                        json_string(&expected.frontend_asset_version),
                        json_string(&frontend_asset_version)
                    )
                }
                Probe::Absent(detail) => {
                    println!(
                        "{{\"status\":\"stopped\",\"reason\":\"stale_operational_state\",\"instance_id\":{},\"pid\":{},\"detail\":{}}}",
                        json_string(&state.instance_id),
                        state.pid,
                        json_string(&detail)
                    );
                }
                Probe::IdentityMismatch(detail) => println!(
                    "{{\"status\":\"unknown\",\"reason\":\"identity_mismatch\",\"instance_id\":{},\"pid\":{},\"detail\":{}}}",
                    json_string(&state.instance_id),
                    state.pid,
                    json_string(&detail)
                ),
                Probe::Indeterminate(detail) => println!(
                    "{{\"status\":\"unknown\",\"reason\":\"endpoint_indeterminate\",\"instance_id\":{},\"pid\":{},\"detail\":{}}}",
                    json_string(&state.instance_id),
                    state.pid,
                    json_string(&detail)
                ),
            }
        }
    }
    Ok(())
}

fn stop(args: &[String]) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root"])?;
    let roots = resolve_project_roots(options.required_non_blank("repo-root")?)?;
    let bootstrap_root = roots.bootstrap_root().as_path();
    let guard = ReportLifecycleGuard::acquire(bootstrap_root)?;
    match stop_server_locked(bootstrap_root, &guard)? {
        StopDisposition::AlreadyStopped => {
            println!("{{\"status\":\"stopped\",\"reason\":\"already_stopped\"}}");
        }
        StopDisposition::StaleStateRemoved(state) => {
            println!(
                "{{\"status\":\"stopped\",\"reason\":\"stale_state_removed\",\"instance_id\":{},\"pid\":{}}}",
                json_string(&state.instance_id),
                state.pid
            );
        }
        StopDisposition::CooperativeStop(state) => {
            println!(
                "{{\"status\":\"stopped\",\"reason\":\"cooperative_stop\",\"instance_id\":{},\"pid\":{}}}",
                json_string(&state.instance_id),
                state.pid
            );
        }
    }
    Ok(())
}

pub(super) fn stop_for_rollback_locked(
    bootstrap_root: &Path,
    guard: &ReportLifecycleGuard,
) -> CliResult<()> {
    stop_server_locked(bootstrap_root, guard).map(drop)
}

pub(super) fn require_stopped_for_rollback_locked(
    bootstrap_root: &Path,
    guard: &ReportLifecycleGuard,
) -> CliResult<()> {
    guard.require_root(bootstrap_root)?;
    let Some(server_root) = existing_server_directory(bootstrap_root)? else {
        return Ok(());
    };
    match read_state(&server_root)? {
        StateRead::Missing => Ok(()),
        StateRead::Malformed(detail) => Err(format!(
            "훅 산출물 정리 전에 보고서 서버 상태 형식이 잘못됐습니다: {detail}"
        )
        .into()),
        StateRead::Valid(state) => Err(format!(
            "훅 산출물 정리 전에 보고서 서버 상태 식별 정보 {}가 나타났습니다. 정확한 Missing 상태가 필요합니다",
            state.instance_id
        )
        .into()),
    }
}

enum StopDisposition {
    AlreadyStopped,
    StaleStateRemoved(ServerState),
    CooperativeStop(ServerState),
}

fn stop_server_locked(
    bootstrap_root: &Path,
    guard: &ReportLifecycleGuard,
) -> CliResult<StopDisposition> {
    guard.require_root(bootstrap_root)?;
    let Some(server_root) = existing_server_directory(bootstrap_root)? else {
        return Ok(StopDisposition::AlreadyStopped);
    };
    let state = match read_state(&server_root)? {
        StateRead::Missing => {
            return Ok(StopDisposition::AlreadyStopped);
        }
        StateRead::Malformed(detail) => {
            return Err(format!(
                "이전 소유권을 확인할 수 없어 잘못된 보고서 서버 상태 제거를 거부합니다: {detail}"
            )
            .into());
        }
        StateRead::Valid(state) => state,
    };

    let expected = expected_server_identity()?;
    match probe_health(&state, &expected) {
        Probe::Ready
        | Probe::OwnedUnavailable
        | Probe::LegacyV1
        | Probe::LegacyV2
        | Probe::WorkerVersionMismatch { .. } => {}
        Probe::Absent(_) => {
            remove_state_if_identity(&server_root, &state.instance_id)?;
            return Ok(StopDisposition::StaleStateRemoved(state));
        }
        Probe::IdentityMismatch(detail) => {
            return Err(format!(
                "실행 중인 접속점 응답의 식별 정보가 달라 보고서 서버 중지와 상태 제거를 거부합니다: {detail}"
            )
            .into());
        }
        Probe::Indeterminate(detail) => {
            return Err(format!(
                "접속점 소유권이 불확실하여 보고서 서버 중지와 상태 제거를 거부합니다: {detail}"
            )
            .into());
        }
    }

    cooperatively_stop_owned_server(&server_root, &state, &expected)?;
    Ok(StopDisposition::CooperativeStop(state))
}

fn cooperatively_stop_owned_server(
    server_root: &Path,
    state: &ServerState,
    expected: &ExpectedServerIdentity,
) -> CliResult<()> {
    send_cooperative_stop(state)?;
    let deadline =
        Instant::now().checked_add(START_WAIT).ok_or("보고서 서버 중지 대기 계산 범위 초과")?;
    while Instant::now() < deadline {
        match read_state(&server_root)? {
            StateRead::Missing => break,
            StateRead::Valid(observed) if observed.instance_id != state.instance_id => break,
            _ => thread::sleep(POLL_INTERVAL),
        }
    }
    match probe_health(state, expected) {
        Probe::Absent(_) => remove_state_if_identity(&server_root, &state.instance_id)?,
        Probe::Ready
        | Probe::OwnedUnavailable
        | Probe::LegacyV1
        | Probe::LegacyV2
        | Probe::WorkerVersionMismatch { .. } => {
            return Err(
                "대기 시간이 끝나기 전에 일치하는 보고서 서버가 협력 종료하지 않았습니다".into(),
            );
        }
        Probe::IdentityMismatch(detail) => {
            return Err(format!(
                "서버 부재를 확인하기 전에 중지 대상 보고서 서버의 식별 정보가 불확실해졌습니다: {detail}"
            )
            .into());
        }
        Probe::Indeterminate(detail) => {
            return Err(format!(
                "보고서 서버 중지에서 접속점 부재를 확인하지 못했습니다: {detail}"
            )
            .into());
        }
    }
    Ok(())
}

fn open(args: &[String]) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "port"])?;
    let bootstrap_root_argument = options.required_non_blank("repo-root")?;
    let port = parse_port(options.value("port"))?;
    let roots = resolve_project_roots(bootstrap_root_argument)?;
    let (state, reused) = ensure_started(
        roots.bootstrap_root().as_path(),
        roots.project_root().as_path(),
        bootstrap_root_argument,
        port,
    )?;
    let url = state.index_url();
    ChromePrivateBrowserLauncher
        .launch_private(&url)
        .map_err(|error| format!("상주 보고서 서버는 실행 중이나 {error}"))?;
    println!(
        "{{\"status\":\"opened\",\"reused\":{reused},\"instance_id\":{},\"pid\":{},\"project_report_url\":{}}}",
        json_string(&state.instance_id),
        state.pid,
        json_string(&url)
    );
    Ok(())
}

fn worker(args: &[String]) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "instance-id", "port", "lifecycle-lock-handoff"])?;
    if options.required_non_blank("lifecycle-lock-handoff")? != LIFECYCLE_HANDOFF_V1 {
        return Err("지원하지 않는 보고서 수명주기 잠금 인계입니다".into());
    }
    let roots = resolve_project_roots(options.required_non_blank("repo-root")?)?;
    let bootstrap_root = roots.bootstrap_root().as_path().to_path_buf();
    let project_root = roots.project_root().as_path().to_path_buf();
    let lifecycle_guard = ReportLifecycleGuard::from_worker_handoff(&bootstrap_root)?;
    let instance_id = options.required_non_blank("instance-id")?.to_owned();
    if !valid_instance_id(&instance_id) {
        return Err("--instance-id는 정확히 소문자 16진수 32자리여야 합니다".into());
    }
    let port =
        options.required_non_blank("port")?.parse::<u16>().map_err(|_| "--port는 u16 값 하나여야 합니다")?;

    read_current_binding(&bootstrap_root, &project_root, None)?;
    let server_root = ensure_server_directory(&bootstrap_root)?;
    let loader_bootstrap_root = bootstrap_root.clone();
    let operational_loader_bootstrap_root = bootstrap_root.clone();
    let operational_loader_project_root = project_root.clone();
    let progress_bootstrap_root = bootstrap_root.clone();
    let progress_project_root = project_root.clone();
    let scoped_bootstrap_root = bootstrap_root.clone();
    let scoped_project_root = project_root.clone();
    let evidence_bootstrap_root = bootstrap_root.clone();
    let server_identity = expected_server_identity()?;
    let frontend = ProjectDevelopmentReportRenderer::fixed_frontend();
    let frontend_identity = frontend.identity();
    let frontend = FixedProjectReportFrontendBundle::new(
        frontend.shell_html(),
        frontend.styles_css(),
        frontend.app_js(),
        frontend_identity.asset_version(),
    )?;
    let server = PersistentProjectReportServer::bind_with_operational_token_usage_loader(
        instance_id.clone(),
        port,
        server_identity.executable_sha256,
        frontend,
        move |selection| {
            trust::load_for_serving(&loader_bootstrap_root, selection)
                .map_err(|error| error.to_string())
        },
        move |publication_id| {
            trust::load_operational_token_usage(
                &operational_loader_bootstrap_root,
                &operational_loader_project_root,
                publication_id,
            )
        },
    )
    .map_err(|error| format!("보고서 서버 실행 프로세스가 루프백 수신기를 연결하지 못했습니다: {error}"))?;
    let server = server.with_cycle_progress_loader(move |cycle_id| {
        trust::load_cycle_progress(&progress_bootstrap_root, &progress_project_root, cycle_id)
            .map_err(|error| error.to_string())
    });
    let server = server.with_scoped_token_loader(move |scope| {
        trust::load_scoped_operational_token_usage(
            &scoped_bootstrap_root,
            &scoped_project_root,
            scope,
        )
        .map_err(|error| error.to_string())
    });
    let server = server.with_report_evidence_loader(move |selection, cycle_id, order| {
        super::evidence::load(&evidence_bootstrap_root, selection, cycle_id, order)
            .map_err(|error| error.to_string())
    });
    server.require_current_readiness()?;
    let state = ServerState {
        instance_id: instance_id.clone(),
        port: server.local_addr()?.port(),
        pid: std::process::id(),
    };
    write_state(&server_root, &state).map_err(|error| {
        format!("보고서 서버 실행 프로세스가 운영 상태를 원자적으로 확보하지 못했습니다: {error}")
    })?;
    lifecycle_guard.release()?;

    let run_result = server.run();
    let cleanup_result = remove_state_if_identity(&server_root, &instance_id);
    match (run_result, cleanup_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error.into()),
        (Ok(()), Err(error)) => Err(error),
        (Err(run_error), Err(cleanup_error)) => Err(format!(
            "상주 보고서 서버 실패({run_error}) 및 운영 상태 정리 실패({cleanup_error})"
        )
        .into()),
    }
}

fn ensure_started(
    bootstrap_root: &Path,
    _project_root: &Path,
    bootstrap_root_argument: &str,
    requested_port: u16,
) -> CliResult<(ServerState, bool)> {
    let lifecycle_guard = ReportLifecycleGuard::acquire(bootstrap_root)?;
    let server_root = ensure_server_directory(bootstrap_root)?;
    let expected = expected_server_identity()?;
    let mut current_trust_verified = false;

    match read_state(&server_root)? {
        StateRead::Valid(state) => match probe_health(&state, &expected) {
            Probe::Ready => return Ok((state, true)),
            Probe::OwnedUnavailable => {
                return Err(
                    "현재 통신 규약의 보고서 서버가 운영 상태를 소유하지만 Current를 사용할 수 없어 재시작을 거부합니다"
                        .into(),
                );
            }
            Probe::LegacyV1 | Probe::LegacyV2 | Probe::WorkerVersionMismatch { .. } => {
                trust::load_for_serving(
                    bootstrap_root,
                    &PersistentProjectReportSelection::Current,
                )?;
                current_trust_verified = true;
                cooperatively_stop_owned_server(&server_root, &state, &expected)?;
            }
            Probe::Absent(_) => remove_state_if_identity(&server_root, &state.instance_id)?,
            Probe::IdentityMismatch(detail) => {
                return Err(format!(
                    "실행 중인 접속점 응답의 식별 정보가 달라 보고서 서버 상태 교체를 거부합니다: {detail}"
                )
                .into());
            }
            Probe::Indeterminate(detail) => {
                return Err(format!(
                    "접속점 소유권이 불확실하여 보고서 서버 상태 교체를 거부합니다: {detail}"
                )
                .into());
            }
        },
        StateRead::Malformed(detail) => {
            return Err(format!(
                "이전 소유권을 확인할 수 없어 잘못된 보고서 서버 상태 교체를 거부합니다: {detail}"
            )
            .into());
        }
        StateRead::Missing => {}
    }

    if !current_trust_verified {
        trust::load_for_serving(bootstrap_root, &PersistentProjectReportSelection::Current)?;
    }
    let instance_id = new_instance_id()?;
    let executable = std::env::current_exe()?;
    let port_argument = requested_port.to_string();
    let handoff_stdio = lifecycle_guard.handoff_stdio()?;
    let mut worker_command = Command::new(executable);
    worker_command
        .args(["report", "__server-worker", "--repo-root", bootstrap_root_argument])
        .args(["--instance-id", instance_id.as_str()])
        .args(["--port", port_argument.as_str()])
        .args(["--lifecycle-lock-handoff", LIFECYCLE_HANDOFF_V1])
        .stdin(handoff_stdio)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    configure_persistent_worker_process(&mut worker_command);
    let mut child = worker_command.spawn()?;
    let mut worker_stderr = child.stderr.take().ok_or("보고서 실행 프로세스의 표준 오류 파이프가 없습니다")?;
    // Drain while the worker starts, so an error cannot fill the pipe and block exit.
    // The persistent worker must not inherit the calling client's output pipe.
    let worker_error = thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut detail = Vec::new();
        worker_stderr
            .by_ref()
            .take(MAX_SERVER_ERROR_DETAIL_BYTES as u64)
            .read_to_end(&mut detail)?;
        std::io::copy(&mut worker_stderr, &mut std::io::sink())?;
        Ok(detail)
    });
    drop(lifecycle_guard);
    let spawned_pid = child.id();
    let deadline =
        Instant::now().checked_add(START_WAIT).ok_or("보고서 서버 시작 대기 계산 범위 초과")?;
    while Instant::now() < deadline {
        match read_state(&server_root)? {
            StateRead::Valid(state) => match probe_health(&state, &expected) {
                Probe::Ready => {
                    let reused = state.instance_id != instance_id;
                    return Ok((state, reused));
                }
                Probe::OwnedUnavailable => {
                    return Err(
                        "보고서 서버 시작에서 Current 준비 없이 현재 통신 규약 소유권이 관측됐습니다"
                            .into(),
                    );
                }
                Probe::LegacyV1 | Probe::LegacyV2 | Probe::WorkerVersionMismatch { .. } => {
                    return Err(
                        "보고서 서버 시작에서 예상하지 않은 비호환 실행 프로세스가 관측됐습니다".into()
                    );
                }
                Probe::Absent(_) => {}
                Probe::IdentityMismatch(detail) => {
                    return Err(format!(
                        "보고서 서버 시작에서 식별 정보가 다른 실행 중 접속점이 관측됐습니다: {detail}"
                    )
                    .into());
                }
                Probe::Indeterminate(detail) => {
                    return Err(format!(
                        "보고서 서버 시작에서 불확실한 접속점 소유권이 관측됐습니다: {detail}"
                    )
                    .into());
                }
            },
            StateRead::Malformed(detail) => {
                return Err(format!(
                    "보고서 서버 시작에서 잘못된 운영 상태가 관측됐습니다: {detail}"
                )
                .into());
            }
            StateRead::Missing => {}
        }
        if let Some(exit) = child.try_wait()? {
            if let StateRead::Valid(state) = read_state(&server_root)? {
                match probe_health(&state, &expected) {
                    Probe::Ready => return Ok((state, true)),
                    Probe::OwnedUnavailable
                    | Probe::LegacyV1
                    | Probe::LegacyV2
                    | Probe::WorkerVersionMismatch { .. }
                    | Probe::Absent(_)
                    | Probe::IdentityMismatch(_)
                    | Probe::Indeterminate(_) => {}
                }
            }
            let detail = match worker_error.join() {
                Ok(Ok(bytes)) => String::from_utf8_lossy(&bytes).trim().to_owned(),
                Ok(Err(error)) => format!("실행 프로세스의 표준 오류를 읽을 수 없습니다: {error}"),
                Err(_) => "실행 프로세스의 표준 오류 읽기에서 패닉이 발생했습니다".to_owned(),
            };
            return Err(format!(
                "상주 보고서 서버 프로세스 {spawned_pid}가 준비 전에 종료됐습니다: {exit}; 표준 오류: {detail}"
            )
            .into());
        }
        thread::sleep(POLL_INTERVAL);
    }
    Err(format!(
        "상주 보고서 서버 프로세스 {spawned_pid}가 5초 안에 준비되지 않았습니다"
    )
    .into())
}

#[cfg(unix)]
fn configure_persistent_worker_process(command: &mut Command) {
    command.process_group(0);
}

#[cfg(not(unix))]
fn configure_persistent_worker_process(_command: &mut Command) {}

fn parse_port(value: Option<&str>) -> CliResult<u16> {
    value
        .map(str::parse::<u16>)
        .transpose()
        .map_err(|_| "--port는 u16 값 하나여야 합니다".into())
        .map(|port| port.unwrap_or(0))
}

fn print_running(state: &ServerState, reused: bool) {
    println!(
        "{{\"status\":\"running\",\"reused\":{reused},\"instance_id\":{},\"pid\":{},\"project_report_url\":{},\"readiness_url\":{}}}",
        json_string(&state.instance_id),
        state.pid,
        json_string(&state.index_url()),
        json_string(&state.readiness_url())
    );
}

#[derive(Clone)]
struct ServerState {
    instance_id: String,
    port: u16,
    pid: u32,
}

impl ServerState {
    fn index_url(&self) -> String {
        format!("http://127.0.0.1:{}/index.html", self.port)
    }

    fn readiness_url(&self) -> String {
        format!("http://127.0.0.1:{}/api/health", self.port)
    }

    fn encode(&self) -> String {
        format!(
            "{STATE_HEADER}\ninstance_id={}\nport={}\npid={}\n",
            self.instance_id, self.port, self.pid
        )
    }

    fn parse(value: &str) -> Result<Self, String> {
        let lines = value.lines().collect::<Vec<_>>();
        if lines.len() != 4 || lines[0] != STATE_HEADER {
            return Err("운영 상태의 구조를 지원하지 않습니다".to_owned());
        }
        let instance_id = lines[1]
            .strip_prefix("instance_id=")
            .ok_or_else(|| "운영 상태에 인스턴스 식별 정보가 없습니다".to_owned())?
            .to_owned();
        if !valid_instance_id(&instance_id) {
            return Err("운영 상태의 인스턴스 식별 정보가 올바르지 않습니다".to_owned());
        }
        let port = lines[2]
            .strip_prefix("port=")
            .ok_or_else(|| "운영 상태에 루프백 포트가 없습니다".to_owned())?
            .parse::<u16>()
            .map_err(|_| "운영 상태의 루프백 포트가 올바르지 않습니다".to_owned())?;
        if port == 0 {
            return Err("운영 상태에 연결되지 않은 루프백 포트가 기록됐습니다".to_owned());
        }
        let pid = lines[3]
            .strip_prefix("pid=")
            .ok_or_else(|| "운영 상태에 진단용 PID가 없습니다".to_owned())?
            .parse::<u32>()
            .map_err(|_| "운영 상태의 진단용 PID가 올바르지 않습니다".to_owned())?;
        Ok(Self { instance_id, port, pid })
    }
}

enum StateRead {
    Missing,
    Valid(ServerState),
    Malformed(String),
}

fn read_state(server_root: &Path) -> CliResult<StateRead> {
    // Worker cleanup removes the object and directory independently of readers.
    // Any lookup within this snapshot can therefore observe normal disappearance.
    match read_state_snapshot(server_root) {
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(StateRead::Missing)
        }
        result => result,
    }
}

fn read_state_snapshot(server_root: &Path) -> CliResult<StateRead> {
    let state_root = server_root.join(STATE_FILE);
    let metadata = fs::symlink_metadata(&state_root)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("프로젝트 보고서 서버 상태는 일반 디렉터리 하나여야 합니다".into());
    }
    let mut entries = fs::read_dir(&state_root)?;
    let Some(entry) = entries.next().transpose()? else {
        return Ok(StateRead::Missing);
    };
    if entries.next().transpose()?.is_some() {
        return Ok(StateRead::Malformed(
            "운영 상태에 소유권 객체가 여러 개 있습니다".to_owned(),
        ));
    }
    let object_identity = match entry.file_name().into_string() {
        Ok(identity) if valid_instance_id(&identity) => identity,
        _ => {
            return Ok(StateRead::Malformed(
                "운영 상태의 소유권 객체 식별 정보가 올바르지 않습니다".to_owned(),
            ));
        }
    };
    let object_path = entry.path();
    let object_metadata = fs::symlink_metadata(&object_path)?;
    if object_metadata.file_type().is_symlink() || !object_metadata.is_file() {
        return Err("프로젝트 보고서 서버 상태 객체는 일반 파일 하나여야 합니다".into());
    }
    let mut bytes = Vec::new();
    File::open(&object_path)?.take((MAX_STATE_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_STATE_BYTES {
        return Ok(StateRead::Malformed("운영 상태가 바이트 한도를 초과했습니다".to_owned()));
    }
    let value = match std::str::from_utf8(&bytes) {
        Ok(value) => value,
        Err(_) => {
            return Ok(StateRead::Malformed("운영 상태가 UTF-8이 아닙니다".to_owned()));
        }
    };
    Ok(match ServerState::parse(value) {
        Ok(state) if state.instance_id == object_identity => StateRead::Valid(state),
        Ok(_) => StateRead::Malformed(
            "운영 상태 식별 정보가 소유권 객체와 일치하지 않습니다".to_owned(),
        ),
        Err(detail) => StateRead::Malformed(detail),
    })
}

fn write_state(server_root: &Path, state: &ServerState) -> CliResult<()> {
    let state_path = server_root.join(STATE_FILE);
    let stage_root = server_root.join(format!(".state-stage-{}", state.instance_id));
    fs::create_dir(&stage_root)?;
    let object_path = stage_root.join(&state.instance_id);
    let result = (|| -> CliResult<()> {
        let mut object = OpenOptions::new().write(true).create_new(true).open(&object_path)?;
        let encoded = state.encode();
        object.write_all(encoded.as_bytes())?;
        object.sync_all()?;
        drop(object);
        sync_directory(&stage_root)?;
        fs::rename(&stage_root, &state_path)?;
        sync_directory(server_root)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&object_path);
        let _ = fs::remove_dir(&stage_root);
    }
    result
}

fn remove_state_if_identity(server_root: &Path, instance_id: &str) -> CliResult<()> {
    let state_root = server_root.join(STATE_FILE);
    let state_metadata = match fs::symlink_metadata(&state_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if state_metadata.file_type().is_symlink() || !state_metadata.is_dir() {
        return Err("프로젝트 보고서 서버 상태는 일반 디렉터리 하나여야 합니다".into());
    }
    let object_path = state_root.join(instance_id);
    match fs::symlink_metadata(&object_path) {
        Ok(metadata) if !metadata.file_type().is_symlink() && metadata.is_file() => {
            fs::remove_file(&object_path)?;
        }
        Ok(_) => {
            return Err("프로젝트 보고서 서버 상태 객체는 일반 파일 하나여야 합니다".into());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    match fs::remove_dir(&state_root) {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) => {}
        Err(error) => return Err(error.into()),
    }
    sync_directory(server_root)?;
    Ok(())
}

struct ExpectedServerIdentity {
    executable_sha256: Sha256Digest,
    executable_sha256_text: String,
    frontend_asset_version: String,
}

fn expected_server_identity() -> CliResult<ExpectedServerIdentity> {
    let executable = std::env::current_exe()?;
    let metadata = fs::symlink_metadata(&executable)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("현재 보고서 서버 실행 파일은 일반 파일 하나여야 합니다".into());
    }
    let executable_sha256 = Sha256Digest::of_payload(&fs::read(executable)?);
    let executable_sha256_text = executable_sha256.to_string();
    let frontend_asset_version =
        ProjectDevelopmentReportRenderer::fixed_frontend().identity().asset_version().to_string();
    Ok(ExpectedServerIdentity { executable_sha256, executable_sha256_text, frontend_asset_version })
}

#[derive(Debug, PartialEq, Eq)]
enum Probe {
    Ready,
    OwnedUnavailable,
    LegacyV1,
    LegacyV2,
    WorkerVersionMismatch { executable_sha256: String, frontend_asset_version: String },
    Absent(String),
    Indeterminate(String),
    IdentityMismatch(String),
}

fn probe_health(state: &ServerState, expected: &ExpectedServerIdentity) -> Probe {
    let response = match http_request(state, "GET", "/api/health") {
        Ok(response) => response,
        Err(ControlRequestError::EndpointAbsent(detail)) => return Probe::Absent(detail),
        Err(ControlRequestError::Indeterminate(detail)) => return Probe::Indeterminate(detail),
    };
    classify_health_response(state, &response, expected)
}

fn classify_health_response(
    state: &ServerState,
    response: &ControlResponse,
    expected: &ExpectedServerIdentity,
) -> Probe {
    if let Some((availability, instance_id, executable_sha256, frontend_asset_version)) =
        current_health_response(response)
    {
        if instance_id != state.instance_id {
            return Probe::IdentityMismatch(
                "루프백 상태 응답이 다른 인스턴스 식별 정보에 속합니다".to_owned(),
            );
        }
        if executable_sha256 != expected.executable_sha256_text
            || frontend_asset_version != expected.frontend_asset_version
        {
            return Probe::WorkerVersionMismatch {
                executable_sha256: executable_sha256.to_owned(),
                frontend_asset_version: frontend_asset_version.to_owned(),
            };
        }
        return match availability {
            HealthAvailability::Ready => Probe::Ready,
            HealthAvailability::Unavailable => Probe::OwnedUnavailable,
        };
    }
    if let Some(instance_id) = legacy_v2_health_instance(response) {
        if instance_id != state.instance_id {
            return Probe::IdentityMismatch(
                "루프백 상태 응답이 다른 인스턴스 식별 정보에 속합니다".to_owned(),
            );
        }
        return Probe::LegacyV2;
    }
    if let Some(instance_id) = legacy_v1_health_instance(response) {
        if instance_id != state.instance_id {
            return Probe::IdentityMismatch(
                "루프백 상태 응답이 다른 인스턴스 식별 정보에 속합니다".to_owned(),
            );
        }
        return Probe::LegacyV1;
    }
    Probe::Indeterminate(
        "루프백 상태 응답이 지원되는 정확한 준비 계약과 일치하지 않습니다".to_owned(),
    )
}

#[derive(Clone, Copy)]
enum HealthAvailability {
    Ready,
    Unavailable,
}

fn current_health_response(
    response: &ControlResponse,
) -> Option<(HealthAvailability, &str, &str, &str)> {
    match response.status_line.as_str() {
        "HTTP/1.1 200 OK" => current_health_body(&response.body, "ready").map(
            |(instance_id, executable_sha256, frontend_asset_version)| {
                (HealthAvailability::Ready, instance_id, executable_sha256, frontend_asset_version)
            },
        ),
        "HTTP/1.1 503 Service Unavailable" => current_health_body(&response.body, "unavailable")
            .map(|(instance_id, executable_sha256, frontend_asset_version)| {
                (
                    HealthAvailability::Unavailable,
                    instance_id,
                    executable_sha256,
                    frontend_asset_version,
                )
            }),
        _ => None,
    }
}

fn current_health_body<'a>(body: &'a str, status: &str) -> Option<(&'a str, &'a str, &'a str)> {
    let prefix = format!(
        "{{\"status\":\"{status}\",\"protocol\":\"{PERSISTENT_REPORT_READINESS_PROTOCOL}\",\"instance_id\":\""
    );
    let remainder = body.strip_prefix(&prefix)?;
    let (instance_id, remainder) = remainder.split_once("\",\"executable_sha256\":\"")?;
    let (executable_sha256, remainder) =
        remainder.split_once("\",\"frontend_asset_version\":\"")?;
    let frontend_asset_version = remainder.strip_suffix("\"}")?;
    (valid_instance_id(instance_id)
        && valid_sha256(executable_sha256)
        && valid_sha256(frontend_asset_version))
    .then_some((instance_id, executable_sha256, frontend_asset_version))
}

fn legacy_v2_health_instance(response: &ControlResponse) -> Option<&str> {
    let status = match response.status_line.as_str() {
        "HTTP/1.1 200 OK" => "ready",
        "HTTP/1.1 503 Service Unavailable" => "unavailable",
        _ => return None,
    };
    let prefix = format!(
        "{{\"status\":\"{status}\",\"protocol\":\"{LEGACY_REPORT_READINESS_PROTOCOL_V2}\",\"instance_id\":\""
    );
    let instance_id = instance_after_prefix(&response.body, &prefix)?;
    valid_instance_id(instance_id).then_some(instance_id)
}

fn legacy_v1_health_instance(response: &ControlResponse) -> Option<&str> {
    if response.status_line != "HTTP/1.1 200 OK" {
        return None;
    }
    let prefix = "{\"status\":\"running\",\"instance_id\":\"";
    let instance_id = instance_after_prefix(&response.body, prefix)?;
    valid_instance_id(instance_id).then_some(instance_id)
}

fn instance_after_prefix<'a>(body: &'a str, prefix: &str) -> Option<&'a str> {
    body.strip_prefix(prefix)?.strip_suffix("\"}")
}

fn send_cooperative_stop(state: &ServerState) -> CliResult<()> {
    let target = format!("/api/stop/{}", state.instance_id);
    let response = http_request(state, "POST", &target).map_err(|error| {
        format!("일치하는 보고서 서버가 협력 종료를 거부했습니다: {}", error.into_detail())
    })?;
    let expected = format!("{{\"status\":\"stopping\",\"instance_id\":\"{}\"}}", state.instance_id);
    if response.status_line != "HTTP/1.1 200 OK" || response.body != expected {
        return Err("협력 종료 응답이 기록된 인스턴스 식별 정보와 다릅니다".into());
    }
    Ok(())
}

struct ControlResponse {
    status_line: String,
    body: String,
}

enum ControlRequestError {
    EndpointAbsent(String),
    Indeterminate(String),
}

impl ControlRequestError {
    fn into_detail(self) -> String {
        match self {
            Self::EndpointAbsent(detail) | Self::Indeterminate(detail) => detail,
        }
    }
}

fn http_request(
    state: &ServerState,
    method: &str,
    target: &str,
) -> Result<ControlResponse, ControlRequestError> {
    let address = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, state.port));
    let mut stream = TcpStream::connect_timeout(&address, CONTROL_TIMEOUT).map_err(|error| {
        let detail = format!("루프백 연결 실패: {error}");
        if error.kind() == std::io::ErrorKind::ConnectionRefused {
            ControlRequestError::EndpointAbsent(detail)
        } else {
            ControlRequestError::Indeterminate(detail)
        }
    })?;
    stream.set_read_timeout(Some(CONTROL_TIMEOUT)).map_err(|error| {
        ControlRequestError::Indeterminate(format!("루프백 읽기 제한 시간 설정 실패: {error}"))
    })?;
    stream.set_write_timeout(Some(CONTROL_TIMEOUT)).map_err(|error| {
        ControlRequestError::Indeterminate(format!("루프백 쓰기 제한 시간 설정 실패: {error}"))
    })?;
    let request = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        state.port
    );
    stream.write_all(request.as_bytes()).map_err(|error| {
        ControlRequestError::Indeterminate(format!("루프백 요청 쓰기 실패: {error}"))
    })?;
    let _ = stream.shutdown(Shutdown::Write);
    let mut response = Vec::new();
    (&mut stream).take(MAX_HTTP_RESPONSE_BYTES + 1).read_to_end(&mut response).map_err(
        |error| {
            ControlRequestError::Indeterminate(format!("루프백 응답 읽기 실패: {error}"))
        },
    )?;
    if response.len() as u64 > MAX_HTTP_RESPONSE_BYTES {
        return Err(ControlRequestError::Indeterminate(
            "루프백 응답이 바이트 한도를 초과했습니다".to_owned(),
        ));
    }
    let separator =
        response.windows(4).position(|window| window == b"\r\n\r\n").ok_or_else(|| {
            ControlRequestError::Indeterminate(
                "루프백 응답에 HTTP 헤더 경계가 없습니다".to_owned(),
            )
        })?;
    let header = std::str::from_utf8(&response[..separator]).map_err(|_| {
        ControlRequestError::Indeterminate("루프백 응답 헤더가 UTF-8이 아닙니다".to_owned())
    })?;
    let status_line = header.lines().next().ok_or_else(|| {
        ControlRequestError::Indeterminate(
            "루프백 응답에 HTTP 상태 줄이 없습니다".to_owned(),
        )
    })?;
    if !status_line.starts_with("HTTP/1.1 ") {
        return Err(ControlRequestError::Indeterminate(
            "루프백 응답의 HTTP 상태 줄을 지원하지 않습니다".to_owned(),
        ));
    }
    let body =
        std::str::from_utf8(&response[separator + 4..]).map(str::to_owned).map_err(|_| {
            ControlRequestError::Indeterminate("루프백 응답 본문이 UTF-8이 아닙니다".to_owned())
        })?;
    Ok(ControlResponse { status_line: status_line.to_owned(), body })
}

fn existing_server_directory(bootstrap_root: &Path) -> CliResult<Option<PathBuf>> {
    let state_root = bootstrap_root.join(PROJECT_STATE_DIRECTORY);
    match fs::symlink_metadata(&state_root) {
        Ok(_) => require_plain_directory(&state_root, "BootstrapRoot .xavi 디렉터리")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let projects_root = state_root.join("projects");
    match fs::symlink_metadata(&projects_root) {
        Ok(_) => require_plain_directory(&projects_root, "BootstrapRoot 프로젝트 디렉터리")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let project_state_root = automatic_project_state_root(bootstrap_root)?;
    match fs::symlink_metadata(&project_state_root) {
        Ok(_) => require_plain_directory(&project_state_root, "자동 프로젝트 상태 디렉터리")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let server_root = project_state_root.join(SERVER_DIRECTORY);
    match fs::symlink_metadata(&server_root) {
        Ok(_) => {
            require_plain_directory(&server_root, "프로젝트 보고서 서버 상태 디렉터리")?;
            Ok(Some(server_root))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn lifecycle_lock_root(bootstrap_root: &Path) -> CliResult<PathBuf> {
    let lock_root = bootstrap_root.join(PROJECT_STATE_DIRECTORY);
    require_plain_directory(&lock_root, "BootstrapRoot .xavi 수명주기 잠금 디렉터리")?;
    Ok(lock_root)
}

#[cfg(unix)]
fn open_lifecycle_lock_directory(lock_root: &Path) -> CliResult<File> {
    let file = File::open(lock_root)?;
    validate_open_lifecycle_lock(lock_root, &file)?;
    Ok(file)
}

#[cfg(not(unix))]
fn open_lifecycle_lock_directory(_lock_root: &Path) -> CliResult<File> {
    Err("보고서 수명주기 직렬화에는 Unix 권고형 디렉터리 잠금이 필요합니다".into())
}

#[cfg(unix)]
fn validate_open_lifecycle_lock(lock_root: &Path, file: &File) -> CliResult<()> {
    let path_metadata = fs::symlink_metadata(lock_root)?;
    if path_metadata.file_type().is_symlink() || !path_metadata.is_dir() {
        return Err("보고서 수명주기 잠금은 일반 BootstrapRoot .xavi 디렉터리여야 합니다".into());
    }
    let open_metadata = file.metadata()?;
    if !open_metadata.is_dir() {
        return Err("열린 보고서 수명주기 잠금 식별 대상이 디렉터리가 아닙니다".into());
    }
    if path_metadata.dev() != open_metadata.dev() || path_metadata.ino() != open_metadata.ino() {
        return Err("BootstrapRoot .xavi 수명주기 잠금 식별 대상이 변경됐습니다".into());
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_open_lifecycle_lock(_lock_root: &Path, _file: &File) -> CliResult<()> {
    Err("보고서 수명주기 잠금 식별 검증에는 Unix 메타데이터가 필요합니다".into())
}

fn try_lock_lifecycle(file: &File) -> CliResult<()> {
    file.try_lock_exclusive().map_err(|error| {
        if error.kind() == std::io::ErrorKind::WouldBlock {
            "보고서 수명주기가 사용 중입니다. 동시 start, open, stop 또는 rollback을 거부합니다".into()
        } else {
            format!("보고서 수명주기 권고형 잠금 획득 실패: {error}").into()
        }
    })
}

fn ensure_server_directory(bootstrap_root: &Path) -> CliResult<PathBuf> {
    let project_state_root = resolve_automatic_project_state_root(bootstrap_root)?;
    let server_root = project_state_root.join(SERVER_DIRECTORY);
    match fs::symlink_metadata(&server_root) {
        Ok(_) => require_plain_directory(&server_root, "프로젝트 보고서 서버 상태 디렉터리")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&server_root)?;
            require_plain_directory(&server_root, "생성된 프로젝트 보고서 서버 상태 디렉터리")?;
            sync_directory(&project_state_root)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(server_root)
}

fn require_plain_directory(path: &Path, label: &str) -> CliResult<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!("{label}은 일반 디렉터리 하나여야 합니다: {}", path.display()).into());
    }
    if fs::canonicalize(path)? != path {
        return Err(format!("{label}은 정확한 정식 경로를 사용해야 합니다: {}", path.display()).into());
    }
    Ok(())
}

fn sync_directory(path: &Path) -> CliResult<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

fn new_instance_id() -> CliResult<String> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let sequence = u128::from(INSTANCE_SEQUENCE.fetch_add(1, Ordering::Relaxed));
    let pid = u128::from(std::process::id());
    Ok(format!("{:032x}", nanos ^ (pid << 64) ^ sequence))
}

fn valid_instance_id(value: &str) -> bool {
    value.len() == 32
        && value.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::sync::{Arc, Barrier};
    use ody_report_runtime::project_profile::ensure_automatic_cycle_html_report_root;

    const FIRST_ID: &str = "11111111111111111111111111111111";
    const SECOND_ID: &str = "22222222222222222222222222222222";
    const REPLACEMENT_ID: &str = "33333333333333333333333333333333";
    const TEST_SESSION_ID: &str = "runtime-session-1";
    const TEST_CYCLE_ID: &str = "cycle-1";
    const EXPECTED_PUBLICATION_ID: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new(label: &str) -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("test clock must follow the Unix epoch")
                .as_nanos();
            let root = std::env::temp_dir()
                .join(format!("ody-report-server-state-{label}-{}-{unique}", std::process::id()));
            fs::create_dir(&root).expect("isolated server-state test root must be created");
            Self(
                fs::canonicalize(root)
                    .expect("isolated server-state test root must have one canonical path"),
            )
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn state(instance_id: &str, port: u16, pid: u32) -> ServerState {
        ServerState { instance_id: instance_id.to_owned(), port, pid }
    }

    fn expected_identity() -> ExpectedServerIdentity {
        let executable_sha256 = Sha256Digest::of_payload(b"expected-report-worker");
        ExpectedServerIdentity {
            executable_sha256,
            executable_sha256_text: executable_sha256.to_string(),
            frontend_asset_version: Sha256Digest::of_payload(b"expected-fixed-frontend")
                .to_string(),
        }
    }

    #[derive(Clone, Copy)]
    enum Case20Read {
        Match,
        Changed,
        Error(&'static str),
    }

    fn run_case20(
        reads: &[Case20Read],
        lifecycle_error: Option<&str>,
    ) -> (Stage10ReportAccessObservationV1, String) {
        use Case20Read::*;
        let pointer = Sha256Digest::of_payload(b"expected-current-pointer");
        let read_index = Cell::new(0);
        let order = RefCell::new(String::new());
        let observation = acquire_stage10_report_access_with(
            TEST_CYCLE_ID,
            EXPECTED_PUBLICATION_ID,
            pointer,
            |cycle_id| {
                order.borrow_mut().push(match cycle_id {
                    Some(TEST_CYCLE_ID) => 'r',
                    None => 'l',
                    Some(other) => panic!("unexpected required cycle: {other}"),
                });
                let index = read_index.replace(read_index.get() + 1);
                match reads[index] {
                    Match => Ok((EXPECTED_PUBLICATION_ID.to_owned(), pointer)),
                    Changed => Ok((
                        EXPECTED_PUBLICATION_ID.to_owned(),
                        Sha256Digest::of_payload(b"changed-current-pointer"),
                    )),
                    Error(detail) => Err(detail.into()),
                }
            },
            || {
                order.borrow_mut().push('s');
                match lifecycle_error {
                    Some(detail) => Err(detail.to_owned().into()),
                    None => Ok((state(FIRST_ID, 41001, 101), false)),
                }
            },
        )
        .expect("the fixture must produce one typed Stage 10 observation");
        (observation, order.into_inner())
    }

    fn assert_case20(
        reads: &[Case20Read],
        lifecycle_error: Option<&str>,
        code: Stage10ReportAccessUnavailableCodeV1,
        detail: &str,
        order: &str,
    ) {
        let (observation, actual_order) = run_case20(reads, lifecycle_error);
        assert_eq!(actual_order, order);
        assert_eq!(
            observation,
            Stage10ReportAccessObservationV1::unavailable(code, detail, EXPECTED_PUBLICATION_ID,)
                .expect("the expected unavailable fixture must be valid")
        );
    }

    #[test]
    fn case20_stage10_access_contract() {
        use Case20Read::*;
        use Stage10ReportAccessUnavailableCodeV1::*;
        const ERR: &str = "required Current read failed exactly";
        const PRE: &str = "pre-start 필수 싸이클 또는 최신 Current 연결이 예상 FinalClose 연결과 다릅니다";
        const POST: &str = "post-start 필수 싸이클 또는 최신 Current 연결이 예상 FinalClose 연결과 다릅니다";
        const LIFE: &str = "raw lifecycle detail\nwith exact bytes";

        let (ready, order) = run_case20(&[Match, Match, Match, Match], None);
        assert_eq!(order, "rlsrl");
        assert_eq!(
            ready,
            Stage10ReportAccessObservationV1::ready(
                "http://127.0.0.1:41001/index.html",
                EXPECTED_PUBLICATION_ID,
                Sha256Digest::of_payload(b"expected-current-pointer"),
            )
            .expect("the expected ready fixture must be valid")
        );

        assert_case20(&[Error(ERR), Error("latest")], None, CurrentUnavailable, ERR, "rl");
        assert_case20(&[Error(ERR), Changed], None, CurrentBindingChanged, PRE, "rl");
        assert_case20(&[Match, Match, Match, Changed], None, CurrentBindingChanged, POST, "rlsrl");
        assert_case20(&[Match, Match], Some(LIFE), ServerLifecycleUnavailable, LIFE, "rls");

        let raw = "x".repeat(MAX_SERVER_ERROR_DETAIL_BYTES + 1);
        let detail = format!(
            "서버 수명주기 오류 상세가 {MAX_SERVER_ERROR_DETAIL_BYTES}바이트를 초과했습니다: byte_length={} sha256={}",
            raw.len(),
            Sha256Digest::of_payload(raw.as_bytes())
        );
        assert_eq!(raw.len(), 16_385);
        assert_case20(&[Match, Match], Some(&raw), ServerErrorDetailOversize, &detail, "rls");
    }

    #[test]
    fn case2_final_close_environment_checks_real_loopback_access() {
        require_report_execution_environment().unwrap();
    }

    fn assert_valid_state(server_root: &Path, expected_id: &str) {
        match read_state(server_root).expect("operational state must be readable") {
            StateRead::Valid(observed) => assert_eq!(observed.instance_id, expected_id),
            StateRead::Missing => panic!("expected one operational ownership object"),
            StateRead::Malformed(detail) => panic!("expected valid operational state: {detail}"),
        }
    }

    fn automatic_bootstrap_root(label: &str) -> TestRoot {
        let root = TestRoot::new(label);
        let project_root = root.path().join("project");
        fs::create_dir(&project_root).expect("isolated ProjectRoot must be created");
        ensure_automatic_cycle_html_report_root(
            root.path(),
            &project_root,
            TEST_SESSION_ID,
            TEST_CYCLE_ID,
        )
        .expect("isolated automatic report hierarchy must be created");
        root
    }

    #[test]
    fn c16_bootstrap_serving_and_readiness_work_with_unopenable_databases() {
        use ody_report_runtime::content_addressed_report::ProjectReportPublicationId;
        use ody_report_runtime::project_report_runtime::ProjectReportDataBundle;
        let root = automatic_bootstrap_root("file-only-serving");
        let frontend = ProjectDevelopmentReportRenderer::fixed_frontend();
        let identity = frontend.identity();
        let bytes = format!(
            "{{\"schema\":\"xavi-project-report-data-v1\",\"frontend\":{{\"asset_version\":\"{}\",\"shell_sha256\":\"{}\",\"styles_sha256\":\"{}\",\"script_sha256\":\"{}\"}}}}",
            identity.asset_version(),
            identity.shell_sha256(),
            identity.styles_sha256(),
            identity.script_sha256(),
        );
        let bundle = ProjectReportDataBundle::new(
            bytes.as_bytes(),
            identity.shell_sha256(),
            identity.styles_sha256(),
            identity.script_sha256(),
            identity.asset_version(),
        )
        .unwrap();
        let store = ContentAddressedProjectReportStore::open_cycle(
            root.path(),
            root.path().join("project"),
            TEST_SESSION_ID,
            TEST_CYCLE_ID,
        )
        .unwrap();
        let id =
            ProjectReportPublicationId::from_digest(Sha256Digest::of_payload(b"file-only-serving"));
        let receipt = store.prepare(&id, &bundle).unwrap();
        store.promote_current(&receipt).unwrap();
        let (_, digest) = store.load_current_with_pointer_sha256().unwrap();
        crate::project_report_entrypoint::publish_stage9_selection(root.path(), &receipt, digest)
            .unwrap();
        fs::create_dir(root.path().join(".xavi/bootstrap_history.sqlite3")).unwrap();
        fs::create_dir_all(root.path().join(".xavi/cycles/cycle-1/canonical.sqlite3")).unwrap();
        assert_eq!(
            read_current_binding(root.path(), &root.path().join("project"), Some(TEST_CYCLE_ID))
                .unwrap(),
            (id.as_str().to_owned(), digest)
        );
        assert_eq!(
            trust::load_for_serving(
                root.path(),
                &PersistentProjectReportSelection::Publication(id.to_string())
            )
            .unwrap()
            .unwrap()
            .published(),
            &receipt
        );
        let loader_root = root.path().to_owned();
        let frontend = FixedProjectReportFrontendBundle::new(
            frontend.shell_html(),
            frontend.styles_css(),
            frontend.app_js(),
            identity.asset_version(),
        )
        .unwrap();
        let server = PersistentProjectReportServer::bind(
            FIRST_ID,
            0,
            Sha256Digest::of_payload(b"worker"),
            frontend,
            move |selection| {
                trust::load_for_serving(&loader_root, selection).map_err(|error| error.to_string())
            },
        )
        .unwrap();
        server.require_current_readiness().unwrap();
        assert!(root.path().join(".xavi/bootstrap_history.sqlite3").is_dir());
        assert!(root.path().join(".xavi/cycles/cycle-1/canonical.sqlite3").is_dir());
    }

    #[test]
    fn automatic_project_server_state_and_rollback_guard_ignore_legacy_root() {
        let root = automatic_bootstrap_root("automatic-state");
        let project_state_root = resolve_automatic_project_state_root(root.path())
            .expect("automatic project state root must resolve");
        assert_eq!(
            project_state_root,
            root.path().join(PROJECT_STATE_DIRECTORY).join("projects/project")
        );
        let server_root = project_state_root.join(SERVER_DIRECTORY);
        let legacy_report_root = root.path().join(PROJECT_STATE_DIRECTORY).join("project-report");
        let legacy_server_root = legacy_report_root.join(SERVER_DIRECTORY);
        fs::create_dir_all(&legacy_server_root)
            .expect("legacy server-state fixture must be created");
        let legacy_sentinel = legacy_report_root.join("sentinel.bin");
        fs::write(&legacy_sentinel, b"legacy-report-bytes")
            .expect("legacy sentinel must be written");
        write_state(&legacy_server_root, &state(SECOND_ID, 41002, 202))
            .expect("legacy state fixture must be written");
        let legacy_state_path = legacy_server_root.join(STATE_FILE).join(SECOND_ID);
        let legacy_state_bytes =
            fs::read(&legacy_state_path).expect("legacy state must be readable");

        assert_eq!(
            ensure_server_directory(root.path())
                .expect("automatic project state must own the server directory"),
            server_root
        );
        let closed_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("closed-port fixture must bind first");
        let closed_port = closed_listener
            .local_addr()
            .expect("closed-port fixture address must be readable")
            .port();
        drop(closed_listener);
        write_state(&server_root, &state(FIRST_ID, closed_port, 101))
            .expect("automatic project state must be written");
        assert_eq!(
            existing_server_directory(root.path())
                .expect("automatic server directory must resolve"),
            Some(server_root.clone())
        );

        let guard = ReportLifecycleGuard::acquire(root.path())
            .expect("rollback must lock the always-present BootstrapRoot .xavi 디렉터리");
        stop_for_rollback_locked(root.path(), &guard)
            .expect("closed automatic-project state must be removed");
        require_stopped_for_rollback_locked(root.path(), &guard)
            .expect("automatic-project state must satisfy exact Missing recheck");
        assert!(matches!(
            read_state(&server_root).expect("connected state must remain readable"),
            StateRead::Missing
        ));
        assert_eq!(
            fs::read(&legacy_sentinel).expect("legacy sentinel must remain readable"),
            b"legacy-report-bytes"
        );
        assert_eq!(
            fs::read(&legacy_state_path).expect("legacy state must remain readable"),
            legacy_state_bytes
        );
        assert_valid_state(&legacy_server_root, SECOND_ID);
    }

    #[test]
    fn concurrent_ensure_cannot_enter_while_rollback_lifecycle_guard_is_held() {
        // Other tests can spawn while this descriptor is open. A fork temporarily
        // inherits its lock even with CLOEXEC, so check last-close semantics in an
        // isolated harness without weakening the worker's deliberate lock handoff.
        const TEST_NAME: &str = "project_report_entrypoint::server_lifecycle::tests::concurrent_ensure_cannot_enter_while_rollback_lifecycle_guard_is_held";
        const ISOLATED_TEST: &str = "ODY_REPORT_LIFECYCLE_LOCK_TEST";
        if std::env::var(ISOLATED_TEST).as_deref() != Ok(TEST_NAME) {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST_NAME, "--test-threads=1", "--format=pretty"])
                .env(ISOLATED_TEST, TEST_NAME)
                .stdin(Stdio::null())
                .output()
                .expect("isolated lifecycle lock test must start");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "stdout={stdout}\nstderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                stdout.contains(&format!("test {TEST_NAME} ... ok")),
                "isolated lifecycle lock test must actually run: {stdout}"
            );
            return;
        }

        let root = automatic_bootstrap_root("lifecycle-contention");
        let guard = ReportLifecycleGuard::acquire(root.path())
            .expect("first lifecycle entrant must acquire the advisory lock");
        let competing_root = root.path().to_path_buf();
        let competing = thread::spawn(move || {
            ReportLifecycleGuard::acquire(&competing_root)
                .map(drop)
                .map_err(|error| error.to_string())
        })
        .join()
        .expect("competing lifecycle entrant must not panic");
        assert!(
            competing
                .expect_err("competing ensure must fail closed while rollback owns the guard")
                .contains("보고서 수명주기가 사용 중")
        );

        drop(guard);
        ReportLifecycleGuard::acquire(root.path())
            .map(drop)
            .expect("closing the owning descriptor must release the advisory lock");
    }

    #[cfg(unix)]
    #[test]
    fn persistent_worker_spawn_uses_own_process_group() {
        struct ChildReaper(std::process::Child);

        impl Drop for ChildReaper {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let mut command = Command::new("/bin/sleep");
        command.arg("5").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        configure_persistent_worker_process(&mut command);
        let child = command.spawn().expect("bounded worker fixture must spawn");
        let pid = child.id();
        let _child = ChildReaper(child);

        let pid_argument = pid.to_string();
        let observed = Command::new("/bin/ps")
            .args(["-o", "pgid=", "-p", pid_argument.as_str()])
            .output()
            .expect("worker process-group identity must be inspectable");
        assert!(observed.status.success(), "/bin/ps must inspect the bounded worker");
        let pgid = std::str::from_utf8(&observed.stdout)
            .expect("worker process-group output must be UTF-8")
            .trim()
            .parse::<u32>()
            .expect("worker process-group output must be one u32");
        assert_eq!(pgid, pid);
    }

    #[cfg(unix)]
    #[test]
    fn worker_descriptor_handoff_retains_lock_until_state_claim_release() {
        let root = automatic_bootstrap_root("lifecycle-handoff");
        let parent = ReportLifecycleGuard::acquire(root.path())
            .expect("parent ensure must acquire the lifecycle guard");
        let inherited = parent
            .file
            .try_clone()
            .expect("worker fixture must duplicate the locked file description");
        let worker = ReportLifecycleGuard::from_handoff_file(root.path(), inherited)
            .expect("worker must accept the exact inherited .xavi directory descriptor");
        drop(parent);

        let error = ReportLifecycleGuard::acquire(root.path())
            .map(drop)
            .expect_err("rollback must not enter between parent spawn and worker state claim");
        assert!(error.to_string().contains("보고서 수명주기가 사용 중"));

        worker.release().expect("worker state-claim completion must release the inherited lock");
        ReportLifecycleGuard::acquire(root.path())
            .map(drop)
            .expect("rollback may enter after worker releases its claim guard");
    }

    #[test]
    fn rollback_absence_recheck_rejects_replacement_state_without_removing_it() {
        let root = automatic_bootstrap_root("rollback-replacement");
        let guard = ReportLifecycleGuard::acquire(root.path())
            .expect("rollback fixture must acquire the lifecycle guard");
        let server_root = ensure_server_directory(root.path())
            .expect("replacement fixture server directory must be created under the guard");
        write_state(&server_root, &state(REPLACEMENT_ID, 41003, 303))
            .expect("replacement fixture state must be claimed");

        let error = require_stopped_for_rollback_locked(root.path(), &guard)
            .expect_err("replacement state must fail closed before hook cleanup");

        assert!(error.to_string().contains(REPLACEMENT_ID));
        assert_valid_state(&server_root, REPLACEMENT_ID);
    }

    #[test]
    fn case1_state_observation_accepts_concurrent_worker_cleanup() {
        let root = TestRoot::new("concurrent-worker-cleanup");
        let finished = std::sync::atomic::AtomicBool::new(false);
        thread::scope(|scope| {
            let reader = scope.spawn(|| {
                while !finished.load(Ordering::Acquire) {
                    match read_state(root.path()).expect("worker cleanup is normal state absence") {
                        StateRead::Missing | StateRead::Valid(_) => {}
                        StateRead::Malformed(detail) => {
                            panic!("atomic state became malformed: {detail}")
                        }
                    }
                }
            });
            let cleanup_result = (|| -> CliResult<()> {
                for sequence in 1..=100 {
                    let identity = format!("{sequence:032x}");
                    write_state(root.path(), &state(&identity, 43121, 7))?;
                    remove_state_if_identity(root.path(), &identity)?;
                }
                Ok(())
            })();
            finished.store(true, Ordering::Release);
            reader.join().unwrap();
            cleanup_result.unwrap();
        });
    }

    #[test]
    #[cfg(unix)]
    fn case1_state_observation_does_not_hide_corruption_or_dangling_symlinks() {
        let root = TestRoot::new("invalid-state-is-not-absence");
        write_state(root.path(), &state(FIRST_ID, 43121, 7)).unwrap();
        let state_root = root.path().join(STATE_FILE);
        let object_path = state_root.join(FIRST_ID);
        fs::write(&object_path, "corrupted state").unwrap();
        assert!(matches!(read_state(root.path()).unwrap(), StateRead::Malformed(_)));
        fs::remove_file(&object_path).unwrap();
        std::os::unix::fs::symlink(root.path().join("absent-object"), &object_path).unwrap();
        assert!(read_state(root.path()).err().unwrap().to_string().contains("일반 파일"));
        fs::remove_file(&object_path).unwrap();
        fs::remove_dir(&state_root).unwrap();
        std::os::unix::fs::symlink(root.path().join("absent-directory"), &state_root).unwrap();
        assert!(read_state(root.path()).err().unwrap().to_string().contains("일반 디렉터리"));
    }

    #[test]
    fn state_claim_is_single_owner_and_identity_scoped_cleanup_preserves_replacement() {
        let root = TestRoot::new("claim");
        let server_root = Arc::new(root.path().to_path_buf());
        let barrier = Arc::new(Barrier::new(3));
        let claims = [state(FIRST_ID, 41001, 101), state(SECOND_ID, 41002, 202)];
        let mut workers = Vec::new();
        for claim in claims {
            let worker_root = Arc::clone(&server_root);
            let worker_barrier = Arc::clone(&barrier);
            workers.push(thread::spawn(move || {
                worker_barrier.wait();
                let identity = claim.instance_id.clone();
                (identity, write_state(&worker_root, &claim).is_ok())
            }));
        }
        barrier.wait();
        let outcomes = workers
            .into_iter()
            .map(|worker| worker.join().expect("state claimant must not panic"))
            .collect::<Vec<_>>();
        assert_eq!(outcomes.iter().filter(|(_, won)| *won).count(), 1);
        let winner = outcomes
            .iter()
            .find_map(|(identity, won)| won.then_some(identity.as_str()))
            .expect("one state claimant must win");
        let loser = outcomes
            .iter()
            .find_map(|(identity, won)| (!won).then_some(identity.as_str()))
            .expect("one state claimant must lose");
        assert_valid_state(&server_root, winner);

        remove_state_if_identity(&server_root, loser)
            .expect("different identity cleanup must be harmless");
        assert_valid_state(&server_root, winner);

        remove_state_if_identity(&server_root, winner)
            .expect("current owner must be able to release its state");
        write_state(&server_root, &state(REPLACEMENT_ID, 41003, 303))
            .expect("replacement owner must claim released state");
        remove_state_if_identity(&server_root, winner)
            .expect("old owner cleanup must not remove replacement state");
        assert_valid_state(&server_root, REPLACEMENT_ID);

        let extra = state(SECOND_ID, 41004, 404);
        let extra_path = server_root.join(STATE_FILE).join(SECOND_ID);
        fs::write(extra_path, extra.encode()).expect("second ownership object must be written");
        match read_state(&server_root).expect("multiple ownership objects must be readable") {
            StateRead::Malformed(detail) => {
                assert_eq!(detail, "운영 상태에 소유권 객체가 여러 개 있습니다")
            }
            StateRead::Missing | StateRead::Valid(_) => {
                panic!("multiple ownership objects must be classified as malformed")
            }
        }
    }

    #[test]
    fn persistent_report_readiness_contract_classifies_versions_and_unknown_health() {
        let owner = state(FIRST_ID, 41001, 101);
        let expected = expected_identity();
        let response = |status_line: &str, body: String| ControlResponse {
            status_line: status_line.to_owned(),
            body,
        };

        let ready = response(
            "HTTP/1.1 200 OK",
            format!(
                "{{\"status\":\"ready\",\"protocol\":\"{PERSISTENT_REPORT_READINESS_PROTOCOL}\",\"instance_id\":\"{FIRST_ID}\",\"executable_sha256\":\"{}\",\"frontend_asset_version\":\"{}\"}}",
                expected.executable_sha256_text, expected.frontend_asset_version
            ),
        );
        assert_eq!(classify_health_response(&owner, &ready, &expected), Probe::Ready);

        let unavailable = response(
            "HTTP/1.1 503 Service Unavailable",
            format!(
                "{{\"status\":\"unavailable\",\"protocol\":\"{PERSISTENT_REPORT_READINESS_PROTOCOL}\",\"instance_id\":\"{FIRST_ID}\",\"executable_sha256\":\"{}\",\"frontend_asset_version\":\"{}\"}}",
                expected.executable_sha256_text, expected.frontend_asset_version
            ),
        );
        assert_eq!(
            classify_health_response(&owner, &unavailable, &expected),
            Probe::OwnedUnavailable
        );

        let observed_executable = Sha256Digest::of_payload(b"old-report-worker").to_string();
        let observed_frontend = Sha256Digest::of_payload(b"old-fixed-frontend").to_string();
        let stale = response(
            "HTTP/1.1 200 OK",
            format!(
                "{{\"status\":\"ready\",\"protocol\":\"{PERSISTENT_REPORT_READINESS_PROTOCOL}\",\"instance_id\":\"{FIRST_ID}\",\"executable_sha256\":\"{observed_executable}\",\"frontend_asset_version\":\"{observed_frontend}\"}}"
            ),
        );
        assert_eq!(
            classify_health_response(&owner, &stale, &expected),
            Probe::WorkerVersionMismatch {
                executable_sha256: observed_executable,
                frontend_asset_version: observed_frontend,
            }
        );

        let legacy_v2 = response(
            "HTTP/1.1 200 OK",
            format!(
                "{{\"status\":\"ready\",\"protocol\":\"{LEGACY_REPORT_READINESS_PROTOCOL_V2}\",\"instance_id\":\"{FIRST_ID}\"}}"
            ),
        );
        assert_eq!(classify_health_response(&owner, &legacy_v2, &expected), Probe::LegacyV2);

        let legacy_v1 = response(
            "HTTP/1.1 200 OK",
            format!("{{\"status\":\"running\",\"instance_id\":\"{FIRST_ID}\"}}"),
        );
        assert_eq!(classify_health_response(&owner, &legacy_v1, &expected), Probe::LegacyV1);

        let mismatched = response(
            "HTTP/1.1 200 OK",
            format!(
                "{{\"status\":\"ready\",\"protocol\":\"{PERSISTENT_REPORT_READINESS_PROTOCOL}\",\"instance_id\":\"{SECOND_ID}\",\"executable_sha256\":\"{}\",\"frontend_asset_version\":\"{}\"}}",
                expected.executable_sha256_text, expected.frontend_asset_version
            ),
        );
        assert!(matches!(
            classify_health_response(&owner, &mismatched, &expected),
            Probe::IdentityMismatch(_)
        ));

        let unknown = response(
            "HTTP/1.1 200 OK",
            format!(
                "{{\"status\":\"ready\",\"protocol\":\"unknown\",\"instance_id\":\"{FIRST_ID}\",\"executable_sha256\":\"{}\",\"frontend_asset_version\":\"{}\"}}",
                expected.executable_sha256_text, expected.frontend_asset_version
            ),
        );
        assert!(matches!(
            classify_health_response(&owner, &unknown, &expected),
            Probe::Indeterminate(_)
        ));
    }

    #[test]
    fn probe_distinguishes_absent_endpoint_from_live_indeterminate_listener() {
        let expected = expected_identity();
        let closed_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("closed-port probe fixture must bind first");
        let closed_port = closed_listener
            .local_addr()
            .expect("closed-port fixture address must be readable")
            .port();
        drop(closed_listener);
        assert!(matches!(
            probe_health(&state(FIRST_ID, closed_port, 101), &expected),
            Probe::Absent(_)
        ));

        let live_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("nonresponsive listener fixture must bind");
        let live_port = live_listener
            .local_addr()
            .expect("nonresponsive listener address must be readable")
            .port();
        assert!(matches!(
            probe_health(&state(FIRST_ID, live_port, 202), &expected),
            Probe::Indeterminate(_)
        ));
        drop(live_listener);
    }
}
