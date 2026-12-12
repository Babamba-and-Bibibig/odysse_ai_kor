//! Installed, root-only failure review and best-effort observation into the existing raw DB.
use crate::CliOptions;
use ody_application::services::{
    canonical_evidence_service::{CanonicalCycleSnapshot, CanonicalEvidenceService},
    control_boundary_service::{ControlBoundaryService, root_turn_recovery::latest_root},
    operational_failure_service::{
        self as failure, EvidenceRef, FailureEffect, FailurePoint, OperationalFailureObservationV1,
    },
    raw_evidence_read_service::RawEvidenceReadService,
    raw_evidence_write_service::RawEvidenceWriteService,
};
use ody_domain::{
    canonical_evidence::{CycleStateFingerprint, Sha256Digest},
    raw_evidence::RawEvidenceInput,
};
use ody_evidence_db::{
    CanonicalEvidenceStoreFactory,
    development_trace::{
        sqlite_raw_evidence_reader::SqliteRawEvidenceReader,
        sqlite_raw_evidence_writer::SqliteRawEvidenceWriter,
    },
};
use ody_project_system::{
    codex_hook::BashAdmissionStore,
    project_codex_hooks::{ProjectCodexHookManager, ProjectHookState},
};
use serde_json::json;
use std::{error::Error, path::Path};
type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

mod rejected_operation;
pub(crate) use rejected_operation::{RejectedOperation, read_argv};

// Keep the displayed text with the registered failure-review messages.
const REJECTED_OPERATION_GUIDANCE: &str = "이 작업을 사용하기 전에 원래 거절을 검토하세요. 확인된 입력 오류를 교정하세요. 진행을 막는 Ody 장애라면 현재 루트가 query_argv를 사용하세요. 이전 효과와 기존 대기를 보존하세요. 변경하지 않은 호출을 반복하지 마세요.";


/// Read-only explanation of the same review and pending-boundary validators used by Stop.
/// The supplied operation has already been constrained by current external admissions.
fn review_context(
    snapshot: &CanonicalCycleSnapshot,
    raw: Option<&ody_domain::raw_evidence::RawEvidenceRecord>,
    next_operation: serde_json::Value,
) -> Result<serde_json::Value> {
    let rows = snapshot.records();
    let current_review = match failure::current(rows, snapshot.state()) {
        Ok(Some((row, data))) => json!({"status":"current", "record_id":row.source().record_id(),
            "reason":data.reason,"unfinished":data.unfinished}),
        Ok(None) => json!({"status":"absent"}),
        Err(reason) => json!({"status":"stale","reason":reason}),
    };
    let observation_context = raw.map(|raw| {
        let parsed = serde_json::from_str::<OperationalFailureObservationV1>(&raw.body);
        match parsed {
            Ok(observation) => json!({"event_id":raw.event_id,
                "validation_error":observation.validate(rows).err(),
                "matches_current_state":observation.state_sha256 == CycleStateFingerprint::of(snapshot.state()).digest().to_string(),
                "matches_current_root":latest_root(rows).is_some_and(|row| EvidenceRef::of(row) == observation.root),
                "matches_current_head":rows.last().is_some_and(|row| EvidenceRef::of(row) == observation.head),
                "original_root":observation.root,"original_head":observation.head}),
            Err(error) => json!({"event_id":raw.event_id,"validation_error":error.to_string()}),
        }
    });
    let pending = ControlBoundaryService::operational_failure_pending_boundary(rows, snapshot.state())?;
    Ok(json!({"query_grants_execution":false,"current_review":current_review,
        "observation_context":observation_context,"pending_boundary":pending,
        "next_operation":next_operation,
        "guidance":"관측된 차단 사유와 마지막 실제 결과를 지금 보고하세요. 관측이 없으면 기록된 Ody 장애도 없는 것입니다. 다른 명령을 실패시켜 장애를 만들지 마세요. 현재 검토, 원래 결과와 제공된 대기 경계를 사용하세요. 오래된 검토는 달라진 근거만 재검토하면 됩니다. 정상 대기와 프로젝트 FAIL/UNRUN은 별개로 유지합니다. 현재 Ody 장애가 확인되면 제어를 즉시 종료합니다. 원래 결과를 보존하고 미완료 문서, History와 외부 효과를 각각 보고하세요. 작업을 재시도하거나 다른 Stop을 요구하거나 이 조회를 실행 권한 부여로 취급하지 마세요."}))
}

pub(crate) fn is_command(args: &[String]) -> bool {
    args.get(1).is_some_and(|s| s == "cycle") && args.get(2).is_some_and(|s| s == "failure-review")
}
pub(crate) fn validate_scope(
    args: &[String],
    root: &Path,
    root_id: Option<&str>,
    is_root: bool,
) -> Result<()> {
    if !is_root {
        return Err("실패 검토에는 현재 정식 루트 차례가 필요합니다".into());
    }
    let options = CliOptions::parse(args.get(3..).ok_or("failure-review 인수가 없습니다")?)
        .map_err(|_| "중복 없이 분리된 --option value 쌍을 failure-review에 사용하세요")?;
    options.ensure_only(&["repo-root", "root-record-id", "input-json"])?;
    let supplied = options.required_non_blank("repo-root")?;
    if std::fs::canonicalize(supplied).ok().as_deref() != Some(root) {
        return Err("--repo-root는 현재 BootstrapRoot로 해석되어야 합니다".into());
    }
    if options.value("input-json").is_some() {
        let expected = root_id.ok_or("실패 검토를 위한 현재 루트 기록이 없습니다")?;
        if options.required_non_blank("root-record-id")? != expected {
            return Err("--root-record-id가 현재 루트와 다릅니다. 현재 record_argv_prefix를 읽으세요.".into());
        }
        options.required_non_blank("input-json")?;
    } else if options.value("root-record-id").is_some() {
        return Err("조회할 때는 --root-record-id를 생략하세요. 제출할 때 --input-json과 함께 사용합니다.".into());
    }
    Ok(())
}
fn now() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_string()
}
pub(crate) fn write(
    root: &Path,
    cycle: &str,
    turn: Option<String>,
    kind: &str,
    body: String,
    summary: &str,
) -> Result<(String, String)> {
    let digest = Sha256Digest::of_payload(body.as_bytes()).to_string();
    let id = format!("{cycle}-{kind}-{digest}");
    RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(
        root.join(".xavi/development_trace.sqlite3"),
    )?)
    .record(&RawEvidenceInput {
        event_id: id.clone(),
        cycle_id: cycle.into(),
        user_turn_id: turn,
        kind: kind.into(),
        role_name: "Orchestra".into(),
        summary: summary.into(),
        body,
        metadata_json: json!({"schema":kind}).to_string(),
        received_at: now(),
    })?;
    Ok((id, digest))
}
/// Called only at an actual Ody error boundary; no failure is inferred from text or elapsed time.
pub(crate) fn observe(
    root: &Path,
    snapshot: &CanonicalCycleSnapshot,
    point: FailurePoint,
    operation: &str,
    event: &str,
    error: &str,
    effect: FailureEffect,
) -> Result<(String, String)> {
    let rows = snapshot.records();
    let owner = latest_root(rows).ok_or("실패 관측에 알려진 루트가 없습니다")?;
    let head = rows.last().ok_or("실패 관측에 마지막으로 확인된 head가 없습니다")?;
    let attempt =
        snapshot.state().attempt().ok_or("실패 관측에 미완료 시도가 없습니다")?;
    let observation = OperationalFailureObservationV1 {
        schema: failure::OBSERVATION_KIND.into(),
        cycle_id: head.source().cycle_id().into(),
        root: EvidenceRef::of(owner),
        head: EvidenceRef::of(head),
        session_id: owner
            .source()
            .runtime()
            .runtime_session_ref()
            .value()
            .ok_or("루트 세션을 알 수 없습니다")?
            .into(),
        turn_id: owner
            .source()
            .runtime()
            .runtime_turn_ref()
            .value()
            .ok_or("루트 턴을 알 수 없습니다")?
            .into(),
        state_sha256: CycleStateFingerprint::of(snapshot.state()).digest().to_string(),
        stage: attempt.stage().number(),
        attempt: attempt.sequence().get(),
        point,
        operation: operation.into(),
        event_ref: event.into(),
        error: error.into(),
        effect,
    };
    observation.validate(rows)?;
    write(
        root,
        &observation.cycle_id,
        Some(observation.turn_id.clone()),
        failure::OBSERVATION_KIND,
        serde_json::to_string(&observation)?,
        "Observed Ody operation failure",
    )
}
/// Input/transition rejection is not a failed Ody dependency. Use typed adapter
/// evidence, rather than error text or a nonzero status, at protected CLI boundaries.
pub(crate) fn required_operation_failure(error:&(dyn Error + Send + Sync + 'static))->bool {
    use ody_application::services::{canonical_evidence_service::CanonicalEvidenceServiceError as E,
        delegated_lifecycle_service::DelegatedLifecycleError as D,
        control_boundary_service::ControlBoundaryError as C,close_lifecycle_service::CloseLifecycleError as L};
    fn evidence(error:&E)->bool {match error {
        E::Store(store)=>store.kind()!=ody_application::ports::canonical_evidence_store::CanonicalStoreErrorKind::StaleHead,
        E::ReplayAction(_) | E::ExactReadbackMismatch | E::ReplayOrderMismatch | E::ReplayStateMismatch | E::ReplayHeadMismatch=>true,
        _=>false,
    }}
    fn delegated(error:&D)->bool {match error {D::Evidence(e)=>evidence(e),
        D::PersistedStateMismatch | D::PersistedLifecycleInvalid(_) | D::JudgmentTransitionMismatch=>true,_=>false}}
    if let Some(e)=error.downcast_ref::<E>() {return evidence(e)}
    if let Some(e)=error.downcast_ref::<D>() {return delegated(e)}
    if let Some(C::Evidence(e))=error.downcast_ref::<C>() {return evidence(e)}
    if let Some(e)=error.downcast_ref::<L>() {return match e {L::Evidence(e)=>evidence(e),L::DelegatedLifecycle(e)=>delegated(e),_=>false}}
    error.downcast_ref::<std::io::Error>().is_some()
}

/// Called only for adapter-owned failures, never for product status, elapsed
/// time, host approval or a rejected command that did not start.
fn terminate_required_failure(root: &Path, cycle: &str, point: &FailurePoint,
    effect: &FailureEffect, event: &str, error: &str) -> Result<Option<String>> {
    if matches!(effect, FailureEffect::NotStarted)
        || matches!(point, FailurePoint::PostReleaseDelivery) { return Ok(None); }
    let manager = ProjectCodexHookManager::new(root)?;
    let target = manager.resolve_dispatch_target()?;
    let association = manager.operational_exit_association(target.installation_id())?;
    if !matches!(&association,
        ody_project_system::project_codex_hooks::ProjectHookAssociation::Bound(id) if id == cycle) {
        return Ok(None);
    }
    let receipt = manager.end_operational_failure(target.installation_id(), &association,
        &Sha256Digest::of_payload(event.as_bytes()).to_string(), error,
        json!({"classification":"ody_progress_impossible", "point":point,
            "event_ref":event, "effect":effect, "execution_cancellation":"unconfirmed",
            "history_completion":"not_performed", "documents":"unfinished"}))?;
    Ok(Some(format!("Ody 장애로 싸이클을 종료했습니다. 공유 종료 기록 저장 완료. 연결 정리: {}. 외부 중단은 미확인입니다.",
        receipt.cleanup_error.as_deref().unwrap_or("완료"))))
}

/// Preserve diagnostics even if canonical state is unreadable or already terminal. This grants no close authority.
pub(crate) fn diagnostic(
    root: &Path,
    database: &Path,
    cycle: &str,
    point: FailurePoint,
    operation: &str,
    event: &str,
    error: &str,
    effect: FailureEffect,
) -> String {
    let terminal = match terminate_required_failure(root, cycle, &point, &effect, event, error) {
        Ok(Some(notice)) => Some(notice),
        Ok(None) => None,
        Err(failure) => Some(format!(
            "현재 제어 경로 중단. 공유 종료 기록 미확인: {failure}. 다른 프로세스·재시작 후 종료 효력은 미확인입니다."
        )),
    };
    record_diagnostic(root, database, cycle, point, operation, event, error, effect, terminal)
}

/// Execution has already begun. An indeterminate result alone does not
/// establish a fatal adapter failure or allow a corrected execution.
pub(crate) fn indeterminate_execution(
    root: &Path,
    database: &Path,
    cycle: &str,
    operation: &str,
    event: &str,
    error: &str,
) -> String {
    record_diagnostic(
        root,
        database,
        cycle,
        FailurePoint::ProtectedOperation,
        operation,
        event,
        error,
        FailureEffect::Unknown,
        None,
    )
}

fn record_diagnostic(
    root: &Path,
    database: &Path,
    cycle: &str,
    point: FailurePoint,
    operation: &str,
    event: &str,
    error: &str,
    effect: FailureEffect,
    terminal: Option<String>,
) -> String {
    let snapshot = CanonicalEvidenceStoreFactory.load_snapshot(database, cycle);
    let active_guidance = if terminal.is_none()
        && effect == FailureEffect::NotStarted
        && point == FailurePoint::ProtectedOperation
        && snapshot.as_ref().is_ok_and(|s| s.state().attempt().is_some())
    {
        // A user End may have won the race with report preparation. Its
        // independent receipt takes priority over an active canonical tip.
        match crate::project_report_entrypoint::terminal_control(root, cycle) {
            Ok(Some((_, detail))) => Some(detail),
            Err(_) => Some("종료 상태 미확인. 원래 결과를 보존하고 새 실행을 시작하지 마세요.".into()),
            Ok(None) => {
                let mut notice = "이번 요청은 시작되지 않았습니다. 원래 오류와 기존 실행 결과를 확인하세요. 입력 오류만 고치고 같은 실패 요청은 반복하지 마세요.".to_owned();
                if let Ok(exe) = crate::project_context::current_executable() {
                    let argv = read_argv(&exe, root);
                    notice.push_str(&format!(" Ody 장애로 진행할 수 없을 때 현재 root의 검토 조회 argv={argv}. 조회로 종료되지는 않습니다."));
                }
                Some(notice)
            }
        }
    } else if terminal.is_none() && effect == FailureEffect::Unknown {
        Some("실행 효과가 미확정입니다. 원래 실행 근거와 미완료를 보존하고 재실행하지 마세요. 현재 허용된 복구와 실제 결과를 확인하세요.".into())
    } else {
        None
    };
    let guidance = match &snapshot {
        Ok(snapshot) if snapshot.state().attempt().is_some() =>
            active_guidance.as_deref().unwrap_or("확보 결과와 미완료를 보고하세요. 종료 후 조회 반복·검사·위임·복구·문서 작업을 시작하지 않습니다."),
        Ok(_) =>
            "이미 저장된 종료를 다시 만들지 마세요. 마지막 실제 결과와 미완료 History·해제 상태를 지금 알리고 승인된 유지보수로 넘기세요. 종료된 싸이클의 failure-review를 반복하지 않습니다.",
        Err(_) =>
            "정식 기록을 읽을 수 없습니다. 마지막 확인 근거와 미확정 효과·미완료를 지금 알리고 현재 경계의 오류 처리 결과를 보존하세요. 같은 실패 조회·재실행을 반복하지 말고 승인된 유지보수로 넘기세요.",
    };
    let recorded = match snapshot {
        Ok(snapshot) if snapshot.state().attempt().is_some() => {
            observe(root, &snapshot, point, operation, event, error, effect)
        }
        result => {
            let last_state = match result {
                Ok(_) => "정식 기록은 종료 상태입니다. 새 종료를 만들지 않습니다".to_owned(),
                Err(e) => format!("정식 기록을 사용할 수 없습니다: {e}"),
            };
            write(root, cycle, None, "ody.operational-failure-partial.v1",
                json!({"cycle_id":cycle,"point":point,"operation":operation,"event_ref":event,"error":error,"effect":effect,
                    "canonical_status":last_state,"history_release":"unconfirmed"}).to_string(), "부분 실패 기록; 새 정식 종료를 만들지 않습니다")
        }
    };
    let recording = match recorded {
        Ok((id, _)) => format!(
            "원래 오류: {error}\n운영 실패 관측 저장: {id}. 정식 종료·History·해제 성공을 의미하지 않습니다. {guidance}"
        ),
        Err(record_error) => format!(
            "원래 오류: {error}\n운영 실패 관측도 미저장/미확정: {record_error}. 마지막 확인 근거와 원래 실행 효과를 보존하며 정식 종료·연결 해제 성공을 주장하지 않습니다."
        ),
    };
    match terminal {
        Some(notice) => format!("{notice}\n{recording}"),
        None => recording,
    }
}
pub(crate) fn run(args: &[String]) -> Result<()> {
    println!("{}", review(args)?);
    Ok(())
}

pub(crate) fn review(args: &[String]) -> Result<serde_json::Value> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "root-record-id", "input-json"])?;
    let roots = crate::project_context::resolve_installed_project_roots(
        options.required_non_blank("repo-root")?,
    )?;
    let root = roots.bootstrap_root().as_path();
    let status = ProjectCodexHookManager::new(root)?.status()?;
    if status.state() != ProjectHookState::Configured || status.pending_cycle_id().is_some() {
        return Err("실패 검토에는 검증된 활성 연결이 필요합니다".into());
    }
    let cycle = status.active_cycle_id().ok_or("실패 검토를 위한 활성 싸이클이 없습니다")?;
    let admissions = BashAdmissionStore::new(root, cycle)?;
    let _lock = options.value("input-json").map(|_| admissions.try_cycle_control_lock()).transpose()?;
    let database = root.join(".xavi/cycles").join(cycle).join("canonical.sqlite3");
    let snapshot = CanonicalEvidenceStoreFactory.load_snapshot(&database, cycle)?;
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    if Path::new(authority.repository_root()) != roots.project_root().as_path() {
        return Err("실패 검토의 프로젝트가 변경되었습니다".into());
    }
    let reader = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(
        root.join(".xavi/development_trace.sqlite3"),
    )?);
    if let Some(input) = options.value("input-json") {
        let request: failure::FailureReviewRequest = serde_json::from_str(input)?;
        let raw = reader
            .show_cycle_event(cycle, &request.observation_id)?
            .ok_or("실패 관측이 없습니다")?;
        let id = failure::append(
            &CanonicalEvidenceService::new(CanonicalEvidenceStoreFactory.open_existing(&database)?),
            snapshot.records(),
            snapshot.state(),
            options.required_non_blank("root-record-id")?,
            request,
            &raw,
            &now(),
        )?;
        let terminal=terminate_required_failure(root,cycle,&FailurePoint::StopInspection,
            &FailureEffect::Unknown,&id,"현재 루트가 Ody 진행 불가를 확인했습니다")
            .map_err(|error| format!("실패 검토 {id}가 기록되었습니다. 공유 종료와 정리는 미확인입니다: {error}. 결과를 보존하고 제출을 반복하지 마세요."))?;
        let notice = terminal.ok_or_else(|| format!(
            "실패 검토 {id}가 기록되었습니다. 활성 연결이 변경되었습니다. 공유 종료와 정리는 미확인입니다. 결과를 보존하고 제출을 반복하지 마세요."))?;
        Ok(json!({"review_id":id,"cycle_result":"terminated",
            "terminal_control":notice,"next":"원래 결과와 미완료 작업을 보고하세요. 새 실행은 하지 마세요"}))
    } else {
        if options.value("root-record-id").is_some() {
            return Err("root-record-id에는 입력 검토가 필요합니다".into());
        }
        let raw = reader.latest_cycle_kind(cycle, failure::OBSERVATION_KIND, None)?;
        let contract =
            ody_application::services::next_operation_service::NextOperationService::project_snapshot(
                cycle, &snapshot,
            )?;
        let contract =
            crate::codex_hook_entrypoint::constrain_next_operation(contract, root, &database)?;
        let executable = crate::project_context::current_executable()?;
        let next_operation = serde_json::from_str(&crate::next_operation_renderer::render_actionable(
            &contract,
            crate::next_operation_renderer::RenderContext {
                executable: executable.to_str().ok_or("실행파일 경로가 UTF-8이 아닙니다")?,
                database: database.to_str().ok_or("데이터베이스 경로가 UTF-8이 아닙니다")?,
                repository_root: root.to_str(),
            },
        )?)?;
        let context = review_context(&snapshot, raw.as_ref(), next_operation)?;
        Ok(
            json!({"cycle_id":cycle,"root_record_id":latest_root(snapshot.records()).map(|r| r.source().record_id()),
            "observation":raw.map(|r| json!({"event_id":r.event_id,"body":r.body})),
            "context":context,
            "request_fields":["observation_id","classification=ody_progress_impossible","reason","unfinished"],
            "record_argv_prefix":[crate::project_context::current_executable()?,"cycle","failure-review","--repo-root",root,
                "--root-record-id",latest_root(snapshot.records()).ok_or("루트가 없습니다")?.source().record_id()],
            "guidance":"실제 관측, 현재 루트, 상태와 가능한 교정을 검토하세요. 정상 대기, 거절된 입력과 프로젝트 FAIL은 Ody 장애의 증거가 아닙니다. 진행이 불가능할 때만 --input-json과 나열된 필드를 포함한 JSON 객체 하나를 record_argv_prefix에 추가하세요. 제출하면 즉시 실행이 종료됩니다. 미완료 작업을 보고하고 정리, History와 외부 효과를 구분하세요."}),
        )
    }
}

/// Required hook routing failure publishes terminal control before optional diagnostics.
pub(crate) fn hook_diagnostic(args: &[String], event: &str, error: &str) -> String {
    let resolve = || -> Result<String> {
        let options = CliOptions::parse(args)?;
        let roots = crate::project_context::resolve_installed_project_roots(
            options.required_non_blank("repo-root")?,
        )?;
        let root = roots.bootstrap_root().as_path();
        let status = ProjectCodexHookManager::new(root)?.status()?;
        let cycle = status
            .active_cycle_id()
            .ok_or("검증된 활성 연결이 없으며, 이전 작업 싸이클을 재분류하지 않았습니다")?;
        let database = root.join(".xavi/cycles").join(cycle).join("canonical.sqlite3");
        Ok(diagnostic(
            root,
            &database,
            cycle,
            FailurePoint::StopInspection,
            "hook-routing",
            event,
            error,
            FailureEffect::Unknown,
        ))
    };
    resolve().unwrap_or_else(|record_error| format!("원래 오류: {error}\n장애 관측 저장을 확인하지 못했습니다: {record_error}. 기존 근거·연결 상태를 보존합니다."))
}
