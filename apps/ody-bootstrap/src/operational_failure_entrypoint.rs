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
                "original_root":observation.root,"original_head":observation.head}),
            Err(error) => json!({"event_id":raw.event_id,"validation_error":error.to_string()}),
        }
    });
    let pending = ControlBoundaryService::operational_failure_pending_boundary(rows, snapshot.state())?;
    Ok(json!({"query_grants_execution":false,"current_review":current_review,
        "observation_context":observation_context,"pending_boundary":pending,
        "next_operation":next_operation,
        "guidance":"관측된 막힘과 마지막 실제 결과를 지금 알리세요. 관측이 없으면 기록된 Ody 장애도 없는 것이므로, 다른 명령을 실패시켜 장애를 만들지 마세요. 현재 검토, 원래 결과, 제공된 대기 경계를 사용하세요. 오래된 검토는 변경된 근거만 재검토하면 됩니다. 정상 대기와 프로젝트 FAIL/UNRUN은 별개로 유지합니다. 실제 Ody 진행이 불가능해지면 명시적 검토를 기록하고 결과를 보존하며 허용된 문서 마감을 완료한 뒤 현재 root의 Stop이 실행되도록 하세요. 이를 status/help 반복, 새 검사나 위임으로 대체하지 마세요. Stop은 현재 담당 주체, 최종 기록, 실행 허가, 반환과 문서를 다시 확인하며, 이 조회는 종료 권한을 부여하지 않습니다."}))
}

pub(crate) fn is_command(args: &[String]) -> bool {
    args.get(1).is_some_and(|s| s == "cycle") && args.get(2).is_some_and(|s| s == "failure-review")
}
pub(crate) fn matches_scope(
    args: &[String],
    root: &Path,
    root_id: Option<&str>,
    is_root: bool,
) -> bool {
    let Ok(options) = CliOptions::parse(&args[3..]) else { return false };
    is_root
        && options.ensure_only(&["repo-root", "root-record-id", "input-json"]).is_ok()
        && options.value("repo-root").and_then(|p| std::fs::canonicalize(p).ok()).as_deref()
            == Some(root)
        && if options.value("input-json").is_some() {
            root_id.is_some() && options.value("root-record-id") == root_id
        } else {
            options.value("root-record-id").is_none()
        }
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
    let snapshot = CanonicalEvidenceStoreFactory.load_snapshot(database, cycle);
    let guidance = match &snapshot {
        Ok(snapshot) if snapshot.state().attempt().is_some() =>
            "현재 root는 이 실제 장애를 알리고 cycle failure-review로 아직 부족한 검토를 마친 뒤 현재 Stop을 처리하세요. 같은 근거의 status/help 반복·새 검사·재위임은 복구가 아닙니다.",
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
                Ok(_) => "정식 기록은 종료 상태입니다. 새로 종료하지 않습니다".to_owned(),
                Err(e) => format!("정식 기록 확인 불가: {e}"),
            };
            write(root, cycle, None, "ody.operational-failure-partial.v1",
                json!({"cycle_id":cycle,"point":point,"operation":operation,"event_ref":event,"error":error,"effect":effect,
                    "canonical_status":last_state,"history_release":"unconfirmed"}).to_string(), "장애 부분 기록; 새로운 정식 종료 없음")
        }
    };
    match recorded {
        Ok((id, _)) => format!(
            "원래 오류: {error}\n운영 실패 관측 저장: {id}. 정식 종료·History·해제 성공을 의미하지 않습니다. {guidance}"
        ),
        Err(record_error) => format!(
            "원래 오류: {error}\n운영 실패 관측도 미저장/미확정: {record_error}. 마지막 확인 근거와 원래 실행 효과를 보존하며 정식 종료·연결 해제 성공을 주장하지 않습니다."
        ),
    }
}
pub(crate) fn run(args: &[String]) -> Result<()> {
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
    let cycle = status.active_cycle_id().ok_or("실패 검토에 활성 작업 싸이클이 없습니다")?;
    let admissions = BashAdmissionStore::new(root, cycle)?;
    let _lock =
        options.value("input-json").map(|_| admissions.try_cycle_control_lock()).transpose()?;
    let database = root.join(".xavi/cycles").join(cycle).join("canonical.sqlite3");
    let snapshot = CanonicalEvidenceStoreFactory.load_snapshot(&database, cycle)?;
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    if Path::new(authority.repository_root()) != roots.project_root().as_path() {
        return Err("실패 검토 대상 프로젝트가 변경되었습니다".into());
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
        println!(
            "{}",
            json!({"review_id":id,"cycle_result":"not_yet_terminated","next":"Stop은 현재 루트에서 수행하며, 새 개발이나 재시도는 하지 않습니다"})
        );
    } else {
        if options.value("root-record-id").is_some() {
            return Err("root-record-id에는 입력 검토가 필요합니다".into());
        }
        let raw = reader.latest_cycle_kind(cycle, failure::OBSERVATION_KIND, None)?;
        let contract = ody_application::services::next_operation_service::NextOperationService::project_snapshot(cycle, &snapshot)?;
        let contract = crate::codex_hook_entrypoint::constrain_next_operation(contract, root, &database)?;
        let executable = crate::project_context::current_executable()?;
        let next_operation = serde_json::from_str(&crate::next_operation_renderer::render_actionable(
            &contract, crate::next_operation_renderer::RenderContext {
                executable: executable.to_str().ok_or("실행 파일 경로가 UTF-8이 아닙니다")?,
                database: database.to_str().ok_or("데이터베이스 경로가 UTF-8이 아닙니다")?,
                repository_root: root.to_str(),
            })?)?;
        let context = review_context(&snapshot, raw.as_ref(), next_operation)?;
        println!(
            "{}",
            json!({"cycle_id":cycle,"root_record_id":latest_root(snapshot.records()).map(|r| r.source().record_id()),
            "observation":raw.map(|r| json!({"event_id":r.event_id,"body":r.body})),
            "context":context,
            "request_fields":["observation_id","classification=ody_progress_impossible","reason","unfinished"],
            "record_argv_prefix":[crate::project_context::current_executable()?,"cycle","failure-review","--repo-root",root,
                "--root-record-id",latest_root(snapshot.records()).ok_or("root가 없습니다")?.source().record_id()],
            "guidance":"실제로 실패한 Ody 기능과 불가능한 다음 행동을 분류하세요. 정상 대기, 거부된 입력과 프로젝트 FAIL은 Ody 장애가 아닙니다. 실제 Stop 전에 사례를 기록하고 미완료 작업을 보존하세요."})
        );
    }
    Ok(())
}

/// Failed hook routing is observed only after the real error, with no automatic fatal classification.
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
