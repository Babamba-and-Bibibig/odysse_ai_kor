//! Reprocessing uses real recovery, PostCompact, root Stop and delivered wait notifications.

use super::*;
mod interruption;
mod wait_observation;
mod prepared;
pub(crate) use prepared::PreparedRecoveryObservation;
use ody_project_system::codex_app_server::WorkerTurnObservation;
use super::host_observation::{ObservationOutcome,ObservationPurpose,ObservationReceipt,ObservationRecording};
type HostObserver<'a> = dyn Fn(&str,&str,&str,&str,&[StoredCanonicalSource])->ObservationReceipt + 'a;
use serde_json::json;
use ody_application::services::delegated_lifecycle_service::return_ingestion::CompletedReturnOutcome;
use ody_application::services::{
    raw_evidence_read_service::RawEvidenceReadService,
    raw_evidence_write_service::RawEvidenceWriteService, runtime_recovery_service,
};
use ody_domain::canonical_recovery::runtime::{
    ReturnEvidenceKind, RuntimeRecoveryEvent, RuntimeRecoveryEvidence,
};
use ody_domain::raw_evidence::{RawEvidenceInput, RawEvidenceRecord};
use ody_evidence_db::development_trace::{
    sqlite_raw_evidence_reader::SqliteRawEvidenceReader,
    sqlite_raw_evidence_writer::SqliteRawEvidenceWriter,
};
use ody_project_system::codex_return_source::{
    ReturnSourceRequest, SelectedCompletion, SelectedReturnSource,
};

pub(super) struct RecoveryInspection {
    pub notice: String,
    pub observation_status: Option<ObservationReceipt>,
    pub recovery_failure_basis: Option<String>,
    pub approval_wait_head: Option<(u64, Sha256Digest)>,
}

enum RecoveryObservation {
    Recovered(String),
    HostApprovalWait { notice: String, head: (u64, Sha256Digest), observation:ObservationReceipt },
    HostRunning { notice: String, observation:ObservationReceipt },
    HostInterrupted { notice:String, observation:ObservationReceipt },
    HostUnknown(ObservationReceipt),
}

fn observe_worker(root:&RootContext<'_>,agent:&str,parent:&str,turn:&str,scope:&str,records:&[StoredCanonicalSource])->ObservationReceipt {
    root.observations.for_root(root,ObservationPurpose::WorkerStatus,agent,Some(parent),turn,scope,records)
}

fn selected_worker(receipt:&ObservationReceipt)->EntryResult<Option<WorkerTurnObservation>> {
    if matches!(receipt.recording,ObservationRecording::Unstored{..}) {return Ok(None);}
    let ObservationOutcome::Observed{value}=&receipt.outcome else{return Ok(None)};
    match value["kind"].as_str() {
        Some("running")=>Ok(Some(WorkerTurnObservation::Running)),
        Some("waiting_on_approval")=>Ok(Some(WorkerTurnObservation::WaitingOnApproval)),
        Some("interrupted") if !receipt.from_prior_invocation=>Ok(Some(WorkerTurnObservation::Interrupted(serde_json::from_value(value["proof"].clone())?))),
        Some("interrupted")=>Ok(None),
        _=>Err("담당 관측의 선택된 값이 유효하지 않습니다".into()),
    }
}

fn observation_notice(receipt:&ObservationReceipt)->String {
    if matches!(&receipt.recording,ObservationRecording::Stored{..}) {
        // A stored final or deferred request is delivered once by host_observation::notice after
        // the original response. Replayed inspection cannot repeat that alert.
        return String::new();
    }
    let detail=match &receipt.outcome {
        ObservationOutcome::Observed{..}=>"이전 사건의 관측 또는 기록 미확정 자료입니다".into(),
        ObservationOutcome::NoMatchingEvidence=>"일치하는 현재 근거가 없습니다".into(),
        ObservationOutcome::Unavailable{phase,cause,..}=>format!("조회 불가({phase}): {cause}"),
        ObservationOutcome::InvalidEvidence{reason,..}=>format!("관측 자료 검증 실패: {reason}"),
        ObservationOutcome::Cancelled{reason}=>format!("조회 취소: {reason}"),
        ObservationOutcome::StaleDiscarded=>"조회 중 원래 실행 또는 권한이 바뀌어 결과를 사용하지 않았습니다".into(),
    };
    let recording=match &receipt.recording {
        ObservationRecording::Stored{request_ref,..}=>format!("관측 요청: {request_ref}"),
        ObservationRecording::Unstored{error}=>format!("관측 기록 미확정: {error}"),
    };
    format!("현재 담당 상태 미확인: {detail}. {recording}. 원래 작업의 실패·완료·중단을 뜻하지 않습니다. 기존 반환 수신과 허용된 대기·사용자 소통을 유지하세요")
}





/// Called only after the hook has verified the current formal root turn. The
/// provider notification triggers the existing proof reader; it supplies no proof.
pub(super) fn after_wait_notification(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    resolve_sessions: impl FnOnce() -> EntryResult<PathBuf>,
) -> EntryResult<Option<CodexHookResponse>> {
    if !input.has_delegated_wait_event() {
        return Ok(None);
    }
    after_wait_with_observation(input, database, root, resolve_sessions,
        &|agent,parent,turn,scope,records| observe_worker(root,agent,parent,turn,scope,records))
}

pub(super) fn after_wait_with_observation(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    resolve_sessions: impl FnOnce() -> EntryResult<PathBuf>,
    observer: &HostObserver<'_>,
) -> EntryResult<Option<CodexHookResponse>> {
    if !input.has_delegated_wait_event() { return Ok(None); }
    Ok(after_observed_event(input, database, root, resolve_sessions, observer)?
        .map(|context| CodexHookResponse::AddPostToolContext { context }))
}

pub(super) fn after_user_input(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<Option<String>> {
    if input.user_prompt().is_none() { return Ok(None); }
    after_observed_event(input, database, root, codex_sessions_root,
        &|agent,parent,turn,scope,records| observe_worker(root,agent,parent,turn,scope,records))
}

pub(super) fn after_observed_event(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    resolve_sessions: impl FnOnce() -> EntryResult<PathBuf>,
    observer: &HostObserver<'_>,
) -> EntryResult<Option<String>> {
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    if input.observed_runtime_agent_id().is_some()
        || root_formal_turn_status_in_records(input, snapshot.records()) != RootFormalTurnStatus::Current
        || snapshot.state().is_terminal() {
        return Ok(None);
    }
    if wait_observation::event_seen(root, input)? {
        return Ok(Some(event_guidance(database, root)));
    }
    let Some(scope) = wait_observation::execution_scope(&snapshot)? else { return Ok(None) };
    // Native completion has priority. Host activity is read only for the exact
    // unfinished worker; a delivered message itself never proves completion.
    let recovered = match resolve_sessions().and_then(|sessions|
        inspect_with_observation(database, root, true, &sessions, Some(observer))
    ) {
        Ok(recovered) => recovered,
        Err(error) => {
            let notice = format!("새 사건 뒤 원래 실행 근거 회수 실패: {error}. 원래 도구 결과와 실패 기록은 유지됩니다");
            let notice=match wait_observation::record(database, root, &scope, wait_observation::WaitStatus::Unknown, None, &notice) {
                Ok(())=>notice,Err(record_error)=>format!("{notice}\n관측 기록 미확정: {record_error}"),
            };
            RecoveryInspection { recovery_failure_basis:Some(error.to_string()),notice, observation_status:None, approval_wait_head: None }
        }
    };
    let guidance = event_guidance(database, root);
    let recording=wait_observation::mark_event(root, input, &scope).err()
        .map(|error|format!("\n상태 조회 사건 기록 미확정: {error}")).unwrap_or_default();
    Ok(Some(format!("{}{recording}\n{guidance}", recovered.notice)))
}

fn event_guidance(database: &Path, root: &RootContext<'_>) -> String {
    match next_operation_response(database, root) {
        Ok(CodexHookResponse::AddUserPromptContext { context }) => context,
        Ok(_) => String::new(),
        Err(error) => format!("현재 실행 안내를 확인하지 못했습니다: {error}"),
    }
}

pub(super) use wait_observation::wait_denial;

pub(super) fn inspect(
    database: &Path,
    root: &RootContext<'_>,
    inspect_native: bool,
) -> EntryResult<RecoveryInspection> {
    let sessions = codex_sessions_root()?;
    inspect_with_observation(database, root, inspect_native, &sessions,
        Some(&|agent,parent,turn,scope,records| observe_worker(root,agent,parent,turn,scope,records)))
}

pub(super) fn run(
    database: &Path,
    root: &RootContext<'_>,
    inspect_native: bool,
) -> EntryResult<String> {
    inspect(database, root, inspect_native).map(|result| result.notice)
}

pub(super) fn codex_sessions_root() -> EntryResult<PathBuf> {
    let codex_root = std::env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".codex")))
        .ok_or("원래 Codex 세션 디렉터리를 확인할 수 없습니다")?;
    Ok(codex_root.join("sessions"))
}



pub(super) fn inspect_with_observation(
    database: &Path,
    root: &RootContext<'_>,
    inspect_native: bool,
    sessions: &Path,
    observer: Option<&HostObserver<'_>>,
) -> EntryResult<RecoveryInspection> {
    // Terminal outcomes are frozen. Late returns remain in raw evidence and
    // cannot be adopted into an attempt that no longer exists.
    if ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.state().is_terminal() {
        return Ok(RecoveryInspection { notice: String::new(), observation_status:None, recovery_failure_basis:None, approval_wait_head: None });
    }
    let rows = trace_rows(root)?;
    let mut notices = Vec::new();
    let mut recovery_failure_basis = None;
    let mut observation_status=None;
    let mut approval_wait_head = None;
    if recover_retained_post(database, root, &rows)? {
        notices.push("보관된 원래 Post를 연결했습니다; 담당 작업은 재실행하지 않았습니다".into());
    }
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records();
    // The first canonical proof remains authoritative even if all external and raw sources disappear.
    for row in &records {
        let Some(data) = runtime_recovery_service::decode(row)? else { continue };
        let result = match &data.event {
            RuntimeRecoveryEvent::ReturnProof(proof) => {
                let already_received = records.iter().any(|r| {
                    (r.source().kind() == CanonicalSourceKind::AgentReturn || ody_application::services::delegated_lifecycle_service::followup::is_return(r))
                        && r.source().runtime().runtime_agent_id().value() == Some(proof.child_agent_id.as_str())
                        && r.source().runtime().runtime_turn_ref().value() == Some(proof.child_turn_id.as_str())
                });
                open_delegated(database)?
                    .incorporate_completed_return(row.source().clone(), data.clone())
                    .map(|_| {
                        (!already_received).then(|| {
                            format!(
                                "저장된 완료 증거에서 반환을 편입했습니다: {}",
                                row.source().record_id()
                            )
                        })
                    })
            }
            RuntimeRecoveryEvent::ExecutionEndProof(_) => open_delegated(database)?
                .bind_completed_execution(row.source().record_id(), root.cycle_id)
                .map(|_| None),
            RuntimeRecoveryEvent::RootReview(_)
            | RuntimeRecoveryEvent::NonExecutionProof(_)
            | RuntimeRecoveryEvent::InterruptedTurn(_) => {
                continue;
            }
        };
        match result {
            Ok(Some(notice)) => notices.push(notice),
            Ok(None) => {}
            Err(error) => {
                notices.push(format!("저장된 완료 증거 복구 실패: {}: {error}", row.source().record_id()));
            }
        }
    }
    for row in rows.iter().filter(|r| {
        matches!(
            r.kind_raw.as_str(),
            "CompletedNativeReturn" | "NativeExecutionCompleted" | "NativeCreationRejected"
        )
    }) {
        let result = recover_retained(database, root, sessions, row);
        match result {
            Ok(Some(notice)) => notices.push(notice),
            Ok(None) => {}
            Err(error) => {
                notices.push(format!("보관된 완료 원문 복구 실패: {}: {error}", row.event_id))
            }
        }
    }
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records();
    let mut candidates = Vec::<(String, Option<CodexHookInput>)>::new();
    for row in rows.iter().filter(|r| r.kind_raw == "SubagentStopReceipt") {
        if row.content_hash.as_deref()
            != Some(Sha256Digest::of_payload(row.body.as_bytes()).to_string().as_str())
        {
            return Err("보관된 Stop에 정확한 원래 본문 해시가 없습니다".into());
        }
        let input = CodexHookInput::parse(row.body.as_bytes())?;
        let stop = input.subagent_stop().ok_or("보관된 Stop의 사건 유형이 다릅니다")?;
        let actor = stop.observation();
        if records.iter().any(|r| {
            (r.source().kind() == CanonicalSourceKind::AgentReturn
                || ody_application::services::delegated_lifecycle_service::followup::is_return(r))
                && r.source().runtime().runtime_agent_id().value() == Some(actor.agent_id())
                && r.source().runtime().runtime_turn_ref().value() == Some(actor.turn_id())
        }) {
            continue;
        }
        if let Some(target) = retained_returns::identify(&input, &records)? {
            let id = target.reservation.injection_record_id().to_owned();
            candidates.retain(|(_, previous)| {
                previous.as_ref().and_then(CodexHookInput::subagent_stop).is_none_or(|previous| {
                    previous.observation().agent_id() != actor.agent_id()
                        || previous.observation().turn_id() != actor.turn_id()
                })
            });
            candidates.push((id, Some(input)));
        }
    }
    let mut current_injection_id = None;
    let mut wait_scope = None;
    if inspect_native {
        let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
        let state = snapshot.state();
        if DelegatedAttempt::from_active(state).is_ok() {
            let view = DelegatedLifecycleService::project_snapshot(snapshot.records(), state)?;
            wait_scope = wait_observation::execution_scope(&snapshot)?;
            let pending = match &view {
                DurableDelegatedLifecycleView::DispatchPreObserved(p) => {
                    Some(p.reservation().injection_record_id())
                }
                DurableDelegatedLifecycleView::DispatchPostObserved(p) => {
                    Some(p.reservation().injection_record_id())
                }
                DurableDelegatedLifecycleView::RuntimeBound(b) => {
                    Some(b.reservation().injection_record_id())
                }
                DurableDelegatedLifecycleView::FollowupPending(p)
                    if p.pre().is_some() || p.interruption_id().is_some() =>
                {
                    Some(p.bound().reservation().injection_record_id())
                }
                _ => None,
            };
            current_injection_id = pending.map(str::to_owned);
            // A retained Stop may belong to an older followup of this same
            // injection. It cannot replace the current unfinished native read.
            if let Some(id) = pending {
                candidates.push((id.to_owned(), None));
            }
        }
    }
    let mut wait_status = wait_observation::WaitStatus::Unknown;
    let mut wait_notice = "현재 담당의 활성/승인 대기 상태를 확인하지 못했습니다".to_owned();
    for (injection_id, input) in candidates {
        let current = input.is_none() && current_injection_id.as_deref() == Some(injection_id.as_str());
        if current && wait_observation::execution_scope(
            &ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?)? != wait_scope {
            // A retained completion changed the selected execution or made its
            // return reviewable. Never inspect the previous turn as current.
            continue;
        }
        let notice_start = notices.len();
        let current_observer = if current { observer } else { None };
        match recover_one(database, root, sessions, &injection_id, input.as_ref(), None, current_observer, &rows) {
            Ok(Some(RecoveryObservation::Recovered(notice))) => notices.push(notice),
            Ok(Some(RecoveryObservation::HostApprovalWait { notice, head, observation })) => {
                if current {
                    approval_wait_head = Some(head);
                    wait_status = wait_observation::WaitStatus::ObservedApprovalWait;
                    observation_status=Some(observation);
                }
                notices.push(notice);
            }
            Ok(Some(RecoveryObservation::HostRunning { notice, observation })) => {
                if current {wait_status=wait_observation::WaitStatus::ObservedRunning;observation_status=Some(observation);}
                notices.push(notice);
            }
            Ok(Some(RecoveryObservation::HostInterrupted{notice,observation}))=>{
                if current {wait_status=wait_observation::WaitStatus::InterruptedProof;observation_status=Some(observation);}
                notices.push(notice);
            }
            Ok(Some(RecoveryObservation::HostUnknown(observation)))=>{
                let notice=observation_notice(&observation);
                if current {
                    wait_status=if matches!(observation.outcome,ObservationOutcome::InvalidEvidence{..}) {
                        wait_observation::WaitStatus::InvalidObservation
                    }else{wait_observation::WaitStatus::Unknown};
                    observation_status=Some(observation);
                }
                notices.push(notice);
            }
            Ok(None) if current && observer.is_some() => notices.push(format!("현재 담당 상태 미확인: {injection_id}; 원래 완료 근거도 활성/승인 대기 관측도 없습니다. 확인 불가를 실행 중으로 간주하지 마세요")),
            Ok(None) => notices.push(format!("반환 수신 대기: {injection_id}; 원래 실행의 완료 또는 선택된 원문이 아직 확인되지 않습니다")),
            Err(error) => {
                if current {recovery_failure_basis=Some(error.to_string());}
                notices.push(format!("반환 원문 복구 실패: {injection_id}: {error}"));
            }
        }
        if current { wait_notice = notices[notice_start..].join("\n"); }
    }
    if observer.is_some() && let Some(scope) = &wait_scope {
        if let Err(error)=wait_observation::record(database, root, scope, wait_status, observation_status.as_ref(), &wait_notice) {
            if let Some(observation)=&mut observation_status {observation.recording=ObservationRecording::Unstored{error:error.to_string()};}
            notices.push(format!("관측 기록 미확정: {error}"));
        }
    }
    Ok(RecoveryInspection { notice: notices.join("\n"), observation_status, recovery_failure_basis, approval_wait_head })
}

fn recover_retained_post(
    database: &Path,
    root: &RootContext<'_>,
    rows: &[RawEvidenceRecord],
) -> EntryResult<bool> {
    let (records, state) = read_cycle_snapshot(database, root.cycle_id)?;
    if DelegatedAttempt::from_active(state).is_err() {
        return Ok(false);
    }
    let view = DelegatedLifecycleService::project_snapshot(&records, state)?;
    let pending = match &view {
        DurableDelegatedLifecycleView::DispatchPostObserved(pending) => Some(pending),
        DurableDelegatedLifecycleView::RuntimeBound(bound) => Some(bound.pending_dispatch()),
        _ => None,
    };
    if let Some(pending) = pending {
        // A previous delivery may have committed Post before binding/return failed.
        // Canonical Post and early Stop are sufficient even if raw trace is gone.
        reconcile_delegated_event(database, root, |_, _| {
            complete_early_stop_return_after_post(database, root, pending.post_record_id())
        })?;
        return Ok(false);
    }
    let observed = match &view {
        DurableDelegatedLifecycleView::DispatchPreObserved(pre) => pre,
        DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(start) => {
            start.observed_dispatch()
        }
        DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(stop) => {
            stop.observed_dispatch()
        }
        _ => return Ok(false),
    };
    let expected = observed.boundary().correlation();
    let mut selected: Option<CodexHookInput> = None;
    for row in rows.iter().filter(|row| {
        row.kind_raw == "PostToolUse" && row.role_name.as_deref() == Some("Orchestra")
    }) {
        if row.content_hash.as_deref()
            != Some(Sha256Digest::of_payload(row.body.as_bytes()).to_string().as_str())
        {
            return Err("보관된 Post에 정확한 저장 본문 해시가 없습니다".into());
        }
        let input = CodexHookInput::read_stored(row.body.as_bytes())?;
        let Some(post) = input.delegated_dispatch_result() else { continue };
        if post.session_id() != expected.runtime_session_id()
            || post.turn_id() != expected.parent_runtime_turn_id()
            || post.tool_name() != expected.tool_name()
            || post.tool_use_id() != expected.tool_use_id()
        {
            continue;
        }
        let logical_task_name = post_logical_task_name(post, observed.reservation().injection())?;
        let correlation = DelegatedDispatchCorrelation::new(
            expected.dispatch_id(),
            post.session_id(),
            post.turn_id(),
            post.tool_name(),
            post.tool_use_id(),
            logical_task_name,
            post.opaque_tool_input_hash(),
        )?;
        if &correlation != expected {
            return Err("보관된 Post가 선택된 Pre의 상관관계와 다릅니다".into());
        }
        if let Some(previous) = &selected {
            if !input.matches_stored(&previous.storage_bytes()?)? {
                return Err("보관된 여러 Posts가 선택된 생성 호출과 일치합니다".into());
            }
        } else {
            selected = Some(input);
        }
    }
    if let Some(input) = selected {
        route_delegated_post(&input, database, root)?;
        return Ok(true);
    }
    Ok(false)
}

fn recover_retained(
    database: &Path,
    root: &RootContext<'_>,
    sessions: &Path,
    row: &RawEvidenceRecord,
) -> EntryResult<Option<String>> {
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records();
    for stored in &records {
        let Some(data) = runtime_recovery_service::decode(stored)? else { continue };
        let original = match data.event {
            RuntimeRecoveryEvent::ReturnProof(_) => {
                ody_domain::canonical_recovery::runtime::CompletedReturnSource::decode(
                    stored.source().payload(),
                )?
                .original_evidence
            }
            RuntimeRecoveryEvent::ExecutionEndProof(_)
            | RuntimeRecoveryEvent::NonExecutionProof(_) => stored.source().payload().to_vec(),
            RuntimeRecoveryEvent::RootReview(_) | RuntimeRecoveryEvent::InterruptedTurn(_) => {
                continue;
            }
        };
        if original == row.body.as_bytes()
            || ody_project_system::codex_return_source::filtered_evidence_payload(&original)?
                == ody_project_system::codex_return_source::filtered_evidence_payload(
                    row.body.as_bytes(),
                )?
        {
            return Ok(None);
        }
    }
    if row.content_hash.as_deref()
        != Some(Sha256Digest::of_payload(row.body.as_bytes()).to_string().as_str())
    {
        return Err("보관된 완료에 정확한 원래 본문 해시가 없습니다".into());
    }
    let metadata: serde_json::Value = serde_json::from_str(&row.metadata_json_raw)?;
    let injection_id =
        metadata["injection_id"].as_str().ok_or("보관된 완료에 지시가 없습니다")?;
    let injection = records
        .iter()
        .find(|r| r.source().record_id() == injection_id)
        .ok_or("보관된 완료의 지시가 존재하지 않습니다")?
        .source();
    let pre = records
        .iter()
        .find(|r| {
            matches!(r.action(), Some(PersistedCycleAction::DelegatedDispatch(a))
        if a.boundary().phase() == DelegatedDispatchPhase::PreToolUse)
                && r.source()
                    .related_source_record_ids()
                    .first()
                    .is_some_and(|id| id == injection_id)
        })
        .ok_or("보관된 완료에 원래 Pre가 없습니다")?
        .source();
    if row.kind_raw == "NativeCreationRejected" {
        let (proof, evidence) =
            ody_project_system::codex_return_source::select_creation_rejection(
                sessions,
                injection,
                pre,
                Some(row.body.as_bytes()),
            )?
            .ok_or("보관된 생성 거부는 미실행을 입증하지 않습니다")?;
        return retain_non_execution(database, root, proof, evidence).map(Some);
    }
    let post = records
        .iter()
        .find(|r| {
            matches!(r.action(), Some(PersistedCycleAction::DelegatedDispatch(a))
        if a.boundary().phase() == DelegatedDispatchPhase::PostToolUse)
                && r.source().related_source_record_ids() == [pre.record_id()]
        })
        .ok_or("보관된 완료에 원래 Post가 없습니다")?
        .source();
    use ody_application::services::delegated_lifecycle_service::followup;
    let mut followups = Vec::new();
    for record in &records {
        if !followup::decode(record)?.is_some_and(|d| {
            matches!(
                d.event,
                ody_domain::canonical_delegation::followup::DelegatedFollowupEvent::Pre { .. }
            )
        }) {
            continue;
        }
        let input = CodexHookInput::read_stored(record.source().payload())?;
        let tool = input.tool_activity().ok_or("보관된 후속 지시에 실제 호출이 없습니다")?;
        if let Some(pending) = followup::for_call(
            &records,
            input.runtime_session_id(),
            input.runtime_turn_id().ok_or("후속 지시에 원래 root turn이 없습니다")?,
            tool.call_id,
        )? && pending.bound().reservation().injection_record_id() == injection_id
        {
            followups.push(pending);
        }
    }
    let mut selected = Vec::new();
    for followup in std::iter::once(None).chain(followups.iter().map(Some)) {
        if let Ok(completion) = ody_project_system::codex_return_source::select_retained(
            &ReturnSourceRequest {
                sessions_root: sessions,
                injection_source: injection,
                pre,
                post,
                observed_agent_id: metadata["agent_id"].as_str(),
                observed_turn_id: metadata["turn_id"].as_str(),
                observed_agent_type: None,
                followup_pre: followup.and_then(|f| f.pre()),
                followup_post: followup.and_then(|f| f.post()),
            },
            row.body.as_bytes(),
        ) {
            selected.push(completion);
        }
    }
    if selected.len() != 1 {
        return Err("보관된 완료로 정확히 하나의 원래 실행을 식별할 수 없습니다".into());
    }
    Ok(recover_one(database, root, sessions, injection_id, None, selected.pop(), None, &[])?
        .map(|result| match result {
            RecoveryObservation::Recovered(notice) | RecoveryObservation::HostApprovalWait { notice, .. }
                | RecoveryObservation::HostRunning { notice, .. }
                | RecoveryObservation::HostInterrupted{notice,..} => notice,
            RecoveryObservation::HostUnknown(observation)=>observation_notice(&observation),
        }))
}

fn recover_one(
    database: &Path,
    root: &RootContext<'_>,
    sessions: &Path,
    injection_id: &str,
    retained: Option<&CodexHookInput>,
    completed: Option<SelectedCompletion>,
    observer: Option<&HostObserver<'_>>,
    rows: &[RawEvidenceRecord],
) -> EntryResult<Option<RecoveryObservation>> {
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records();
    let injection_source = records
        .iter()
        .find(|r| r.source().record_id() == injection_id)
        .ok_or("원래 지시가 없습니다")?
        .source();
    let pre = records.iter().find(|r| matches!(r.action(), Some(PersistedCycleAction::DelegatedDispatch(a)) if a.boundary().phase() == DelegatedDispatchPhase::PreToolUse)
        && r.source().related_source_record_ids().first().is_some_and(|id| id == injection_id)).ok_or("원래 선택된 Pre가 없습니다")?.source();
    let Some(post) = records.iter().find(|r| matches!(r.action(), Some(PersistedCycleAction::DelegatedDispatch(a)) if a.boundary().phase() == DelegatedDispatchPhase::PostToolUse)
        && r.source().related_source_record_ids() == [pre.record_id()]) else {
        if let Some(stored) = records.iter().find(|row| runtime_recovery_service::decode(row).ok().flatten()
            .is_some_and(|d| matches!(d.event, RuntimeRecoveryEvent::NonExecutionProof(p) if p.pre_id == pre.record_id()))) {
            return Ok(Some(RecoveryObservation::Recovered(format!("실행 전 생성 거부 증거가 저장돼 있습니다. 재시도에는 root 검토가 필요합니다: {}", stored.source().record_id()))));
        }
        return match ody_project_system::codex_return_source::select_creation_rejection(sessions, injection_source, pre, None)? {
            Some((proof, evidence)) => retain_non_execution(database, root, proof, evidence)
                .map(|notice| Some(RecoveryObservation::Recovered(notice))),
            None => Ok(None),
        };
    };
    let stop = retained.and_then(CodexHookInput::subagent_stop);
    let observed = stop.map(|s| s.observation());
    let state = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.state();
    let pending_followup = if let Some(input) = retained {
        retained_returns::identify(input, &records)?.and_then(|target| target.followup)
    } else if let DurableDelegatedLifecycleView::FollowupPending(pending) =
        DelegatedLifecycleService::project_snapshot(&records, state)?
    {
        if pending.pre().is_none() && pending.interrupted_pre_id().is_some() {
            Some(
                ody_application::services::delegated_lifecycle_service::followup::observed(
                    &records,
                )?
                .into_iter()
                .find(|p| p.pre().map(|pre| pre.record_id()) == pending.interrupted_pre_id())
                .ok_or("중단 기록에서 실제 이전 후속 지시 호출을 찾을 수 없습니다")?,
            )
        } else {
            Some(pending)
        }
    } else {
        None
    };
    let selected = if let Some(completed) = completed {
        completed
    } else {
        let (selected, unfinished) =
            ody_project_system::codex_return_source::select_with_pending(&ReturnSourceRequest {
                sessions_root: sessions,
                injection_source,
                pre,
                post: post.source(),
                observed_agent_id: observed.map(|a| a.agent_id()),
                observed_turn_id: observed.map(|a| a.turn_id()),
                observed_agent_type: observed.map(|a| a.agent_type()),
                followup_pre: pending_followup.as_ref().and_then(|p| p.pre()),
                followup_post: pending_followup.as_ref().and_then(|p| p.post()),
            })?;
        let Some(selected) = selected else {
            if let (Some(observer), Some((agent, turn))) = (observer, unfinished) {
                let view = DelegatedLifecycleService::project_snapshot(&records, state)?;
                let bound = match &view {
                    DurableDelegatedLifecycleView::RuntimeBound(bound) => Some(bound),
                    DurableDelegatedLifecycleView::FollowupPending(p) if p.pre().is_some() => {
                        Some(p.bound())
                    }
                    _ => None,
                };
                if let Some(bound) = bound.filter(|b| b.runtime_agent_id() == agent) {
                    let scope=wait_observation::scope_for_view(&view).ok_or("담당 관측에 실행 범위가 없습니다")?;
                    let mut receipt=observer(&agent,bound.runtime_session_id(),&turn,&scope,&records);
                    let observation=match selected_worker(&receipt) {
                        Ok(Some(observation))=>observation,
                        Ok(None)=>return Ok(Some(RecoveryObservation::HostUnknown(receipt))),
                        Err(error)=>{
                            receipt.outcome=ObservationOutcome::InvalidEvidence{reason:error.to_string(),source_sha256:None};
                            return Ok(Some(RecoveryObservation::HostUnknown(receipt)));
                        }
                    };
                    let current=ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database,root.cycle_id)?;
                    if current.records()!=records.as_slice() {
                        receipt.outcome=ObservationOutcome::StaleDiscarded;
                        return Ok(Some(RecoveryObservation::HostUnknown(receipt)));
                    }
                    let evidence = match observation {
                        WorkerTurnObservation::Running => return Ok(Some(RecoveryObservation::HostRunning {
                            notice: format!("담당 {agent}, turn {turn}의 정확한 최신 turn이 활성 상태임을 확인했습니다; 실제 도구 실행·완료를 뜻하지 않습니다"),
                            observation:receipt,
                        })),
                        WorkerTurnObservation::Interrupted(evidence) => evidence,
                        WorkerTurnObservation::WaitingOnApproval => {
                            let head = records.last().ok_or("승인 대기 기록에 해당 canonical head가 없습니다")?;
                            return Ok(Some(RecoveryObservation::HostApprovalWait {
                                notice: approval_wait_notice(rows, bound.runtime_session_id(), &agent, &turn),
                                head: (head.order().get(), head.source().envelope_hash()),
                                observation:receipt,
                            }));
                        }
                    };
                    // A native completion can arrive while the host read is in
                    // flight. Prefer its actual original result before retaining
                    // a new interruption observation or permitting a resume.
                    if let Some(late)=ody_project_system::codex_return_source::select_with_pending(&ReturnSourceRequest {
                        sessions_root:sessions,injection_source,pre,post:post.source(),
                        observed_agent_id:observed.map(|a|a.agent_id()),observed_turn_id:observed.map(|a|a.turn_id()),
                        observed_agent_type:observed.map(|a|a.agent_type()),
                        followup_pre:pending_followup.as_ref().and_then(|p|p.pre()),
                        followup_post:pending_followup.as_ref().and_then(|p|p.post()),
                    })?.0 {
                        return recover_one(database,root,sessions,injection_id,retained,Some(late),None,rows);
                    }
                    let id = interruption::retain(
                        database,
                        root,
                        &records,
                        bound,
                        pending_followup
                            .as_ref()
                            .and_then(|p| p.pre())
                            .map(|p| p.record_id().to_owned()),
                        &turn,
                        evidence,
                    )?;
                    return Ok(Some(RecoveryObservation::HostInterrupted{notice:format!(
                        "담당 turn 중단을 기록했습니다: {id}; 도구 효과는 미확정입니다. 원래 부모 세션에서 기존 효과와 남은 지시를 Continue로 검토하면 같은 담당을 재접속할 수 있습니다"
                    ),observation:receipt}));
                }
            }
            return Ok(None);
        };
        selected
    };
    let mut selected = match selected {
        SelectedCompletion::Return(selected) => selected,
        SelectedCompletion::WithoutReturn(proof, evidence) => {
            let issue = proof.source_issue.clone();
            let id = retain_execution_end(database, root, &records, proof, evidence)?;
            return Ok(Some(RecoveryObservation::Recovered(format!(
                "원래 실행의 종료 증거를 보관했습니다: {id}; 반환 복구 불가: {issue}; 기존 효과와 남은 작업에 대한 root 검토가 필요합니다"
            ))));
        }
    };
    if selected.proof.agent_type == ProvenanceRef::Unavailable {
        use ody_application::services::delegated_lifecycle_service::return_ingestion::{
            ReturnObservation, identify,
        };
        if let Some(target) = identify(
            &records,
            &ReturnObservation {
                parent_session: &selected.proof.parent_session_id,
                child_turn: &selected.proof.child_turn_id,
                agent_id: &selected.proof.child_agent_id,
                agent_type: None,
                final_payload: &selected.source.final_payload,
            },
        )? && let Some(agent_type) = target.observed_agent_type
        {
            selected.proof.agent_type = ProvenanceRef::known("original agent type", agent_type)?;
        }
    }
    if let Some(input) = retained {
        selected.proof.kind = ReturnEvidenceKind::RetainedHook;
        let mut combined = input.raw().to_vec();
        combined.push(b'\n');
        combined.extend_from_slice(&selected.source.original_evidence);
        selected.source.original_evidence = combined;
    }
    Ok(Some(RecoveryObservation::Recovered(match incorporate(database, root, &records, selected)? {
        CompletedReturnOutcome::Received(id) => {
            format!("원래 완료 반환을 canonical에 편입했습니다: {id}")
        }
        CompletedReturnOutcome::HistoricalProof(id) => {
            format!("이전 attempt의 완료 증거를 보관했습니다: {id}")
        }
    })))
}

pub(super) fn approval_wait_notice(rows: &[RawEvidenceRecord], parent: &str, agent: &str, turn: &str) -> String {
    let detail = (|| -> EntryResult<String> {
        let mut inputs = Vec::<CodexHookInput>::new();
        for row in rows.iter().filter(|row| matches!(row.kind_raw.as_str(), "PermissionRequest" | "PreToolUse" | "PostToolUse")) {
            let input = CodexHookInput::read_stored(row.body.as_bytes())?;
            if input.runtime_session_id() != parent || input.runtime_turn_id() != Some(turn)
                || input.observed_runtime_agent_id() != Some(agent) { continue; }
            if row.content_hash.as_deref() != Some(Sha256Digest::of_payload(row.body.as_bytes()).to_string().as_str()) {
                return Err("요청 원문 hash 미확인".into());
            }
            let bytes = input.storage_bytes()?;
            if !inputs.iter().any(|previous| previous.matches_stored(&bytes).unwrap_or(false)) {
                inputs.push(input);
            }
        }
        let requests = inputs.iter().filter(|input| input.event_name() == "PermissionRequest").collect::<Vec<_>>();
        // write_stdin is transport for an existing exec, not a new PreToolUse.
        // Report the latest observed request without claiming it is the pending UI item.
        if let Some(latest) = requests.last() {
            let request: serde_json::Value = serde_json::from_slice(latest.raw())?;
            if request["tool_name"] == "write_stdin" {
                let args = &request["tool_input"];
                let field = |name| args[name].as_str().filter(|value| !value.trim().is_empty())
                    .ok_or("stdin 요청의 개별 승인/원래 호출 식별자 미확인");
                let approval = field("approval_id")?;
                let original = field("parent_call_id")?;
                let session = args["session_id"].as_u64().ok_or("stdin native session 미확인")?;
                let chars = args["chars"].as_str().ok_or("stdin 입력 미확인")?;
                let pres = inputs.iter().filter(|input| input.is_pre_tool_use()
                    && input.tool_activity().is_some_and(|tool| tool.call_id == original && tool.tool_name == "Bash")).count();
                if pres != 1 { return Err("stdin 요청의 원래 실행 Pre를 유일하게 연결하지 못함".into()); }
                if inputs.iter().any(|input| input.is_post_tool_use() && input.tool_activity()
                    .is_some_and(|tool| tool.call_id == original && tool.tool_name == "Bash")) {
                    return Err("원래 실행의 도구 결과가 이미 있어 현재 대기 요청으로 특정하지 않음".into());
                }
                return Ok(format!("같은 담당·turn에서 승인 요청 {}건을 관측했습니다. 마지막 수신 요청은 write_stdin: 개별 승인 ID {approval}, 원래 실행 call {original}, native session {session}, 입력 {}바이트입니다. 원래 실행의 prefix 승인이 이 개별 stdin 요청의 승인·표시를 입증하지 않습니다. 이 요청이 현재 미결 UI 항목인지는 확인되지 않았습니다", requests.len(), chars.len()));
            }
        }
        let [request] = requests.as_slice() else { return Err("같은 turn의 요청을 하나로 특정하지 못함".into()); };
        let pre = ody_project_system::codex_hook::correlate_permission_request(request, &inputs)?;
        let tool = pre.tool_activity().ok_or("원래 Pre 도구 미확인")?;
        if inputs.iter().any(|input| input.is_post_tool_use() && input.tool_activity()
            .is_some_and(|post| post.tool_name == tool.tool_name && post.call_id == tool.call_id)) {
            return Err("기록된 요청의 도구 결과가 이미 있어 현재 대기 요청으로 특정하지 않음".into());
        }
        let request: serde_json::Value = serde_json::from_slice(request.raw())?;
        Ok(format!("기록된 요청: {} / call {} / command {} / 설명 {}. 호스트 request ID와의 직접 연결은 미확인입니다",
            tool.tool_name, tool.call_id,
            request["tool_input"]["command"].as_str().unwrap_or("미확인"),
            request["tool_input"]["description"].as_str().unwrap_or("미확인")))
    })().unwrap_or_else(|error| format!("요청 상세 연결 미확인: {error}"));
    format!("호스트가 담당 {agent}, turn {turn}의 승인 응답 대기(waitingOnApproval)를 확인했습니다. {detail}. 사용자 화면 전달·승인/거부·취소는 확인되지 않았으며 실제 검사 진행이나 중단/완료 증거가 아닙니다. 요청 내용을 사용자에게 알리고 정식 호스트 응답 경로를 확인하세요. 자동 승인·동일 요청 재발행·담당 재실행을 하지 마세요")
}

fn incorporate(
    database: &Path,
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    mut selected: SelectedReturnSource,
) -> EntryResult<CompletedReturnOutcome> {
    let injection_source = records
        .iter()
        .find(|r| r.source().record_id() == selected.proof.injection_id)
        .ok_or("선택된 지시가 없습니다")?
        .source();
    let injection = CompleteDelegatedInjection::decode(injection_source.payload())?;
    let semantic = selected.proof.semantic_hash();
    let event_id = format!(
        "{}-codex-completed-return-{semantic}-{}",
        root.cycle_id,
        Sha256Digest::of_payload(&selected.source.original_evidence)
    );
    let path = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    let writer = RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&path)?);
    let old = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&path)?)
        .show_cycle_event(root.cycle_id, &event_id)?;
    let received_at = old.as_ref().map_or_else(captured_at, |r| r.created_at.clone());
    let original_evidence = selected.source.original_evidence.clone();
    selected.source.original_evidence =
        ody_project_system::codex_return_source::filtered_evidence_payload(&original_evidence)?;
    let retained_body = if old.as_ref().is_some_and(|row| row.body.as_bytes() == original_evidence)
    {
        &original_evidence
    } else {
        &selected.source.original_evidence
    };
    writer.record(&RawEvidenceInput {
        event_id: event_id.clone(), cycle_id: root.cycle_id.to_owned(), user_turn_id: Some(selected.proof.child_turn_id.clone()),
        kind: "CompletedNativeReturn".to_owned(), role_name: format!("{:?}", injection.target_role()),
        summary: "원래 완료 실행에서 선택한 최종 반환 증거".to_owned(),
        body: std::str::from_utf8(retained_body)?.to_owned(),
        metadata_json: json!({"injection_id":selected.proof.injection_id,"pre_id":selected.proof.pre_id,
            "post_id":selected.proof.post_id,"agent_id":selected.proof.child_agent_id,
            "turn_id":selected.proof.child_turn_id,"return_hash":selected.proof.final_hash.to_string()}).to_string(),
        received_at: received_at.clone(),
    })?;
    let head = records.last().ok_or("반환 복구에 canonical head가 없습니다")?;
    let payload = selected.source.encode();
    let data = RuntimeRecoveryEvidence {
        head_id: head.source().record_id().to_owned(),
        head_hash: head.source().envelope_hash(),
        source_hash: Sha256Digest::of_payload(&payload),
        event: RuntimeRecoveryEvent::ReturnProof(selected.proof.clone()),
    };
    let id = format!("{}-runtime-return-proof-{semantic}", root.cycle_id);
    let authority = RecoveryAuthority::new(
        root.project_root,
        &selected.proof.parent_session_id,
        injection.expected_logical_parent_id(),
    )?;
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.clone(),
            cycle_id: root.cycle_id.to_owned(),
            source_ref: id,
            stage: injection.attempt().stage(),
            role: injection.target_role(),
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: received_at,
            runtime: delegated_runtime(
                &authority,
                &selected.proof.child_turn_id,
                injection.logical_agent_id(),
                &selected.proof.child_agent_id,
            )?,
            related_source_record_ids: runtime_recovery_service::related_ids(&data),
        },
        payload,
    )?;
    match open_delegated(database)?.incorporate_completed_return(source, data) {
        Ok(outcome) => Ok(outcome),
        Err(error) => {
            if let Err(retain_error) = retained_returns::record_failure(
                root,
                &event_id,
                head.source().record_id(),
                injection.target_role(),
                &error.to_string(),
            ) {
                return Err(
                    format!("{error}; 편입 실패 관측 저장도 실패했습니다: {retain_error}").into()
                );
            }
            Err(error.into())
        }
    }
}

fn retain_non_execution(
    database: &Path,
    root: &RootContext<'_>,
    proof: ody_domain::canonical_recovery::runtime::RuntimeNonExecutionProof,
    evidence: Vec<u8>,
) -> EntryResult<String> {
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records();
    let hash = Sha256Digest::of_payload(&evidence);
    let id = format!("{}-runtime-non-execution-{hash}", root.cycle_id);
    let notice =
        format!("실행 전 생성 거부 증거를 저장했습니다. 재시도에는 root 검토가 필요합니다: {id}");
    if records.iter().any(|r| r.source().record_id() == id) {
        return Ok(notice);
    }
    let injection_source = records
        .iter()
        .find(|r| r.source().record_id() == proof.injection_id)
        .ok_or("생성 거부의 지시가 존재하지 않습니다")?
        .source();
    let injection = CompleteDelegatedInjection::decode(injection_source.payload())?;
    let trace = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    let writer = RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&trace)?);
    let event_id = format!("{}-codex-creation-rejected-{hash}", root.cycle_id);
    let old = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&trace)?)
        .show_cycle_event(root.cycle_id, &event_id)?;
    let received_at = old.as_ref().map_or_else(captured_at, |r| r.created_at.clone());
    let stored_evidence =
        ody_project_system::codex_return_source::filtered_evidence_payload(&evidence)?;
    let retained_body = if old.as_ref().is_some_and(|row| row.body.as_bytes() == evidence) {
        &evidence
    } else {
        &stored_evidence
    };
    writer.record(&RawEvidenceInput {
        event_id: event_id.clone(),
        cycle_id: root.cycle_id.to_owned(),
        user_turn_id: Some(proof.parent_turn_id.clone()),
        kind: "NativeCreationRejected".to_owned(),
        role_name: "Orchestra".to_owned(),
        summary: "원래 생성 호출의 실행 전 거부 증거".to_owned(),
        body: std::str::from_utf8(retained_body)?.to_owned(),
        metadata_json: json!({"injection_id":proof.injection_id,"pre_id":proof.pre_id}).to_string(),
        received_at: received_at.clone(),
    })?;
    let head = records.last().ok_or("거부에 canonical head가 없습니다")?;
    let authority = RecoveryAuthority::new(
        root.project_root,
        &proof.parent_session_id,
        injection.expected_logical_parent_id(),
    )?;
    let runtime = root_boundary_provenance(&authority, &proof.parent_turn_id)?;
    let data = RuntimeRecoveryEvidence {
        head_id: head.source().record_id().to_owned(),
        head_hash: head.source().envelope_hash(),
        source_hash: Sha256Digest::of_payload(&stored_evidence),
        event: RuntimeRecoveryEvent::NonExecutionProof(proof),
    };
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.clone(),
            cycle_id: root.cycle_id.to_owned(),
            source_ref: id,
            stage: injection.attempt().stage(),
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: received_at,
            runtime,
            related_source_record_ids: runtime_recovery_service::related_ids(&data),
        },
        stored_evidence,
    )?;
    let service = runtime_recovery_service::RuntimeRecoveryService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?,
    );
    let state = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.state();
    if let Err(error) = service.append(state, records.len() as u64, source, data) {
        retained_returns::record_failure(
            root,
            &event_id,
            head.source().record_id(),
            CanonicalRole::Orchestra,
            &error.to_string(),
        )?;
        return Err(error);
    }
    Ok(notice)
}

fn retain_execution_end(
    database: &Path,
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    proof: ody_domain::canonical_recovery::runtime::RuntimeExecutionEndProof,
    evidence: Vec<u8>,
) -> EntryResult<String> {
    let hash = Sha256Digest::of_payload(&evidence);
    let id = format!("{}-runtime-execution-end-{hash}", root.cycle_id);
    if records.iter().any(|r| r.source().record_id() == id) {
        open_delegated(database)?.bind_completed_execution(&id, root.cycle_id)?;
        return Ok(id);
    }
    let injection = CompleteDelegatedInjection::decode(
        records
            .iter()
            .find(|r| r.source().record_id() == proof.injection_id)
            .ok_or("실행 증거에 원래 지시가 없습니다")?
            .source()
            .payload(),
    )?;
    let receipt_id = format!("{}-codex-execution-end-{hash}", root.cycle_id);
    let path = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    let writer = RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&path)?);
    let original = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&path)?)
        .show_cycle_event(root.cycle_id, &receipt_id)?;
    let received_at = original.as_ref().map_or_else(captured_at, |row| row.created_at.clone());
    let stored_evidence =
        ody_project_system::codex_return_source::filtered_evidence_payload(&evidence)?;
    let retained_body = if original.as_ref().is_some_and(|row| row.body.as_bytes() == evidence) {
        &evidence
    } else {
        &stored_evidence
    };
    writer
        .record(&RawEvidenceInput { event_id: receipt_id.clone(), cycle_id: root.cycle_id.to_owned(),
            user_turn_id: Some(proof.child_turn_id.clone()), kind: "NativeExecutionCompleted".to_owned(),
            role_name: format!("{:?}", injection.target_role()), summary: "반환 회수 불가인 원래 실행의 실제 종료".to_owned(),
            body: std::str::from_utf8(retained_body)?.to_owned(), metadata_json: json!({"injection_id":proof.injection_id,
                "agent_id":proof.child_session_id,"turn_id":proof.child_turn_id,"source_issue":proof.source_issue}).to_string(), received_at: received_at.clone() })?;
    let head = records.last().ok_or("실행 증거에 canonical head가 없습니다")?;
    let authority = RecoveryAuthority::new(
        root.project_root,
        &proof.parent_session_id,
        injection.expected_logical_parent_id(),
    )?;
    let runtime = delegated_runtime(
        &authority,
        &proof.child_turn_id,
        injection.logical_agent_id(),
        &proof.child_session_id,
    )?;
    let data = RuntimeRecoveryEvidence {
        head_id: head.source().record_id().to_owned(),
        head_hash: head.source().envelope_hash(),
        source_hash: Sha256Digest::of_payload(&stored_evidence),
        event: RuntimeRecoveryEvent::ExecutionEndProof(proof),
    };
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.clone(),
            cycle_id: root.cycle_id.to_owned(),
            source_ref: id.clone(),
            stage: injection.attempt().stage(),
            role: injection.target_role(),
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: received_at,
            runtime,
            related_source_record_ids: runtime_recovery_service::related_ids(&data),
        },
        stored_evidence,
    )?;
    let state = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.state();
    let service = runtime_recovery_service::RuntimeRecoveryService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?,
    );
    if let Err(error) = service.append(state, records.len() as u64, source, data) {
        retained_returns::record_failure(
            root,
            &receipt_id,
            head.source().record_id(),
            injection.target_role(),
            &error.to_string(),
        )?;
        return Err(error);
    }
    if let Err(error) = open_delegated(database)?.bind_completed_execution(&id, root.cycle_id) {
        retained_returns::record_failure(
            root,
            &receipt_id,
            head.source().record_id(),
            injection.target_role(),
            &error.to_string(),
        )?;
        return Err(error.into());
    }
    Ok(id)
}

pub(super) fn trace_rows(root: &RootContext<'_>) -> EntryResult<Vec<RawEvidenceRecord>> {
    let path = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    Ok(RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?)
        .list_cycle(root.cycle_id)?)
}

pub(super) fn prepare_recovery(database: &Path, root: &RootContext<'_>) -> EntryResult<String> {
    let sessions=codex_sessions_root()?;
    prepare_recovery_with_observation(database,root,&sessions,Some(&|agent,parent,turn,scope,records|observe_worker(root,agent,parent,turn,scope,records)))
}

fn prepare_recovery_with_observation(database:&Path,root:&RootContext<'_>,sessions:&Path,observer:Option<&HostObserver<'_>>)->EntryResult<String> {
    use ody_domain::canonical_control::CompactContinuity;
    let control = open_control_read_only(database)?;
    let authority = control.recovery_authority(root.cycle_id)?;
    if control.recover(root.cycle_id, &authority)?.compact_continuity()
        == CompactContinuity::Pending
    {
        let rows = trace_rows(root)?;
        let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records();
        let pre = records
            .iter()
            .rev()
            .find(|r| {
                matches!(r.action(), Some(PersistedCycleAction::Control(a))
            if a.kind() == PersistedControlKind::PreCompact)
            })
            .ok_or("대기 중인 compact에 원래 Pre가 없습니다")?;
        let mut selected = Vec::new();
        for row in rows.iter().filter(|r| r.kind_raw == "PostCompact") {
            let input = CodexHookInput::parse(row.body.as_bytes())?;
            let canonical_id = format!(
                "{}-codex-post-compact-{}",
                root.cycle_id,
                Sha256Digest::of_payload(input.raw())
            );
            if records.iter().any(|r| r.source().record_id() == canonical_id) {
                continue;
            }
            if input.runtime_session_id()
                == pre.source().runtime().runtime_session_ref().value().unwrap_or("")
                && input.runtime_turn_id() == pre.source().runtime().runtime_turn_ref().value()
                && matches!(input.classify(), HookRoute::Compact(CompactPhase::Post))
                && row.content_hash.as_deref()
                    == Some(Sha256Digest::of_payload(input.raw()).to_string().as_str())
                && !selected
                    .iter()
                    .any(|(old, _): &(CodexHookInput, String)| old.raw() == input.raw())
            {
                selected.push((input, row.created_at.clone()));
            }
        }
        let [(post, received_at)] = selected.as_slice() else {
            return Err("복구 전 PostCompact 원문이 없거나 모호합니다. 실제 기존 PostCompact 연속 증거가 필요합니다".into());
        };
        let context = active_cycle_context(database, root.cycle_id)?;
        route_compact(post, context.as_ref(), received_at, &open_control(database)?)?;
    }
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records();
    ody_application::services::control_boundary_service::validate_runtime_recovery_controls(
        &records,
    )
    .map_err(|error| {
        format!("복구 전에 미해결 compact·권한·중단 경계를 처리해야 합니다: {error}")
    })?;
    inspect_with_observation(database,root,true,sessions,observer).map(|result|result.notice)
}
