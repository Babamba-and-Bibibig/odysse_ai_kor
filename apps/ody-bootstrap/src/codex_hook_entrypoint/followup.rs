use super::*;
use serde_json::Value;
use ody_application::services::delegated_lifecycle_service::followup::{
    self as lifecycle, PendingDelegatedFollowup,
};
use ody_domain::canonical_delegation::followup::{
    DelegatedFollowupEvent as Event, DelegatedFollowupEvidenceV1 as Evidence,
};
use ody_project_system::codex_hook::activity::ToolActivityKind;

// This is delivery of an already stored judgment while the original task is still running,
// not a new followup execution. Ordinary Pre/Post raw tracing retains the actual delivery.
fn notice_sender_is_authorized(input: &CodexHookInput, records: &[StoredCanonicalSource]) -> bool {
    if input.observed_runtime_agent_id().is_some() { return false; }
    match root_formal_turn_status_in_records(input, records) {
        RootFormalTurnStatus::Current => input.is_pre_tool_use() || input.is_post_tool_use(),
        RootFormalTurnStatus::Superseded => input.is_post_tool_use(),
        RootFormalTurnStatus::Casual => false,
    }
}

pub(super) fn input_review_notice(input: &CodexHookInput, records: &[StoredCanonicalSource], state: CycleState) -> EntryResult<bool> {
    use ody_application::services::selective_verification::managed::{self, input_review};
    let Some(tool) = input.tool_activity().filter(|t| t.kind == ToolActivityKind::TriggerTurn) else { return Ok(false) };
    let target = tool.input.get("target").and_then(Value::as_str).unwrap_or("");
    if input.is_pre_tool_use() {
        let view = DelegatedLifecycleService::project_snapshot(records, state)?;
        let Some(injection) = view.injection().filter(|i|
            i.attempt().stage() == CanonicalStage::Verification
                && managed::is_managed(i.stage_work_input())) else { return Ok(false) };
        // A real original return belongs to the ordinary reviewed-followup contract.
        if !view.awaiting_final_return()
            || matches!(&view, DurableDelegatedLifecycleView::FollowupPending(_))
        { return Ok(false); }
        if !notice_sender_is_authorized(input, records) {
            return Err("입력 검토 통지는 현재 정식 root만 보낼 수 있습니다".into());
        }
        if view.runtime_agent_id() != Some(target) {
            return Err("입력 검토 통지 대상이 같은 Stage 8의 원래 담당과 다릅니다".into());
        }
        if input_review::ready_notice(injection, records)?.is_none() {
            return Err("입력 검토 통지를 보낼 수 없습니다: 미검토 입력이 남았거나 저장된 검토가 없거나 결과가 이미 봉인됐습니다. 원래 주입의 review-inputs를 확인하세요".into());
        }
        // The host may encrypt message. It is a wake-up hint, never an instruction,
        // a proof of content equality, or an additional execution capability.
        return Ok(true);
    }
    // A delayed observation may follow a seal/return or a newer root turn. No state
    // is appended here and no delivery success or new authority is inferred. The
    // caller handles actual registered followup calls before entering this branch.
    if !input.is_post_tool_use() || !notice_sender_is_authorized(input, records) {
        return Ok(false);
    }
    let target_owners = records.iter().filter(|r|
        r.source().role() == CanonicalRole::Test
            && r.source().runtime().runtime_agent_id().value() == Some(target))
        .filter_map(|r| r.source().related_source_record_ids().first().map(String::as_str))
        .collect::<std::collections::BTreeSet<_>>();
    if target_owners.is_empty() { return Ok(false); }
    let mut examined = std::collections::BTreeSet::new();
    for review in records.iter().rev().filter(|r| input_review::is_record(r)) {
        let owner_id = input_review::notice_injection(review)?;
        if !target_owners.contains(owner_id.as_str()) || !examined.insert(owner_id.clone()) { continue; }
        let Some(owner) = records.iter().find(|r| r.source().record_id() == owner_id) else { continue };
        let injection = CompleteDelegatedInjection::decode(owner.source().payload())?;
        if injection.attempt().stage() == CanonicalStage::Verification
            && managed::is_managed(injection.stage_work_input())
            && records.iter().any(|r|
                r.source().role() == CanonicalRole::Test
                    && r.source().runtime().runtime_agent_id().value() == Some(target)
                    && r.source().runtime().logical_agent_id().value() == Some(injection.logical_agent_id())
                    && r.source().related_source_record_ids().first() == Some(&owner_id))
        { return Ok(true); }
    }
    Ok(false)
}


pub(super) fn targets_formal_worker(
    input: &CodexHookInput,
    records: &[StoredCanonicalSource],
) -> bool {
    let Some(target) =
        input.tool_activity().and_then(|t| t.input.get("target")).and_then(Value::as_str)
    else {
        return false;
    };
    records.iter().any(|record| {
        let source = record.source();
        !matches!(source.role(), CanonicalRole::User | CanonicalRole::Orchestra)
            && (source.runtime().runtime_agent_id().value() == Some(target)
                || source
                    .runtime()
                    .logical_agent_id()
                    .value()
                    .is_some_and(|name| delegation_control::target_matches(name, target)))
    })
}

fn id(cycle: &str, phase: &str, input: &CodexHookInput) -> String {
    format!("{cycle}-codex-followup-{phase}-{}", Sha256Digest::of_payload(input.raw()))
}

fn replay(
    records: &[StoredCanonicalSource],
    record_id: &str,
    input: &CodexHookInput,
) -> EntryResult<bool> {
    let Some((position, record)) =
        records.iter().enumerate().find(|(_, r)| r.source().record_id() == record_id)
    else {
        return Ok(false);
    };
    let returned =
        lifecycle::decode(record)?.is_some_and(|d| matches!(d.event, Event::Returned { .. }));
    let matches = if returned {
        record.source().payload()
            == input
                .subagent_stop()
                .and_then(|s| s.last_assistant_message())
                .ok_or("반환 재전달에 최종 답변이 없습니다")?
                .as_bytes()
    } else {
        input.matches_stored(record.source().payload())?
    };
    if !matches {
        return Err("후속 지시 재전달의 원시 이벤트가 변경됐습니다".into());
    }
    lifecycle::validate_record(record, &records[..position])?;
    Ok(true)
}

fn pending(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<PendingDelegatedFollowup> {
    let DurableDelegatedLifecycleView::FollowupPending(pending) =
        DelegatedLifecycleService::project_snapshot(records, state)?
    else {
        return Err(
            "최신 최종 반환에 대한 검토와 한 번의 후속 지시 권한을 확인할 수 없습니다".into()
        );
    };
    Ok(pending)
}

fn same_call(source: &CanonicalSourceEnvelope, input: &CodexHookInput) -> EntryResult<bool> {
    let stored = CodexHookInput::read_stored(source.payload())?;
    let left = stored.tool_activity().ok_or("저장된 후속 지시에 도구 관측이 없습니다")?;
    let right = input.tool_activity().ok_or("후속 지시 재전달에 도구 관측이 없습니다")?;
    Ok(stored.runtime_session_id() == input.runtime_session_id()
        && stored.runtime_turn_id() == input.runtime_turn_id()
        && left.kind == right.kind
        && left.call_id == right.call_id
        && stored.original_tool_input_hash() == input.original_tool_input_hash()
        && left.response == right.response)
}

fn source(
    input: &CodexHookInput,
    root: &RootContext<'_>,
    pending: &PendingDelegatedFollowup,
    phase: &str,
    role: CanonicalRole,
    runtime: RuntimeProvenance,
    related: Vec<String>,
    payload: &[u8],
) -> EntryResult<CanonicalSourceEnvelope> {
    Ok(CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id(root.cycle_id, phase, input),
            cycle_id: root.cycle_id.to_owned(),
            source_ref: format!(
                "{}:codex-followup-{phase}:{}",
                root.cycle_id,
                Sha256Digest::of_payload(input.raw())
            ),
            stage: pending.bound().reservation().injection().attempt().stage(),
            role,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: captured_at(),
            runtime,
            related_source_record_ids: related,
        },
        payload.to_vec(),
    )?)
}

fn evidence(
    source: &CanonicalSourceEnvelope,
    pending: &PendingDelegatedFollowup,
    event: Event,
) -> Evidence {
    Evidence {
        injection_id: pending.bound().reservation().injection_record_id().to_owned(),
        attempt_sequence: pending.bound().reservation().injection().attempt().sequence(),
        predecessor_record_id: pending.predecessor_record_id().to_owned(),
        source_payload_hash: source.payload_hash(),
        event,
    }
}

pub(super) fn pre(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<CodexHookResponse> {
    pre_with_observer(input, database, root, &recover_returns::codex_sessions_root, &|agent, parent, turn| {
        let (records,state)=read_cycle_snapshot(database,root.cycle_id)?;
        let pending=pending(&records,state)?;
        let scope=Sha256Digest::of_payload(serde_json::json!([
            pending.bound().binding_record_id(),pending.predecessor_record_id(),pending.pre().map(|p|p.record_id())
        ]).to_string().as_bytes()).to_string();
        let evidence=root.observations.for_root(root,host_observation::ObservationPurpose::ResumeCheck,
            agent,Some(parent),turn,&scope,&records).current_evidence()?;
        match evidence["kind"].as_str() {
            Some("interrupted")=>Ok(Some(serde_json::from_value::<Vec<u8>>(evidence["proof"].clone())?)),
            Some("running"|"waiting_on_approval")=>Ok(None),
            _=>Err("재개 관측의 선택된 결과가 유효하지 않습니다".into()),
        }
    })
}

pub(super) fn pre_with_observer(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    resolve_sessions:&dyn Fn()->EntryResult<PathBuf>,
    observer: &dyn Fn(&str, &str, &str) -> EntryResult<Option<Vec<u8>>>,
) -> EntryResult<CodexHookResponse> {
    let result = (|| -> EntryResult<Option<&'static str>> {
        let tool = input.tool_activity().ok_or("후속 지시 Pre에는 실제 도구 호출이 필요합니다")?;
        if tool.kind != ToolActivityKind::TriggerTurn {
            return Err(
                "최신 최종 반환에 대한 검토 후 후속 작업은 followup_task로 시작해야 합니다".into(),
            );
        }
        let (records, state) = read_cycle_snapshot(database, root.cycle_id)?;
        if replay(&records, &id(root.cycle_id, "pre", input), input)? {
            return Ok(None);
        }
        if let Some(execution) = lifecycle::for_call(
            &records,
            input.runtime_session_id(),
            input.runtime_turn_id().unwrap_or(""),
            tool.call_id,
        )? {
            if same_call(execution.pre().ok_or("후속 지시 재전달에 해당 Pre가 없습니다")?, input)? {
                return Ok(None);
            }
            return Err("후속 지시 재전달에서 원래 호출 입력이 바뀌었습니다".into());
        }
        ProjectCodexHookManager::new(Path::new(root.bootstrap_root))?
            .require_no_user_stop_request(root.cycle_id)?;
        if withdrawal::notice(input, &records, state)? || input_review_notice(input, &records, state)? { return Ok(None); }
        let pending = pending(&records, state)?;
        if pending.pre().is_none()
            && ody_application::services::runtime_recovery_service::current_execution_end(
                &records, state,
            )?.is_some()
        {
            return Err("중단됐던 실행이 완료됐습니다; 새 호출 전에 실제 완료 결과를 검토하세요".into());
        }
        if !pending.owner_is_current(&records) {
            return Err("현재 root turn이 이 후속 진행을 다시 검토해야 합니다".into());
        }
        let authority = open_control(database)?.recovery_authority(root.cycle_id)?;
        validate_root_authority(root, &authority)?;
        if input.runtime_session_id() != authority.runtime_session_id() {
            return Err("후속 지시 호출자가 현재 정식 root가 아닙니다".into());
        }
        let target =
            tool.input.get("target").and_then(Value::as_str).ok_or("후속 지시 대상이 없습니다")?;
        let bound = pending.bound();
        if !bound.matches_runtime_agent_id(target)
            && !delegation_control::target_matches(
                bound.reservation().injection().logical_agent_id(),
                target,
            )
        {
            return Err("후속 지시 대상이 검토한 담당과 다릅니다".into());
        }
        if let Some(observation_id) = pending.interruption_id() {
            let body = observer(bound.runtime_agent_id(), bound.runtime_session_id(), pending.predecessor_turn_id())?
                .ok_or("담당이 더 이상 중단 상태가 아닙니다; 계속하기 전에 원래 반환과 상태를 다시 확인하세요")?;
            use ody_application::services::raw_evidence_read_service::RawEvidenceReadService;
            use ody_application::services::raw_evidence_write_service::RawEvidenceWriteService;
            use ody_domain::raw_evidence::RawEvidenceInput;
            use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
            use ody_evidence_db::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;
            let path = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
            let event_id = format!(
                "{}-resume-observation-{}",
                id(root.cycle_id, "pre", input),
                Sha256Digest::of_payload(&body)
            );
            let prior =
                RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&path)?)
                    .show_cycle_event(root.cycle_id, &event_id)?;
            RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(path)?).record(
                &RawEvidenceInput {
                    event_id,
                    cycle_id: root.cycle_id.to_owned(),
                    user_turn_id: input.runtime_turn_id().map(str::to_owned),
                    kind: "InterruptedTurnResumeObservation".into(),
                    role_name: "Orchestra".into(),
                    summary: "같은 담당 재접속 직전의 실제 중단 상태 확인".into(),
                    body: String::from_utf8(body)?,
                    metadata_json: serde_json::json!({"observation_id":observation_id,
                    "review_id":pending.review().record_id(),"call_id":tool.call_id})
                    .to_string(),
                    received_at: prior.map_or_else(captured_at, |row| row.created_at),
                },
            )?;
            // Only native/retained evidence here. Reuse the common observation
            // already obtained above; do not open a second host read.
            let sessions=resolve_sessions()?;
            let recovered=recover_returns::inspect_with_observation(database,root,true,&sessions,None)?;
            if let Some(error)=recovered.recovery_failure_basis {return Err(error.into());}
        }
        // The read above may have yielded to a user input, End, or a late return.
        // Take only the short append lock and revalidate before granting a Pre.
        let store=BashAdmissionStore::new(root.bootstrap_root,root.cycle_id)?;
        let _guard=store.try_cycle_control_lock()?;
        ProjectCodexHookManager::new(root.bootstrap_root)?.require_no_user_stop_request(root.cycle_id)?;
        let current=ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database,root.cycle_id)?;
        if current.records()!=records.as_slice() {
            return Err("관측 중 후속 지시 권한 또는 원래 실행이 바뀌었습니다".into());
        }
        let source = source(
            input,
            root,
            &pending,
            "pre",
            CanonicalRole::Orchestra,
            root_boundary_provenance(
                &authority,
                input.runtime_turn_id().ok_or("후속 지시 호출자의 turn이 없습니다")?,
            )?,
            vec![pending.review().record_id().to_owned()],
            &input.storage_bytes()?,
        )?;
        let data = evidence(
            &source,
            &pending,
            Event::Pre {
                review_id: pending.review().record_id().to_owned(),
                call_id: tool.call_id.to_owned(),
                target: bound.runtime_agent_id().to_owned(),
            },
        );
        open_delegated(database)?.append_followup(state, records.len() as u64, source, data)?;
        Ok(Some(if pending.interruption_id().is_some() {
            "검토한 중단 상태의 후속 지시 실행 허용"
        } else {
            "검토한 결과의 후속 지시 실행 허용"
        }))
    })();
    Ok(match result {
        Ok(Some(notice)) => CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Status, notice),
        Ok(None) => CodexHookResponse::Continue.without_notice(),
        Err(error) => {
            CodexHookResponse::DenyPreTool { reason: format!("Ody 추가 지시 거부: {error}") }
        }
    })
}

pub(super) fn post(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<CodexHookResponse> {
    let tool = input.tool_activity().ok_or("후속 지시 Post에는 실제 응답이 필요합니다")?;
    let (records, state) = read_cycle_snapshot(database, root.cycle_id)?;
    if replay(&records, &id(root.cycle_id, "post", input), input)? {
        return Ok(CodexHookResponse::Continue.without_notice());
    }
    let pending = lifecycle::for_call(
        &records,
        input.runtime_session_id(),
        input.runtime_turn_id().unwrap_or(""),
        tool.call_id,
    )?;
    let Some(pending) = pending else {
        if withdrawal::notice(input, &records, state)? || input_review_notice(input, &records, state)? {
            return Ok(CodexHookResponse::Continue.without_notice());
        }
        return Err("후속 지시 Post에 일치하는 실제 Pre나 저장된 입력 검토 관측이 없습니다".into());
    };
    let pre = pending.pre().ok_or("후속 지시 Post에 선택된 Pre가 없습니다")?;
    if let Some(post) = pending.post() {
        if same_call(post, input)? {
            return Ok(CodexHookResponse::Continue.without_notice());
        }
        return Err("후속 지시 Post 재전달의 원래 응답이 변경됐습니다".into());
    }
    if input.runtime_session_id() != pre.runtime().runtime_session_ref().value().unwrap_or("")
        || input.runtime_turn_id() != pre.runtime().runtime_turn_ref().value()
    {
        return Err("후속 지시 Post 호출자가 해당 Pre의 호출자와 다릅니다".into());
    }
    let failed =
        tool.response.is_some_and(|r| r.get("isError").and_then(Value::as_bool) == Some(true));
    let source = source(
        input,
        root,
        &pending,
        "post",
        CanonicalRole::Orchestra,
        pre.runtime().clone(),
        vec![pre.record_id().to_owned()],
        &input.storage_bytes()?,
    )?;
    let data = evidence(
        &source,
        &pending,
        Event::Post {
            pre_id: pre.record_id().to_owned(),
            call_id: tool.call_id.to_owned(),
            failed,
        },
    );
    open_delegated(database)?.append_followup(state, records.len() as u64, source, data)?;
    if failed {
        return Ok(CodexHookResponse::AddPostToolContext { context: "후속 전송 실패를 기록했습니다. 원래 오류를 검토해야 하며 같은 예약으로 재전송할 수 없습니다.".to_owned() });
    }
    Ok(CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Status, "후속 지시 접수 확인"))
}

pub(super) fn stop(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<bool> {
    if replay(records, &id(root.cycle_id, "return", input), input)? {
        return Ok(true);
    }
    let stop = input.subagent_stop().ok_or("후속 지시 반환에는 SubagentStop이 필요합니다")?;
    let observation = stop.observation();
    if let Some(stored) = records.iter().find(|r| {
        lifecycle::is_return(r)
            && r.source().runtime().runtime_session_ref().value() == Some(observation.session_id())
            && r.source().runtime().runtime_turn_ref().value() == Some(observation.turn_id())
            && r.source().runtime().runtime_agent_id().value() == Some(observation.agent_id())
    }) {
        if stored.source().payload() == stop.last_assistant_message().unwrap_or("").as_bytes() {
            return Ok(true);
        }
        return Err("최종 반환 재전달의 관측된 답변이 변경됐습니다".into());
    }
    // A delayed delivery of the original Stop cannot satisfy a newly reserved followup.
    let original_id =
        subagent_stop_return_record_id(root.cycle_id, Sha256Digest::of_payload(input.raw()));
    if let Some(original) = records.iter().find(|r| r.source().record_id() == original_id) {
        let source = original.source();
        if source.kind() == CanonicalSourceKind::AgentReturn
            && source.runtime().runtime_turn_ref().value() == Some(observation.turn_id())
            && source.payload() == stop.last_assistant_message().unwrap_or("").as_bytes()
        {
            return Ok(true);
        }
        return Err("원래 Stop 재전달이 저장된 반환과 다릅니다".into());
    }
    let Some(pending) =
        retained_returns::identify(input, records)?.and_then(|target| target.followup)
    else {
        return Ok(false);
    };
    let pre = pending.pre().ok_or("실제 후속 지시 호출 없이 후속 지시 Stop이 도착했습니다")?;
    let injection = pending.bound().reservation().injection();
    if pending.bound().runtime_agent_type().is_some_and(|value| value != observation.agent_type()) {
        return Err("후속 지시 Stop의 연결된 담당 유형이 변경됐습니다".into());
    }
    let authority = RecoveryAuthority::new(
        root.project_root,
        observation.session_id(),
        injection.expected_logical_parent_id(),
    )?;
    let runtime = delegated_runtime(
        &authority,
        observation.turn_id(),
        injection.logical_agent_id(),
        observation.agent_id(),
    )?;
    let source = source(
        input,
        root,
        &pending,
        "return",
        injection.target_role(),
        runtime,
        vec![
            pending.bound().reservation().injection_record_id().to_owned(),
            pre.record_id().to_owned(),
        ],
        stop.last_assistant_message().ok_or("후속 지시 Stop에 최종 메시지가 없습니다")?.as_bytes(),
    )?;
    let data = evidence(&source, &pending, Event::Returned { pre_id: pre.record_id().to_owned() });
    open_delegated(database)?.append_followup(state, records.len() as u64, source, data)?;
    Ok(true)
}
