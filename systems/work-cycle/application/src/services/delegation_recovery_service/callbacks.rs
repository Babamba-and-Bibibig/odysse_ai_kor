use super::*;
use serde_json::{Value, json};
use ody_domain::canonical_evidence::{CanonicalRole, CanonicalSourceKind};

pub(super) fn reservation_id(event: &DelegationRecoveryEvent) -> Option<&str> {
    match event {
        DelegationRecoveryEvent::Pre { reservation_id, .. }
        | DelegationRecoveryEvent::Post { reservation_id, .. }
        | DelegationRecoveryEvent::Stop { reservation_id, .. }
        | DelegationRecoveryEvent::Completion { reservation_id, .. } => Some(reservation_id),
        _ => None,
    }
}

pub(super) fn target<'a>(
    records: &'a [StoredCanonicalSource],
    return_id: &str,
    judgment_id: &str,
    current: &CompleteDelegatedInjection,
) -> RecoveryResult<&'a StoredCanonicalSource> {
    let returned = lineage::record(records, return_id)?;
    let judged = lineage::record(records, judgment_id)?;
    let [injection_id, binding_id] = returned.source().related_source_record_ids() else {
        return Err(RecoveryError("정리 대상에 원래 주입과 연결이 없습니다"));
    };
    let (injection_row, injected) = injection(records, injection_id)?;
    let binding = lineage::record(records, binding_id)?;
    let judgment_position = records
        .iter()
        .position(|row| row.source().record_id() == judgment_id)
        .ok_or(RecoveryError("정리 판단이 없습니다"))?;
    let prefix = &records[..judgment_position];
    let view =
        crate::services::delegated_lifecycle_service::DelegatedLifecycleService::project_snapshot(
            prefix,
            lineage::replay(prefix)?,
        )
        .map_err(|_| RecoveryError("정리 대상의 원래 수명주기 검증에 실패했습니다"))?;
    if !matches!(view, crate::services::delegated_lifecycle_service::DurableDelegatedLifecycleView::ResultReceivedUnjudged(ref result)
        if result.return_record_id() == return_id && result.bound().binding_record_id() == binding_id)
    {
        return Err(RecoveryError("정리 판단이 정확히 연결된 이 결과를 사용하지 않았습니다"));
    }
    let runtime = returned.source().runtime();
    if returned.source().kind() != CanonicalSourceKind::AgentReturn
        || returned.source().role() != injected.target_role()
        || binding.source().kind() != CanonicalSourceKind::RuntimeIdentityBinding
        || binding.order() >= returned.order()
        || injection_row.order() >= binding.order()
        || returned.order() >= judged.order()
        || judged.source().role() != CanonicalRole::Orchestra
        || !matches!(judged.action(), Some(PersistedCycleAction::Judgment(_)))
        || judged.source().related_source_record_ids().first().map(String::as_str)
            != Some(return_id)
        || injected.expected_runtime_session_id() != current.expected_runtime_session_id()
        || injected.expected_runtime_turn_id() != current.expected_runtime_turn_id()
        || injected.expected_logical_parent_id() != current.expected_logical_parent_id()
        || runtime.runtime_agent_id().value().is_none()
        || runtime.runtime_turn_ref().value().is_none()
        || runtime.logical_agent_id().value() != Some(injected.logical_agent_id())
        || runtime.parent_logical_agent_id().value() != Some(current.expected_logical_parent_id())
    {
        return Err(RecoveryError("정리 대상이 이 루트가 이미 판단한 담당이 아닙니다"));
    }
    Ok(returned)
}

/// One actual callback prepared from durable reservation lineage and unchanged native bytes.
pub struct PreparedCleanupCallback {
    /// Exact state immediately before this callback (also for replay).
    pub state: CycleState,
    /// Expected prefix length, enforced again by the write gate.
    pub order: u64,
    /// Raw callback and actual actor provenance.
    pub source: CanonicalSourceEnvelope,
    /// Independent typed projection of those bytes.
    pub projection: DelegationRecoveryEvidence,
}

/// Recognizes cleanup before the normal formal-child filter, using only an existing reservation.
///
/// # Errors
/// Rejects incomplete callback identities, ambiguous targets, missing Pre and changed raw evidence.
pub fn prepare_cleanup_callback(
    records: &[StoredCanonicalSource],
    cycle_id: &str,
    raw: &[u8],
    captured_at: &str,
) -> RecoveryResult<Option<PreparedCleanupCallback>> {
    use ody_domain::canonical_evidence::{
        CanonicalSourceInput, ProvenanceRef, RuntimeProvenance, Sha256Digest,
    };
    let value: Value =
        serde_json::from_slice(raw).map_err(|_| RecoveryError("네이티브 콜백이 올바르지 않습니다"))?;
    let event = value.get("hook_event_name").and_then(Value::as_str).unwrap_or_default();
    if !matches!(event, "PreToolUse" | "PostToolUse" | "SubagentStop") {
        return Ok(None);
    }
    let hash = Sha256Digest::of_payload(raw);
    let record_id = format!("{cycle_id}-codex-cleanup-{hash}");
    if let Some((position, stored)) =
        records.iter().enumerate().find(|(_, row)| row.source().record_id() == record_id)
    {
        let projection =
            decode(stored)?.ok_or(RecoveryError("정리 재생이 다른 원문과 충돌합니다"))?;
        if stored.source().payload() != raw {
            return Err(RecoveryError("정리 재생 바이트가 변경됐습니다"));
        }
        return Ok(Some(PreparedCleanupCallback {
            state: lineage::replay(&records[..position])?,
            order: position as u64,
            source: stored.source().clone(),
            projection,
        }));
    }
    let field = |name| {
        value
            .get(name)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(RecoveryError("정리 콜백에 실제 네이티브 식별 정보가 없습니다"))
    };
    let mut selected = None;
    for row in records {
        let Some(data) = decode(row)? else { continue };
        let DelegationRecoveryEvent::Reserve { return_id, judgment_id, .. } = data.event() else {
            continue;
        };
        let (_, injected) = injection(records, data.injection_id())?;
        let returned = target(records, return_id, judgment_id, &injected)?;
        let launch = launch(records, row)?;
        let matches = if event == "SubagentStop" {
            value.get("agent_id").and_then(Value::as_str) == Some(&launch.target)
                && value.get("turn_id").and_then(Value::as_str)
                    != returned.source().runtime().runtime_turn_ref().value()
        } else {
            value.pointer("/tool_input/target").and_then(Value::as_str) == Some(&launch.target)
                && matches!(
                    value.get("tool_name").and_then(Value::as_str),
                    Some(
                        "followup_task"
                            | "collaboration.followup_task"
                            | "collaboration_followup_task"
                            | "collaborationfollowup_task"
                    )
                )
        };
        if matches {
            if selected.is_some() {
                return Err(RecoveryError("네이티브 콜백이 여러 정리 예약과 일치합니다"));
            }
            selected = Some((row, data, returned));
        }
    }
    let Some((reservation, reserved, returned)) = selected else { return Ok(None) };
    let pre = records.iter().find(|row| {
        decode(row).ok().flatten().is_some_and(|data| {
            matches!(data.event(), DelegationRecoveryEvent::Pre { reservation_id, .. }
            if reservation_id == reservation.source().record_id())
        })
    });
    let reservation_id = reservation.source().record_id().to_owned();
    let projected_event = match event {
        "PreToolUse" => DelegationRecoveryEvent::Pre {
            reservation_id,
            call_id: field("tool_use_id")?.to_owned(),
        },
        "PostToolUse" => DelegationRecoveryEvent::Post {
            reservation_id,
            pre_id: pre
                .ok_or(RecoveryError("정리 Post에 사용된 Pre가 없습니다"))?
                .source()
                .record_id()
                .to_owned(),
            call_id: field("tool_use_id")?.to_owned(),
        },
        "SubagentStop" => DelegationRecoveryEvent::Stop {
            reservation_id,
            pre_id: pre
                .ok_or(RecoveryError("정리 Stop에 사용된 Pre가 없습니다"))?
                .source()
                .record_id()
                .to_owned(),
            child_turn_id: field("turn_id")?.to_owned(),
        },
        _ => unreachable!(),
    };
    let projection = DelegationRecoveryEvidence::new(
        reserved.first_failure_id().to_owned(),
        reserved.injection_id().to_owned(),
        hash,
        projected_event,
    )
    .map_err(|_| RecoveryError("콜백 조회 상태가 올바르지 않습니다"))?;
    let (injection_row, injected) = injection(records, reserved.injection_id())?;
    let actor = if event == "SubagentStop" { returned } else { injection_row };
    let known = |name, value: &str| {
        ProvenanceRef::known(name, value).map_err(|_| RecoveryError("콜백 근거가 올바르지 않습니다"))
    };
    let runtime = RuntimeProvenance::new(
        known("runtime_session_ref", field("session_id")?)?,
        known("runtime_turn_ref", field("turn_id")?)?,
        actor.source().runtime().logical_agent_id().clone(),
        if event == "SubagentStop" {
            known("runtime_agent_id", field("agent_id")?)?
        } else {
            actor.source().runtime().runtime_agent_id().clone()
        },
        actor.source().runtime().parent_logical_agent_id().clone(),
    );
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.clone(),
            cycle_id: cycle_id.to_owned(),
            source_ref: format!("{cycle_id}:codex-cleanup:{hash}"),
            stage: injected.attempt().stage(),
            role: if event == "SubagentStop" {
                returned.source().role()
            } else {
                CanonicalRole::Orchestra
            },
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: captured_at.to_owned(),
            runtime,
            related_source_record_ids: related_ids(&record_id, &projection),
        },
        raw.to_vec(),
    )
    .map_err(|_| RecoveryError("정리 원문 봉투가 올바르지 않습니다"))?;
    Ok(Some(PreparedCleanupCallback {
        state: lineage::replay(records)?,
        order: records.len() as u64,
        source,
        projection,
    }))
}

pub(super) fn receipt(first_failure_id: &str, reservation_id: &str, correlation: &str) -> String {
    format!(
        "XAVI_OPERATIONAL_CLEANUP_V1\n{}",
        json!({
            "recovery_id": first_failure_id, "reservation_id": reservation_id, "correlation": correlation
        })
    )
}

pub(super) fn launch(
    records: &[StoredCanonicalSource],
    reservation: &StoredCanonicalSource,
) -> RecoveryResult<CleanupLaunch> {
    let data = decode(reservation)?.ok_or(RecoveryError("정리 예약이 없습니다"))?;
    let DelegationRecoveryEvent::Reserve { return_id, judgment_id, correlation, .. } = data.event()
    else {
        return Err(RecoveryError("정리 실행에는 예약이 필요합니다"));
    };
    let (_, injected) = injection(records, data.injection_id())?;
    let returned = target(records, return_id, judgment_id, &injected)?;
    let receipt = receipt(data.first_failure_id(), reservation.source().record_id(), correlation);
    Ok(CleanupLaunch {
        target: returned.source().runtime().runtime_agent_id().value().unwrap().to_owned(),
        message: format!(
            "운영 정리만 수행하세요. 이전 작업을 반복하지 말고 대기 중인 메시지를 수신하세요. 파일 편집·도구 실행·검사·위임·이전 결과 수정을 하지 마세요. 다음 수신 확인서만 정확히 반환하세요:\n{receipt}"
        ),
        reservation_id: reservation.source().record_id().to_owned(),
    })
}

pub(super) fn validate_shape(
    source: &CanonicalSourceEnvelope,
    data: &DelegationRecoveryEvidence,
) -> RecoveryResult<()> {
    let raw: Value = serde_json::from_slice(source.payload())
        .map_err(|_| RecoveryError("정리 콜백 JSON이 올바르지 않습니다"))?;
    let expected_event = match data.event() {
        DelegationRecoveryEvent::Pre { .. } => "PreToolUse",
        DelegationRecoveryEvent::Post { .. } => "PostToolUse",
        DelegationRecoveryEvent::Stop { .. } => "SubagentStop",
        _ => return Err(RecoveryError("네이티브 정리 콜백이 아닙니다")),
    };
    if raw.get("hook_event_name").and_then(Value::as_str) != Some(expected_event)
        || raw.get("session_id").and_then(Value::as_str)
            != source.runtime().runtime_session_ref().value()
        || raw.get("turn_id").and_then(Value::as_str) != source.runtime().runtime_turn_ref().value()
    {
        return Err(RecoveryError("정리 콜백 근거가 원본 이벤트와 다릅니다"));
    }
    match data.event() {
        DelegationRecoveryEvent::Pre { call_id, .. }
        | DelegationRecoveryEvent::Post { call_id, .. } => {
            let tool = raw.get("tool_name").and_then(Value::as_str).unwrap_or_default();
            if source.role() != CanonicalRole::Orchestra
                || !matches!(
                    tool,
                    "followup_task"
                        | "collaboration.followup_task"
                        | "collaboration_followup_task"
                        | "collaborationfollowup_task"
                )
                || raw.get("tool_use_id").and_then(Value::as_str) != Some(call_id)
            {
                return Err(RecoveryError("정리 콜백이 정확한 후속 작업을 설명하지 않습니다"));
            }
        }
        DelegationRecoveryEvent::Stop { child_turn_id, .. } => {
            if source.role() == CanonicalRole::Orchestra
                || source.role() == CanonicalRole::User
                || raw.get("agent_id").and_then(Value::as_str)
                    != source.runtime().runtime_agent_id().value()
                || source.runtime().runtime_turn_ref().value() != Some(child_turn_id)
                || raw.get("stop_hook_active").and_then(Value::as_bool) != Some(false)
            {
                return Err(RecoveryError(
                    "정리 수신 확인에는 실제 최초 하위 담당 Stop이 필요합니다",
                ));
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

pub(super) fn validate_callback(
    records: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
    data: &DelegationRecoveryEvidence,
) -> RecoveryResult<()> {
    let id = reservation_id(data.event()).ok_or(RecoveryError("콜백에 예약이 없습니다"))?;
    let reservation = lineage::record(records, id)?;
    let reserved = decode(reservation)?
        .ok_or(RecoveryError("콜백이 복구 예약이 아닌 예약을 선택했습니다"))?;
    if reserved.first_failure_id() != data.first_failure_id()
        || reserved.injection_id() != data.injection_id()
    {
        return Err(RecoveryError("콜백이 다른 복구에 속합니다"));
    }
    let launch = launch(records, reservation)?;
    let raw: Value = serde_json::from_slice(source.payload())
        .map_err(|_| RecoveryError("콜백 JSON이 올바르지 않습니다"))?;
    match data.event() {
        DelegationRecoveryEvent::Pre { .. } | DelegationRecoveryEvent::Post { .. } => {
            if raw.pointer("/tool_input/target").and_then(Value::as_str) != Some(&launch.target)
                || raw.pointer("/tool_input/message").and_then(Value::as_str)
                    != Some(&launch.message)
            {
                return Err(RecoveryError("정리 대상 또는 지시가 변경됐습니다"));
            }
            if matches!(data.event(), DelegationRecoveryEvent::Post { .. }) {
                // This is the supported followup success result. Spawn-result fields do not apply.
                if raw.get("tool_response") != Some(&Value::String(String::new())) {
                    return Err(RecoveryError(
                        "정리 후속 접수가 지원되는 빈 성공 응답이 아닙니다",
                    ));
                }
            }
        }
        DelegationRecoveryEvent::Stop { child_turn_id, .. } => {
            let DelegationRecoveryEvent::Reserve { return_id, judgment_id, correlation, .. } =
                reserved.event()
            else {
                unreachable!()
            };
            let (_, injected) = injection(records, data.injection_id())?;
            let returned = target(records, return_id, judgment_id, &injected)?;
            let old = returned.source().runtime();
            let actual = source.runtime();
            if actual.runtime_agent_id() != old.runtime_agent_id()
                || actual.logical_agent_id() != old.logical_agent_id()
                || actual.parent_logical_agent_id() != old.parent_logical_agent_id()
                || actual.runtime_session_ref() != old.runtime_session_ref()
                || source.role() != returned.source().role()
                || old.runtime_turn_ref().value() == Some(child_turn_id)
                || raw.get("last_assistant_message").and_then(Value::as_str)
                    != Some(receipt(data.first_failure_id(), id, correlation).as_str())
            {
                return Err(RecoveryError(
                    "정리 Stop이 선택된 담당의 새 연관 턴이 아닙니다",
                ));
            }
        }
        _ => return Err(RecoveryError("지원하지 않는 정리 콜백입니다")),
    }
    if let DelegationRecoveryEvent::Post { pre_id, call_id, .. } = data.event() {
        let pre_row = lineage::record(records, pre_id)?;
        let pre_raw: Value = serde_json::from_slice(pre_row.source().payload())
            .map_err(|_| RecoveryError("정리 Pre JSON이 올바르지 않습니다"))?;
        if pre_raw.get("tool_input") != raw.get("tool_input")
            || pre_raw.get("tool_name") != raw.get("tool_name")
        {
            return Err(RecoveryError("정리 Post가 정확히 사용된 도구 입력을 변경했습니다"));
        }
        let pre = decode(pre_row)?.ok_or(RecoveryError("정리 Pre가 없습니다"))?;
        if !matches!(pre.event(), DelegationRecoveryEvent::Pre { reservation_id, call_id: original }
            if reservation_id == id && original == call_id)
        {
            return Err(RecoveryError("정리 Post의 호출 또는 예약이 다릅니다"));
        }
    }
    if let DelegationRecoveryEvent::Stop { pre_id, .. } = data.event() {
        let pre = decode(lineage::record(records, pre_id)?)?
            .ok_or(RecoveryError("정리 Pre가 없습니다"))?;
        if !matches!(pre.event(), DelegationRecoveryEvent::Pre { reservation_id, .. } if reservation_id == id)
        {
            return Err(RecoveryError("정리 Stop에 사용된 예약이 없습니다"));
        }
    }
    Ok(())
}
