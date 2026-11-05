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
        return Err(RecoveryError("cleanup target lacks original injection and binding"));
    };
    let (injection_row, injected) = injection(records, injection_id)?;
    let binding = lineage::record(records, binding_id)?;
    let judgment_position = records
        .iter()
        .position(|row| row.source().record_id() == judgment_id)
        .ok_or(RecoveryError("cleanup judgment is missing"))?;
    let prefix = &records[..judgment_position];
    let view =
        crate::services::delegated_lifecycle_service::DelegatedLifecycleService::project_snapshot(
            prefix,
            lineage::replay(prefix)?,
        )
        .map_err(|_| RecoveryError("cleanup target's original lifecycle does not validate"))?;
    if !matches!(view, crate::services::delegated_lifecycle_service::DurableDelegatedLifecycleView::ResultReceivedUnjudged(ref result)
        if result.return_record_id() == return_id && result.bound().binding_record_id() == binding_id)
    {
        return Err(RecoveryError("cleanup judgment did not consume this exact bound result"));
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
        return Err(RecoveryError("cleanup target is not this root's already judged worker"));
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
        serde_json::from_slice(raw).map_err(|_| RecoveryError("invalid native callback"))?;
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
            decode(stored)?.ok_or(RecoveryError("cleanup replay collides with another source"))?;
        if stored.source().payload() != raw {
            return Err(RecoveryError("cleanup replay bytes changed"));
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
            .ok_or(RecoveryError("cleanup callback lacks its actual native identity"))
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
                return Err(RecoveryError("native callback matches multiple cleanup reservations"));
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
                .ok_or(RecoveryError("cleanup Post has no consumed Pre"))?
                .source()
                .record_id()
                .to_owned(),
            call_id: field("tool_use_id")?.to_owned(),
        },
        "SubagentStop" => DelegationRecoveryEvent::Stop {
            reservation_id,
            pre_id: pre
                .ok_or(RecoveryError("cleanup Stop has no consumed Pre"))?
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
    .map_err(|_| RecoveryError("invalid callback projection"))?;
    let (injection_row, injected) = injection(records, reserved.injection_id())?;
    let actor = if event == "SubagentStop" { returned } else { injection_row };
    let known = |name, value: &str| {
        ProvenanceRef::known(name, value).map_err(|_| RecoveryError("invalid callback provenance"))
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
    .map_err(|_| RecoveryError("invalid cleanup source envelope"))?;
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
    let data = decode(reservation)?.ok_or(RecoveryError("missing cleanup reservation"))?;
    let DelegationRecoveryEvent::Reserve { return_id, judgment_id, correlation, .. } = data.event()
    else {
        return Err(RecoveryError("cleanup launch requires a reservation"));
    };
    let (_, injected) = injection(records, data.injection_id())?;
    let returned = target(records, return_id, judgment_id, &injected)?;
    let receipt = receipt(data.first_failure_id(), reservation.source().record_id(), correlation);
    Ok(CleanupLaunch {
        target: returned.source().runtime().runtime_agent_id().value().unwrap().to_owned(),
        message: format!(
            "Operational cleanup only. Receive pending messages without repeating prior work. Do not edit files, run tools or tests, delegate, or revise your previous result. Return only this exact receipt:\n{receipt}"
        ),
        reservation_id: reservation.source().record_id().to_owned(),
    })
}

pub(super) fn validate_shape(
    source: &CanonicalSourceEnvelope,
    data: &DelegationRecoveryEvidence,
) -> RecoveryResult<()> {
    let raw: Value = serde_json::from_slice(source.payload())
        .map_err(|_| RecoveryError("invalid cleanup callback JSON"))?;
    let expected_event = match data.event() {
        DelegationRecoveryEvent::Pre { .. } => "PreToolUse",
        DelegationRecoveryEvent::Post { .. } => "PostToolUse",
        DelegationRecoveryEvent::Stop { .. } => "SubagentStop",
        _ => return Err(RecoveryError("not a native cleanup callback")),
    };
    if raw.get("hook_event_name").and_then(Value::as_str) != Some(expected_event)
        || raw.get("session_id").and_then(Value::as_str)
            != source.runtime().runtime_session_ref().value()
        || raw.get("turn_id").and_then(Value::as_str) != source.runtime().runtime_turn_ref().value()
    {
        return Err(RecoveryError("cleanup callback provenance differs from raw event"));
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
                return Err(RecoveryError("cleanup callback does not describe its exact followup"));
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
                    "cleanup receipt requires the actual initial child Stop",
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
    let id = reservation_id(data.event()).ok_or(RecoveryError("callback has no reservation"))?;
    let reservation = lineage::record(records, id)?;
    let reserved = decode(reservation)?
        .ok_or(RecoveryError("callback selected a non-recovery reservation"))?;
    if reserved.first_failure_id() != data.first_failure_id()
        || reserved.injection_id() != data.injection_id()
    {
        return Err(RecoveryError("callback belongs to another recovery"));
    }
    let launch = launch(records, reservation)?;
    let raw: Value = serde_json::from_slice(source.payload())
        .map_err(|_| RecoveryError("invalid callback JSON"))?;
    match data.event() {
        DelegationRecoveryEvent::Pre { .. } | DelegationRecoveryEvent::Post { .. } => {
            if raw.pointer("/tool_input/target").and_then(Value::as_str) != Some(&launch.target)
                || raw.pointer("/tool_input/message").and_then(Value::as_str)
                    != Some(&launch.message)
            {
                return Err(RecoveryError("cleanup target or instruction changed"));
            }
            if matches!(data.event(), DelegationRecoveryEvent::Post { .. }) {
                // This is the supported followup success result. Spawn-result fields do not apply.
                if raw.get("tool_response") != Some(&Value::String(String::new())) {
                    return Err(RecoveryError(
                        "cleanup followup acceptance is not the supported empty success response",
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
                    "cleanup Stop is not the selected worker's new correlated turn",
                ));
            }
        }
        _ => return Err(RecoveryError("unsupported cleanup callback")),
    }
    if let DelegationRecoveryEvent::Post { pre_id, call_id, .. } = data.event() {
        let pre_row = lineage::record(records, pre_id)?;
        let pre_raw: Value = serde_json::from_slice(pre_row.source().payload())
            .map_err(|_| RecoveryError("invalid cleanup Pre JSON"))?;
        if pre_raw.get("tool_input") != raw.get("tool_input")
            || pre_raw.get("tool_name") != raw.get("tool_name")
        {
            return Err(RecoveryError("cleanup Post changed the exact consumed tool input"));
        }
        let pre = decode(pre_row)?.ok_or(RecoveryError("cleanup Pre is absent"))?;
        if !matches!(pre.event(), DelegationRecoveryEvent::Pre { reservation_id, call_id: original }
            if reservation_id == id && original == call_id)
        {
            return Err(RecoveryError("cleanup Post has another call or reservation"));
        }
    }
    if let DelegationRecoveryEvent::Stop { pre_id, .. } = data.event() {
        let pre = decode(lineage::record(records, pre_id)?)?
            .ok_or(RecoveryError("cleanup Pre is absent"))?;
        if !matches!(pre.event(), DelegationRecoveryEvent::Pre { reservation_id, .. } if reservation_id == id)
        {
            return Err(RecoveryError("cleanup Stop has no consumed reservation"));
        }
    }
    Ok(())
}
