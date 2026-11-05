use super::*;
use ody_domain::canonical_delegation::DelegatedDispatchPhase;
use ody_domain::canonical_evidence::{CanonicalRole, CanonicalSourceKind, CycleStateFingerprint};

mod flow;
pub(super) use flow::{project, project_status, validate_event};

pub(super) fn record<'a>(
    records: &'a [StoredCanonicalSource],
    id: &str,
) -> RecoveryResult<&'a StoredCanonicalSource> {
    let mut found = records.iter().filter(|row| row.source().record_id() == id);
    let value = found.next().ok_or(RecoveryError("missing recovery lineage record"))?;
    if found.next().is_some() {
        return Err(RecoveryError("ambiguous recovery lineage"));
    }
    Ok(value)
}

/// Exact direct references of one operational observation, in deterministic order.
#[must_use]
pub fn related_ids(record_id: &str, data: &DelegationRecoveryEvidence) -> Vec<String> {
    let mut ids = vec![data.injection_id().to_owned()];
    if data.first_failure_id() != record_id {
        ids.push(data.first_failure_id().to_owned());
    }
    match data.event() {
        DelegationRecoveryEvent::Failure { pre_id, .. } => ids.push(pre_id.clone()),
        DelegationRecoveryEvent::Reserve { return_id, judgment_id, .. } => {
            ids.extend([return_id.clone(), judgment_id.clone()])
        }
        DelegationRecoveryEvent::Pre { reservation_id, .. } => ids.push(reservation_id.clone()),
        DelegationRecoveryEvent::Post { reservation_id, pre_id, .. }
        | DelegationRecoveryEvent::Stop { reservation_id, pre_id, .. } => {
            ids.extend([reservation_id.clone(), pre_id.clone()])
        }
        DelegationRecoveryEvent::Completion { reservation_id, post_id, stop_id, .. } => {
            ids.extend([reservation_id.clone(), post_id.clone(), stop_id.clone()])
        }
        DelegationRecoveryEvent::Halt { .. } => {}
    }
    ids
}

/// Validates raw/projection equality and source metadata without opening storage.
///
/// # Errors
/// Rejects changed raw bytes, role/stage mismatches or unrelated references.
pub fn validate_recovery_source(
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    data: &DelegationRecoveryEvidence,
) -> RecoveryResult<()> {
    let attempt = ody_domain::canonical_delegation::DelegatedAttempt::from_active(state)
        .map_err(|_| RecoveryError("recovery control is outside an active delegated stage"))?;
    if source.stage() != attempt.stage()
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || data.raw_hash() != source.payload_hash()
        || source.related_source_record_ids() != related_ids(source.record_id(), data)
    {
        return Err(RecoveryError("recovery source, projection and references differ"));
    }
    match data.event() {
        DelegationRecoveryEvent::Pre { .. }
        | DelegationRecoveryEvent::Post { .. }
        | DelegationRecoveryEvent::Stop { .. } => callbacks::validate_shape(source, data),
        _ => {
            if source.role() != CanonicalRole::Orchestra
                || Submission::decode(source.payload())?.projection(source.payload())? != *data
            {
                return Err(RecoveryError("root recovery submission differs from its projection"));
            }
            Ok(())
        }
    }
}

/// Validates one stored recovery control or retry against its already validated prefix.
///
/// # Errors
/// Rejects invalid ownership, event order, raw/projection binding and retry ancestry.
pub fn validate_recovery_record(
    row: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> RecoveryResult<()> {
    let state = replay(prior)?;
    if let Some(data) = decode(row)? {
        validate_recovery_source(state, row.source(), &data)?;
        validate_event(prior, state, row.source(), &data)?;
    } else if is_recovery_retry(row) {
        let submission = Submission::decode(row.source().payload())?;
        let Action::Retry { completion_id, rationale } = &submission.action else { unreachable!() };
        validate_retry(prior, state, row.source(), &submission, completion_id, rationale)?;
        let Some(PersistedCycleAction::Judgment(action)) = row.action() else { unreachable!() };
        if action.kind() != retry_kind(state)?
            || action.next() != NextDecision::RetryCurrent
            || action.rationale() != rationale
            || action.expected_stage() != row.source().stage()
        {
            return Err(RecoveryError("recovery retry action differs from root submission"));
        }
    }
    Ok(())
}

pub(super) fn replay(records: &[StoredCanonicalSource]) -> RecoveryResult<CycleState> {
    records.iter().try_fold(CycleState::start(), |state, row| {
        row.validate_replay(state).map_err(|_| RecoveryError("recovery prefix cannot replay"))
    })
}

pub(super) fn owner_matches(
    records: &[StoredCanonicalSource],
    injected: &CompleteDelegatedInjection,
) -> bool {
    !records.iter().any(|row| {
        row.source().kind() == CanonicalSourceKind::UserBoundary
            && row.source().runtime().runtime_turn_ref().value().is_some()
            && (row.source().runtime().runtime_session_ref().value()
                != Some(injected.expected_runtime_session_id())
                || row.source().runtime().runtime_turn_ref().value()
                    != Some(injected.expected_runtime_turn_id()))
    })
}

pub(super) fn validate_owner(
    records: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
    data: &DelegationRecoveryEvidence,
) -> RecoveryResult<CompleteDelegatedInjection> {
    let (injection_row, injected) = injection(records, data.injection_id())?;
    let suffix = &records[injection_row.order().get() as usize..];
    if !owner_matches(suffix, &injected) {
        return Err(RecoveryError("cleanup owner was superseded"));
    }
    let runtime = source.runtime();
    if !matches!(data.event(), DelegationRecoveryEvent::Stop { .. })
        && (source.role() != CanonicalRole::Orchestra
            || runtime.runtime_session_ref().value()
                != Some(injected.expected_runtime_session_id())
            || runtime.runtime_turn_ref().value() != Some(injected.expected_runtime_turn_id())
            || runtime.logical_agent_id().value() != Some(injected.expected_logical_parent_id()))
    {
        return Err(RecoveryError("recovery request does not belong to the admitted root"));
    }
    Ok(injected)
}

pub(super) fn has_success(records: &[StoredCanonicalSource], injection_id: &str) -> bool {
    records.iter().any(|row| {
        if let Some(PersistedCycleAction::DelegatedDispatch(action)) = row.action()
            && action.boundary().phase() == DelegatedDispatchPhase::PostToolUse
        {
            return row.source().related_source_record_ids().iter().any(|id| {
                record(records, id)
                    .is_ok_and(|pre| pre.source().related_source_record_ids().first().map(String::as_str) == Some(injection_id))
            });
        }
        matches!(
            row.action(),
            Some(
                PersistedCycleAction::DelegatedRuntimeStart(_)
                    | PersistedCycleAction::DelegatedEarlyStop(_)
            )
        ) && row.source().related_source_record_ids().iter().any(|id| {
            id == injection_id
                || record(records, id).is_ok_and(|pre| {
                    pre.source().related_source_record_ids().iter().any(|p| p == injection_id)
                })
        })
    })
}

pub(super) fn validate_retry(
    records: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    submission: &Submission,
    completion_id: &str,
    rationale: &str,
) -> RecoveryResult<()> {
    let contract = project(records, state)?.ok_or(RecoveryError("no conditional recovery"))?;
    if !contract.actions.contains(&"retry")
        || contract.injection_id != submission.injection_id
        || contract.first_failure_id.as_deref() != Some(&submission.first_failure_id)
        || rationale.trim().is_empty()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::OrchestraJudgment
        || source.related_source_record_ids()
            != [
                submission.injection_id.clone(),
                submission.first_failure_id.clone(),
                completion_id.to_owned(),
            ]
    {
        return Err(RecoveryError("recovery retry is not eligible or has invalid ancestry"));
    }
    let completion = record(records, completion_id)?;
    let data =
        decode(completion)?.ok_or(RecoveryError("retry completion is not recovery evidence"))?;
    if !matches!(data.event(), DelegationRecoveryEvent::Completion { .. })
        || data.first_failure_id() != submission.first_failure_id
        || data.injection_id() != submission.injection_id
    {
        return Err(RecoveryError("retry references a different cleanup completion"));
    }
    validate_owner(records, source, &data)?;
    let (_, injected) = injection(records, &submission.injection_id)?;
    if injected.attempt()
        != ody_domain::canonical_delegation::DelegatedAttempt::from_active(state)
            .map_err(|_| RecoveryError("retry is outside delegated stage"))?
    {
        return Err(RecoveryError("retry attempt differs from failed injection"));
    }
    Ok(())
}

/// Returns the original failed injection for a validated result-free retry judgment.
///
/// # Errors
/// Rejects invalid recovery retries; ordinary result judgments return `None`.
pub fn recovery_injection_for_retry(
    records: &[StoredCanonicalSource],
    judgment: &StoredCanonicalSource,
) -> RecoveryResult<Option<CompleteDelegatedInjection>> {
    if crate::services::runtime_recovery_service::is_retry(judgment) {
        return crate::services::runtime_recovery_service::recovery_injection_for_retry(records, judgment);
    }
    if !is_recovery_retry(judgment) {
        let Some(injected) =
            crate::services::delegated_lifecycle_service::incomplete_injection_for_formal_retry(
                records, judgment,
            )
            .map_err(|_| RecoveryError("invalid formal supersession of delegated recovery"))?
        else {
            return Ok(None);
        };
        let failed = records.iter().any(|row| {
            decode(row).ok().flatten().is_some_and(|data| {
                matches!(data.event(), DelegationRecoveryEvent::Failure { .. })
                    && injection(records, data.injection_id())
                        .is_ok_and(|(_, failed)| failed == injected)
            })
        });
        return Ok(failed.then_some(injected));
    }
    let position = records
        .iter()
        .position(|r| r.source().record_id() == judgment.source().record_id())
        .ok_or(RecoveryError("retry judgment is absent"))?;
    validate_recovery_record(judgment, &records[..position])?;
    let submission = Submission::decode(judgment.source().payload())?;
    Ok(Some(injection(&records[..position], &submission.injection_id)?.1))
}
