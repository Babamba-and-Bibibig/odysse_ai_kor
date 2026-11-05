use super::*;
use ody_domain::canonical_evidence::CanonicalSourceKind;

/// Known references projected from the same head as the allowed actions.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct RecoveryReferences {
    /// Selected spawn Pre.
    pub pre_id: Option<String>,
    /// Actual selected spawn call identity.
    pub call_id: Option<String>,
    /// Actual selected spawn tool name.
    pub tool: Option<String>,
    /// Single cleanup reservation.
    pub reservation_id: Option<String>,
    /// Observed empty successful cleanup Post.
    pub post_id: Option<String>,
    /// Observed new-turn cleanup receipt.
    pub stop_id: Option<String>,
    /// Root's native completion observation.
    pub completion_id: Option<String>,
}

/// One eligible prior worker; choosing among these remains the root's responsibility.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CleanupTarget {
    /// Immutable prior result.
    pub return_id: String,
    /// Root judgment that consumed that result.
    pub judgment_id: String,
    /// Exact native worker UUID.
    pub runtime_agent_id: String,
}

pub(super) fn enrich(
    records: &[StoredCanonicalSource],
    contract: &mut DelegationRecoveryContract,
) -> RecoveryResult<()> {
    for row in records {
        if row.source().related_source_record_ids().first().map(String::as_str) == Some(contract.injection_id.as_str())
            && let Some(PersistedCycleAction::DelegatedDispatch(action)) = row.action()
            && action.boundary().phase()
                == ody_domain::canonical_delegation::DelegatedDispatchPhase::PreToolUse
        {
            contract.references.pre_id = Some(row.source().record_id().to_owned());
            contract.references.call_id =
                Some(action.boundary().correlation().tool_use_id().to_owned());
            contract.references.tool = Some(action.boundary().correlation().tool_name().to_owned());
        }
        if let Some(data) = decode(row)?
            && Some(data.first_failure_id()) == contract.first_failure_id.as_deref()
        {
            let field = match data.event() {
                DelegationRecoveryEvent::Reserve { .. } => &mut contract.references.reservation_id,
                DelegationRecoveryEvent::Post { .. } => &mut contract.references.post_id,
                DelegationRecoveryEvent::Stop { .. } => &mut contract.references.stop_id,
                DelegationRecoveryEvent::Completion { .. } => {
                    &mut contract.references.completion_id
                }
                _ => continue,
            };
            *field = Some(row.source().record_id().to_owned());
        }
    }
    if contract.actions.contains(&"reserve-cleanup") {
        let (_, injected) = injection(records, &contract.injection_id)?;
        for judged in records
            .iter()
            .filter(|row| matches!(row.action(), Some(PersistedCycleAction::Judgment(_))))
        {
            if let Some(return_id) = judged.source().related_source_record_ids().first()
                && let Ok(returned) =
                    callbacks::target(records, return_id, judged.source().record_id(), &injected)
            {
                contract.targets.push(CleanupTarget {
                    return_id: return_id.clone(),
                    judgment_id: judged.source().record_id().to_owned(),
                    runtime_agent_id: returned
                        .source()
                        .runtime()
                        .runtime_agent_id()
                        .value()
                        .unwrap()
                        .to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Parses the raw root submission to compose source metadata without normalizing its bytes.
///
/// # Errors
/// Rejects invalid submission schemas, action mismatches and malformed failure hashes.
pub fn submission_metadata(
    raw: &[u8],
    record_id: &str,
    action: &str,
) -> RecoveryResult<(CanonicalSourceKind, Vec<String>)> {
    let input = Submission::decode(raw)?;
    let name = match &input.action {
        Action::ObserveFailure { .. } => "observe-failure",
        Action::ReserveCleanup { .. } => "reserve-cleanup",
        Action::ConfirmCompletion { .. } => "confirm-completion",
        Action::Halt { .. } => "halt",
        Action::Retry { .. } => "retry",
    };
    if action != name {
        return Err(RecoveryError("CLI action differs from raw recovery submission"));
    }
    if let Action::Retry { completion_id, .. } = input.action {
        Ok((
            CanonicalSourceKind::OrchestraJudgment,
            vec![input.injection_id, input.first_failure_id, completion_id],
        ))
    } else {
        let data = input.projection(raw)?;
        Ok((CanonicalSourceKind::RuntimeBoundary, related_ids(record_id, &data)))
    }
}
