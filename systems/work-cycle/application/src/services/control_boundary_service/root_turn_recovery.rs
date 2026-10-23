//! State-neutral root continuity established by the host's public turn lineage.
//! The original hook and selected host fields are evidence, never a user prompt.

use super::*;
use serde_json::Value;

/// Version of the selected host observation and exact received hook payload.
pub const SCHEMA: &str = "ody.root-turn-recovery.v1";

/// Existing stage eligible for automatic continuity; never resumes an explicit interruption.
pub fn stage(state: CycleState) -> Option<CanonicalStage> {
    match state.view() {
        CycleStateView::Active(attempt) | CycleStateView::ReportCloseOperations(attempt) => {
            Some(attempt.stage())
        }
        CycleStateView::Waiting { resume_at, .. } => Some(resume_at),
        _ => None,
    }
}

/// Selects the latest admitted root from an already validated canonical prefix.
pub fn latest_root(records: &[StoredCanonicalSource]) -> Option<&StoredCanonicalSource> {
    records.iter().enumerate().rev().find_map(|(position, record)| {
        (current_formal_root_record_is_exact(records, position)
            || clarification_response_record_is_exact(records, position)
            || (record.source().stage() == CanonicalStage::UserRequest
                && record.source().role() == CanonicalRole::User
                && record.source().kind() == CanonicalSourceKind::UserBoundary))
            .then_some(record)
    })
}

/// Identifies a typed root continuity record without treating it as user input.
pub fn is_record(record: &StoredCanonicalSource) -> bool {
    matches!(record.action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::RootTurnRecovery)
}

pub(crate) fn validate_source(
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    projection: &[u8],
) -> bool {
    let Ok(authority) = RecoveryAuthority::decode(projection) else { return false };
    let Ok(data) = serde_json::from_slice::<Value>(source.payload()) else { return false };
    let Some(raw_hook) = data["hook_input"].as_str() else { return false };
    let Ok(hook) = serde_json::from_str::<Value>(raw_hook) else { return false };
    stage(state) == Some(source.stage())
        && data["schema"] == SCHEMA
        && source.record_id()
            == format!("{}-codex-root-turn-recovery-{}", source.cycle_id(), source.payload_hash())
        && source.role() == CanonicalRole::Orchestra
        && source.kind() == CanonicalSourceKind::RuntimeBoundary
        && is_exact_root_provenance(source.runtime(), &authority)
        && hook["session_id"].as_str() == Some(authority.runtime_session_id())
        && hook["turn_id"].as_str() == source.runtime().runtime_turn_ref().value()
        && matches!(hook["hook_event_name"].as_str(), Some("PreToolUse" | "Stop"))
        && hook["agent_id"].is_null()
        && hook["subagent"].is_null()
        && data["host"]["id"].as_str() == Some(authority.runtime_session_id())
        && data["host"]["sessionId"].as_str() == Some(authority.runtime_session_id())
        && data["host"].get("parentThreadId").is_some_and(Value::is_null)
        && data["host"]["source"].is_string()
}

fn lineage_matches(source: &CanonicalSourceEnvelope, prior: &[StoredCanonicalSource]) -> bool {
    let Some(previous) = latest_root(prior) else { return false };
    let Ok(data) = serde_json::from_slice::<Value>(source.payload()) else { return false };
    let Some(turns) = data["host"]["turns"].as_array() else { return false };
    let Some(previous_turn) = previous.source().runtime().runtime_turn_ref().value() else {
        return false;
    };
    let Some(target) = source.runtime().runtime_turn_ref().value() else { return false };
    if previous.source().runtime().runtime_session_ref() != source.runtime().runtime_session_ref()
        || data["previous_root_record_id"] != previous.source().record_id()
        || target == previous_turn
        || turns.len() < 2
        || prior.iter().any(|r| r.source().runtime().runtime_turn_ref().value() == Some(target))
    {
        return false;
    }
    let mut ids = std::collections::HashSet::new();
    if !turns.iter().all(|turn| {
        turn["id"].as_str().is_some_and(|id| !id.is_empty() && ids.insert(id))
            && turn.get("itemsView").is_none_or(|view| view == "full")
    }) {
        return false;
    }
    let Some(start) = turns.iter().position(|turn| turn["id"] == previous_turn) else {
        return false;
    };
    if start + 1 >= turns.len() {
        return false;
    }
    let Some(chain) = turns[start]["rootTurnId"].as_str().filter(|s| !s.is_empty()) else {
        return false;
    };
    if is_record(previous) {
        let Ok(observed) = serde_json::from_slice::<Value>(previous.source().payload()) else {
            return false;
        };
        let recorded_chain = observed["host"]["turns"]
            .as_array()
            .and_then(|turns| turns.last())
            .and_then(|turn| turn["rootTurnId"].as_str());
        if recorded_chain != Some(chain) {
            return false;
        }
    }
    let Some(last) = turns.last() else { return false };
    if last["id"] != target
        || last["rootTurnId"] != chain
        || last["status"] != "inProgress"
        || data["host"]["status"]["type"] != "active"
    {
        return false;
    }
    // Intervening unobserved recoveries may exist, but no other user request or live
    // predecessor may acquire this existing approval. No wall-clock inference is used.
    turns[start..turns.len() - 1].iter().all(|turn| {
        turn["rootTurnId"] == chain
            && matches!(turn["status"].as_str(), Some("interrupted" | "failed"))
    }) && turns[start + 1..].iter().all(|turn| {
        turn["items"].as_array().is_some_and(|items| {
            items.iter().all(|item| item["type"].as_str().is_some_and(|kind| kind != "userMessage"))
        })
    })
}

pub(crate) fn record_matches_authority(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    authority: &RecoveryAuthority,
) -> bool {
    let Some(PersistedCycleAction::Control(action)) = record.action() else { return false };
    let Some(head) = prior.last() else { return false };
    let Ok(before) = replay_ordered_records(prior) else { return false };
    is_record(record)
        && record.before_state() == record.after_state()
        && record.before_state() == head.after_state()
        && action.projection_payload() == authority.encode()
        && record.source().cycle_id() == head.source().cycle_id()
        && record.source().related_source_record_ids() == [head.source().record_id().to_owned()]
        && validate_source(before, record.source(), action.projection_payload())
        && lineage_matches(record.source(), prior)
}

/// Revalidates the original host lineage and authority against the exact preceding prefix.
pub fn record_is_exact(record: &StoredCanonicalSource, prior: &[StoredCanonicalSource]) -> bool {
    is_record(record)
        && exact_recovery_authority(prior)
            .is_ok_and(|authority| record_matches_authority(record, prior, &authority))
}

impl ControlBoundaryService {
    /// Connects only the exact same root's host-proven interrupted work chain.
    /// State, approval, attempts, worker bindings and returns remain unchanged.
    pub fn append_root_turn_recovery(
        &self,
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
        authority: &RecoveryAuthority,
    ) -> ControlBoundaryResult<CanonicalCommitReceipt> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = mutation_prefix(&records, source.record_id());
        let state = crate::services::canonical_evidence_service::replay_ordered_records(prefix)?;
        if source.cycle_id() != cycle_id
            || exact_recovery_authority(prefix).as_ref().ok() != Some(authority)
            || !validate_source(state, source, &authority.encode())
            || !lineage_matches(source, prefix)
            || prefix.last().is_none_or(|head| {
                source.related_source_record_ids() != [head.source().record_id().to_owned()]
            })
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        if prefix.len() == records.len() {
            validate_complete_control_continuity(prefix)?;
        }
        Ok(self.evidence.append_control_action(
            state,
            prefix.len() as u64,
            source.clone(),
            PersistedControlKind::RootTurnRecovery,
            authority.encode(),
        )?)
    }
}
