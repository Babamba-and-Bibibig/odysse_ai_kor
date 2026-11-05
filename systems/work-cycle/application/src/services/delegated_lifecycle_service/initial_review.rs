//! Issued instruction authority and explicit reviews of unexecuted revisions.

use super::*;
use ody_domain::canonical_delegation::initial_review::{
    InitialDispatchReview, InitialReviewDecision,
};

fn invalid(reason: &'static str) -> DelegatedLifecycleError {
    DelegatedLifecycleError::PersistedLifecycleInvalid(reason)
}

/// Explicit semantic input; runtime identity and instruction references come from canonical state.
#[derive(serde::Deserialize)]
pub struct InitialReviewInput {
    /// `Approve` or `Revise` as chosen by the root.
    pub decision: String,
    /// Review of the instruction's purpose, information, scope and completion criteria.
    pub summary: String,
    /// Supporting evidence and any unresolved prerequisite.
    pub rationale: String,
}

impl InitialReviewInput {
    /// Decodes a review without interpreting its natural-language conclusions.
    /// # Errors
    /// Rejects malformed input, unknown decisions and empty review text.
    pub fn decode(bytes: &[u8]) -> DelegatedLifecycleResult<Self> {
        let value: Self =
            serde_json::from_slice(bytes).map_err(|_| invalid("invalid initial review JSON"))?;
        value.decision()?;
        if [&value.summary, &value.rationale]
            .iter()
            .any(|s| s.trim().is_empty() || s.contains('\0'))
        {
            return Err(invalid("initial review summary and rationale must be nonblank"));
        }
        Ok(value)
    }
    /// Returns the root's explicit decision.
    /// # Errors
    /// Rejects a decision other than `Approve` or `Revise`.
    pub fn decision(&self) -> DelegatedLifecycleResult<InitialReviewDecision> {
        match self.decision.as_str() {
            "Approve" => Ok(InitialReviewDecision::Approve),
            "Revise" => Ok(InitialReviewDecision::Revise),
            _ => Err(invalid("initial review decision must be Approve or Revise")),
        }
    }
}

/// Decodes only the new control; historical controls retain their existing meanings.
/// # Errors
/// Rejects a malformed initial-review projection.
pub fn decode(
    record: &StoredCanonicalSource,
) -> DelegatedLifecycleResult<Option<InitialDispatchReview>> {
    let Some(PersistedCycleAction::Control(action)) = record.action() else { return Ok(None) };
    if action.kind() != PersistedControlKind::InitialDispatchReview {
        return Ok(None);
    }
    Ok(Some(InitialDispatchReview::decode(action.projection_payload())?))
}

/// Validates source structure and its independently decoded submitted review.
/// # Errors
/// Rejects mismatched source, attempt, actor, or submitted values.
pub fn validate_source(
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    data: &InitialDispatchReview,
) -> DelegatedLifecycleResult<()> {
    data.validate()?;
    let input = InitialReviewInput::decode(source.payload())?;
    let attempt = DelegatedAttempt::from_active(state)?;
    if source.kind() != CanonicalSourceKind::OrchestraJudgment
        || source.role() != CanonicalRole::Orchestra
        || source.stage() != attempt.stage()
        || data.attempt_sequence != attempt.sequence()
        || source.payload_hash() != data.source_payload_hash
        || input.summary != data.summary
        || input.rationale != data.rationale
        || input.decision()? != data.decision
        || source.runtime().runtime_agent_id() != &ProvenanceRef::Unavailable
        || source.runtime().parent_logical_agent_id() != &ProvenanceRef::NotApplicable
    {
        return Err(invalid("initial review differs from its source or active attempt"));
    }
    Ok(())
}

fn latest_review<'a>(
    records: &'a [StoredCanonicalSource],
    injection_id: &str,
) -> DelegatedLifecycleResult<Option<(&'a StoredCanonicalSource, InitialDispatchReview)>> {
    for record in records.iter().rev() {
        if let Some(data) = decode(record)?
            && data.injection_id == injection_id
        {
            return Ok(Some((record, data)));
        }
    }
    Ok(None)
}

fn validate_submission(
    source: &CanonicalSourceEnvelope,
    data: &InitialDispatchReview,
    state: CycleState,
    prior: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    validate_source(state, source, data)?;
    let DurableDelegatedLifecycleView::DispatchReserved(reservation) =
        DelegatedLifecycleService::project_snapshot(prior, state)?
    else {
        return Err(invalid("initial review requires unexecuted instruction material"));
    };
    let injection = reservation.injection();
    let owner = latest_delegated_formal_owner(prior)
        .ok_or_else(|| invalid("initial review lacks current root authority"))?;
    let runtime = source.runtime();
    if data.injection_id != reservation.injection_record_id()
        || data.injection_hash != reservation.injection_hash()
        || source.cycle_id() != injection.cycle_id()
        || runtime.runtime_session_ref() != owner.runtime().runtime_session_ref()
        || runtime.runtime_turn_ref() != owner.runtime().runtime_turn_ref()
        || runtime.logical_agent_id().value() != Some(injection.expected_logical_parent_id())
    {
        return Err(invalid("initial review is not for the current instruction and formal root"));
    }
    let same_owner = runtime.runtime_session_ref().value()
        == Some(injection.expected_runtime_session_id())
        && runtime.runtime_turn_ref().value() == Some(injection.expected_runtime_turn_id());
    let mut expected = vec![data.injection_id.clone()];
    if !same_owner {
        expected.push(owner.record_id().to_owned());
    }
    if source.related_source_record_ids() != expected
        || (!same_owner && data.decision == InitialReviewDecision::Approve)
        || latest_review(prior, &data.injection_id)?.is_some_and(|(record, old)| {
            old.decision == InitialReviewDecision::Revise && record.source().runtime() == runtime
        })
    {
        return Err(invalid(
            "initial review requires revised material or exact authority references",
        ));
    }
    Ok(())
}

/// Validates stored initial-review lineage through the same preparation and owner boundary.
/// # Errors
/// Rejects stale, executed, or unrelated preparation reviews.
pub fn validate_record(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    let data = decode(record)?.ok_or_else(|| invalid("expected initial-review control"))?;
    let state = validate_records(prior)?.final_state;
    validate_submission(record.source(), &data, state, prior)
}

impl DelegatedLifecycleService {
    /// Commits an explicit review without changing the Stage or attempt.
    /// # Errors
    /// Rejects stale state/owner, changed replay, or invalid review/preparation lineage.
    pub fn append_initial_review(
        &self,
        state: CycleState,
        expected_order: u64,
        source: CanonicalSourceEnvelope,
        data: InitialDispatchReview,
    ) -> DelegatedLifecycleResult<CanonicalCommitReceipt> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let end = records
            .iter()
            .position(|r| r.source().record_id() == source.record_id())
            .unwrap_or(records.len());
        if end as u64 != expected_order {
            return Err(invalid("stale initial review order"));
        }
        if let Some(stored) = records.get(end)
            && (stored.source() != &source || decode(stored)?.as_ref() != Some(&data))
        {
            return Err(invalid("initial review replay changed its source or projection"));
        }
        validate_submission(&source, &data, state, &records[..end])?;
        Ok(self.evidence.append_control_action(
            state,
            expected_order,
            source,
            PersistedControlKind::InitialDispatchReview,
            data.encode(),
        )?)
    }
}

/// Selects a current approval; it never creates permission from a raw trace row.
/// # Errors
/// Rejects malformed stored review data.
pub fn approved_review<'a>(
    records: &'a [StoredCanonicalSource],
    injection_id: &str,
) -> DelegatedLifecycleResult<Option<&'a CanonicalSourceEnvelope>> {
    let Some((record, data)) = latest_review(records, injection_id)? else { return Ok(None) };
    let stored = find_record(records, injection_id)?;
    let injection = CompleteDelegatedInjection::decode(stored.source().payload())?;
    let source = record.source();
    let current = latest_delegated_formal_owner(records).is_some_and(|owner| {
        owner.runtime().runtime_session_ref() == source.runtime().runtime_session_ref()
            && owner.runtime().runtime_turn_ref() == source.runtime().runtime_turn_ref()
    });
    Ok((current
        && data.decision == InitialReviewDecision::Approve
        && data.injection_hash == stored.source().payload_hash()
        && source.runtime().runtime_session_ref().value()
            == Some(injection.expected_runtime_session_id())
        && source.runtime().runtime_turn_ref().value()
            == Some(injection.expected_runtime_turn_id()))
    .then_some(source))
}

/// Selects the current root's issued instruction, respecting any explicit later review.
/// # Errors
/// Rejects malformed instruction or review evidence; never synthesizes a judgment.
pub fn dispatch_authority<'a>(
    records: &'a [StoredCanonicalSource],
    injection_id: &str,
) -> DelegatedLifecycleResult<Option<&'a CanonicalSourceEnvelope>> {
    if latest_review(records, injection_id)?.is_some() {
        return approved_review(records, injection_id);
    }
    let source = find_record(records, injection_id)?.source();
    let injection = CompleteDelegatedInjection::decode(source.payload())?;
    let current = latest_delegated_formal_owner(records).is_some_and(|owner| {
        owner.runtime().runtime_session_ref() == source.runtime().runtime_session_ref()
            && owner.runtime().runtime_turn_ref() == source.runtime().runtime_turn_ref()
    });
    Ok((current
        && source.kind() == CanonicalSourceKind::InjectionBundle
        && source.role() == CanonicalRole::Orchestra
        && source.runtime().logical_agent_id().value()
            == Some(injection.expected_logical_parent_id())
        && source.runtime().runtime_session_ref().value()
            == Some(injection.expected_runtime_session_id())
        && source.runtime().runtime_turn_ref().value()
            == Some(injection.expected_runtime_turn_id()))
    .then_some(source))
}

/// Current owner's explicit request to replace this unexecuted instruction.
/// # Errors
/// Rejects malformed stored review data.
pub fn revision_review<'a>(
    records: &'a [StoredCanonicalSource],
    injection_id: &str,
) -> DelegatedLifecycleResult<Option<&'a CanonicalSourceEnvelope>> {
    let Some((record, data)) = latest_review(records, injection_id)? else { return Ok(None) };
    Ok((data.decision == InitialReviewDecision::Revise
        && latest_delegated_formal_owner(records).is_some_and(|owner| {
            owner.runtime().runtime_session_ref() == record.source().runtime().runtime_session_ref()
                && owner.runtime().runtime_turn_ref()
                    == record.source().runtime().runtime_turn_ref()
        }))
    .then_some(record.source()))
}

/// Reads only the explicit extra revision references after the existing required authority.
/// # Errors
/// Rejects missing or unknown authority references.
pub fn revision_refs<'a>(
    source: &'a CanonicalSourceEnvelope,
    injection: &CompleteDelegatedInjection,
) -> DelegatedLifecycleResult<Option<(&'a str, &'a str)>> {
    let required = injection.required_source_record_ids();
    let related = source.related_source_record_ids();
    if related.len() < required.len() || !related.iter().zip(&required).all(|(a, b)| a == b) {
        return Err(invalid("instruction authority references differ from the stored input"));
    }
    match &related[required.len()..] {
        [] => Ok(None),
        [previous, review] => Ok(Some((previous, review))),
        _ => Err(invalid("instruction revision must reference one prior preparation and review")),
    }
}

/// Selects the unique material left by explicit revision links, without using a last-row fallback.
/// # Errors
/// Rejects ambiguous, missing or unordered revision links.
pub fn select_injection<'a>(
    records: &[&'a StoredCanonicalSource],
) -> DelegatedLifecycleResult<Option<&'a StoredCanonicalSource>> {
    let injections = records
        .iter()
        .copied()
        .filter(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
        .collect::<Vec<_>>();
    if let [record] = injections.as_slice() {
        // Keep each legacy consumer's existing malformed-material availability handling.
        // A declared revision still needs its predecessor and review in this same lineage.
        let revision = CompleteDelegatedInjection::decode(record.source().payload())
            .ok()
            .is_some_and(|injection| {
                record.source().related_source_record_ids().len()
                    == injection.required_source_record_ids().len() + 2
            });
        if !revision {
            return Ok(Some(record));
        }
    }
    let mut replaced = std::collections::BTreeSet::new();
    for record in &injections {
        let injection = CompleteDelegatedInjection::decode(record.source().payload())?;
        if let Some((previous, review_id)) = revision_refs(record.source(), &injection)? {
            let old = injections
                .iter()
                .find(|r| r.source().record_id() == previous)
                .ok_or_else(|| invalid("revision predecessor missing"))?;
            let review = records
                .iter()
                .find(|r| r.source().record_id() == review_id)
                .ok_or_else(|| invalid("revision review missing"))?;
            let data = decode(review)?
                .ok_or_else(|| invalid("revision reference is not an initial review"))?;
            if data.decision != InitialReviewDecision::Revise
                || data.injection_id != previous
                || data.injection_hash != old.source().payload_hash()
                || old.order() >= review.order()
                || review.order() >= record.order()
                || !replaced.insert(previous)
            {
                return Err(invalid(
                    "instruction revision lineage branches or differs from its review",
                ));
            }
        }
    }
    let mut active = injections.into_iter().filter(|r| !replaced.contains(r.source().record_id()));
    let selected = active.next();
    if active.next().is_some() {
        return Err(invalid("attempt has multiple active instruction preparations"));
    }
    Ok(selected)
}

pub(super) fn replaced_injection_ids(
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<Vec<String>> {
    records
        .iter()
        .filter(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
        .map(|r| {
            let injection = CompleteDelegatedInjection::decode(r.source().payload())?;
            Ok(revision_refs(r.source(), &injection)?.map(|(previous, _)| previous.to_owned()))
        })
        .collect::<DelegatedLifecycleResult<Vec<_>>>()
        .map(|ids| ids.into_iter().flatten().collect())
}

pub(super) fn validate_revision(
    source: &CanonicalSourceEnvelope,
    injection: &CompleteDelegatedInjection,
    prior: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<Option<String>> {
    let candidates = prior
        .iter()
        .filter(|r| {
            r.source().kind() == CanonicalSourceKind::InjectionBundle
                && r.before_state() == injection.state_fingerprint()
        })
        .collect::<Vec<_>>();
    let selected = select_injection(
        &prior
            .iter()
            .filter(|r| r.before_state() == injection.state_fingerprint())
            .collect::<Vec<_>>(),
    )?;
    match (selected, revision_refs(source, injection)?) {
        (None, None) => Ok(None),
        (Some(previous), Some((previous_id, review_id))) => {
            let previous_injection =
                CompleteDelegatedInjection::decode(previous.source().payload())?;
            let Some((review, data)) = latest_review(prior, previous_id)? else {
                return Err(invalid("revision review missing"));
            };
            if previous.source().record_id() != previous_id || review.source().record_id() != review_id
                || data.decision != InitialReviewDecision::Revise
                || data.injection_hash != previous.source().payload_hash()
                || previous_injection.required_source_record_ids() != injection.required_source_record_ids()
                || review.source().runtime().runtime_session_ref() != source.runtime().runtime_session_ref()
                || review.source().runtime().runtime_turn_ref() != source.runtime().runtime_turn_ref()
                || prior.iter().any(|r| matches!(r.action(), Some(PersistedCycleAction::DelegatedDispatch(a)) if a.boundary().phase() == DelegatedDispatchPhase::PreToolUse)
                    && candidates.iter().any(|i| r.source().related_source_record_ids().first() == Some(&i.source().record_id().to_owned())))
            { return Err(invalid("revision is not the reviewed unexecuted preparation")); }
            Ok(Some(previous_id.to_owned()))
        }
        _ => Err(invalid("new instruction needs the current preparation's explicit Revise review")),
    }
}

/// Validates the issued instruction or explicit review consumed by a Pre.
/// # Errors
/// Rejects stale or revised instructions and changed source/owner identity.
pub fn validate_pre_authority(
    source: &CanonicalSourceEnvelope,
    prior: &[StoredCanonicalSource],
    allow_legacy: bool,
) -> DelegatedLifecycleResult<()> {
    let refs = source.related_source_record_ids();
    if allow_legacy && refs.len() == 1 {
        return Ok(());
    }
    let injection_id = refs.first().ok_or_else(|| invalid("dispatch lacks its instruction"))?;
    let authority = dispatch_authority(prior, injection_id)?
        .ok_or_else(|| invalid("dispatch lacks current issued instruction authority"))?;
    let mut expected = vec![injection_id.clone()];
    if authority.record_id() != injection_id {
        expected.push(authority.record_id().to_owned());
    }
    if refs != expected || source.runtime() != authority.runtime() {
        return Err(invalid("dispatch does not consume the exact instruction authority and owner"));
    }
    Ok(())
}
