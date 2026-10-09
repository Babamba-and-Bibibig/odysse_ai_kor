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
            serde_json::from_slice(bytes).map_err(|_| invalid("최초 검토 JSON이 올바르지 않습니다"))?;
        value.decision()?;
        if [&value.summary, &value.rationale]
            .iter()
            .any(|s| s.trim().is_empty() || s.contains('\0'))
        {
            return Err(invalid("최초 검토 요약과 근거는 비어 있을 수 없습니다"));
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
            _ => Err(invalid("최초 검토 결정은 Approve 또는 Revise여야 합니다")),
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
        return Err(invalid("최초 검토가 원문 또는 활성 시도와 다릅니다"));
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
        return Err(invalid("최초 검토에는 실행되지 않은 지시 자료가 필요합니다"));
    };
    let injection = reservation.injection();
    let owner = latest_delegated_formal_owner(prior)
        .ok_or_else(|| invalid("최초 검토에 현재 루트 권한이 없습니다"))?;
    let runtime = source.runtime();
    if data.injection_id != reservation.injection_record_id()
        || data.injection_hash != reservation.injection_hash()
        || source.cycle_id() != injection.cycle_id()
        || runtime.runtime_session_ref() != owner.runtime().runtime_session_ref()
        || runtime.runtime_turn_ref() != owner.runtime().runtime_turn_ref()
        || runtime.logical_agent_id().value() != Some(injection.expected_logical_parent_id())
    {
        return Err(invalid("최초 검토가 현재 지시와 정식 루트의 검토가 아닙니다"));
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
            "최초 검토에는 수정된 자료 또는 정확한 권한 참조가 필요합니다",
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
    let data = decode(record)?.ok_or_else(|| invalid("최초 검토 제어가 필요합니다"))?;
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
            return Err(invalid("최초 검토 순번이 오래됐습니다"));
        }
        if let Some(stored) = records.get(end)
            && (stored.source() != &source || decode(stored)?.as_ref() != Some(&data))
        {
            return Err(invalid("최초 검토 재생이 원문 또는 조회 상태를 변경했습니다"));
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
        return Err(invalid("지시 권한 참조가 저장된 입력과 다릅니다"));
    }
    match &related[required.len()..] {
        [] => Ok(None),
        [previous, review] => Ok(Some((previous, review))),
        _ => Err(invalid("지시 개정은 이전 준비와 검토 하나를 참조해야 합니다")),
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
                .ok_or_else(|| invalid("개정 이전 기록이 없습니다"))?;
            let review = records
                .iter()
                .find(|r| r.source().record_id() == review_id)
                .ok_or_else(|| invalid("개정 검토가 없습니다"))?;
            let data = decode(review)?
                .ok_or_else(|| invalid("개정 참조가 최초 검토가 아닙니다"))?;
            if data.decision != InitialReviewDecision::Revise
                || data.injection_id != previous
                || data.injection_hash != old.source().payload_hash()
                || old.order() >= review.order()
                || review.order() >= record.order()
                || !replaced.insert(previous)
            {
                return Err(invalid(
                    "지시 개정 계보가 분기하거나 검토와 다릅니다",
                ));
            }
        }
    }
    let mut active = injections.into_iter().filter(|r| !replaced.contains(r.source().record_id()));
    let selected = active.next();
    if active.next().is_some() {
        return Err(invalid("시도에 활성 지시 준비가 여러 개 있습니다"));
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
                return Err(invalid("개정 검토가 없습니다"));
            };
            if previous.source().record_id() != previous_id || review.source().record_id() != review_id
                || data.decision != InitialReviewDecision::Revise
                || data.injection_hash != previous.source().payload_hash()
                || previous_injection.required_source_record_ids() != injection.required_source_record_ids()
                || review.source().runtime().runtime_session_ref() != source.runtime().runtime_session_ref()
                || review.source().runtime().runtime_turn_ref() != source.runtime().runtime_turn_ref()
                || prior.iter().any(|r| matches!(r.action(), Some(PersistedCycleAction::DelegatedDispatch(a)) if a.boundary().phase() == DelegatedDispatchPhase::PreToolUse)
                    && candidates.iter().any(|i| r.source().related_source_record_ids().first() == Some(&i.source().record_id().to_owned())))
            { return Err(invalid("개정이 검토된 미실행 준비가 아닙니다")); }
            Ok(Some(previous_id.to_owned()))
        }
        _ => Err(invalid("새 지시에는 현재 준비의 명시적인 Revise 검토가 필요합니다")),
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
    let injection_id = refs.first().ok_or_else(|| invalid("전달에 지시가 없습니다"))?;
    let authority = dispatch_authority(prior, injection_id)?
        .ok_or_else(|| invalid("전달에 현재 발급된 지시 권한이 없습니다"))?;
    let mut expected = vec![injection_id.clone()];
    if authority.record_id() != injection_id {
        expected.push(authority.record_id().to_owned());
    }
    if refs != expected || source.runtime() != authority.runtime() {
        return Err(invalid("전달이 정확한 지시 권한과 소유자를 사용하지 않습니다"));
    }
    Ok(())
}
