//! Validated same-assignment result chain on the existing canonical store and CAS gate.

use super::*;
use ody_domain::canonical_delegation::followup::{
    DelegatedFollowupEvent as Event, DelegatedFollowupEvidenceV1 as Evidence,
};

/// One reviewed result or interruption awaiting its single followup call or final return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDelegatedFollowup {
    previous: Option<ResultReceivedUnjudged>,
    bound: RuntimeBoundDispatch,
    predecessor_id: String,
    predecessor_turn: String,
    interruption_id: Option<String>,
    interrupted_pre_id: Option<String>,
    review: CanonicalSourceEnvelope,
    instruction: String,
    pre: Option<(CanonicalSourceEnvelope, String)>,
    post: Option<(CanonicalSourceEnvelope, bool)>,
    returned: Option<ResultReceivedUnjudged>,
    superseded_by: Option<String>,
}

impl PendingDelegatedFollowup {
    /// The exact result reviewed before this followup.
    #[must_use]
    pub const fn previous(&self) -> Option<&ResultReceivedUnjudged> {
        self.previous.as_ref()
    }
    /// Original immutable worker binding.
    pub const fn bound(&self) -> &RuntimeBoundDispatch {
        &self.bound
    }
    /// Actual final return or interruption observation reviewed by the root.
    pub fn predecessor_record_id(&self) -> &str {
        &self.predecessor_id
    }
    /// Turn whose result or interruption led to this continuation.
    pub fn predecessor_turn_id(&self) -> &str {
        &self.predecessor_turn
    }
    /// An interruption observation requires a fresh host check before dispatch.
    pub fn interruption_id(&self) -> Option<&str> {
        self.interruption_id.as_deref()
    }
    /// Actual earlier followup whose turn was interrupted, absent for the initial dispatch.
    pub fn interrupted_pre_id(&self) -> Option<&str> {
        self.interrupted_pre_id.as_deref()
    }
    /// The root's explicit review and single-use reservation.
    #[must_use]
    pub const fn review(&self) -> &CanonicalSourceEnvelope {
        &self.review
    }
    /// The instruction submitted by the root, distinct from provider ciphertext.
    #[must_use]
    pub fn instruction(&self) -> &str {
        &self.instruction
    }
    /// The actual selected Pre, absent until the reservation is consumed.
    #[must_use]
    pub fn pre(&self) -> Option<&CanonicalSourceEnvelope> {
        self.pre.as_ref().map(|p| &p.0)
    }
    /// The actual provider call identity for this execution.
    #[must_use]
    pub fn call_id(&self) -> Option<&str> {
        self.pre.as_ref().map(|p| p.1.as_str())
    }
    /// Whether the corresponding Post has been received.
    #[must_use]
    pub const fn received_post(&self) -> bool {
        self.post.is_some()
    }
    /// The actual receipt, including an unsuccessful transmission.
    #[must_use]
    pub fn post(&self) -> Option<&CanonicalSourceEnvelope> {
        self.post.as_ref().map(|p| &p.0)
    }
    /// A failed transmission consumes its reservation and requires explicit recovery.
    #[must_use]
    pub fn post_failed(&self) -> bool {
        self.post.as_ref().is_some_and(|p| p.1)
    }
    /// Final answer already received before a possibly delayed Post.
    #[must_use]
    pub const fn returned(&self) -> Option<&ResultReceivedUnjudged> {
        self.returned.as_ref()
    }
    /// A new owner must explicitly review again before using an unused reservation.
    #[must_use]
    pub fn owner_is_current(&self, records: &[StoredCanonicalSource]) -> bool {
        latest_delegated_formal_owner(records).is_none_or(|owner| {
            owner.runtime().runtime_session_ref() == self.review.runtime().runtime_session_ref()
                && owner.runtime().runtime_turn_ref() == self.review.runtime().runtime_turn_ref()
        })
    }
    pub(super) fn complete(&self) -> bool {
        self.returned.is_some() || self.superseded_by.is_some()
    }
}

fn invalid(reason: &'static str) -> DelegatedLifecycleError {
    DelegatedLifecycleError::PersistedLifecycleInvalid(reason)
}

/// Decodes only the new control tag; legacy cleanup retains its original interpretation.
///
/// # Errors
/// Rejects malformed followup projections.
pub fn decode(record: &StoredCanonicalSource) -> DelegatedLifecycleResult<Option<Evidence>> {
    let Some(PersistedCycleAction::Control(action)) = record.action() else { return Ok(None) };
    if action.kind() != PersistedControlKind::DelegatedFollowup {
        return Ok(None);
    }
    Ok(Some(Evidence::decode(action.projection_payload())?))
}

/// Checks the source/projection boundary before any durable mutation.
///
/// # Errors
/// Rejects a changed source hash, wrong actor/source kind or inactive delegated stage.
pub fn validate_source(
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    data: &Evidence,
) -> DelegatedLifecycleResult<()> {
    data.validate()?;
    if matches!(data.event, Event::Post { .. }) {
        if source.kind() != CanonicalSourceKind::RuntimeBoundary
            || source.role() != CanonicalRole::Orchestra
            || source.payload_hash() != data.source_payload_hash
        {
            return Err(invalid("followup Post differs from its exact source"));
        }
        return Ok(());
    }
    let attempt = DelegatedAttempt::from_active(state)?;
    let expected_kind = match data.event {
        Event::Review { .. } => CanonicalSourceKind::OrchestraJudgment,
        _ => CanonicalSourceKind::RuntimeBoundary,
    };
    let expected_role = if matches!(data.event, Event::Returned { .. }) {
        attempt.expected_role()
    } else {
        CanonicalRole::Orchestra
    };
    if source.stage() != attempt.stage()
        || source.kind() != expected_kind
        || source.role() != expected_role
        || source.payload_hash() != data.source_payload_hash
    {
        return Err(invalid(
            "followup source differs from its exact actor, stage or raw projection",
        ));
    }
    Ok(())
}

/// Strict explicit review input used by the existing protected-command boundary.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FollowupReviewInput {
    /// What the exact final return establishes.
    pub summary: String,
    /// Why the same assignment requires another execution.
    pub rationale: String,
    /// Instruction for that same assignment and role.
    pub instruction: String,
}

impl FollowupReviewInput {
    /// Parses the exact root submission, without inventing review text.
    ///
    /// # Errors
    /// Rejects malformed JSON or blank review/instruction values.
    pub fn decode(bytes: &[u8]) -> DelegatedLifecycleResult<Self> {
        let value: Self =
            serde_json::from_slice(bytes).map_err(|_| invalid("invalid followup review JSON"))?;
        if [&value.summary, &value.rationale, &value.instruction]
            .iter()
            .any(|s| s.trim().is_empty() || s.contains('\0'))
        {
            return Err(invalid("followup review, rationale and instruction must be nonblank"));
        }
        Ok(value)
    }
}

impl DelegatedLifecycleService {
    /// Appends one validated review or actual followup boundary with normal canonical CAS.
    ///
    /// # Errors
    /// Rejects stale owners/heads, reused reservations and unrelated returns.
    pub fn append_followup(
        &self,
        state: CycleState,
        expected_order: u64,
        source: CanonicalSourceEnvelope,
        data: Evidence,
    ) -> DelegatedLifecycleResult<CanonicalCommitReceipt> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let end = records
            .iter()
            .position(|r| r.source().record_id() == source.record_id())
            .unwrap_or(records.len());
        if end as u64 != expected_order {
            return Err(invalid("stale followup snapshot order"));
        }
        if let Some(stored) = records.get(end)
            && (stored.source() != &source || decode(stored)?.as_ref() != Some(&data))
        {
            return Err(invalid("followup replay changed the stored source or projection"));
        }
        let prior = &records[..end];
        let mut validated = validate_records(prior)?;
        if validated.final_state != state {
            return Err(DelegatedLifecycleError::PersistedStateMismatch);
        }
        let validated = std::rc::Rc::make_mut(&mut validated);
        collect_source(
            &source,
            &data,
            state,
            prior,
            std::rc::Rc::make_mut(&mut validated.results),
            std::rc::Rc::make_mut(&mut validated.followups),
        )?;
        Ok(self.evidence.append_control_action(
            state,
            expected_order,
            source,
            PersistedControlKind::DelegatedFollowup,
            data.encode(),
        )?)
    }
}

/// Revalidates a stored followup using the same chain as runtime projection.
///
/// # Errors
/// Rejects invalid original delegation, review, claim or result lineage.
pub fn validate_record(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    let data = decode(record)?.ok_or_else(|| invalid("expected followup control"))?;
    let mut validated = validate_records(prior)?;
    let validated = std::rc::Rc::make_mut(&mut validated);
    collect_source(
        record.source(),
        &data,
        validated.final_state,
        prior,
        std::rc::Rc::make_mut(&mut validated.results),
        std::rc::Rc::make_mut(&mut validated.followups),
    )
}

pub(super) fn collect(
    record: &StoredCanonicalSource,
    state: CycleState,
    prior: &[StoredCanonicalSource],
    results: &mut std::rc::Rc<Vec<ResultReceivedUnjudged>>,
    chains: &mut std::rc::Rc<Vec<PendingDelegatedFollowup>>,
) -> DelegatedLifecycleResult<()> {
    if let Some(data) =
        super::super::runtime_recovery_service::decode(record).map_err(|e| invalid(e.0))?
        && let ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent::RootReview(review) =
            data.event
        && let Some((bound, observation_id, observation)) =
            super::super::runtime_recovery_service::interruption::continuation(
                prior, state, &review,
            )
            .map_err(|e| invalid(e.0))?
    {
        let chains = std::rc::Rc::make_mut(chains);
        for chain in chains.iter_mut().filter(|chain| {
            !chain.complete() && chain.bound().binding_record_id() == bound.binding_record_id()
        }) {
            chain.superseded_by = Some(record.source().record_id().to_owned());
        }
        chains.push(PendingDelegatedFollowup {
            previous: results
                .iter()
                .find(|result| result.bound().binding_record_id() == bound.binding_record_id())
                .cloned(),
            bound,
            predecessor_id: observation_id.clone(),
            predecessor_turn: observation.child_turn_id,
            interruption_id: Some(observation_id),
            interrupted_pre_id: observation.followup_pre_id,
            review: record.source().clone(),
            instruction: review.remaining_work,
            pre: None,
            post: None,
            returned: None,
            superseded_by: None,
        });
    }
    if let Some(data) = decode(record)? {
        collect_source(record.source(), &data, state, prior,
            std::rc::Rc::make_mut(results), std::rc::Rc::make_mut(chains))?;
    }
    // An actual late final cancels only the unused continuation of that exact turn.
    if is_return(record) {
        for chain in std::rc::Rc::make_mut(chains).iter_mut().filter(|chain| {
            chain.interruption_id.is_some() && chain.pre.is_none() && !chain.complete()
        }) {
            if results.iter().any(|result| {
                result.bound().binding_record_id() == chain.bound().binding_record_id()
                    && result.child_runtime_turn_id() == chain.predecessor_turn_id()
            }) {
                chain.superseded_by = Some(record.source().record_id().to_owned());
            }
        }
    }
    Ok(())
}

pub(super) fn accepts_interrupted_return(
    execution: &PendingDelegatedFollowup,
    chains: &[PendingDelegatedFollowup],
    turn: &str,
) -> bool {
    execution.pre().is_some_and(|pre| {
        chains.iter().any(|next| {
            !next.complete()
                && next.pre().is_none()
                && next.interrupted_pre_id() == Some(pre.record_id())
                && next.predecessor_turn_id() == turn
                && next.bound().binding_record_id() == execution.bound().binding_record_id()
        })
    })
}

fn collect_source(
    source: &CanonicalSourceEnvelope,
    data: &Evidence,
    state: CycleState,
    prior: &[StoredCanonicalSource],
    results: &mut Vec<ResultReceivedUnjudged>,
    chains: &mut Vec<PendingDelegatedFollowup>,
) -> DelegatedLifecycleResult<()> {
    validate_source(state, source, data)?;
    let index = results
        .iter()
        .position(|r| r.bound().reservation().injection_record_id() == data.injection_id);
    let bound = if matches!(data.event, Event::Review { .. }) {
        results
            .get(index.ok_or_else(|| invalid("followup review has no final return"))?)
            .unwrap()
            .bound()
            .clone()
    } else {
        chains
            .iter()
            .rev()
            .find(|c| {
                c.bound().reservation().injection_record_id() == data.injection_id
                    && c.predecessor_record_id() == data.predecessor_record_id
            })
            .ok_or_else(|| invalid("followup boundary has no reviewed reservation"))?
            .bound()
            .clone()
    };
    let injection = bound.reservation().injection();
    if source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || data.attempt_sequence != injection.attempt().sequence()
        || (!matches!(data.event, Event::Post { .. }) && !injection.attempt().matches_state(state))
    {
        return Err(invalid("followup cannot introduce another Stage, attempt or assignment"));
    }
    if let Event::Review { summary, rationale, instruction } = &data.event {
        let current = &results[index.expect("review requires a final")];
        if current.return_record_id() != data.predecessor_record_id {
            return Err(invalid("followup review must consume the latest result"));
        }
        let outstanding = chains.iter().position(|c| {
            c.bound().reservation().injection_record_id() == data.injection_id && !c.complete()
        });
        if outstanding.is_some_and(|i| chains[i].pre.is_some() || chains[i].owner_is_current(prior))
        {
            return Err(invalid(
                "followup review cannot replace a current or consumed reservation",
            ));
        }
        validate_judgment_source(source, current, false, prior)?;
        let input = FollowupReviewInput::decode(source.payload())?;
        if input.summary != *summary
            || input.rationale != *rationale
            || input.instruction != *instruction
        {
            return Err(invalid("followup projection differs from the explicit review submission"));
        }
        if let Some(i) = outstanding {
            chains[i].superseded_by = Some(source.record_id().to_owned());
        }
        chains.push(PendingDelegatedFollowup {
            previous: Some(current.clone()),
            bound: current.bound().clone(),
            predecessor_id: current.return_record_id().to_owned(),
            predecessor_turn: current.child_runtime_turn_id().to_owned(),
            interruption_id: None,
            interrupted_pre_id: None,
            review: source.clone(),
            instruction: instruction.clone(),
            pre: None,
            post: None,
            returned: None,
            superseded_by: None,
        });
        return Ok(());
    }
    let late_interrupted_return = matches!(data.event, Event::Returned { .. })
        && chains.iter().any(|execution| {
            execution.predecessor_record_id() == data.predecessor_record_id
                && accepts_interrupted_return(
                    execution,
                    chains,
                    source.runtime().runtime_turn_ref().value().unwrap_or(""),
                )
        });
    let chain = chains
        .iter_mut()
        .rev()
        .find(|c| {
            c.bound().reservation().injection_record_id() == data.injection_id
                && c.predecessor_record_id() == data.predecessor_record_id
        })
        .ok_or_else(|| invalid("followup boundary has no reviewed reservation"))?;
    if !late_interrupted_return
        && ((chain.superseded_by.is_some() && !matches!(data.event, Event::Post { .. }))
            || (chain.complete() && !matches!(data.event, Event::Post { .. })))
    {
        return Err(invalid("followup boundary reuses a completed or unrelated reservation"));
    }
    match &data.event {
        Event::Review { .. } => unreachable!(),
        Event::Pre { review_id, call_id, target } => {
            if chain.pre.is_some()
                || review_id != chain.review.record_id()
                || source.related_source_record_ids() != [review_id.clone()]
                || source.runtime() != chain.review.runtime()
                || !chain.bound().matches_runtime_agent_id(target)
                || prior.iter().any(|r| {
                    r.source().runtime() == source.runtime()
                        && decode(r).ok().flatten().is_some_and(|data| {
                            matches!(data.event,
                        Event::Pre { call_id: prior_call, .. } if prior_call == *call_id)
                        })
                })
                || latest_delegated_formal_owner(prior).is_some_and(|owner| {
                    owner.runtime().runtime_session_ref() != source.runtime().runtime_session_ref()
                        || owner.runtime().runtime_turn_ref() != source.runtime().runtime_turn_ref()
                })
            {
                return Err(invalid(
                    "followup Pre has a consumed reservation, wrong target or stale owner",
                ));
            }
            chain.pre = Some((source.clone(), call_id.clone()));
        }
        Event::Post { pre_id, call_id, failed } => {
            let Some((pre, expected_call)) = &chain.pre else {
                return Err(invalid("followup Post lacks its Pre"));
            };
            if chain.post.is_some()
                || pre.record_id() != pre_id
                || expected_call != call_id
                || source.related_source_record_ids() != [pre_id.clone()]
                || source.runtime() != pre.runtime()
            {
                return Err(invalid("followup Post does not match its exact call"));
            }
            chain.post = Some((source.clone(), *failed));
        }
        Event::Returned { pre_id } => {
            let Some((pre, _)) = &chain.pre else {
                return Err(invalid("followup return lacks its actual Pre"));
            };
            let runtime = source.runtime();
            let turn = runtime
                .runtime_turn_ref()
                .value()
                .ok_or_else(|| invalid("followup return lacks a child turn"))?;
            if chain.returned.is_some()
                || turn == chain.predecessor_turn_id()
                || pre.record_id() != pre_id
                || source.related_source_record_ids() != [data.injection_id.clone(), pre_id.clone()]
                || runtime.logical_agent_id().value() != Some(injection.logical_agent_id())
                || runtime.parent_logical_agent_id().value()
                    != Some(injection.expected_logical_parent_id())
                || prior.iter().any(|r| {
                    bound.matches_runtime_agent_id(
                        r.source().runtime().runtime_agent_id().value().unwrap_or(""),
                    ) && r.source().runtime().runtime_turn_ref().value() == Some(turn)
                        && (r.source().kind() == CanonicalSourceKind::AgentReturn
                            || decode(r)
                                .ok()
                                .flatten()
                                .is_some_and(|d| matches!(d.event, Event::Returned { .. })))
                })
            {
                return Err(invalid(
                    "followup return has a reused turn or wrong assignment/worker lineage",
                ));
            }
            let received = bound.receive_followup(
                source.record_id(),
                runtime.runtime_session_ref().value().unwrap_or(""),
                turn,
                runtime.runtime_agent_id().value().unwrap_or(""),
                source.payload().to_vec(),
            )?;
            if source.stage() == CanonicalStage::Verification
                && prior.iter().any(|r| {
                    is_return(r)
                        && r.source().related_source_record_ids().first()
                            == Some(&data.injection_id)
                        && would_replace_actual_failure_with_records(injection, r.source().payload(),
                            received.exact_payload(), prior)
                })
            {
                return Err(DelegatedLifecycleError::FollowupWouldReplaceActualFailure);
            }
            chain.returned = Some(received);
        }
    }
    if matches!(data.event, Event::Returned { .. }) {
        let received = chain.returned.as_ref().expect("received return").clone();
        if let Some(index) = index {
            results[index] = received;
        } else {
            results.push(received);
        }
    }
    Ok(())
}

/// Resolve both immutable storage forms before applying the unchanged failure rule.
pub(crate) fn would_replace_actual_failure_with_records(
    injection:&CompleteDelegatedInjection, previous:&[u8], incoming:&[u8],
    records:&[StoredCanonicalSource],
) -> bool {
    use crate::services::selective_verification::managed::stored_result;
    let Ok(previous)=stored_result::resolve(injection,previous,records) else {return true};
    let Ok(incoming)=stored_result::resolve(injection,incoming,records) else {return true};
    would_replace_actual_failure(injection,&previous,&incoming)
}

/// The same rejection is consumed by ingestion and completed-return recovery. Legacy
/// contracts retain their original aggregate rule; selective work also freezes failed items
/// and remaining UNRUN rows after the first failure. Evidence-only corrections remain valid.
pub(crate) fn would_replace_actual_failure(
    injection: &CompleteDelegatedInjection,
    previous: &[u8],
    incoming: &[u8],
) -> bool {
    let Ok(before) = injection.decode_stage8_check_matrix_return(previous) else { return false };
    if before.outcome() != Stage8CheckMatrixOutcome::Fail { return false; }
    let Ok(after) = injection.decode_stage8_check_matrix_return(incoming) else { return false };
    if after.outcome().requirements_satisfied() { return true; }
    if !injection.declares_selective_verification_contract() { return false; }
    use ody_domain::canonical_delegation::Stage8CheckState;
    before.rows().iter().any(|old| {
        matches!(old.state(), Stage8CheckState::Fail | Stage8CheckState::Unrun)
            && !after.rows().iter().any(|new| new.check_id() == old.check_id()
                && new.state() == old.state())
    })
}

/// Whether this control is an explicit review of the selected predecessor result.
#[must_use]
pub fn reviews_result(record: &StoredCanonicalSource, result_id: &str) -> bool {
    decode(record).ok().flatten().is_some_and(|d| {
        d.predecessor_record_id == result_id && matches!(d.event, Event::Review { .. })
    })
}

/// Finds the one actual call including when its Post arrives after its final return.
///
/// # Errors
/// Rejects malformed history or ambiguous call ownership.
pub fn for_call(
    records: &[StoredCanonicalSource],
    session: &str,
    turn: &str,
    call: &str,
) -> DelegatedLifecycleResult<Option<PendingDelegatedFollowup>> {
    let validated = validate_records(records)?;
    let mut matches = validated.followups.iter().filter(|p| {
        p.call_id() == Some(call)
            && p.pre().is_some_and(|pre| {
                pre.runtime().runtime_session_ref().value() == Some(session)
                    && pre.runtime().runtime_turn_ref().value() == Some(turn)
            })
    });
    let result = matches.next();
    if matches.next().is_some() {
        return Err(invalid("followup call has ambiguous ownership"));
    }
    Ok(result.cloned())
}

/// Recognizes actual delegated final-return sources, including the new control format.
#[must_use]
pub fn is_return(record: &StoredCanonicalSource) -> bool {
    record.source().kind() == CanonicalSourceKind::AgentReturn
        || decode(record).ok().flatten().is_some_and(|d| matches!(d.event, Event::Returned { .. }))
}

/// Selects the final return through explicit successor links within one assignment's cutoff.
/// Callers retain the complete validated lineage; row order alone never selects a result.
///
/// # Errors
/// Rejects ambiguous independent returns or malformed followup projections.
pub fn select_result<'a>(
    records: &[&'a StoredCanonicalSource],
) -> DelegatedLifecycleResult<Option<&'a StoredCanonicalSource>> {
    let mut superseded = std::collections::BTreeSet::new();
    for record in records {
        if let Some(data) = decode(record)?
            && matches!(data.event, Event::Returned { .. })
        {
            superseded.insert(data.predecessor_record_id);
        }
    }
    // Interrupted continuations retain the whole predecessor chain, including a late
    // final from the interrupted turn and the result preceding an interrupted followup.
    let mut unresolved = superseded.iter().cloned().collect::<Vec<_>>();
    while let Some(id) = unresolved.pop() {
        let Some(record) = records.iter().find(|r| r.source().record_id() == id) else { continue };
        let Some(data) =
            super::super::runtime_recovery_service::decode(record).map_err(|e| invalid(e.0))?
        else {
            continue;
        };
        let ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent::InterruptedTurn(
            observation,
        ) = data.event
        else {
            continue;
        };
        for previous in records.iter().filter(|r| {
            is_return(r)
                && r.source().related_source_record_ids().first() == Some(&observation.injection_id)
                && r.source().runtime().runtime_turn_ref().value()
                    == Some(observation.child_turn_id.as_str())
        }) {
            superseded.insert(previous.source().record_id().to_owned());
        }
        if let Some(pre) = observation
            .followup_pre_id
            .as_ref()
            .and_then(|id| records.iter().find(|r| r.source().record_id() == id))
            && let Some(data) = decode(pre)?
            && superseded.insert(data.predecessor_record_id.clone())
        {
            unresolved.push(data.predecessor_record_id);
        }
    }
    let mut current = records
        .iter()
        .copied()
        .filter(|r| is_return(r) && !superseded.contains(r.source().record_id()));
    let selected = current.next();
    if current.next().is_some() {
        return Err(invalid("assignment has ambiguous final returns"));
    }
    Ok(selected)
}

/// Validated followup executions at the supplied canonical cutoff, including intermediate ones.
///
/// # Errors
/// Rejects malformed original assignment or subsequent execution lineage.
pub fn observed(
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<Vec<PendingDelegatedFollowup>> {
    if !records.iter().any(|r| {
        matches!(r.action(), Some(PersistedCycleAction::Control(action))
        if matches!(action.kind(), PersistedControlKind::DelegatedFollowup | PersistedControlKind::RuntimeRecovery))
    }) {
        return Ok(Vec::new());
    }
    Ok(validate_records(records)?.followups.as_ref().clone())
}

/// Read-only acceptance result after exact lineage and return-contract validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum CompletedFollowupDisposition {
    /// The original response can be received for review; its content is not yet approved.
    ReceivableUnjudged,
    /// The valid response would overwrite an actual failure in the same attempt.
    WouldReplaceActualFailure,
}

/// A verified completed response; inspecting this value never accepts the result.
pub struct CompletedFollowupReturn<'a> {
    /// Immutable original completion proof, used by recovery and report references.
    pub proof: &'a StoredCanonicalSource,
    /// Exact public response retained independently from its acceptance outcome.
    pub final_payload: Vec<u8>,
    /// Exact acceptance outcome shared by ingestion, recovery and report consumers.
    pub disposition: CompletedFollowupDisposition,
}

/// Checks a proof at its original prefix through the actual followup acceptance path.
/// # Errors
/// Rejects corrupt canonical lineage; unrelated or otherwise invalid returns grant no retry.
pub fn completed_return<'a>(
    records: &'a [StoredCanonicalSource],
    proof_id: &str,
) -> DelegatedLifecycleResult<Option<CompletedFollowupReturn<'a>>> {
    use ody_domain::canonical_recovery::runtime::{CompletedReturnSource, RuntimeRecoveryEvent};
    let Some(position) = records.iter().position(|r| r.source().record_id() == proof_id) else {
        return Ok(None);
    };
    let proof = &records[position];
    let Some(data) =
        super::super::runtime_recovery_service::decode(proof).map_err(|e| invalid(e.0))?
    else {
        return Ok(None);
    };
    let RuntimeRecoveryEvent::ReturnProof(facts) = data.event else { return Ok(None) };
    let Some(followup_pre_id) = facts.followup_pre_id.as_deref() else { return Ok(None) };
    let prefix = &records[..=position];
    let mut validated = validate_records(prefix)?;
    let Some(pending) = validated
        .followups
        .iter()
        .find(|pending| {
            !pending.complete()
                && pending.pre().map(CanonicalSourceEnvelope::record_id) == Some(followup_pre_id)
                && pending.bound().reservation().injection_record_id() == facts.injection_id
        })
        .cloned()
    else {
        return Ok(None);
    };
    let body = CompletedReturnSource::decode(proof.source().payload())
        .map_err(|_| invalid("invalid completed followup source"))?;
    let (source, evidence) = super::return_ingestion::followup_return_source(
        proof.source(),
        &pending,
        body.final_payload.clone(),
        format!("{}-runtime-return-{}", proof.source().cycle_id(), facts.semantic_hash()),
    )?;
    let validated = std::rc::Rc::make_mut(&mut validated);
    let disposition = match collect_source(
        &source,
        &evidence,
        validated.final_state,
        prefix,
        std::rc::Rc::make_mut(&mut validated.results),
        std::rc::Rc::make_mut(&mut validated.followups),
    ) {
        Ok(()) => CompletedFollowupDisposition::ReceivableUnjudged,
        Err(DelegatedLifecycleError::FollowupWouldReplaceActualFailure) => {
            CompletedFollowupDisposition::WouldReplaceActualFailure
        }
        Err(_) => return Ok(None),
    };
    Ok(Some(CompletedFollowupReturn { proof, final_payload: body.final_payload, disposition }))
}

/// Selects only the current pending execution's precisely validated completion proof.
/// # Errors
/// Rejects invalid canonical snapshots or ambiguous matching completed returns.
pub fn current_completed_return(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> DelegatedLifecycleResult<Option<CompletedFollowupReturn<'_>>> {
    use ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent;
    if DelegatedAttempt::from_active(state).is_err() {
        return Ok(None);
    }
    let DurableDelegatedLifecycleView::FollowupPending(pending) =
        DelegatedLifecycleService::project_snapshot(records, state)?
    else {
        return Ok(None);
    };
    let Some(pre) = pending.pre() else { return Ok(None) };
    let mut selected = None;
    for record in records {
        let Some(data) =
            super::super::runtime_recovery_service::decode(record).map_err(|e| invalid(e.0))?
        else {
            continue;
        };
        if let RuntimeRecoveryEvent::ReturnProof(facts) = data.event
            && facts.followup_pre_id.as_deref() == Some(pre.record_id())
            && facts.injection_id == pending.bound().reservation().injection_record_id()
            && let Some(completed) = completed_return(records, record.source().record_id())?
        {
            if selected.is_some() {
                return Err(invalid("ambiguous followup completion proofs"));
            }
            selected = Some(completed);
        }
    }
    Ok(selected)
}
