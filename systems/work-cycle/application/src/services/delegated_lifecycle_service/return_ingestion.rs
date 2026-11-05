//! Shared read-only attribution before hook retention or recovery of an original return.

use super::*;

/// Runtime-neutral facts actually observed by the outer adapter.
pub struct ReturnObservation<'a> {
    /// Original parent runtime session, not the root session performing recovery.
    pub parent_session: &'a str,
    /// Actual child turn.
    pub child_turn: &'a str,
    /// Actual child UUID.
    pub agent_id: &'a str,
    /// Actual type when supplied by original evidence.
    pub agent_type: Option<&'a str>,
    /// Exact output-text bytes, with no trimming or reconstruction.
    pub final_payload: &'a [u8],
}

/// Existing dispatch authority for a received return. Attribution creates no canonical binding.
#[derive(Debug, Clone)]
pub struct ReturnTarget {
    /// Original injection and attempt, even when a later attempt is active.
    pub reservation: DispatchReservation,
    /// Original selected Pre, already durable.
    pub pre_id: String,
    /// Correlated Post, if it has arrived.
    pub pending: Option<PendingDelegatedDispatch>,
    /// Existing identity binding, if any.
    pub bound: Option<RuntimeBoundDispatch>,
    /// Provider type already established by the original binding, Start or early Stop.
    pub observed_agent_type: Option<String>,
    /// Existing same-assignment followup selected for this new turn, if any.
    pub followup: Option<followup::PendingDelegatedFollowup>,
}

/// Resolves actual callback/native identity through the complete validated original lineage.
/// # Errors
/// Rejects ambiguous ownership, changed known identities, or an unissued followup turn.
pub fn identify(
    records: &[StoredCanonicalSource],
    observed: &ReturnObservation<'_>,
) -> DelegatedLifecycleResult<Option<ReturnTarget>> {
    let stream = validate_records(records)?;
    let mut targets = Vec::new();
    for reservation in stream.reservations.iter() {
        let injection = reservation.injection();
        if injection.expected_runtime_session_id() != observed.parent_session {
            continue;
        }
        let Some(pre) = stream
            .pre_observations
            .iter()
            .find(|p| p.reservation().injection_record_id() == reservation.injection_record_id())
        else {
            continue;
        };
        let pending =
            stream.pending_dispatches.iter().find(|p| p.pre_record_id() == pre.pre_record_id());
        let bound = stream
            .bindings
            .iter()
            .find(|b| b.reservation().injection_record_id() == reservation.injection_record_id());
        if let Some(bound) = bound {
            if !bound.matches_runtime_agent_id(observed.agent_id) {
                continue;
            }
            if bound.runtime_agent_type().zip(observed.agent_type).is_some_and(|(a, b)| a != b) {
                return Err(invalid("return changed the known worker type"));
            }
        } else {
            if pending
                .and_then(|p| p.post_boundary().runtime_agent_candidate())
                .is_some_and(|id| id != observed.agent_id)
            {
                continue;
            }
            if !injection.exact_return_matches_delegated_correlation(observed.final_payload)
                && pending.and_then(|p| p.post_boundary().runtime_agent_candidate()).is_none()
            {
                continue;
            }
            if let Some(start) = stream
                .runtime_starts
                .iter()
                .find(|s| s.observed_dispatch().pre_record_id() == pre.pre_record_id())
            {
                let b = start.boundary();
                if b.runtime_agent_id() != observed.agent_id
                    || b.child_runtime_turn_id() != observed.child_turn
                    || observed.agent_type.is_some_and(|t| t != b.runtime_agent_type())
                {
                    return Err(invalid("return differs from the original Start identity"));
                }
            }
            if let Some(stop) = stream
                .early_stops
                .iter()
                .find(|s| s.observed_dispatch().pre_record_id() == pre.pre_record_id())
            {
                let b = stop.boundary();
                if b.runtime_agent_id() != observed.agent_id
                    || b.child_runtime_turn_id() != observed.child_turn
                    || observed.agent_type.is_some_and(|t| t != b.runtime_agent_type())
                {
                    return Err(invalid("return differs from the original early Stop identity"));
                }
            }
        }
        let followup = if let Some(bound) =
            bound.filter(|b| b.child_runtime_turn_id() != observed.child_turn)
        {
            let candidates = stream
                .followups
                .iter()
                .filter(|p| {
                    p.bound().binding_record_id() == bound.binding_record_id()
                        && p.pre().is_some()
                        && !p.post_failed()
                        && p.predecessor_turn_id() != observed.child_turn
                        && p.returned().map_or(
                            !p.complete()
                                || followup::accepts_interrupted_return(
                                    p,
                                    &stream.followups,
                                    observed.child_turn,
                                ),
                            |r| r.child_runtime_turn_id() == observed.child_turn,
                        )
                })
                .collect::<Vec<_>>();
            let [pending_followup] = candidates.as_slice() else {
                return Err(invalid("return turn has no unique original followup Pre"));
            };
            Some((*pending_followup).clone())
        } else {
            None
        };
        let observed_agent_type = bound
            .and_then(RuntimeBoundDispatch::runtime_agent_type)
            .or_else(|| {
                stream
                    .runtime_starts
                    .iter()
                    .find(|s| s.observed_dispatch().pre_record_id() == pre.pre_record_id())
                    .map(|s| s.boundary().runtime_agent_type())
            })
            .or_else(|| {
                stream
                    .early_stops
                    .iter()
                    .find(|s| s.observed_dispatch().pre_record_id() == pre.pre_record_id())
                    .map(|s| s.boundary().runtime_agent_type())
            })
            .map(str::to_owned);
        targets.push(ReturnTarget {
            reservation: reservation.clone(),
            pre_id: pre.pre_record_id().to_owned(),
            pending: pending.cloned(),
            bound: bound.cloned(),
            observed_agent_type,
            followup,
        });
    }
    match targets.len() {
        0 => Ok(None),
        1 => Ok(targets.pop()),
        _ => Err(invalid("return matches multiple original delegated assignments")),
    }
}

fn invalid(message: &'static str) -> DelegatedLifecycleError {
    DelegatedLifecycleError::InvalidSource(message)
}

/// Incorporation of completed source evidence; it never judges the result or advances a Stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletedReturnOutcome {
    /// The exact original final is canonical and awaits the normal root review.
    Received(String),
    /// Original evidence is retained under an earlier attempt; the current attempt remains intact.
    HistoricalProof(String),
}

impl DelegatedLifecycleService {
    /// Retains a completed execution's proven identity even when no final can be recovered.
    /// Existing bindings and historical attempts are preserved; no result or retry is fabricated.
    /// # Errors
    /// Rejects a missing completion proof, mismatched dispatch or closed canonical gate.
    pub fn bind_completed_execution(
        &self,
        proof_id: &str,
        cycle: &str,
    ) -> DelegatedLifecycleResult<()> {
        use ody_domain::canonical_delegation::RuntimeIdentityCandidate;
        use ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent;
        let records = self.evidence.read_cycle(cycle)?;
        let state = self.evidence.replay_cycle(cycle)?;
        let stored = records
            .iter()
            .find(|r| r.source().record_id() == proof_id)
            .ok_or_else(|| invalid("execution completion proof is missing"))?;
        let data = crate::services::runtime_recovery_service::decode(stored)
            .map_err(|e| invalid(e.0))?
            .ok_or_else(|| invalid("execution proof has another action"))?;
        let RuntimeRecoveryEvent::ExecutionEndProof(proof) = data.event else {
            return Err(invalid("identity completion requires actual execution end proof"));
        };
        let stream = validate_records(&records)?;
        let pending = stream
            .pending_dispatches
            .iter()
            .find(|p| p.pre_record_id() == proof.pre_id && p.post_record_id() == proof.post_id)
            .ok_or_else(|| invalid("completed execution has no original correlated Post"))?;
        let injection = pending.reservation().injection();
        if proof.followup_pre_id.is_some()
            || stream.bindings.iter().any(|b| b.pending_dispatch() == pending)
            || state.attempt().is_none_or(|a| {
                a.sequence() != injection.attempt().sequence()
                    || a.stage() != injection.attempt().stage()
            })
        {
            return Ok(());
        }
        let id = format!("{proof_id}-binding");
        let agent_type = established_agent_type(&records, &proof.pre_id)
            .map_or(Ok(ProvenanceRef::Unavailable), |v| {
                ProvenanceRef::known("original provider type", v)
            })
            .map_err(DelegationError::from)?;
        let bound = pending.bind_recovered_runtime(
            &id,
            &RuntimeIdentityCandidate {
                runtime_session_id: ProvenanceRef::known(
                    "original parent",
                    &proof.parent_session_id,
                )
                .map_err(DelegationError::from)?,
                child_runtime_turn_id: ProvenanceRef::known("original turn", &proof.child_turn_id)
                    .map_err(DelegationError::from)?,
                runtime_agent_id: ProvenanceRef::known("original UUID", &proof.child_session_id)
                    .map_err(DelegationError::from)?,
                runtime_agent_type: agent_type,
            },
            proof_id,
        )?;
        let source = source_with(
            stored.source(),
            id,
            CanonicalSourceKind::RuntimeIdentityBinding,
            vec![proof.injection_id, proof.post_id],
            bound.encode(),
        )?;
        self.bind_runtime(state, records.len() as u64, source)?;
        Ok(())
    }

    /// Incorporates completed original source proof, then only missing binding and return commits.
    /// # Errors
    /// Rejects changed final bytes, mismatched original authority, closed gates or concurrent heads.
    pub fn incorporate_completed_return(
        &self,
        proposed_source: CanonicalSourceEnvelope,
        proposed_data: ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvidence,
    ) -> DelegatedLifecycleResult<CompletedReturnOutcome> {
        use crate::services::runtime_recovery_service as recovery;
        use ody_domain::canonical_delegation::RuntimeIdentityCandidate;
        use ody_domain::canonical_recovery::runtime::{
            CompletedReturnSource, RuntimeRecoveryEvent,
        };
        let cycle = proposed_source.cycle_id();
        let mut records = self.evidence.read_cycle(cycle)?;
        let state = self.evidence.replay_cycle(cycle)?;
        let RuntimeRecoveryEvent::ReturnProof(proposed_proof) = &proposed_data.event else {
            return Err(invalid("completed return requires source proof, not a root judgment"));
        };
        let semantic = proposed_proof.semantic_hash();
        let proof_id = format!("{cycle}-runtime-return-proof-{semantic}");
        if proposed_source.record_id() != proof_id {
            return Err(invalid(
                "return proof identity is not derived from original execution and final",
            ));
        }
        let (source, data) =
            if let Some(stored) = records.iter().find(|r| r.source().record_id() == proof_id) {
                let data = recovery::decode(stored)
                    .map_err(|e| invalid(e.0))?
                    .ok_or_else(|| invalid("return proof replay has another action"))?;
                let RuntimeRecoveryEvent::ReturnProof(first) = &data.event else {
                    return Err(invalid("return proof replay has another event"));
                };
                if first.semantic_hash() != semantic {
                    return Err(invalid("return proof replay changed original execution or final"));
                }
                (stored.source().clone(), data)
            } else {
                recovery::validate_event(&records, state, &proposed_source, &proposed_data)
                    .map_err(|e| invalid(e.0))?;
                self.evidence.append_control_action(
                    state,
                    records.len() as u64,
                    proposed_source.clone(),
                    PersistedControlKind::RuntimeRecovery,
                    proposed_data.encode(),
                )?;
                records = self.evidence.read_cycle(cycle)?;
                (proposed_source.clone(), proposed_data)
            };
        let RuntimeRecoveryEvent::ReturnProof(proof) = &data.event else { unreachable!() };
        let body = CompletedReturnSource::decode(source.payload())
            .map_err(|_| invalid("return proof body cannot replay"))?;
        let target = identify(
            &records,
            &ReturnObservation {
                parent_session: &proof.parent_session_id,
                child_turn: &proof.child_turn_id,
                agent_id: &proof.child_agent_id,
                agent_type: proof.agent_type.value(),
                final_payload: &body.final_payload,
            },
        )?
        .ok_or_else(|| invalid("completed return lost original dispatch authority"))?;
        if let Some(stored) = records.iter().find(|r| {
            (r.source().kind() == CanonicalSourceKind::AgentReturn || followup::is_return(r))
                && r.source().runtime().runtime_agent_id().value()
                    == Some(proof.child_agent_id.as_str())
                && r.source().runtime().runtime_turn_ref().value()
                    == Some(proof.child_turn_id.as_str())
        }) {
            if stored.source().payload() != body.final_payload {
                return Err(invalid("completed final differs from the already received turn"));
            }
            return Ok(CompletedReturnOutcome::Received(stored.source().record_id().to_owned()));
        }
        if state.attempt().is_none_or(|a| {
            a.sequence() != target.reservation.injection().attempt().sequence()
                || a.stage() != target.reservation.injection().attempt().stage()
        }) {
            return Ok(CompletedReturnOutcome::HistoricalProof(proof_id));
        }
        let return_id = format!("{cycle}-runtime-return-{semantic}");
        if let Some(pending) = target.followup {
            let (returned, evidence) =
                followup_return_source(&source, &pending, body.final_payload, return_id.clone())?;
            self.append_followup(state, records.len() as u64, returned, evidence)?;
        } else {
            let bound = if let Some(bound) = target.bound {
                bound
            } else {
                let pending = target.pending.ok_or_else(|| {
                    invalid("completed return still lacks original selected Post")
                })?;
                let binding_id = format!("{cycle}-runtime-return-binding-{semantic}");
                let bound = pending.bind_recovered_runtime(
                    &binding_id,
                    &RuntimeIdentityCandidate {
                        runtime_session_id: ProvenanceRef::known(
                            "parent session",
                            &proof.parent_session_id,
                        )
                        .map_err(DelegationError::from)?,
                        child_runtime_turn_id: ProvenanceRef::known(
                            "child turn",
                            &proof.child_turn_id,
                        )
                        .map_err(DelegationError::from)?,
                        runtime_agent_id: ProvenanceRef::known("child UUID", &proof.child_agent_id)
                            .map_err(DelegationError::from)?,
                        runtime_agent_type: proof.agent_type.clone(),
                    },
                    &proof_id,
                )?;
                let binding = source_with(
                    &source,
                    binding_id,
                    CanonicalSourceKind::RuntimeIdentityBinding,
                    vec![
                        target.reservation.injection_record_id().to_owned(),
                        pending.post_record_id().to_owned(),
                    ],
                    bound.encode(),
                )?;
                self.bind_runtime(state, records.len() as u64, binding)?;
                records = self.evidence.read_cycle(cycle)?;
                bound
            };
            let returned = source_with(
                &source,
                return_id.clone(),
                CanonicalSourceKind::AgentReturn,
                vec![
                    target.reservation.injection_record_id().to_owned(),
                    bound.binding_record_id().to_owned(),
                ],
                body.final_payload,
            )?;
            self.receive_return(state, records.len() as u64, returned)?;
        }
        Ok(CompletedReturnOutcome::Received(return_id))
    }
}

pub(crate) fn established_agent_type<'a>(
    records: &'a [StoredCanonicalSource],
    pre_id: &str,
) -> Option<&'a str> {
    records.iter().find_map(|r| {
        if r.source().related_source_record_ids().last().map(String::as_str) != Some(pre_id) {
            return None;
        }
        match r.action() {
            Some(PersistedCycleAction::DelegatedRuntimeStart(a)) => {
                Some(a.boundary().runtime_agent_type())
            }
            Some(PersistedCycleAction::DelegatedEarlyStop(a)) => {
                Some(a.boundary().runtime_agent_type())
            }
            _ => None,
        }
    })
}

pub(super) fn followup_return_source(
    source: &CanonicalSourceEnvelope,
    pending: &followup::PendingDelegatedFollowup,
    payload: Vec<u8>,
    return_id: String,
) -> DelegatedLifecycleResult<(
    CanonicalSourceEnvelope,
    ody_domain::canonical_delegation::followup::DelegatedFollowupEvidenceV1,
)> {
    use ody_domain::canonical_delegation::followup::{
        DelegatedFollowupEvent, DelegatedFollowupEvidenceV1,
    };
    let pre = pending.pre().ok_or_else(|| invalid("completed followup has no actual Pre"))?;
    let reservation = pending.bound().reservation();
    let returned = source_with(
        source,
        return_id,
        CanonicalSourceKind::RuntimeBoundary,
        vec![reservation.injection_record_id().to_owned(), pre.record_id().to_owned()],
        payload,
    )?;
    let evidence = DelegatedFollowupEvidenceV1 {
        injection_id: reservation.injection_record_id().to_owned(),
        predecessor_record_id: pending.predecessor_record_id().to_owned(),
        attempt_sequence: reservation.injection().attempt().sequence(),
        source_payload_hash: returned.payload_hash(),
        event: DelegatedFollowupEvent::Returned { pre_id: pre.record_id().to_owned() },
    };
    Ok((returned, evidence))
}

fn source_with(
    original: &CanonicalSourceEnvelope,
    id: String,
    kind: CanonicalSourceKind,
    related: Vec<String>,
    payload: Vec<u8>,
) -> DelegatedLifecycleResult<CanonicalSourceEnvelope> {
    Ok(CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.clone(),
            cycle_id: original.cycle_id().to_owned(),
            source_ref: id,
            stage: original.stage(),
            role: original.role(),
            kind,
            captured_at: original.captured_at().to_owned(),
            runtime: original.runtime().clone(),
            related_source_record_ids: related,
        },
        payload,
    )
    .map_err(DelegationError::from)?)
}
