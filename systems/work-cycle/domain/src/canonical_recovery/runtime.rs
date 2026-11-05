//! Runtime return evidence and explicit root recovery judgments. Neither advances a Stage.

use super::{
    CanonicalRecoveryEvidenceError as Error, Reader, put_bytes, put_string, validate_exact_bytes,
    validate_text,
};
use crate::canonical_evidence::{ProvenanceRef, Sha256Digest};
use std::num::NonZeroU64;

/// The actual source selected by the outer runtime adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnEvidenceKind {
    /// An actual retained SubagentStop input, subsequently confirmed by its completed turn.
    RetainedHook,
    /// An original completed runtime turn and its exact last final answer.
    NativeTurn,
}

/// Source authority for one completed child turn; paths and provider JSON remain outside the domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeReturnProof {
    /// The original immutable instruction, including its original attempt.
    pub injection_id: String,
    /// The exact instruction payload hash.
    pub injection_hash: Sha256Digest,
    /// Original selected spawn Pre.
    pub pre_id: String,
    /// Original correlated spawn Post.
    pub post_id: String,
    /// Actual followup Pre when the returned turn follows an earlier final.
    pub followup_pre_id: Option<String>,
    /// Original parent runtime session.
    pub parent_session_id: String,
    /// Original selected call's parent turn.
    pub parent_turn_id: String,
    /// Actual child session, independently selected from native session metadata.
    pub child_session_id: String,
    /// Actual completed child turn.
    pub child_turn_id: String,
    /// Actual native child UUID.
    pub child_agent_id: String,
    /// Known only when an original source supplies it; never a guessed provider default.
    pub agent_type: ProvenanceRef,
    /// Exact final output text bytes, independently hashed before persistence.
    pub final_hash: Sha256Digest,
    /// Original final-answer occurrence time.
    pub final_at: String,
    /// Original completion of that same turn.
    pub completed_at: String,
    /// Actual selected evidence family.
    pub kind: ReturnEvidenceKind,
}

impl RuntimeReturnProof {
    /// Stable identity of the original assignment, execution and final, independent of delivery flags.
    #[must_use]
    pub fn semantic_hash(&self) -> Sha256Digest {
        let mut identity = b"XAVI_RUNTIME_RETURN_ID_V1".to_vec();
        for value in [&self.injection_id, &self.pre_id, &self.child_agent_id, &self.child_turn_id] {
            put_string(&mut identity, value);
        }
        put_option(&mut identity, self.followup_pre_id.as_deref());
        identity.extend_from_slice(self.final_hash.as_bytes());
        Sha256Digest::of_payload(&identity)
    }
}

/// An explicit recovery choice, separate from normal acceptance of a delegated result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeRecoveryMethod {
    /// Resume the same assignment and attempt.
    Continue,
    /// Incorporate a completed original return using retained source evidence.
    RecoverReturn,
    /// Explicitly retry the same Stage after the execution and its effects are accounted for.
    RetryStage,
}

/// What the root actually established about the selected execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionDisposition {
    /// An actual rejection established that execution did not begin.
    NotStarted,
    /// Original native evidence established that execution ended.
    Ended,
    /// Execution state remains unresolved; never sufficient for a retry.
    Unresolved,
}

/// Root review linked to the current formal authority and exact durable head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeRecoveryReview {
    /// Current user handoff or other admitted formal root boundary.
    pub authority_id: String,
    /// Original instruction when recovering a delegated assignment.
    pub injection_id: Option<String>,
    /// Exact original attempt sequence, retained by this state-neutral review.
    pub attempt_sequence: NonZeroU64,
    /// Explicit root choice.
    pub method: RuntimeRecoveryMethod,
    /// Why this choice fits the observed failure and current state.
    pub rationale: String,
    /// Actual source failure or original return availability, with provenance.
    pub source_evidence: String,
    /// Actual execution evidence, rather than silence, PID absence or elapsed time.
    pub execution_evidence: String,
    /// What that evidence establishes about execution.
    pub execution: ExecutionDisposition,
    /// Inventory of workspace and external effects, including partial work.
    pub effects: String,
    /// Work still required under the original accepted scope.
    pub remaining_work: String,
    /// Canonical evidence selected by the root; its order is significant.
    pub evidence_ids: Vec<String>,
}

/// Evidence projection stored with an immutable original source payload (control codec tag 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeRecoveryEvidence {
    /// Exact canonical head examined before the first commit.
    pub head_id: String,
    /// Hash of that head's complete source envelope.
    pub head_hash: Sha256Digest,
    /// Hash of the accompanying original evidence/submission bytes.
    pub source_hash: Sha256Digest,
    /// Source proof and root judgment have distinct authority and validators.
    pub event: RuntimeRecoveryEvent,
}

/// Actual completion without a recoverable final; never substitutes for an AgentReturn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeExecutionEndProof {
    /// Original selected instruction.
    pub injection_id: String,
    /// Original instruction bytes.
    pub injection_hash: Sha256Digest,
    /// Actual original spawn Pre.
    pub pre_id: String,
    /// Actual correlated spawn Post.
    pub post_id: String,
    /// Actual followup Pre for a later worker turn.
    pub followup_pre_id: Option<String>,
    /// Original parent session.
    pub parent_session_id: String,
    /// Original parent call turn.
    pub parent_turn_id: String,
    /// Actual completed child UUID/session.
    pub child_session_id: String,
    /// Actual completed child turn.
    pub child_turn_id: String,
    /// Original task completion time.
    pub completed_at: String,
    /// Concrete reason the selected completion has no usable final.
    pub source_issue: String,
}

/// Original provider rejection proving that the selected creation never started a child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeNonExecutionProof {
    /// Exact original instruction.
    pub injection_id: String,
    /// Hash of that instruction.
    pub injection_hash: Sha256Digest,
    /// Consumed original creation Pre.
    pub pre_id: String,
    /// Original parent session.
    pub parent_session_id: String,
    /// Original parent turn.
    pub parent_turn_id: String,
    /// Actual rejected tool call.
    pub call_id: String,
    /// Actual tool name from the selected Pre.
    pub tool_name: String,
    /// Original provider rejection timestamp.
    pub rejected_at: String,
}

/// An interrupted assistant turn. Its tools and external effects may still be unresolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeInterruptedTurn {
    /// Original assignment and immutable runtime binding.
    pub injection_id: String,
    /// Canonical binding of the original worker.
    pub binding_id: String,
    /// Actual followup call, when this is a later turn of the same worker.
    pub followup_pre_id: Option<String>,
    /// Exact interrupted child turn observed by the provider.
    pub child_turn_id: String,
}

/// Separate source observations and root judgments in the runtime recovery protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeRecoveryEvent {
    /// Verified rejection before any child execution; never a successful dispatch or completion.
    NonExecutionProof(RuntimeNonExecutionProof),
    /// Verified source for a completed original child turn.
    ReturnProof(RuntimeReturnProof),
    /// Explicit current-root recovery judgment.
    RootReview(RuntimeRecoveryReview),
    /// Actual completion for which the original final could not be recovered.
    ExecutionEndProof(RuntimeExecutionEndProof),
    /// Observed interruption; never authorizes a retry or substitutes for a final return.
    InterruptedTurn(RuntimeInterruptedTurn),
}

/// Original selected public runtime records and the exact final bytes they establish.
/// Provider parsing belongs to the outer adapter; canonical replay needs no external file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedReturnSource {
    /// Exact selected original public evidence bytes; excludes private reasoning.
    pub original_evidence: Vec<u8>,
    /// Exact output text of the last final answer before completion of the selected turn.
    pub final_payload: Vec<u8>,
}

/// Single Stage retry authorized by one earlier explicit root recovery review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeRetryEvidence {
    /// Exact state-neutral RetryStage review.
    pub review_id: String,
    /// Hash of its original root submission.
    pub review_hash: Sha256Digest,
}

impl RuntimeRetryEvidence {
    /// Encodes the dedicated retry authority, distinct from legacy cleanup retry inputs.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"XRT1".to_vec();
        put_string(&mut out, &self.review_id);
        out.extend_from_slice(self.review_hash.as_bytes());
        out
    }
    /// Decodes exact review identity and rejects malformed or trailing bytes.
    /// # Errors
    /// Rejects unsupported versions, empty review IDs and malformed hashes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        if r.take(4)? != b"XRT1" {
            return Err(Error::InvalidEncoding);
        }
        let result = Self { review_id: r.string()?, review_hash: r.digest()? };
        validate_text("runtime retry review", &result.review_id)?;
        if !r.is_empty() {
            return Err(Error::InvalidEncoding);
        }
        Ok(result)
    }
}

impl CompletedReturnSource {
    /// Encodes retained source evidence with an explicit version and byte boundaries.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"XRS1".to_vec();
        put_bytes(&mut out, &self.original_evidence);
        put_bytes(&mut out, &self.final_payload);
        out
    }

    /// Restores original evidence and final text without parsing provider records.
    /// # Errors
    /// Rejects malformed framing, missing evidence and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        if r.take(4)? != b"XRS1" {
            return Err(Error::InvalidEncoding);
        }
        let result = Self { original_evidence: r.bytes()?, final_payload: r.bytes()? };
        validate_exact_bytes("original return evidence", &result.original_evidence)?;
        if !r.is_empty() {
            return Err(Error::InvalidEncoding);
        }
        Ok(result)
    }
}

impl RuntimeRecoveryEvidence {
    /// Checks structural invariants; application validators resolve every canonical reference.
    /// # Errors
    /// Rejects empty required facts, invented agent type, invalid UUIDs and unproved retry status.
    pub fn validate(&self) -> Result<(), Error> {
        validate_text("runtime recovery head", &self.head_id)?;
        match &self.event {
            RuntimeRecoveryEvent::InterruptedTurn(p) => {
                for value in [&p.injection_id, &p.binding_id, &p.child_turn_id] {
                    validate_text("interrupted turn", value)?;
                }
                if let Some(id) = &p.followup_pre_id {
                    validate_text("interrupted followup Pre", id)?;
                }
            }
            RuntimeRecoveryEvent::NonExecutionProof(p) => {
                for value in [
                    &p.injection_id,
                    &p.pre_id,
                    &p.parent_session_id,
                    &p.parent_turn_id,
                    &p.call_id,
                    &p.tool_name,
                    &p.rejected_at,
                ] {
                    validate_text("runtime non-execution proof", value)?;
                }
            }
            RuntimeRecoveryEvent::ReturnProof(p) => {
                for value in [
                    &p.injection_id,
                    &p.pre_id,
                    &p.post_id,
                    &p.parent_session_id,
                    &p.parent_turn_id,
                    &p.child_session_id,
                    &p.child_turn_id,
                    &p.child_agent_id,
                    &p.final_at,
                    &p.completed_at,
                ] {
                    validate_text("runtime return proof", value)?;
                }
                if let Some(id) = &p.followup_pre_id {
                    validate_text("followup Pre", id)?;
                }
                if uuid::Uuid::parse_str(&p.child_agent_id).is_err()
                    || p.child_session_id != p.child_agent_id
                    || !matches!(p.agent_type, ProvenanceRef::Known(_) | ProvenanceRef::Unavailable)
                {
                    return Err(Error::InvalidEncoding);
                }
            }
            RuntimeRecoveryEvent::RootReview(r) => {
                for value in [
                    &r.authority_id,
                    &r.rationale,
                    &r.source_evidence,
                    &r.execution_evidence,
                    &r.effects,
                    &r.remaining_work,
                ] {
                    validate_text("runtime recovery review", value)?;
                }
                if let Some(id) = &r.injection_id {
                    validate_text("recovery instruction", id)?;
                }
                for id in &r.evidence_ids {
                    validate_text("recovery evidence", id)?;
                }
                if r.method == RuntimeRecoveryMethod::RetryStage
                    && (r.injection_id.is_none() || r.execution == ExecutionDisposition::Unresolved)
                {
                    return Err(Error::InvalidEncoding);
                }
            }
            RuntimeRecoveryEvent::ExecutionEndProof(p) => {
                for value in [
                    &p.injection_id,
                    &p.pre_id,
                    &p.post_id,
                    &p.parent_session_id,
                    &p.parent_turn_id,
                    &p.child_session_id,
                    &p.child_turn_id,
                    &p.completed_at,
                    &p.source_issue,
                ] {
                    validate_text("runtime execution completion", value)?;
                }
                if let Some(id) = &p.followup_pre_id {
                    validate_text("followup Pre", id)?;
                }
                if uuid::Uuid::parse_str(&p.child_session_id).is_err() {
                    return Err(Error::InvalidEncoding);
                }
            }
        }
        Ok(())
    }

    /// Encodes the new version without changing historical control or binding bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"XRR1".to_vec();
        put_string(&mut out, &self.head_id);
        out.extend_from_slice(self.head_hash.as_bytes());
        out.extend_from_slice(self.source_hash.as_bytes());
        match &self.event {
            RuntimeRecoveryEvent::InterruptedTurn(p) => {
                out.push(5);
                put_string(&mut out, &p.injection_id);
                put_string(&mut out, &p.binding_id);
                put_option(&mut out, p.followup_pre_id.as_deref());
                put_string(&mut out, &p.child_turn_id);
            }
            RuntimeRecoveryEvent::NonExecutionProof(p) => {
                out.push(4);
                put_string(&mut out, &p.injection_id);
                out.extend_from_slice(p.injection_hash.as_bytes());
                for value in [
                    &p.pre_id,
                    &p.parent_session_id,
                    &p.parent_turn_id,
                    &p.call_id,
                    &p.tool_name,
                    &p.rejected_at,
                ] {
                    put_string(&mut out, value);
                }
            }
            RuntimeRecoveryEvent::ReturnProof(p) => {
                out.push(1);
                put_string(&mut out, &p.injection_id);
                out.extend_from_slice(p.injection_hash.as_bytes());
                put_string(&mut out, &p.pre_id);
                put_string(&mut out, &p.post_id);
                put_option(&mut out, p.followup_pre_id.as_deref());
                for value in [
                    &p.parent_session_id,
                    &p.parent_turn_id,
                    &p.child_session_id,
                    &p.child_turn_id,
                    &p.child_agent_id,
                ] {
                    put_string(&mut out, value);
                }
                put_option(&mut out, p.agent_type.value());
                out.extend_from_slice(p.final_hash.as_bytes());
                put_string(&mut out, &p.final_at);
                put_string(&mut out, &p.completed_at);
                out.push(match p.kind {
                    ReturnEvidenceKind::RetainedHook => 1,
                    ReturnEvidenceKind::NativeTurn => 2,
                });
            }
            RuntimeRecoveryEvent::RootReview(r) => {
                out.push(2);
                put_string(&mut out, &r.authority_id);
                put_option(&mut out, r.injection_id.as_deref());
                out.extend_from_slice(&r.attempt_sequence.get().to_be_bytes());
                out.push(match r.method {
                    RuntimeRecoveryMethod::Continue => 1,
                    RuntimeRecoveryMethod::RecoverReturn => 2,
                    RuntimeRecoveryMethod::RetryStage => 3,
                });
                for value in [&r.rationale, &r.source_evidence, &r.execution_evidence] {
                    put_string(&mut out, value);
                }
                out.push(match r.execution {
                    ExecutionDisposition::NotStarted => 1,
                    ExecutionDisposition::Ended => 2,
                    ExecutionDisposition::Unresolved => 3,
                });
                put_string(&mut out, &r.effects);
                put_string(&mut out, &r.remaining_work);
                out.extend_from_slice(&(r.evidence_ids.len() as u32).to_be_bytes());
                for id in &r.evidence_ids {
                    put_string(&mut out, id);
                }
            }
            RuntimeRecoveryEvent::ExecutionEndProof(p) => {
                out.push(3);
                put_string(&mut out, &p.injection_id);
                out.extend_from_slice(p.injection_hash.as_bytes());
                put_string(&mut out, &p.pre_id);
                put_string(&mut out, &p.post_id);
                put_option(&mut out, p.followup_pre_id.as_deref());
                for value in [
                    &p.parent_session_id,
                    &p.parent_turn_id,
                    &p.child_session_id,
                    &p.child_turn_id,
                    &p.completed_at,
                    &p.source_issue,
                ] {
                    put_string(&mut out, value);
                }
            }
        }
        out
    }

    /// Decodes exactly one projection, including explicit unavailable provider fields.
    /// # Errors
    /// Rejects unsupported versions, malformed values and any trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        if r.take(4)? != b"XRR1" {
            return Err(Error::InvalidEncoding);
        }
        let head_id = r.string()?;
        let head_hash = r.digest()?;
        let source_hash = r.digest()?;
        let event = match r.u8()? {
            5 => RuntimeRecoveryEvent::InterruptedTurn(RuntimeInterruptedTurn {
                injection_id: r.string()?,
                binding_id: r.string()?,
                followup_pre_id: read_option(&mut r)?,
                child_turn_id: r.string()?,
            }),
            1 => RuntimeRecoveryEvent::ReturnProof(RuntimeReturnProof {
                injection_id: r.string()?,
                injection_hash: r.digest()?,
                pre_id: r.string()?,
                post_id: r.string()?,
                followup_pre_id: read_option(&mut r)?,
                parent_session_id: r.string()?,
                parent_turn_id: r.string()?,
                child_session_id: r.string()?,
                child_turn_id: r.string()?,
                child_agent_id: r.string()?,
                agent_type: match read_option(&mut r)? {
                    Some(value) => ProvenanceRef::known("agent type", value)?,
                    None => ProvenanceRef::Unavailable,
                },
                final_hash: r.digest()?,
                final_at: r.string()?,
                completed_at: r.string()?,
                kind: match r.u8()? {
                    1 => ReturnEvidenceKind::RetainedHook,
                    2 => ReturnEvidenceKind::NativeTurn,
                    _ => return Err(Error::InvalidEncoding),
                },
            }),
            2 => {
                let authority_id = r.string()?;
                let injection_id = read_option(&mut r)?;
                let attempt_sequence = r.nonzero_u64()?;
                let method = match r.u8()? {
                    1 => RuntimeRecoveryMethod::Continue,
                    2 => RuntimeRecoveryMethod::RecoverReturn,
                    3 => RuntimeRecoveryMethod::RetryStage,
                    _ => return Err(Error::InvalidEncoding),
                };
                let rationale = r.string()?;
                let source_evidence = r.string()?;
                let execution_evidence = r.string()?;
                let execution = match r.u8()? {
                    1 => ExecutionDisposition::NotStarted,
                    2 => ExecutionDisposition::Ended,
                    3 => ExecutionDisposition::Unresolved,
                    _ => return Err(Error::InvalidEncoding),
                };
                let effects = r.string()?;
                let remaining_work = r.string()?;
                let count = r.u32()?;
                let mut evidence_ids = Vec::new();
                for _ in 0..count {
                    evidence_ids.push(r.string()?);
                }
                RuntimeRecoveryEvent::RootReview(RuntimeRecoveryReview {
                    authority_id,
                    injection_id,
                    attempt_sequence,
                    method,
                    rationale,
                    source_evidence,
                    execution_evidence,
                    execution,
                    effects,
                    remaining_work,
                    evidence_ids,
                })
            }
            4 => RuntimeRecoveryEvent::NonExecutionProof(RuntimeNonExecutionProof {
                injection_id: r.string()?,
                injection_hash: r.digest()?,
                pre_id: r.string()?,
                parent_session_id: r.string()?,
                parent_turn_id: r.string()?,
                call_id: r.string()?,
                tool_name: r.string()?,
                rejected_at: r.string()?,
            }),
            3 => RuntimeRecoveryEvent::ExecutionEndProof(RuntimeExecutionEndProof {
                injection_id: r.string()?,
                injection_hash: r.digest()?,
                pre_id: r.string()?,
                post_id: r.string()?,
                followup_pre_id: read_option(&mut r)?,
                parent_session_id: r.string()?,
                parent_turn_id: r.string()?,
                child_session_id: r.string()?,
                child_turn_id: r.string()?,
                completed_at: r.string()?,
                source_issue: r.string()?,
            }),
            _ => return Err(Error::InvalidEncoding),
        };
        if !r.is_empty() {
            return Err(Error::InvalidEncoding);
        }
        let result = Self { head_id, head_hash, source_hash, event };
        result.validate()?;
        Ok(result)
    }
}

fn put_option(out: &mut Vec<u8>, value: Option<&str>) {
    out.push(u8::from(value.is_some()));
    if let Some(value) = value {
        put_string(out, value);
    }
}

fn read_option(r: &mut Reader<'_>) -> Result<Option<String>, Error> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.string()?)),
        _ => Err(Error::InvalidEncoding),
    }
}
