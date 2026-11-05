//! Versioned hashes for canonical prefixes and first-admission project events.

use crate::canonical_evidence::{ProvenanceRef, Sha256Digest};
use crate::project_history::{FirstAdmissionEventKind, ProjectHistoryError, ProjectHistoryStateV1};
const PREFIX_DOMAIN: &[u8] = b"xavi.canonical-prefix.v1";
const EVENT_DOMAIN: &[u8] = b"xavi.project-event.v1";
const EVENT_GENESIS_DOMAIN: &[u8] = b"xavi.project-event-genesis.v1";
type Digest = Sha256Digest;
/// One canonical record committed by a prefix hash.
pub struct CanonicalPrefixRecordV1<'a>(u64, &'a str, Digest, Digest, Digest, Option<&'a [u8]>);
impl<'a> CanonicalPrefixRecordV1<'a> {
    /// # Errors
    /// Creation rejects blank or NUL-containing record IDs.
    pub fn new(
        order: u64,
        record_id: &'a str,
        envelope: Sha256Digest,
        before: Sha256Digest,
        after: Sha256Digest,
        action: Option<&'a [u8]>,
    ) -> Result<Self, ProjectHistoryError> {
        validate_text("record_id", record_id)?;
        Ok(Self(order, record_id, envelope, before, after, action))
    }
}
/// The latest order and digest of a V1 canonical prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalPrefixV1(u64, Digest);
impl CanonicalPrefixV1 {
    /// # Errors
    /// Genesis creation rejects a blank or NUL-containing logical-cycle ID.
    pub fn genesis(
        application_id: u32,
        user_version: u32,
        logical_cycle_id: &str,
    ) -> Result<Self, ProjectHistoryError> {
        validate_text("logical_cycle_id", logical_cycle_id)?;
        let digest = hash_fields(&[
            PREFIX_DOMAIN,
            &1u16.to_be_bytes(),
            &application_id.to_be_bytes(),
            &user_version.to_be_bytes(),
            logical_cycle_id.as_bytes(),
        ]);
        Ok(Self(0, digest))
    }
    /// # Errors
    /// Prefix advancement rejects a record whose order is not exactly next.
    pub fn advance(
        self,
        record: &CanonicalPrefixRecordV1<'_>,
    ) -> Result<Self, ProjectHistoryError> {
        if self.0.checked_add(1) != Some(record.0) {
            return Err(ProjectHistoryError::IllegalTransition);
        }
        let action = encode_optional(record.5);
        let digest = hash_fields(&[
            PREFIX_DOMAIN,
            &1u16.to_be_bytes(),
            self.1.as_bytes(),
            &record.0.to_be_bytes(),
            record.1.as_bytes(),
            record.2.as_bytes(),
            record.3.as_bytes(),
            record.4.as_bytes(),
            &action,
        ]);
        Ok(Self(record.0, digest))
    }
    /// Returns the current prefix digest.
    #[must_use]
    pub const fn digest(self) -> Sha256Digest {
        self.1
    }
}
/// Exact fields committed by one first-admission event hash.
pub struct ProjectEventHashInputV1<'a> {
    /// Stable event identity.
    pub event_id: &'a str,
    /// One-based project event order.
    pub project_order: u64,
    /// First-admission event kind.
    pub event_kind: FirstAdmissionEventKind,
    /// Captured timestamp text.
    pub captured_at: &'a str,
    /// Runtime-session provenance.
    pub runtime_session: &'a ProvenanceRef,
    /// Runtime-turn provenance.
    pub runtime_turn: &'a ProvenanceRef,
    /// Logical-cycle identity when the cycle is opened.
    pub logical_cycle_id: Option<&'a str>,
    /// Origin-segment identity when the cycle is opened.
    pub segment_id: Option<&'a str>,
    /// Reducer state digest before the event.
    pub before_state_hash: Sha256Digest,
    /// Reducer state digest after the event.
    pub after_state_hash: Sha256Digest,
    /// Exact opaque payload bytes.
    pub payload: &'a [u8],
}

/// Exact fields committed by a post-admission project event hash.
pub(crate) struct LaterProjectEventHashInputV1<'a> {
    pub(crate) event_id: &'a str,
    pub(crate) project_order: u64,
    pub(crate) event_kind_code: u16,
    pub(crate) captured_at: &'a str,
    pub(crate) runtime_session: &'a ProvenanceRef,
    pub(crate) runtime_turn: &'a ProvenanceRef,
    pub(crate) logical_cycle_id: Option<&'a str>,
    pub(crate) segment_id: Option<&'a str>,
    pub(crate) before_state_hash: Sha256Digest,
    pub(crate) after_state_hash: Sha256Digest,
    pub(crate) payload: &'a [u8],
}
/// The latest state and hash of a first-admission event chain.
pub struct ProjectEventHashV1(String, u64, Digest, Digest);
impl ProjectEventHashV1 {
    /// # Errors
    /// Starting rejects invalid text, shape, order, or a non-genesis before-state hash.
    pub fn first(
        project_id: &str,
        input: &ProjectEventHashInputV1<'_>,
    ) -> Result<Self, ProjectHistoryError> {
        if input.project_order != 1
            || !valid_first_admission_shape(input)
            || input.before_state_hash != ProjectHistoryStateV1::genesis().digest(project_id)?
        {
            return Err(ProjectHistoryError::IllegalTransition);
        }
        let previous = project_event_genesis_hash_v1(project_id)?;
        Self::build(project_id, previous, input)
    }
    /// # Errors
    /// Advancement rejects invalid text, shape, order, or state continuity.
    pub fn next(&self, input: &ProjectEventHashInputV1<'_>) -> Result<Self, ProjectHistoryError> {
        if self.1.checked_add(1) != Some(input.project_order)
            || self.2 != input.before_state_hash
            || !valid_first_admission_shape(input)
        {
            return Err(ProjectHistoryError::IllegalTransition);
        }
        Self::build(&self.0, self.3, input)
    }
    fn build(
        project_id: &str,
        previous_event_hash: Sha256Digest,
        input: &ProjectEventHashInputV1<'_>,
    ) -> Result<Self, ProjectHistoryError> {
        let event_hash = project_event_hash_v1(
            project_id,
            previous_event_hash,
            input.event_id,
            input.project_order,
            input.event_kind.code(),
            input.captured_at,
            input.runtime_session,
            input.runtime_turn,
            input.logical_cycle_id,
            input.segment_id,
            input.before_state_hash,
            input.after_state_hash,
            input.payload,
        )?;
        Ok(Self(project_id.to_owned(), input.project_order, input.after_state_hash, event_hash))
    }
    /// Returns the latest event hash.
    #[must_use]
    pub const fn event_hash(&self) -> Sha256Digest {
        self.3
    }
}
pub(crate) fn project_event_genesis_hash_v1(
    project_id: &str,
) -> Result<Sha256Digest, ProjectHistoryError> {
    validate_text("project_id", project_id)?;
    Ok(hash_fields(&[EVENT_GENESIS_DOMAIN, &1u16.to_be_bytes(), project_id.as_bytes()]))
}
pub(crate) fn stored_project_event_hash_v1(
    project_id: &str,
    previous_event_hash: Sha256Digest,
    input: &ProjectEventHashInputV1<'_>,
) -> Result<Sha256Digest, ProjectHistoryError> {
    Ok(ProjectEventHashV1::build(project_id, previous_event_hash, input)?.event_hash())
}

pub(crate) fn later_project_event_hash_v1(
    project_id: &str,
    previous_event_hash: Sha256Digest,
    input: &LaterProjectEventHashInputV1<'_>,
) -> Result<Sha256Digest, ProjectHistoryError> {
    project_event_hash_v1(
        project_id,
        previous_event_hash,
        input.event_id,
        input.project_order,
        input.event_kind_code,
        input.captured_at,
        input.runtime_session,
        input.runtime_turn,
        input.logical_cycle_id,
        input.segment_id,
        input.before_state_hash,
        input.after_state_hash,
        input.payload,
    )
}

#[allow(clippy::too_many_arguments)]
fn project_event_hash_v1(
    project_id: &str,
    previous_event_hash: Sha256Digest,
    event_id: &str,
    project_order: u64,
    event_kind_code: u16,
    captured_at: &str,
    runtime_session: &ProvenanceRef,
    runtime_turn: &ProvenanceRef,
    logical_cycle_id: Option<&str>,
    segment_id: Option<&str>,
    before_state_hash: Sha256Digest,
    after_state_hash: Sha256Digest,
    payload: &[u8],
) -> Result<Sha256Digest, ProjectHistoryError> {
    for value in [
        Some(event_id),
        Some(captured_at),
        runtime_session.value(),
        runtime_turn.value(),
        logical_cycle_id,
        segment_id,
    ]
    .into_iter()
    .flatten()
    {
        validate_text("project_event", value)?;
    }
    validate_text("project_id", project_id)?;
    if project_order == 0 || event_kind_code == 0 {
        return Err(ProjectHistoryError::IllegalTransition);
    }
    Ok(hash_fields(&[
        EVENT_DOMAIN,
        &1u16.to_be_bytes(),
        project_id.as_bytes(),
        event_id.as_bytes(),
        &project_order.to_be_bytes(),
        &event_kind_code.to_be_bytes(),
        captured_at.as_bytes(),
        &provenance_code(runtime_session).to_be_bytes(),
        &encode_optional(runtime_session.value().map(str::as_bytes)),
        &provenance_code(runtime_turn).to_be_bytes(),
        &encode_optional(runtime_turn.value().map(str::as_bytes)),
        &encode_optional(logical_cycle_id.map(str::as_bytes)),
        &encode_optional(segment_id.map(str::as_bytes)),
        before_state_hash.as_bytes(),
        after_state_hash.as_bytes(),
        payload,
        Sha256Digest::of_payload(payload).as_bytes(),
        previous_event_hash.as_bytes(),
    ]))
}
fn valid_first_admission_shape(input: &ProjectEventHashInputV1<'_>) -> bool {
    matches!(
        (input.project_order, input.event_kind, input.logical_cycle_id, input.segment_id),
        (1, FirstAdmissionEventKind::ProjectRegistered, None, None)
            | (2, FirstAdmissionEventKind::FormalSessionObserved, None, None)
            | (3, FirstAdmissionEventKind::LogicalCycleOpened, Some(_), Some(_))
    )
}
fn hash_fields(fields: &[&[u8]]) -> Sha256Digest {
    let mut bytes = Vec::new();
    for (index, field) in fields.iter().enumerate() {
        bytes.extend_from_slice(&u16::try_from(index + 1).expect("field tag").to_be_bytes());
        bytes.extend_from_slice(&u64::try_from(field.len()).expect("field length").to_be_bytes());
        bytes.extend_from_slice(field);
    }
    Sha256Digest::of_payload(&bytes)
}
fn encode_optional(value: Option<&[u8]>) -> Vec<u8> {
    let Some(value) = value else { return vec![0] };
    let mut bytes = vec![1];
    bytes.extend_from_slice(&u64::try_from(value.len()).expect("optional length").to_be_bytes());
    bytes.extend_from_slice(value);
    bytes
}
fn provenance_code(reference: &ProvenanceRef) -> u16 {
    match reference {
        ProvenanceRef::Known(_) => 1,
        ProvenanceRef::Unavailable => 2,
        ProvenanceRef::NotApplicable => 3,
    }
}
fn validate_text(field: &'static str, value: &str) -> Result<(), ProjectHistoryError> {
    match (value.trim().is_empty(), value.contains('\0')) {
        (true, _) => Err(ProjectHistoryError::Blank(field)),
        (false, true) => Err(ProjectHistoryError::Nul(field)),
        (false, false) => Ok(()),
    }
}
