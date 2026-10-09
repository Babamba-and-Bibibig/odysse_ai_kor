//! Exact storage bytes and strict opening for one validated first admission.
use super::first_admission_head::{decode_head, encode_head};
use super::first_admission_provenance::{decode_provenance, provenance_status};
use super::{
    CODEC_VERSION, FieldReader, FirstAdmissionBundleV1, FirstAdmissionEventKind,
    FirstAdmissionPayloadV1, FirstAdmissionProjectionV1, FirstAdmissionReducerInputV1,
    FirstAdmissionStoredIntegrityError, FirstAdmissionStoredV1, ProjectHistoryError,
    ProjectHistoryStateV1, decode_digest, decode_optional_text, decode_text, decode_u16,
    decode_u64, encode_fields, encode_optional_text, ensure_canonical, expect_exact, expect_u16,
};
use crate::canonical_evidence::{ProvenanceRef, Sha256Digest};
use crate::project_history_hash::{
    ProjectEventHashInputV1, project_event_genesis_hash_v1, stored_project_event_hash_v1,
};
const EVENT_DOMAIN: &[u8] = b"xavi.first-admission-event-envelope.v1";
type IntegrityError = FirstAdmissionStoredIntegrityError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FirstAdmissionEventEnvelopeV1 {
    project_id: String,
    pub(super) event_id: String,
    project_order: u64,
    event_kind: FirstAdmissionEventKind,
    captured_at: String,
    runtime_session: ProvenanceRef,
    runtime_turn: ProvenanceRef,
    logical_cycle_id: Option<String>,
    segment_id: Option<String>,
    before_state_hash: Sha256Digest,
    after_state_hash: Sha256Digest,
    payload: Vec<u8>,
    payload_hash: Sha256Digest,
    previous_event_hash: Sha256Digest,
    pub(super) event_hash: Sha256Digest,
}
impl FirstAdmissionEventEnvelopeV1 {
    pub(super) fn from_input(
        project_id: &str,
        input: &ProjectEventHashInputV1<'_>,
        previous_event_hash: Sha256Digest,
        event_hash: Sha256Digest,
    ) -> Self {
        Self {
            project_id: project_id.to_owned(),
            event_id: input.event_id.to_owned(),
            project_order: input.project_order,
            event_kind: input.event_kind,
            captured_at: input.captured_at.to_owned(),
            runtime_session: input.runtime_session.clone(),
            runtime_turn: input.runtime_turn.clone(),
            logical_cycle_id: input.logical_cycle_id.map(str::to_owned),
            segment_id: input.segment_id.map(str::to_owned),
            before_state_hash: input.before_state_hash,
            after_state_hash: input.after_state_hash,
            payload: input.payload.to_vec(),
            payload_hash: Sha256Digest::of_payload(input.payload),
            previous_event_hash,
            event_hash,
        }
    }
    fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryError> {
        let mut reader = FieldReader::new(bytes);
        expect_exact(reader.field(1)?, EVENT_DOMAIN)?;
        expect_u16(reader.field(2)?, CODEC_VERSION)?;
        let project_id = decode_text("project_id", reader.field(3)?)?;
        let event_id = decode_text("event_id", reader.field(4)?)?;
        let project_order = decode_u64(reader.field(5)?)?;
        let event_kind = FirstAdmissionEventKind::from_code(decode_u16(reader.field(6)?)?)
            .ok_or(ProjectHistoryError::InvalidEncoding)?;
        let captured_at = decode_text("captured_at", reader.field(7)?)?;
        let runtime_session = decode_provenance(reader.field(8)?, reader.field(9)?)?;
        let runtime_turn = decode_provenance(reader.field(10)?, reader.field(11)?)?;
        let logical_cycle_id = decode_optional_text("logical_cycle_id", reader.field(12)?)?;
        let segment_id = decode_optional_text("segment_id", reader.field(13)?)?;
        let before_state_hash = decode_digest(reader.field(14)?)?;
        let after_state_hash = decode_digest(reader.field(15)?)?;
        let payload = reader.field(16)?.to_vec();
        let payload_hash = decode_digest(reader.field(17)?)?;
        let previous_event_hash = decode_digest(reader.field(18)?)?;
        let event_hash = decode_digest(reader.field(19)?)?;
        reader.finish()?;
        let value = Self {
            project_id,
            event_id,
            project_order,
            event_kind,
            captured_at,
            runtime_session,
            runtime_turn,
            logical_cycle_id,
            segment_id,
            before_state_hash,
            after_state_hash,
            payload,
            payload_hash,
            previous_event_hash,
            event_hash,
        };
        if value.payload_hash != Sha256Digest::of_payload(&value.payload)
            || stored_project_event_hash_v1(
                &value.project_id,
                value.previous_event_hash,
                &value.as_input(),
            )? != value.event_hash
        {
            return Err(ProjectHistoryError::InvalidState);
        }
        ensure_canonical(bytes, &value.encode())?;
        Ok(value)
    }
    fn encode(&self) -> Vec<u8> {
        let version = CODEC_VERSION.to_be_bytes();
        let order = self.project_order.to_be_bytes();
        let kind = self.event_kind.code().to_be_bytes();
        let session_status = provenance_status(&self.runtime_session).to_be_bytes();
        let session_value = encode_optional_text(self.runtime_session.value());
        let turn_status = provenance_status(&self.runtime_turn).to_be_bytes();
        let turn_value = encode_optional_text(self.runtime_turn.value());
        let logical_cycle = encode_optional_text(self.logical_cycle_id.as_deref());
        let segment = encode_optional_text(self.segment_id.as_deref());
        encode_fields(&[
            EVENT_DOMAIN,
            &version,
            self.project_id.as_bytes(),
            self.event_id.as_bytes(),
            &order,
            &kind,
            self.captured_at.as_bytes(),
            &session_status,
            &session_value,
            &turn_status,
            &turn_value,
            &logical_cycle,
            &segment,
            self.before_state_hash.as_bytes(),
            self.after_state_hash.as_bytes(),
            &self.payload,
            self.payload_hash.as_bytes(),
            self.previous_event_hash.as_bytes(),
            self.event_hash.as_bytes(),
        ])
    }
    pub(super) fn as_input(&self) -> ProjectEventHashInputV1<'_> {
        ProjectEventHashInputV1 {
            event_id: &self.event_id,
            project_order: self.project_order,
            event_kind: self.event_kind,
            captured_at: &self.captured_at,
            runtime_session: &self.runtime_session,
            runtime_turn: &self.runtime_turn,
            logical_cycle_id: self.logical_cycle_id.as_deref(),
            segment_id: self.segment_id.as_deref(),
            before_state_hash: self.before_state_hash,
            after_state_hash: self.after_state_hash,
            payload: &self.payload,
        }
    }
}
/// Canonical bytes ready for atomic first-admission storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstAdmissionStorageBytesV1 {
    event_envelopes: [Vec<u8>; 3],
    project_head: Vec<u8>,
}
impl FirstAdmissionStorageBytesV1 {
    /// Returns E1, E2, and E3 envelope bytes in project order.
    pub fn event_envelopes(&self) -> [&[u8]; 3] {
        self.event_envelopes.each_ref().map(Vec::as_slice)
    }
    /// Returns the exact project-head bytes after E3.
    #[must_use]
    pub fn project_head(&self) -> &[u8] {
        &self.project_head
    }
}
impl FirstAdmissionBundleV1 {
    /// Encodes this already validated bundle as exact event-envelope and head bytes.
    pub fn storage_bytes(&self) -> FirstAdmissionStorageBytesV1 {
        FirstAdmissionStorageBytesV1 {
            event_envelopes: self.events.each_ref().map(FirstAdmissionEventEnvelopeV1::encode),
            project_head: encode_head(&self.head),
        }
    }
}
/// Strictly opens an empty or complete stored view; an advanced head is context, not stream proof.
///
/// # Errors
///
/// Returns an error when stored members are partial, invalid, or inconsistent with the project head.
pub fn open_first_admission_stored_v1(
    project_id: &str,
    event_envelopes: &[&[u8]],
    projections: &[FirstAdmissionProjectionV1],
    current_head: Option<&[u8]>,
) -> Result<FirstAdmissionStoredV1, IntegrityError> {
    if event_envelopes.is_empty() {
        if current_head.is_some() || !projections.is_empty() {
            return Err(IntegrityError::PartialBundle);
        }
        let states = [ProjectHistoryStateV1::genesis()];
        return FirstAdmissionStoredV1::validate(project_id, &[], &[], &[], &states, &[], None);
    }
    let envelopes: [FirstAdmissionEventEnvelopeV1; 3] = event_envelopes
        .iter()
        .map(|bytes| FirstAdmissionEventEnvelopeV1::decode(bytes))
        .collect::<Result<Vec<_>, _>>()
        .map_err(IntegrityError::InvalidBundle)?
        .try_into()
        .map_err(|_| IntegrityError::PartialBundle)?;
    if envelopes.iter().any(|event| event.project_id != project_id) {
        return Err(IntegrityError::InvalidBundle(ProjectHistoryError::InvalidState));
    }
    let genesis =
        project_event_genesis_hash_v1(project_id).map_err(IntegrityError::InvalidBundle)?;
    if envelopes[0].previous_event_hash != genesis
        || envelopes[1].previous_event_hash != envelopes[0].event_hash
        || envelopes[2].previous_event_hash != envelopes[1].event_hash
    {
        return Err(IntegrityError::InvalidBundle(ProjectHistoryError::InvalidState));
    }
    let head_bytes = current_head.ok_or(IntegrityError::HeadMismatch)?;
    let head = decode_head(project_id, head_bytes).map_err(|_| IntegrityError::HeadMismatch)?;
    let inputs = envelopes.each_ref().map(FirstAdmissionEventEnvelopeV1::as_input);
    let hashes = envelopes.each_ref().map(|event| event.event_hash);
    let reducers = derive_reducers(project_id, &inputs).map_err(IntegrityError::InvalidBundle)?;
    let states = derive_states(project_id, &reducers).map_err(IntegrityError::InvalidBundle)?;
    FirstAdmissionStoredV1::validate(
        project_id,
        &inputs,
        &hashes,
        &reducers,
        &states,
        projections,
        Some(head),
    )
}
fn derive_reducers(
    project_id: &str,
    events: &[ProjectEventHashInputV1<'_>; 3],
) -> Result<[FirstAdmissionReducerInputV1; 3], ProjectHistoryError> {
    let session =
        events[0].runtime_session.value().ok_or(ProjectHistoryError::IllegalTransition)?;
    let cycle = events[2].logical_cycle_id.ok_or(ProjectHistoryError::IllegalTransition)?;
    let segment = events[2].segment_id.ok_or(ProjectHistoryError::IllegalTransition)?;
    let payload = FirstAdmissionPayloadV1::decode(events[2].payload)?;
    let anchor = payload.logical_cycle_anchor().ok_or(ProjectHistoryError::IllegalTransition)?;
    Ok([
        FirstAdmissionReducerInputV1::project_registered(project_id)?,
        FirstAdmissionReducerInputV1::formal_session_observed(project_id, session)?,
        FirstAdmissionReducerInputV1::logical_cycle_opened(
            project_id,
            session,
            cycle,
            segment,
            anchor.clone(),
        )?,
    ])
}
fn derive_states(
    project_id: &str,
    reducers: &[FirstAdmissionReducerInputV1; 3],
) -> Result<[ProjectHistoryStateV1; 4], ProjectHistoryError> {
    let genesis = ProjectHistoryStateV1::genesis();
    let registered = genesis.apply(project_id, &reducers[0])?;
    let session_observed = registered.apply(project_id, &reducers[1])?;
    let cycle_opened = session_observed.apply(project_id, &reducers[2])?;
    Ok([genesis, registered, session_observed, cycle_opened])
}
