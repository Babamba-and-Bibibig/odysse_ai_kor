//! Complete first-admission bundles and exact replay disposition.

use super::{
    FirstAdmissionEventEnvelopeV1, FirstAdmissionIdsV1, FirstAdmissionProjectionSetV1,
    FirstAdmissionProjectionV1, FirstAdmissionReducerInputV1, ProjectHistoryError,
    ProjectHistoryStateV1, first_admission_projection_crosswalk_v1, validate_text,
};
use crate::canonical_evidence::Sha256Digest;
use crate::project_history_hash::{
    ProjectEventHashInputV1, ProjectEventHashV1, project_event_genesis_hash_v1,
};
use FirstAdmissionStoredIntegrityError as IntegrityError;
/// Project-history head values produced by or observed around a first admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstAdmissionHeadV1 {
    project_id: String,
    project_order: u64,
    event_hash: Sha256Digest,
    state_hash: Sha256Digest,
}
impl FirstAdmissionHeadV1 {
    /// Creates a nonzero head or rejects order zero.
    ///
    /// # Errors
    ///
    /// Returns an error when the project identity is invalid or the project order is zero.
    pub fn new(
        project_id: impl Into<String>,
        project_order: u64,
        event_hash: Sha256Digest,
        state_hash: Sha256Digest,
    ) -> Result<Self, ProjectHistoryError> {
        let project_id = project_id.into();
        validate_text("project_id", &project_id)?;
        if project_order == 0 {
            return Err(ProjectHistoryError::ZeroSequenceOrVersion);
        }
        Ok(Self { project_id, project_order, event_hash, state_hash })
    }
    /// Returns the owning project identity.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }
    /// Returns the one-based event order.
    #[must_use]
    pub const fn project_order(&self) -> u64 {
        self.project_order
    }
    /// Returns the latest event hash.
    #[must_use]
    pub const fn event_hash(&self) -> Sha256Digest {
        self.event_hash
    }
    /// Returns the latest reducer-state hash.
    #[must_use]
    pub const fn state_hash(&self) -> Sha256Digest {
        self.state_hash
    }
}
/// Complete, internally validated first-admission append candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstAdmissionBundleV1 {
    project_id: String,
    boundary_id: String,
    logical_cycle_id: String,
    origin_segment_id: String,
    pub(super) events: [FirstAdmissionEventEnvelopeV1; 3],
    states: [ProjectHistoryStateV1; 4],
    projections: FirstAdmissionProjectionSetV1,
    pub(super) head: FirstAdmissionHeadV1,
}
impl FirstAdmissionBundleV1 {
    /// Builds an owned bundle through the existing strict crosswalk and hash chain.
    /// Payload slices are copied exactly. Any mismatch is an error.
    ///
    /// # Errors
    ///
    /// Returns an error when identity, crosswalk, reducer-state, or hash-chain validation fails.
    pub fn new(
        project_id: &str,
        events: &[ProjectEventHashInputV1<'_>; 3],
        reducer_inputs: [&FirstAdmissionReducerInputV1; 3],
        states: [&ProjectHistoryStateV1; 4],
    ) -> Result<Self, ProjectHistoryError> {
        let projections =
            first_admission_projection_crosswalk_v1(project_id, events, reducer_inputs, states)?;
        let first = ProjectEventHashV1::first(project_id, &events[0])?;
        let second = first.next(&events[1])?;
        let third = second.next(&events[2])?;
        let event_hashes = [first.event_hash(), second.event_hash(), third.event_hash()];
        let previous_hashes =
            [project_event_genesis_hash_v1(project_id)?, first.event_hash(), second.event_hash()];
        let runtime_session_id =
            events[0].runtime_session.value().ok_or(ProjectHistoryError::IllegalTransition)?;
        let runtime_turn_id =
            events[0].runtime_turn.value().ok_or(ProjectHistoryError::IllegalTransition)?;
        let logical_cycle_id =
            events[2].logical_cycle_id.ok_or(ProjectHistoryError::IllegalTransition)?;
        let ids =
            FirstAdmissionIdsV1::derive(runtime_session_id, runtime_turn_id, logical_cycle_id)?;
        let owned_events = std::array::from_fn(|index| {
            FirstAdmissionEventEnvelopeV1::from_input(
                project_id,
                &events[index],
                previous_hashes[index],
                event_hashes[index],
            )
        });
        Ok(Self {
            project_id: project_id.to_owned(),
            boundary_id: ids.boundary_id().to_owned(),
            logical_cycle_id: logical_cycle_id.to_owned(),
            origin_segment_id: ids.origin_segment_id().to_owned(),
            events: owned_events,
            states: states.map(Clone::clone),
            projections,
            head: FirstAdmissionHeadV1 {
                project_id: project_id.to_owned(),
                project_order: 3,
                event_hash: third.event_hash(),
                state_hash: events[2].after_state_hash,
            },
        })
    }
    /// Returns the project identity.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }
    /// Borrows event inputs backed by the exact owned payload bytes.
    pub fn events(&self) -> impl ExactSizeIterator<Item = ProjectEventHashInputV1<'_>> + '_ {
        self.events.iter().map(FirstAdmissionEventEnvelopeV1::as_input)
    }
    /// Returns the three event hashes in order.
    #[must_use]
    pub fn event_hashes(&self) -> [Sha256Digest; 3] {
        self.events.each_ref().map(|event| event.event_hash)
    }
    /// Returns the five event/reducer-derived projection rows.
    #[must_use]
    pub const fn projections(&self) -> &FirstAdmissionProjectionSetV1 {
        &self.projections
    }
    /// Returns the origin bundle head.
    #[must_use]
    pub fn head(&self) -> FirstAdmissionHeadV1 {
        self.head.clone()
    }
    /// Returns the validated reducer state after `LogicalCycleOpened`.
    #[must_use]
    pub fn final_state(&self) -> &ProjectHistoryStateV1 {
        &self.states[3]
    }
    fn shares_event_id(&self, other: &Self) -> bool {
        self.events
            .iter()
            .any(|left| other.events.iter().any(|right| left.event_id == right.event_id))
    }
}
enum StoredFirstAdmissionKindV1 {
    Vacant {
        project_id: String,
        state: Box<ProjectHistoryStateV1>,
        current_head: Option<FirstAdmissionHeadV1>,
    },
    Complete(Box<FirstAdmissionBundleV1>),
}
/// Stored first-admission view that is either fully vacant or fully validated.
pub struct FirstAdmissionStoredV1(StoredFirstAdmissionKindV1);
impl FirstAdmissionStoredV1 {
    /// Returns the validated origin bundle when this stored view is complete.
    ///
    /// A vacant view returns `None`. The borrowed bundle is immutable and was reconstructed from
    /// the strict stored event, payload, projection, and head bytes during open.
    #[must_use]
    pub fn complete_bundle(&self) -> Option<&FirstAdmissionBundleV1> {
        match &self.0 {
            StoredFirstAdmissionKindV1::Vacant { .. } => None,
            StoredFirstAdmissionKindV1::Complete(bundle) => Some(bundle.as_ref()),
        }
    }

    /// Validates exact vacant or complete members before replay disposition.
    /// Every partial, invalid, or mismatched shape is an integrity error.
    ///
    /// # Errors
    ///
    /// Returns an error for a partial or invalid bundle, a projection mismatch, or a head mismatch.
    pub fn validate(
        project_id: &str,
        events: &[ProjectEventHashInputV1<'_>],
        event_hashes: &[Sha256Digest],
        reducer_inputs: &[FirstAdmissionReducerInputV1],
        states: &[ProjectHistoryStateV1],
        projections: &[FirstAdmissionProjectionV1],
        current_head: Option<FirstAdmissionHeadV1>,
    ) -> Result<Self, IntegrityError> {
        if events.is_empty()
            && event_hashes.is_empty()
            && reducer_inputs.is_empty()
            && projections.is_empty()
        {
            let [state] = states else {
                return Err(IntegrityError::PartialBundle);
            };
            state.digest(project_id).map_err(IntegrityError::InvalidBundle)?;
            return Ok(Self(StoredFirstAdmissionKindV1::Vacant {
                project_id: project_id.to_owned(),
                state: Box::new(state.clone()),
                current_head,
            }));
        }
        let events = exact_array(events)?;
        let event_hashes = exact_array(event_hashes)?;
        let reducer_inputs = exact_array(reducer_inputs)?;
        let states = exact_array(states)?;
        let projections = exact_array(projections)?;
        let bundle = FirstAdmissionBundleV1::new(
            project_id,
            events,
            reducer_inputs.each_ref(),
            states.each_ref(),
        )
        .map_err(IntegrityError::InvalidBundle)?;
        if bundle.event_hashes() != *event_hashes {
            return Err(IntegrityError::InvalidBundle(ProjectHistoryError::InvalidState));
        }
        if bundle.projections.rows() != projections {
            return Err(IntegrityError::ProjectionMismatch);
        }
        let current_head = current_head.ok_or(IntegrityError::HeadMismatch)?;
        if current_head.project_id() != project_id
            || current_head.project_order() < bundle.head().project_order()
            || (current_head.project_order() == bundle.head().project_order()
                && current_head != bundle.head())
        {
            return Err(IntegrityError::HeadMismatch);
        }
        Ok(Self(StoredFirstAdmissionKindV1::Complete(Box::new(bundle))))
    }
}
fn exact_array<T, const N: usize>(values: &[T]) -> Result<&[T; N], IntegrityError> {
    values.try_into().map_err(|_| IntegrityError::PartialBundle)
}
/// Successful first-admission replay or append disposition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstAdmissionDispositionV1 {
    /// The candidate may be appended atomically.
    Append(FirstAdmissionBundleV1),
    /// Reuse the exact stored origin bundle without writes.
    AlreadyPresent(FirstAdmissionBundleV1),
}

/// Reason a valid candidate cannot be appended or reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum FirstAdmissionDispositionError {
    FirstAdmissionBundleConflict,
    ConflictingReplay,
    StaleHead,
    IllegalTransition,
}

/// Stored completeness or exact-crosswalk validation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum FirstAdmissionStoredIntegrityError {
    PartialBundle,
    InvalidBundle(ProjectHistoryError),
    ProjectionMismatch,
    HeadMismatch,
}

/// Applies exact-replay-before-stale ordering to a validated stored view.
///
/// # Errors
///
/// Returns an error for a conflicting bundle or replay, a stale head, or an illegal transition.
pub fn evaluate_first_admission_v1(
    stored: &FirstAdmissionStoredV1,
    candidate: FirstAdmissionBundleV1,
) -> Result<FirstAdmissionDispositionV1, FirstAdmissionDispositionError> {
    match &stored.0 {
        StoredFirstAdmissionKindV1::Vacant { project_id, state, current_head } => {
            if current_head.is_some() {
                return Err(FirstAdmissionDispositionError::StaleHead);
            }
            if project_id != candidate.project_id()
                || state.as_ref() != &ProjectHistoryStateV1::genesis()
            {
                return Err(FirstAdmissionDispositionError::IllegalTransition);
            }
            Ok(FirstAdmissionDispositionV1::Append(candidate))
        }
        StoredFirstAdmissionKindV1::Complete(origin) => {
            let origin = origin.as_ref();
            if origin.project_id == candidate.project_id
                && origin.boundary_id == candidate.boundary_id
                && (origin.logical_cycle_id != candidate.logical_cycle_id
                    || origin.origin_segment_id != candidate.origin_segment_id)
            {
                return Err(FirstAdmissionDispositionError::FirstAdmissionBundleConflict);
            }
            if origin == &candidate {
                return Ok(FirstAdmissionDispositionV1::AlreadyPresent(origin.clone()));
            }
            if origin.shares_event_id(&candidate) {
                return Err(FirstAdmissionDispositionError::ConflictingReplay);
            }
            Err(FirstAdmissionDispositionError::StaleHead)
        }
    }
}
