//! First formal-admission construction and persistence use case.

use std::fmt;

use ody_domain::canonical_evidence::{ProvenanceRef, Sha256Digest};
use ody_domain::project_history::{
    FirstAdmissionBundleV1, FirstAdmissionEventKind, FirstAdmissionIdsV1, FirstAdmissionPayloadV1,
    FirstAdmissionReducerInputV1, ProjectHistoryError, ProjectHistoryStateV1, SegmentEntryInputV1,
};
use ody_domain::project_history_hash::ProjectEventHashInputV1;

use crate::ports::project_history_store::{
    FirstAdmissionCommitReceipt, ProjectHistoryStore, ProjectHistoryStoreError,
};

/// Exact verified values required to construct the first project-history admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstAdmissionInputV1 {
    prompt: String,
    raw_hook_input: Vec<u8>,
    raw_hook_input_sha256: Sha256Digest,
    origin_repository_root: String,
    root_logical_agent_id: String,
    runtime_session_id: String,
    runtime_turn_id: String,
    captured_at: String,
    logical_cycle_id: String,
    segment_entry: SegmentEntryInputV1,
}

impl FirstAdmissionInputV1 {
    /// Creates immutable first-admission input after checking the exact raw-hook digest and text.
    ///
    /// # Errors
    /// Returns an error for a raw-hook hash mismatch or blank/NUL-containing text.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        prompt: impl Into<String>,
        raw_hook_input: impl Into<Vec<u8>>,
        raw_hook_input_sha256: Sha256Digest,
        origin_repository_root: impl Into<String>,
        root_logical_agent_id: impl Into<String>,
        runtime_session_id: impl Into<String>,
        runtime_turn_id: impl Into<String>,
        captured_at: impl Into<String>,
        logical_cycle_id: impl Into<String>,
        segment_entry: SegmentEntryInputV1,
    ) -> Result<Self, FirstAdmissionInputError> {
        let value = Self {
            prompt: prompt.into(),
            raw_hook_input: raw_hook_input.into(),
            raw_hook_input_sha256,
            origin_repository_root: origin_repository_root.into(),
            root_logical_agent_id: root_logical_agent_id.into(),
            runtime_session_id: runtime_session_id.into(),
            runtime_turn_id: runtime_turn_id.into(),
            captured_at: captured_at.into(),
            logical_cycle_id: logical_cycle_id.into(),
            segment_entry,
        };
        if Sha256Digest::of_payload(&value.raw_hook_input) != value.raw_hook_input_sha256 {
            return Err(FirstAdmissionInputError::RawHookInputHashMismatch);
        }
        for (field, text) in [
            ("prompt", value.prompt.as_str()),
            ("repository_root", value.origin_repository_root.as_str()),
            ("root_logical_agent_id", value.root_logical_agent_id.as_str()),
            ("runtime_session_id", value.runtime_session_id.as_str()),
            ("runtime_turn_id", value.runtime_turn_id.as_str()),
            ("captured_at", value.captured_at.as_str()),
            ("logical_cycle_id", value.logical_cycle_id.as_str()),
        ] {
            if text.trim().is_empty() {
                return Err(FirstAdmissionInputError::Blank(field));
            }
            if text.contains('\0') {
                return Err(FirstAdmissionInputError::Nul(field));
            }
        }
        Ok(value)
    }
}

/// Invalid verified input supplied to the first-admission use case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstAdmissionInputError {
    /// Exact raw hook bytes did not match the supplied canonical digest.
    RawHookInputHashMismatch,
    /// A required text field was empty or whitespace only.
    Blank(&'static str),
    /// A required text field contained NUL.
    Nul(&'static str),
}

impl fmt::Display for FirstAdmissionInputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RawHookInputHashMismatch => formatter.write_str("raw hook input hash mismatch"),
            Self::Blank(field) => write!(formatter, "{field} must not be blank"),
            Self::Nul(field) => write!(formatter, "{field} must not contain NUL"),
        }
    }
}

impl std::error::Error for FirstAdmissionInputError {}

/// Constructs the deterministic first-admission bundle and persists it atomically.
pub struct FirstAdmissionService {
    store: Box<dyn ProjectHistoryStore>,
}

impl FirstAdmissionService {
    /// Creates the use case from its outbound project-history store.
    #[must_use]
    pub fn new(store: impl ProjectHistoryStore + 'static) -> Self {
        Self { store: Box::new(store) }
    }

    /// Constructs E1/E2/E3 from exact verified inputs and commits the complete origin bundle.
    ///
    /// # Errors
    /// Returns an input/domain/store error, or an exact readback mismatch after commit.
    pub fn commit(
        &self,
        input: &FirstAdmissionInputV1,
    ) -> FirstAdmissionServiceResult<FirstAdmissionCommitReceipt> {
        if Sha256Digest::of_payload(&input.raw_hook_input) != input.raw_hook_input_sha256 {
            return Err(FirstAdmissionServiceError::Input(
                FirstAdmissionInputError::RawHookInputHashMismatch,
            ));
        }
        let candidate = build_bundle(input)?;
        let receipt = self.store.commit_first_admission(&candidate)?;
        if receipt.bundle() != &candidate || receipt.head() != candidate.head() {
            return Err(FirstAdmissionServiceError::ExactReadbackMismatch);
        }
        let stored = self.store.read_first_admission(candidate.project_id())?;
        if stored.complete_bundle() != Some(&candidate) {
            return Err(FirstAdmissionServiceError::ExactReadbackMismatch);
        }
        Ok(receipt)
    }
}

fn build_bundle(
    input: &FirstAdmissionInputV1,
) -> Result<FirstAdmissionBundleV1, ProjectHistoryError> {
    let ids = FirstAdmissionIdsV1::derive(
        &input.runtime_session_id,
        &input.runtime_turn_id,
        &input.logical_cycle_id,
    )?;
    let payloads = [
        FirstAdmissionPayloadV1::project_registered(
            &input.prompt,
            input.raw_hook_input_sha256,
            &input.origin_repository_root,
            &input.root_logical_agent_id,
        )?
        .encode(),
        FirstAdmissionPayloadV1::formal_session_observed(ids.boundary_id())?.encode(),
        FirstAdmissionPayloadV1::logical_cycle_opened(input.segment_entry.clone()).encode(),
    ];
    let reducers = [
        FirstAdmissionReducerInputV1::project_registered(ids.project_id())?,
        FirstAdmissionReducerInputV1::formal_session_observed(
            ids.project_id(),
            &input.runtime_session_id,
        )?,
        FirstAdmissionReducerInputV1::logical_cycle_opened(
            ids.project_id(),
            &input.runtime_session_id,
            &input.logical_cycle_id,
            ids.origin_segment_id(),
            input.segment_entry.clone(),
        )?,
    ];
    let genesis = ProjectHistoryStateV1::genesis();
    let registered = genesis.apply(ids.project_id(), &reducers[0])?;
    let session_observed = registered.apply(ids.project_id(), &reducers[1])?;
    let cycle_opened = session_observed.apply(ids.project_id(), &reducers[2])?;
    let states = [genesis, registered, session_observed, cycle_opened];
    let state_hashes = [
        states[0].digest(ids.project_id())?,
        states[1].digest(ids.project_id())?,
        states[2].digest(ids.project_id())?,
        states[3].digest(ids.project_id())?,
    ];
    let runtime_session = ProvenanceRef::Known(input.runtime_session_id.clone());
    let runtime_turn = ProvenanceRef::Known(input.runtime_turn_id.clone());
    let events = [
        ProjectEventHashInputV1 {
            event_id: ids.project_registered_event_id(),
            project_order: 1,
            event_kind: FirstAdmissionEventKind::ProjectRegistered,
            captured_at: &input.captured_at,
            runtime_session: &runtime_session,
            runtime_turn: &runtime_turn,
            logical_cycle_id: None,
            segment_id: None,
            before_state_hash: state_hashes[0],
            after_state_hash: state_hashes[1],
            payload: &payloads[0],
        },
        ProjectEventHashInputV1 {
            event_id: ids.formal_session_observed_event_id(),
            project_order: 2,
            event_kind: FirstAdmissionEventKind::FormalSessionObserved,
            captured_at: &input.captured_at,
            runtime_session: &runtime_session,
            runtime_turn: &runtime_turn,
            logical_cycle_id: None,
            segment_id: None,
            before_state_hash: state_hashes[1],
            after_state_hash: state_hashes[2],
            payload: &payloads[1],
        },
        ProjectEventHashInputV1 {
            event_id: ids.logical_cycle_opened_event_id(),
            project_order: 3,
            event_kind: FirstAdmissionEventKind::LogicalCycleOpened,
            captured_at: &input.captured_at,
            runtime_session: &runtime_session,
            runtime_turn: &runtime_turn,
            logical_cycle_id: Some(&input.logical_cycle_id),
            segment_id: Some(ids.origin_segment_id()),
            before_state_hash: state_hashes[2],
            after_state_hash: state_hashes[3],
            payload: &payloads[2],
        },
    ];
    FirstAdmissionBundleV1::new(
        ids.project_id(),
        &events,
        [&reducers[0], &reducers[1], &reducers[2]],
        [&states[0], &states[1], &states[2], &states[3]],
    )
}

/// First-admission use-case failure.
#[derive(Debug)]
pub enum FirstAdmissionServiceError {
    /// Verified application input was internally inconsistent.
    Input(FirstAdmissionInputError),
    /// Domain construction or reducer validation failed.
    Domain(ProjectHistoryError),
    /// Project-history persistence failed.
    Store(ProjectHistoryStoreError),
    /// Post-commit strict readback differed from the deterministic candidate.
    ExactReadbackMismatch,
}

impl From<ProjectHistoryError> for FirstAdmissionServiceError {
    fn from(error: ProjectHistoryError) -> Self {
        Self::Domain(error)
    }
}

impl From<ProjectHistoryStoreError> for FirstAdmissionServiceError {
    fn from(error: ProjectHistoryStoreError) -> Self {
        Self::Store(error)
    }
}

impl fmt::Display for FirstAdmissionServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(error) => write!(formatter, "first-admission input is invalid: {error}"),
            Self::Domain(error) => write!(formatter, "first-admission domain failed: {error}"),
            Self::Store(error) => write!(formatter, "project-history store failed: {error}"),
            Self::ExactReadbackMismatch => {
                formatter.write_str("first-admission exact readback mismatch")
            }
        }
    }
}

impl std::error::Error for FirstAdmissionServiceError {}

/// First-admission use-case result.
pub type FirstAdmissionServiceResult<T> = Result<T, FirstAdmissionServiceError>;
