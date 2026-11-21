//! Reconciles one immutable Stage 9 publication with durable project history.

use std::fmt;

use ody_domain::project_history::{
    CanonicalAnchorV1, LifecycleEventKindV1, LifecycleEventV1, ProjectHistoryLifecycleError,
    ProjectHistoryLifecycleV1, Stage9ArtifactSetV1, Stage9PublicationInputV1,
};

use crate::ports::project_history_store::{
    LifecycleCommitReceipt, ProjectHistoryStore, ProjectHistoryStoreError,
};

/// Exact values frozen after canonical Stage 9 report close.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9PublicationCommitInputV1 {
    captured_at: String,
    runtime_session_id: String,
    runtime_turn_id: String,
    artifact_set: Stage9ArtifactSetV1,
    report_close_anchor: CanonicalAnchorV1,
    inputs: Vec<Stage9PublicationInputV1>,
}

impl Stage9PublicationCommitInputV1 {
    /// Creates one publication commit input; the domain validates every frozen value.
    #[must_use]
    pub fn new(
        captured_at: impl Into<String>,
        runtime_session_id: impl Into<String>,
        runtime_turn_id: impl Into<String>,
        artifact_set: Stage9ArtifactSetV1,
        report_close_anchor: CanonicalAnchorV1,
        inputs: Vec<Stage9PublicationInputV1>,
    ) -> Self {
        Self {
            captured_at: captured_at.into(),
            runtime_session_id: runtime_session_id.into(),
            runtime_turn_id: runtime_turn_id.into(),
            artifact_set,
            report_close_anchor,
            inputs,
        }
    }
}

/// Coordinates exact Stage 9 publication append and replay over one project-history store.
pub struct ProjectHistoryPublicationService {
    store: Box<dyn ProjectHistoryStore>,
}

impl ProjectHistoryPublicationService {
    /// Reconciles a canonical transition first committed by the dedicated transition service.
    /// The caller supplies the verified full prefix, not a caller-authored anchor.
    pub fn reconcile_report_revision(
        &self, project_id: &str,
        records: &[crate::ports::canonical_evidence_store::StoredCanonicalSource],
        transition_id: &str, anchor: CanonicalAnchorV1,
    ) -> ProjectHistoryPublicationResult<()> {
        let lifecycle = self.store.read_lifecycle(project_id)?;
        let Some(event) =
            Self::prepare_report_revision(&lifecycle, records, transition_id, anchor)?
        else {
            return Ok(());
        };
        self.commit_and_verify(&event)?;
        Ok(())
    }
    /// Prepare the exact revision event without writing History, so a later reporter
    /// can freeze its input against the same projected state as reconciliation.
    pub fn prepare_report_revision(lifecycle:&ProjectHistoryLifecycleV1,
        records:&[crate::ports::canonical_evidence_store::StoredCanonicalSource],
        transition_id:&str,anchor:CanonicalAnchorV1) -> ProjectHistoryPublicationResult<Option<LifecycleEventV1>> {
        let position = records.iter().position(|row| row.source().record_id() == transition_id)
            .ok_or(ProjectHistoryPublicationError::ExistingBoundaryMismatch)?;
        let row = &records[position];
        if !super::stage_transition::is_record(row)
            || super::stage_transition::validate_record(row, &records[..position]).is_err()
            || anchor.record_id() != transition_id || anchor.cycle_order() != row.order().get()
            || anchor.envelope_hash() != row.source().envelope_hash()
            || anchor.after_state_hash() != row.after_state().digest()
        { return Err(ProjectHistoryPublicationError::ExistingBoundaryMismatch); }
        let mut prefix = ody_domain::project_history_hash::CanonicalPrefixV1::genesis(
            ody_domain::project_history::CANONICAL_EVIDENCE_APPLICATION_ID_V1,
            ody_domain::project_history::CANONICAL_EVIDENCE_USER_VERSION_V1,
            row.source().cycle_id()).map_err(|_| ProjectHistoryPublicationError::ExistingBoundaryMismatch)?;
        for source in &records[..=position] {
            let action = source.action().map(|action| action.encode());
            prefix = prefix.advance(&ody_domain::project_history_hash::CanonicalPrefixRecordV1::new(
                source.order().get(), source.source().record_id(), source.source().envelope_hash(),
                source.before_state().digest(), source.after_state().digest(), action.as_deref())
                .map_err(|_| ProjectHistoryPublicationError::ExistingBoundaryMismatch)?)
                .map_err(|_| ProjectHistoryPublicationError::ExistingBoundaryMismatch)?;
        }
        if anchor.prefix_digest_version() != 1 || anchor.prefix_digest() != prefix.digest() {
            return Err(ProjectHistoryPublicationError::ExistingBoundaryMismatch);
        }
        if let Some(existing) = lifecycle.events().iter().find(|event|
            event.logical_cycle_id() == Some(row.source().cycle_id())
                && event.report_revision_anchor().is_some_and(|old| old.record_id() == transition_id)) {
            if existing.report_revision_anchor() != Some(&anchor) {
                return Err(ProjectHistoryPublicationError::ExistingBoundaryMismatch);
            }
            return Ok(None);
        }
        if lifecycle.phase() == ody_domain::project_history::LifecyclePhaseV1::Active {
            return Ok(None);
        }
        if lifecycle.stage9_snapshots().last().is_none_or(|snapshot|
            snapshot.triggering_cycle_id() != row.source().cycle_id())
        { return Err(ProjectHistoryPublicationError::ExistingBoundaryMismatch); }
        let event = lifecycle.reopen_report(row.source().captured_at(),
            row.source().runtime().runtime_session_ref().value().ok_or(ProjectHistoryPublicationError::ExistingBoundaryMismatch)?,
            row.source().runtime().runtime_turn_ref().value().ok_or(ProjectHistoryPublicationError::ExistingBoundaryMismatch)?,
            anchor)?;
        Ok(Some(event))
    }

    /// Creates the publication reconciliation use case.
    #[must_use]
    pub fn new(store: impl ProjectHistoryStore + 'static) -> Self {
        Self { store: Box::new(store) }
    }

    /// Appends or exactly replays one `Stage9ProjectionPublished` event.
    ///
    /// Existing publication identity and canonical report-close boundaries are checked before a
    /// new append is attempted. Reusing either boundary with changed immutable bytes fails without
    /// calling the lifecycle writer.
    ///
    /// # Errors
    /// Returns an error for changed boundary fields, an illegal domain transition, or store
    /// read/write/readback failure.
    pub fn reconcile(
        &self,
        project_id: &str,
        input: &Stage9PublicationCommitInputV1,
    ) -> ProjectHistoryPublicationResult<LifecycleCommitReceipt> {
        let lifecycle = self.store.read_lifecycle(project_id)?;
        if let Some(event) = exact_existing_publication(&lifecycle, input)? {
            return self.commit_and_verify(&event);
        }
        let event = build_publication(&lifecycle, input)?;
        self.commit_and_verify(&event)
    }

    fn commit_and_verify(
        &self,
        event: &LifecycleEventV1,
    ) -> ProjectHistoryPublicationResult<LifecycleCommitReceipt> {
        let receipt = self.store.commit_lifecycle_event(event)?;
        let exact_event = receipt.event().encode() == event.encode();
        let event_is_present = receipt.lifecycle().events().iter().any(|stored| {
            stored.event_id() == event.event_id() && stored.encode() == event.encode()
        });
        if !exact_event || !event_is_present {
            return Err(ProjectHistoryPublicationError::ExactReadbackMismatch);
        }
        Ok(receipt)
    }
}

fn exact_existing_publication(
    lifecycle: &ProjectHistoryLifecycleV1,
    input: &Stage9PublicationCommitInputV1,
) -> ProjectHistoryPublicationResult<Option<LifecycleEventV1>> {
    let mut before = ProjectHistoryLifecycleV1::from_first_admission(lifecycle.first_admission())?;
    let mut publication_index = 0;
    let current_epoch = lifecycle.events().iter().rposition(|event|
        event.kind() == LifecycleEventKindV1::ReportRevisionOpened);
    for (event_index, stored) in lifecycle.events().iter().enumerate() {
        if stored.kind() == LifecycleEventKindV1::Stage9ProjectionPublished {
            let snapshot = lifecycle
                .stage9_snapshots()
                .get(publication_index)
                .ok_or(ProjectHistoryPublicationError::ExactReadbackMismatch)?;
            publication_index += 1;
            let same_publication_id = current_epoch.is_none_or(|start| event_index > start)
                && snapshot.inputs() == input.inputs.as_slice()
                && snapshot.artifact_set().asset_version() == input.artifact_set.asset_version();
            let same_report_close = snapshot.report_close_anchor() == &input.report_close_anchor;
            if same_publication_id || same_report_close {
                let exact = stored.captured_at() == input.captured_at.as_str()
                    && stored.runtime_session_id() == input.runtime_session_id.as_str()
                    && stored.runtime_turn_id() == input.runtime_turn_id.as_str()
                    && snapshot.artifact_set() == &input.artifact_set
                    && snapshot.report_close_anchor() == &input.report_close_anchor
                    && snapshot.inputs() == input.inputs.as_slice();
                return if exact {
                    Ok(Some(stored.clone()))
                } else {
                    Err(ProjectHistoryPublicationError::ExistingBoundaryMismatch)
                };
            }
        }
        before = before.replay_stored(stored)?.into_lifecycle();
    }
    Ok(None)
}

fn build_publication(
    lifecycle: &ProjectHistoryLifecycleV1,
    input: &Stage9PublicationCommitInputV1,
) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
    lifecycle.publish_stage9(
        &input.captured_at,
        &input.runtime_session_id,
        &input.runtime_turn_id,
        input.artifact_set.clone(),
        input.report_close_anchor.clone(),
        input.inputs.clone(),
    )
}

/// Failure to reconcile one Stage 9 project-history publication.
#[derive(Debug)]
pub enum ProjectHistoryPublicationError {
    /// Strict lifecycle construction or replay failed.
    Domain(ProjectHistoryLifecycleError),
    /// Durable project-history access failed.
    Store(ProjectHistoryStoreError),
    /// An existing publication identity or report-close boundary has different immutable bytes.
    ExistingBoundaryMismatch,
    /// A store receipt did not preserve the exact event and replayed lifecycle bytes.
    ExactReadbackMismatch,
}

impl From<ProjectHistoryLifecycleError> for ProjectHistoryPublicationError {
    fn from(error: ProjectHistoryLifecycleError) -> Self {
        Self::Domain(error)
    }
}

impl From<ProjectHistoryStoreError> for ProjectHistoryPublicationError {
    fn from(error: ProjectHistoryStoreError) -> Self {
        Self::Store(error)
    }
}

impl fmt::Display for ProjectHistoryPublicationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(error) => write!(formatter, "project-history publication failed: {error}"),
            Self::Store(error) => write!(formatter, "project-history store failed: {error}"),
            Self::ExistingBoundaryMismatch => formatter.write_str(
                "existing Stage 9 publication boundary differs from exact supplied input",
            ),
            Self::ExactReadbackMismatch => {
                formatter.write_str("project-history publication exact readback mismatch")
            }
        }
    }
}

impl std::error::Error for ProjectHistoryPublicationError {}

/// Stage 9 project-history publication result.
pub type ProjectHistoryPublicationResult<T> = Result<T, ProjectHistoryPublicationError>;
