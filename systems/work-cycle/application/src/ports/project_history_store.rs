//! Outbound project-history persistence contracts.

use std::fmt;

use ody_domain::project_history::{
    FirstAdmissionBundleV1, FirstAdmissionHeadV1, FirstAdmissionStoredV1, LifecycleEventV1,
    ProjectHistoryLifecycleV1,
};

/// Whether an atomic first-admission commit appended or matched exact stored bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstAdmissionCommitDisposition {
    /// The complete first-admission bundle was appended atomically.
    Appended,
    /// The complete first-admission bundle was already present byte-for-byte.
    AlreadyPresent,
}

/// Exact first-admission receipt returned after transactional readback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstAdmissionCommitReceipt {
    disposition: FirstAdmissionCommitDisposition,
    bundle: FirstAdmissionBundleV1,
}

impl FirstAdmissionCommitReceipt {
    /// Creates a receipt from adapter-validated stored values.
    #[must_use]
    pub const fn new(
        disposition: FirstAdmissionCommitDisposition,
        bundle: FirstAdmissionBundleV1,
    ) -> Self {
        Self { disposition, bundle }
    }

    /// Returns whether the operation appended or matched exact stored bytes.
    #[must_use]
    pub const fn disposition(&self) -> FirstAdmissionCommitDisposition {
        self.disposition
    }

    /// Returns the complete validated origin bundle read back by the adapter.
    #[must_use]
    pub const fn bundle(&self) -> &FirstAdmissionBundleV1 {
        &self.bundle
    }

    /// Returns the exact origin head covered by this receipt.
    #[must_use]
    pub fn head(&self) -> FirstAdmissionHeadV1 {
        self.bundle.head()
    }
}

/// Whether one lifecycle event appended or matched exact stored bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleCommitDisposition {
    /// The event was appended to the project event chain.
    Appended,
    /// The same event was already present byte-for-byte.
    AlreadyPresent,
}

/// Exact lifecycle-event receipt returned after transactional readback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleCommitReceipt {
    disposition: LifecycleCommitDisposition,
    event: LifecycleEventV1,
    lifecycle: ProjectHistoryLifecycleV1,
}

impl LifecycleCommitReceipt {
    /// Creates a receipt from adapter-validated stored values.
    #[must_use]
    pub const fn new(
        disposition: LifecycleCommitDisposition,
        event: LifecycleEventV1,
        lifecycle: ProjectHistoryLifecycleV1,
    ) -> Self {
        Self { disposition, event, lifecycle }
    }

    /// Returns whether the operation appended or replayed exactly.
    #[must_use]
    pub const fn disposition(&self) -> LifecycleCommitDisposition {
        self.disposition
    }

    /// Returns the exact stored lifecycle event.
    #[must_use]
    pub const fn event(&self) -> &LifecycleEventV1 {
        &self.event
    }

    /// Returns the strictly replayed durable lifecycle after the operation.
    #[must_use]
    pub const fn lifecycle(&self) -> &ProjectHistoryLifecycleV1 {
        &self.lifecycle
    }
}

/// Stable high-level classification of a project-history store failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectHistoryStoreErrorKind {
    /// The same admission boundary was reused with a different logical-cycle bundle.
    FirstAdmissionBundleConflict,
    /// An existing event identity had different immutable bytes.
    ConflictingReplay,
    /// The expected project-history head was stale or non-genesis.
    StaleHead,
    /// The requested transition was not legal for the validated stored state.
    IllegalTransition,
    /// Stored schema, event, head, state, or projection integrity failed.
    Integrity,
    /// The underlying storage operation failed.
    Storage,
}

/// Persistence failure with a stable kind and adapter detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectHistoryStoreError {
    kind: ProjectHistoryStoreErrorKind,
    detail: String,
}

impl ProjectHistoryStoreError {
    /// Creates an adapter failure without leaking adapter-specific error types.
    #[must_use]
    pub fn new(kind: ProjectHistoryStoreErrorKind, detail: impl Into<String>) -> Self {
        Self { kind, detail: detail.into() }
    }

    /// Returns the stable failure classification.
    #[must_use]
    pub const fn kind(&self) -> ProjectHistoryStoreErrorKind {
        self.kind
    }

    /// Returns adapter detail suitable for diagnostics.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for ProjectHistoryStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for ProjectHistoryStoreError {}

/// Project-history port result.
pub type ProjectHistoryStoreResult<T> = Result<T, ProjectHistoryStoreError>;

/// Read-only access to strictly validated project-history origins.
pub trait ProjectHistoryReader: Send + Sync {
    /// Reads all validated project identities in deterministic store order.
    ///
    /// # Errors
    /// Returns an integrity or storage error without partial/fallback identities.
    fn read_project_ids(&self) -> ProjectHistoryStoreResult<Vec<String>>;

    /// Opens one vacant or complete first-admission view through strict domain replay.
    ///
    /// # Errors
    /// Returns an integrity or storage error rather than externally supplied state snapshots.
    fn read_first_admission(
        &self,
        project_id: &str,
    ) -> ProjectHistoryStoreResult<FirstAdmissionStoredV1>;

    /// Replays the complete lifecycle from its exact first admission and later events.
    ///
    /// # Errors
    /// Returns an integrity or storage error without trusting an external state snapshot.
    fn read_lifecycle(
        &self,
        project_id: &str,
    ) -> ProjectHistoryStoreResult<ProjectHistoryLifecycleV1>;
}

/// Atomic first-admission persistence extending the read-only contract.
pub trait ProjectHistoryStore: ProjectHistoryReader {
    /// Atomically commits E1/E2/E3, the origin head, and all five projections.
    ///
    /// Exact replay must return the original validated bundle as `AlreadyPresent`. Any conflict,
    /// stale head, partial write, or failed readback returns an error with no new mutation.
    ///
    /// # Errors
    /// Returns a typed conflict, stale-head, transition, integrity, or storage error.
    fn commit_first_admission(
        &self,
        bundle: &FirstAdmissionBundleV1,
    ) -> ProjectHistoryStoreResult<FirstAdmissionCommitReceipt>;

    /// Atomically appends one exact lifecycle event or returns its exact stored replay.
    ///
    /// Exact replay is resolved before stale-head validation. A new event must be the next legal
    /// event for the strictly replayed durable lifecycle and must be read back exactly.
    ///
    /// # Errors
    /// Returns a typed conflict, stale-head, transition, integrity, or storage error.
    fn commit_lifecycle_event(
        &self,
        event: &LifecycleEventV1,
    ) -> ProjectHistoryStoreResult<LifecycleCommitReceipt>;
}
