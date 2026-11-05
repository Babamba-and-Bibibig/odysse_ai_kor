use std::num::NonZeroU64;

use crate::canonical_evidence::Sha256Digest;
use crate::project_history::{CanonicalAnchorV1, CanonicalDatabaseIdentityV1};

use super::{ProjectReportValidationError, validate_text};

const ADOPTION_SNAPSHOT_DOMAIN: &[u8] = b"xavi.project-report-adoption-snapshot.v1";
const ADOPTION_SNAPSHOT_VERSION: u16 = 1;

/// Exact nonempty canonical database head admitted into one logical report snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptedCycleHead {
    database: CanonicalDatabaseIdentityV1,
    head: CanonicalAnchorV1,
}

impl AdoptedCycleHead {
    /// Creates one already-validated canonical database/head pair.
    #[must_use]
    pub const fn new(database: CanonicalDatabaseIdentityV1, head: CanonicalAnchorV1) -> Self {
        Self { database, head }
    }

    /// Returns the exact canonical database identity.
    #[must_use]
    pub const fn database(&self) -> &CanonicalDatabaseIdentityV1 {
        &self.database
    }

    /// Returns the exact last canonical anchor observed for the nonempty cycle.
    #[must_use]
    pub const fn head(&self) -> &CanonicalAnchorV1 {
        &self.head
    }
}

/// Read-only whole-cycle adoption boundary for one Stage 9 projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdoptionSnapshot {
    boundary: Stage9ReportBoundary,
    cycle_heads: Vec<AdoptedCycleHead>,
    logical_snapshot_hash: Sha256Digest,
}

impl AdoptionSnapshot {
    /// Creates one deterministic snapshot from every nonempty canonical cycle and its exact head.
    ///
    /// Input order is normalized by canonical cycle identity before hashing.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty cycle set, duplicate identities, a missing triggering cycle,
    /// or a triggering cutoff ahead of the observed whole-cycle head.
    pub fn new(
        boundary: Stage9ReportBoundary,
        mut cycle_heads: Vec<AdoptedCycleHead>,
    ) -> Result<Self, ProjectReportValidationError> {
        if cycle_heads.is_empty() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "adoption snapshot requires at least one nonempty canonical cycle",
            ));
        }
        cycle_heads
            .sort_by(|left, right| left.database().cycle_id().cmp(right.database().cycle_id()));
        if cycle_heads
            .windows(2)
            .any(|pair| pair[0].database().cycle_id() == pair[1].database().cycle_id())
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "adoption snapshot contains duplicate canonical cycle identities",
            ));
        }
        let triggering_head = cycle_heads
            .iter()
            .find(|candidate| candidate.database().cycle_id() == boundary.triggering_cycle_id())
            .ok_or(ProjectReportValidationError::InvalidHierarchy(
                "adoption snapshot omits the triggering canonical cycle",
            ))?;
        if boundary.cutoff().cycle_order() > triggering_head.head().cycle_order()
            || (boundary.cutoff().cycle_order() == triggering_head.head().cycle_order()
                && boundary.cutoff() != triggering_head.head())
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "Stage 9 cutoff differs from the adopted triggering-cycle head",
            ));
        }
        let logical_snapshot_hash = adoption_snapshot_hash(&cycle_heads)?;
        Ok(Self { boundary, cycle_heads, logical_snapshot_hash })
    }

    /// Returns the exact Stage 9 canonical and project-history boundary.
    #[must_use]
    pub const fn boundary(&self) -> &Stage9ReportBoundary {
        &self.boundary
    }

    /// Returns exact nonempty cycle heads in canonical cycle-identity order.
    #[must_use]
    pub fn cycle_heads(&self) -> &[AdoptedCycleHead] {
        &self.cycle_heads
    }

    /// Returns the deterministic hash of the sorted database identities and exact last anchors.
    #[must_use]
    pub const fn logical_snapshot_hash(&self) -> Sha256Digest {
        self.logical_snapshot_hash
    }
}

fn adoption_snapshot_hash(
    cycle_heads: &[AdoptedCycleHead],
) -> Result<Sha256Digest, ProjectReportValidationError> {
    let mut encoded = Vec::new();
    append_field(&mut encoded, ADOPTION_SNAPSHOT_DOMAIN)?;
    append_field(&mut encoded, &ADOPTION_SNAPSHOT_VERSION.to_be_bytes())?;
    append_field(
        &mut encoded,
        &u64::try_from(cycle_heads.len())
            .map_err(|_| {
                ProjectReportValidationError::InvalidHierarchy(
                    "adoption snapshot cycle count exceeds u64",
                )
            })?
            .to_be_bytes(),
    )?;
    for cycle in cycle_heads {
        let mut item = Vec::new();
        append_field(&mut item, &cycle.database().application_id().to_be_bytes())?;
        append_field(&mut item, &cycle.database().user_version().to_be_bytes())?;
        append_field(&mut item, cycle.database().cycle_id().as_bytes())?;
        append_field(&mut item, &cycle.head().encode())?;
        append_field(&mut encoded, &item)?;
    }
    Ok(Sha256Digest::of_payload(&encoded))
}

fn append_field(target: &mut Vec<u8>, field: &[u8]) -> Result<(), ProjectReportValidationError> {
    let length = u64::try_from(field.len()).map_err(|_| {
        ProjectReportValidationError::InvalidHierarchy("adoption snapshot field length exceeds u64")
    })?;
    target.extend_from_slice(&length.to_be_bytes());
    target.extend_from_slice(field);
    Ok(())
}

/// Exact canonical and project-history boundaries used to build one Stage 9 projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9ReportBoundary {
    triggering_cycle_id: String,
    cutoff: CanonicalAnchorV1,
    history_cutoff: ProjectHistoryReportCutoff,
}

impl Stage9ReportBoundary {
    /// Creates a boundary for one triggering cycle, canonical cutoff, and history prefix.
    ///
    /// # Errors
    ///
    /// Returns an error when the triggering cycle identity is blank or contains NUL.
    pub fn new(
        triggering_cycle_id: impl Into<String>,
        cutoff: CanonicalAnchorV1,
        history_cutoff: ProjectHistoryReportCutoff,
    ) -> Result<Self, ProjectReportValidationError> {
        let triggering_cycle_id = triggering_cycle_id.into();
        validate_text("triggering_cycle_id", &triggering_cycle_id)?;
        Ok(Self { triggering_cycle_id, cutoff, history_cutoff })
    }

    /// Returns the triggering logical-cycle identity.
    #[must_use]
    pub fn triggering_cycle_id(&self) -> &str {
        &self.triggering_cycle_id
    }

    /// Returns the exact canonical projection cutoff.
    #[must_use]
    pub const fn cutoff(&self) -> &CanonicalAnchorV1 {
        &self.cutoff
    }

    /// Returns the exact project-history prefix frozen for this projection.
    #[must_use]
    pub const fn history_cutoff(&self) -> ProjectHistoryReportCutoff {
        self.history_cutoff
    }
}

/// Exact project-history head frozen before the Stage 9 projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectHistoryReportCutoff {
    order: NonZeroU64,
    event_hash: Sha256Digest,
    state_hash: Sha256Digest,
}

impl ProjectHistoryReportCutoff {
    /// Creates an exact project-history cutoff.
    #[must_use]
    pub const fn new(
        order: NonZeroU64,
        event_hash: Sha256Digest,
        state_hash: Sha256Digest,
    ) -> Self {
        Self { order, event_hash, state_hash }
    }

    /// Returns the project event order.
    #[must_use]
    pub const fn order(self) -> NonZeroU64 {
        self.order
    }

    /// Returns the project event hash.
    #[must_use]
    pub const fn event_hash(self) -> Sha256Digest {
        self.event_hash
    }

    /// Returns the project reducer-state hash.
    #[must_use]
    pub const fn state_hash(self) -> Sha256Digest {
        self.state_hash
    }
}
