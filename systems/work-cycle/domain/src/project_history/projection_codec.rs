//! Strict bytes for one immutable first-admission projection row.
use super::{
    ANCHOR_ROLE_SEGMENT_ENTRY, CODEC_VERSION, FieldReader, ProjectHistoryError, decode_digest,
    decode_optional_text, decode_text, decode_u64, encode_fields, ensure_canonical, expect_u16,
};
use crate::canonical_evidence::Sha256Digest;
use crate::project_history::{Stage9PublicationInputV1, Stage9SnapshotV1};

const PROJECT_DOMAIN: &[u8] = b"xavi.project-history-project-projection.v1";
const SESSION_DOMAIN: &[u8] = b"xavi.project-history-formal-session-projection.v1";
const CYCLE_DOMAIN: &[u8] = b"xavi.project-history-logical-work-cycle-projection.v1";
const SEGMENT_DOMAIN: &[u8] = b"xavi.project-history-cycle-session-segment-projection.v1";
const ANCHOR_DOMAIN: &[u8] = b"xavi.project-history-canonical-anchor-projection.v1";
const STAGE9_PUBLICATION_DOMAIN: &[u8] = b"xavi.project-history-stage9-publication-projection.v1";
const STAGE9_INPUT_DOMAIN: &[u8] = b"xavi.project-history-stage9-input-projection.v1";

/// One of the five immutable first-admission projection families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FirstAdmissionProjectionKindV1 {
    /// The registered project row.
    Project,
    /// The first formal runtime-session row.
    FormalSession,
    /// The first logical-work-cycle row.
    LogicalWorkCycle,
    /// The origin cycle-session-segment row.
    CycleSessionSegment,
    /// The origin segment's canonical entry-anchor row.
    CanonicalAnchor,
    /// One immutable Stage 9 publication row.
    Stage9Publication,
    /// One ordered immutable Stage 9 publication-input row.
    Stage9PublicationInput,
}

impl FirstAdmissionProjectionKindV1 {
    const fn domain(self) -> &'static [u8] {
        match self {
            Self::Project => PROJECT_DOMAIN,
            Self::FormalSession => SESSION_DOMAIN,
            Self::LogicalWorkCycle => CYCLE_DOMAIN,
            Self::CycleSessionSegment => SEGMENT_DOMAIN,
            Self::CanonicalAnchor => ANCHOR_DOMAIN,
            Self::Stage9Publication => STAGE9_PUBLICATION_DOMAIN,
            Self::Stage9PublicationInput => STAGE9_INPUT_DOMAIN,
        }
    }

    fn from_domain(domain: &[u8]) -> Option<Self> {
        match domain {
            PROJECT_DOMAIN => Some(Self::Project),
            SESSION_DOMAIN => Some(Self::FormalSession),
            CYCLE_DOMAIN => Some(Self::LogicalWorkCycle),
            SEGMENT_DOMAIN => Some(Self::CycleSessionSegment),
            ANCHOR_DOMAIN => Some(Self::CanonicalAnchor),
            STAGE9_PUBLICATION_DOMAIN => Some(Self::Stage9Publication),
            STAGE9_INPUT_DOMAIN => Some(Self::Stage9PublicationInput),
            _ => None,
        }
    }
}

/// One sealed projection row represented by its validated exact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstAdmissionProjectionV1 {
    kind: FirstAdmissionProjectionKindV1,
    bytes: Vec<u8>,
}

/// Typed SQL columns paired with one exact immutable projection BLOB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectHistoryProjectionColumnsV1 {
    /// Registered project projection columns.
    Project {
        /// Stable project identity.
        project_id: String,
        /// Exact `ProjectRegistered` event identity.
        registered_event_id: String,
    },
    /// Formal runtime-session projection columns.
    FormalSession {
        /// Stable project identity.
        project_id: String,
        /// Runtime session identity.
        runtime_session_id: String,
        /// Project-local session sequence.
        project_session_sequence: u64,
        /// Exact `FormalSessionObserved` event identity.
        first_observed_event_id: String,
    },
    /// Logical work-cycle projection columns.
    LogicalWorkCycle {
        /// Stable project identity.
        project_id: String,
        /// Logical cycle identity.
        logical_cycle_id: String,
        /// Project-local cycle sequence.
        project_cycle_sequence: u64,
        /// Exact `LogicalCycleOpened` event identity.
        opened_event_id: String,
    },
    /// Cycle/session segment projection columns.
    CycleSessionSegment {
        /// Stable project identity.
        project_id: String,
        /// Segment identity.
        segment_id: String,
        /// Owning logical cycle identity.
        logical_cycle_id: String,
        /// Observing runtime session identity.
        runtime_session_id: String,
        /// Session-local work sequence.
        session_work_sequence: u64,
        /// Cycle-local segment sequence.
        cycle_segment_sequence: u64,
        /// Immediate predecessor segment for a continuation.
        continued_from_segment_id: Option<String>,
        /// Exact cycle-open or continuation event identity.
        opened_event_id: String,
    },
    /// Canonical segment-entry anchor projection columns.
    CanonicalAnchor {
        /// Stable project identity.
        project_id: String,
        /// Owning logical cycle identity.
        logical_cycle_id: String,
        /// Anchored segment identity.
        segment_id: String,
        /// Stable segment-entry anchor role code.
        anchor_role: u16,
        /// Exact canonical record identity.
        canonical_record_id: String,
        /// Canonical per-cycle record order.
        canonical_cycle_order: u64,
        /// Exact canonical envelope digest.
        canonical_envelope_hash: Sha256Digest,
        /// Canonical after-state digest.
        canonical_after_state_hash: Sha256Digest,
        /// Canonical prefix digest version.
        canonical_prefix_digest_version: u16,
        /// Canonical prefix digest through the entry record.
        canonical_prefix_digest: Sha256Digest,
        /// Exact project event that introduced the anchor.
        project_event_id: String,
    },
    /// Complete immutable Stage 9 publication projection columns.
    Stage9Publication {
        /// Stable project identity.
        project_id: String,
        /// Exact `Stage9ProjectionPublished` event identity.
        published_event_id: String,
        /// Complete validated publication snapshot.
        snapshot: Stage9SnapshotV1,
    },
    /// Complete ordered input row for one Stage 9 publication.
    Stage9PublicationInput {
        /// Stable project identity.
        project_id: String,
        /// Stable derived publication identity.
        publication_id: String,
        /// One-based order in the complete frozen input set.
        input_sequence: u64,
        /// Exact `Stage9ProjectionPublished` event identity.
        published_event_id: String,
        /// Complete validated publication input.
        input: Stage9PublicationInputV1,
    },
}

/// One immutable projection row with typed columns and exact v1 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectHistoryProjectionRowV1 {
    columns: ProjectHistoryProjectionColumnsV1,
    projection: FirstAdmissionProjectionV1,
}

impl ProjectHistoryProjectionRowV1 {
    pub(super) const fn new(
        columns: ProjectHistoryProjectionColumnsV1,
        projection: FirstAdmissionProjectionV1,
    ) -> Self {
        Self { columns, projection }
    }

    #[must_use]
    /// Returns the immutable projection family.
    pub const fn kind(&self) -> FirstAdmissionProjectionKindV1 {
        self.projection.kind()
    }

    #[must_use]
    /// Returns the typed SQL columns.
    pub const fn columns(&self) -> &ProjectHistoryProjectionColumnsV1 {
        &self.columns
    }

    #[must_use]
    /// Returns the exact immutable projection BLOB.
    pub fn bytes(&self) -> &[u8] {
        self.projection.bytes()
    }
}

impl FirstAdmissionProjectionV1 {
    /// Returns this row's fixed projection family.
    #[must_use]
    pub const fn kind(&self) -> FirstAdmissionProjectionKindV1 {
        self.kind
    }

    /// Returns the exact canonical row bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Strictly decodes one exact projection row.
    /// # Errors
    /// Rejects a wrong domain/version, field shape, width, value, order, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryError> {
        let mut reader = FieldReader::new(bytes);
        let kind = FirstAdmissionProjectionKindV1::from_domain(reader.field(1)?)
            .ok_or(ProjectHistoryError::InvalidEncoding)?;
        expect_u16(reader.field(2)?, CODEC_VERSION)?;
        let count = match kind {
            FirstAdmissionProjectionKindV1::Project => 2,
            FirstAdmissionProjectionKindV1::FormalSession
            | FirstAdmissionProjectionKindV1::LogicalWorkCycle => 4,
            FirstAdmissionProjectionKindV1::CycleSessionSegment => 8,
            FirstAdmissionProjectionKindV1::CanonicalAnchor => 11,
            FirstAdmissionProjectionKindV1::Stage9Publication => 3,
            FirstAdmissionProjectionKindV1::Stage9PublicationInput => 5,
        };
        let mut body = Vec::with_capacity(count);
        for tag in 3..u16::try_from(count + 3).map_err(|_| ProjectHistoryError::InvalidEncoding)? {
            body.push(reader.field(tag)?);
        }
        reader.finish()?;
        validate_body(kind, &body)?;
        let version = CODEC_VERSION.to_be_bytes();
        let mut fields = vec![kind.domain(), version.as_slice()];
        fields.extend_from_slice(&body);
        ensure_canonical(bytes, &encode_fields(&fields))?;
        Ok(Self { kind, bytes: bytes.to_vec() })
    }
}

pub(super) fn projection(
    kind: FirstAdmissionProjectionKindV1,
    body: &[&[u8]],
) -> FirstAdmissionProjectionV1 {
    let version = CODEC_VERSION.to_be_bytes();
    let mut fields: Vec<&[u8]> = Vec::with_capacity(body.len() + 2);
    fields.push(kind.domain());
    fields.push(&version);
    fields.extend_from_slice(body);
    FirstAdmissionProjectionV1 { kind, bytes: encode_fields(&fields) }
}

fn validate_body(
    kind: FirstAdmissionProjectionKindV1,
    fields: &[&[u8]],
) -> Result<(), ProjectHistoryError> {
    let valid = match kind {
        FirstAdmissionProjectionKindV1::Project => texts(fields, &[0, 1]),
        FirstAdmissionProjectionKindV1::FormalSession
        | FirstAdmissionProjectionKindV1::LogicalWorkCycle => {
            texts(fields, &[0, 1, 3]) && positive(fields[2])
        }
        FirstAdmissionProjectionKindV1::CycleSessionSegment => {
            texts(fields, &[0, 1, 2, 3, 7])
                && fields[4..6].iter().all(|field| positive(field))
                && decode_optional_text("continued_from_segment_id", fields[6]).is_ok()
        }
        FirstAdmissionProjectionKindV1::CanonicalAnchor => {
            texts(fields, &[0, 1, 2, 4, 10])
                && expect_u16(fields[3], ANCHOR_ROLE_SEGMENT_ENTRY).is_ok()
                && positive(fields[5])
                && fields[6..8].iter().all(|field| decode_digest(field).is_ok())
                && expect_u16(fields[8], CODEC_VERSION).is_ok()
                && decode_digest(fields[9]).is_ok()
        }
        FirstAdmissionProjectionKindV1::Stage9Publication => {
            texts(fields, &[0, 1]) && Stage9SnapshotV1::decode(fields[2]).is_ok()
        }
        FirstAdmissionProjectionKindV1::Stage9PublicationInput => {
            texts(fields, &[0, 1, 3])
                && positive(fields[2])
                && Stage9PublicationInputV1::decode(fields[4]).is_ok()
        }
    };
    if valid { Ok(()) } else { Err(ProjectHistoryError::InvalidEncoding) }
}

fn texts(fields: &[&[u8]], indices: &[usize]) -> bool {
    indices.iter().all(|index| decode_text("projection_text", fields[*index]).is_ok())
}

fn positive(bytes: &[u8]) -> bool {
    decode_u64(bytes).is_ok_and(|value| value > 0)
}
