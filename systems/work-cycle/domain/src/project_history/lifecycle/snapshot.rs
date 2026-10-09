//! Immutable Stage 9 publication snapshots.

use super::publication_identity::{
    STAGE9_RENDERER_FORMAT_VERSION_V2, derive_stage9_publication_id_v1,
    stage9_input_snapshot_hash_v1,
};
use super::publication_validation::{
    validate_historical_snapshot_inputs, validate_live_publication_inputs,
    validate_trigger_report_close,
};
use super::{
    CanonicalAnchorV1, ProjectHistoryLifecycleError, ReportableStageV1, Stage9ArtifactSetV1,
    Stage9PublicationInputV1, VERSION,
};
use crate::canonical_evidence::Sha256Digest;
use crate::project_history::{
    ByteReader, FieldReader, ProjectHistoryStateV1, decode_digest, decode_text, decode_u16,
    decode_u64, encode_fields, encode_list, ensure_canonical, expect_exact, validate_text,
};

const SNAPSHOT_DOMAIN: &[u8] = b"xavi.project-history-stage9-snapshot.v1";
const SNAPSHOT_DIGEST_DOMAIN: &[u8] = b"xavi.project-history-stage9-snapshot-digest.v1";
const HISTORICAL_SNAPSHOT_CODEC_VERSION_V1: u16 = 1;
const LIVE_SNAPSHOT_CODEC_VERSION_V2: u16 = 2;

/// Frozen Stage 9 publication input, structurally excluding Stage 10 data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9SnapshotV1 {
    codec_version: u16,
    publication_id: String,
    project_id: String,
    triggering_cycle_id: String,
    pre_publication_order: u64,
    pre_publication_event_hash: Sha256Digest,
    pre_publication_state_hash: Sha256Digest,
    renderer_format_version: u16,
    artifact_set: Stage9ArtifactSetV1,
    report_close_anchor: CanonicalAnchorV1,
    history: ProjectHistoryStateV1,
    inputs: Vec<Stage9PublicationInputV1>,
    stages: [ReportableStageV1; 9],
}

impl Stage9SnapshotV1 {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        project_id: impl Into<String>,
        triggering_cycle_id: impl Into<String>,
        pre_publication_order: u64,
        pre_publication_event_hash: Sha256Digest,
        pre_publication_state_hash: Sha256Digest,
        artifact_set: Stage9ArtifactSetV1,
        report_close_anchor: CanonicalAnchorV1,
        history: ProjectHistoryStateV1,
        inputs: Vec<Stage9PublicationInputV1>,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let project_id = project_id.into();
        let triggering_cycle_id = triggering_cycle_id.into();
        let publication_id = derive_stage9_publication_id_v1(
            &project_id,
            &triggering_cycle_id,
            pre_publication_order,
            pre_publication_event_hash,
            pre_publication_state_hash,
            &inputs,
            artifact_set.asset_version(),
        );
        let value = Self {
            codec_version: LIVE_SNAPSHOT_CODEC_VERSION_V2,
            publication_id,
            project_id,
            triggering_cycle_id,
            pre_publication_order,
            pre_publication_event_hash,
            pre_publication_state_hash,
            renderer_format_version: STAGE9_RENDERER_FORMAT_VERSION_V2,
            artifact_set,
            report_close_anchor,
            history,
            inputs,
            stages: ReportableStageV1::ALL,
        };
        value.validate_live()?;
        Ok(value)
    }

    #[must_use]
    /// Returns the derived publication identity.
    pub fn publication_id(&self) -> &str {
        &self.publication_id
    }

    #[must_use]
    /// Returns the stable project identity.
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    #[must_use]
    /// Returns the cycle that triggered this publication.
    pub fn triggering_cycle_id(&self) -> &str {
        &self.triggering_cycle_id
    }

    #[must_use]
    /// Returns the history event order immediately before publication.
    pub const fn pre_publication_order(&self) -> u64 {
        self.pre_publication_order
    }

    #[must_use]
    /// Returns the exact pre-publication event hash.
    pub const fn pre_publication_event_hash(&self) -> Sha256Digest {
        self.pre_publication_event_hash
    }

    #[must_use]
    /// Returns the exact pre-publication reducer-state hash.
    pub const fn pre_publication_state_hash(&self) -> Sha256Digest {
        self.pre_publication_state_hash
    }

    #[must_use]
    /// Returns the fixed renderer format version.
    pub const fn renderer_format_version(&self) -> u16 {
        self.renderer_format_version
    }

    #[must_use]
    /// Returns the exact fixed artifact set.
    pub const fn artifact_set(&self) -> &Stage9ArtifactSetV1 {
        &self.artifact_set
    }

    #[must_use]
    /// Returns the exact canonical `ReportClose` anchor.
    pub const fn report_close_anchor(&self) -> &CanonicalAnchorV1 {
        &self.report_close_anchor
    }

    #[must_use]
    /// Returns the complete pre-publication project history.
    pub const fn history(&self) -> &ProjectHistoryStateV1 {
        &self.history
    }

    #[must_use]
    /// Returns the ordered full publication input set.
    pub fn inputs(&self) -> &[Stage9PublicationInputV1] {
        &self.inputs
    }

    #[must_use]
    /// Derives the ordered input-set snapshot hash.
    pub fn input_snapshot_hash(&self) -> Sha256Digest {
        stage9_input_snapshot_hash_v1(&self.inputs)
    }

    /// Validates that this snapshot is admissible for a current formal Stage 9 operation.
    ///
    /// Historical snapshots remain decodable for stored read-only replay, but cannot pass this
    /// live boundary.
    ///
    /// # Errors
    /// Returns an error unless the snapshot uses the live codec and every publication input is a
    /// first-class segment of the triggering logical cycle.
    pub fn validate_formal_live(&self) -> Result<(), ProjectHistoryLifecycleError> {
        self.validate_live()
    }

    #[must_use]
    /// Returns all and only Stage 1 through Stage 9.
    pub const fn stages(&self) -> &[ReportableStageV1; 9] {
        &self.stages
    }

    #[must_use]
    /// Encodes strict canonical snapshot bytes.
    pub fn encode(&self) -> Vec<u8> {
        let stages = self.stages.map(ReportableStageV1::code);
        encode_fields(&[
            SNAPSHOT_DOMAIN,
            &self.codec_version.to_be_bytes(),
            self.publication_id.as_bytes(),
            self.project_id.as_bytes(),
            self.triggering_cycle_id.as_bytes(),
            &self.pre_publication_order.to_be_bytes(),
            self.pre_publication_event_hash.as_bytes(),
            self.pre_publication_state_hash.as_bytes(),
            &self.renderer_format_version.to_be_bytes(),
            &self.artifact_set.encode(),
            &self.report_close_anchor.encode(),
            &self.history.encode(),
            &encode_list(self.inputs.iter().map(Stage9PublicationInputV1::encode)),
            &stages,
        ])
    }

    /// Decodes and validates strict canonical snapshot bytes.
    ///
    /// # Errors
    /// Returns an error for malformed, noncanonical, or incoherent snapshot data.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        expect_exact(reader.field(1)?, SNAPSHOT_DOMAIN)?;
        let codec_version = decode_u16(reader.field(2)?)?;
        if !matches!(
            codec_version,
            HISTORICAL_SNAPSHOT_CODEC_VERSION_V1 | LIVE_SNAPSHOT_CODEC_VERSION_V2
        ) {
            return Err(ProjectHistoryLifecycleError::InvalidEncoding);
        }
        let encoded_publication_id = decode_text("publication_id", reader.field(3)?)?;
        let project_id = decode_text("project_id", reader.field(4)?)?;
        let triggering_cycle_id = decode_text("logical_cycle_id", reader.field(5)?)?;
        let pre_publication_order = decode_u64(reader.field(6)?)?;
        let pre_publication_event_hash = decode_digest(reader.field(7)?)?;
        let pre_publication_state_hash = decode_digest(reader.field(8)?)?;
        let renderer_format_version = decode_u16(reader.field(9)?)?;
        let artifact_set = Stage9ArtifactSetV1::decode(reader.field(10)?)?;
        let report_close_anchor = CanonicalAnchorV1::decode(reader.field(11)?)?;
        let history = ProjectHistoryStateV1::decode(reader.field(12)?)?;
        let inputs = decode_inputs(reader.field(13)?)?;
        let stages = ReportableStageV1::decode_all(reader.field(14)?)?;
        reader.finish()?;
        let value = Self {
            codec_version,
            publication_id: encoded_publication_id,
            project_id,
            triggering_cycle_id,
            pre_publication_order,
            pre_publication_event_hash,
            pre_publication_state_hash,
            renderer_format_version,
            artifact_set,
            report_close_anchor,
            history,
            inputs,
            stages,
        };
        value.validate_decoded()?;
        ensure_canonical(bytes, &value.encode())?;
        Ok(value)
    }

    #[must_use]
    /// Returns the digest of the exact snapshot bytes.
    pub fn digest(&self) -> Sha256Digest {
        Sha256Digest::of_payload(&encode_fields(&[
            SNAPSHOT_DIGEST_DOMAIN,
            &VERSION.to_be_bytes(),
            &self.encode(),
        ]))
    }

    pub(super) fn validate_live(&self) -> Result<(), ProjectHistoryLifecycleError> {
        if self.codec_version != LIVE_SNAPSHOT_CODEC_VERSION_V2 {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        self.validate_structure()?;
        validate_live_publication_inputs(&self.history, &self.triggering_cycle_id, &self.inputs)?;
        self.validate_report_close_and_identity(ProjectHistoryLifecycleError::IllegalTransition)
    }

    pub(super) fn validate_stored_replay(&self) -> Result<(), ProjectHistoryLifecycleError> {
        self.validate_decoded()
    }

    fn validate_decoded(&self) -> Result<(), ProjectHistoryLifecycleError> {
        self.validate_structure()?;
        match self.codec_version {
            HISTORICAL_SNAPSHOT_CODEC_VERSION_V1 => {
                validate_historical_snapshot_inputs(&self.history, &self.inputs)?;
            }
            LIVE_SNAPSHOT_CODEC_VERSION_V2 => validate_live_publication_inputs(
                &self.history,
                &self.triggering_cycle_id,
                &self.inputs,
            )?,
            _ => return Err(ProjectHistoryLifecycleError::InvalidEncoding),
        }
        self.validate_report_close_and_identity(ProjectHistoryLifecycleError::InvalidEncoding)
    }

    fn validate_structure(&self) -> Result<(), ProjectHistoryLifecycleError> {
        validate_text("publication_id", &self.publication_id)?;
        validate_text("project_id", &self.project_id)?;
        validate_text("logical_cycle_id", &self.triggering_cycle_id)?;
        if self.pre_publication_order < 3
            || self.renderer_format_version != STAGE9_RENDERER_FORMAT_VERSION_V2
            || self.history.registered_project_id() != Some(self.project_id.as_str())
            || !self
                .history
                .logical_cycles()
                .iter()
                .any(|cycle| cycle.logical_cycle_id() == self.triggering_cycle_id)
            || self.stages != ReportableStageV1::ALL
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        Ok(())
    }

    fn validate_report_close_and_identity(
        &self,
        identity_error: ProjectHistoryLifecycleError,
    ) -> Result<(), ProjectHistoryLifecycleError> {
        validate_trigger_report_close(
            &self.triggering_cycle_id,
            &self.report_close_anchor,
            &self.inputs,
        )?;
        let expected_id = derive_stage9_publication_id_v1(
            &self.project_id,
            &self.triggering_cycle_id,
            self.pre_publication_order,
            self.pre_publication_event_hash,
            self.pre_publication_state_hash,
            &self.inputs,
            self.artifact_set.asset_version(),
        );
        if self.publication_id != expected_id {
            return Err(identity_error);
        }
        Ok(())
    }
}

fn decode_inputs(
    bytes: &[u8],
) -> Result<Vec<Stage9PublicationInputV1>, ProjectHistoryLifecycleError> {
    let mut reader = ByteReader::new(bytes);
    let count = reader.u64()?;
    if count
        > u64::try_from(bytes.len()).map_err(|_| ProjectHistoryLifecycleError::InvalidEncoding)?
    {
        return Err(ProjectHistoryLifecycleError::InvalidEncoding);
    }
    let mut values = Vec::new();
    for _ in 0..count {
        values.push(Stage9PublicationInputV1::decode(reader.length_delimited()?)?);
    }
    reader.finish()?;
    Ok(values)
}
