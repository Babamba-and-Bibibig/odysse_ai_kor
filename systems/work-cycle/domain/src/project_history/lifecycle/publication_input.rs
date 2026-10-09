//! Versioned Stage 9 publication inputs for first-class segments and legacy ranges.

use super::{
    CanonicalAnchorV1, CanonicalDatabaseIdentityV1, ProjectHistoryLifecycleError, VERSION,
};
use crate::project_history::{
    FieldReader, decode_text, decode_u16, decode_u64, encode_fields, ensure_canonical,
    expect_exact, expect_u16, validate_text,
};

const IDENTITY_DOMAIN: &[u8] = b"xavi.project-history-stage9-input-identity.v1";
const INPUT_DOMAIN: &[u8] = b"xavi.project-history-stage9-publication-input.v1";

/// Exact-one identity for one Stage 9 publication input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stage9PublicationInputIdentityV1 {
    /// One durable project-history segment.
    FirstClassSegment {
        /// Exact durable segment identity.
        segment_id: String,
    },
    /// One disclosed legacy canonical range without a fabricated segment identity.
    LegacyRange {
        /// Logical cycle disclosed by the legacy evidence.
        cycle_id: String,
        /// Inclusive first canonical order.
        start_order: u64,
        /// Inclusive last canonical order.
        end_order: u64,
        /// Exact source provenance disclosure.
        provenance: String,
        /// Exact basis for admitting the legacy range.
        basis: String,
    },
}

impl Stage9PublicationInputIdentityV1 {
    /// Creates one first-class segment identity.
    ///
    /// # Errors
    /// Returns an error when the segment identifier is empty or invalid.
    pub fn first_class(
        segment_id: impl Into<String>,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let segment_id = segment_id.into();
        validate_text("segment_id", &segment_id)?;
        Ok(Self::FirstClassSegment { segment_id })
    }

    /// Creates one legacy-range identity without inventing a segment.
    ///
    /// # Errors
    /// Returns an error for empty disclosure fields or an incoherent order range.
    pub fn legacy_range(
        cycle_id: impl Into<String>,
        start_order: u64,
        end_order: u64,
        provenance: impl Into<String>,
        basis: impl Into<String>,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let value = Self::LegacyRange {
            cycle_id: cycle_id.into(),
            start_order,
            end_order,
            provenance: provenance.into(),
            basis: basis.into(),
        };
        value.validate()?;
        Ok(value)
    }

    #[must_use]
    /// Returns a segment identity only for first-class input.
    pub fn segment_id(&self) -> Option<&str> {
        match self {
            Self::FirstClassSegment { segment_id } => Some(segment_id),
            Self::LegacyRange { .. } => None,
        }
    }

    #[must_use]
    /// Returns all disclosed legacy fields only for legacy input.
    pub fn legacy_fields(&self) -> Option<(&str, u64, u64, &str, &str)> {
        match self {
            Self::LegacyRange { cycle_id, start_order, end_order, provenance, basis } => {
                Some((cycle_id, *start_order, *end_order, provenance, basis))
            }
            Self::FirstClassSegment { .. } => None,
        }
    }

    pub(super) const fn kind_code(&self) -> u16 {
        match self {
            Self::FirstClassSegment { .. } => 1,
            Self::LegacyRange { .. } => 2,
        }
    }

    fn validate(&self) -> Result<(), ProjectHistoryLifecycleError> {
        match self {
            Self::FirstClassSegment { segment_id } => {
                validate_text("segment_id", segment_id)?;
                Ok(())
            }
            Self::LegacyRange { cycle_id, start_order, end_order, provenance, basis } => {
                validate_text("legacy_cycle_id", cycle_id)?;
                validate_text("legacy_provenance", provenance)?;
                validate_text("legacy_basis", basis)?;
                if *start_order == 0 || start_order > end_order {
                    return Err(ProjectHistoryLifecycleError::IllegalTransition);
                }
                Ok(())
            }
        }
    }

    fn encode(&self) -> Vec<u8> {
        let payload = match self {
            Self::FirstClassSegment { segment_id } => encode_fields(&[segment_id.as_bytes()]),
            Self::LegacyRange { cycle_id, start_order, end_order, provenance, basis } => {
                encode_fields(&[
                    cycle_id.as_bytes(),
                    &start_order.to_be_bytes(),
                    &end_order.to_be_bytes(),
                    provenance.as_bytes(),
                    basis.as_bytes(),
                ])
            }
        };
        encode_fields(&[
            IDENTITY_DOMAIN,
            &VERSION.to_be_bytes(),
            &self.kind_code().to_be_bytes(),
            &payload,
        ])
    }

    fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        expect_exact(reader.field(1)?, IDENTITY_DOMAIN)?;
        expect_u16(reader.field(2)?, VERSION)?;
        let kind = decode_u16(reader.field(3)?)?;
        let payload = reader.field(4)?;
        reader.finish()?;
        let mut payload_reader = FieldReader::new(payload);
        let value = match kind {
            1 => Self::first_class(decode_text("segment_id", payload_reader.field(1)?)?)?,
            2 => Self::legacy_range(
                decode_text("legacy_cycle_id", payload_reader.field(1)?)?,
                decode_u64(payload_reader.field(2)?)?,
                decode_u64(payload_reader.field(3)?)?,
                decode_text("legacy_provenance", payload_reader.field(4)?)?,
                decode_text("legacy_basis", payload_reader.field(5)?)?,
            )?,
            _ => return Err(ProjectHistoryLifecycleError::InvalidEncoding),
        };
        payload_reader.finish()?;
        ensure_canonical(bytes, &value.encode())?;
        Ok(value)
    }
}

/// One versioned publication input with exact database, entry, and visible cutoff evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9PublicationInputV1 {
    identity: Stage9PublicationInputIdentityV1,
    database: CanonicalDatabaseIdentityV1,
    entry_anchor: CanonicalAnchorV1,
    visible_cutoff_anchor: CanonicalAnchorV1,
}

impl Stage9PublicationInputV1 {
    /// Creates one exact publication input.
    ///
    /// # Errors
    /// Returns an error for an incoherent range, database identity, or anchor order.
    pub fn new(
        identity: Stage9PublicationInputIdentityV1,
        database: CanonicalDatabaseIdentityV1,
        entry_anchor: CanonicalAnchorV1,
        visible_cutoff_anchor: CanonicalAnchorV1,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let value = Self { identity, database, entry_anchor, visible_cutoff_anchor };
        value.validate()?;
        Ok(value)
    }

    #[must_use]
    /// Returns the exact-one first-class or legacy identity.
    pub const fn identity(&self) -> &Stage9PublicationInputIdentityV1 {
        &self.identity
    }

    #[must_use]
    /// Returns the canonical database identity.
    pub const fn database(&self) -> &CanonicalDatabaseIdentityV1 {
        &self.database
    }

    #[must_use]
    /// Returns the canonical entry anchor.
    pub const fn entry_anchor(&self) -> &CanonicalAnchorV1 {
        &self.entry_anchor
    }

    #[must_use]
    /// Returns the inclusive visible cutoff anchor.
    pub const fn visible_cutoff_anchor(&self) -> &CanonicalAnchorV1 {
        &self.visible_cutoff_anchor
    }

    fn validate(&self) -> Result<(), ProjectHistoryLifecycleError> {
        self.identity.validate()?;
        if self.entry_anchor.cycle_order() > self.visible_cutoff_anchor.cycle_order() {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        if let Some((cycle_id, start, end, _, _)) = self.identity.legacy_fields()
            && (cycle_id != self.database.cycle_id()
                || start != self.entry_anchor.cycle_order()
                || end != self.visible_cutoff_anchor.cycle_order())
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        Ok(())
    }

    #[must_use]
    /// Encodes strict canonical input bytes.
    pub fn encode(&self) -> Vec<u8> {
        encode_fields(&[
            INPUT_DOMAIN,
            &VERSION.to_be_bytes(),
            &self.identity.encode(),
            &self.database.encode(),
            &self.entry_anchor.encode(),
            &self.visible_cutoff_anchor.encode(),
        ])
    }

    /// Decodes and validates strict canonical input bytes.
    ///
    /// # Errors
    /// Returns an error for malformed, noncanonical, or incoherent input.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        expect_exact(reader.field(1)?, INPUT_DOMAIN)?;
        expect_u16(reader.field(2)?, VERSION)?;
        let value = Self::new(
            Stage9PublicationInputIdentityV1::decode(reader.field(3)?)?,
            CanonicalDatabaseIdentityV1::decode(reader.field(4)?)?,
            CanonicalAnchorV1::decode(reader.field(5)?)?,
            CanonicalAnchorV1::decode(reader.field(6)?)?,
        )?;
        reader.finish()?;
        ensure_canonical(bytes, &value.encode())?;
        Ok(value)
    }
}
