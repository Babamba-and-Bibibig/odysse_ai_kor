//! Exact identity of one canonical evidence database used by Stage 9 publication.

use super::{ProjectHistoryLifecycleError, VERSION};
use crate::project_history::{
    FieldReader, decode_text, encode_fields, ensure_canonical, expect_exact, expect_u16,
    validate_text,
};

const DATABASE_DOMAIN: &[u8] = b"xavi.project-history-canonical-database-identity.v1";

/// Canonical evidence database application identity admitted by V1 publication input.
pub const CANONICAL_EVIDENCE_APPLICATION_ID_V1: u32 = 0x5841_5631;
/// Canonical evidence database schema version admitted by V1 publication input.
pub const CANONICAL_EVIDENCE_USER_VERSION_V1: u32 = 1;

/// Exact identity of one per-cycle canonical evidence database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalDatabaseIdentityV1 {
    application_id: u32,
    user_version: u32,
    cycle_id: String,
}

impl CanonicalDatabaseIdentityV1 {
    /// Creates the only canonical database identity accepted by this V1 contract.
    ///
    /// # Errors
    /// Returns an error for an empty cycle identifier or unsupported database identity.
    pub fn new(
        application_id: u32,
        user_version: u32,
        cycle_id: impl Into<String>,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let value = Self { application_id, user_version, cycle_id: cycle_id.into() };
        validate_text("canonical_database_cycle_id", &value.cycle_id)?;
        if value.application_id != CANONICAL_EVIDENCE_APPLICATION_ID_V1
            || value.user_version != CANONICAL_EVIDENCE_USER_VERSION_V1
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        Ok(value)
    }

    /// Returns the `SQLite` application identity.
    #[must_use]
    pub const fn application_id(&self) -> u32 {
        self.application_id
    }

    /// Returns the `SQLite` user version.
    #[must_use]
    pub const fn user_version(&self) -> u32 {
        self.user_version
    }

    /// Returns the logical cycle whose canonical database is identified.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.cycle_id
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        encode_fields(&[
            DATABASE_DOMAIN,
            &VERSION.to_be_bytes(),
            &self.application_id.to_be_bytes(),
            &self.user_version.to_be_bytes(),
            self.cycle_id.as_bytes(),
        ])
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        expect_exact(reader.field(1)?, DATABASE_DOMAIN)?;
        expect_u16(reader.field(2)?, VERSION)?;
        let value = Self::new(
            decode_u32(reader.field(3)?)?,
            decode_u32(reader.field(4)?)?,
            decode_text("canonical_database_cycle_id", reader.field(5)?)?,
        )?;
        reader.finish()?;
        ensure_canonical(bytes, &value.encode())?;
        Ok(value)
    }
}

fn decode_u32(bytes: &[u8]) -> Result<u32, ProjectHistoryLifecycleError> {
    let bytes: [u8; 4] =
        bytes.try_into().map_err(|_| ProjectHistoryLifecycleError::InvalidEncoding)?;
    Ok(u32::from_be_bytes(bytes))
}
