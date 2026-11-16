//! Authenticated independent termination observed without inventing FinalClose or Stop.

use super::{CanonicalAnchorV1, ProjectHistoryLifecycleError, VERSION};
use crate::canonical_evidence::Sha256Digest;
use crate::project_history::{
    FieldReader, decode_digest, decode_text, encode_fields, ensure_canonical, expect_exact,
    expect_u16, validate_text,
};

const DOMAIN: &[u8] = b"ody.project-history-independent-termination.v1";

/// The adapter's verified durable stop barrier and exact last canonical prefix.
/// This is neither canonical completion nor proof that an external process stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentTerminationV1 {
    logical_cycle_id: String,
    installation_id: String,
    record_sha256: Sha256Digest,
    user_requested: bool,
    reason: String,
    cutoff: CanonicalAnchorV1,
}

impl IndependentTerminationV1 {
    /// Constructs facts already authenticated by the installation adapter.
    ///
    /// # Errors
    /// Rejects missing identity/reason or a malformed installation digest.
    pub fn new(
        logical_cycle_id: impl Into<String>,
        installation_id: impl Into<String>,
        record_sha256: Sha256Digest,
        user_requested: bool,
        reason: impl Into<String>,
        cutoff: CanonicalAnchorV1,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let logical_cycle_id = logical_cycle_id.into();
        let installation_id = installation_id.into();
        let reason = reason.into();
        validate_text("logical_cycle_id", &logical_cycle_id)?;
        validate_text("independent termination reason", &reason)?;
        if installation_id.len() != 64
            || !installation_id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ProjectHistoryLifecycleError::InvalidEncoding);
        }
        Ok(Self {
            logical_cycle_id,
            installation_id,
            record_sha256,
            user_requested,
            reason,
            cutoff,
        })
    }

    /// Exact retired cycle, never the newer failed admission.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }
    /// Authenticated installation identity.
    #[must_use]
    pub fn installation_id(&self) -> &str {
        &self.installation_id
    }
    /// Hash of the complete immutable user-stop request or independent exit record.
    #[must_use]
    pub const fn record_sha256(&self) -> Sha256Digest {
        self.record_sha256
    }
    /// Whether the original accepted user input requested termination.
    #[must_use]
    pub const fn user_requested(&self) -> bool {
        self.user_requested
    }
    /// Original termination reason.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
    /// Frozen original canonical prefix, without a fabricated terminal action.
    #[must_use]
    pub const fn cutoff(&self) -> &CanonicalAnchorV1 {
        &self.cutoff
    }

    /// Encodes this new contract without changing any previous event encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_fields(&[
            DOMAIN,
            &VERSION.to_be_bytes(),
            self.logical_cycle_id.as_bytes(),
            self.installation_id.as_bytes(),
            self.record_sha256.as_bytes(),
            &[u8::from(self.user_requested)],
            self.reason.as_bytes(),
            &self.cutoff.encode(),
        ])
    }

    /// Reads exact canonical bytes.
    ///
    /// # Errors
    /// Rejects unknown versions, malformed fields and noncanonical bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        expect_exact(reader.field(1)?, DOMAIN)?;
        expect_u16(reader.field(2)?, VERSION)?;
        let cycle = decode_text("logical_cycle_id", reader.field(3)?)?;
        let installation = decode_text("installation_id", reader.field(4)?)?;
        let digest = decode_digest(reader.field(5)?)?;
        let user_requested = match reader.field(6)? {
            [0] => false,
            [1] => true,
            _ => return Err(ProjectHistoryLifecycleError::InvalidEncoding),
        };
        let reason = decode_text("reason", reader.field(7)?)?;
        let cutoff = CanonicalAnchorV1::decode(reader.field(8)?)?;
        reader.finish()?;
        let result = Self::new(cycle, installation, digest, user_requested, reason, cutoff)?;
        ensure_canonical(bytes, &result.encode())?;
        Ok(result)
    }
}
