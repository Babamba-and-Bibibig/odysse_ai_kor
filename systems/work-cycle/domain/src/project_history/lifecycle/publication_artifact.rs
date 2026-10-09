//! Exact Stage 9 artifact hashes and their aggregate digest.

use super::{ProjectHistoryLifecycleError, VERSION};
use crate::canonical_evidence::Sha256Digest;
use crate::project_history::{
    FieldReader, decode_digest, encode_fields, ensure_canonical, expect_exact, expect_u16,
};

const ARTIFACT_SET_DOMAIN: &[u8] = b"xavi.project-history-stage9-artifact-set.v1";
const ARTIFACT_DIGEST_DOMAIN: &[u8] = b"xavi.project-history-stage9-artifact-digest.v1";

/// Exact hashes for the fixed Stage 9 report artifact set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9ArtifactSetV1 {
    index_sha256: Sha256Digest,
    manifest_sha256: Sha256Digest,
    styles_sha256: Sha256Digest,
    script_sha256: Sha256Digest,
    asset_version: Sha256Digest,
}

impl Stage9ArtifactSetV1 {
    /// Creates the fixed index, manifest, stylesheet, script, and asset-version set.
    #[must_use]
    pub const fn new(
        index_sha256: Sha256Digest,
        manifest_sha256: Sha256Digest,
        styles_sha256: Sha256Digest,
        script_sha256: Sha256Digest,
        asset_version: Sha256Digest,
    ) -> Self {
        Self { index_sha256, manifest_sha256, styles_sha256, script_sha256, asset_version }
    }

    #[must_use]
    /// Returns the exact `index.html` SHA-256 digest.
    pub const fn index_sha256(&self) -> Sha256Digest {
        self.index_sha256
    }

    #[must_use]
    /// Returns the exact manifest SHA-256 digest.
    pub const fn manifest_sha256(&self) -> Sha256Digest {
        self.manifest_sha256
    }

    #[must_use]
    /// Returns the exact stylesheet SHA-256 digest.
    pub const fn styles_sha256(&self) -> Sha256Digest {
        self.styles_sha256
    }

    #[must_use]
    /// Returns the exact script SHA-256 digest.
    pub const fn script_sha256(&self) -> Sha256Digest {
        self.script_sha256
    }

    #[must_use]
    /// Returns the renderer asset-version digest used by publication identity.
    pub const fn asset_version(&self) -> Sha256Digest {
        self.asset_version
    }

    /// Derives one digest over the fixed ordered artifact set.
    #[must_use]
    pub fn aggregate_digest(&self) -> Sha256Digest {
        Sha256Digest::of_payload(&encode_fields(&[
            ARTIFACT_DIGEST_DOMAIN,
            &VERSION.to_be_bytes(),
            self.index_sha256.as_bytes(),
            self.manifest_sha256.as_bytes(),
            self.styles_sha256.as_bytes(),
            self.script_sha256.as_bytes(),
            self.asset_version.as_bytes(),
        ]))
    }

    /// Encodes strict versioned artifact-set bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_fields(&[
            ARTIFACT_SET_DOMAIN,
            &VERSION.to_be_bytes(),
            self.index_sha256.as_bytes(),
            self.manifest_sha256.as_bytes(),
            self.styles_sha256.as_bytes(),
            self.script_sha256.as_bytes(),
            self.asset_version.as_bytes(),
        ])
    }

    /// Decodes strict versioned artifact-set bytes.
    ///
    /// # Errors
    /// Returns an error when the bytes are malformed or non-canonical.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        expect_exact(reader.field(1)?, ARTIFACT_SET_DOMAIN)?;
        expect_u16(reader.field(2)?, VERSION)?;
        let value = Self::new(
            decode_digest(reader.field(3)?)?,
            decode_digest(reader.field(4)?)?,
            decode_digest(reader.field(5)?)?,
            decode_digest(reader.field(6)?)?,
            decode_digest(reader.field(7)?)?,
        );
        reader.finish()?;
        ensure_canonical(bytes, &value.encode())?;
        Ok(value)
    }
}
