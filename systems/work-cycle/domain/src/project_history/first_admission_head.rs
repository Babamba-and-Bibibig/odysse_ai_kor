//! Strict codec for the reusable project-history head.

use super::{
    CODEC_VERSION, FieldReader, FirstAdmissionHeadV1, ProjectHistoryError, decode_digest,
    decode_text, decode_u64, encode_fields, ensure_canonical, expect_exact, expect_u16,
};

const HEAD_DOMAIN: &[u8] = b"xavi.first-admission-head.v1";

impl FirstAdmissionHeadV1 {
    /// Encodes this current project-history head with the strict existing v1 head codec.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_head(self)
    }

    /// Decodes one strict current project-history head for the expected project.
    ///
    /// # Errors
    /// Returns an error for malformed, noncanonical, zero-order, or wrong-project bytes.
    pub fn decode(expected_project_id: &str, bytes: &[u8]) -> Result<Self, ProjectHistoryError> {
        decode_head(expected_project_id, bytes)
    }
}

pub(super) fn encode_head(head: &FirstAdmissionHeadV1) -> Vec<u8> {
    encode_fields(&[
        HEAD_DOMAIN,
        &CODEC_VERSION.to_be_bytes(),
        head.project_id().as_bytes(),
        &head.project_order().to_be_bytes(),
        head.event_hash().as_bytes(),
        head.state_hash().as_bytes(),
    ])
}

pub(super) fn decode_head(
    expected_project_id: &str,
    bytes: &[u8],
) -> Result<FirstAdmissionHeadV1, ProjectHistoryError> {
    let mut reader = FieldReader::new(bytes);
    expect_exact(reader.field(1)?, HEAD_DOMAIN)?;
    expect_u16(reader.field(2)?, CODEC_VERSION)?;
    let project_id = decode_text("project_id", reader.field(3)?)?;
    let order = decode_u64(reader.field(4)?)?;
    let event_hash = decode_digest(reader.field(5)?)?;
    let state_hash = decode_digest(reader.field(6)?)?;
    reader.finish()?;
    if project_id != expected_project_id {
        return Err(ProjectHistoryError::InvalidState);
    }
    let head = FirstAdmissionHeadV1::new(project_id, order, event_hash, state_hash)?;
    ensure_canonical(bytes, &encode_head(&head))?;
    Ok(head)
}
