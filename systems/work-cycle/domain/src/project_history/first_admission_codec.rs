//! Strict durable payload bytes for the three first-admission events.

use crate::canonical_evidence::Sha256Digest;

use super::{
    CODEC_VERSION, FieldReader, FirstAdmissionEventKind, ProjectHistoryError, SegmentEntryInputV1,
    decode_digest, decode_text, decode_u16, decode_u64, encode_fields, ensure_canonical,
    expect_exact, expect_u16, validate_text,
};

const PAYLOAD_DOMAIN: &[u8] = b"xavi.first-admission-payload.v1";

#[derive(Debug, Clone, PartialEq, Eq)]
enum FirstAdmissionPayloadBodyV1 {
    ProjectRegistered {
        prompt: String,
        raw_hook_input_sha256: Sha256Digest,
        origin_repository_root: String,
        root_logical_agent_id: String,
    },
    FormalSessionObserved {
        boundary_id: String,
    },
    LogicalCycleOpened {
        anchor: SegmentEntryInputV1,
    },
}

/// One strict V1 payload for a first-admission project event.
///
/// Event-envelope values such as runtime identity, event order, timestamps, logical-cycle and
/// segment identity, and before/after state hashes are deliberately not represented here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstAdmissionPayloadV1(FirstAdmissionPayloadBodyV1);

impl FirstAdmissionPayloadV1 {
    /// Creates the exact `ProjectRegistered` origin-metadata payload evidence.
    ///
    /// `repository_root` records where the immutable project-history origin was observed. Current
    /// cycle ownership is carried separately by canonical `RecoveryAuthority` evidence.
    ///
    /// # Errors
    /// Returns an error when a required text value is blank or contains NUL.
    pub fn project_registered(
        prompt: impl Into<String>,
        raw_hook_input_sha256: Sha256Digest,
        origin_repository_root: impl Into<String>,
        root_logical_agent_id: impl Into<String>,
    ) -> Result<Self, ProjectHistoryError> {
        let prompt = prompt.into();
        let origin_repository_root = origin_repository_root.into();
        let root_logical_agent_id = root_logical_agent_id.into();
        validate_text("prompt", &prompt)?;
        validate_text("repository_root", &origin_repository_root)?;
        validate_text("root_logical_agent_id", &root_logical_agent_id)?;
        Ok(Self(FirstAdmissionPayloadBodyV1::ProjectRegistered {
            prompt,
            raw_hook_input_sha256,
            origin_repository_root,
            root_logical_agent_id,
        }))
    }

    /// Creates the exact `FormalSessionObserved` payload evidence.
    ///
    /// # Errors
    /// Returns an error when the boundary identity is blank or contains NUL.
    pub fn formal_session_observed(
        boundary_id: impl Into<String>,
    ) -> Result<Self, ProjectHistoryError> {
        let boundary_id = boundary_id.into();
        validate_text("boundary_id", &boundary_id)?;
        Ok(Self(FirstAdmissionPayloadBodyV1::FormalSessionObserved { boundary_id }))
    }

    /// Creates the exact `LogicalCycleOpened` payload evidence.
    #[must_use]
    pub fn logical_cycle_opened(anchor: SegmentEntryInputV1) -> Self {
        Self(FirstAdmissionPayloadBodyV1::LogicalCycleOpened { anchor })
    }

    /// Returns the event kind that owns this payload.
    #[must_use]
    pub fn kind(&self) -> FirstAdmissionEventKind {
        match &self.0 {
            FirstAdmissionPayloadBodyV1::ProjectRegistered { .. } => {
                FirstAdmissionEventKind::ProjectRegistered
            }
            FirstAdmissionPayloadBodyV1::FormalSessionObserved { .. } => {
                FirstAdmissionEventKind::FormalSessionObserved
            }
            FirstAdmissionPayloadBodyV1::LogicalCycleOpened { .. } => {
                FirstAdmissionEventKind::LogicalCycleOpened
            }
        }
    }

    /// Returns the `ProjectRegistered` fields when this is that payload kind.
    #[must_use]
    pub fn project_registered_fields(&self) -> Option<(&str, Sha256Digest, &str, &str)> {
        match &self.0 {
            FirstAdmissionPayloadBodyV1::ProjectRegistered {
                prompt,
                raw_hook_input_sha256,
                origin_repository_root,
                root_logical_agent_id,
            } => Some((
                prompt,
                *raw_hook_input_sha256,
                origin_repository_root,
                root_logical_agent_id,
            )),
            _ => None,
        }
    }

    /// Returns the first-admission boundary ID when this is `FormalSessionObserved`.
    #[must_use]
    pub fn formal_session_boundary_id(&self) -> Option<&str> {
        match &self.0 {
            FirstAdmissionPayloadBodyV1::FormalSessionObserved { boundary_id } => Some(boundary_id),
            _ => None,
        }
    }

    /// Returns the segment-entry anchor when this is `LogicalCycleOpened`.
    #[must_use]
    pub fn logical_cycle_anchor(&self) -> Option<&SegmentEntryInputV1> {
        match &self.0 {
            FirstAdmissionPayloadBodyV1::LogicalCycleOpened { anchor } => Some(anchor),
            _ => None,
        }
    }

    /// Encodes the exact canonical payload bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let version = CODEC_VERSION.to_be_bytes();
        let kind = self.kind().code().to_be_bytes();
        match &self.0 {
            FirstAdmissionPayloadBodyV1::ProjectRegistered {
                prompt,
                raw_hook_input_sha256,
                origin_repository_root,
                root_logical_agent_id,
            } => encode_fields(&[
                PAYLOAD_DOMAIN,
                &version,
                &kind,
                prompt.as_bytes(),
                raw_hook_input_sha256.as_bytes(),
                origin_repository_root.as_bytes(),
                root_logical_agent_id.as_bytes(),
            ]),
            FirstAdmissionPayloadBodyV1::FormalSessionObserved { boundary_id } => {
                encode_fields(&[PAYLOAD_DOMAIN, &version, &kind, boundary_id.as_bytes()])
            }
            FirstAdmissionPayloadBodyV1::LogicalCycleOpened { anchor } => encode_fields(&[
                PAYLOAD_DOMAIN,
                &version,
                &kind,
                anchor.canonical_record_id().as_bytes(),
                &anchor.canonical_cycle_order().to_be_bytes(),
                anchor.canonical_envelope_hash().as_bytes(),
                anchor.canonical_after_state_hash().as_bytes(),
                &anchor.canonical_prefix_digest_version().to_be_bytes(),
                anchor.canonical_prefix_digest().as_bytes(),
            ]),
        }
    }

    /// Decodes strict canonical payload bytes.
    ///
    /// # Errors
    /// Returns an error for a wrong domain, version, kind, tag, order, width, length, text value,
    /// trailing bytes, or any byte sequence that does not re-encode exactly.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryError> {
        let mut reader = FieldReader::new(bytes);
        expect_exact(reader.field(1)?, PAYLOAD_DOMAIN)?;
        expect_u16(reader.field(2)?, CODEC_VERSION)?;
        let kind = decode_kind(reader.field(3)?)?;
        let value = match kind {
            FirstAdmissionEventKind::ProjectRegistered => Self::project_registered(
                decode_text("prompt", reader.field(4)?)?,
                decode_digest(reader.field(5)?)?,
                decode_text("repository_root", reader.field(6)?)?,
                decode_text("root_logical_agent_id", reader.field(7)?)?,
            )?,
            FirstAdmissionEventKind::FormalSessionObserved => {
                Self::formal_session_observed(decode_text("boundary_id", reader.field(4)?)?)?
            }
            FirstAdmissionEventKind::LogicalCycleOpened => {
                let canonical_record_id = decode_text("canonical_record_id", reader.field(4)?)?;
                let canonical_cycle_order = decode_u64(reader.field(5)?)?;
                let canonical_envelope_hash = decode_digest(reader.field(6)?)?;
                let canonical_after_state_hash = decode_digest(reader.field(7)?)?;
                expect_u16(reader.field(8)?, CODEC_VERSION)?;
                let canonical_prefix_digest = decode_digest(reader.field(9)?)?;
                Self::logical_cycle_opened(SegmentEntryInputV1::new(
                    canonical_record_id,
                    canonical_cycle_order,
                    canonical_envelope_hash,
                    canonical_after_state_hash,
                    CODEC_VERSION,
                    canonical_prefix_digest,
                )?)
            }
        };
        reader.finish()?;
        ensure_canonical(bytes, &value.encode())?;
        Ok(value)
    }
}

fn decode_kind(bytes: &[u8]) -> Result<FirstAdmissionEventKind, ProjectHistoryError> {
    FirstAdmissionEventKind::from_code(decode_u16(bytes)?)
        .ok_or(ProjectHistoryError::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(label: &[u8]) -> Sha256Digest {
        Sha256Digest::of_payload(label)
    }

    fn anchor() -> SegmentEntryInputV1 {
        SegmentEntryInputV1::new(
            "record-1",
            1,
            digest(b"envelope"),
            digest(b"canonical-after"),
            1,
            digest(b"prefix"),
        )
        .unwrap()
    }

    #[test]
    fn all_payload_kinds_round_trip_exactly() {
        let payloads = [
            FirstAdmissionPayloadV1::project_registered(
                "exact prompt",
                digest(b"raw hook input"),
                "/verified/root",
                "root-agent-1",
            )
            .unwrap(),
            FirstAdmissionPayloadV1::formal_session_observed("admission-v1-boundary").unwrap(),
            FirstAdmissionPayloadV1::logical_cycle_opened(anchor()),
        ];

        for payload in payloads {
            assert_eq!(FirstAdmissionPayloadV1::decode(&payload.encode()), Ok(payload));
        }
    }

    #[test]
    fn malformed_framing_fails_closed() {
        let encoded =
            FirstAdmissionPayloadV1::formal_session_observed("boundary-1").unwrap().encode();
        let mut cases = Vec::new();

        let mut wrong_domain = encoded.clone();
        wrong_domain[10] ^= 1;
        cases.push(wrong_domain);
        let mut wrong_version = encoded.clone();
        wrong_version[PAYLOAD_DOMAIN.len() + 21] = 2;
        cases.push(wrong_version);
        let mut wrong_tag = encoded.clone();
        wrong_tag[1] = 2;
        cases.push(wrong_tag);
        let mut wrong_length = encoded.clone();
        wrong_length[9] += 1;
        cases.push(wrong_length);
        let mut trailing = encoded.clone();
        trailing.push(0);
        cases.push(trailing);

        for bytes in cases {
            assert_eq!(
                FirstAdmissionPayloadV1::decode(&bytes),
                Err(ProjectHistoryError::InvalidEncoding)
            );
        }
    }
}
