use crate::canonical_evidence::ProvenanceRef;

use super::{ProjectHistoryError, decode_optional_text, decode_u16};

pub(super) const fn provenance_status(value: &ProvenanceRef) -> u16 {
    match value {
        ProvenanceRef::Known(_) => 1,
        ProvenanceRef::Unavailable => 2,
        ProvenanceRef::NotApplicable => 3,
    }
}

pub(super) fn decode_provenance(
    status: &[u8],
    value: &[u8],
) -> Result<ProvenanceRef, ProjectHistoryError> {
    match (decode_u16(status)?, decode_optional_text("provenance", value)?) {
        (1, Some(value)) => Ok(ProvenanceRef::Known(value)),
        (2, None) => Ok(ProvenanceRef::Unavailable),
        (3, None) => Ok(ProvenanceRef::NotApplicable),
        _ => Err(ProjectHistoryError::InvalidEncoding),
    }
}
