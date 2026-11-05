//! Records already attributed activity without changing canonical state or History.

use crate::ports::raw_evidence_writer::{RawEvidenceWriteResult, RawEvidenceWriter};
use ody_domain::raw_evidence::{RawEvidenceAppend, RawEvidenceInput};

/// Validates the minimum producer contract before calling the append port.
pub struct RawEvidenceWriteService<W> {
    writer: W,
}

impl<W: RawEvidenceWriter> RawEvidenceWriteService<W> {
    /// Composes the service with an append adapter.
    pub const fn new(writer: W) -> Self {
        Self { writer }
    }

    /// Records actual activity attributed to a verified caller or an explicitly verified target.
    ///
    /// # Errors
    /// Returns an error for missing identity/provenance or a failed append.
    pub fn record(&self, input: &RawEvidenceInput) -> RawEvidenceWriteResult<RawEvidenceAppend> {
        for (name, value) in [
            ("event_id", input.event_id.as_str()),
            ("cycle_id", &input.cycle_id),
            ("kind", &input.kind),
            ("role_name", &input.role_name),
            ("body", &input.body),
            ("metadata_json", &input.metadata_json),
            ("received_at", &input.received_at),
        ] {
            if value.trim().is_empty() {
                return Err(format!("{name} must not be empty").into());
            }
        }
        self.writer.append(input)
    }
}
