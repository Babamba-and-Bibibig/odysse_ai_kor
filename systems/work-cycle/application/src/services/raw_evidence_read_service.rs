//! Exact-cycle raw-evidence read use cases.

use crate::ports::raw_evidence_reader::{RawEvidenceReadResult, RawEvidenceReader};
use ody_domain::raw_evidence::RawEvidenceRecord;

/// Coordinates input validation with a read-only evidence adapter.
pub struct RawEvidenceReadService {
    reader: Box<dyn RawEvidenceReader>,
}

impl RawEvidenceReadService {
    /// Creates a read service from its outbound adapter.
    #[must_use]
    pub fn new(reader: impl RawEvidenceReader + 'static) -> Self {
        Self { reader: Box::new(reader) }
    }

    /// Lists every stored row for one exact cycle.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty cycle identifier or a persistence failure.
    pub fn list_cycle(&self, cycle_id: &str) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        validate_required_identifier("cycle_id", cycle_id)?;
        self.reader.list_cycle(cycle_id)
    }

    /// Reads one exact event within one exact cycle.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty identifier or a persistence failure.
    pub fn show_cycle_event(
        &self,
        cycle_id: &str,
        event_id: &str,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        validate_required_identifier("cycle_id", cycle_id)?;
        validate_required_identifier("event_id", event_id)?;
        self.reader.show_cycle_event(cycle_id, event_id)
    }

    /// Reads exact-cycle, same-session continuation receipt candidates after one row cursor.
    ///
    /// # Errors
    /// Returns an error for invalid inputs or a persistence failure.
    pub fn user_continuation_receipts(
        &self,
        cycle_id: &str,
        session_id: &str,
        after_row_id: i64,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        validate_required_identifier("cycle_id", cycle_id)?;
        validate_required_identifier("session_id", session_id)?;
        if after_row_id < 0 {
            return Err("after_row_id는 음수일 수 없습니다".into());
        }
        self.reader.user_continuation_receipts(cycle_id, session_id, after_row_id)
    }
}

fn validate_required_identifier(name: &str, value: &str) -> RawEvidenceReadResult<()> {
    if value.trim().is_empty() { Err(format!("{name}은 비어 있을 수 없습니다").into()) } else { Ok(()) }
}
