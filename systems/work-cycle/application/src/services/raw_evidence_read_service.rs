//! Exact-cycle raw-evidence read use cases.

use crate::ports::raw_evidence_reader::{RawEvidenceReadResult, RawEvidenceReader};
use ody_domain::raw_evidence::RawEvidenceRecord;

/// Coordinates input validation with a read-only evidence adapter.
pub struct RawEvidenceReadService {
    reader: Box<dyn RawEvidenceReader>,
}

impl RawEvidenceReadService {
    /// Pages finished and deferred foreground scopes for a real receiving session.
    ///
    /// # Errors
    /// Rejects invalid identities, cursor, page size, or storage errors.
    pub fn host_observation_notice_requests(
        &self, installation_id: &str, session_id: &str, after_row: i64, limit: u32,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        validate_required_identifier("installation_id", installation_id)?;
        validate_required_identifier("session_id", session_id)?;
        if after_row < 0 || !(1..=100).contains(&limit) {
            return Err("host observation page requires a nonnegative cursor and limit 1..100".into());
        }
        self.reader.host_observation_notice_requests(installation_id, session_id, after_row, limit)
    }

    /// Pages unfinished requests without replaying unrelated raw history.
    ///
    /// # Errors
    /// Rejects an invalid installation, cursor, batch size, or persistence error.
    pub fn pending_host_observation_requests(
        &self,
        installation_id: &str,
        after_row: i64,
        limit: u32,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        validate_required_identifier("installation_id", installation_id)?;
        if after_row < 0 || !(1..=100).contains(&limit) {
            return Err("host observation page requires a nonnegative cursor and limit 1..100".into());
        }
        self.reader.pending_host_observation_requests(installation_id, after_row, limit)
    }

    /// Selects one exact candidate without loading unrelated trace bodies.
    ///
    /// # Errors
    /// Returns an error for invalid inputs or a persistence failure.
    pub fn latest_cycle_summary(
        &self,
        cycle_id: &str,
        kind: &str,
        summary: &str,
        before_row: Option<i64>,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        for (name, value) in [("cycle_id", cycle_id), ("kind", kind), ("summary", summary)] {
            validate_required_identifier(name, value)?;
        }
        if before_row.is_some_and(|row| row <= 0) {
            return Err("before_row must be positive".into());
        }
        self.reader.latest_cycle_summary(cycle_id, kind, summary, before_row)
    }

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

    /// Lists one exact kind without loading unrelated raw bodies.
    ///
    /// # Errors
    /// Returns an error for an empty identifier or a persistence failure.
    pub fn list_cycle_kind(
        &self,
        cycle_id: &str,
        kind: &str,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        validate_required_identifier("cycle_id", cycle_id)?;
        validate_required_identifier("kind", kind)?;
        self.reader.list_cycle_kind(cycle_id, kind)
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

    /// Reads one latest exact-kind candidate without loading the cycle's raw history.
    ///
    /// # Errors
    /// Returns an error for empty identifiers or a persistence failure.
    pub fn latest_cycle_kind(
        &self,
        cycle_id: &str,
        kind: &str,
        metadata_identity: Option<(&str, &str, &str)>,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        validate_required_identifier("cycle_id", cycle_id)?;
        validate_required_identifier("kind", kind)?;
        if let Some((value, scope, delivery)) = metadata_identity {
            for field in [value, scope, delivery] {
                validate_required_identifier("metadata_identity", field)?;
            }
        }
        self.reader.latest_cycle_kind(cycle_id, kind, metadata_identity)
    }

    /// Reads one metadata-filtered candidate without loading raw history bodies.
    ///
    /// # Errors
    /// Returns an error for empty identifiers or a persistence failure.
    pub fn latest_cycle_kind_matching(
        &self,
        cycle_id: &str,
        kind: &str,
        field: &str,
        value: &str,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        for (name, input) in [("cycle_id", cycle_id), ("kind", kind), ("field", field), ("value", value)] {
            validate_required_identifier(name, input)?;
        }
        self.reader.latest_cycle_kind_matching(cycle_id, kind, field, value)
    }

    /// Reads only the first observation of an exact metadata identity.
    ///
    /// # Errors
    /// Returns an error for empty identifiers or a persistence failure.
    pub fn first_cycle_kind_matching(
        &self,
        cycle_id: &str,
        kind: &str,
        field: &str,
        value: &str,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        for (name, input) in [("cycle_id", cycle_id), ("kind", kind), ("field", field), ("value", value)] {
            validate_required_identifier(name, input)?;
        }
        self.reader.first_cycle_kind_matching(cycle_id, kind, field, value)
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
            return Err("after_row_id must not be negative".into());
        }
        self.reader.user_continuation_receipts(cycle_id, session_id, after_row_id)
    }
}

fn validate_required_identifier(name: &str, value: &str) -> RawEvidenceReadResult<()> {
    if value.trim().is_empty() { Err(format!("{name} must not be empty").into()) } else { Ok(()) }
}
