//! Port for read-only access to stored raw evidence.

use ody_domain::raw_evidence::RawEvidenceRecord;

/// Read-adapter error.
pub type RawEvidenceReadError = Box<dyn std::error::Error + Send + Sync>;
/// Read-adapter result.
pub type RawEvidenceReadResult<T> = Result<T, RawEvidenceReadError>;

/// Read-only persistence boundary for exact-cycle evidence queries.
pub trait RawEvidenceReader: Send + Sync {
    /// Lists every stored row for one exact cycle in database row order.
    ///
    /// # Errors
    ///
    /// Returns an adapter error when persistent storage cannot perform the query.
    fn list_cycle(&self, cycle_id: &str) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>>;

    /// Reads one event only when both its cycle and event identifiers match.
    ///
    /// # Errors
    ///
    /// Returns an adapter error when persistent storage cannot perform the lookup.
    fn show_cycle_event(
        &self,
        cycle_id: &str,
        event_id: &str,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>>;

    /// Reads later prompt receipts for one exact cycle and session in durable row order.
    /// Metadata filters candidates only; the consumer must recheck each exact raw body.
    ///
    /// # Errors
    /// Returns an adapter error when persistent storage cannot perform the query.
    fn user_continuation_receipts(
        &self,
        cycle_id: &str,
        session_id: &str,
        after_row_id: i64,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>>;
}
