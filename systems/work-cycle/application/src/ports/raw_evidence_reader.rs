//! Port for read-only access to stored raw evidence.

use ody_domain::raw_evidence::RawEvidenceRecord;

/// Read-adapter error.
pub type RawEvidenceReadError = Box<dyn std::error::Error + Send + Sync>;
/// Read-adapter result.
pub type RawEvidenceReadResult<T> = Result<T, RawEvidenceReadError>;

/// Read-only persistence boundary for exact-cycle evidence queries.
pub trait RawEvidenceReader: Send + Sync {
    /// Pages the latest finished or deferred foreground request per original scope.
    /// Filters are candidates only; consumers validate request, result and delivery.
    ///
    /// # Errors
    /// Returns a storage error without modifying existing evidence.
    fn host_observation_notice_requests(
        &self, installation_id: &str, session_id: &str, after_row: i64, limit: u32,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>>;

    /// Reads one page of unfinished host-observation requests for an installation.
    /// This includes original closed cycles; callers must validate every raw record.
    /// The cursor is a durable row ID, not a request expiry.
    ///
    /// # Errors
    /// Returns a storage error without constructing or repairing any evidence.
    fn pending_host_observation_requests(
        &self,
        installation_id: &str,
        after_row: i64,
        limit: u32,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>>;

    /// Reads the newest exact cycle/kind/summary candidate before an optional row.
    /// The consumer validates the body and its authority; summary is only a filter.
    ///
    /// # Errors
    /// Returns an adapter error when persistent storage cannot perform the query.
    fn latest_cycle_summary(
        &self,
        cycle_id: &str,
        kind: &str,
        summary: &str,
        before_row: Option<i64>,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>>;

    /// Lists every stored row for one exact cycle in database row order.
    ///
    /// # Errors
    ///
    /// Returns an adapter error when persistent storage cannot perform the query.
    fn list_cycle(&self, cycle_id: &str) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>>;

    /// Lists one exact kind within a cycle in durable row order, retaining each selected body.
    ///
    /// # Errors
    /// Returns an adapter error when persistent storage cannot perform the query.
    fn list_cycle_kind(
        &self,
        cycle_id: &str,
        kind: &str,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>>;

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

    /// Reads the newest row of an exact kind. Optional metadata fields identify
    /// (value, observation scope, delivery). Returns the newest value transition in
    /// each scope after removing repeat deliveries. Without a scope, a value is its
    /// own scope, preserving first-observation deduplication for opaque events.
    /// Metadata grants no workflow authority.
    ///
    /// # Errors
    /// Returns an adapter error when persistent storage cannot perform the lookup.
    fn latest_cycle_kind(
        &self,
        cycle_id: &str,
        kind: &str,
        metadata_identity: Option<(&str, &str, &str)>,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>>;

    /// Reads the latest exact-cycle/kind row with an exact string metadata field.
    /// The consumer must validate its body; this filter grants no authority.
    ///
    /// # Errors
    /// Returns an adapter error when persistent storage cannot perform the lookup.
    fn latest_cycle_kind_matching(
        &self,
        cycle_id: &str,
        kind: &str,
        field: &str,
        value: &str,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>>;

    /// Reads the first exact-cycle/kind row with an exact string metadata field.
    /// This preserves a delivery's original observation when later copies arrive.
    ///
    /// # Errors
    /// Returns an adapter error without changing stored evidence.
    fn first_cycle_kind_matching(
        &self,
        cycle_id: &str,
        kind: &str,
        field: &str,
        value: &str,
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
