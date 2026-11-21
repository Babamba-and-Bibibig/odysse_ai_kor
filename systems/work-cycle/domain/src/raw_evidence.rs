//! Stored raw-evidence values with no workflow interpretation.

/// One development-trace row read exactly from persistent storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEvidenceRecord {
    /// Database-assigned row identifier.
    pub row_id: i64,
    /// Caller-provided event identifier.
    pub event_id: String,
    /// Exact stored cycle identifier.
    pub cycle_id: String,
    /// Optional runtime turn identifier.
    pub user_turn_id: Option<String>,
    /// Unparsed stored kind text, including unknown legacy spellings.
    pub kind_raw: String,
    /// Optional producer role text.
    pub role_name: Option<String>,
    /// Stored display summary.
    pub summary: String,
    /// Stored raw evidence body.
    pub body: String,
    /// Unparsed stored metadata text, including malformed legacy content.
    pub metadata_json_raw: String,
    /// Optional legacy per-cycle sequence.
    pub sequence_no: Option<i64>,
    /// Optional stored content hash. Missing hashes remain missing.
    pub content_hash: Option<String>,
    /// Stored source timestamp text.
    pub created_at: String,
}

/// An observed event or explicit submission already attributed to one formal cycle.
/// Storage assigns the row order; the producer owns event identity and source semantics.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawEvidenceInput {
    /// Producer identity, scoped to its session, turn, and event phase.
    pub event_id: String,
    /// Verified cycle membership or exact protected-command target; not execution authority.
    pub cycle_id: String,
    /// Actual runtime turn, when supplied by the producer.
    pub user_turn_id: Option<String>,
    /// Observation or submission category, without workflow interpretation.
    pub kind: String,
    /// Verified actor role, or an explicit unconfirmed label for target-only diagnostics.
    pub role_name: String,
    /// Short factual description.
    pub summary: String,
    /// UTF-8 evidence in the producer's declared storage representation.
    pub body: String,
    /// Stable consumed facts and provenance; excludes arrival time and unused transport fields.
    pub metadata_json: String,
    /// Time this observation was received; never an event identity.
    pub received_at: String,
}

/// Outcome of one append with exact event-identity readback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawEvidenceAppend {
    /// A new observation was committed.
    Appended(i64),
    /// The same event and consumed facts were already stored.
    Replayed(i64),
}
