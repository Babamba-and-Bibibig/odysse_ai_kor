//! Read-only port for canonical-selected provider usage values.

use std::collections::HashSet;
use std::fmt;

use ody_domain::operational_token_usage::{
    OperationalTokenUsage, OperationalTokenUsageError, OperationalTokenUsageTarget,
    OperationalTokenUsageUnavailableReason,
};
use ody_domain::project_history::CanonicalAnchorV1;

/// Canonical root-session identity retained for Project History sequence lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTokenSnapshotRequest {
    root_session_id: String,
}

impl SessionTokenSnapshotRequest {
    /// Retains a root session after rejecting blank or NUL-containing identity.
    pub fn new(root_session_id: impl Into<String>) -> Result<Self, OperationalTokenUsageError> {
        let root_session_id = root_session_id.into();
        if root_session_id.trim().is_empty() || root_session_id.contains('\0') {
            return Err(OperationalTokenUsageError::InvalidIdentifier("root session identity"));
        }
        Ok(Self { root_session_id })
    }

    /// Returns the root runtime session identity to match to Project History.
    pub fn root_session_id(&self) -> &str {
        &self.root_session_id
    }
}

/// One selected target bound to the exact root turn that dispatched it, when it is a child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedTokenDiscoveryItem {
    target: OperationalTokenUsageTarget,
    expected_parent_root_turn_id: Option<String>,
}

/// A History-selected window. Boundary pairs are exact canonical exit and entry anchors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentTokenRange {
    /// The complete target belongs to this segment.
    Whole,
    /// The root is read only to authenticate a child's parent; its usage is not charged.
    IdentityOnly,
    /// A child spans a History boundary and requires the captured checkpoint on that side.
    Child {
        /// The preceding segment's exit and this segment's entry.
        start: Option<(CanonicalAnchorV1, CanonicalAnchorV1)>,
        /// This segment's exit and the following segment's entry.
        end: Option<(CanonicalAnchorV1, CanonicalAnchorV1)>,
    },
}

impl SelectedTokenDiscoveryItem {
    /// Creates a selected target, requiring an exact parent root turn only for child targets.
    pub fn new(
        target: OperationalTokenUsageTarget,
        expected_parent_root_turn_id: Option<String>,
    ) -> Result<Self, OperationalTokenUsageError> {
        let valid = match (&target, &expected_parent_root_turn_id) {
            (OperationalTokenUsageTarget::Root { .. }, None) => true,
            (OperationalTokenUsageTarget::Child { .. }, Some(parent_turn)) => {
                !parent_turn.trim().is_empty() && !parent_turn.contains('\0')
            }
            _ => false,
        };
        if !valid {
            return Err(OperationalTokenUsageError::InvalidInterval(
                "selected target requires an exact child parent root turn",
            ));
        }
        Ok(Self { target, expected_parent_root_turn_id })
    }

    /// Returns the selected runtime target.
    pub const fn target(&self) -> &OperationalTokenUsageTarget {
        &self.target
    }
    /// Returns the exact parent root turn expected for a selected child target.
    pub fn expected_parent_root_turn_id(&self) -> Option<&str> {
        self.expected_parent_root_turn_id.as_deref()
    }
}

/// Ordered canonical-selected discovery input. Provider ordinals, offsets, and hashes cannot enter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedTokenDiscoveryRequest {
    items: Vec<SelectedTokenDiscoveryItem>,
}

impl SelectedTokenDiscoveryRequest {
    /// Creates a nonempty request with unique targets and every child linked to a selected root.
    pub fn new(items: Vec<SelectedTokenDiscoveryItem>) -> Result<Self, OperationalTokenUsageError> {
        validate_selected_items(items.iter())?;
        Ok(Self { items })
    }

    /// Returns the selected items in canonical discovery order.
    pub fn items(&self) -> &[SelectedTokenDiscoveryItem] {
        &self.items
    }
}

/// Provider values in request order. A missing target does not discard other values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedTokenSnapshot {
    readings: Vec<(OperationalTokenUsageTarget, TokenLedgerReadResult<OperationalTokenUsage>)>,
}

impl SelectedTokenSnapshot {
    /// Retains each requested target and its observed value or read failure.
    pub fn new(
        readings: Vec<(OperationalTokenUsageTarget, TokenLedgerReadResult<OperationalTokenUsage>)>,
    ) -> Self {
        Self { readings }
    }
    /// Returns target values in request order.
    pub fn readings(
        &self,
    ) -> &[(OperationalTokenUsageTarget, TokenLedgerReadResult<OperationalTokenUsage>)] {
        &self.readings
    }
}

fn validate_selected_items<'a>(
    items: impl IntoIterator<Item = &'a SelectedTokenDiscoveryItem>,
) -> Result<(), OperationalTokenUsageError> {
    let items = items.into_iter().collect::<Vec<_>>();
    let unique = items.iter().map(|item| item.target()).collect::<HashSet<_>>();
    let roots = items
        .iter()
        .filter_map(|item| match item.target() {
            OperationalTokenUsageTarget::Root { runtime_session_id, runtime_turn_id } => {
                Some((runtime_session_id.as_str(), runtime_turn_id.as_str()))
            }
            OperationalTokenUsageTarget::Child { .. } => None,
        })
        .collect::<HashSet<_>>();
    let missing_parent = items.iter().any(|item| match item.target() {
        OperationalTokenUsageTarget::Child { root_runtime_session_id, .. } => {
            match item.expected_parent_root_turn_id() {
                Some(parent_turn) => {
                    !roots.contains(&(root_runtime_session_id.as_str(), parent_turn))
                }
                None => true,
            }
        }
        OperationalTokenUsageTarget::Root { .. } => false,
    });
    if items.is_empty() || unique.len() != items.len() || missing_parent {
        return Err(OperationalTokenUsageError::InvalidInterval(
            "selected items require ordered unique targets and exact parent roots",
        ));
    }
    Ok(())
}

/// Reads provider values for the canonical-selected targets without judging task completion.
pub trait SelectedTokenReader: Send + Sync {
    /// Reads each selected thread once and retains per-target failures.
    fn read_selected_token_snapshot(
        &self,
        request: &SelectedTokenDiscoveryRequest,
    ) -> TokenLedgerReadResult<SelectedTokenSnapshot>;
}

/// Stable classification of a token-ledger read failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenLedgerReadErrorKind {
    /// Observed response identities or cumulative usages conflict.
    ConflictingUsageEvidence,
    /// The requested components have no verified common aggregation basis.
    AggregationBasisMismatch,
    /// The required source is unavailable.
    SourceUnavailable,
    /// More than one source matches the requested identity.
    SourceAmbiguous,
    /// The source is unsafe to read or changed during acquisition.
    SourceUnsafeOrChanged,
    /// The source does not use the supported record format.
    UnsupportedFormat,
    /// A record is malformed or has an invalid ordinal.
    MalformedOrOrdinal,
    /// Turn boundaries or turn state are inconsistent.
    Turn,
    /// Token usage records are missing or invalid.
    Token,
    /// Delegated spawn records are missing or inconsistent.
    Spawn,
    /// Child source identity or parent correlation is invalid.
    Child,
    /// A cumulative token counter decreased or checked token arithmetic overflowed.
    Arithmetic,
}

impl TokenLedgerReadErrorKind {
    /// Stable provider-neutral category code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ConflictingUsageEvidence => "conflicting-usage-evidence",
            Self::AggregationBasisMismatch => "aggregation-basis-mismatch",
            Self::SourceUnavailable => "source-unavailable",
            Self::SourceAmbiguous => "source-ambiguous",
            Self::SourceUnsafeOrChanged => "source-unsafe-or-changed",
            Self::UnsupportedFormat => "unsupported-format",
            Self::MalformedOrOrdinal => "malformed-or-ordinal",
            Self::Turn => "turn",
            Self::Token => "token",
            Self::Spawn => "spawn",
            Self::Child => "child",
            Self::Arithmetic => "arithmetic",
        }
    }
}

/// Path-free token-ledger adapter failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenLedgerReadError {
    kind: TokenLedgerReadErrorKind,
    unavailable_reason: Option<OperationalTokenUsageUnavailableReason>,
}

impl TokenLedgerReadError {
    /// Creates a conflict that must never be hidden by legacy fallback.
    pub const fn conflicting_usage_evidence() -> Self {
        Self::new(TokenLedgerReadErrorKind::ConflictingUsageEvidence)
    }
    /// Creates a failure for components without a common observation basis.
    pub const fn aggregation_basis_mismatch() -> Self {
        Self::new(TokenLedgerReadErrorKind::AggregationBasisMismatch)
    }
    const fn new(kind: TokenLedgerReadErrorKind) -> Self {
        Self {
            kind,
            unavailable_reason: match kind {
                TokenLedgerReadErrorKind::SourceUnavailable => {
                    Some(OperationalTokenUsageUnavailableReason::SourceUnavailable)
                }
                _ => None,
            },
        }
    }

    /// Creates a required-source-unavailable failure.
    pub const fn source_unavailable() -> Self {
        Self::new(TokenLedgerReadErrorKind::SourceUnavailable)
    }
    /// Creates an ambiguous-source failure.
    pub const fn source_ambiguous() -> Self {
        Self::new(TokenLedgerReadErrorKind::SourceAmbiguous)
    }
    /// Creates a failure for an unsafe source or one that changed during acquisition.
    pub const fn source_unsafe_or_changed() -> Self {
        Self::new(TokenLedgerReadErrorKind::SourceUnsafeOrChanged)
    }
    /// Creates an unsupported-record-format failure.
    pub const fn unsupported_format() -> Self {
        Self::new(TokenLedgerReadErrorKind::UnsupportedFormat)
    }
    /// Creates a malformed-record or invalid-ordinal failure.
    pub const fn malformed_or_ordinal() -> Self {
        Self::new(TokenLedgerReadErrorKind::MalformedOrOrdinal)
    }
    /// Creates a turn-structure failure.
    pub const fn turn() -> Self {
        Self::new(TokenLedgerReadErrorKind::Turn)
    }
    /// Creates a token-record failure.
    pub const fn token() -> Self {
        Self::new(TokenLedgerReadErrorKind::Token)
    }
    /// Creates a delegated-spawn failure.
    pub const fn spawn() -> Self {
        Self::new(TokenLedgerReadErrorKind::Spawn)
    }
    /// Creates a child-source or parent-correlation failure.
    pub const fn child() -> Self {
        Self::new(TokenLedgerReadErrorKind::Child)
    }
    /// Creates a checked-arithmetic failure.
    pub const fn arithmetic() -> Self {
        Self::new(TokenLedgerReadErrorKind::Arithmetic)
    }

    /// Returns the stable failure classification.
    pub const fn kind(self) -> TokenLedgerReadErrorKind {
        self.kind
    }
    /// Returns the stable provider-neutral detail code.
    pub const fn detail(self) -> &'static str {
        self.kind.code()
    }
    /// Returns the typed unavailability reason when this failure maps directly to one.
    pub const fn unavailable_reason(self) -> Option<OperationalTokenUsageUnavailableReason> {
        self.unavailable_reason
    }
}

impl fmt::Display for TokenLedgerReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.kind.code())
    }
}

impl std::error::Error for TokenLedgerReadError {}

/// Result returned by a read-only operational token-ledger adapter.
pub type TokenLedgerReadResult<T> = Result<T, TokenLedgerReadError>;
