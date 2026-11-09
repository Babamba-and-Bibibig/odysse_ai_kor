//! Exact operational-token attribution for canonical root and delegated child turns.
mod segments;

use std::collections::{BTreeMap, BTreeSet};

use ody_domain::canonical_evidence::CanonicalRole;
use ody_domain::operational_token_usage::{
    OperationalTokenObservationUnavailableReason, OperationalTokenUsage,
    OperationalTokenUsageTarget,
};
use ody_domain::project_history::CanonicalAnchorV1;

use crate::ports::token_ledger_reader::{
    SelectedTokenDiscoveryItem, SelectedTokenDiscoveryRequest, SelectedTokenReader,
    SelectedTokenSnapshot, TokenLedgerReadError, TokenLedgerReadResult,
};

/// Canonical partition assigned to one selected runtime target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalSelectedTokenPartition {
    /// Attributes a selected root turn to the root orchestra.
    Orchestra,
    /// Attributes a selected child turn to its canonical delegated role.
    Role(CanonicalRole),
}

/// One ordered target and its canonical aggregate partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalSelectedTokenBinding {
    discovery_item: SelectedTokenDiscoveryItem,
    partition: OperationalSelectedTokenPartition,
}

/// Display evidence derived from the selected canonical prefix, never token arithmetic.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct OperationalTokenPartContext {
    start_reason: String,
    first_record_id: String,
    first_record_order: u64,
    last_record_id: String,
    last_record_order: u64,
    last_event: String,
    stages: Vec<u8>,
    cutoff_order: u64,
}

impl OperationalSelectedTokenBinding {
    /// Creates a binding after enforcing root/orchestra or child/role pairing and parent validity.
    pub fn new(
        target: OperationalTokenUsageTarget,
        partition: OperationalSelectedTokenPartition,
        expected_parent_root_turn_id: Option<String>,
    ) -> Result<Self, OperationalTokenObservationUnavailableReason> {
        let valid = match (&target, partition) {
            (
                OperationalTokenUsageTarget::Root { .. },
                OperationalSelectedTokenPartition::Orchestra,
            ) => true,
            (
                OperationalTokenUsageTarget::Child { .. },
                OperationalSelectedTokenPartition::Role(role),
            ) => {
                matches!(
                    role,
                    CanonicalRole::Planning
                        | CanonicalRole::Codegen
                        | CanonicalRole::Review
                        | CanonicalRole::Test
                        | CanonicalRole::CycleReport
                )
            }
            _ => false,
        };
        if !valid {
            return Err(
                OperationalTokenObservationUnavailableReason::CanonicalRuntimeJoinUnavailable,
            );
        }
        let discovery_item = SelectedTokenDiscoveryItem::new(target, expected_parent_root_turn_id)
            .map_err(|_| {
                OperationalTokenObservationUnavailableReason::CanonicalRuntimeJoinUnavailable
            })?;
        Ok(Self { discovery_item, partition })
    }

    /// Returns the validated discovery item for this binding.
    pub const fn discovery_item(&self) -> &SelectedTokenDiscoveryItem {
        &self.discovery_item
    }
    /// Returns the bound runtime target.
    pub const fn target(&self) -> &OperationalTokenUsageTarget {
        self.discovery_item.target()
    }
    /// Returns the exact parent root turn expected for a bound child target.
    pub fn expected_parent_root_turn_id(&self) -> Option<&str> {
        self.discovery_item.expected_parent_root_turn_id()
    }
    /// Returns the canonical aggregate partition assigned to the target.
    pub const fn partition(&self) -> OperationalSelectedTokenPartition {
        self.partition
    }
}

/// Cycle-local cutoff and ordered selected target bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalSelectedTokenScope {
    logical_cycle_id: String,
    cutoff: CanonicalAnchorV1,
    bindings: Vec<OperationalSelectedTokenBinding>,
    part_contexts: BTreeMap<(String, String), OperationalTokenPartContext>,
}

impl OperationalSelectedTokenScope {
    /// Creates a nonempty cycle selection containing an orchestra root for every bound child.
    pub fn new(
        logical_cycle_id: impl Into<String>,
        cutoff: CanonicalAnchorV1,
        bindings: Vec<OperationalSelectedTokenBinding>,
    ) -> Result<Self, OperationalTokenObservationUnavailableReason> {
        let logical_cycle_id = logical_cycle_id.into();
        let roots = bindings
            .iter()
            .filter_map(|binding| match binding.target() {
                OperationalTokenUsageTarget::Root { runtime_session_id, runtime_turn_id } => {
                    Some((runtime_session_id.as_str(), runtime_turn_id.as_str()))
                }
                OperationalTokenUsageTarget::Child { .. } => None,
            })
            .collect::<BTreeSet<_>>();
        if logical_cycle_id.trim().is_empty()
            || logical_cycle_id.contains('\0')
            || bindings.is_empty()
            || !bindings
                .iter()
                .any(|binding| binding.partition == OperationalSelectedTokenPartition::Orchestra)
            || bindings.iter().any(|binding| match binding.target() {
                OperationalTokenUsageTarget::Child { root_runtime_session_id, .. } => {
                    match binding.expected_parent_root_turn_id() {
                        Some(parent_turn) => {
                            !roots.contains(&(root_runtime_session_id.as_str(), parent_turn))
                        }
                        None => true,
                    }
                }
                OperationalTokenUsageTarget::Root { .. } => false,
            })
        {
            return Err(
                OperationalTokenObservationUnavailableReason::CanonicalRuntimeJoinUnavailable,
            );
        }
        Ok(Self { logical_cycle_id, cutoff, bindings, part_contexts: BTreeMap::new() })
    }

    /// Returns the logical cycle whose runtime targets were selected.
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }
    /// Returns the exact canonical cutoff bounding the observation.
    pub const fn cutoff(&self) -> &CanonicalAnchorV1 {
        &self.cutoff
    }
    /// Returns the ordered selected target bindings.
    pub fn bindings(&self) -> &[OperationalSelectedTokenBinding] {
        &self.bindings
    }

    /// Attaches only observed root-turn bounds; missing origins remain explicitly unknown.
    /// The caller already owns the validated prefix, so this adds no store/host reads.
    pub fn with_canonical_context(mut self, rows: &[crate::ports::canonical_evidence_store::StoredCanonicalSource]) -> Self {
        use ody_domain::canonical_evidence::{CanonicalSourceKind, PersistedCycleAction, PersistedControlKind};
        self.part_contexts.clear();
        let roots = self.bindings.iter().filter_map(|binding| match binding.target() {
            OperationalTokenUsageTarget::Root { runtime_session_id, runtime_turn_id } => Some((runtime_session_id.as_str(), runtime_turn_id.as_str())),
            _ => None,
        }).collect::<BTreeSet<_>>();
        for row in rows {
            let source = row.source();
            if source.cycle_id() != self.logical_cycle_id || row.order().get() > self.cutoff.cycle_order()
                || !matches!(source.role(), CanonicalRole::User | CanonicalRole::Orchestra) { continue; }
            let (Some(session), Some(turn)) = (source.runtime().runtime_session_ref().value(), source.runtime().runtime_turn_ref().value()) else { continue };
            if !roots.contains(&(session, turn)) { continue; }
            let reason = match (source.kind(), source.stage().number(), row.action()) {
                (_, _, Some(PersistedCycleAction::Control(action))) if action.kind() == PersistedControlKind::RootTurnRecovery => "root-recovery",
                (CanonicalSourceKind::UserBoundary, 1, _) => "user-request",
                (CanonicalSourceKind::UserBoundary, 3, _) => "approval-or-correction-input",
                (CanonicalSourceKind::UserApproval, _, _) => "user-approval",
                (CanonicalSourceKind::UserBoundary, _, _) => "user-input",
                _ => "unconfirmed",
            };
            let context = self.part_contexts.entry((session.into(), turn.into())).or_insert_with(|| OperationalTokenPartContext {
                start_reason:reason.into(),first_record_id:source.record_id().into(),
                first_record_order:row.order().get(),last_record_id:String::new(),
                last_record_order:row.order().get(),last_event:String::new(),stages:Vec::new(),
                cutoff_order:self.cutoff.cycle_order(),
            });
            context.last_record_id = source.record_id().into();
            context.last_record_order = row.order().get();
            context.last_event = match row.action() {
                Some(PersistedCycleAction::Judgment(action)) => format!("{:?}", action.kind()),
                _ => format!("{:?}", source.kind()),
            };
            if !context.stages.contains(&source.stage().number()) { context.stages.push(source.stage().number()); }
        }
        for context in self.part_contexts.values_mut() { context.stages.sort_unstable(); }
        self
    }
}

/// Known subtotal and any missing contributions. An incomplete total is never presented as zero.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OperationalTokenTotal {
    known: OperationalTokenUsage,
    known_count: usize,
    missing_count: usize,
    reason: Option<OperationalTokenObservationUnavailableReason>,
}

impl OperationalTokenTotal {
    /// Adds one provided value or records why this contribution is missing.
    pub fn include(&mut self, value: &TokenLedgerReadResult<OperationalTokenUsage>) {
        let reason = match value {
            Ok(usage) => match self.known.checked_add(*usage) {
                Ok(sum) => {
                    self.known = sum;
                    self.known_count += 1;
                    return;
                }
                Err(_) => OperationalTokenObservationUnavailableReason::CounterDecreasedOrOverflow,
            },
            Err(error) => token_read_reason(*error),
        };
        self.missing_count += 1;
        self.reason.get_or_insert(reason);
    }
    /// Returns the sum of the available contributions, not necessarily the complete total.
    pub const fn known_usage(&self) -> OperationalTokenUsage {
        self.known
    }
    /// Number of contributions that supplied a value.
    pub const fn known_count(&self) -> usize {
        self.known_count
    }
    /// Number of contributions whose value could not be read.
    pub const fn missing_count(&self) -> usize {
        self.missing_count
    }
    /// Why the total is incomplete, if any.
    pub const fn unavailable_reason(&self) -> Option<OperationalTokenObservationUnavailableReason> {
        self.reason
    }
}

/// Values for one canonical scope. Scope validation is independent of provider completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalSelectedTokenUsage {
    logical_cycle_id: String,
    cutoff: CanonicalAnchorV1,
    orchestra: OperationalTokenTotal,
    roles: Vec<(CanonicalRole, OperationalTokenTotal)>,
    cycle: OperationalTokenTotal,
    parts: Vec<OperationalTokenPart>,
}

/// Contributions belonging to one actual root turn, including that turn's delegated work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalTokenPart {
    runtime_session_id: String,
    runtime_turn_id: String,
    total: OperationalTokenTotal,
    context: Option<OperationalTokenPartContext>,
}
impl OperationalTokenPart {
    /// Runtime session used by the outer caller to select the existing display session.
    pub fn runtime_session_id(&self) -> &str {
        &self.runtime_session_id
    }
    /// Available values and missing contributions for this execution.
    pub const fn total(&self) -> &OperationalTokenTotal {
        &self.total
    }
    /// Observed canonical execution bounds, separate from the provider usage cutoff.
    pub fn context(&self) -> Option<&OperationalTokenPartContext> { self.context.as_ref() }
}
impl OperationalSelectedTokenUsage {
    /// Cycle owning these values.
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }
    /// Canonical selection cutoff.
    pub const fn cutoff(&self) -> &CanonicalAnchorV1 {
        &self.cutoff
    }
    /// Root contributions.
    pub const fn orchestra(&self) -> &OperationalTokenTotal {
        &self.orchestra
    }
    /// Independent totals for the selected roles.
    pub fn roles(&self) -> &[(CanonicalRole, OperationalTokenTotal)] {
        &self.roles
    }
    /// Total and available subtotal for this scope.
    pub const fn cycle(&self) -> &OperationalTokenTotal {
        &self.cycle
    }
    /// Actual root-turn portions in canonical order.
    pub fn parts(&self) -> &[OperationalTokenPart] {
        &self.parts
    }
}

/// Selected values, or a failure to establish the scope itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalTokenObservation {
    selected: TokenLedgerReadResult<OperationalSelectedTokenUsage>,
}
impl OperationalTokenObservation {
    /// Records a source or selection error without inventing usage.
    pub fn unavailable_from_source_error(error: TokenLedgerReadError) -> Self {
        Self { selected: Err(error) }
    }
    /// Returns the scope observation.
    pub const fn selected(&self) -> &TokenLedgerReadResult<OperationalSelectedTokenUsage> {
        &self.selected
    }
}

/// Maps a path-free source failure to its display classification.
pub const fn token_read_reason(
    error: TokenLedgerReadError,
) -> OperationalTokenObservationUnavailableReason {
    use crate::ports::token_ledger_reader::TokenLedgerReadErrorKind as K;
    use OperationalTokenObservationUnavailableReason as R;
    match error.kind() {
        K::ConflictingUsageEvidence => R::ConflictingUsageEvidence,
        K::AggregationBasisMismatch => R::AggregationBasisMismatch,
        K::SourceUnavailable => R::SourceUnavailable,
        K::SourceAmbiguous => R::SourceAmbiguous,
        K::SourceUnsafeOrChanged => R::SourceUnsafeOrChanged,
        K::UnsupportedFormat => R::UnsupportedConsumedGrammar,
        K::MalformedOrOrdinal => R::MalformedOrOrdinal,
        K::Turn => R::TurnBoundaryUnavailable,
        K::Token => R::ExactCheckpointUnavailable,
        K::Spawn => R::SelectedSpawnUnavailable,
        K::Child => R::SelectedChildUnavailable,
        K::Arithmetic => R::CounterDecreasedOrOverflow,
    }
}

/// Combines provider values using canonical target and role assignments.
pub struct OperationalTokenObservationService<'a> {
    selected_reader: &'a dyn SelectedTokenReader,
}
impl<'a> OperationalTokenObservationService<'a> {
    /// Uses the existing provider reader.
    pub const fn new(selected_reader: &'a dyn SelectedTokenReader) -> Self {
        Self { selected_reader }
    }
    /// Reads and aggregates the selected targets once.
    pub fn observe(&self, scope: &OperationalSelectedTokenScope) -> OperationalTokenObservation {
        let selected = (|| {
            let bindings = normalize_selected_bindings(&scope.bindings)
                .map_err(|_| TokenLedgerReadError::source_ambiguous())?;
            let request = SelectedTokenDiscoveryRequest::new(
                bindings.iter().map(|binding| binding.discovery_item.clone()).collect(),
            )
            .map_err(|_| TokenLedgerReadError::source_ambiguous())?;
            let snapshot = self.selected_reader.read_selected_token_snapshot(&request)?;
            fold_selected_snapshot(scope, &bindings, snapshot)
        })();
        OperationalTokenObservation { selected }
    }
}

fn normalize_selected_bindings(
    bindings: &[OperationalSelectedTokenBinding],
) -> Result<Vec<OperationalSelectedTokenBinding>, OperationalTokenObservationUnavailableReason> {
    let mut normalized: Vec<OperationalSelectedTokenBinding> = Vec::with_capacity(bindings.len());
    for binding in bindings {
        if let Some(existing) = normalized
            .iter()
            .find(|existing| same_runtime_target(existing.target(), binding.target()))
        {
            if existing != binding {
                return Err(
                    OperationalTokenObservationUnavailableReason::CanonicalRuntimeJoinUnavailable,
                );
            }
        } else {
            normalized.push(binding.clone());
        }
    }
    Ok(normalized)
}

fn same_runtime_target(
    left: &OperationalTokenUsageTarget,
    right: &OperationalTokenUsageTarget,
) -> bool {
    match (left, right) {
        (
            OperationalTokenUsageTarget::Root {
                runtime_session_id: left_session,
                runtime_turn_id: left_turn,
            },
            OperationalTokenUsageTarget::Root {
                runtime_session_id: right_session,
                runtime_turn_id: right_turn,
            },
        ) => left_session == right_session && left_turn == right_turn,
        (
            OperationalTokenUsageTarget::Child {
                runtime_agent_id: left_agent,
                child_runtime_turn_id: left_turn,
                ..
            },
            OperationalTokenUsageTarget::Child {
                runtime_agent_id: right_agent,
                child_runtime_turn_id: right_turn,
                ..
            },
        ) => left_agent == right_agent && left_turn == right_turn,
        _ => false,
    }
}

pub(super) fn fold_selected_snapshot(
    scope: &OperationalSelectedTokenScope,
    bindings: &[OperationalSelectedTokenBinding],
    snapshot: SelectedTokenSnapshot,
) -> TokenLedgerReadResult<OperationalSelectedTokenUsage> {
    if snapshot.readings().len() != bindings.len()
        || bindings
            .iter()
            .zip(snapshot.readings())
            .any(|(binding, (target, _))| binding.target() != target)
    {
        return Err(TokenLedgerReadError::source_ambiguous());
    }
    let mut result = OperationalSelectedTokenUsage {
        logical_cycle_id: scope.logical_cycle_id.clone(),
        cutoff: scope.cutoff.clone(),
        orchestra: OperationalTokenTotal::default(),
        roles: Vec::new(),
        cycle: OperationalTokenTotal::default(),
        parts: Vec::new(),
    };
    for (binding, (_, reading)) in bindings.iter().zip(snapshot.readings()) {
        result.cycle.include(reading);
        match binding.partition() {
            OperationalSelectedTokenPartition::Orchestra => result.orchestra.include(reading),
            OperationalSelectedTokenPartition::Role(role) => {
                let index =
                    result.roles.iter().position(|(found, _)| *found == role).unwrap_or_else(
                        || {
                            result.roles.push((role, OperationalTokenTotal::default()));
                            result.roles.len() - 1
                        },
                    );
                result.roles[index].1.include(reading);
            }
        }
        let (session, turn) = match binding.target() {
            OperationalTokenUsageTarget::Root { runtime_session_id, runtime_turn_id } => {
                (runtime_session_id.as_str(), runtime_turn_id.as_str())
            }
            OperationalTokenUsageTarget::Child { root_runtime_session_id, .. } => (
                root_runtime_session_id.as_str(),
                binding.expected_parent_root_turn_id().ok_or_else(TokenLedgerReadError::child)?,
            ),
        };
        let index = result
            .parts
            .iter()
            .position(|part| part.runtime_session_id == session && part.runtime_turn_id == turn)
            .unwrap_or_else(|| {
                result.parts.push(OperationalTokenPart {
                    runtime_session_id: session.to_owned(),
                    runtime_turn_id: turn.to_owned(),
                    total: OperationalTokenTotal::default(),
                    context: None,
                });
                result.parts.len() - 1
            });
        result.parts[index].total.include(reading);
        result.parts[index].context = scope.part_contexts.get(&(session.to_owned(), turn.to_owned())).cloned();
    }
    Ok(result)
}
