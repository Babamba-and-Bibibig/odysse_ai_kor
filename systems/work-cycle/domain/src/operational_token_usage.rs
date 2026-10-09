//! Provider-neutral operational token usage and exact-prefix provenance.

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::canonical_cycle::{CanonicalStage, JudgmentKind};
use crate::canonical_evidence::Sha256Digest;
use crate::project_history::CanonicalAnchorV1;

/// Stable wire identifier for ordered Stage 1 through Stage 8 execution-token intervals.
pub const OPERATIONAL_TOKEN_EXECUTION_INTERVALS_FORMAT_V1: &str =
    "xavi.operational-token-execution-intervals.v1";

/// The verified observation basis shared by every member of a sum or difference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationalTokenAggregationBasis {
    /// Unique response usages, including explicitly linked compaction responses.
    ResponseUsageIncludingCompaction,
    /// Provider token-count snapshots; compaction inclusion is not established.
    LegacyTokenCount,
}

impl OperationalTokenAggregationBasis {
    /// Stable identifier retained in exact observations and runtime boundaries.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ResponseUsageIncludingCompaction => "response-usage-including-compaction",
            Self::LegacyTokenCount => "legacy-token-count",
        }
    }
}

/// Six related counters from one cumulative snapshot or checked delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OperationalTokenUsage {
    input: u64,
    cached_input: u64,
    cache_write_input: u64,
    output: u64,
    reasoning_output: u64,
    total: u64,
}

impl OperationalTokenUsage {
    /// The additive identity for a ledger.
    pub const ZERO: Self = Self {
        input: 0,
        cached_input: 0,
        cache_write_input: 0,
        output: 0,
        reasoning_output: 0,
        total: 0,
    };

    /// Creates counters only when all component relationships are exact.
    pub fn new(
        input: u64,
        cached_input: u64,
        cache_write_input: u64,
        output: u64,
        reasoning_output: u64,
        total: u64,
    ) -> Result<Self, OperationalTokenUsageError> {
        if cached_input > input {
            return Err(OperationalTokenUsageError::InvalidRelationship(
                "캐시 입력이 전체 입력을 초과합니다",
            ));
        }
        if cache_write_input > input {
            return Err(OperationalTokenUsageError::InvalidRelationship(
                "캐시 쓰기 입력이 전체 입력을 초과합니다",
            ));
        }
        if reasoning_output > output {
            return Err(OperationalTokenUsageError::InvalidRelationship(
                "추론 출력이 전체 출력을 초과합니다",
            ));
        }
        if input.checked_add(output) != Some(total) {
            return Err(OperationalTokenUsageError::InvalidRelationship(
                "합계가 입력과 출력의 합과 다릅니다",
            ));
        }
        Ok(Self { input, cached_input, cache_write_input, output, reasoning_output, total })
    }

    /// Subtracts an earlier cumulative snapshot without permitting a decreased component.
    pub fn checked_delta(self, previous: Self) -> Result<Self, OperationalTokenUsageError> {
        let subtract = |current: u64, earlier: u64| {
            current.checked_sub(earlier).ok_or(OperationalTokenUsageError::CounterDecreased)
        };
        Self::new(
            subtract(self.input, previous.input)?,
            subtract(self.cached_input, previous.cached_input)?,
            subtract(self.cache_write_input, previous.cache_write_input)?,
            subtract(self.output, previous.output)?,
            subtract(self.reasoning_output, previous.reasoning_output)?,
            subtract(self.total, previous.total)?,
        )
    }

    /// Adds two validated usages without wrapping any component.
    pub fn checked_add(self, other: Self) -> Result<Self, OperationalTokenUsageError> {
        let add = |left: u64, right: u64| {
            left.checked_add(right).ok_or(OperationalTokenUsageError::ArithmeticOverflow)
        };
        Self::new(
            add(self.input, other.input)?,
            add(self.cached_input, other.cached_input)?,
            add(self.cache_write_input, other.cache_write_input)?,
            add(self.output, other.output)?,
            add(self.reasoning_output, other.reasoning_output)?,
            add(self.total, other.total)?,
        )
    }

    /// Returns the input-token count.
    pub const fn input(&self) -> u64 { self.input }
    /// Returns the cached-input-token count.
    pub const fn cached_input(&self) -> u64 { self.cached_input }
    /// Returns the cache-write input-token count.
    pub const fn cache_write_input(&self) -> u64 { self.cache_write_input }
    /// Returns the output-token count.
    pub const fn output(&self) -> u64 { self.output }
    /// Returns the reasoning-output-token count.
    pub const fn reasoning_output(&self) -> u64 { self.reasoning_output }
    /// Returns the input-plus-output token count.
    pub const fn total(&self) -> u64 { self.total }
}

/// Stable reason retained when an operational ledger source cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalTokenUsageUnavailableReason {
    /// The exact source bytes were not available at the requested boundary.
    SourceUnavailable,
    /// The provider source has no token checkpoint at the exact requested boundary.
    ExactCheckpointUnavailable,
    /// Two requested execution boundaries resolve to the same token checkpoint.
    IndistinctCheckpointBoundary,
}

impl OperationalTokenUsageUnavailableReason {
    /// Stable provider-neutral reason code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::SourceUnavailable => "source-unavailable",
            Self::ExactCheckpointUnavailable => "exact-checkpoint-unavailable",
            Self::IndistinctCheckpointBoundary => "indistinct-checkpoint-boundary",
        }
    }
}

/// Stable fail-closed reason for a whole-session or canonical-selected observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalTokenObservationUnavailableReason {
    /// Observed response identities or cumulative values disagree.
    ConflictingUsageEvidence,
    /// The requested components have no verified common aggregation basis.
    AggregationBasisMismatch,
    /// No source was available for the requested observation.
    SourceUnavailable,
    /// More than one source could satisfy the requested observation.
    SourceAmbiguous,
    /// The source could not be proven unchanged and safe to consume.
    SourceUnsafeOrChanged,
    /// The source uses consumed syntax that the reader does not support.
    UnsupportedConsumedGrammar,
    /// A source record was malformed or had an invalid ordinal.
    MalformedOrOrdinal,
    /// The exact runtime turn boundary could not be established.
    TurnBoundaryUnavailable,
    /// The selected child spawn could not be correlated to its parent turn.
    SelectedSpawnUnavailable,
    /// The selected child source could not be observed.
    SelectedChildUnavailable,
    /// The selected runtime identities could not be joined to canonical authority.
    CanonicalRuntimeJoinUnavailable,
    /// The exact requested token checkpoint was absent.
    ExactCheckpointUnavailable,
    /// Two requested boundaries resolved to the same checkpoint.
    IndistinctCheckpointBoundary,
    /// The selected observation lacked a complete supporting proof.
    CompletionProofUnavailable,
    /// Exact counter subtraction or addition could not be completed.
    CounterDecreasedOrOverflow,
}

impl OperationalTokenObservationUnavailableReason {
    /// Stable provider-neutral observation reason code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ConflictingUsageEvidence => "conflicting-usage-evidence",
            Self::AggregationBasisMismatch => "aggregation-basis-mismatch",
            Self::SourceUnavailable => "source-unavailable",
            Self::SourceAmbiguous => "source-ambiguous",
            Self::SourceUnsafeOrChanged => "source-unsafe-or-changed",
            Self::UnsupportedConsumedGrammar => "unsupported-consumed-grammar",
            Self::MalformedOrOrdinal => "malformed-or-ordinal",
            Self::TurnBoundaryUnavailable => "turn-boundary-unavailable",
            Self::SelectedSpawnUnavailable => "selected-spawn-unavailable",
            Self::SelectedChildUnavailable => "selected-child-unavailable",
            Self::CanonicalRuntimeJoinUnavailable => "canonical-runtime-join-unavailable",
            Self::ExactCheckpointUnavailable => "exact-checkpoint-unavailable",
            Self::IndistinctCheckpointBoundary => "indistinct-checkpoint-boundary",
            Self::CompletionProofUnavailable => "completion-proof-unavailable",
            Self::CounterDecreasedOrOverflow => "counter-decreased-or-overflow",
        }
    }
}

/// One child thread's parent correlation and logical task name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OperationalThreadParent {
    thread_id: String,
    task_name: String,
}

impl OperationalThreadParent {
    /// Creates a parent correlation from nonempty, NUL-free identifiers.
    pub fn new(
        thread_id: impl Into<String>,
        task_name: impl Into<String>,
    ) -> Result<Self, OperationalTokenUsageError> {
        let thread_id = checked_identifier("상위 스레드 식별 정보", thread_id.into())?;
        let task_name = checked_identifier("작업 이름", task_name.into())?;
        Ok(Self { thread_id, task_name })
    }

    /// Returns the parent thread identity.
    pub fn thread_id(&self) -> &str { &self.thread_id }
    /// Returns the logical task name assigned to the child thread.
    pub fn task_name(&self) -> &str { &self.task_name }
}

/// Provider-neutral identity and aggregation basis of one exact cumulative usage record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalTokenCheckpointBoundary {
    thread_id: String,
    parent: Option<OperationalThreadParent>,
    runtime_turn_id: String,
    usage_record_ordinal: u64,
    aggregation_basis: OperationalTokenAggregationBasis,
}

impl OperationalTokenCheckpointBoundary {
    /// Creates a legacy token-count boundary with a positive record ordinal.
    pub fn new(
        thread_id: impl Into<String>,
        parent: Option<OperationalThreadParent>,
        runtime_turn_id: impl Into<String>,
        usage_record_ordinal: u64,
    ) -> Result<Self, OperationalTokenUsageError> {
        Self::with_basis(thread_id, parent, runtime_turn_id, usage_record_ordinal,
            OperationalTokenAggregationBasis::LegacyTokenCount)
    }

    /// Creates a checkpoint whose ordinal names a record in the stated observation basis.
    pub fn with_basis(
        thread_id: impl Into<String>, parent: Option<OperationalThreadParent>,
        runtime_turn_id: impl Into<String>, usage_record_ordinal: u64,
        aggregation_basis: OperationalTokenAggregationBasis,
    ) -> Result<Self, OperationalTokenUsageError> {
        if usage_record_ordinal == 0 {
            return Err(OperationalTokenUsageError::InvalidCheckpoint);
        }
        Ok(Self {
            thread_id: checked_identifier("확인점 스레드 식별 정보", thread_id.into())?,
            parent,
            runtime_turn_id: checked_identifier(
                "확인점 실행 턴 식별 정보",
                runtime_turn_id.into(),
            )?,
            usage_record_ordinal,
            aggregation_basis,
        })
    }

    /// Returns the thread containing the checkpoint.
    pub fn thread_id(&self) -> &str { &self.thread_id }
    /// Returns the child-to-parent correlation, when this is a child thread.
    pub const fn parent(&self) -> Option<&OperationalThreadParent> { self.parent.as_ref() }
    /// Returns the runtime turn containing the checkpoint.
    pub fn runtime_turn_id(&self) -> &str { &self.runtime_turn_id }
    /// Returns the positive source ordinal of the usage record for the stated basis.
    pub const fn usage_record_ordinal(&self) -> u64 { self.usage_record_ordinal }
    /// Returns the observation basis of this cumulative checkpoint.
    pub const fn aggregation_basis(&self) -> OperationalTokenAggregationBasis { self.aggregation_basis }
}

/// Immutable cumulative usage at one exact source-record prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalTokenCheckpoint {
    boundary: OperationalTokenCheckpointBoundary,
    record_end_byte_offset: u64,
    prefix_sha256: Sha256Digest,
    cumulative_usage: OperationalTokenUsage,
}

impl OperationalTokenCheckpoint {
    /// Creates a checkpoint whose source record ends at a positive byte offset.
    pub fn new(
        boundary: OperationalTokenCheckpointBoundary,
        record_end_byte_offset: u64,
        prefix_sha256: Sha256Digest,
        cumulative_usage: OperationalTokenUsage,
    ) -> Result<Self, OperationalTokenUsageError> {
        if record_end_byte_offset == 0 {
            return Err(OperationalTokenUsageError::InvalidCheckpoint);
        }
        Ok(Self { boundary, record_end_byte_offset, prefix_sha256, cumulative_usage })
    }

    /// Returns the exact runtime and source-record boundary.
    pub const fn boundary(&self) -> &OperationalTokenCheckpointBoundary { &self.boundary }
    /// Returns the exclusive byte offset immediately after the source record.
    pub const fn record_end_byte_offset(&self) -> u64 { self.record_end_byte_offset }
    /// Returns the digest of source bytes through the record boundary.
    pub const fn prefix_sha256(&self) -> Sha256Digest { self.prefix_sha256 }
    /// Returns cumulative usage at the checkpoint.
    pub const fn cumulative_usage(&self) -> OperationalTokenUsage { self.cumulative_usage }
}

/// Checked cumulative delta between two distinct exact checkpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalTokenCheckpointDelta {
    previous: Option<OperationalTokenCheckpoint>,
    next: OperationalTokenCheckpoint,
    usage: OperationalTokenUsage,
}

impl OperationalTokenCheckpointDelta {
    /// Creates an exact delta from ordered checkpoints of the same thread source.
    pub fn new(
        previous: Option<OperationalTokenCheckpoint>,
        next: OperationalTokenCheckpoint,
    ) -> Result<Self, OperationalTokenUsageError> {
        let usage = if let Some(previous) = &previous {
            if previous.boundary.aggregation_basis != next.boundary.aggregation_basis {
                return Err(OperationalTokenUsageError::AggregationBasisMismatch);
            }
            if previous.boundary.thread_id != next.boundary.thread_id
                || previous.boundary.parent != next.boundary.parent
                || previous.boundary.usage_record_ordinal >= next.boundary.usage_record_ordinal
                || previous.record_end_byte_offset >= next.record_end_byte_offset
            {
                return Err(OperationalTokenUsageError::InvalidCheckpointLink);
            }
            next.cumulative_usage.checked_delta(previous.cumulative_usage)?
        } else {
            next.cumulative_usage
        };
        Ok(Self { previous, next, usage })
    }

    /// Returns the earlier checkpoint, or none for a delta from zero.
    pub const fn previous(&self) -> Option<&OperationalTokenCheckpoint> { self.previous.as_ref() }
    /// Returns the later checkpoint.
    pub const fn next(&self) -> &OperationalTokenCheckpoint { &self.next }
    /// Returns the checked usage between the checkpoint boundaries.
    pub const fn usage(&self) -> OperationalTokenUsage { self.usage }
}

/// Canonical runtime target selected for one execution interval.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OperationalTokenUsageTarget {
    /// A selected turn in the root runtime session.
    Root {
        /// Identity of the root runtime session.
        runtime_session_id: String,
        /// Identity of the selected root runtime turn.
        runtime_turn_id: String,
    },
    /// A selected turn in a child runtime agent.
    Child {
        /// Identity of the root runtime session that owns the child.
        root_runtime_session_id: String,
        /// Runtime identity of the selected child agent.
        runtime_agent_id: String,
        /// Identity of the selected child runtime turn.
        child_runtime_turn_id: String,
        /// Logical task name assigned when the child was spawned.
        logical_task_name: String,
    },
}

impl OperationalTokenUsageTarget {
    /// Creates a root target from nonempty, NUL-free runtime identifiers.
    pub fn root(
        runtime_session_id: impl Into<String>,
        runtime_turn_id: impl Into<String>,
    ) -> Result<Self, OperationalTokenUsageError> {
        Ok(Self::Root {
            runtime_session_id: checked_identifier(
                "보고 루트 실행 세션 식별 정보",
                runtime_session_id.into(),
            )?,
            runtime_turn_id: checked_identifier(
                "보고 루트 실행 턴 식별 정보",
                runtime_turn_id.into(),
            )?,
        })
    }

    /// Creates a child target from nonempty, NUL-free runtime identifiers and task name.
    pub fn child(
        root_runtime_session_id: impl Into<String>,
        runtime_agent_id: impl Into<String>,
        child_runtime_turn_id: impl Into<String>,
        logical_task_name: impl Into<String>,
    ) -> Result<Self, OperationalTokenUsageError> {
        Ok(Self::Child {
            root_runtime_session_id: checked_identifier(
                "보고 하위 담당 루트 실행 세션 식별 정보",
                root_runtime_session_id.into(),
            )?,
            runtime_agent_id: checked_identifier(
                "보고 하위 담당 실행 에이전트 식별 정보",
                runtime_agent_id.into(),
            )?,
            child_runtime_turn_id: checked_identifier(
                "보고 하위 담당 실행 턴 식별 정보",
                child_runtime_turn_id.into(),
            )?,
            logical_task_name: checked_identifier(
                "보고 하위 담당 논리 작업 이름",
                logical_task_name.into(),
            )?,
        })
    }

    fn validate(&self) -> Result<(), OperationalTokenUsageError> {
        match self {
            Self::Root { runtime_session_id, runtime_turn_id } => {
                checked_identifier(
                    "보고 루트 실행 세션 식별 정보",
                    runtime_session_id.clone(),
                )?;
                checked_identifier(
                    "보고 루트 실행 턴 식별 정보",
                    runtime_turn_id.clone(),
                )?;
            }
            Self::Child {
                root_runtime_session_id,
                runtime_agent_id,
                child_runtime_turn_id,
                logical_task_name,
            } => {
                checked_identifier(
                    "보고 하위 담당 루트 실행 세션 식별 정보",
                    root_runtime_session_id.clone(),
                )?;
                checked_identifier(
                    "보고 하위 담당 실행 에이전트 식별 정보",
                    runtime_agent_id.clone(),
                )?;
                checked_identifier(
                    "보고 하위 담당 실행 턴 식별 정보",
                    child_runtime_turn_id.clone(),
                )?;
                checked_identifier(
                    "보고 하위 담당 논리 작업 이름",
                    logical_task_name.clone(),
                )?;
            }
        }
        Ok(())
    }
}

/// One selected target and its linked exact-checkpoint delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalTokenUsageAttribution {
    target: OperationalTokenUsageTarget,
    checkpoint_delta: OperationalTokenCheckpointDelta,
}

impl OperationalTokenUsageAttribution {
    /// Creates an attribution whose target matches the delta's next checkpoint.
    pub fn new(
        target: OperationalTokenUsageTarget,
        checkpoint_delta: OperationalTokenCheckpointDelta,
    ) -> Result<Self, OperationalTokenUsageError> {
        target.validate()?;
        let matches_prefix = match &target {
            OperationalTokenUsageTarget::Root { runtime_session_id, runtime_turn_id } => {
                checkpoint_delta.next.boundary.thread_id() == runtime_session_id
                    && checkpoint_delta.next.boundary.runtime_turn_id() == runtime_turn_id
                    && checkpoint_delta.next.boundary.parent().is_none()
            }
            OperationalTokenUsageTarget::Child {
                root_runtime_session_id,
                runtime_agent_id,
                child_runtime_turn_id,
                logical_task_name,
            } => checkpoint_delta.next.boundary.thread_id() == runtime_agent_id
                && checkpoint_delta.next.boundary.runtime_turn_id() == child_runtime_turn_id
                && checkpoint_delta.next.boundary.parent().is_some_and(|parent| {
                    parent.thread_id() == root_runtime_session_id
                        && parent.task_name() == logical_task_name
                }),
        };
        if !matches_prefix {
            return Err(OperationalTokenUsageError::InvalidInterval(
                "구간 귀속 대상이 다음 확인점과 다릅니다",
            ));
        }
        Ok(Self { target, checkpoint_delta })
    }

    /// Returns the selected runtime target.
    pub const fn target(&self) -> &OperationalTokenUsageTarget { &self.target }
    /// Returns the earlier checkpoint, or none when attribution starts at zero.
    pub const fn previous_checkpoint(&self) -> Option<&OperationalTokenCheckpoint> {
        self.checkpoint_delta.previous()
    }
    /// Returns the exact ending checkpoint for the attribution.
    pub const fn next_checkpoint(&self) -> &OperationalTokenCheckpoint {
        self.checkpoint_delta.next()
    }
    /// Returns the checked usage attributed to the target.
    pub const fn usage(&self) -> OperationalTokenUsage { self.checkpoint_delta.usage() }
    /// Returns the common observation basis of the interval's checkpoints.
    pub const fn aggregation_basis(&self) -> OperationalTokenAggregationBasis {
        self.checkpoint_delta.next.boundary.aggregation_basis
    }
}

/// Successful, checked attribution for one canonical execution interval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactOperationalTokenUsageInterval {
    aggregate: OperationalTokenUsage,
    attributions: Vec<OperationalTokenUsageAttribution>,
    failure_free: bool,
}

impl ExactOperationalTokenUsageInterval {
    /// Returns the checked sum of all target attributions.
    pub const fn aggregate(&self) -> OperationalTokenUsage { self.aggregate }
    /// Returns the unique target attributions in the interval.
    pub fn attributions(&self) -> &[OperationalTokenUsageAttribution] { &self.attributions }
    /// Returns whether the canonical execution interval completed without a failure.
    pub const fn failure_free(&self) -> bool { self.failure_free }
}

/// Exact or explicitly unavailable token state for one execution interval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationalTokenUsageIntervalAvailability {
    /// Contains exact checked usage for the interval.
    Exact(ExactOperationalTokenUsageInterval),
    /// Retains why exact interval usage is unavailable.
    Unavailable(OperationalTokenUsageUnavailableReason),
}

/// One cycle-local canonical execution interval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalTokenExecutionInterval {
    sequence: u64,
    entry_stage: CanonicalStage,
    entry_anchor: CanonicalAnchorV1,
    cutoff_judgment: JudgmentKind,
    cutoff_anchor: CanonicalAnchorV1,
    availability: OperationalTokenUsageIntervalAvailability,
}

impl OperationalTokenExecutionInterval {
    /// Creates an ordered exact interval with nonempty unique attributions matching its aggregate.
    pub fn exact(
        sequence: u64,
        entry_stage: CanonicalStage,
        entry_anchor: CanonicalAnchorV1,
        cutoff_judgment: JudgmentKind,
        cutoff_anchor: CanonicalAnchorV1,
        aggregate: OperationalTokenUsage,
        attributions: Vec<OperationalTokenUsageAttribution>,
        failure_free: bool,
    ) -> Result<Self, OperationalTokenUsageError> {
        if sequence == 0 || entry_anchor.cycle_order() >= cutoff_anchor.cycle_order()
            || attributions.is_empty()
        {
            return Err(OperationalTokenUsageError::InvalidInterval(
                "정확한 실행 구간 경계 또는 귀속 집합이 올바르지 않습니다",
            ));
        }
        let mut targets = HashSet::new();
        let mut observed_aggregate = OperationalTokenUsage::ZERO;
        for attribution in &attributions {
            if attribution.aggregation_basis() != attributions[0].aggregation_basis() {
                return Err(OperationalTokenUsageError::AggregationBasisMismatch);
            }
            if !targets.insert(attribution.target.clone()) {
                return Err(OperationalTokenUsageError::InvalidInterval(
                    "정확한 실행 구간에 대상이 중복됐습니다",
                ));
            }
            observed_aggregate = observed_aggregate.checked_add(attribution.usage())?;
        }
        if observed_aggregate != aggregate {
            return Err(OperationalTokenUsageError::InvalidInterval(
                "정확한 실행 구간 집계가 귀속과 다릅니다",
            ));
        }
        Ok(Self {
            sequence,
            entry_stage,
            entry_anchor,
            cutoff_judgment,
            cutoff_anchor,
            availability: OperationalTokenUsageIntervalAvailability::Exact(
                ExactOperationalTokenUsageInterval { aggregate, attributions, failure_free },
            ),
        })
    }

    /// Creates an ordered interval that records why exact usage is unavailable.
    pub fn unavailable(
        sequence: u64,
        entry_stage: CanonicalStage,
        entry_anchor: CanonicalAnchorV1,
        cutoff_judgment: JudgmentKind,
        cutoff_anchor: CanonicalAnchorV1,
        reason: OperationalTokenUsageUnavailableReason,
    ) -> Result<Self, OperationalTokenUsageError> {
        if sequence == 0 || entry_anchor.cycle_order() >= cutoff_anchor.cycle_order() {
            return Err(OperationalTokenUsageError::InvalidInterval(
                "제공 불가 실행 구간 경계가 올바르지 않습니다",
            ));
        }
        Ok(Self {
            sequence,
            entry_stage,
            entry_anchor,
            cutoff_judgment,
            cutoff_anchor,
            availability: OperationalTokenUsageIntervalAvailability::Unavailable(reason),
        })
    }

    /// Returns the one-based sequence within the cycle's interval history.
    pub const fn sequence(&self) -> u64 { self.sequence }
    /// Returns the canonical stage at which execution entered the interval.
    pub const fn entry_stage(&self) -> CanonicalStage { self.entry_stage }
    /// Returns the canonical anchor at the interval's entry boundary.
    pub const fn entry_anchor(&self) -> &CanonicalAnchorV1 { &self.entry_anchor }
    /// Returns the canonical judgment that closes the interval.
    pub const fn cutoff_judgment(&self) -> JudgmentKind { self.cutoff_judgment }
    /// Returns the canonical anchor at the interval's cutoff boundary.
    pub const fn cutoff_anchor(&self) -> &CanonicalAnchorV1 { &self.cutoff_anchor }
    /// Returns the interval's exact or unavailable token state.
    pub const fn availability(&self) -> &OperationalTokenUsageIntervalAvailability {
        &self.availability
    }
}

/// Ordered interval history for one logical cycle. It intentionally has no cross-interval sum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalTokenExecutionIntervals {
    logical_cycle_id: String,
    intervals: Vec<OperationalTokenExecutionInterval>,
}

impl OperationalTokenExecutionIntervals {
    /// Creates a nonempty, consecutively sequenced interval history with ordered anchors.
    pub fn new(
        logical_cycle_id: impl Into<String>,
        intervals: Vec<OperationalTokenExecutionInterval>,
    ) -> Result<Self, OperationalTokenUsageError> {
        if intervals.is_empty() {
            return Err(OperationalTokenUsageError::InvalidIntervalOrder);
        }
        let mut last_checkpoints: HashMap<
            (String, Option<OperationalThreadParent>),
            OperationalTokenCheckpoint,
        > = HashMap::new();
        for (index, interval) in intervals.iter().enumerate() {
            let expected_sequence = u64::try_from(index)
                .ok()
                .and_then(|index| index.checked_add(1))
                .ok_or(OperationalTokenUsageError::ArithmeticOverflow)?;
            if interval.sequence != expected_sequence {
                return Err(OperationalTokenUsageError::InvalidIntervalOrder);
            }
            if let Some(previous) = index.checked_sub(1).map(|index| &intervals[index]) {
                let ordered = previous.cutoff_anchor.cycle_order()
                    < interval.entry_anchor.cycle_order()
                    || (previous.cutoff_anchor == interval.entry_anchor);
                if !ordered {
                    return Err(OperationalTokenUsageError::InvalidIntervalOrder);
                }
            }
            if let OperationalTokenUsageIntervalAvailability::Exact(exact) = &interval.availability {
                for attribution in &exact.attributions {
                    let boundary = attribution.next_checkpoint().boundary();
                    let source = (
                        boundary.thread_id().to_owned(),
                        boundary.parent().cloned(),
                    );
                    if let Some(previous) = last_checkpoints.get(&source) {
                        let Some(interval_previous) = attribution.previous_checkpoint() else {
                            return Err(OperationalTokenUsageError::InvalidCheckpointLink);
                        };
                        if interval_previous.boundary.aggregation_basis != previous.boundary.aggregation_basis {
                            return Err(OperationalTokenUsageError::AggregationBasisMismatch);
                        }
                        let previous_ordinal = previous.boundary().usage_record_ordinal();
                        let interval_previous_ordinal =
                            interval_previous.boundary().usage_record_ordinal();
                        if interval_previous_ordinal == previous_ordinal {
                            if interval_previous != previous {
                                return Err(OperationalTokenUsageError::InvalidCheckpointLink);
                            }
                        } else if interval_previous_ordinal > previous_ordinal {
                            if interval_previous.record_end_byte_offset()
                                <= previous.record_end_byte_offset()
                            {
                                return Err(OperationalTokenUsageError::InvalidCheckpointLink);
                            }
                            interval_previous
                                .cumulative_usage()
                                .checked_delta(previous.cumulative_usage())?;
                        } else {
                            return Err(OperationalTokenUsageError::InvalidCheckpointLink);
                        }
                    }
                    last_checkpoints.insert(
                        source,
                        attribution.next_checkpoint().clone(),
                    );
                }
            }
        }
        Ok(Self {
            logical_cycle_id: checked_identifier(
                "작업 토큰 논리 싸이클 식별 정보",
                logical_cycle_id.into(),
            )?,
            intervals,
        })
    }

    /// Returns the logical cycle identity shared by the interval history.
    pub fn logical_cycle_id(&self) -> &str { &self.logical_cycle_id }
    /// Returns the ordered execution intervals.
    pub fn intervals(&self) -> &[OperationalTokenExecutionInterval] { &self.intervals }

    /// True only for one exact, failure-free Stage 1 through AcceptedForReport interval.
    pub fn clean_final(&self) -> bool {
        let [interval] = self.intervals.as_slice() else { return false; };
        interval.entry_stage == CanonicalStage::UserRequest
            && interval.cutoff_judgment == JudgmentKind::AcceptedForReport
            && matches!(
                &interval.availability,
                OperationalTokenUsageIntervalAvailability::Exact(exact) if exact.failure_free
            )
    }
}

/// Provider-neutral validation or checked-arithmetic failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalTokenUsageError {
    /// A sum or difference attempted to combine distinct observation bases.
    AggregationBasisMismatch,
    /// An identifier named by the payload was empty or contained a NUL byte.
    InvalidIdentifier(&'static str),
    /// Token components violated the relationship described by the payload.
    InvalidRelationship(&'static str),
    /// A cumulative token counter was lower than its preceding value.
    CounterDecreased,
    /// Checked token arithmetic overflowed.
    ArithmeticOverflow,
    /// A token checkpoint had invalid source bounds or ordering.
    InvalidCheckpoint,
    /// Two checkpoints could not form one ordered same-source link.
    InvalidCheckpointLink,
    /// Execution intervals were empty, nonconsecutive, or canonically unordered.
    InvalidIntervalOrder,
    /// An execution interval violated the condition described by the payload.
    InvalidInterval(&'static str),
}

impl fmt::Display for OperationalTokenUsageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AggregationBasisMismatch => formatter.write_str("토큰 집계 기준 불일치"),
            Self::InvalidIdentifier(field) => write!(formatter, "invalid {field}"),
            Self::InvalidRelationship(detail) => write!(formatter, "토큰 관계가 올바르지 않습니다: {detail}"),
            Self::CounterDecreased => formatter.write_str("토큰 계수가 감소했습니다"),
            Self::ArithmeticOverflow => formatter.write_str("토큰 계수 범위 초과"),
            Self::InvalidCheckpoint => formatter.write_str("정확한 토큰 확인점이 올바르지 않습니다"),
            Self::InvalidCheckpointLink => formatter.write_str("토큰 확인점 연결이 올바르지 않습니다"),
            Self::InvalidIntervalOrder => formatter.write_str("작업 토큰 구간 순서가 올바르지 않습니다"),
            Self::InvalidInterval(detail) => {
                write!(formatter, "작업 토큰 실행 구간이 올바르지 않습니다: {detail}")
            }
        }
    }
}

impl std::error::Error for OperationalTokenUsageError {}

fn checked_identifier(
    field: &'static str,
    value: String,
) -> Result<String, OperationalTokenUsageError> {
    if value.trim().is_empty() || value.contains('\0') {
        Err(OperationalTokenUsageError::InvalidIdentifier(field))
    } else {
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor(order: u64) -> CanonicalAnchorV1 {
        CanonicalAnchorV1::new(
            format!("record-{order}"),
            order,
            Sha256Digest::of_payload(format!("envelope-{order}").as_bytes()),
            Sha256Digest::of_payload(format!("state-{order}").as_bytes()),
            1,
            Sha256Digest::of_payload(format!("prefix-{order}").as_bytes()),
        )
        .expect("anchor should be valid")
    }

    fn usage(input: u64, output: u64) -> OperationalTokenUsage {
        OperationalTokenUsage::new(input, 0, 0, output, 0, input + output)
            .expect("usage should be valid")
    }

    fn checkpoint_for_turn(
        turn_id: &str,
        ordinal: u64,
        byte_offset: u64,
        cumulative: OperationalTokenUsage,
    ) -> OperationalTokenCheckpoint {
        OperationalTokenCheckpoint::new(
            OperationalTokenCheckpointBoundary::new(
                "root-session",
                None,
                turn_id,
                ordinal,
            )
            .expect("boundary should be valid"),
            byte_offset,
            Sha256Digest::of_payload(format!("checkpoint-{turn_id}-{ordinal}").as_bytes()),
            cumulative,
        )
        .expect("checkpoint should be valid")
    }

    fn checkpoint(
        ordinal: u64,
        byte_offset: u64,
        cumulative: OperationalTokenUsage,
    ) -> OperationalTokenCheckpoint {
        checkpoint_for_turn("root-turn", ordinal, byte_offset, cumulative)
    }

    fn attribution(
        previous: Option<OperationalTokenCheckpoint>,
        next: OperationalTokenCheckpoint,
    ) -> OperationalTokenUsageAttribution {
        let runtime_turn_id = next.boundary().runtime_turn_id().to_owned();
        let delta = OperationalTokenCheckpointDelta::new(previous, next)
            .expect("checkpoint delta should be valid");
        OperationalTokenUsageAttribution::new(
            OperationalTokenUsageTarget::root("root-session", runtime_turn_id)
                .expect("target should be valid"),
            delta,
        )
        .expect("attribution should be valid")
    }

    fn exact_interval_with_outcome(
        sequence: u64,
        entry_stage: CanonicalStage,
        entry_order: u64,
        cutoff_judgment: JudgmentKind,
        cutoff_order: u64,
        previous: Option<OperationalTokenCheckpoint>,
        next: OperationalTokenCheckpoint,
        failure_free: bool,
    ) -> OperationalTokenExecutionInterval {
        let attribution = attribution(previous, next);
        let attributed_usage = attribution.usage();
        OperationalTokenExecutionInterval::exact(
            sequence,
            entry_stage,
            anchor(entry_order),
            cutoff_judgment,
            anchor(cutoff_order),
            attributed_usage,
            vec![attribution],
            failure_free,
        )
        .expect("interval should be valid")
    }

    fn exact_interval(
        sequence: u64,
        entry_order: u64,
        cutoff_order: u64,
        previous: Option<OperationalTokenCheckpoint>,
        next: OperationalTokenCheckpoint,
    ) -> OperationalTokenExecutionInterval {
        exact_interval_with_outcome(
            sequence,
            CanonicalStage::UserRequest,
            entry_order,
            JudgmentKind::AcceptedForReport,
            cutoff_order,
            previous,
            next,
            true,
        )
    }

    #[test]
    fn accepts_only_ordered_non_overlapping_intervals() {
        let first_checkpoint = checkpoint_for_turn("request-turn", 2, 120, usage(8, 2));
        let casual_checkpoint = checkpoint_for_turn("casual-turn", 5, 300, usage(11, 3));
        let approval_checkpoint =
            checkpoint_for_turn("approval-turn", 7, 420, usage(15, 5));
        let mut response_checkpoint = approval_checkpoint.clone();
        response_checkpoint.boundary.aggregation_basis = OperationalTokenAggregationBasis::ResponseUsageIncludingCompaction;
        assert_eq!(OperationalTokenCheckpointDelta::new(Some(first_checkpoint.clone()), response_checkpoint.clone()),
            Err(OperationalTokenUsageError::AggregationBasisMismatch));
        let legacy_attribution = attribution(None, first_checkpoint.clone());
        let response_attribution = attribution(None, response_checkpoint);
        assert_eq!(OperationalTokenExecutionInterval::exact(1, CanonicalStage::UserRequest, anchor(1),
            JudgmentKind::AcceptedForReport, anchor(3), usage(23, 7),
            vec![legacy_attribution, response_attribution], true),
            Err(OperationalTokenUsageError::AggregationBasisMismatch));
        let first = exact_interval(1, 1, 3, None, first_checkpoint.clone());
        let second = exact_interval(
            2,
            4,
            6,
            Some(casual_checkpoint.clone()),
            approval_checkpoint.clone(),
        );

        let ordered = OperationalTokenExecutionIntervals::new(
            "cycle-1",
            vec![first.clone(), second.clone()],
        )
        .expect("a verified casual checkpoint gap should be accepted");
        let OperationalTokenUsageIntervalAvailability::Exact(second_exact) =
            ordered.intervals()[1].availability()
        else {
            panic!("second interval should remain exact");
        };
        assert_eq!(second_exact.aggregate(), usage(4, 2));
        assert!(!ordered.clean_final());

        let clean = OperationalTokenExecutionIntervals::new(
            "cycle-clean",
            vec![first.clone()],
        )
        .expect("single clean interval should be valid");
        assert!(clean.clean_final());

        let overlapping = exact_interval(
            2,
            2,
            5,
            Some(casual_checkpoint.clone()),
            approval_checkpoint.clone(),
        );
        assert_eq!(
            OperationalTokenExecutionIntervals::new(
                "cycle-overlap",
                vec![first.clone(), overlapping],
            ),
            Err(OperationalTokenUsageError::InvalidIntervalOrder)
        );

        let contiguous = exact_interval(
            2,
            4,
            6,
            Some(first_checkpoint.clone()),
            approval_checkpoint.clone(),
        );
        assert!(OperationalTokenExecutionIntervals::new(
            "cycle-contiguous",
            vec![first.clone(), contiguous],
        )
        .is_ok());

        let missing_previous = exact_interval(
            2,
            4,
            6,
            None,
            approval_checkpoint.clone(),
        );
        assert_eq!(
            OperationalTokenExecutionIntervals::new(
                "cycle-missing-previous",
                vec![first.clone(), missing_previous],
            ),
            Err(OperationalTokenUsageError::InvalidCheckpointLink)
        );

        let backtracking = exact_interval(
            2,
            4,
            6,
            Some(checkpoint(1, 60, usage(4, 1))),
            approval_checkpoint.clone(),
        );
        assert_eq!(
            OperationalTokenExecutionIntervals::new(
                "cycle-backtracking",
                vec![first.clone(), backtracking],
            ),
            Err(OperationalTokenUsageError::InvalidCheckpointLink)
        );

        let earlier_offset = exact_interval(
            2,
            4,
            6,
            Some(checkpoint(5, 100, usage(11, 3))),
            approval_checkpoint.clone(),
        );
        assert_eq!(
            OperationalTokenExecutionIntervals::new(
                "cycle-earlier-offset",
                vec![first.clone(), earlier_offset],
            ),
            Err(OperationalTokenUsageError::InvalidCheckpointLink)
        );

        let conflicting_equality = exact_interval(
            2,
            4,
            6,
            Some(checkpoint_for_turn("request-turn", 2, 121, usage(8, 2))),
            approval_checkpoint.clone(),
        );
        assert_eq!(
            OperationalTokenExecutionIntervals::new(
                "cycle-conflicting-equality",
                vec![first.clone(), conflicting_equality],
            ),
            Err(OperationalTokenUsageError::InvalidCheckpointLink)
        );

        let decreased_gap = exact_interval(
            2,
            4,
            6,
            Some(checkpoint(5, 300, usage(7, 2))),
            approval_checkpoint,
        );
        assert_eq!(
            OperationalTokenExecutionIntervals::new(
                "cycle-decreased-gap",
                vec![first.clone(), decreased_gap],
            ),
            Err(OperationalTokenUsageError::CounterDecreased)
        );

        let duplicate = attribution(
            None,
            checkpoint_for_turn("duplicate-turn", 2, 120, usage(3, 1)),
        );
        assert_eq!(
            OperationalTokenExecutionInterval::exact(
                1,
                CanonicalStage::UserRequest,
                anchor(10),
                JudgmentKind::AcceptedForReport,
                anchor(12),
                duplicate.usage(),
                vec![duplicate.clone(), duplicate],
                true,
            ),
            Err(OperationalTokenUsageError::InvalidInterval(
                "정확한 실행 구간에 대상이 중복됐습니다",
            ))
        );

        let aggregate_mismatch = attribution(
            None,
            checkpoint_for_turn("mismatch-turn", 2, 120, usage(3, 1)),
        );
        assert_eq!(
            OperationalTokenExecutionInterval::exact(
                1,
                CanonicalStage::UserRequest,
                anchor(10),
                JudgmentKind::AcceptedForReport,
                anchor(12),
                OperationalTokenUsage::ZERO,
                vec![aggregate_mismatch],
                true,
            ),
            Err(OperationalTokenUsageError::InvalidInterval(
                "정확한 실행 구간 집계가 귀속과 다릅니다",
            ))
        );

        let failed = exact_interval_with_outcome(
            1,
            CanonicalStage::UserRequest,
            20,
            JudgmentKind::AcceptedForReport,
            22,
            None,
            checkpoint(2, 120, usage(3, 1)),
            false,
        );
        assert!(!OperationalTokenExecutionIntervals::new("cycle-failed", vec![failed])
            .expect("failure-bearing interval should remain representable")
            .clean_final());

        let wrong_entry = exact_interval_with_outcome(
            1,
            CanonicalStage::OrchestraPlan,
            20,
            JudgmentKind::AcceptedForReport,
            22,
            None,
            checkpoint(2, 120, usage(3, 1)),
            true,
        );
        assert!(!OperationalTokenExecutionIntervals::new(
            "cycle-wrong-entry",
            vec![wrong_entry],
        )
        .expect("non-Stage-1 interval should remain representable")
        .clean_final());

        let wrong_cutoff = exact_interval_with_outcome(
            1,
            CanonicalStage::UserRequest,
            20,
            JudgmentKind::AcceptedForTest,
            22,
            None,
            checkpoint(2, 120, usage(3, 1)),
            true,
        );
        assert!(!OperationalTokenExecutionIntervals::new(
            "cycle-wrong-cutoff",
            vec![wrong_cutoff],
        )
        .expect("non-report cutoff should remain representable")
        .clean_final());
    }
}
