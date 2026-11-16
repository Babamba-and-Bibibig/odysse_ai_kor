//! Provider-neutral read models for project-wide human reports.
//!
//! These values describe factual report content without knowing about `SQLite`, filesystems,
//! `HTML`, HTTP servers, browser processes, or provider-specific payload formats. Outer readers and
//! renderers may construct and consume them, but cannot use them to rewrite canonical evidence.

use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU64;

use crate::canonical_cycle::{CanonicalStage, NextDecision};
use crate::canonical_delegation::Stage8CheckMatrix;
use crate::canonical_evidence::Sha256Digest;

mod boundary;
mod continuation;
mod development;
mod development_evidence;
mod overview;
mod presentation;
mod provenance;
mod segment;
mod session;

pub use boundary::{
    AdoptedCycleHead, AdoptionSnapshot, ProjectHistoryReportCutoff, Stage9ReportBoundary,
};
pub use development::ProjectDevelopmentReport;
pub use development_evidence::{
    AttemptAuthorityV1, AttemptFragmentRoleV1, DelegatedInstructionAvailabilityV1,
    DelegatedInstructionV1, DevelopmentEvidencePathV1,
    DevelopmentEvidenceUnavailableOriginV1, OrchestraDecisionV1, StageCodeChangeFileV1,
    StageCodeChangeHashV1, StageCodeChangeHunkV1, StageCodeChangeLineKindV1,
    StageCodeChangeLineV1, StageCodeChangeOutcomeV1, StageCodeChangeSetV1,
    StageCodeChangeUnavailableReasonCodeV1, StageCodeChangeUnavailableReasonV1, StageCodeChangeVersion,
    StageCodeCorrectionBasisV1, StageCodeFileChangeKindV1, StageReviewFindingLocationV1,
    StageReviewFindingOutcomeV1, StageReviewFindingSetV1, StageReviewFindingSeverityV1,
    StageReviewFindingV1,
};
pub use overview::{
    ProjectOverview, ProjectOverviewCycle, ProjectOverviewCycleReference,
    ProjectOverviewCycleStatus, ProjectOverviewFormalSession,
    ProjectOverviewPublicationAvailability, ProjectOverviewPublicationInspection,
    ProjectOverviewPublicationReference, ProjectOverviewSegmentRelationship,
    ProjectOverviewSessionCycle,
};
pub use presentation::{
    DeveloperOverview, DeveloperPresentationTransformationStatus, DeveloperPresentationV1,
    Stage9DeveloperPresentationEntryInputV1, Stage9DeveloperPresentationSequenceV1,
    Stage9CompactPresentationSequenceV3, Stage9DeveloperPresentationReturn,
    Stage9PresentationBindingV3,
    StructuredPresentationV4, Stage9StructuredPresentationSequenceV4,
    PresentationWorkItem, PresentationIssue, PresentationVerificationItem,
    PresentationRemainingItem, PresentationUserReviewItem,
    StageTimelineV2,
};
pub use provenance::{ReportInputIdentity, SegmentEntrance, SegmentExit, SequenceEvidence};
pub use segment::{
    CompletedStageAttemptV1, CycleSegmentReport, SegmentBoundaryKindV1,
    SegmentBoundaryResultV1, SegmentCompletedResultV1, SegmentEntryOriginV1,
    SegmentEntryResultV1, SegmentResultV1, SegmentStageAttemptV1,
    SegmentSuccessorKindV1, SegmentSuccessorResultV1,
};
pub use session::{FormalSessionReport, LegacyReportGroup};

/// Whether one report field was observed or why it is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvidenceAvailability {
    /// Exact canonical evidence was observed.
    Observed,
    /// Evidence required by the report contract is missing.
    Missing,
    /// The relevant runtime boundary was not observed.
    NotObserved,
    /// The provider did not attest the requested value.
    NotProviderAttested,
    /// The field does not apply to this stage or cycle.
    NotApplicable,
}

/// Exact canonical source reference retained behind one human-readable report field.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReportEvidenceReference {
    record_order: NonZeroU64,
    record_id: String,
    source_ref: String,
    payload_hash: Sha256Digest,
}

impl ReportEvidenceReference {
    /// Creates an exact source reference.
    ///
    /// # Errors
    ///
    /// Returns an error for blank or NUL-containing identifiers.
    pub fn new(
        record_order: NonZeroU64,
        record_id: impl Into<String>,
        source_ref: impl Into<String>,
        payload_hash: Sha256Digest,
    ) -> Result<Self, ProjectReportValidationError> {
        let record_id = record_id.into();
        let source_ref = source_ref.into();
        validate_text("record_id", &record_id)?;
        validate_text("source_ref", &source_ref)?;
        Ok(Self { record_order, record_id, source_ref, payload_hash })
    }

    /// Returns the cycle-local canonical record order.
    #[must_use]
    pub const fn record_order(&self) -> NonZeroU64 {
        self.record_order
    }

    /// Returns the exact canonical record identity.
    #[must_use]
    pub fn record_id(&self) -> &str {
        &self.record_id
    }

    /// Returns the originating source reference.
    #[must_use]
    pub fn source_ref(&self) -> &str {
        &self.source_ref
    }

    /// Returns the exact payload digest.
    #[must_use]
    pub const fn payload_hash(&self) -> Sha256Digest {
        self.payload_hash
    }
}

/// One escaped-text candidate and its truthful evidence availability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportEvidence {
    availability: EvidenceAvailability,
    detail: String,
    reference: Option<ReportEvidenceReference>,
}

impl ReportEvidence {
    /// Creates an observed value backed by one exact canonical source.
    ///
    /// # Errors
    ///
    /// Returns an error for blank or NUL-containing detail.
    pub fn observed(
        detail: impl Into<String>,
        reference: ReportEvidenceReference,
    ) -> Result<Self, ProjectReportValidationError> {
        Self::new(EvidenceAvailability::Observed, detail, Some(reference))
    }

    /// Creates an explicit missing-evidence value.
    ///
    /// # Errors
    ///
    /// Returns an error for blank or NUL-containing reason.
    pub fn missing(reason: impl Into<String>) -> Result<Self, ProjectReportValidationError> {
        Self::new(EvidenceAvailability::Missing, reason, None)
    }

    /// Creates an explicit not-observed value.
    ///
    /// # Errors
    ///
    /// Returns an error for blank or NUL-containing reason.
    pub fn not_observed(reason: impl Into<String>) -> Result<Self, ProjectReportValidationError> {
        Self::new(EvidenceAvailability::NotObserved, reason, None)
    }

    /// Creates an explicit provider-not-attested value.
    ///
    /// # Errors
    ///
    /// Returns an error for blank or NUL-containing reason.
    pub fn not_provider_attested(
        reason: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        Self::new(EvidenceAvailability::NotProviderAttested, reason, None)
    }

    /// Creates an explicit not-applicable value.
    ///
    /// # Errors
    ///
    /// Returns an error for blank or NUL-containing reason.
    pub fn not_applicable(reason: impl Into<String>) -> Result<Self, ProjectReportValidationError> {
        Self::new(EvidenceAvailability::NotApplicable, reason, None)
    }

    fn new(
        availability: EvidenceAvailability,
        detail: impl Into<String>,
        reference: Option<ReportEvidenceReference>,
    ) -> Result<Self, ProjectReportValidationError> {
        let detail = detail.into();
        validate_text("evidence_detail", &detail)?;
        let reference_matches =
            matches!(availability, EvidenceAvailability::Observed) == reference.is_some();
        if !reference_matches {
            return Err(ProjectReportValidationError::EvidenceReferenceMismatch);
        }
        Ok(Self { availability, detail, reference })
    }

    /// Returns whether and how this report value was observed.
    #[must_use]
    pub const fn availability(&self) -> EvidenceAvailability {
        self.availability
    }

    /// Returns the human-readable factual detail or unavailability reason.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// Returns the exact backing record only for an observed value.
    #[must_use]
    pub const fn reference(&self) -> Option<&ReportEvidenceReference> {
        self.reference.as_ref()
    }
}

/// Stable factual state shown for one formal work cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CycleReportStatus {
    /// Stage 3 ended for a changed plan before product execution.
    EarlyTermination,
    /// Canonical close completed without a report disclosure classification.
    Complete,
    /// Canonical close completed while retaining one or more visible disclosures.
    CompleteWithDisclosures,
    /// Canonical close completed with a factual failed outcome.
    Failed,
    /// The cycle ended through a truthful interrupted handoff.
    Interrupted,
    /// The cycle remains blocked.
    Blocked,
    /// The cycle is nonterminal or otherwise incomplete.
    Incomplete,
}

/// Stage 1–8 result, independent of report publication and cycle termination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CycleDevelopmentStatus {
    /// The latest complete Stage 8 matrix was accepted for reporting.
    Complete,
    /// Development failed.
    Failed,
    /// Development was interrupted.
    Interrupted,
    /// Development remains blocked.
    Blocked,
    /// Development has not finished.
    Incomplete,
    /// The required development evidence is unavailable.
    Unavailable,
}

/// Stable class for a visible report disclosure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvidenceDisclosureKind {
    /// Canonical evidence required by the target is missing.
    MissingEvidence,
    /// A meaningful runtime or hook trace gap remains.
    TraceGap,
    /// Operational retry or recovery affected the visible work flow.
    OperationalRecovery,
    /// The provider did not attest a value.
    NotProviderAttested,
    /// Another factual limitation does not fit a narrower class.
    Other,
}

/// One visible limitation or recovery fact and its exact source references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceDisclosure {
    kind: EvidenceDisclosureKind,
    detail: String,
    references: Vec<ReportEvidenceReference>,
}

impl EvidenceDisclosure {
    /// Creates a visible disclosure.
    ///
    /// # Errors
    ///
    /// Returns an error for blank detail or duplicate record references.
    pub fn new(
        kind: EvidenceDisclosureKind,
        detail: impl Into<String>,
        references: Vec<ReportEvidenceReference>,
    ) -> Result<Self, ProjectReportValidationError> {
        let detail = detail.into();
        validate_text("disclosure_detail", &detail)?;
        reject_duplicate_reference_orders(&references)?;
        Ok(Self { kind, detail, references })
    }

    /// Returns the stable disclosure class.
    #[must_use]
    pub const fn kind(&self) -> EvidenceDisclosureKind {
        self.kind
    }

    /// Returns the factual disclosure detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// Returns exact canonical references supporting the disclosure.
    #[must_use]
    pub fn references(&self) -> &[ReportEvidenceReference] {
        &self.references
    }
}

/// One Stage 4 through Stage 9 orchestra/child evidence flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrchestrationExchange {
    injection: ReportEvidence,
    pre_hook: ReportEvidence,
    post_hook: ReportEvidence,
    logical_task: ReportEvidence,
    runtime_identity: ReportEvidence,
    agent_return: ReportEvidence,
    judgment: ReportEvidence,
    rationale: ReportEvidence,
    next_decision: ReportEvidence,
}

impl OrchestrationExchange {
    /// Creates one exchange without inventing missing fields.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        injection: ReportEvidence,
        pre_hook: ReportEvidence,
        post_hook: ReportEvidence,
        logical_task: ReportEvidence,
        runtime_identity: ReportEvidence,
        agent_return: ReportEvidence,
        judgment: ReportEvidence,
        rationale: ReportEvidence,
        next_decision: ReportEvidence,
    ) -> Self {
        Self {
            injection,
            pre_hook,
            post_hook,
            logical_task,
            runtime_identity,
            agent_return,
            judgment,
            rationale,
            next_decision,
        }
    }

    /// Returns the exact injected instruction or its truthful absence reason.
    #[must_use]
    pub const fn injection(&self) -> &ReportEvidence {
        &self.injection
    }

    /// Returns the selected pre-hook correlation.
    #[must_use]
    pub const fn pre_hook(&self) -> &ReportEvidence {
        &self.pre_hook
    }

    /// Returns the selected post-hook correlation.
    #[must_use]
    pub const fn post_hook(&self) -> &ReportEvidence {
        &self.post_hook
    }

    /// Returns the logical task identity.
    #[must_use]
    pub const fn logical_task(&self) -> &ReportEvidence {
        &self.logical_task
    }

    /// Returns the provider-observed child runtime identity.
    #[must_use]
    pub const fn runtime_identity(&self) -> &ReportEvidence {
        &self.runtime_identity
    }

    /// Returns the exact child return.
    #[must_use]
    pub const fn agent_return(&self) -> &ReportEvidence {
        &self.agent_return
    }

    /// Returns the separate orchestra judgment.
    #[must_use]
    pub const fn judgment(&self) -> &ReportEvidence {
        &self.judgment
    }

    /// Returns the orchestra rationale.
    #[must_use]
    pub const fn rationale(&self) -> &ReportEvidence {
        &self.rationale
    }

    /// Returns the exact next-decision projection.
    #[must_use]
    pub const fn next_decision(&self) -> &ReportEvidence {
        &self.next_decision
    }
}

/// One attempt within a canonical stage, including retry/recovery disclosures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptTimeline {
    sequence: NonZeroU64,
    evidence: Vec<ReportEvidence>,
    exchange: Option<OrchestrationExchange>,
    developer_presentation: Option<DeveloperPresentationV1>,
    stage8_check_matrix: Option<Stage8CheckMatrix>,
    delegated_instruction: Option<DelegatedInstructionAvailabilityV1>,
    code_change_set: Option<StageCodeChangeSetV1>,
    review_finding_set: Option<StageReviewFindingSetV1>,
    orchestra_decision: Option<OrchestraDecisionV1>,
    orchestra_decisions: Vec<OrchestraDecisionV1>,
    fragment_role: Option<AttemptFragmentRoleV1>,
    disclosures: Vec<EvidenceDisclosure>,
}

impl AttemptTimeline {
    /// Creates one deterministic attempt projection.
    ///
    /// Observed evidence is ordered by canonical record order. Unavailable values retain stable
    /// availability/detail ordering after observed records.
    ///
    /// # Errors
    ///
    /// Returns an error when the attempt has no evidence, exchange, or disclosure, or when two
    /// observed evidence values claim the same record order.
    pub fn new(
        sequence: NonZeroU64,
        mut evidence: Vec<ReportEvidence>,
        exchange: Option<OrchestrationExchange>,
        developer_presentation: Option<DeveloperPresentationV1>,
        disclosures: Vec<EvidenceDisclosure>,
    ) -> Result<Self, ProjectReportValidationError> {
        if evidence.is_empty() && exchange.is_none() && disclosures.is_empty() {
            return Err(ProjectReportValidationError::EmptyAttempt(sequence.get()));
        }
        reject_duplicate_evidence_orders(&evidence)?;
        evidence.sort_by(evidence_order);
        Ok(Self {
            sequence,
            evidence,
            exchange,
            developer_presentation,
            stage8_check_matrix: None,
            delegated_instruction: None,
            code_change_set: None,
            review_finding_set: None,
            orchestra_decision: None,
            orchestra_decisions: Vec::new(),
            fragment_role: None,
            disclosures,
        })
    }

    /// Attaches one strictly decoded Stage 8 check matrix to this read-only report projection.
    ///
    /// The matrix remains outside every canonical and Project History storage codec. Callers may
    /// only construct it through the canonical delegation decoder.
    #[must_use]
    pub fn with_stage8_check_matrix(mut self, matrix: Stage8CheckMatrix) -> Self {
        self.stage8_check_matrix = Some(matrix);
        self
    }

    /// Attaches truthful delegated-instruction availability without changing legacy constructors.
    #[must_use]
    pub fn with_delegated_instruction(
        mut self,
        instruction: DelegatedInstructionAvailabilityV1,
    ) -> Self {
        self.delegated_instruction = Some(instruction);
        self
    }

    /// Attaches one strict Stage 5/7 code-change set.
    #[must_use]
    pub fn with_code_change_set(mut self, code_change_set: StageCodeChangeSetV1) -> Self {
        self.code_change_set = Some(code_change_set);
        self
    }

    /// Attaches one strict Stage 6 review-finding set.
    #[must_use]
    pub fn with_review_finding_set(mut self, review_finding_set: StageReviewFindingSetV1) -> Self {
        self.review_finding_set = Some(review_finding_set);
        self
    }

    /// Attaches the orchestra decision kept separate from delegated output.
    #[must_use]
    pub fn with_orchestra_decision(mut self, decision: OrchestraDecisionV1) -> Self {
        self.orchestra_decisions = vec![decision.clone()];
        self.orchestra_decision = Some(decision);
        self
    }

    /// Attaches every persisted judgment in canonical record order plus the optional selected
    /// accepted-result authority.
    ///
    /// # Errors
    ///
    /// Returns an error when record order is not strictly increasing or `selected` is not an
    /// exact member of the complete ordered log.
    pub fn with_orchestra_decisions(
        mut self,
        orchestra_decisions: Vec<OrchestraDecisionV1>,
        selected: Option<OrchestraDecisionV1>,
    ) -> Result<Self, ProjectReportValidationError> {
        if orchestra_decisions.windows(2).any(|pair| {
            pair[0].source_reference().record_order()
                >= pair[1].source_reference().record_order()
        }) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "orchestra decisions must preserve strict canonical record order",
            ));
        }
        if selected
            .as_ref()
            .is_some_and(|selected| !orchestra_decisions.iter().any(|item| item == selected))
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "the selected orchestra decision must be an exact ordered-log member",
            ));
        }
        self.orchestra_decision = selected;
        self.orchestra_decisions = orchestra_decisions;
        Ok(self)
    }

    /// Declares this report-input fragment's authority role for a future V2 input.
    #[must_use]
    pub fn with_fragment_role(mut self, fragment_role: AttemptFragmentRoleV1) -> Self {
        self.fragment_role = Some(fragment_role);
        self
    }

    /// Returns the cycle-local logical attempt sequence.
    #[must_use]
    pub const fn sequence(&self) -> NonZeroU64 {
        self.sequence
    }

    /// Returns ordered factual evidence outside a delegated exchange.
    #[must_use]
    pub fn evidence(&self) -> &[ReportEvidence] {
        &self.evidence
    }

    /// Returns the delegated exchange when this attempt has one.
    #[must_use]
    pub const fn exchange(&self) -> Option<&OrchestrationExchange> {
        self.exchange.as_ref()
    }

    /// Returns the derived developer explanation kept separate from the raw return and judgment.
    #[must_use]
    pub const fn developer_presentation(&self) -> Option<&DeveloperPresentationV1> {
        self.developer_presentation.as_ref()
    }

    /// Returns the exact typed Stage 8 matrix when the stored injection declared that contract.
    #[must_use]
    pub const fn stage8_check_matrix(&self) -> Option<&Stage8CheckMatrix> {
        self.stage8_check_matrix.as_ref()
    }

    /// Returns delegated-instruction availability when projected.
    #[must_use]
    pub const fn delegated_instruction(&self) -> Option<&DelegatedInstructionAvailabilityV1> {
        self.delegated_instruction.as_ref()
    }

    /// Returns strict code-change metadata when projected.
    #[must_use]
    pub const fn code_change_set(&self) -> Option<&StageCodeChangeSetV1> {
        self.code_change_set.as_ref()
    }

    /// Returns strict review-finding metadata when projected.
    #[must_use]
    pub const fn review_finding_set(&self) -> Option<&StageReviewFindingSetV1> {
        self.review_finding_set.as_ref()
    }

    /// Returns the separate typed orchestra decision when projected.
    #[must_use]
    pub const fn orchestra_decision(&self) -> Option<&OrchestraDecisionV1> {
        self.orchestra_decision.as_ref()
    }

    /// Returns every persisted judgment in exact canonical record order.
    #[must_use]
    pub fn orchestra_decisions(&self) -> &[OrchestraDecisionV1] {
        &self.orchestra_decisions
    }

    /// Returns the future V2 fragment role; absence identifies a historical V1 timeline.
    #[must_use]
    pub const fn fragment_role(&self) -> Option<&AttemptFragmentRoleV1> {
        self.fragment_role.as_ref()
    }

    /// Returns visible attempt-level gaps and recovery facts.
    #[must_use]
    pub fn disclosures(&self) -> &[EvidenceDisclosure] {
        &self.disclosures
    }
}

pub(super) fn validate_typed_attempt_stage_membership(
    stage: u8,
    attempts: &[AttemptTimeline],
) -> Result<(), ProjectReportValidationError> {
    if stage != 8 && attempts.iter().any(|attempt| attempt.stage8_check_matrix().is_some()) {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "a typed Stage 8 check matrix belongs only to Stage 8",
        ));
    }
    if !matches!(stage, 5 | 7)
        && attempts.iter().any(|attempt| attempt.code_change_set().is_some())
    {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "a typed code-change set belongs only to Stage 5 or Stage 7",
        ));
    }
    if stage == 5
        && attempts.iter().any(|attempt| {
            attempt
                .code_change_set()
                .is_some_and(|changes| !changes.correction_bases().is_empty())
        })
    {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "a Stage 5 code-change set cannot claim correction bases",
        ));
    }
    if stage == 7
        && attempts.iter().any(|attempt| {
            attempt
                .code_change_set()
                .is_some_and(|changes| changes.correction_bases().is_empty())
        })
    {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "a Stage 7 code-change set requires exact correction bases",
        ));
    }
    if stage != 6 && attempts.iter().any(|attempt| attempt.review_finding_set().is_some()) {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "a typed review-finding set belongs only to Stage 6",
        ));
    }
    if !(4..=8).contains(&stage)
        && attempts.iter().any(|attempt| attempt.delegated_instruction().is_some())
    {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "a delegated instruction belongs only to Stage 4 through Stage 8",
        ));
    }
    if stage > 8
        && attempts.iter().any(|attempt| {
            attempt.orchestra_decision().is_some() || !attempt.orchestra_decisions().is_empty()
        })
    {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "Stage 9 and Stage 10 decisions are outside the HTML report projection",
        ));
    }
    Ok(())
}

/// All attempts belonging to one canonical stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageTimeline {
    stage: CanonicalStage,
    attempts: Vec<AttemptTimeline>,
}

impl StageTimeline {
    /// Checks the latest typed Stage 8 matrix and its unique, result-matched reporting acceptance.
    #[must_use]
    pub fn accepted_for_report(&self, reference: &ReportEvidenceReference) -> bool {
        let Some(attempt) = self.attempts.last() else { return false };
        if self.stage != CanonicalStage::Verification { return false; }
        let Some(selected) = attempt.orchestra_decision() else { return false };
        if !attempt.stage8_check_matrix().is_some_and(|matrix|
            matrix.outcome().accepts_report_judgment(selected.kind(), selected.next())) { return false; }
        let mut accepted = attempt.orchestra_decisions().iter().filter(|decision| {
            decision.kind().is_report_acceptance()
                && decision.next() == NextDecision::Enter(CanonicalStage::ReportClose)
        });
        accepted.next() == Some(selected) && accepted.next().is_none()
            && selected.source_reference() == reference
    }

    /// Creates a stage timeline ordered by logical attempt sequence.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty stage or duplicate attempt sequences.
    pub fn new(
        stage: CanonicalStage,
        mut attempts: Vec<AttemptTimeline>,
    ) -> Result<Self, ProjectReportValidationError> {
        if attempts.is_empty() {
            return Err(ProjectReportValidationError::EmptyStage(stage.number()));
        }
        validate_typed_attempt_stage_membership(stage.number(), &attempts)?;
        if attempts.iter().any(|attempt| {
            attempt.fragment_role().is_some()
                || attempt.delegated_instruction().is_some()
                || attempt.code_change_set().is_some()
                || attempt.review_finding_set().is_some()
        }) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "legacy catalog timelines cannot own C15 typed detail",
            ));
        }
        attempts.sort_by_key(AttemptTimeline::sequence);
        for pair in attempts.windows(2) {
            if pair[0].sequence() == pair[1].sequence() {
                return Err(ProjectReportValidationError::DuplicateAttemptSequence(
                    pair[0].sequence().get(),
                ));
            }
        }
        Ok(Self { stage, attempts })
    }

    /// Returns the canonical stage.
    #[must_use]
    pub const fn stage(&self) -> CanonicalStage {
        self.stage
    }

    /// Returns attempts in logical sequence order.
    #[must_use]
    pub fn attempts(&self) -> &[AttemptTimeline] {
        &self.attempts
    }
}

/// Exact current canonical head used by a report projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CycleReportHead {
    row_count: NonZeroU64,
    head_hash: Sha256Digest,
}

impl CycleReportHead {
    /// Creates an exact current head.
    #[must_use]
    pub const fn new(row_count: NonZeroU64, head_hash: Sha256Digest) -> Self {
        Self { row_count, head_hash }
    }

    /// Returns the exact canonical row count.
    #[must_use]
    pub const fn row_count(self) -> NonZeroU64 {
        self.row_count
    }

    /// Returns the deterministic finalized or current head digest.
    #[must_use]
    pub const fn head_hash(self) -> Sha256Digest {
        self.head_hash
    }
}

/// Construction values for one formal cycle report summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleReportSummaryInput {
    /// Stable project-local presentation order.
    pub sequence: NonZeroU64,
    /// Exact canonical cycle identity.
    pub cycle_id: String,
    /// Optional explicit user-facing label; absence must not be inferred.
    pub presentation_label: Option<String>,
    /// Factual current cycle state.
    pub status: CycleReportStatus,
    /// Exact canonical head used for this projection.
    pub head: CycleReportHead,
    /// Stage 9 trusted artifact manifest accepted by Stage 10, when one exists.
    pub stage9_artifact_manifest_hash: Option<Sha256Digest>,
    /// Stage 1 user request or its truthful absence reason.
    pub user_request: ReportEvidence,
    /// Stage 10 final-close source or its truthful absence reason.
    pub final_close: ReportEvidence,
    /// Canonical stage timelines.
    pub stages: Vec<StageTimeline>,
    /// Visible cycle-level gaps and recovery facts.
    pub disclosures: Vec<EvidenceDisclosure>,
}

/// One formal cycle entry in the project-wide report catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleReportSummary {
    sequence: NonZeroU64,
    cycle_id: String,
    presentation_label: Option<String>,
    status: CycleReportStatus,
    development_status: Option<CycleDevelopmentStatus>,
    head: CycleReportHead,
    stage9_artifact_manifest_hash: Option<Sha256Digest>,
    user_request: ReportEvidence,
    final_close: ReportEvidence,
    stages: Vec<StageTimeline>,
    disclosures: Vec<EvidenceDisclosure>,
}

impl CycleReportSummary {
    /// Validates and creates one cycle summary.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identity/label, duplicate stages, a complete cycle without
    /// observed Stage 10 final-close evidence, a disclosure-classified completion without a
    /// disclosure, or an interrupted cycle that claims a final close.
    pub fn new(mut input: CycleReportSummaryInput) -> Result<Self, ProjectReportValidationError> {
        validate_text("cycle_id", &input.cycle_id)?;
        if let Some(label) = &input.presentation_label {
            validate_text("presentation_label", label)?;
        }
        input.stages.sort_by_key(|timeline| timeline.stage().number());
        for pair in input.stages.windows(2) {
            if pair[0].stage() == pair[1].stage() {
                return Err(ProjectReportValidationError::DuplicateStage(pair[0].stage().number()));
            }
        }

        let final_close_observed =
            input.final_close.availability() == EvidenceAvailability::Observed;
        let stage_ten_observed =
            input.stages.iter().any(|timeline| timeline.stage() == CanonicalStage::FinalReport);
        match input.status {
            CycleReportStatus::Complete
            | CycleReportStatus::CompleteWithDisclosures => {
                if !final_close_observed {
                    return Err(ProjectReportValidationError::CompleteCycleMissingFinalClose);
                }
                if !stage_ten_observed {
                    return Err(ProjectReportValidationError::CompleteCycleMissingStageTen);
                }
                if input.stage9_artifact_manifest_hash.is_none() {
                    return Err(
                        ProjectReportValidationError::CompleteCycleMissingStageNineArtifactManifest,
                    );
                }
            }
            CycleReportStatus::Interrupted if final_close_observed => {
                return Err(ProjectReportValidationError::InterruptedCycleHasFinalClose);
            }
            // A failed attempt can terminate before report publication or Stage 10.
            // Its observed terminal source remains mandatory; success requirements do not apply.
            CycleReportStatus::Failed if !final_close_observed => {
                return Err(ProjectReportValidationError::CompleteCycleMissingFinalClose);
            }
            CycleReportStatus::Failed => {}
            CycleReportStatus::EarlyTermination => {
                if !final_close_observed || stage_ten_observed || input.stage9_artifact_manifest_hash.is_some() {
                    return Err(ProjectReportValidationError::CompleteCycleMissingFinalClose);
                }
            }
            CycleReportStatus::Interrupted
            | CycleReportStatus::Blocked
            | CycleReportStatus::Incomplete => {}
        }
        if input.status == CycleReportStatus::CompleteWithDisclosures
            && input.disclosures.is_empty()
        {
            return Err(ProjectReportValidationError::MissingCompletionDisclosure);
        }

        Ok(Self {
            sequence: input.sequence,
            cycle_id: input.cycle_id,
            presentation_label: input.presentation_label,
            status: input.status,
            development_status: None,
            head: input.head,
            stage9_artifact_manifest_hash: input.stage9_artifact_manifest_hash,
            user_request: input.user_request,
            final_close: input.final_close,
            stages: input.stages,
            disclosures: input.disclosures,
        })
    }

    /// Projects an independently verified terminal-control fact without inventing
    /// a canonical FinalClose, Stage 10, or a product failure.
    pub fn with_terminal_control(mut self, user_requested: bool, detail: String)
        -> Result<Self, ProjectReportValidationError> {
        self.status = if user_requested { CycleReportStatus::Interrupted } else { CycleReportStatus::Failed };
        self.disclosures.push(EvidenceDisclosure::new(EvidenceDisclosureKind::Other, detail, vec![])?);
        Ok(self)
    }

    /// Attaches the Stage 1–8 result projected from this cycle's validated canonical snapshot.
    #[must_use]
    pub const fn with_development_status(mut self, status: CycleDevelopmentStatus) -> Self {
        self.development_status = Some(status);
        self
    }

    /// Returns the development result independently of report publication and final close.
    #[must_use]
    pub const fn development_status(&self) -> Option<CycleDevelopmentStatus> {
        self.development_status
    }

    /// Returns the project-local presentation order.
    #[must_use]
    pub const fn sequence(&self) -> NonZeroU64 {
        self.sequence
    }

    /// Returns the exact canonical cycle identity.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.cycle_id
    }

    /// Returns only an explicitly supplied user-facing label.
    #[must_use]
    pub fn presentation_label(&self) -> Option<&str> {
        self.presentation_label.as_deref()
    }

    /// Returns the factual cycle state.
    #[must_use]
    pub const fn status(&self) -> CycleReportStatus {
        self.status
    }

    /// Returns the exact canonical head used by this projection.
    #[must_use]
    pub const fn head(&self) -> CycleReportHead {
        self.head
    }

    /// Returns the Stage 9 trusted artifact manifest accepted by Stage 10, when one exists.
    #[must_use]
    pub const fn stage9_artifact_manifest_hash(&self) -> Option<Sha256Digest> {
        self.stage9_artifact_manifest_hash
    }

    /// Returns the Stage 1 request projection.
    #[must_use]
    pub const fn user_request(&self) -> &ReportEvidence {
        &self.user_request
    }

    /// Returns the Stage 10 final-close projection or its absence reason.
    #[must_use]
    pub const fn final_close(&self) -> &ReportEvidence {
        &self.final_close
    }

    /// Returns canonical stage timelines in stage-number order.
    #[must_use]
    pub fn stages(&self) -> &[StageTimeline] {
        &self.stages
    }

    /// Returns visible cycle-level disclosures.
    #[must_use]
    pub fn disclosures(&self) -> &[EvidenceDisclosure] {
        &self.disclosures
    }
}

/// Deterministic read-only report catalog for one project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectReportCatalog {
    project_id: String,
    cycles: Vec<CycleReportSummary>,
}

impl ProjectReportCatalog {
    /// Creates a catalog ordered by explicit project-local sequence.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid project identity or duplicate cycle identity/sequence.
    pub fn new(
        project_id: impl Into<String>,
        mut cycles: Vec<CycleReportSummary>,
    ) -> Result<Self, ProjectReportValidationError> {
        let project_id = project_id.into();
        validate_text("project_id", &project_id)?;
        cycles.sort_by(|left, right| {
            left.sequence()
                .cmp(&right.sequence())
                .then_with(|| left.cycle_id().cmp(right.cycle_id()))
        });

        let mut identities = BTreeSet::new();
        let mut sequences = BTreeSet::new();
        for cycle in &cycles {
            if !identities.insert(cycle.cycle_id().to_owned()) {
                return Err(ProjectReportValidationError::DuplicateCycleIdentity(
                    cycle.cycle_id().to_owned(),
                ));
            }
            if !sequences.insert(cycle.sequence().get()) {
                return Err(ProjectReportValidationError::DuplicateCycleSequence(
                    cycle.sequence().get(),
                ));
            }
        }
        Ok(Self { project_id, cycles })
    }

    /// Returns the logical project identity.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// Returns every formal cycle without filtering terminal or failed states.
    #[must_use]
    pub fn cycles(&self) -> &[CycleReportSummary] {
        &self.cycles
    }
}

/// Invalid provider-neutral project report read model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectReportValidationError {
    /// A required text field was blank.
    BlankText(&'static str),
    /// A text field contained a NUL byte.
    NulText(&'static str),
    /// Observed evidence lacked a reference or unavailable evidence claimed one.
    EvidenceReferenceMismatch,
    /// Two evidence references claimed the same canonical record order.
    DuplicateEvidenceOrder(u64),
    /// An attempt contained no evidence, exchange, or disclosure.
    EmptyAttempt(u64),
    /// Two attempts claimed the same logical sequence.
    DuplicateAttemptSequence(u64),
    /// A stage contained no attempts.
    EmptyStage(u8),
    /// A cycle contained the same canonical stage twice.
    DuplicateStage(u8),
    /// A complete cycle did not retain observed final-close evidence.
    CompleteCycleMissingFinalClose,
    /// A complete cycle did not contain a Stage 10 timeline.
    CompleteCycleMissingStageTen,
    /// A complete cycle did not retain the Stage 9 trusted artifact manifest hash.
    CompleteCycleMissingStageNineArtifactManifest,
    /// A complete-with-disclosures cycle did not contain a disclosure.
    MissingCompletionDisclosure,
    /// An interrupted cycle incorrectly claimed a final close.
    InterruptedCycleHasFinalClose,
    /// The project catalog contained the same cycle identity twice.
    DuplicateCycleIdentity(String),
    /// The project catalog contained the same presentation sequence twice.
    DuplicateCycleSequence(u64),
    /// A V2 hierarchy invariant was not satisfied.
    InvalidHierarchy(&'static str),
    /// A V2 hierarchy contained a duplicate scoped identity.
    DuplicateHierarchyIdentity(&'static str, String),
    /// A V2 hierarchy contained a duplicate scoped sequence.
    DuplicateHierarchySequence(&'static str, u64),
}

impl fmt::Display for ProjectReportValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlankText(field) => write!(formatter, "{field} must not be blank"),
            Self::NulText(field) => write!(formatter, "{field} must not contain NUL"),
            Self::EvidenceReferenceMismatch => formatter.write_str(
                "observed report evidence requires exactly one reference and unavailable evidence requires none",
            ),
            Self::DuplicateEvidenceOrder(order) => {
                write!(formatter, "duplicate canonical evidence order {order}")
            }
            Self::EmptyAttempt(sequence) => {
                write!(formatter, "attempt {sequence} has no report evidence")
            }
            Self::DuplicateAttemptSequence(sequence) => {
                write!(formatter, "duplicate attempt sequence {sequence}")
            }
            Self::EmptyStage(stage) => write!(formatter, "Stage {stage} has no attempts"),
            Self::DuplicateStage(stage) => write!(formatter, "duplicate Stage {stage} timeline"),
            Self::CompleteCycleMissingFinalClose => {
                formatter.write_str("complete cycle is missing observed final-close evidence")
            }
            Self::CompleteCycleMissingStageTen => {
                formatter.write_str("complete cycle is missing its Stage 10 timeline")
            }
            Self::CompleteCycleMissingStageNineArtifactManifest => formatter
                .write_str("complete cycle is missing its Stage 9 artifact manifest hash"),
            Self::MissingCompletionDisclosure => formatter
                .write_str("complete-with-disclosures cycle requires at least one disclosure"),
            Self::InterruptedCycleHasFinalClose => {
                formatter.write_str("interrupted cycle cannot claim an observed final close")
            }
            Self::DuplicateCycleIdentity(cycle_id) => {
                write!(formatter, "duplicate cycle identity {cycle_id}")
            }
            Self::DuplicateCycleSequence(sequence) => {
                write!(formatter, "duplicate cycle presentation sequence {sequence}")
            }
            Self::InvalidHierarchy(detail) => {
                write!(formatter, "invalid project report hierarchy: {detail}")
            }
            Self::DuplicateHierarchyIdentity(scope, identity) => {
                write!(formatter, "duplicate {scope} identity {identity}")
            }
            Self::DuplicateHierarchySequence(scope, sequence) => {
                write!(formatter, "duplicate {scope} sequence {sequence}")
            }
        }
    }
}

impl std::error::Error for ProjectReportValidationError {}

fn validate_text(field: &'static str, value: &str) -> Result<(), ProjectReportValidationError> {
    if value.trim().is_empty() {
        return Err(ProjectReportValidationError::BlankText(field));
    }
    if value.contains('\0') {
        return Err(ProjectReportValidationError::NulText(field));
    }
    Ok(())
}

fn reject_duplicate_reference_orders(
    references: &[ReportEvidenceReference],
) -> Result<(), ProjectReportValidationError> {
    let mut orders = BTreeSet::new();
    for reference in references {
        if !orders.insert(reference.record_order().get()) {
            return Err(ProjectReportValidationError::DuplicateEvidenceOrder(
                reference.record_order().get(),
            ));
        }
    }
    Ok(())
}

fn reject_duplicate_evidence_orders(
    evidence: &[ReportEvidence],
) -> Result<(), ProjectReportValidationError> {
    let mut orders = BTreeSet::new();
    for item in evidence {
        if let Some(reference) = item.reference()
            && !orders.insert(reference.record_order().get())
        {
            return Err(ProjectReportValidationError::DuplicateEvidenceOrder(
                reference.record_order().get(),
            ));
        }
    }
    Ok(())
}

fn evidence_order(left: &ReportEvidence, right: &ReportEvidence) -> std::cmp::Ordering {
    let left_order = left.reference().map_or(u64::MAX, |reference| reference.record_order().get());
    let right_order =
        right.reference().map_or(u64::MAX, |reference| reference.record_order().get());
    left_order
        .cmp(&right_order)
        .then_with(|| {
            availability_order(left.availability()).cmp(&availability_order(right.availability()))
        })
        .then_with(|| left.detail().cmp(right.detail()))
}

const fn availability_order(availability: EvidenceAvailability) -> u8 {
    match availability {
        EvidenceAvailability::Observed => 0,
        EvidenceAvailability::Missing => 1,
        EvidenceAvailability::NotObserved => 2,
        EvidenceAvailability::NotProviderAttested => 3,
        EvidenceAvailability::NotApplicable => 4,
    }
}
