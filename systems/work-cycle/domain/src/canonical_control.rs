//! Provider-neutral control contracts for canonical-cycle ingress and continuity.
//!
//! These values classify already captured exact bytes and make policy decisions. They do not
//! parse hook payloads, persist evidence, or claim that a runtime boundary fired.
//!
use std::fmt;

use crate::canonical_cycle::{CanonicalStage, CycleState, CycleStateView, WaitReason};
use crate::canonical_evidence::{CycleStateFingerprint, Sha256Digest};

const CHECKPOINT_MAGIC: &[u8; 4] = b"XCC1";
const PERMISSION_MAGIC: &[u8; 4] = b"XCP1";
const RECOVERY_MAGIC: &[u8; 4] = b"XCR1";

/// Meaning of one exact user boundary after provider-specific parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UserIngressKind {
    /// Opens a cycle at Stage 1.
    Request,
    /// Corrects the current Stage 3 authority.
    Correction,
    /// Approves the linked Stage 2 plan.
    Approval,
    /// Answers one exact user-clarification wait.
    Clarification,
    /// Interrupts an active or waiting cycle.
    Interruption,
}

/// Exact Stage 2 authority referenced by a Stage 3 approval or correction.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PlanAuthorityLink {
    plan_record_id: String,
    plan_revision: String,
    approved_scope: String,
}

impl PlanAuthorityLink {
    /// Creates an exact plan, revision, and scope link.
    ///
    /// # Errors
    /// Returns an error when a required value is blank or contains NUL.
    pub fn new(
        plan_record_id: impl Into<String>,
        plan_revision: impl Into<String>,
        approved_scope: impl Into<String>,
    ) -> Result<Self, ControlValidationError> {
        let value = Self {
            plan_record_id: plan_record_id.into(),
            plan_revision: plan_revision.into(),
            approved_scope: approved_scope.into(),
        };
        validate_text("plan_record_id", &value.plan_record_id)?;
        validate_text("plan_revision", &value.plan_revision)?;
        validate_text("approved_scope", &value.approved_scope)?;
        Ok(value)
    }

    /// Returns the linked plan record identity.
    #[must_use]
    pub fn plan_record_id(&self) -> &str {
        &self.plan_record_id
    }
    /// Returns the exact linked plan revision.
    #[must_use]
    pub fn plan_revision(&self) -> &str {
        &self.plan_revision
    }
    /// Returns the exact approved scope.
    #[must_use]
    pub fn approved_scope(&self) -> &str {
        &self.approved_scope
    }
}

/// Validates one exact user boundary without creating a second copy of its raw bytes.
///
/// # Errors
/// Returns an error for empty raw bytes or a mismatched stage/authority link.
pub fn validate_user_ingress(
    state: CycleState,
    kind: UserIngressKind,
    raw: &[u8],
    authority: Option<&PlanAuthorityLink>,
) -> Result<(), ControlValidationError> {
    if raw.is_empty() {
        return Err(ControlValidationError::EmptyExactRaw);
    }
    let valid = match kind {
        UserIngressKind::Request => matches!(
            state.view(),
            CycleStateView::Active(attempt)
                if attempt.stage() == CanonicalStage::UserRequest && authority.is_none()
        ),
        UserIngressKind::Approval | UserIngressKind::Correction => matches!(
            state.view(),
            CycleStateView::Waiting {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
                ..
            } if authority.is_some()
        ),
        UserIngressKind::Clarification => matches!(
            state.view(),
            CycleStateView::Waiting {
                reason: WaitReason::UserClarification,
                ..
            } if authority.is_none()
        ),
        UserIngressKind::Interruption => {
            matches!(
                state.view(),
                CycleStateView::Active(_)
                    | CycleStateView::ReportCloseOperations(_)
                    | CycleStateView::Waiting { .. }
            ) && authority.is_none()
        }
    };
    if valid { Ok(()) } else { Err(ControlValidationError::IngressStateMismatch) }
}

/// Why an action is or is not a permission boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScopeImpact {
    /// The action remains inside existing authority.
    WithinApprovedScope,
    /// The action expands the approved work scope.
    ScopeExpansion,
    /// The action expands security authority.
    SecurityExpansion,
    /// The action expands external-system impact.
    ExternalImpactExpansion,
}

/// Durable permission result. Expanded actions remain closed until `Allowed` is read back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionDecision {
    /// No permission event is warranted.
    NotRequired,
    /// Exact user permission is still pending.
    Waiting,
    /// Exact user permission was durably allowed.
    Allowed,
    /// Exact user permission was denied.
    Denied,
}

/// Validated relationship between scope impact and permission authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionBoundary {
    current_scope: String,
    requested_scope: String,
    impact: ScopeImpact,
    decision: PermissionDecision,
    decision_record_id: Option<String>,
}

impl PermissionBoundary {
    /// Creates a permission boundary without treating ordinary actions as expansion.
    ///
    /// # Errors
    /// Returns an error for invalid text or a decision inconsistent with the impact.
    pub fn new(
        current_scope: impl Into<String>,
        requested_scope: impl Into<String>,
        impact: ScopeImpact,
        decision: PermissionDecision,
        decision_record_id: Option<String>,
    ) -> Result<Self, ControlValidationError> {
        let value = Self {
            current_scope: current_scope.into(),
            requested_scope: requested_scope.into(),
            impact,
            decision,
            decision_record_id,
        };
        validate_text("current_scope", &value.current_scope)?;
        validate_text("requested_scope", &value.requested_scope)?;
        let expansion = impact != ScopeImpact::WithinApprovedScope;
        if expansion == (decision == PermissionDecision::NotRequired)
            || (decision == PermissionDecision::Allowed && value.decision_record_id.is_none())
            || (decision != PermissionDecision::Allowed && value.decision_record_id.is_some())
        {
            return Err(ControlValidationError::InvalidPermissionDecision);
        }
        if let Some(id) = &value.decision_record_id {
            validate_text("decision_record_id", id)?;
        }
        Ok(value)
    }

    /// Returns the classified impact.
    #[must_use]
    pub const fn impact(&self) -> ScopeImpact {
        self.impact
    }
    /// Returns the durable permission decision.
    #[must_use]
    pub const fn decision(&self) -> PermissionDecision {
        self.decision
    }
    /// Returns the exact current approved scope.
    #[must_use]
    pub fn current_scope(&self) -> &str {
        &self.current_scope
    }
    /// Returns the exact requested action scope.
    #[must_use]
    pub fn requested_scope(&self) -> &str {
        &self.requested_scope
    }
    /// Returns the durable allow-decision record identity, when applicable.
    #[must_use]
    pub fn decision_record_id(&self) -> Option<&str> {
        self.decision_record_id.as_deref()
    }

    /// Encodes this boundary using canonical XCP1 bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = PERMISSION_MAGIC.to_vec();
        put_string(&mut out, &self.current_scope);
        put_string(&mut out, &self.requested_scope);
        out.push(match self.impact {
            ScopeImpact::WithinApprovedScope => 1,
            ScopeImpact::ScopeExpansion => 2,
            ScopeImpact::SecurityExpansion => 3,
            ScopeImpact::ExternalImpactExpansion => 4,
        });
        out.push(match self.decision {
            PermissionDecision::NotRequired => 1,
            PermissionDecision::Waiting => 2,
            PermissionDecision::Allowed => 3,
            PermissionDecision::Denied => 4,
        });
        out.push(u8::from(self.decision_record_id.is_some()));
        if let Some(id) = &self.decision_record_id {
            put_string(&mut out, id);
        }
        out
    }

    /// Decodes canonical XCP1 bytes.
    ///
    /// # Errors
    /// Returns an error for malformed, noncanonical, or contradictory permission bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ControlValidationError> {
        let mut r = Reader::new(bytes);
        if r.take(4)? != PERMISSION_MAGIC {
            return Err(ControlValidationError::InvalidEncoding);
        }
        let current = r.string()?;
        let requested = r.string()?;
        let impact = match r.u8()? {
            1 => ScopeImpact::WithinApprovedScope,
            2 => ScopeImpact::ScopeExpansion,
            3 => ScopeImpact::SecurityExpansion,
            4 => ScopeImpact::ExternalImpactExpansion,
            _ => return Err(ControlValidationError::InvalidEncoding),
        };
        let decision = match r.u8()? {
            1 => PermissionDecision::NotRequired,
            2 => PermissionDecision::Waiting,
            3 => PermissionDecision::Allowed,
            4 => PermissionDecision::Denied,
            _ => return Err(ControlValidationError::InvalidEncoding),
        };
        let record = match r.u8()? {
            0 => None,
            1 => Some(r.string()?),
            _ => return Err(ControlValidationError::InvalidEncoding),
        };
        if !r.is_empty() {
            return Err(ControlValidationError::InvalidEncoding);
        }
        let value = Self::new(current, requested, impact, decision, record)?;
        if value.encode() != bytes {
            return Err(ControlValidationError::InvalidEncoding);
        }
        Ok(value)
    }
}

/// Exact durable fields that must survive compaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactCheckpoint {
    state: CycleStateFingerprint,
    approved_scope_hash: Sha256Digest,
    authority_hash: Sha256Digest,
    execution_binding_hash: Sha256Digest,
    pending_boundary_hash: Option<Sha256Digest>,
    next_decision_hash: Sha256Digest,
    restart_pointer: String,
}

impl CompactCheckpoint {
    #[allow(clippy::too_many_arguments)]
    /// Builds a checkpoint fingerprint from durable authority applicable at the current stage.
    ///
    /// # Errors
    /// Returns an error when the restart pointer is missing or an applicable durable value is
    /// empty.
    pub fn new(
        state: CycleState,
        approved_scope: Option<&[u8]>,
        authority: Option<&[u8]>,
        execution_binding: Option<&[u8]>,
        pending_boundary: Option<&[u8]>,
        next_decision: Option<&[u8]>,
        restart_pointer: impl Into<String>,
    ) -> Result<Self, ControlValidationError> {
        let restart_pointer = restart_pointer.into();
        validate_text("restart_pointer", &restart_pointer)?;
        if [approved_scope, authority, execution_binding, pending_boundary, next_decision]
            .into_iter()
            .flatten()
            .any(<[u8]>::is_empty)
        {
            return Err(ControlValidationError::IncompleteCheckpoint);
        }
        Ok(Self {
            state: CycleStateFingerprint::of(state),
            // Empty payload hashes are the canonical XCC1 marker for values that are not yet
            // applicable at this cycle stage. Exact durable values themselves cannot be empty.
            approved_scope_hash: Sha256Digest::of_payload(approved_scope.unwrap_or_default()),
            authority_hash: Sha256Digest::of_payload(authority.unwrap_or_default()),
            execution_binding_hash: Sha256Digest::of_payload(execution_binding.unwrap_or_default()),
            pending_boundary_hash: pending_boundary.map(Sha256Digest::of_payload),
            next_decision_hash: Sha256Digest::of_payload(next_decision.unwrap_or_default()),
            restart_pointer,
        })
    }

    #[must_use]
    /// Encodes this checkpoint using canonical XCC1 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = CHECKPOINT_MAGIC.to_vec();
        for hash in [
            self.state.digest().as_bytes(),
            self.approved_scope_hash.as_bytes(),
            self.authority_hash.as_bytes(),
            self.execution_binding_hash.as_bytes(),
        ] {
            out.extend_from_slice(hash);
        }
        out.push(u8::from(self.pending_boundary_hash.is_some()));
        if let Some(hash) = self.pending_boundary_hash {
            out.extend_from_slice(hash.as_bytes());
        }
        out.extend_from_slice(self.next_decision_hash.as_bytes());
        put_string(&mut out, &self.restart_pointer);
        out
    }

    /// Decodes canonical XCC1 checkpoint bytes.
    ///
    /// # Errors
    /// Returns an error for malformed, incomplete, or noncanonical bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ControlValidationError> {
        let mut r = Reader::new(bytes);
        if r.take(4)? != CHECKPOINT_MAGIC {
            return Err(ControlValidationError::InvalidEncoding);
        }
        let state = CycleStateFingerprint::try_from_slice(r.take(32)?)?;
        let approved_scope_hash = Sha256Digest::try_from_slice(r.take(32)?)?;
        let authority_hash = Sha256Digest::try_from_slice(r.take(32)?)?;
        let execution_binding_hash = Sha256Digest::try_from_slice(r.take(32)?)?;
        let pending_boundary_hash = match r.u8()? {
            0 => None,
            1 => Some(Sha256Digest::try_from_slice(r.take(32)?)?),
            _ => return Err(ControlValidationError::InvalidEncoding),
        };
        let next_decision_hash = Sha256Digest::try_from_slice(r.take(32)?)?;
        let restart_pointer = r.string()?;
        if !r.is_empty() {
            return Err(ControlValidationError::InvalidEncoding);
        }
        validate_text("restart_pointer", &restart_pointer)?;
        let value = Self {
            state,
            approved_scope_hash,
            authority_hash,
            execution_binding_hash,
            pending_boundary_hash,
            next_decision_hash,
            restart_pointer,
        };
        if value.encode() != bytes {
            return Err(ControlValidationError::InvalidEncoding);
        }
        Ok(value)
    }

    /// Requires every recovered checkpoint field to match exactly.
    ///
    /// # Errors
    /// Returns an error on any continuity mismatch.
    pub fn validate_continuity(&self, recovered: &Self) -> Result<(), ControlValidationError> {
        if self == recovered { Ok(()) } else { Err(ControlValidationError::ContinuityMismatch) }
    }
}

/// Exact repository, session, and logical-root authority for one runtime authority epoch.
///
/// The first epoch is bound when the cycle opens. A durably blocked Stage 8 cycle may append one
/// later exact-session epoch without rewriting its preceding evidence.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RecoveryAuthority {
    repository_root: String,
    runtime_session_id: String,
    root_logical_agent_id: String,
}

impl RecoveryAuthority {
    /// Creates the exact authority later required by runtime recovery.
    ///
    /// # Errors
    /// Returns an error when any authority value is blank or contains NUL.
    pub fn new(
        repository_root: impl Into<String>,
        runtime_session_id: impl Into<String>,
        root_logical_agent_id: impl Into<String>,
    ) -> Result<Self, ControlValidationError> {
        let value = Self {
            repository_root: repository_root.into(),
            runtime_session_id: runtime_session_id.into(),
            root_logical_agent_id: root_logical_agent_id.into(),
        };
        validate_text("repository_root", &value.repository_root)?;
        validate_text("runtime_session_id", &value.runtime_session_id)?;
        validate_text("root_logical_agent_id", &value.root_logical_agent_id)?;
        Ok(value)
    }

    /// Returns the exact repository root.
    #[must_use]
    pub fn repository_root(&self) -> &str {
        &self.repository_root
    }

    /// Returns the exact runtime session identity.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.runtime_session_id
    }

    /// Returns the exact logical root-agent identity.
    #[must_use]
    pub fn root_logical_agent_id(&self) -> &str {
        &self.root_logical_agent_id
    }

    /// Encodes this authority using canonical XCR1 bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = RECOVERY_MAGIC.to_vec();
        put_string(&mut out, &self.repository_root);
        put_string(&mut out, &self.runtime_session_id);
        put_string(&mut out, &self.root_logical_agent_id);
        out
    }

    /// Decodes canonical XCR1 bytes.
    ///
    /// # Errors
    /// Returns an error for malformed or noncanonical bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ControlValidationError> {
        let mut reader = Reader::new(bytes);
        if reader.take(4)? != RECOVERY_MAGIC {
            return Err(ControlValidationError::InvalidEncoding);
        }
        let value = Self::new(reader.string()?, reader.string()?, reader.string()?)?;
        if !reader.is_empty() || value.encode() != bytes {
            return Err(ControlValidationError::InvalidEncoding);
        }
        Ok(value)
    }
}

/// Exact unresolved expansion request reconstructed from durable control actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPermission {
    request_record_id: String,
    boundary: PermissionBoundary,
}

impl PendingPermission {
    /// Creates a pending permission value from its exact durable request.
    ///
    /// # Errors
    /// Returns an error unless the boundary is a real expansion still waiting for a decision.
    pub fn new(
        request_record_id: impl Into<String>,
        boundary: PermissionBoundary,
    ) -> Result<Self, ControlValidationError> {
        let request_record_id = request_record_id.into();
        validate_text("permission_request_record_id", &request_record_id)?;
        if boundary.impact() == ScopeImpact::WithinApprovedScope
            || boundary.decision() != PermissionDecision::Waiting
        {
            return Err(ControlValidationError::InvalidPermissionDecision);
        }
        Ok(Self { request_record_id, boundary })
    }

    /// Returns the exact request record identity.
    #[must_use]
    pub fn request_record_id(&self) -> &str {
        &self.request_record_id
    }

    /// Returns the typed waiting boundary.
    #[must_use]
    pub const fn boundary(&self) -> &PermissionBoundary {
        &self.boundary
    }
}

/// Integrity of the authority used to reopen a cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecoveryIntegrity {
    /// Repository, session, logical root authority, and lineage match exactly.
    Exact,
    /// Required durable evidence is absent.
    MissingEvidence,
    /// More than one authority or a mismatched authority makes recovery ambiguous.
    Ambiguous,
}

/// Durable compact-continuity state reconstructed from paired control actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompactContinuity {
    /// No compaction checkpoint exists in this cycle.
    NotRequired,
    /// A pre-compact checkpoint exists without its matching post-compact proof.
    Pending,
    /// The latest stored pre/post projections match exactly; this does not claim a live hook fired.
    Matched,
    /// A post-compact proof conflicts with its pre-compact checkpoint.
    Mismatch,
}

/// One of the provider-neutral admitted Stop classifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StopDecision {
    /// Canonical work remains; ending this response does not complete the cycle.
    WorkRemaining {
        /// The canonical Stage whose current attempt remains unfinished.
        current_stage: CanonicalStage,
        /// The unfinished current Stage plus every later canonical Stage.
        remaining_stages: u8,
    },
    /// Exact durable wait whose next boundary is an actual user turn.
    WaitingForUser,
    /// Truthful non-success interruption with complete handoff.
    InterruptedHandoffComplete,
    /// Structurally verified normal canonical close.
    FinalClose,
}

impl StopDecision {
    /// Describes the unfinished canonical Stage without deciding response lifetime.
    #[must_use]
    pub const fn work_remaining(current_stage: CanonicalStage) -> Self {
        Self::WorkRemaining { current_stage, remaining_stages: 11 - current_stage.number() }
    }
}

/// Fail-closed reason that prevents Stop admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StopDenied {
    /// Required durable evidence is absent.
    MissingEvidence,
    /// Recovery authority is ambiguous.
    AmbiguousRecovery,
    /// Pre/post compact continuity failed.
    CompactMismatch,
    /// Interruption handoff is incomplete.
    IncompleteHandoff,
    /// Final-close completeness is unproved.
    IncompleteFinalClose,
    /// No terminal or wait state admits Stop.
    NoAdmittedStopState,
}

/// Validation failure for provider-neutral control contracts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlValidationError {
    /// A required text field is blank.
    Blank(&'static str),
    /// A text field contains NUL.
    Nul(&'static str),
    /// Exact raw user bytes are empty.
    EmptyExactRaw,
    /// Ingress kind does not match the sealed state.
    IngressStateMismatch,
    /// Permission decision contradicts its impact or evidence.
    InvalidPermissionDecision,
    /// Required checkpoint evidence is absent.
    IncompleteCheckpoint,
    /// Recovered checkpoint differs from the durable checkpoint.
    ContinuityMismatch,
    /// Binary input is malformed or noncanonical.
    InvalidEncoding,
    /// Reused evidence hash validation failed.
    Evidence(crate::canonical_evidence::EvidenceValidationError),
}

impl From<crate::canonical_evidence::EvidenceValidationError> for ControlValidationError {
    fn from(value: crate::canonical_evidence::EvidenceValidationError) -> Self {
        Self::Evidence(value)
    }
}
impl fmt::Display for ControlValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ControlValidationError {}

fn validate_text(field: &'static str, value: &str) -> Result<(), ControlValidationError> {
    if value.trim().is_empty() {
        Err(ControlValidationError::Blank(field))
    } else if value.contains('\0') {
        Err(ControlValidationError::Nul(field))
    } else {
        Ok(())
    }
}
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(
        &u32::try_from(bytes.len()).expect("제어 본문 길이는 u32 범위여야 합니다").to_be_bytes(),
    );
    out.extend_from_slice(bytes);
}
fn put_string(out: &mut Vec<u8>, value: &str) {
    put_bytes(out, value.as_bytes());
}
struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    fn take(&mut self, length: usize) -> Result<&'a [u8], ControlValidationError> {
        let end =
            self.position.checked_add(length).ok_or(ControlValidationError::InvalidEncoding)?;
        let value =
            self.bytes.get(self.position..end).ok_or(ControlValidationError::InvalidEncoding)?;
        self.position = end;
        Ok(value)
    }
    fn u8(&mut self) -> Result<u8, ControlValidationError> {
        Ok(self.take(1)?[0])
    }
    fn bytes(&mut self) -> Result<&'a [u8], ControlValidationError> {
        let len = u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| ControlValidationError::InvalidEncoding)?,
        ) as usize;
        self.take(len)
    }
    fn string(&mut self) -> Result<String, ControlValidationError> {
        String::from_utf8(self.bytes()?.to_vec())
            .map_err(|_| ControlValidationError::InvalidEncoding)
    }
    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical_cycle::{JudgmentKind, NextDecision, WaitReason};

    fn stage3() -> CycleState {
        let s2 = CycleState::start()
            .apply_judgment(
                JudgmentKind::RequestAccepted,
                "accepted",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .unwrap()
            .next_state();
        let waiting = s2
            .apply_judgment(
                JudgmentKind::PlanReadyForApproval,
                "ready",
                NextDecision::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                },
            )
            .unwrap()
            .next_state();
        waiting
    }

    #[test]
    fn ingress_validation_requires_exact_raw_and_matching_authority() {
        let link = PlanAuthorityLink::new("plan-1", "r1", "src only").unwrap();
        assert_eq!(
            validate_user_ingress(
                stage3(),
                UserIngressKind::Approval,
                &[0, 255, b'a'],
                Some(&link),
            ),
            Ok(())
        );
        assert!(matches!(
            validate_user_ingress(CycleState::start(), UserIngressKind::Approval, b"yes", None),
            Err(ControlValidationError::IngressStateMismatch)
        ));
        let clarification_wait = CycleState::start()
            .apply_judgment(
                JudgmentKind::ClarificationRequired,
                "clarify request",
                NextDecision::Wait {
                    reason: WaitReason::UserClarification,
                    resume_at: CanonicalStage::UserRequest,
                },
            )
            .unwrap()
            .next_state();
        assert_eq!(
            validate_user_ingress(
                clarification_wait,
                UserIngressKind::Clarification,
                b"detail",
                None,
            ),
            Ok(())
        );
        let blocked_request = CycleState::start()
            .apply_judgment(JudgmentKind::Blocked, "blocked", NextDecision::RemainBlocked)
            .unwrap()
            .next_state();
        assert_eq!(
            validate_user_ingress(blocked_request, UserIngressKind::Request, b"retry", None),
            Err(ControlValidationError::IngressStateMismatch)
        );
        let handoff = CycleState::start()
            .apply_judgment(
                JudgmentKind::InterruptReceived,
                "interrupted",
                NextDecision::BeginInterruptedHandoff,
            )
            .unwrap()
            .next_state();
        assert_eq!(
            validate_user_ingress(handoff, UserIngressKind::Interruption, b"again", None),
            Err(ControlValidationError::IngressStateMismatch)
        );
    }

    #[test]
    fn permission_opens_only_non_expansion_or_durable_allow() {
        assert_eq!(
            PermissionBoundary::new(
                "src",
                "src",
                ScopeImpact::WithinApprovedScope,
                PermissionDecision::NotRequired,
                None
            )
            .unwrap()
            .decision(),
            PermissionDecision::NotRequired
        );
        assert!(matches!(
            PermissionBoundary::new(
                "src",
                "src + network",
                ScopeImpact::ExternalImpactExpansion,
                PermissionDecision::Allowed,
                None
            ),
            Err(ControlValidationError::InvalidPermissionDecision)
        ));
        let allowed = PermissionBoundary::new(
            "src",
            "src + network",
            ScopeImpact::ExternalImpactExpansion,
            PermissionDecision::Allowed,
            Some("permission-1".into()),
        )
        .unwrap();
        assert_eq!(PermissionBoundary::decode(&allowed.encode()).unwrap(), allowed);
        let mut malformed = allowed.encode();
        malformed.push(0);
        assert_eq!(
            PermissionBoundary::decode(&malformed),
            Err(ControlValidationError::InvalidEncoding)
        );
    }

    #[test]
    fn checkpoint_round_trip_and_exact_continuity() {
        let checkpoint = CompactCheckpoint::new(
            CycleState::start(),
            Some(b"scope"),
            Some(b"authority"),
            Some(b"runtime"),
            Some(b"unjudged"),
            Some(b"next"),
            "record-9",
        )
        .unwrap();
        let decoded = CompactCheckpoint::decode(&checkpoint.encode()).unwrap();
        assert_eq!(decoded, checkpoint);
        let other = CompactCheckpoint::new(
            CycleState::start(),
            Some(b"scope"),
            Some(b"authority"),
            Some(b"runtime"),
            None,
            Some(b"next"),
            "record-9",
        )
        .unwrap();
        assert_eq!(
            checkpoint.validate_continuity(&other),
            Err(ControlValidationError::ContinuityMismatch)
        );

        let preapproval = CompactCheckpoint::new(
            CycleState::start(),
            None,
            None,
            None,
            None,
            None,
            "request-record",
        )
        .unwrap();
        assert_eq!(CompactCheckpoint::decode(&preapproval.encode()).unwrap(), preapproval);

        for empty_position in 0..5 {
            let mut values = [Some(b"value".as_slice()); 5];
            values[empty_position] = Some(b"".as_slice());
            assert_eq!(
                CompactCheckpoint::new(
                    CycleState::start(),
                    values[0],
                    values[1],
                    values[2],
                    values[3],
                    values[4],
                    "request-record",
                ),
                Err(ControlValidationError::IncompleteCheckpoint)
            );
        }
    }

    #[test]
    fn recovery_authority_round_trip_is_exact() {
        let authority = RecoveryAuthority::new("/repo/root", "session-1", "orchestra-1").unwrap();
        assert_eq!(RecoveryAuthority::decode(&authority.encode()).unwrap(), authority);
        let mut trailing = authority.encode();
        trailing.push(0);
        assert_eq!(
            RecoveryAuthority::decode(&trailing),
            Err(ControlValidationError::InvalidEncoding)
        );
    }
}
