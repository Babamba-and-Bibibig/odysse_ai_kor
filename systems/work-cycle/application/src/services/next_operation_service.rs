//! Provider-neutral typed contract for reporting the next official operation.

use std::fmt;

use crate::ports::canonical_evidence_store::CanonicalEvidenceStore;
use crate::services::canonical_evidence_service::{
    CanonicalCycleSnapshot, CanonicalEvidenceService,
};

pub use contract::{
    DecisionAlternative, DelegationLaunchContract, ExpectedEffect, NextOperation,
    NextOperationContract, NextOperationDisposition, NextOperationExecutionConstraint,
    NextOperationExecutionRequirement,
    OfficialBoundary, RequiredInput, RequiredInputOrigin,
};

mod contract;
mod resolver;

/// Read-only next-operation projection over one exact canonical snapshot.
pub struct NextOperationService {
    evidence: CanonicalEvidenceService,
}

impl NextOperationService {
    /// Creates a read-only projector backed by the supplied canonical evidence store.
    ///
    /// The store is retained without being read until [`Self::inspect`] is called.
    #[must_use]
    pub fn new(store: impl CanonicalEvidenceStore + 'static) -> Self {
        Self { evidence: CanonicalEvidenceService::new(store) }
    }

    /// Reads exactly one stable snapshot and projects its next typed operation.
    pub fn inspect(
        &self,
        cycle_id: &str,
    ) -> Result<NextOperationContract, NextOperationServiceError> {
        let snapshot = self
            .evidence
            .read_cycle_snapshot(cycle_id)
            .map_err(|error| NextOperationServiceError::Unavailable(error.to_string()))?;
        Self::project_snapshot(cycle_id, &snapshot)
    }

    /// Projects one already-read canonical snapshot without consulting the store again.
    ///
    /// # Errors
    /// Returns an unavailable result when the exact snapshot cannot produce a typed operation.
    pub fn project_snapshot(
        cycle_id: &str,
        snapshot: &CanonicalCycleSnapshot,
    ) -> Result<NextOperationContract, NextOperationServiceError> {
        if !snapshot.state().is_terminal()
            && !matches!(snapshot.state().view(), ody_domain::canonical_cycle::CycleStateView::InterruptHandoffPending(_))
            && super::operational_failure_service::current_for_termination(snapshot.records(),snapshot.state())
                .map_err(NextOperationServiceError::Unavailable)?.is_some() {
            let head = snapshot.records().last().ok_or_else(|| NextOperationServiceError::Unavailable("failure review head absent".into()))?;
            return Ok(NextOperationContract::new(cycle_id, head.order().get(), head.source().envelope_hash(),
                snapshot.state().view(), snapshot.state().attempt().map(|a| a.stage()), snapshot.state().attempt().map(|a| a.sequence()),
                NextOperationDisposition::Blocked, None, Vec::new(), Vec::new(), None, ExpectedEffect::NoMutation, None,
                Some("현재 Ody 진행 불가 판단이 기록됐습니다. 실행 권한을 종료하고 원래 결과와 미완료를 보고합니다. 문서·담당 반환·History·추가 Stop은 종료 조건이 아닙니다.".into())));
        }
        let _frame = super::delegated_lifecycle_service::DelegatedValidationMemoFrame::enter(snapshot.records());
        let mut contract = resolver::resolve(cycle_id, snapshot)?;
        if matches!(snapshot.state().view(), ody_domain::canonical_cycle::CycleStateView::Blocked(_))
            && super::partial_report::describe(snapshot.records(), snapshot.state())
                .map_err(NextOperationServiceError::Unavailable)?["eligible_state"] == true {
            // Project failure remains an explicit classification with original evidence.
            // Only reporting is offered; this never authorizes renewed product execution.
            contract = contract.with_blocked_partial_review();
        }
        contract.report_only = snapshot.records().iter().any(super::partial_report::is_record);
        if contract.operation() == Some(NextOperation::FinalClose)
            || matches!(snapshot.state().view(), ody_domain::canonical_cycle::CycleStateView::FinalClose)
        {
            contract.observed_timing = Some(snapshot.observed_timing());
        }
        contract.delegation_recovery = super::delegation_recovery_service::project_recovery_status(
            snapshot.records(), snapshot.state())
            .map_err(|error| NextOperationServiceError::Unavailable(error.to_string()))?;
        contract.runtime_recovery_context = super::runtime_recovery_service::context(snapshot.records(), snapshot.state());
        if matches!(contract.current_stage(), Some(ody_domain::canonical_cycle::CanonicalStage::Verification
            | ody_domain::canonical_cycle::CanonicalStage::Correction)) {
            contract.verification_view = super::selective_verification::current_view(snapshot.records())
                .map_err(NextOperationServiceError::Unavailable)?;
            if contract.current_stage() == Some(ody_domain::canonical_cycle::CanonicalStage::Verification)
                && contract.operation() == Some(NextOperation::ReserveDelegatedDispatch)
            {
                let revision = super::selective_verification::managed::revision::latest_request_binding(snapshot.records())
                    .map_err(NextOperationServiceError::Unavailable)?;
                contract.describe_verification_request(revision);
            }
        }
        Ok(contract)
    }
}

/// Stable shell for failures produced by the later projection service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextOperationServiceError {
    /// No trustworthy contract can be projected from the supplied durable state.
    Unavailable(String),
}

impl NextOperationServiceError {
    /// Returns the provider-neutral failure detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        match self {
            Self::Unavailable(detail) => detail,
        }
    }
}

impl fmt::Display for NextOperationServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "next operation unavailable: {}", self.detail())
    }
}

impl std::error::Error for NextOperationServiceError {}
