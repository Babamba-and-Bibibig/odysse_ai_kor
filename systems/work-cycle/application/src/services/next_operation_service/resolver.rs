mod alternatives;
mod close;
mod inputs;

pub(super) use inputs::for_operation as inputs_for_operation;

use ody_domain::canonical_cycle::{CanonicalStage, CycleState, CycleStateView, WaitReason};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceKind, CycleStateFingerprint, Sha256Digest,
};

use crate::ports::canonical_evidence_store::StoredCanonicalSource;
use crate::services::canonical_evidence_service::CanonicalCycleSnapshot;
use crate::services::delegated_lifecycle_service::{
    DelegatedLifecycleService, DurableDelegatedLifecycleView, validate_future_report_evidence_return,
};

use super::{
    DecisionAlternative, DelegationLaunchContract, ExpectedEffect, NextOperation,
    NextOperationContract, NextOperationDisposition, NextOperationServiceError, OfficialBoundary,
};

struct Projection<'a> {
    cycle_id: &'a str,
    records: &'a [StoredCanonicalSource],
    state: CycleState,
    head_order: u64,
    head_hash: Sha256Digest,
}

impl<'a> Projection<'a> {
    fn from_snapshot(cycle_id: &'a str, snapshot: &'a CanonicalCycleSnapshot) -> Self {
        let (head_order, head_hash) = snapshot.records().last().map_or_else(
            || (0, Sha256Digest::of_payload(&[])),
            |record| (record.order().get(), record.source().envelope_hash()),
        );
        Self {
            cycle_id,
            records: snapshot.records(),
            state: snapshot.state(),
            head_order,
            head_hash,
        }
    }


    fn contract(
        &self,
        disposition: NextOperationDisposition,
        operation: Option<NextOperation>,
        alternatives: Vec<DecisionAlternative>,
        boundary: Option<OfficialBoundary>,
        effect: ExpectedEffect,
        launch: Option<DelegationLaunchContract>,
        unavailable_reason: Option<&str>,
    ) -> NextOperationContract {
        let attempt = self.state.attempt();
        let current_stage = attempt.map(|value| value.stage());
        let inputs = inputs::for_operation(operation, current_stage, &alternatives)
            .into_iter()
            .map(|input| {
                if input.name() == "dispatch_id" {
                    let identity = format!("{}\0{}\0{}", self.cycle_id, self.head_order, self.head_hash);
                    input.with_known_value(format!("dispatch-{}", Sha256Digest::of_payload(identity.as_bytes())))
                } else { input }
            })
            .collect();
        NextOperationContract::new(
            self.cycle_id,
            self.head_order,
            self.head_hash,
            self.state.view(),
            current_stage,
            attempt.map(|value| value.sequence()),
            disposition,
            operation,
            inputs,
            alternatives,
            boundary,
            effect,
            launch,
            unavailable_reason.map(str::to_owned),
        )
    }
}

pub(super) fn resolve(
    cycle_id: &str,
    snapshot: &CanonicalCycleSnapshot,
) -> Result<NextOperationContract, NextOperationServiceError> {
    let projection = Projection::from_snapshot(cycle_id, snapshot);
    let state = projection.state;
    let contract = match state.view() {
        CycleStateView::Active(attempt) => match attempt.stage() {
            CanonicalStage::UserRequest => decision(&projection, NextOperation::SubmitJudgment),
            CanonicalStage::OrchestraPlan => {
                let current_state = CycleStateFingerprint::of(projection.state);
                let current_plan = projection
                    .records
                    .iter()
                    .rev()
                    .take_while(|record| record.after_state() == current_state)
                    .find(|record| {
                        record.before_state() == current_state
                            && record.source().stage() == CanonicalStage::OrchestraPlan
                            && record.source().role() == CanonicalRole::Orchestra
                            && record.source().kind() == CanonicalSourceKind::OrchestraPlan
                            && record.action().is_none()
                    });
                if let Some(plan) = current_plan {
                    decision(&projection, NextOperation::SubmitJudgment)
                        .with_judgment_source(plan.source().record_id())
                } else {
                    projection.contract(
                        NextOperationDisposition::Ready,
                        Some(NextOperation::AppendOrchestraPlan),
                        Vec::new(),
                        None,
                        ExpectedEffect::StateUnchanged,
                        None,
                        None,
                    )
                }
            }
            CanonicalStage::UserApproval => {
                let correction = crate::services::control_boundary_service::resolve_settled_control_suffix(projection.records)
                    .is_ok_and(|boundary| {
                        let source = boundary.semantic_subject();
                        source.source().kind() == CanonicalSourceKind::UserBoundary
                            && matches!(source.action(), Some(ody_domain::canonical_evidence::PersistedCycleAction::WaitResume(a))
                                if a.reason() == WaitReason::UserApproval)
                    });
                if correction {
                    projection.contract(NextOperationDisposition::DecisionRequired,
                        Some(NextOperation::TerminatePlanChange), Vec::new(), None,
                        ExpectedEffect::JudgmentDependent, None, None)
                } else {
                    decision(&projection, NextOperation::SubmitJudgment)
                }
            },
            CanonicalStage::ImplementationPlanning
            | CanonicalStage::Implementation
            | CanonicalStage::Review
            | CanonicalStage::Correction
            | CanonicalStage::Verification
            | CanonicalStage::ReportClose => return delegated(&projection),
            CanonicalStage::FinalReport => return close::resolve(&projection),
        },
        CycleStateView::Waiting { reason: WaitReason::UserClarification, resume_at, .. } => {
            projection.contract(
                NextOperationDisposition::WaitingForUser,
                Some(NextOperation::ResumeClarification),
                Vec::new(),
                Some(OfficialBoundary::UserPrompt),
                ExpectedEffect::ResumeAt(resume_at),
                None,
                None,
            )
        }
        CycleStateView::Waiting { reason, resume_at, .. } => projection.contract(
            NextOperationDisposition::WaitingForUser,
            (reason == WaitReason::UserApproval && resume_at == CanonicalStage::UserApproval
                && crate::services::control_boundary_service::resolve_settled_control_suffix(projection.records)
                    .is_ok_and(|boundary| {
                        let pending = boundary.semantic_subject();
                        pending.action().is_none()
                            && pending.source().stage() == CanonicalStage::UserApproval
                            && pending.source().role() == CanonicalRole::User
                            && pending.source().kind() == CanonicalSourceKind::UserBoundary
                            && pending.source().related_source_record_ids().len() == 2
                    }))
                .then_some(NextOperation::SubmitPlanDecision),
            Vec::new(),
            Some(OfficialBoundary::UserPrompt),
            ExpectedEffect::AwaitExternalBoundary(OfficialBoundary::UserPrompt),
            None,
            None,
        ),
        CycleStateView::Blocked(_) => projection.contract(
            NextOperationDisposition::Blocked,
            None,
            Vec::new(),
            None,
            ExpectedEffect::NoMutation,
            None,
            Some("Report the observed blocker and preserve existing results. Use an available reviewed report/recovery operation only for its stated purpose. Refresh status only for a missing fact or an actual input, result or authority change. Repeated status is not progress. If Ody cannot proceed, the current root can read cycle failure-review --repo-root <BootstrapRoot>. A confirmed failure submission ends execution immediately."),
        ),
        CycleStateView::InterruptedHandoffComplete | CycleStateView::FinalClose | CycleStateView::EarlyTerminated(_) => projection
            .contract(
                NextOperationDisposition::Terminal,
                None,
                Vec::new(),
                None,
                ExpectedEffect::NoMutation,
                None,
                None,
            ),
        CycleStateView::ReportCloseOperations(_) => return close::resolve(&projection),
        CycleStateView::InterruptHandoffPending(_) => {
            unsupported(&projection, "interruption handoff is not a non-close operation")
        }
        _ => unsupported(&projection, "unknown state requires a later projection"),
    };
    Ok(contract)
}

fn delegated(
    projection: &Projection<'_>,
) -> Result<NextOperationContract, NextOperationServiceError> {
    let view = DelegatedLifecycleService::project_snapshot(projection.records, projection.state)
        .map_err(|error| NextOperationServiceError::Unavailable(error.to_string()))?;
    if crate::services::delegated_lifecycle_service::followup::current_completed_return(
        projection.records,
        projection.state,
    )
    .map_err(|error| NextOperationServiceError::Unavailable(error.to_string()))?
    .is_some()
        || crate::services::runtime_recovery_service::current_execution_end(
            projection.records, projection.state,
        ).map_err(|error| NextOperationServiceError::Unavailable(error.to_string()))?.is_some()
    {
        return Ok(projection.contract(
            NextOperationDisposition::DecisionRequired,
            Some(NextOperation::RuntimeRecovery),
            Vec::new(),
            None,
            ExpectedEffect::StateUnchanged,
            None,
            None,
        ));
    }
    let has_assignment = view.injection().is_some();
    Ok(project_delegated_view(projection, view).with_omission_report(has_assignment))
}

fn project_delegated_view(
    projection: &Projection<'_>,
    view: DurableDelegatedLifecycleView,
) -> NextOperationContract {
    match view {
        DurableDelegatedLifecycleView::AwaitingInjection(_) => projection.contract(
            NextOperationDisposition::Ready,
            Some(NextOperation::ReserveDelegatedDispatch),
            Vec::new(),
            None,
            ExpectedEffect::StateUnchanged,
            None,
            None,
        ),
        DurableDelegatedLifecycleView::DispatchReserved(reservation) => {
            use crate::services::delegated_lifecycle_service::initial_review;
            let material = DelegationLaunchContract::from_reservation(&reservation);
            if initial_review::dispatch_authority(
                projection.records,
                reservation.injection_record_id(),
            )
            .ok()
            .flatten()
            .is_some()
            {
                projection.contract(
                    NextOperationDisposition::Ready,
                    Some(NextOperation::LaunchReservedDelegation),
                    Vec::new(),
                    Some(OfficialBoundary::DelegatedPre),
                    ExpectedEffect::AwaitExternalBoundary(OfficialBoundary::DelegatedPre),
                    Some(material),
                    None,
                )
            } else {
                let operation = if initial_review::revision_review(
                    projection.records,
                    reservation.injection_record_id(),
                )
                .ok()
                .flatten()
                .is_some()
                {
                    NextOperation::ReserveDelegatedDispatch
                } else {
                    NextOperation::ReviewDelegatedDispatch
                };
                projection
                    .contract(
                        NextOperationDisposition::DecisionRequired,
                        Some(operation),
                        Vec::new(),
                        None,
                        ExpectedEffect::StateUnchanged,
                        None,
                        None,
                    )
                    .with_preparation(material)
            }
        }
        DurableDelegatedLifecycleView::DispatchPreObserved(_)
        | DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(_)
        | DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_) => {
            awaiting(projection, OfficialBoundary::DelegatedPost)
        }
        DurableDelegatedLifecycleView::DispatchPostObserved(_) => {
            awaiting(projection, OfficialBoundary::DelegatedRuntimeStart)
        }
        DurableDelegatedLifecycleView::RuntimeBound(_) => interrupted_recovery(projection)
            .unwrap_or_else(|| awaiting(projection, OfficialBoundary::DelegatedReturn)),
        DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) => {
            let stage = result.bound().reservation().injection().attempt().stage();
            let acceptance_error = match stage {
                CanonicalStage::Implementation
                | CanonicalStage::Review
                | CanonicalStage::Correction => {
                    validate_future_report_evidence_return(&result, projection.records)
                        .err()
                        .map(|error| error.to_string())
                }
                CanonicalStage::Verification => {
                    crate::services::selective_verification::validate_return_with_records(
                        result.bound().reservation().injection(), result.exact_payload(), projection.records).err()
                }
                CanonicalStage::ReportClose => {
                    result.stage9_presentation_return().err().map(|error| error.to_string())
                }
                _ => None,
            }
            .map(|error| format!("Stage {} acceptance unavailable: {error}", stage.number()));
            projection.contract(
                NextOperationDisposition::DecisionRequired,
                Some(NextOperation::SubmitJudgment),
                alternatives::for_state_with_records(projection.state, Some(&result), projection.records),
                None,
                ExpectedEffect::JudgmentDependent,
                None,
                None,
            )
            .with_judgment_source(result.return_record_id())
            .with_followup_review(result.return_record_id())
            .with_return_validation_error(acceptance_error)
        }
        DurableDelegatedLifecycleView::FollowupPending(pending) => {
            if pending.post_failed() {
                projection.contract(
                    NextOperationDisposition::Blocked, None, Vec::new(), None,
                    ExpectedEffect::StateUnchanged, None,
                    Some("followup transmission failed; review the recorded error and use explicit operational recovery"),
                )
            } else if pending.pre().is_none()
                && !pending.owner_is_current(projection.records)
                && pending.interruption_id().is_some()
            {
                projection.contract(
                    NextOperationDisposition::DecisionRequired,
                    Some(NextOperation::RuntimeRecovery),
                    Vec::new(),
                    None,
                    ExpectedEffect::StateUnchanged,
                    None,
                    None,
                )
            } else if pending.pre().is_none() && !pending.owner_is_current(projection.records) {
                projection
                    .contract(
                        NextOperationDisposition::Ready,
                        Some(NextOperation::ReserveDelegatedFollowup),
                        Vec::new(),
                        None,
                        ExpectedEffect::StateUnchanged,
                        None,
                        None,
                    )
                    .with_followup_review(pending.predecessor_record_id())
            } else if pending.pre().is_none() {
                projection
                    .contract(
                        NextOperationDisposition::Ready,
                        Some(NextOperation::LaunchReservedFollowup),
                        Vec::new(),
                        Some(OfficialBoundary::DelegatedPre),
                        ExpectedEffect::AwaitExternalBoundary(OfficialBoundary::DelegatedReturn),
                        None,
                        None,
                    )
                    .with_followup_launch(pending.bound().runtime_agent_id(), pending.instruction())
            } else {
                interrupted_recovery(projection).unwrap_or_else(|| {
                    awaiting(
                        projection,
                        if pending.received_post() {
                            OfficialBoundary::DelegatedReturn
                        } else {
                            OfficialBoundary::DelegatedPost
                        },
                    )
                })
            }
        }
    }
}

fn interrupted_recovery(projection: &Projection<'_>) -> Option<NextOperationContract> {
    crate::services::runtime_recovery_service::interruption::current(
        projection.records,
        projection.state,
    )?;
    Some(projection.contract(
        NextOperationDisposition::DecisionRequired,
        Some(NextOperation::RuntimeRecovery),
        Vec::new(),
        None,
        ExpectedEffect::StateUnchanged,
        None,
        None,
    ))
}

fn decision(projection: &Projection<'_>, operation: NextOperation) -> NextOperationContract {
    projection.contract(
        NextOperationDisposition::DecisionRequired,
        Some(operation),
        alternatives::for_state(projection.state, None),
        None,
        ExpectedEffect::JudgmentDependent,
        None,
        None,
    )
}

fn awaiting(projection: &Projection<'_>, boundary: OfficialBoundary) -> NextOperationContract {
    projection.contract(
        NextOperationDisposition::AwaitExternalBoundary,
        None,
        Vec::new(),
        Some(boundary),
        ExpectedEffect::AwaitExternalBoundary(boundary),
        None,
        None,
    )
}

fn unsupported(projection: &Projection<'_>, reason: &'static str) -> NextOperationContract {
    projection.contract(
        NextOperationDisposition::UnsupportedRecovery,
        None,
        Vec::new(),
        None,
        ExpectedEffect::NoMutation,
        None,
        Some(reason),
    )
}
