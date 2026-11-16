use ody_domain::canonical_cycle::CanonicalStage;

use super::super::{DecisionAlternative, NextOperation, RequiredInput, RequiredInputOrigin};

pub(in crate::services::next_operation_service) fn for_operation(
    operation: Option<NextOperation>,
    current_stage: Option<CanonicalStage>,
    alternatives: &[DecisionAlternative],
) -> Vec<RequiredInput> {
    let Some(operation) = operation else { return Vec::new() };
    match operation {
        NextOperation::TerminatePlanChange => vec![record_id(), stdin("plan_change_review_json", "JSON from cycle early-terminate: exact head/root/correction/plan/revision, reason and concrete changed_plan; preserve original user raw, no approval or automatic Start")],
        NextOperation::ReviewPartialReport => vec![record_id(), stdin("partial_report_review_json", "JSON from cycle partial-report: exact head_record_id/root_record_id, classification, reason, actual evidence, reviewed_return and omitted_roles; never replace normal waits or invent approval/Stage8")],
        NextOperation::ReviewStageTransition => vec![
            record_id(),
            stdin("transition_review_json",
                "JSON from cycle transition preparation: target, change_kind, reason, real basis, current_assignment_review, retained_artifacts, affected_dependencies, remaining_work and late findings; references and inherited restrictions are derived from this exact snapshot"),
        ],
        NextOperation::RuntimeRecovery => vec![
            record_id(),
            stdin(
                "recovery_review_json",
                "JSON with head_id, head_order, head_hash, stage, attempt_sequence, authority_id, original injection_id (or null), method (Continue, RecoverReturn, RetryStage), rationale, source_evidence, execution_evidence, execution (NotStarted, Ended, Unresolved), effects, remaining_work and evidence_ids; RetryStage requires an unconsumed reservation or stored actual execution completion with unavailable return, or the exact completed followup proof rejected only because PASS would replace an actual FAIL in the same attempt; an acceptable unincorporated return uses RecoverReturn, not RetryStage; Continue with one selected interruption_record_id and execution Unresolved reserves a same-worker followup in the original parent session; remaining_work is the exact continuation instruction and must account for already observed effects and unknown tool outcomes; elapsed time, missing PID and silence are not evidence of completion",
            ),
        ],
        NextOperation::ResumeClarification => vec![
            record_id(),
            constrained(
                "candidate_sha256",
                RequiredInputOrigin::Known,
                true,
                "sha256",
                &[
                    "copy the exact candidate digest from the current UserPrompt hook; select only an actual answer to the pending clarification",
                ],
            ),
        ],
        NextOperation::AppendOrchestraPlan => vec![
            record_id(),
            required("plan_revision", RequiredInputOrigin::CallerGenerated, "utf8"),
            constrained(
                "plan_sha256",
                RequiredInputOrigin::CallerGenerated,
                true,
                "sha256",
                &["must be computed from the authoritative plan bytes before transport"],
            ),
            constrained(
                "plan_byte_length",
                RequiredInputOrigin::CallerGenerated,
                true,
                "unsigned_integer",
                &["must be computed from the authoritative plan bytes before transport"],
            ),
            stdin("plan_text", "exact UTF-8 orchestra plan text from non-terminal stdin"),
        ],
        NextOperation::SubmitJudgment => vec![
            record_id(),
            choice(
                "judgment_kind",
                alternatives
                    .iter()
                    .map(|alternative| format!("{:?}", alternative.judgment()))
                    .collect(),
            ),
            required("rationale", RequiredInputOrigin::CallerGenerated, "utf8"),
            stdin("exact_source_bytes", "exact non-empty source bytes being judged"),
        ],
        NextOperation::ReserveDelegatedFollowup => vec![
            record_id(),
            stdin(
                "review_json",
                "exact JSON with nonblank summary, rationale and instruction; same assignment and role; next return must be a full result snapshot",
            ),
        ],
        NextOperation::ReviewDelegatedDispatch => vec![
            record_id(),
            stdin(
                "review_json",
                "JSON with decision (Approve or Revise), nonblank summary and rationale; read the exact prepared instruction and review purpose, information, scope, completion criteria and prerequisites",
            ),
        ],
        NextOperation::RecordDelegationOmission => vec![stdin(
            "omission_report_json",
            "JSON with nonblank missing_information, discovery_basis, impact and required_correction; describe the actual omission and keep waiting for the final return",
        )],
        NextOperation::LaunchReservedFollowup => Vec::new(),
        NextOperation::SubmitPlanDecision => vec![
            choice("decision", strings(&["Approve", "Correct"])),
            record_id(),
            required("plan_revision", RequiredInputOrigin::CallerGenerated, "utf8"),
            required("approved_scope", RequiredInputOrigin::CallerGenerated, "utf8"),
        ],
        NextOperation::ReserveDelegatedDispatch => {
            let mut inputs = vec![
                record_id(),
                constrained(
                    "dispatch_id",
                    RequiredInputOrigin::Known,
                    true,
                    "utf8",
                    &["must be unique in this cycle, including each Revise resubmission; only exact replay keeps the original record and dispatch IDs"],
                ),
                required(
                    "purpose",
                    RequiredInputOrigin::CallerGenerated,
                    "exact nonblank UTF-8 purpose written by the delegating AI",
                ),
                constrained(
                    "logical_agent_id",
                    RequiredInputOrigin::CallerGenerated,
                    true,
                    "lowercase_agent_name",
                    &[
                        "only lowercase ASCII letters, digits, and underscores",
                        "must identify the delegated logical agent",
                        "must not reuse a logical agent ID from another attempt in this cycle",
                    ],
                ),
            ];
            inputs.push(repository_root(true));
            if current_stage != Some(CanonicalStage::ReportClose) {
                let mut constraints = vec!["exact non-blank UTF-8 delegated work input"];
                if current_stage == Some(CanonicalStage::Verification) {
                    constraints.push(crate::services::selective_verification::INPUT_GUIDANCE);
                    constraints.push(crate::services::control_boundary_service::VERIFICATION_EVIDENCE_PATH_CONTRACT);
                    constraints.push(crate::services::control_boundary_service::VERIFICATION_RUNTIME_PATH_CONTRACT);
                }
                inputs.push(constrained("stage_work_input", RequiredInputOrigin::StdinPayload,
                    true, "bytes", &constraints));
            }
            inputs
        }
        NextOperation::RecordReportClose | NextOperation::JudgeStage9Close => {
            vec![record_id(), repository_root(true)]
        }
        NextOperation::RecordReportPresentation => vec![record_id(), repository_root(true)],
        NextOperation::FinalClose => vec![
            record_id(),
            required("rationale", RequiredInputOrigin::CallerGenerated, "utf8"),
            constrained(
                "residual_risk",
                RequiredInputOrigin::Optional,
                false,
                "utf8",
                &["omit when no residual risk remains"],
            ),
            repository_root(true),
            stdin("summary_body", "exact non-blank UTF-8 summary body"),
        ],
        NextOperation::RefreshStatus => vec![repository_root(false)],
        NextOperation::LaunchReservedDelegation | NextOperation::DelegationRecovery => Vec::new(),
    }
}

fn record_id() -> RequiredInput {
    constrained(
        "record_id",
        RequiredInputOrigin::CallerGenerated,
        true,
        "utf8",
        &["must be non-blank", "must be unique in the cycle or select the exact replay record"],
    )
}

fn repository_root(required: bool) -> RequiredInput {
    constrained(
        "repository_root",
        RequiredInputOrigin::Known,
        required,
        "absolute_path",
        &["must resolve to the exact verified Bootstrap Git root"],
    )
}

fn stdin(name: &str, constraint: &str) -> RequiredInput {
    constrained(name, RequiredInputOrigin::StdinPayload, true, "bytes", &[constraint])
}

fn choice(name: &str, values: Vec<String>) -> RequiredInput {
    RequiredInput::new(
        name,
        RequiredInputOrigin::SemanticChoice,
        true,
        "enum",
        true,
        values,
        vec!["must select exactly one allowed semantic value".to_owned()],
    )
}

fn required(name: &str, origin: RequiredInputOrigin, format: &str) -> RequiredInput {
    constrained(name, origin, true, format, &["must be non-blank"])
}

fn constrained(
    name: &str,
    origin: RequiredInputOrigin,
    required: bool,
    format: &str,
    constraints: &[&str],
) -> RequiredInput {
    RequiredInput::new(name, origin, required, format, true, Vec::new(), strings(constraints))
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}
