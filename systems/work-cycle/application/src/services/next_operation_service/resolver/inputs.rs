use ody_domain::canonical_cycle::CanonicalStage;

use super::super::{DecisionAlternative, NextOperation, RequiredInput, RequiredInputOrigin};

pub(in crate::services::next_operation_service) fn for_operation(
    operation: Option<NextOperation>,
    current_stage: Option<CanonicalStage>,
    alternatives: &[DecisionAlternative],
) -> Vec<RequiredInput> {
    let Some(operation) = operation else { return Vec::new() };
    match operation {
        NextOperation::RuntimeRecovery => vec![
            record_id(),
            stdin(
                "recovery_review_json",
                "head_id, head_order, head_hash, stage, attempt_sequence, authority_id, 원래 injection_id(또는 null), method(Continue, RecoverReturn, RetryStage), rationale, source_evidence, execution_evidence, execution(NotStarted, Ended, Unresolved), effects, remaining_work, evidence_ids를 포함한 JSON입니다. RetryStage에는 미사용 예약, 반환을 사용할 수 없는 실제 실행 완료 저장 기록, 또는 같은 시도의 실제 FAIL을 PASS로 대체한다는 이유만으로 거부된 정확한 완료 후속 증명이 필요합니다. 채택 가능하지만 아직 편입되지 않은 반환에는 RetryStage 대신 RecoverReturn을 사용하세요. 하나의 interruption_record_id를 선택하고 execution이 Unresolved인 Continue는 원래 상위 세션에서 같은 담당의 후속 작업을 예약합니다. remaining_work는 정확한 계속 진행 지시이며 이미 관측된 효과와 미확정 도구 결과를 반영해야 합니다. 경과 시간·PID 부재·침묵은 완료 근거가 아닙니다",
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
                    "현재 UserPrompt 훅에서 정확한 답변 후보 해시를 복사하세요. 대기 중인 추가 확인에 대한 실제 답변만 선택하세요",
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
                &["전송 전에 권위 있는 계획 바이트에서 계산해야 합니다"],
            ),
            constrained(
                "plan_byte_length",
                RequiredInputOrigin::CallerGenerated,
                true,
                "unsigned_integer",
                &["전송 전에 권위 있는 계획 바이트에서 계산해야 합니다"],
            ),
            stdin("plan_text", "터미널이 아닌 표준 입력의 정확한 UTF-8 오케스트라 계획 텍스트"),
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
            stdin("exact_source_bytes", "판단 대상의 정확하고 비어 있지 않은 원문 바이트"),
        ],
        NextOperation::ReserveDelegatedFollowup => vec![
            record_id(),
            stdin(
                "review_json",
                "비어 있지 않은 summary, rationale, instruction을 포함한 정확한 JSON입니다. 같은 배정과 역할을 유지하며 다음 반환은 전체 결과 상태여야 합니다",
            ),
        ],
        NextOperation::ReviewDelegatedDispatch => vec![
            record_id(),
            stdin(
                "review_json",
                "decision(Approve 또는 Revise)과 비어 있지 않은 summary, rationale을 포함한 JSON입니다. 준비된 정확한 지시를 읽고 목적·정보·범위·완료 조건·선행 조건을 검토하세요",
            ),
        ],
        NextOperation::RecordDelegationOmission => vec![stdin(
            "omission_report_json",
            "비어 있지 않은 missing_information, discovery_basis, impact, required_correction을 포함한 JSON입니다. 실제 누락을 설명하고 최종 반환을 계속 기다리세요",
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
                    &["각 Revise 재제출을 포함해 이 싸이클에서 고유해야 합니다. 정확한 재생만 원래 기록 및 전달 식별자를 유지합니다"],
                ),
                required(
                    "purpose",
                    RequiredInputOrigin::CallerGenerated,
                    "위임 AI가 작성한 정확하고 비어 있지 않은 UTF-8 목적",
                ),
                constrained(
                    "logical_agent_id",
                    RequiredInputOrigin::CallerGenerated,
                    true,
                    "lowercase_agent_name",
                    &[
                        "소문자 ASCII·숫자·밑줄만 허용합니다",
                        "위임된 논리 에이전트를 식별해야 합니다",
                        "이 싸이클의 다른 시도에서 쓴 논리 에이전트 식별자를 재사용할 수 없습니다",
                    ],
                ),
            ];
            inputs.push(repository_root(true));
            if current_stage != Some(CanonicalStage::ReportClose) {
                let mut constraints = vec!["정확하고 비어 있지 않은 UTF-8 위임 작업 입력"];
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
                &["남은 위험이 없으면 생략하세요"],
            ),
            repository_root(true),
            stdin("summary_body", "정확하고 비어 있지 않은 UTF-8 요약 본문"),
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
        &["비어 있을 수 없습니다", "싸이클 내에서 고유하거나 정확한 재생 기록을 선택해야 합니다"],
    )
}

fn repository_root(required: bool) -> RequiredInput {
    constrained(
        "repository_root",
        RequiredInputOrigin::Known,
        required,
        "absolute_path",
        &["정확히 검증된 Bootstrap Git 루트로 해석되어야 합니다"],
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
        vec!["허용된 의미 값 중 정확히 하나를 선택해야 합니다".to_owned()],
    )
}

fn required(name: &str, origin: RequiredInputOrigin, format: &str) -> RequiredInput {
    constrained(name, origin, true, format, &["비어 있을 수 없습니다"])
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
