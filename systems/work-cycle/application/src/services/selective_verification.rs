//! Opt-in, per-check verification evidence. The canonical injection and raw return remain
//! the only storage. Preparation is a pure projection, not an execution or permission cache.

use super::delegated_lifecycle_service::followup;
use crate::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_domain::canonical_cycle::CanonicalStage;
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, DelegatedAttempt, DelegatedDispatchPhase, Stage8CheckMatrix,
    Stage8CheckState,
};
use ody_domain::canonical_evidence::{CanonicalRole, CanonicalSourceKind, PersistedCycleAction};
use ody_domain::canonical_recovery::runtime::{CompletedReturnSource, RuntimeRecoveryEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Program-captured inputs and execution receipts for the explicitly selected v2 contract.
pub mod managed;
pub mod result;
pub(crate) mod validation_context;
use validation_context::ValidationContext;
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, String>;

/// Explicit selection; ordinary UTF-8 and historical JSON do not opt in.
pub const REQUEST_SCHEMA: &str = "ody.stage8-work-request.v1";
const PLAN_SCHEMA: &str = "ody.stage8-work-plan.v1";
const RESULT_SCHEMA: &str = "ody.stage8-execution.v1";

/// Current root input guidance, shared by dispatch and next-operation.
pub const INPUT_GUIDANCE: &str = "프로그램이 입력을 캡처하고 검사별 실행을 강제하려면 현재 과제와 전체 필수 검사 목록에서 새로운 ody.stage8-work-request.v2 정의와 선택을 구성하세요; ody_doc/verification-reuse.md를 참조하세요. 해시를 제공하거나 저장된 계획을 복사하지 마세요. PASS 후보·정의 고정 근거·dispatch_preflight에는 verification prepare를 사용하세요; 실행권이나 호스트 권한을 부여하지 않으며 dispatch가 입력을 다시 캡처합니다. 위임 전에 current_task에 준비 산출물·담당 역할/단계·실제 완료 근거·알려진 호스트 요구사항을 명시하세요. 준비가 없으면 정확한 원인과 함께 UNRUN을 반환합니다; root는 FAIL을 만들지 않고 verification-correction-required로 Stage 7을 선택할 수 있습니다. 실제 정의 변경은 verification-plan-revision-required로 Stage 2에 돌아가고 Stage 3에서 새 승인을 받습니다. Definition version 2는 정식 시도 ID/runtime 디렉터리의 불변 정형 argument_bindings를 지원하며 임의 명령 편집은 지원하지 않습니다. 의존성·호출자·외부 상태를 검토하세요; environment_sensitive는 재사용 조건이며 호스트 권한이 아닙니다. 필요한 호스트 권한을 받아 주입된 verification run argv만 실행하세요. 관리형 v2에서 verification status는 기존 run_id를 조회하고 --input-json 없는 review-inputs는 입력 검토·assignment_sealed·assignment_returned 상태를 조회합니다. result_argv는 영수증에 근거한 사실로 시도를 확정·봉인하고 이후 검사를 닫습니다; awaiting-input-review 응답으로 봉인이 미뤄졌거나 통지/대기가 막혔어도 진행 상황이나 반환 준비 여부의 조회로 사용하지 마세요. 미완료 작업을 확정할 때 실제 FAIL/UNRUN과 그 사유를 보존하세요; 봉인에 전부 PASS가 필요한 것은 아닙니다. 봉인 뒤에는 더 새 입력의 검토가 남아 있어도 원래 result_argv로 불변 최종 반환을 회수·제출하세요; 통지를 기다리거나 검사를 재개하지 마세요. root는 그 반환을 판단하기 전에 새 입력을 검토해야 합니다. 기존 v1/자유형의 --input-json을 사용하는 result는 읽기 전용 조립이며 v2 봉인이 아닙니다. 미확정 또는 완료된 실행은 조회하고 같은 예약을 재시작하지 마세요. 할당 중이나 판단 전에 새 사용자 입력이 오면 현재 root가 정확한 주입의 verification review-inputs를 읽고 --input-json {through, decision: continue-unchanged or change-required, reason}으로 명시적인 영향을 기록합니다. 키워드에서 의미를 추정하거나 동결된 지시를 바꾸지 마세요. 입력 검토 대기는 최종 반환·실패·새 시도가 아닙니다. 생성된 notify_current_worker의 대상과 사실 통지를 기존 followup_task로 전달하고 send_message는 사용하지 마세요. 훅은 현재 root·저장된 검토·원래 미봉인/미반환 담당을 확인합니다; 암호화된 메시지 본문은 깨움 신호일 뿐 지시나 실행권이 아닙니다. 원래 미봉인/미반환 Stage 8 담당의 미검토 입력이 있을 때만 폴링 없는 대기가 허용됩니다. 대기 전에 검토가 끝났으면 대기를 생략하고 즉시 review-inputs를 읽으세요; 이는 FAIL·봉인·최종 반환이 아닙니다. 원래 할당을 다시 확인하고 무영향 검토 뒤 assignment_sealed=false와 assignment_returned=false일 때만 미예약 검사를 계속하세요. 과제가 바뀌면 원래 결과를 보존하고 옛 과제가 이미 통과했어도 Stage 2 개정과 Stage 3 새 승인을 거칩니다. 실제 반환 뒤의 검토는 판단에만 쓰이며 담당을 재시작하지 않습니다. 저장 append는 정형 StaleHead와 ConfirmedNoCommit 및 최신 전체 검증 뒤에만 재검토하세요; 효과 불명과 시작된 예약은 조회만 합니다. 기존 v1/자유형은 v2를 선택하지 않은 싸이클에서만 계속 지원합니다; 선택한 싸이클은 이전 버전으로 낮출 수 없습니다.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceRef {
    record_id: String,
    order: u64,
    payload_sha256: String,
    envelope_sha256: String,
}

impl SourceRef {
    fn of(record: &StoredCanonicalSource) -> Self {
        Self {
            record_id: record.source().record_id().into(),
            order: record.order().get(),
            payload_sha256: record.source().payload_hash().to_string(),
            envelope_sha256: record.source().envelope_hash().to_string(),
        }
    }
}

/// A captured input identity. Managed requests cannot submit these values directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    /// Identifies the product/binary/check branch/helper/fixture/config and exact scope.
    pub key: String,
    /// Digest computed by the input producer; v2 dispatch always recaptures it.
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Action {
    Execute,
    Adopt { source: SourceRef },
    Undetermined,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    id: String,
    acceptance: String,
    inputs: Vec<Input>,
    environment_sensitive: bool,
    action: Action,
    reason: String,
    // All relevant canonical changes between the original execution and this dispatch cutoff.
    reviewed_changes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    cycle_id: String,
    attempt: u64,
    session: String,
    turn: String,
    cutoff: SourceRef,
    approval: SourceRef,
    plan: SourceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimePaths {
    #[serde(rename = "TMPDIR", default, skip_serializing_if = "Option::is_none")]
    temporary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime_root: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    input_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    output_roots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Work {
    schema: String,
    current_task: String,
    change_summary: String,
    // Whole attempt inputs stay frozen even when only one check-specific input changed.
    frozen_inputs: Vec<Input>,
    checks: Vec<Check>,
    execution_order: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    verification_evidence_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime_paths: Option<RuntimePaths>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binding: Option<Binding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed: Option<managed::ManagedPlan>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Execution {
    schema: String,
    frozen_before: Vec<Input>,
    frozen_after: Vec<Input>,
    executed: Vec<String>,
}

fn decode(text: &str) -> Result<Option<Work>> {
    let Ok(value) = serde_json::from_str::<Value>(text) else { return Ok(None) };
    if !matches!(value.get("schema").and_then(Value::as_str), Some(REQUEST_SCHEMA | PLAN_SCHEMA | managed::REQUEST_SCHEMA | managed::PLAN_SCHEMA)) {
        return Ok(None);
    }
    // Decode from the original bytes so duplicate keys are errors, not last-value-wins.
    serde_json::from_str(text)
        .map(Some)
        .map_err(|error| format!("선택 검증 입력: {error}"))
}

/// Selects the explicit version without interpreting arbitrary caller JSON as a new contract.
pub fn is_declared(text: &str) -> bool {
    serde_json::from_str::<Value>(text).ok().is_some_and(|v| {
        matches!(v.get("schema").and_then(Value::as_str), Some(REQUEST_SCHEMA | PLAN_SCHEMA | managed::REQUEST_SCHEMA | managed::PLAN_SCHEMA))
    })
}

fn require(condition: bool, detail: &str) -> Result<()> {
    if condition { Ok(()) } else { Err(detail.into()) }
}

fn nonblank(text: &str) -> bool {
    !text.trim().is_empty() && !text.contains('\0')
}

fn inputs_valid(inputs: &[Input]) -> bool {
    !inputs.is_empty()
        && inputs.iter().all(|input| {
            nonblank(&input.key)
                && input.sha256.len() == 64
                && input.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        })
        && inputs.iter().map(|input| &input.key).collect::<BTreeSet<_>>().len() == inputs.len()
}

fn same_inputs(a: &[Input], b: &[Input]) -> bool {
    let map = |items: &[Input]| {
        items.iter().map(|item| (item.key.clone(), item.sha256.clone())).collect::<BTreeMap<_, _>>()
    };
    inputs_valid(a) && inputs_valid(b) && map(a) == map(b)
}

fn shape(work: &Work) -> Result<()> {
    managed::validate_plan(work)?;
    require(
        nonblank(&work.current_task) && nonblank(&work.change_summary),
        "현재 작업과 변경 검토가 필요합니다",
    )?;
    require(
        inputs_valid(&work.frozen_inputs),
        "시도 전체의 source/envelope/binary 입력이 필요합니다",
    )?;
    require(
        ["source", "envelope", "binary"]
            .iter()
            .all(|key| work.frozen_inputs.iter().any(|i| i.key == *key)),
        "고정 입력은 source, envelope, binary 전체 또는 명시적 부재를 포함해야 합니다",
    )?;
    require(!work.checks.is_empty(), "전체 필수 검사 목록은 비어 있을 수 없습니다")?;
    let mut ids = BTreeSet::new();
    for check in &work.checks {
        require(
            !check.id.is_empty()
                && check.id.trim() == check.id
                && !check.id.chars().any(char::is_control)
                && ids.insert(&check.id),
            "필수 검사 ID가 비어 있거나 중복되었거나 유효하지 않습니다",
        )?;
        require(
            nonblank(&check.acceptance) && nonblank(&check.reason) && inputs_valid(&check.inputs),
            "각 검사에는 수용 조건, 관련 입력, 실제 영향 판단이 필요합니다",
        )?;
        require(
            check.reviewed_changes.iter().collect::<BTreeSet<_>>().len()
                == check.reviewed_changes.len(),
            "변경 검토 참조가 중복되었습니다",
        )?;
    }
    let runs = work
        .checks
        .iter()
        .filter(|c| c.action == Action::Execute)
        .map(|c| &c.id)
        .collect::<BTreeSet<_>>();
    require(
        work.execution_order.iter().collect::<BTreeSet<_>>() == runs
            && work.execution_order.len() == runs.len(),
        "실행 순서는 신규 실행으로 선택한 검사만 정확히 포함해야 합니다",
    )
}

fn latest(
    records: &[StoredCanonicalSource],
    kind: CanonicalSourceKind,
) -> Result<&StoredCanonicalSource> {
    records
        .iter()
        .rev()
        .find(|record| record.source().kind() == kind)
        .ok_or_else(|| format!("정식 {kind:?} 기록이 없습니다"))
}

fn source<'a>(
    records: &'a [StoredCanonicalSource],
    reference: &SourceRef,
) -> Result<&'a StoredCanonicalSource> {
    let record = records
        .iter()
        .find(|record| record.source().record_id() == reference.record_id)
        .ok_or("참조한 검증 출처가 없습니다")?;
    require(SourceRef::of(record) == *reference, "검증 출처의 해시 또는 순서가 변경되었습니다")?;
    Ok(record)
}

fn plan(injection: &CompleteDelegatedInjection) -> Result<Option<Work>> {
    if !injection.declares_selective_verification_contract() {
        return Ok(None);
    }
    let work = decode(injection.stage_work_input())?
        .ok_or("선택 검증 계약에 현재 작업 계획이 없습니다")?;
    require(
        matches!(work.schema.as_str(), PLAN_SCHEMA | managed::PLAN_SCHEMA) && work.binding.is_some(),
        "선택 검증 계약에는 결속된 작업 계획이 필요합니다",
    )?;
    shape(&work)?;
    Ok(Some(work))
}

fn return_injection(
    records: &[StoredCanonicalSource],
    record: &StoredCanonicalSource,
) -> Result<std::rc::Rc<CompleteDelegatedInjection>> {
    let context = ValidationContext::new(records);
    require(
        followup::is_return(record)
            && record.source().stage() == CanonicalStage::Verification
            && record.source().role() == CanonicalRole::Test,
        "재사용 출처가 실제 Stage 8 반환이 아닙니다",
    )?;
    // Both initial and followup returns preserve the injection as the first direct relation.
    let id = record
        .source()
        .related_source_record_ids()
        .first()
        .ok_or("반환에 지시 주입 소유자가 없습니다")?;
    let owner = records
        .iter()
        .find(|candidate| candidate.source().record_id() == id)
        .ok_or("반환의 지시 주입이 없습니다")?;
    require(
        owner.order() < record.order()
            && owner.source().kind() == CanonicalSourceKind::InjectionBundle,
        "반환 지시 주입의 기준점 또는 소유자가 유효하지 않습니다",
    )?;
    let injection =
        context.instruction(owner).map_err(|e| e.to_string())?;
    require(
        injection.cycle_id() == record.source().cycle_id()
            && record.source().runtime().logical_agent_id().value()
                == Some(injection.logical_agent_id())
            && record.source().runtime().parent_logical_agent_id().value()
                == Some(injection.expected_logical_parent_id()),
        "반환이 다른 싸이클 또는 소유자에 속합니다",
    )?;
    Ok(injection)
}

fn changes(records: &[StoredCanonicalSource], after: u64) -> Vec<String> {
    records
        .iter()
        .filter(|r| {
            r.order().get() > after
                && (super::code_change_evidence::is_record(r)
                    || matches!(
                        r.source().kind(),
                        CanonicalSourceKind::UserBoundary
                            | CanonicalSourceKind::OrchestraPlan
                            | CanonicalSourceKind::UserApproval
                    )
                    || ((followup::is_return(r)
                        || super::runtime_recovery_service::decode(r).ok().flatten().is_some_and(
                            |data| matches!(data.event, RuntimeRecoveryEvent::ReturnProof(_)),
                        ))
                        && matches!(
                            r.source().stage(),
                            CanonicalStage::Implementation | CanonicalStage::Correction
                        )))
        })
        .map(|r| r.source().record_id().to_owned())
        .collect()
}

// A retained completion may veto reuse, but is never an adopted PASS or an accepted matrix.
// Its execution/owner authority is still validated by canonical recovery at this same prefix.
fn observed_matrix(
    records: &[StoredCanonicalSource],
    row: &StoredCanonicalSource,
) -> Result<Option<std::rc::Rc<Stage8CheckMatrix>>> {
    let context = ValidationContext::new(records);
    if row.source().stage() != CanonicalStage::Verification {
        return Ok(None);
    }
    if followup::is_return(row) {
        return context.matrix(return_injection(records, row)?.as_ref(), row.source().payload()).map(Some);
    }
    let Some(data) = super::runtime_recovery_service::decode(row).map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let RuntimeRecoveryEvent::ReturnProof(proof) = data.event else { return Ok(None) };
    let owner = records
        .iter()
        .find(|r| r.source().record_id() == proof.injection_id)
        .ok_or("보존된 반환에 원래 지시 주입이 없습니다")?;
    require(
        owner.order() < row.order()
            && owner.source().kind() == CanonicalSourceKind::InjectionBundle
            && owner.source().payload_hash() == proof.injection_hash
            && row.source().payload_hash() == data.source_hash,
        "보존된 반환 출처의 식별 정보가 다릅니다",
    )?;
    let injection =
        context.instruction(owner).map_err(|e| e.to_string())?;
    require(
        injection.cycle_id() == row.source().cycle_id(),
        "보존된 반환이 싸이클 범위를 벗어납니다",
    )?;
    let body = CompletedReturnSource::decode(row.source().payload()).map_err(|e| e.to_string())?;
    require(
        ody_domain::canonical_evidence::Sha256Digest::of_payload(&body.final_payload)
            == proof.final_hash,
        "보존된 최종 반환이 기록된 해시와 다릅니다",
    )?;
    context.matrix(&injection, &body.final_payload).map(Some)
}

fn reuse_blockers(records: &[StoredCanonicalSource], after: u64, check_id: &str) -> Vec<Value> {
    records
        .iter()
        .filter(|r| r.order().get() > after)
        .filter_map(|row| {
            let reason = match observed_matrix(records, row) {
                Ok(Some(matrix))
                    if matrix.rows().iter().any(|r| {
                        r.check_id() == check_id && r.state() == Stage8CheckState::Fail
                    }) =>
                {
                    "newer-fail"
                }
                Err(_) => "unclassifiable-verification",
                _ => return None,
            };
            Some(json!({"source":SourceRef::of(row),"reason":reason}))
        })
        .collect()
}

fn validate_selection(work: &Work, records: &[StoredCanonicalSource]) -> Result<()> {
    let context = ValidationContext::new(records);
    shape(work)?;
    let approval = latest(records, CanonicalSourceKind::UserApproval)?;
    // Once execution may have started, keep the entire required set under this approval.
    // An unexecuted instruction still permits the existing, authorized Revise path.
    for record in
        records.iter().rev().filter(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
    {
        let injection = context.instruction(record)
            .map_err(|e| e.to_string())?;
        if injection.approval_evidence_record_id() == approval.source().record_id()
            && records.iter().any(|r| {
                r.source().related_source_record_ids().first().map(String::as_str)
                    == Some(record.source().record_id())
                    && (followup::is_return(r)
                        || matches!(r.action(),
                        Some(PersistedCycleAction::DelegatedDispatch(action))
                        if action.boundary().phase() == DelegatedDispatchPhase::PreToolUse))
            })
            && let Some(previous) = context.plan(&injection)?
        {
            require(
                work.checks.iter().map(|c| &c.id).collect::<BTreeSet<_>>()
                    == previous.checks.iter().map(|c| &c.id).collect(),
                "재시도가 같은 승인 아래의 전체 필수 검사 목록을 변경했습니다",
            )?;
            break;
        }
    }
    validate_adoptions(work, records)?;
    managed::validate_selection(work, records)
}

fn validate_adoptions(work: &Work, records: &[StoredCanonicalSource]) -> Result<()> {
    validate_adoption_checks(&work.checks, records)
}

fn validate_adoption_checks(checks: &[Check], records: &[StoredCanonicalSource]) -> Result<()> {
    let context = ValidationContext::new(records);
    let approval = latest(records, CanonicalSourceKind::UserApproval)?;
    for check in checks {
        let Action::Adopt { source: reference } = &check.action else { continue };
        require(
            !check.environment_sensitive,
            "외부/GUI/OS 상태에 민감한 검사는 로컬 해시 재사용이 아니라 현재 실행이 필요합니다",
        )?;
        let origin = source(records, reference)?;
        let injection = return_injection(records, origin)?;
        require(
            injection.approval_evidence_record_id() == approval.source().record_id()
                && injection.cycle_id() == approval.source().cycle_id(),
            "PASS 재사용이 싸이클 또는 승인 범위를 벗어납니다",
        )?;
        let original = context.plan(&injection)?.ok_or("과거 PASS에 검사별 입력 계약이 없습니다. 보존하되 자동 채택하지 마세요")?;
        let matrix = context
            .matrix(&injection, origin.source().payload())
            .map_err(|e| e.to_string())?;
        context.report_summary(&injection, &matrix)?;
        // A corrected explanation may be the direct source, but not a same-attempt rerun
        // that hid an earlier failed item while leaving another item FAIL.
        for earlier in records.iter().filter(|r| {
            r.order() < origin.order()
                && followup::is_return(r)
                && r.source().related_source_record_ids().first()
                    == origin.source().related_source_record_ids().first()
        }) {
            require(
                !followup::would_replace_actual_failure(
                    &injection,
                    earlier.source().payload(),
                    origin.source().payload(),
                ),
                "PASS 출처가 같은 시도의 실제 실패를 대체했습니다",
            )?;
        }
        let before = original
            .checks
            .iter()
            .find(|c| c.id == check.id)
            .ok_or("원래 검사 ID가 없습니다")?;
        require(
            before.action == Action::Execute
                && !before.environment_sensitive
                && matrix
                    .rows()
                    .iter()
                    .any(|row| row.check_id() == check.id && row.state() == Stage8CheckState::Pass),
            "채택은 원래 성공 실행을 직접 가리켜야 하며 다른 채택을 가리킬 수 없습니다",
        )?;
        require(
            before.acceptance == check.acceptance && same_inputs(&before.inputs, &check.inputs),
            "수용 조건 또는 관련 제품/실행파일/검사/helper/fixture/설정 입력이 변경되었습니다",
        )?;
        require(
            check.reviewed_changes == changes(records, origin.order().get()),
            "영향 검토가 원래 PASS 이후의 변경을 포함하지 않습니다",
        )?;
        for later in records.iter().filter(|r| r.order() > origin.order()) {
            require(
                !matches!(
                    later.source().kind(),
                    CanonicalSourceKind::UserApproval | CanonicalSourceKind::OrchestraPlan
                ),
                "중간에 승인 또는 계획이 변경되어 A-B-A 이후에도 이전 PASS는 유효하지 않습니다",
            )?;
        }
        let blockers = reuse_blockers(records, origin.order().get(), &check.id);
        require(
            blockers.is_empty(),
            &format!(
                "더 최신 FAIL 또는 분류할 수 없는 검증이 이전 PASS 재사용을 차단합니다: {}",
                blockers
                    .iter()
                    .filter_map(|b| b["source"]["record_id"].as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )?;
    }
    Ok(())
}

/// Checks caller input before protected dispatch starts. Legacy bytes are not transformed.
pub fn preflight(text: &str, records: &[StoredCanonicalSource]) -> Result<()> {
    let _context = ValidationContext::new(records);
    require(!managed::selected(records) || managed::is_managed(text),
        "이 싸이클은 관리형 검증을 선택했습니다; v2 계약을 제출하세요")?;
    if let Some(work) = decode(text)? {
        require(
            matches!(work.schema.as_str(), REQUEST_SCHEMA | managed::REQUEST_SCHEMA) && work.binding.is_none(),
            "요청을 새로 작성하세요. 이전에 결속된 계획을 제출하지 마세요",
        )?;
        validate_selection(&work, records)?;
    }
    Ok(())
}

/// Produces a fresh, bounded instruction from current decisions and canonical references.
pub fn prepare(
    text: &str,
    records: &[StoredCanonicalSource],
    attempt: DelegatedAttempt,
    session: &str,
    turn: &str,
) -> Result<String> {
    preflight(text, records)?;
    let Some(mut work) = decode(text)? else { return Ok(text.into()) };
    require(
        attempt.stage() == CanonicalStage::Verification,
        "선택 검증에는 Stage 8이 필요합니다",
    )?;
    let cutoff = records.last().ok_or("지시 발행에 정식 기준점이 없습니다")?;
    work.schema = if work.managed.is_some() { managed::PLAN_SCHEMA } else { PLAN_SCHEMA }.into();
    work.binding = Some(Binding {
        cycle_id: cutoff.source().cycle_id().into(),
        attempt: attempt.sequence().get(),
        session: session.into(),
        turn: turn.into(),
        cutoff: SourceRef::of(cutoff),
        approval: SourceRef::of(latest(records, CanonicalSourceKind::UserApproval)?),
        plan: SourceRef::of(latest(records, CanonicalSourceKind::OrchestraPlan)?),
    });
    serde_json::to_string(&work).map_err(|e| e.to_string())
}

/// Validates the saved plan at reservation and exact replay using that injection's prior prefix.
pub fn validate_injection(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
) -> Result<()> {
    let context = ValidationContext::new(records);
    if injection.attempt().stage() == CanonicalStage::Verification {
        require(!managed::selected(records) || managed::is_managed(injection.stage_work_input()),
            "저장된 관리형 정책을 다른 입력 형식으로 해제할 수 없습니다")?;
    }
    require(
        !is_declared(injection.stage_work_input())
            || injection.declares_selective_verification_contract(),
        "명시적 선택 검증 업무 입력에 선언된 반환 계약이 없습니다",
    )?;
    let Some(work) = context.plan(injection)? else { return Ok(()) };
    let binding = work.binding.as_ref().ok_or("계획 결속 정보가 없습니다")?;
    require(
        binding.cycle_id == injection.cycle_id()
            && binding.attempt == injection.attempt().sequence().get()
            && binding.session == injection.expected_runtime_session_id()
            && binding.turn == injection.expected_runtime_turn_id(),
        "검증 계획의 소유자/싸이클/시도가 지시 주입과 다릅니다",
    )?;
    require(
        records.last().is_some_and(|r| SourceRef::of(r) == binding.cutoff)
            && source(records, &binding.approval)?.source().record_id()
                == injection.approval_evidence_record_id()
            && source(records, &binding.plan)?.source().record_id()
                == injection.orchestra_plan_record_id(),
        "검증 계획의 기준점/승인/계획이 현재 권위와 다릅니다",
    )?;
    validate_selection(&work, records)
}

fn validate_matrix(
    work: &Work,
    matrix: &Stage8CheckMatrix,
) -> Result<ody_domain::canonical_delegation::Stage8ExecutionSummary> {
    require(
        matrix.rows().len() == work.checks.len()
            && work
                .checks
                .iter()
                .all(|check| matrix.rows().iter().any(|row| row.check_id() == check.id)),
        "반환이 필수 검사를 누락하거나 추가했습니다",
    )?;
    let details: Value =
        serde_json::from_slice(matrix.detailed_raw_evidence()).map_err(|e| e.to_string())?;
    require(
        details["schema"] == "xavi.stage8-report-evidence.v1"
            && details["scope"].as_str().is_some_and(nonblank)
            && details["limitations"].as_str().is_some_and(nonblank),
        "반환에는 실제 확인한 범위와 한계가 필요합니다",
    )?;
    let execution: Execution =
        serde_json::from_value(details["verification"].clone()).map_err(|e| e.to_string())?;
    require(
        execution.schema == RESULT_SCHEMA
            && same_inputs(&work.frozen_inputs, &execution.frozen_before)
            && same_inputs(&work.frozen_inputs, &execution.frozen_after),
        "검증 중 시도 전체의 source/envelope/binary가 변경되었습니다",
    )?;
    require(
        work.execution_order.starts_with(&execution.executed),
        "신규 실행은 중복 없이 선택한 순서를 따라야 합니다",
    )?;
    let checks = details["checks"].as_array().ok_or("반환 상세에 검사 목록이 없습니다")?;
    let artifacts =
        details["artifacts"].as_array().ok_or("반환 상세에 산출물 결속 정보가 없습니다")?;
    let binding = work.binding.as_ref().ok_or("반환 작업에 결속 정보가 없습니다")?;
    let declared = work
        .verification_evidence_files
        .iter()
        .map(|name| {
            format!(
                ".xavi/validation/{}/stage8-attempt{}/{name}",
                binding.cycle_id, binding.attempt
            )
        })
        .collect::<BTreeSet<_>>();
    let mut artifact_paths = BTreeSet::new();
    for artifact in artifacts {
        let path = artifact["path"].as_str().ok_or("산출물에 경로가 없습니다")?;
        let digest = artifact["sha256"].as_str().ok_or("산출물에 해시값이 없습니다")?;
        require(
            declared.contains(path)
                && artifact_paths.insert(path)
                && digest.len() == 64
                && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "산출물이 선언되지 않았거나 중복되었거나 해시값이 유효하지 않습니다",
        )?;
    }
    require(checks.len() == work.checks.len(), "반환 상세에 누락되거나 중복된 검사가 있습니다")?;
    for check in &work.checks {
        let entries = checks
            .iter()
            .filter(|entry| entry["id"].as_str() == Some(&check.id))
            .collect::<Vec<_>>();
        require(entries.len() == 1, "반환 상세의 검사 ID가 없거나 중복되었습니다")?;
        let entry = entries[0];
        require(
            ["name", "method", "actual_result"]
                .iter()
                .all(|key| entry[*key].as_str().is_some_and(nonblank)),
            "검사 상세에는 실제 방법과 결과가 필요합니다",
        )?;
        let row = matrix
            .rows()
            .iter()
            .find(|row| row.check_id() == check.id)
            .ok_or("검사 행이 없습니다")?;
        let expected = match &check.action {
            Action::Adopt { source } => {
                require(
                    row.state() == Stage8CheckState::Pass,
                    "검증된 채택은 구분된 PASS 근거로 유지해야 합니다",
                )?;
                json!({"kind":"adopted", "source":source})
            }
            Action::Execute if execution.executed.contains(&check.id) => {
                require(row.state() != Stage8CheckState::Unrun, "실행한 검사는 UNRUN일 수 없습니다")?;
                json!({"kind":"executed"})
            }
            _ => {
                require(
                    row.state() == Stage8CheckState::Unrun,
                    "미실행 또는 판정 보류 검사는 UNRUN으로 유지해야 합니다",
                )?;
                json!({"kind":"unrun"})
            }
        };
        require(
            entry["basis"] == expected,
            "반환이 채택한 PASS와 신규 실행을 혼동하거나 원래 출처를 변경했습니다",
        )?;
    }
    let first_fail = execution.executed.iter().position(|id| {
        matrix
            .rows()
            .iter()
            .any(|row| row.check_id() == id && row.state() == Stage8CheckState::Fail)
    });
    require(
        first_fail.is_none_or(|index| index + 1 == execution.executed.len()),
        "첫 필수 FAIL 뒤에도 신규 실행을 계속했습니다",
    )?;
    Ok(ody_domain::canonical_delegation::Stage8ExecutionSummary {
        executed: execution.executed.len(),
        adopted: work.checks.iter().filter(|c| matches!(c.action, Action::Adopt { .. })).count(),
        unrun: matrix.rows().iter().filter(|row| row.state() == Stage8CheckState::Unrun).count(),
    })
}

/// Shared by acceptance, next-operation diagnostics and replay. Historical matrices are unchanged.
pub fn validate_return(
    injection: &CompleteDelegatedInjection,
    payload: &[u8],
) -> Result<Stage8CheckMatrix> {
    validate_return_with_records(injection, payload, &[])
}

/// Managed results additionally require immutable program receipts from the canonical prefix.
pub fn validate_return_with_records(
    injection: &CompleteDelegatedInjection,
    payload: &[u8],
    records: &[StoredCanonicalSource],
) -> Result<Stage8CheckMatrix> {
    let context = ValidationContext::new(records);
    let matrix = context.matrix(injection, payload).map_err(|e| e.to_string())?;
    if let Some(work) = context.plan(injection)? {
        let summary = context.report_summary(injection, &matrix)?;
        if work.managed.is_some() {
            require(!records.is_empty(), "관리형 결과에는 정식 실행 근거가 필요합니다")?;
            managed::execution::validate_matrix_receipts(injection, &matrix, records)?;
        }
        return (*matrix).clone().with_execution_summary(summary).map_err(|e| e.to_string());
    }
    Ok((*matrix).clone())
}

/// Read-only current check view; no historical instruction body or nested adoption is emitted.
pub fn current_view(records: &[StoredCanonicalSource]) -> Result<Option<Value>> {
    let context = ValidationContext::new(records);
    let Some(owner) = records.iter().rev().find(|r| {
        r.source().kind() == CanonicalSourceKind::InjectionBundle
            && r.source().stage() == CanonicalStage::Verification
    }) else {
        return Ok(None);
    };
    let injection =
        context.instruction(owner).map_err(|e| e.to_string())?;
    let Some(work) = context.plan(&injection)? else { return Ok(None) };
    // Include interruption/Pre links as well as both return formats. The existing selector
    // follows explicit successor links; neither row order nor a raw RuntimeBoundary is authority.
    let lineage = records
        .iter()
        .filter(|r| {
            r.source().related_source_record_ids().iter().any(|id| id == owner.source().record_id())
        })
        .collect::<Vec<_>>();
    let latest_return = followup::select_result(&lineage).map_err(|e| e.to_string())?;
    let matrix =
        latest_return.map(|r| validate_return_with_records(&injection, r.source().payload(), records)).transpose();
    let validation_error = matrix.as_ref().err().cloned();
    let matrix = matrix.ok().flatten();
    let checks = work.checks.iter().map(|check| {
        let state = matrix.as_ref().and_then(|m| m.rows().iter().find(|r| r.check_id() == check.id)).map(|r| format!("{:?}", r.state()));
        let origin = if state.as_deref() == Some("Pass") { match &check.action {
            Action::Execute => latest_return.map(SourceRef::of),
            Action::Adopt { source } => Some(source.clone()),
            Action::Undetermined => None,
        }} else { None };
        let changed = origin.as_ref().map(|r| changes(records, r.order));
        let blocked = origin.as_ref().map(|r| reuse_blockers(records, r.order, &check.id)).unwrap_or_default();
        json!({"id":check.id,"state":state,"action":match check.action { Action::Execute => "execute", Action::Adopt { .. } => "adopt", Action::Undetermined => "undetermined" },"origin":origin,
            "changes_to_review":changed,"reuse_blocked_by":blocked,"acceptance":check.acceptance,"inputs":check.inputs,
            "environment_sensitive":check.environment_sensitive})
    }).collect::<Vec<_>>();
    let current_assignment = records.last().is_some_and(|r| r.after_state() == injection.state_fingerprint())
        && records.iter().rev().find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
            .is_some_and(|r| r.source().record_id() == owner.source().record_id());
    let input_review = if work.managed.is_some() && current_assignment {
        let mut view = managed::input_review::view(&injection, records)?;
        if let Some(pending) = view["pending"].as_array_mut() {
            for input in pending { input.as_object_mut().unwrap().remove("original_input"); }
        }
        Some(view)
    } else { None };
    Ok(Some(
        json!({"schema":"ody.current-verification.v1","instruction_record_id":owner.source().record_id(),
        "return_record_id":latest_return.map(|r| r.source().record_id()),"checks":checks,
        "validation_error":validation_error,"input_guidance":INPUT_GUIDANCE,"input_review":input_review}),
    ))
}
