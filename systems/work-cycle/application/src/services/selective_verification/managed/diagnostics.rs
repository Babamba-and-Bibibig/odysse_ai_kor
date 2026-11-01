//! Explain existing selection, locking and execution facts without opening execution authority.

use super::*;
use ody_domain::canonical_cycle::CycleState;


/// Projects the same immutable prefix used by preparation/dispatch. No filesystem or store reads.
pub fn inspect(records: &[StoredCanonicalSource], state: CycleState) -> Result<Value> {
    let context = ValidationContext::new(records);
    let managed_selected = selected(records);
    let locked_by = if records.iter().any(|r| r.source().kind() == CanonicalSourceKind::UserApproval) {
        definition_lock(records)?.map(|(_, evidence)| evidence)
    } else {
        None
    };
    let mut seen = BTreeSet::new();
    let mut runs = Vec::new();
    let mut execution_history_present = false;
    let owners = records.iter().filter(|row| row.source().kind() == CanonicalSourceKind::InjectionBundle)
        .map(|row| (row.source().record_id(), row)).collect::<BTreeMap<_, _>>();
    let current_assignment = records.iter().rev()
        .find(|row| row.source().kind() == CanonicalSourceKind::InjectionBundle)
        .map(|owner| -> Result<Option<Value>> {
            let instruction = context.instruction(owner).map_err(|error| error.to_string())?;
            Ok((instruction.state_fingerprint() == ody_domain::canonical_evidence::CycleStateFingerprint::of(state))
                .then(|| json!({"injection_record_id":owner.source().record_id(),
                    "logical_agent_id":instruction.logical_agent_id(),
                    "role":format!("{:?}",instruction.target_role())})))
        }).transpose()?.flatten();
    for row in records.iter().rev().filter(|row| execution::is_record(row)) {
        execution_history_present = true;
        let receipt = context.receipt(row)?;
        if !seen.insert(receipt.run_id.clone()) {
            continue;
        }
        let owner = owners.get(receipt.injection_record_id.as_str())
            .ok_or("실행 지시가 없습니다")?;
        let instruction = context.instruction(owner).map_err(|e| e.to_string())?;
        let current_attempt = state.attempt().is_some_and(|attempt|
            attempt.stage() == CanonicalStage::Verification
                && attempt.sequence() == instruction.attempt().sequence());
        // Old completed runs do not swamp the reply; unresolved claims always remain visible.
        if current_attempt || !receipt.event.terminal() {
            let mut run = execution::view(&receipt);
            run["current_attempt"] = json!(current_attempt);
            runs.push(run);
        }
    }
    runs.reverse();
    Ok(json!({
        "managed_selected":managed_selected,
        "current_assignment":current_assignment,
        "definition_locked_by":locked_by,
        "definition_revision":if records.iter().any(|r| r.source().kind() == CanonicalSourceKind::UserApproval) {
            revision::latest_revision(records)?.map(|(reference, revision)|json!({"reference":reference,"coverage":revision::coverage(&revision)}))
        } else {None},
        "execution_history_present":execution_history_present,
        "runs":runs,
        "execution_authorized":false,
        "selection_guidance":if managed_selected {
            "이 작업싸이클은 관리형 검증을 선택했습니다. 정의가 잠겨 있지 않아도 기존 형식/자유 형식으로 낮출 수 없습니다."
        } else {
            "저장된 관리형 계약이 없습니다. 새 관리형 또는 legacy 요청에도 현재 역할·단계·위임 보호 조건이 필요합니다; 직접 실행 권한이 아닙니다."
        },
        "correction_guidance":if locked_by.is_some() {
            "잠긴 정의와 실제 반환을 보존하세요. 좁은 범위의 명령/준비 변경 또는 명시적 사용자 제외에는 검토된 verification_revision 전환으로 Stage 7 준비 또는 새 Stage 8에 진입한 뒤 해당 v3 요청을 사용하세요. 새로운 목표·아키텍처·수용 조건에는 Stage 2와 새 Stage 3 승인이 필요합니다. 관측된 실행이 없다는 사실로 잠금이 해제되지는 않습니다."
        } else {
            "승인된 범위 안에서 거부된 입력을 교정한 뒤 현재 동작을 사용하세요. 준비 누락은 UNRUN이며 FAIL을 만들어내지 마세요."
        },
        "execution_guidance":"예약됐거나 시작됐지만 완료가 없는 실행은 조회만 하세요. 이번 요청의 거부는 이전 작업에 효과가 없었다는 증거가 아닙니다. 원래 영수증·FAIL/UNRUN·봉인된 반환을 보존하세요."
    }))
}
