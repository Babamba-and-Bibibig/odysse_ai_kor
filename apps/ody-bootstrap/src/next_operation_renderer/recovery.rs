use super::*;
use serde_json::json;

pub(super) fn render_recovery(contract: &NextOperationContract) -> String {
    let Some(recovery) = contract.delegation_recovery() else { return "null".into() };
    json!({ "phase": recovery.phase, "first_failure_id": recovery.first_failure_id,
        "injection_id": recovery.injection_id, "references": recovery.references,
        "eligible_completed_workers": recovery.targets, "actions": [],
        "requirements": [
            "과거 복구 상태는 보존됩니다. 고정 정리·수신·재시도 작업은 폐기됐습니다.",
            "같은 작업의 후속 진행에는 네이티브 완료, 최신 결과 검토, 일회용 예약이 필요합니다. 이 연결은 구현되지 않았습니다."
        ],
        "cleanup": null }).to_string()
}
