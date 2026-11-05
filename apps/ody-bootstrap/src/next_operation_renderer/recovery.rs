use super::*;
use serde_json::json;

pub(super) fn render_recovery(contract: &NextOperationContract) -> String {
    let Some(recovery) = contract.delegation_recovery() else { return "null".into() };
    json!({ "phase": recovery.phase, "first_failure_id": recovery.first_failure_id,
        "injection_id": recovery.injection_id, "references": recovery.references,
        "eligible_completed_workers": recovery.targets, "actions": [],
        "requirements": [
            "Historical recovery state is retained. Fixed cleanup, receipt and retry operations are retired.",
            "Same-work followup requires native completion, latest result review and a single-use reservation; this connection is not implemented."
        ],
        "cleanup": null }).to_string()
}
