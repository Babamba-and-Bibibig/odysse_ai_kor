//! New checks for the real read consumers changed by the repeated-work audit.
use super::*;

#[test]
fn rereview_read_consumers_share_exact_state_and_refresh_next_request() {
    let workspace = Workspace::new();
    let original = std::fs::read(&workspace.database).unwrap();
    let (before, state) = read_cycle_snapshot(&workspace.database, CYCLE).unwrap();
    let summary = crate::cycle_summary::read(&workspace.database, CYCLE).unwrap();
    let view: Value = serde_json::from_str(&summary.to_json()).unwrap();
    assert_eq!(view["row_count"], before.len());
    assert_eq!(view["state"], format!("{:?}", state.view()));
    assert_eq!(std::fs::read(&workspace.database).unwrap(), original);

    workspace.append("rereview-fresh-read");
    let (after, after_state) = read_cycle_snapshot(&workspace.database, CYCLE).unwrap();
    assert!(after.len() > before.len());
    assert_eq!(after_state, state);
    assert_eq!(&after[..before.len()], before.as_slice());
    let summary = crate::cycle_summary::read(&workspace.database, CYCLE).unwrap();
    let view: Value = serde_json::from_str(&summary.to_json()).unwrap();
    assert_eq!(view["row_count"], after.len());
}

#[test]
fn rereview_read_optimization_keeps_execution_recheck_and_fresh_hook_context() {
    let workspace = Workspace::new();
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory
        .load_snapshot(&workspace.database, CYCLE).unwrap();
    let old_contract = NextOperationService::project_snapshot(CYCLE, &snapshot).unwrap();
    workspace.append("rereview-new-head-before-execution");
    assert!(constrain_next_operation(old_contract, &workspace.bootstrap, &workspace.database)
        .unwrap_err().to_string().contains("snapshot changed"));
    let fresh = ody_evidence_db::CanonicalEvidenceStoreFactory
        .load_snapshot(&workspace.database, CYCLE).unwrap();
    let contract = NextOperationService::project_snapshot(CYCLE, &fresh).unwrap();
    assert!(constrain_next_operation(contract, &workspace.bootstrap, &workspace.database).is_ok());
    let (output, loads) = workspace.run_start();
    assert!(output["systemMessage"].as_str().unwrap().contains("Stage 1"));
    assert!(output.get("hookSpecificOutput").is_none());
    assert_eq!(loads, 1, "read-only SessionStart shares its one observation");
}
