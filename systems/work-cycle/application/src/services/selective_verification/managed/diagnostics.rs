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
            .ok_or("execution instruction is absent")?;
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
            "This cycle selected managed verification; an unlocked definition does not permit a legacy/free-form downgrade."
        } else {
            "No managed contract is stored. A fresh managed or legacy request still requires the current role, stage and dispatch guards; this is not direct execution permission."
        },
        "correction_guidance":if locked_by.is_some() {
            "Preserve the locked definition and actual return. A narrow command/preparation change or explicit user exclusion uses a reviewed verification_revision transition to Stage 7 preparation or fresh Stage 8, then its v3 request. New goals, architecture or acceptance require Stage 2 and fresh Stage 3 approval; no executions observed is not an unlock."
        } else {
            "Correct the rejected input within the approved scope, then use the current operation. Missing preparation is UNRUN, not a manufactured FAIL."
        },
        "execution_guidance":"Reserved or started runs with no completion are query-only. This request's rejection does not prove that earlier work had no effects. Preserve original receipts, FAIL/UNRUN and sealed returns."
    }))
}
