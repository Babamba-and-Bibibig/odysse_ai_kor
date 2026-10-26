use super::*;
use ody_application::services::delegation_recovery_service::{
    DelegationRecoveryService, prepare_cleanup_callback,
};

pub(super) fn route(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<Option<CodexHookResponse>> {
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records();
    // Historical Post/Stop readback is retained; no new fixed-message callback is admitted.
    if input.is_pre_tool_use() || !records.iter().any(|record|
        record.source().payload() == input.raw()
            && matches!(record.action(), Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::DelegationRecovery)) {
        return Ok(None);
    }
    let Some(callback) =
        prepare_cleanup_callback(&records, root.cycle_id, input.raw(), &captured_at())?
    else {
        return Ok(None);
    };
    if input.subagent_stop().is_none() {
        let authority = open_control_read_only(database)?.recovery_authority(root.cycle_id)?;
        validate_root_authority(root, &authority)?;
    }
    let store = ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?;
    DelegationRecoveryService::new(store).observe(
        callback.state,
        callback.order,
        callback.source,
        callback.projection,
    )?;
    Ok(Some(if input.subagent_stop().is_some() {
        CodexHookResponse::FinalizeSubagentStop
    } else {
        CodexHookResponse::Continue
    }))
}
