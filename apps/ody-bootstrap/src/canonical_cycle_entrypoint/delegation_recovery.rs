use super::*;
use ody_application::services::delegation_recovery_service::{
    DelegationRecoveryService, submission_metadata,
};

pub(super) fn delegation_recovery(
    args: &[String],
    input: Vec<u8>,
) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "record-id", "action"])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let record_id = options.required_non_blank("record-id")?;
    let action = options.required_non_blank("action")?;
    let (kind, related) = submission_metadata(&input, record_id, action)?;
    let records = open_evidence(database)?.read_cycle(cycle_id)?;
    let (state, order, _) = mutation_state(&records, record_id)?;
    let submission = if let Some(stored) = records.get(order) {
        if stored.source().payload() != input
            || stored.source().kind() != kind
            || stored.source().related_source_record_ids() != related
        {
            return Err("recovery replay differs from the exact stored submission".into());
        }
        stored.source().clone()
    } else {
        return Err("legacy delegation recovery is replay-only; fixed cleanup and retry submissions are retired".into());
    };
    let store = ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?;
    let receipt = DelegationRecoveryService::new(store).submit(state, order as u64, submission)?;
    print_receipt(cycle_id, receipt);
    Ok(ProtectedMutationOutcome::from_receipt(receipt))
}
