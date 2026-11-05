use super::*;
use ody_application::services::delegated_lifecycle_service::initial_review::{
    self as lifecycle, InitialReviewInput,
};
use ody_domain::canonical_delegation::initial_review::InitialDispatchReview;

pub(super) fn review(args: &[String], input: Vec<u8>) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "record-id", "injection-record-id"])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let record_id = options.required_non_blank("record-id")?;
    let injection_id = options.required_non_blank("injection-record-id")?;
    let review = InitialReviewInput::decode(&input)?;
    let records = open_evidence(database)?.read_cycle(cycle_id)?;
    let (state, order, timestamp) = mutation_state(&records, record_id)?;
    let prior = &records[..order];
    let (source, data) = if let Some(stored) = records.get(order) {
        let data = lifecycle::decode(stored)?.ok_or("initial review replay has another action")?;
        if stored.source().payload() != input || data.injection_id != injection_id {
            return Err("initial review replay changed the original submission".into());
        }
        (stored.source().clone(), data)
    } else {
        let DurableDelegatedLifecycleView::DispatchReserved(reservation) =
            DelegatedLifecycleService::project_snapshot(prior, state)?
        else {
            return Err("initial review requires unexecuted instruction material".into());
        };
        if reservation.injection_record_id() != injection_id {
            return Err("initial review selected stale material".into());
        }
        let injection = reservation.injection();
        let authority = open_control(database)?.recovery_authority(cycle_id)?;
        let turn = durable_root_turn(prior, &authority)?;
        let mut related = vec![injection_id.to_owned()];
        if authority.runtime_session_id() != injection.expected_runtime_session_id()
            || turn != injection.expected_runtime_turn_id()
        {
            let owner = prior
                .iter()
                .enumerate()
                .rev()
                .find(|(i, r)| {
                    stored_source_is_formal_turn(prior, *i)
                        && r.source().runtime().runtime_session_ref().value()
                            == Some(authority.runtime_session_id())
                        && r.source().runtime().runtime_turn_ref().value() == Some(turn)
                })
                .ok_or("initial review lacks its adopted formal owner")?
                .1;
            related.push(owner.source().record_id().to_owned());
        }
        let data = InitialDispatchReview {
            injection_id: injection_id.to_owned(),
            injection_hash: reservation.injection_hash(),
            attempt_sequence: injection.attempt().sequence(),
            source_payload_hash: Sha256Digest::of_payload(&input),
            decision: review.decision()?,
            summary: review.summary,
            rationale: review.rationale,
        };
        let source = source(
            record_id,
            cycle_id,
            injection.attempt().stage(),
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            timestamp,
            root_provenance(&authority, turn)?,
            related,
            input,
        )?;
        (source, data)
    };
    let receipt =
        open_delegated(database)?.append_initial_review(state, order as u64, source, data)?;
    print_receipt(cycle_id, receipt);
    Ok(ProtectedMutationOutcome::from_receipt(receipt))
}
