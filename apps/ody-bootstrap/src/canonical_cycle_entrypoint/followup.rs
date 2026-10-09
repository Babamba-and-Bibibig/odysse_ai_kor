use super::*;
use ody_application::services::delegated_lifecycle_service::followup::{
    self as lifecycle, FollowupReviewInput,
};
use ody_domain::canonical_delegation::followup::{
    DelegatedFollowupEvent, DelegatedFollowupEvidenceV1,
};

pub(super) fn review(args: &[String], input: Vec<u8>) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "record-id", "result-record-id"])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let record_id = options.required_non_blank("record-id")?;
    let result_id = options.required_non_blank("result-record-id")?;
    let review = FollowupReviewInput::decode(&input)?;
    let records = open_evidence(database)?.read_cycle(cycle_id)?;
    let (state, order, timestamp) = mutation_state(&records, record_id)?;
    let prior = &records[..order];
    if let Some(stored) = records.get(order) {
        let data = lifecycle::decode(stored)?.ok_or("후속 검토 재생의 동작이 다릅니다")?;
        if stored.source().payload() != input
            || data.predecessor_record_id != result_id
            || !matches!(data.event, DelegatedFollowupEvent::Review { .. })
        {
            return Err("후속 검토 재생이 원래 제출을 변경했습니다".into());
        }
        let store = ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?;
        let receipt = DelegatedLifecycleService::new(store).append_followup(
            state,
            order as u64,
            stored.source().clone(),
            data,
        )?;
        print_receipt(cycle_id, receipt);
        return Ok(ProtectedMutationOutcome::from_receipt(receipt));
    }
    let result = match DelegatedLifecycleService::project_snapshot(prior, state)? {
        DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) => result,
        DurableDelegatedLifecycleView::FollowupPending(pending)
            if pending.pre().is_none() && !pending.owner_is_current(prior) =>
        {
            pending
                .previous()
                .cloned()
                .ok_or("중단 후 계속하려면 새 Continue 검토가 필요합니다")?
        }
        _ => return Err(
            "후속 검토에는 대기 중인 지시가 없는 상태의 최신 최종 반환이 필요합니다"
                .into(),
        ),
    };
    if result.return_record_id() != result_id {
        return Err("후속 검토에서 오래된 반환을 선택했습니다".into());
    }
    let authority = open_control(database)?.recovery_authority(cycle_id)?;
    let turn = durable_root_turn(prior, &authority)?;
    let injection = result.bound().reservation().injection();
    let mut related = vec![result_id.to_owned()];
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
            .ok_or("후속 검토에 채택된 정식 소유자가 없습니다")?
            .1;
        related.push(owner.source().record_id().to_owned());
    }
    let data = DelegatedFollowupEvidenceV1 {
        injection_id: result.bound().reservation().injection_record_id().to_owned(),
        attempt_sequence: injection.attempt().sequence(),
        predecessor_record_id: result_id.to_owned(),
        source_payload_hash: Sha256Digest::of_payload(&input),
        event: DelegatedFollowupEvent::Review {
            summary: review.summary,
            rationale: review.rationale,
            instruction: review.instruction,
        },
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
    let store = ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?;
    let receipt =
        DelegatedLifecycleService::new(store).append_followup(state, order as u64, source, data)?;
    print_receipt(cycle_id, receipt);
    Ok(ProtectedMutationOutcome::from_receipt(receipt))
}
