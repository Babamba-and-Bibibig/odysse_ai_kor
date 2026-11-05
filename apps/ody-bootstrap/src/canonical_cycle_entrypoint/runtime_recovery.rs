use super::*;
use ody_application::services::runtime_recovery_service::{
    self as recovery, RecoveryReviewInput, RuntimeRecoveryService,
};
use ody_domain::canonical_recovery::runtime::{
    RuntimeRecoveryEvent, RuntimeRecoveryEvidence, RuntimeRecoveryMethod,
};

fn prepare(
    options: &CliOptions,
    input: &[u8],
) -> CliResult<(CycleState, usize, CanonicalSourceEnvelope, RuntimeRecoveryEvidence)> {
    options.ensure_only(&["db", "cycle-id", "record-id", "repo-root"])?;
    let database = options.required_non_blank("db")?;
    let cycle = options.required_non_blank("cycle-id")?;
    let id = options.required_non_blank("record-id")?;
    let review = RecoveryReviewInput::decode(input)?;
    let records = open_read_only_evidence(database)?.read_cycle(cycle)?;
    let (state, order, timestamp) = mutation_state(&records, id)?;
    let (source, data) = if let Some(stored) = records.get(order) {
        if stored.source().payload() != input {
            return Err("실행 복구 재생이 루트 제출을 변경했습니다".into());
        }
        (
            stored.source().clone(),
            recovery::decode(stored)?.ok_or("복구 재생의 동작이 다릅니다")?,
        )
    } else {
        let authority = ControlBoundaryService::new(open_read_only_evidence(database)?)
            .recovery_authority(cycle)?;
        let turn = durable_root_turn(&records, &authority)?;
        let data = review.projection(&records, state, input)?;
        let source = source(
            id,
            cycle,
            state.attempt().ok_or("복구에 활성 시도가 없습니다")?.stage(),
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            timestamp,
            root_provenance(&authority, turn)?,
            recovery::related_ids(&data),
            input.to_vec(),
        )?;
        (source, data)
    };
    let method = match &data.event {
        RuntimeRecoveryEvent::RootReview(r) => r.method,
        _ => return Err("보호된 복구에는 명시적인 루트 검토가 필요합니다".into()),
    };
    if method == RuntimeRecoveryMethod::RecoverReturn {
        options.required_non_blank("repo-root")?;
    }
    recovery::validate_append(&records, state, order as u64, &source, &data)?;
    Ok((state, order, source, data))
}

pub(super) fn preflight(args: &[String], input: &[u8]) -> CliResult<()> {
    prepare(&CliOptions::parse(args)?, input)?;
    Ok(())
}

pub(super) fn submit(args: &[String], input: Vec<u8>) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    let (state, order, source, data) = prepare(&options, &input)?;
    let database = options.required_non_blank("db")?;
    let cycle = options.required_non_blank("cycle-id")?;
    let id = options.required_non_blank("record-id")?;
    let RuntimeRecoveryEvent::RootReview(review) = &data.event else {
        unreachable!("prepared root review")
    };
    let method = review.method;
    let service = RuntimeRecoveryService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?,
    );
    let receipt = service.append(state, order as u64, source, data)?;
    if method == RuntimeRecoveryMethod::RetryStage {
        service.apply_reviewed_retry(cycle, id)?;
    }
    if method == RuntimeRecoveryMethod::RecoverReturn {
        let notice = crate::codex_hook_entrypoint::recover_runtime_returns(
            Path::new(database),
            cycle,
            options.required_non_blank("repo-root")?,
        )?;
        if !notice.is_empty() {
            eprintln!("{notice}");
        }
    }
    print_receipt(cycle, receipt);
    Ok(ProtectedMutationOutcome::from_receipt(receipt))
}
