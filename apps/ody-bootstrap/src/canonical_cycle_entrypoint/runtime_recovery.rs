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
    let result=submit_inner(args,input,None)?;
    print_receipt(&result.cycle,result.receipt);
    Ok(result.outcome)
}

pub(super) fn prepare_observation(args:&[String],input:&[u8],origin:&str,session:&str)->CliResult<Option<crate::codex_hook_entrypoint::PreparedRecoveryObservation>> {
    let options=CliOptions::parse(args)?;
    let (_,_,_,data)=prepare(&options,input)?;
    if !matches!(data.event,RuntimeRecoveryEvent::RootReview(ref review) if review.method==RuntimeRecoveryMethod::RecoverReturn){return Ok(None);}
    crate::codex_hook_entrypoint::prepare_runtime_return_observation(Path::new(options.required_non_blank("db")?),
        options.required_non_blank("cycle-id")?,options.required_non_blank("repo-root")?,
        options.required_non_blank("record-id")?,input,origin,session).map(Some)
}

pub(crate) struct DeferredRecoveryOutput {
    pub outcome:ProtectedMutationOutcome,
    cycle:String, receipt:CanonicalCommitReceipt, notice:String,
}
impl DeferredRecoveryOutput {
    pub(crate) fn emit(&self,stdout:&mut impl std::io::Write,observation_notice:Option<&str>)->CliResult<Vec<u8>> {
        let mut value=serde_json::json!({"cycle_id":self.cycle,"order":self.receipt.order(),
            "disposition":format!("{:?}",self.receipt.disposition()),"envelope_hash":self.receipt.envelope_hash().to_string()});
        if let Some(notice)=observation_notice {value["host_observation"]=serde_json::json!(notice);}
        let mut encoded=serde_json::to_vec(&value)?;encoded.push(b'\n');
        stdout.write_all(&encoded)?;
        stdout.flush()?;
        if !self.notice.is_empty(){eprintln!("{}",self.notice);}
        Ok(encoded)
    }
}

pub(super) fn submit_prepared(args:&[String],input:Vec<u8>,prepared:&crate::codex_hook_entrypoint::PreparedRecoveryObservation)->CliResult<DeferredRecoveryOutput> {
    let options=CliOptions::parse(args)?;
    prepared.validate_before_effect(Path::new(options.required_non_blank("db")?),options.required_non_blank("cycle-id")?,&input)?;
    submit_inner(args,input,Some(prepared))
}

fn submit_inner(args:&[String],input:Vec<u8>,prepared:Option<&crate::codex_hook_entrypoint::PreparedRecoveryObservation>)->CliResult<DeferredRecoveryOutput> {
    let options = CliOptions::parse(args)?;
    let (state, order, source, data) = prepare(&options, &input)?;
    let database = options.required_non_blank("db")?;
    let cycle = options.required_non_blank("cycle-id")?;
    let id = options.required_non_blank("record-id")?;
    let RuntimeRecoveryEvent::RootReview(review) = &data.event else {
        unreachable!("prepared root review")
    };
    let method = review.method;
    if (method==RuntimeRecoveryMethod::RecoverReturn)!=prepared.is_some(){return Err("RecoverReturn은 실행 전에 명시적으로 준비된 관측이 필요합니다".into());}
    let service = RuntimeRecoveryService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?,
    );
    let receipt = service.append(state, order as u64, source, data)?;
    if method == RuntimeRecoveryMethod::RetryStage {
        service.apply_reviewed_retry(cycle, id)?;
    }
    let notice=if let Some(prepared)=prepared {
        crate::codex_hook_entrypoint::recover_runtime_returns(
            Path::new(database),
            cycle,
            options.required_non_blank("repo-root")?,
            prepared,
        )?
    }else{String::new()};
    Ok(DeferredRecoveryOutput{outcome:ProtectedMutationOutcome::from_receipt(receipt),cycle:cycle.into(),receipt,notice})
}
