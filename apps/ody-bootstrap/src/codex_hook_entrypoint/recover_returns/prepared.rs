//! Protected RecoverReturn: read-only prepare before the cycle execution lock.
use super::*;

pub(crate) struct PreparedRecoveryObservation {
    records:Vec<StoredCanonicalSource>,
    input_hash:Sha256Digest,
    review_id:String,
    cycle:String,
    root_logical:String,
    target:Option<(String,String,String,String)>,
    observation:Option<ObservationReceipt>,
    sessions:PathBuf,
    replay:bool,
}

impl PreparedRecoveryObservation {
    pub(in crate::codex_hook_entrypoint) fn prepare(database:&Path,root:&RootContext<'_>,review_id:&str,input:&[u8],sessions:PathBuf)->EntryResult<Self> {
        Self::prepare_with(database,root,review_id,input,sessions,&|agent,parent,turn,scope,records|observe_worker(root,agent,parent,turn,scope,records))
    }

    pub(in crate::codex_hook_entrypoint) fn prepare_with(
        database:&Path,root:&RootContext<'_>,review_id:&str,input:&[u8],sessions:PathBuf,observer:&HostObserver<'_>,
    )->EntryResult<Self> {
        let snapshot=ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database,root.cycle_id)?;
        let records=snapshot.records();
        let existing=records.iter().find(|row|row.source().record_id()==review_id);
        if existing.is_some_and(|row|row.source().payload()!=input){return Err("준비된 복구의 재전달에서 원래 입력이 바뀌었습니다".into());}
        let replay=existing.is_some();
        let mut prepared=Self{records:records.to_vec(),input_hash:Sha256Digest::of_payload(input),review_id:review_id.into(),
            cycle:root.cycle_id.into(),root_logical:root.logical_id.into(),target:None,observation:None,sessions,replay};
        if replay || snapshot.state().is_terminal(){return Ok(prepared);}
        let view=DelegatedLifecycleService::project_snapshot(records,snapshot.state())?;
        let bound=match &view {
            DurableDelegatedLifecycleView::RuntimeBound(bound)=>bound,
            DurableDelegatedLifecycleView::FollowupPending(p) if p.pre().is_some() || p.interruption_id().is_some()=>p.bound(),
            _=>return Ok(prepared),
        };
        let pending=if let DurableDelegatedLifecycleView::FollowupPending(p)=&view {
            if p.pre().is_none() && p.interrupted_pre_id().is_some() {
                Some(ody_application::services::delegated_lifecycle_service::followup::observed(records)?.into_iter()
                    .find(|prior|prior.pre().map(|pre|pre.record_id())==p.interrupted_pre_id()).ok_or("준비된 복구에서 원래 후속 지시를 찾을 수 없습니다")?)
            }else{Some(p.clone())}
        }else{None};
        let injection=records.iter().find(|row|row.source().record_id()==bound.reservation().injection_record_id()).ok_or("준비된 복구에 지시가 없습니다")?.source();
        let pre=records.iter().find(|row|matches!(row.action(),Some(PersistedCycleAction::DelegatedDispatch(action)) if action.boundary().phase()==DelegatedDispatchPhase::PreToolUse)
            && row.source().related_source_record_ids().first().is_some_and(|id|id==injection.record_id())).ok_or("준비된 복구에 원래 Pre가 없습니다")?.source();
        let post=records.iter().find(|row|matches!(row.action(),Some(PersistedCycleAction::DelegatedDispatch(action)) if action.boundary().phase()==DelegatedDispatchPhase::PostToolUse)
            && row.source().related_source_record_ids()==[pre.record_id()]).ok_or("준비된 복구에 원래 Post가 없습니다")?.source();
        // Native actual completion always precedes a liveness observation. Preparing
        // must not incorporate it or append any canonical recovery effect.
        let (completed,unfinished)=ody_project_system::codex_return_source::select_with_pending(&ReturnSourceRequest{
            sessions_root:&prepared.sessions,injection_source:injection,pre,post,
            observed_agent_id:None,observed_turn_id:None,observed_agent_type:None,
            followup_pre:pending.as_ref().and_then(|p|p.pre()),followup_post:pending.as_ref().and_then(|p|p.post()),
        })?;
        if completed.is_some(){return Ok(prepared);}
        let Some((agent,turn))=unfinished else{return Ok(prepared)};
        if agent!=bound.runtime_agent_id(){return Err("준비된 복구가 원래 담당과 다릅니다".into());}
        let scope=wait_observation::scope_for_view(&view).ok_or("준비된 복구에 실행 범위가 없습니다")?;
        prepared.observation=Some(observer(&agent,bound.runtime_session_id(),&turn,&scope,records));
        prepared.target=Some((agent,bound.runtime_session_id().into(),turn,scope));
        Ok(prepared)
    }

    pub(crate) fn validate_before_effect(&self,database:&Path,cycle:&str,input:&[u8])->EntryResult<()> {
        if cycle!=self.cycle || Sha256Digest::of_payload(input)!=self.input_hash{return Err("준비된 복구의 식별 정보 또는 입력이 바뀌었습니다".into());}
        let current=ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database,cycle)?;
        if current.records()!=self.records {return Err("실행 전에 준비된 복구의 head가 바뀌었습니다; 관측을 폐기했습니다".into());}
        if ControlBoundaryService::recovery_authority_from_snapshot(current.records())?.root_logical_agent_id()!=self.root_logical {
            return Err("준비된 복구의 root가 바뀌었습니다".into());
        }
        Ok(())
    }

    pub(in crate::codex_hook_entrypoint) fn apply(&self,database:&Path,root:&RootContext<'_>)->EntryResult<String> {
        if root.cycle_id!=self.cycle || root.logical_id!=self.root_logical{return Err("준비된 복구를 적용할 root가 다릅니다".into());}
        let current=ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database,root.cycle_id)?;
        let review=current.records().iter().find(|row|row.source().record_id()==self.review_id).ok_or("준비된 복구에 저장된 RootReview가 없습니다")?;
        if Sha256Digest::of_payload(review.source().payload())!=self.input_hash{return Err("저장된 RootReview가 준비된 입력과 다릅니다".into());}
        // An exact replay reports the original receipt. It cannot spend another
        // native/host read or apply a newly arrived effect under the old admission.
        if self.replay{return Ok(String::new());}
        let observer=|agent:&str,parent:&str,turn:&str,scope:&str,_:&[StoredCanonicalSource]|{
            if self.target.as_ref()==Some(&(agent.into(),parent.into(),turn.into(),scope.into())) {
                if let Some(receipt)=&self.observation{return receipt.clone();}
            }
            ObservationReceipt{outcome:ObservationOutcome::StaleDiscarded,recording:ObservationRecording::Unstored{error:"준비된 대상이 현재 원래 실행과 다릅니다".into()},
                attempts_used:0,replayed:false,from_prior_invocation:false}
        };
        // Native completion is read again first by the existing consumer, so a late
        // original result wins over the already prepared host observation.
        prepare_recovery_with_observation(database,root,&self.sessions,self.observation.as_ref().map(|_|&observer as &HostObserver<'_>))
    }
}
