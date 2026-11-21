//! One observation coordinator; no workflow state, authority, or task timeout.
use super::*;
pub(super) use ody_project_system::host_observation_process::{ObservationOutcome, ObservationPurpose};
use ody_project_system::host_observation_process::{ObservationReadRequest, ObservationProcessResult};
use serde::{Serialize,Deserialize};
use serde_json::{Value,json};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::time::{Duration,Instant};

mod store;
mod query;
mod background;
mod notice;
pub(super) use notice::{prepare_hook_notice,prepare as prepare_notice};
pub(super) use background::{register_collection,drain_collection,prepare_collection};

const REQUEST_KIND:&str="HostObservationRequestedV1";
const START_KIND:&str="HostObservationAttemptStartedV1";
const ATTEMPT_KIND:&str="HostObservationAttemptFinishedV1";
const FINISH_KIND:&str="HostObservationFinishedV1";
const NOTICE_KIND:&str="HostObservationNoticeDeliveredV1";

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ObservationIdentity {
    pub origin_id:String,
    pub installation_id:String,
    pub cycle_id:String,
    pub execution_scope:String,
    pub read:ObservationReadRequest,
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ObservationRequest {
    pub schema:u8,
    pub request_id:String,
    pub identity:ObservationIdentity,
    pub session_id:String,
    pub first_snapshot:Value,
    pub collection:Option<Value>,
    pub received_at:String,
}

impl ObservationRequest {
    pub(super) fn new(identity:ObservationIdentity, session_id:String, first_snapshot:Value, collection:Option<Value>)->EntryResult<Self> {
        let request_id=identity.id()?;
        let request=Self{schema:1,request_id,identity,session_id,first_snapshot,collection,received_at:captured_at()};
        request.validate()?;Ok(request)
    }
    fn validate(&self)->EntryResult<()> {
        self.identity.read.validate()?;
        if self.schema!=1 || self.request_id!=self.identity.id()? || self.session_id.trim().is_empty()
            || self.received_at.trim().is_empty()
            || [&self.identity.origin_id,&self.identity.cycle_id,&self.identity.execution_scope].iter().any(|s|s.trim().is_empty())
            || Path::new(&self.identity.cycle_id).components().count()!=1
            || !matches!(Path::new(&self.identity.cycle_id).components().next(),Some(std::path::Component::Normal(_)))
            || self.identity.installation_id.len()!=64 || !self.identity.installation_id.bytes().all(|b|b.is_ascii_hexdigit())
        {return Err("호스트 관측 요청의 식별 정보가 유효하지 않습니다".into());}
        Ok(())
    }
    fn background(&self)->bool {self.identity.read.purpose==ObservationPurpose::Activity}
}
impl ObservationIdentity {
    fn id(&self)->EntryResult<String> {
        // Frozen identity excludes the head snapshot, arrival time and attempts.
        Ok(format!("host-observation-{}",Sha256Digest::of_payload(&serde_json::to_vec(self)?)))
    }
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub(super) enum ObservationRecording {
    Stored{request_ref:String,final_ref:Option<String>},
    Unstored{error:String},
}
#[derive(Clone,Debug)]
pub(super) struct ObservationReceipt {
    pub outcome:ObservationOutcome,
    pub recording:ObservationRecording,
    pub attempts_used:u8,
    pub replayed:bool,
    pub from_prior_invocation:bool,
}

impl ObservationReceipt {
    pub(super) fn current_evidence(self)->EntryResult<Value> {
        if self.from_prior_invocation {return Err("저장된 관측의 재전달은 새 효과를 허가할 수 없습니다; 새로운 실제 사건을 사용하세요".into());}
        if let ObservationRecording::Unstored{error}=&self.recording {return Err(format!("관측 기록 저장을 확인하지 못했습니다: {error}").into());}
        match self.outcome {
            ObservationOutcome::Observed{value}=>Ok(value),
            ObservationOutcome::NoMatchingEvidence=>Err("호스트 관측에 일치하는 근거가 없습니다".into()),
            ObservationOutcome::Unavailable{phase,cause,..}=>Err(format!("{phase} 단계에서 호스트 관측 불가: {cause}").into()),
            ObservationOutcome::InvalidEvidence{reason,..}=>Err(format!("호스트 관측이 유효하지 않습니다: {reason}").into()),
            ObservationOutcome::Cancelled{reason}=>Err(format!("호스트 관측이 취소됐습니다: {reason}").into()),
            ObservationOutcome::StaleDiscarded=>Err("호스트 관측 대상이 바뀌었습니다".into()),
        }
    }
}

#[derive(Default)]
struct ContextState {
    trigger:Option<(String,String)>,
    first_read:Option<Instant>,
    background_started:Option<Instant>,
    receipts:BTreeMap<String,ObservationReceipt>,
}
/// Explicitly belongs to one actual hook/protected command; clearing DB snapshots
/// does not renew its aggregate foreground budget or same-event observations.
#[derive(Default)]
pub(super) struct ObservationContext(RefCell<ContextState>);

impl ObservationContext {
    pub(super) fn set_hook_trigger(&self,input:&CodexHookInput)->EntryResult<()> {
        self.set_trigger(Sha256Digest::of_payload(input.raw()).to_string(),input.runtime_session_id().to_owned())
    }
    pub(super) fn set_trigger(&self,origin:String,session:String)->EntryResult<()> {
        let mut state=self.0.borrow_mut();
        match &state.trigger {
            Some(existing) if existing!=&(origin.clone(),session.clone())=>Err("관측 문맥은 서로 다른 실제 사건에 걸쳐 사용할 수 없습니다".into()),
            Some(_)=>Ok(()),None=>{state.trigger=Some((origin,session));Ok(())}
        }
    }
    pub(super) fn for_root(&self,root:&RootContext<'_>,purpose:ObservationPurpose,
        thread:&str,parent:Option<&str>,turn:&str,scope:&str,records:&[StoredCanonicalSource],
    )->ObservationReceipt {
        let prepared=(||->EntryResult<ObservationRequest>{
            let (origin_id,session_id)=self.0.borrow().trigger.clone().ok_or("관측에는 실제 훅 또는 보호 명령의 트리거가 필요합니다")?;
            let target=ProjectCodexHookManager::new(root.bootstrap_root)?.resolve_dispatch_target()?;
            let head=records.last().ok_or("관측에는 원래 canonical head가 필요합니다")?;
            ObservationRequest::new(ObservationIdentity{origin_id,installation_id:target.installation_id().into(),cycle_id:root.cycle_id.into(),
                execution_scope:scope.into(),read:ObservationReadRequest{version:1,purpose,thread_id:thread.into(),turn_id:turn.into(),parent_id:parent.map(str::to_owned)}},
                session_id,json!({"head_id":head.source().record_id(),"head_hash":head.source().envelope_hash().to_string(),
                    "head_order":head.order().get(),"root_logical_id":root.logical_id}),None)
        })();
        match prepared {
            Ok(request)=>self.observe(Path::new(root.bootstrap_root),request),
            Err(error)=>ObservationReceipt{outcome:ObservationOutcome::unavailable("unknown",error.to_string(),false),
                recording:ObservationRecording::Unstored{error:error.to_string()},attempts_used:0,replayed:false,from_prior_invocation:false},
        }
    }
    fn remaining(&self)->Duration {
        let mut state=self.0.borrow_mut();
        Duration::from_millis(2000).saturating_sub(state.first_read.get_or_insert_with(Instant::now).elapsed())
    }
    fn background_remaining(&self)->Duration {
        let mut state=self.0.borrow_mut();
        Duration::from_millis(10_000).saturating_sub(state.background_started.get_or_insert_with(Instant::now).elapsed())
    }
    pub(super) fn observe(&self, root:&Path, request:ObservationRequest)->ObservationReceipt {
        self.observe_owned(root,request,None)
    }
    fn observe_owned(&self,root:&Path,request:ObservationRequest,owner:Option<&query::ObservationLock>)->ObservationReceipt {
        let installation=request.identity.installation_id.clone();
        let cycle=request.identity.cycle_id.clone();
        self.observe_with_owner(root,request,owner,|request,budget,cancelled| {
            let started=Instant::now();
            let resolve=(||->EntryResult<PathBuf>{
                let target=ProjectCodexHookManager::new(root)?.resolve_dispatch_target()?;
                if target.installation_id()!=request.identity.installation_id {return Err("관측의 설치 정보가 바뀌었습니다".into());}
                Ok(target.executable_path().to_owned())
            })();
            match resolve {
                Ok(executable)=>{
                    let mut result=ody_project_system::host_observation_process::read_with_budget(&executable,&request.identity.read,budget.saturating_sub(started.elapsed()),cancelled);
                    if !request.background() && matches!(result.outcome,ObservationOutcome::Observed{..}) {
                        let current=(||->EntryResult<bool>{
                            let manager=ProjectCodexHookManager::new(root)?;
                            if manager.observe_user_stop_for_cycle(&request.identity.installation_id,&request.identity.cycle_id)?.is_some() {return Ok(false);}
                            let database=root.join(".xavi/cycles").join(&request.identity.cycle_id).join("canonical.sqlite3");
                            let snapshot=ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database,&request.identity.cycle_id)?;
                            Ok(snapshot.records().last().is_some_and(|head|
                                request.first_snapshot["head_id"]==head.source().record_id()
                                    && request.first_snapshot["head_hash"]==head.source().envelope_hash().to_string()))
                        })();
                        result.outcome=match current {Ok(true)=>result.outcome,Ok(false)=>ObservationOutcome::StaleDiscarded,
                            Err(error)=>ObservationOutcome::unavailable("select",error.to_string(),false)};
                    }
                    result
                },
                Err(error)=>ObservationProcessResult{outcome:ObservationOutcome::InvalidEvidence{reason:error.to_string(),source_sha256:None},
                    transport:None,
                    elapsed_ms:started.elapsed().as_millis() as u64,result_bytes:0,spawned:false,reaped:true},
            }
        },|| {
            ProjectCodexHookManager::new(root).and_then(|manager|manager.observe_user_stop_for_cycle(
                &installation,&cycle)).map_or(true,|stop|stop.is_some())
        })
    }
}
