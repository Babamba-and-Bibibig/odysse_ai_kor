//! Supplementary result delivery. Preparation is read-only; flush precedes receipt.
use super::*;
use ody_application::services::{raw_evidence_read_service::RawEvidenceReadService,raw_evidence_write_service::RawEvidenceWriteService};
use ody_domain::raw_evidence::{RawEvidenceInput,RawEvidenceRecord};
use ody_evidence_db::development_trace::{sqlite_raw_evidence_reader::SqliteRawEvidenceReader,sqlite_raw_evidence_writer::SqliteRawEvidenceWriter};

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    schema:u8, request_id:String, request_hash:String, final_hash:Option<String>,
    scope:String, fingerprint:String, successful:bool,
    input_hash:String, response_hash:String,
}

pub(in crate::codex_hook_entrypoint) struct PreparedNotice {
    root:PathBuf, request:ObservationRequest, request_hash:String, final_hash:Option<String>,
    scope:String, fingerprint:String, successful:bool, input_hash:String,
    pub(in crate::codex_hook_entrypoint) text:String,
}

fn scope(request:&ObservationRequest)->String {
    Sha256Digest::of_payload(json!([request.identity.installation_id,request.identity.cycle_id,
        request.session_id,request.identity.execution_scope,request.identity.read]).to_string().as_bytes()).to_string()
}

fn read_finished(reader:&RawEvidenceReadService,request:&ObservationRequest)->EntryResult<Option<(query::Finished,String)>> {
    let Some(row)=reader.show_cycle_event(&request.identity.cycle_id,&format!("{}-finished",request.request_id))?
        else {return Ok(None)};
    store::validate_row(&row,request,"-finished",FINISH_KIND)?;
    let body:Value=serde_json::from_str(&row.body)?;
    if body["schema"]!=1 || body["request_id"]!=request.request_id {
        return Err("관측 알림의 최종 기록 식별 정보가 다릅니다".into());
    }
    let finished:query::Finished=serde_json::from_value(body["data"].clone())?;
    if finished.attempts_used>if request.background(){3}else{1} {
        return Err("관측 알림의 시도 횟수가 다릅니다".into());
    }
    Ok(Some((finished,Sha256Digest::of_payload(row.body.as_bytes()).to_string())))
}

fn state(outcome:Option<&ObservationOutcome>)->(String,bool) {
    let Some(outcome)=outcome else {
        return (Sha256Digest::of_payload(b"foreground_observation_pending").to_string(),false);
    };
    let successful=matches!(outcome,ObservationOutcome::Observed{..});
    // Item counts, response sizes and Running/ApprovalWait are not repeated
    // diagnostics. Their original observations remain stored independently.
    let value=if successful {json!({"status":"observed"})} else {
        match outcome {
            ObservationOutcome::InvalidEvidence{reason,..}=>json!({"status":"invalid_evidence","reason":reason}),
            _=>serde_json::to_value(outcome).expect("observation outcome is JSON"),
        }
    };
    (Sha256Digest::of_payload(value.to_string().as_bytes()).to_string(),successful)
}

fn delivery_metadata(request:&ObservationRequest,scope:&str)->String {
    json!({"producer":"host_observation","installation_id":request.identity.installation_id,
        "session_id":request.session_id,"notice_scope":scope}).to_string()
}

fn validate_delivery(reader:&RawEvidenceReadService,row:&RawEvidenceRecord,expected_scope:&str)->EntryResult<Delivery> {
    let delivery:Delivery=serde_json::from_str(&row.body)?;
    let request_row=reader.show_cycle_event(&row.cycle_id,&delivery.request_id)?
        .ok_or("관측 전달 기록에 원래 요청이 없습니다")?;
    let request=store::decode_request(&request_row)?;
    let (fingerprint,successful)=if let Some(expected)=&delivery.final_hash {
        let (finished,hash)=read_finished(reader,&request)?.ok_or("전달된 최종 관측이 없습니다")?;
        if &hash!=expected {return Err("전달된 관측의 최종 기록 해시가 다릅니다".into());}
        state(Some(&finished.outcome))
    } else {
        if delivery.schema!=2 || request.background(){return Err("전경의 지연 알림만 최종 관측을 생략할 수 있습니다".into());}
        state(None)
    };
    let expected_event=if delivery.schema==1 {format!("{}-notice-{}",request.request_id,delivery.input_hash)}
        else {format!("{}-notice-{}-{}",request.request_id,delivery.input_hash,delivery.fingerprint)};
    if !matches!(delivery.schema,1|2) || delivery.scope!=expected_scope || scope(&request)!=expected_scope
        || row.kind_raw!=NOTICE_KIND || row.summary!=expected_scope || row.event_id!=expected_event
        || row.role_name.as_deref()!=Some("Unconfirmed") || row.user_turn_id.as_deref()!=Some(request.identity.read.turn_id.as_str())
        || row.metadata_json_raw!=delivery_metadata(&request,expected_scope)
        || row.content_hash.as_deref()!=Some(Sha256Digest::of_payload(row.body.as_bytes()).to_string().as_str())
        || delivery.request_hash!=Sha256Digest::of_payload(request_row.body.as_bytes()).to_string()
        || delivery.fingerprint!=fingerprint || delivery.successful!=successful
        || [&delivery.input_hash,&delivery.response_hash].iter().any(|hash|hash.len()!=64 || !hash.bytes().all(|b|b.is_ascii_hexdigit()))
    {return Err("관측 전달의 출처 또는 원래 결과가 다릅니다".into());}
    Ok(delivery)
}

pub(in crate::codex_hook_entrypoint) fn prepare_hook_notice(args:&[String],input:&CodexHookInput)->EntryResult<Option<PreparedNotice>> {
    // No supplementary read/delivery work on the host's short interrupt path.
    if input.event_name()=="Interrupt" {return Ok(None);}
    let options=CliOptions::parse(args)?;
    let root=resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
    let root=root.as_path();
    let target=ProjectCodexHookManager::new(root)?.resolve_dispatch_target()?;
    prepare(root,target.installation_id(),input.runtime_session_id(),&Sha256Digest::of_payload(input.raw()).to_string())
}

pub(in crate::codex_hook_entrypoint) fn prepare(root:&Path,installation:&str,session:&str,input_hash:&str)->EntryResult<Option<PreparedNotice>> {
    let path=root.join(".xavi/development_trace.sqlite3");
    if !path.try_exists()? {return Ok(None);}
    let reader=RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?);
    let mut cursor=0;
    loop {
        let rows=reader.host_observation_notice_requests(installation,session,cursor,100)?;
        if rows.is_empty(){return Ok(None);}
        for row in rows {
            cursor=row.row_id;
            let request=store::decode_request(&row)?;
            if request.identity.installation_id!=installation || request.session_id!=session {
                return Err("관측 알림이 다른 설치 또는 세션에 속합니다".into());
            }
            let finished=read_finished(&reader,&request)?;
            let final_hash=finished.as_ref().map(|(_,hash)|hash.clone());
            let outcome=finished.as_ref().map(|(value,_)|&value.outcome);
            if outcome.is_none(){continue;}
            let scope=scope(&request);
            let (fingerprint,successful)=state(outcome);
            let previous=reader.latest_cycle_summary(&request.identity.cycle_id,NOTICE_KIND,&scope,None)?
                .map(|row|validate_delivery(&reader,&row,&scope)).transpose()?;
            if previous.as_ref().is_some_and(|prior|prior.fingerprint==fingerprint)
                || (successful && previous.is_none()) {continue;}
            let purpose=match request.identity.read.purpose {
                ObservationPurpose::Activity=>"부가 활동 기록 수집",
                ObservationPurpose::WorkerStatus=>"담당 상태 조회",
                ObservationPurpose::RootLineage=>"root 계보 조회",
                ObservationPurpose::ResumeCheck=>"후속 실행 근거 조회",
            };
            let text=if successful {
                format!("Ody {purpose} 재확인 성공. 이전 미확인 기록은 보존하며 작업 완료·새 실행 권한을 뜻하지 않습니다")
            }else{
                let state=match outcome {
                    None=>"조회 결과 대기",
                    Some(ObservationOutcome::NoMatchingEvidence)=>"일치 근거 없음",
                    Some(ObservationOutcome::Unavailable{..})=>"조회 또는 기록 미확인",
                    Some(ObservationOutcome::InvalidEvidence{..})=>"자료 검증 실패",
                    Some(ObservationOutcome::Cancelled{..})=>"조회 취소",
                    Some(ObservationOutcome::StaleDiscarded)=>"원래 대상 변경",
                    Some(ObservationOutcome::Observed{..})=>unreachable!(),
                };
                format!("Ody {purpose}: {state}. 원래 작업의 실패·완료·중단을 뜻하지 않으며 기존 반환 수신과 허용된 대기는 유지합니다")
            };
            return Ok(Some(PreparedNotice{root:root.to_owned(),request,
                request_hash:Sha256Digest::of_payload(row.body.as_bytes()).to_string(),final_hash,
                scope,fingerprint,successful,input_hash:input_hash.into(),text}));
        }
    }
}

impl PreparedNotice {
    pub(in crate::codex_hook_entrypoint) fn decorate(&self,encoded:&[u8])->EntryResult<Vec<u8>> {
        let mut value:Value=serde_json::from_slice(encoded)?;
        let previous=value.get("systemMessage").and_then(Value::as_str);
        value["systemMessage"]=json!(match previous {
            Some(text) if !text.is_empty()=>format!("{text}\n{}",self.text),
            _=>format!("[Ody] 관측 상태 변경\n{}\n다음 행동: 원래 작업의 근거와 도착한 결과를 확인합니다.",self.text),
        });
        Ok(serde_json::to_vec(&value)?)
    }

    /// Caller must first successfully write AND flush the actual response.
    pub(in crate::codex_hook_entrypoint) fn acknowledge(&self,response:&[u8])->EntryResult<()> {
        let delivery=Delivery{schema:2,request_id:self.request.request_id.clone(),request_hash:self.request_hash.clone(),
            final_hash:self.final_hash.clone(),scope:self.scope.clone(),fingerprint:self.fingerprint.clone(),successful:self.successful,
            input_hash:self.input_hash.clone(),response_hash:Sha256Digest::of_payload(response).to_string()};
        let path=self.root.join(".xavi/development_trace.sqlite3");
        let event_id=format!("{}-notice-{}-{}",self.request.request_id,self.input_hash,self.fingerprint);
        RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&path)?).record(&RawEvidenceInput{
            event_id:event_id.clone(),cycle_id:self.request.identity.cycle_id.clone(),
            user_turn_id:Some(self.request.identity.read.turn_id.clone()),kind:NOTICE_KIND.into(),role_name:"Unconfirmed".into(),
            summary:self.scope.clone(),body:serde_json::to_string(&delivery)?,metadata_json:delivery_metadata(&self.request,&self.scope),received_at:captured_at()})?;
        let reader=RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?);
        let row=reader.show_cycle_event(&self.request.identity.cycle_id,&event_id)?
            .ok_or("관측 전달 기록을 다시 읽을 수 없습니다")?;
        validate_delivery(&reader,&row,&self.scope)?;
        Ok(())
    }
}
