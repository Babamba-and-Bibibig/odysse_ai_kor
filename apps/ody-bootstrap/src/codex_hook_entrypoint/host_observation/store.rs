//! Exact immutable raw events; an append replay never grants another read attempt.
use super::*;
use ody_application::services::{raw_evidence_read_service::RawEvidenceReadService,raw_evidence_write_service::RawEvidenceWriteService};
use ody_domain::raw_evidence::{RawEvidenceAppend,RawEvidenceInput,RawEvidenceRecord};
use ody_evidence_db::development_trace::{sqlite_raw_evidence_reader::SqliteRawEvidenceReader,sqlite_raw_evidence_writer::SqliteRawEvidenceWriter};

pub(super) struct Store {
    write:RawEvidenceWriteService<SqliteRawEvidenceWriter>,
    read:RawEvidenceReadService,
}
impl Store {
    pub(super) fn contains_request(&self,request:&ObservationRequest)->EntryResult<bool> {
        Ok(self.read.show_cycle_event(&request.identity.cycle_id,&request.request_id)?.is_some())
    }
    pub(super) fn open(root:&Path)->EntryResult<Self> {
        let path=root.join(".xavi/development_trace.sqlite3");
        let writer=SqliteRawEvidenceWriter::open(&path)?;
        let read=RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?);
        Ok(Self{write:RawEvidenceWriteService::new(writer),read})
    }
    pub(super) fn prepare(&self,candidate:&ObservationRequest)->EntryResult<ObservationRequest> {
        candidate.validate()?;
        if let Some(row)=self.read.show_cycle_event(&candidate.identity.cycle_id,&candidate.request_id)? {
            let stored=decode_request(&row)?;
            if stored.identity!=candidate.identity {return Err("호스트 관측 요청의 식별 정보가 충돌합니다".into());}
            return Ok(stored);
        }
        self.write.record(&event(candidate,"",REQUEST_KIND,serde_json::to_value(candidate)?)?)?;
        // A concurrent differing snapshot is a conflict for this call. It must
        // not hide an untyped storage failure or authorize another execution.
        let Some(row)=self.read.show_cycle_event(&candidate.identity.cycle_id,&candidate.request_id)? else {
            return Err("호스트 관측 요청을 다시 읽을 수 없습니다".into());
        };
        let stored=decode_request(&row)?;
        if stored.identity!=candidate.identity {return Err("다시 읽은 호스트 관측 요청의 식별 정보가 다릅니다".into());}
        Ok(stored)
    }
    pub(super) fn get(&self,request:&ObservationRequest,suffix:&str,kind:&str)->EntryResult<Option<Value>> {
        let Some(row)=self.read.show_cycle_event(&request.identity.cycle_id,&format!("{}{suffix}",request.request_id))? else{return Ok(None)};
        validate_row(&row,request,suffix,kind)?;
        let body:Value=serde_json::from_str(&row.body)?;
        if body["request_id"]!=request.request_id || body["schema"]!=1 {return Err("호스트 관측 사건 본문이 요청과 다릅니다".into());}
        body.get("data").cloned().map(Some).ok_or_else(||"호스트 관측 사건에 데이터가 없습니다".into())
    }
    pub(super) fn put(&self,request:&ObservationRequest,suffix:&str,kind:&str,data:Value)->EntryResult<RawEvidenceAppend> {
        self.write.record(&event(request,suffix,kind,json!({"schema":1,"request_id":request.request_id,"data":data}))?)
    }
}
fn metadata(request:&ObservationRequest)->String {
    json!({"producer":"host_observation","installation_id":request.identity.installation_id,"request_id":request.request_id}).to_string()
}
fn event(request:&ObservationRequest,suffix:&str,kind:&str,body:Value)->EntryResult<RawEvidenceInput> {
    Ok(RawEvidenceInput{event_id:format!("{}{suffix}",request.request_id),cycle_id:request.identity.cycle_id.clone(),
        user_turn_id:Some(request.identity.read.turn_id.clone()),kind:kind.into(),role_name:"Unconfirmed".into(),
        summary:kind.into(),body:serde_json::to_string(&body)?,metadata_json:metadata(request),received_at:captured_at()})
}
pub(super) fn validate_row(row:&RawEvidenceRecord,request:&ObservationRequest,suffix:&str,kind:&str)->EntryResult<()> {
    if row.event_id!=format!("{}{suffix}",request.request_id) || row.cycle_id!=request.identity.cycle_id
        || row.user_turn_id.as_deref()!=Some(request.identity.read.turn_id.as_str()) || row.kind_raw!=kind
        || row.role_name.as_deref()!=Some("Unconfirmed") || row.metadata_json_raw!=metadata(request)
        || row.content_hash.as_deref()!=Some(Sha256Digest::of_payload(row.body.as_bytes()).to_string().as_str())
    {return Err("저장된 호스트 관측의 출처 또는 내용 해시가 다릅니다".into());}
    Ok(())
}
pub(super) fn decode_request(row:&RawEvidenceRecord)->EntryResult<ObservationRequest> {
    let request:ObservationRequest=serde_json::from_str(&row.body)?;
    request.validate()?;validate_row(row,&request,"",REQUEST_KIND)?;Ok(request)
}
