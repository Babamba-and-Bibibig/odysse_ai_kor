//! Full results are immutable canonical evidence; return text only names that evidence.
use super::execution::{self, Event};
use crate::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_domain::{canonical_delegation::CompleteDelegatedInjection, canonical_evidence::Sha256Digest};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::borrow::Cow;
type Result<T> = std::result::Result<T, String>;
const HEADER: &str = "ODY_STAGE8_RESULT_REFERENCE_V1";
const SCHEMA: &str = "ody.stage8-result-reference.v1";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    schema: String, cycle_id: String, stage: u8, attempt: u64,
    injection_record_id: String, result_record_id: String,
    envelope_sha256: String, payload_sha256: String, byte_length: usize,
}
/// Selects one instruction's immutable object; never regenerates missing explanations.
pub fn find<'a>(records: &'a [StoredCanonicalSource], injection_id: &str) -> Result<Option<&'a StoredCanonicalSource>> {
    let mut found=None;
    for row in records.iter().filter(|r| execution::is_record(r)) {
        let data=execution::decode(row)?;
        if data.injection_record_id==injection_id && matches!(data.event,Event::ResultPublished{..}) {
            if found.is_some() { return Err("ambiguous immutable result".into()); }
            found=Some(row);
        }
    }
    Ok(found)
}
/// Returns exact stored bytes, checking the instruction and canonical producer metadata.
pub fn payload(injection: &CompleteDelegatedInjection, row: &StoredCanonicalSource) -> Result<String> {
    if !execution::is_record(row) { return Err("not a verification result object".into()); }
    let data=execution::decode(row)?;
    if row.source().cycle_id()!=injection.cycle_id()
        || row.source().stage()!=injection.attempt().stage()
        || data.run_id!=execution::run_id(injection,execution::RESULT_OBJECT_CHECK)
        || data.check_id!=execution::RESULT_OBJECT_CHECK {
        return Err("result belongs to another cycle or attempt".into());
    }
    match data.event {Event::ResultPublished{payload}=>Ok(payload), _=>Err("result not published".into())}
}
/// Explanations come from the pre-seal record, never from a later retry's arguments.
pub fn explanations(injection:&CompleteDelegatedInjection,records:&[StoredCanonicalSource])->Result<(String,String)> {
    let metadata=execution::status(records,&execution::run_id(injection,execution::RESULT_METADATA_CHECK))?;
    Ok(match metadata.as_ref().map(|r| &r.event) {
        Some(Event::ResultMetadata { scope,limitations }) => (scope.clone(),limitations.clone()),
        _ => ("Original scope was not preserved by this historical seal.".into(),
            "Original limitations were not preserved by this historical seal; no reconstruction or rerun was performed.".into()),
    })
}
/// Program-generated short return, emitted only after the object is saved.
pub fn short_return(injection: &CompleteDelegatedInjection, row: &StoredCanonicalSource) -> Result<String> {
    let body=payload(injection,row)?; let data=execution::decode(row)?;
    let reference=Reference {schema:SCHEMA.into(),cycle_id:injection.cycle_id().into(),stage:8,
        attempt:injection.attempt().sequence().get(),injection_record_id:data.injection_record_id,
        result_record_id:row.source().record_id().into(),envelope_sha256:row.source().envelope_hash().to_string(),
        payload_sha256:Sha256Digest::of_payload(body.as_bytes()).to_string(),byte_length:body.len()};
    Ok(format!("{}\n{HEADER}\n{}",injection.delegated_return_correlation_line(),serde_json::to_string(&reference).map_err(|e|e.to_string())?))
}
/// Recognize the wire format even when a declared object's hash or content is invalid.
pub fn is_reference(bytes: &[u8]) -> bool {
    bytes.split(|b| *b == b'\n').nth(1) == Some(HEADER.as_bytes())
}

/// Resolves a reference in the caller's verified canonical prefix. Inline legacy bytes remain unchanged.
pub fn resolve<'a>(injection: &CompleteDelegatedInjection, bytes: &'a [u8], records: &[StoredCanonicalSource]) -> Result<Cow<'a,[u8]>> {
    let Ok(text)=std::str::from_utf8(bytes) else {return Ok(Cow::Borrowed(bytes))};
    let mut lines=text.splitn(3,'\n'); let correlation=lines.next();
    if lines.next()!=Some(HEADER) {return Ok(Cow::Borrowed(bytes))}
    if correlation!=Some(injection.delegated_return_correlation_line().as_str()) {return Err("result correlation differs".into())}
    let reference:Reference=serde_json::from_str(lines.next().ok_or("missing result reference")?).map_err(|e|e.to_string())?;
    let row=records.iter().find(|r|r.source().record_id()==reference.result_record_id).ok_or("result object absent")?;
    let owner=records.iter().find(|r|r.source().record_id()==reference.injection_record_id).ok_or("result instruction absent")?;
    if owner.source().payload()!=injection.encode() || reference.schema!=SCHEMA
        || reference.cycle_id!=injection.cycle_id() || reference.stage!=8
        || reference.attempt!=injection.attempt().sequence().get()
        || reference.envelope_sha256!=row.source().envelope_hash().to_string()
        || execution::decode(row)?.injection_record_id!=reference.injection_record_id {
        return Err("result reference identity differs".into())
    }
    let body=payload(injection,row)?;
    if reference.byte_length!=body.len() || reference.payload_sha256!=Sha256Digest::of_payload(body.as_bytes()).to_string() {
        return Err("result payload length or hash differs".into())
    }
    Ok(Cow::Owned(body.into_bytes()))
}
/// UTF-8 byte pages with a whole-object digest; no execution, writes, or current-input capture.
pub fn export(injection:&CompleteDelegatedInjection,row:&StoredCanonicalSource)->Result<Value>{
    let body=payload(injection,row)?;
    Ok(json!({"schema":"ody.stage8-result-export.v1","result_record_id":row.source().record_id(),
        "envelope_sha256":row.source().envelope_hash().to_string(),"sha256":Sha256Digest::of_payload(body.as_bytes()).to_string(),
        "byte_length":body.len(),"text":body}))
}
/// UTF-8 byte pages with a whole-object digest; no execution or reconstruction.
pub fn page(injection:&CompleteDelegatedInjection,row:&StoredCanonicalSource,offset:usize,max_bytes:usize)->Result<Value>{
    let body=payload(injection,row)?;
    if offset>body.len() || !body.is_char_boundary(offset) || max_bytes==0 || max_bytes>65536 {return Err("invalid result page range".into())}
    let mut end=offset.saturating_add(max_bytes).min(body.len());
    while !body.is_char_boundary(end) {end-=1;}
    if end==offset && offset<body.len() {return Err("page too small for UTF-8 character".into())}
    Ok(json!({"schema":"ody.stage8-result-page.v1","result_record_id":row.source().record_id(),
        "envelope_sha256":row.source().envelope_hash().to_string(),"sha256":Sha256Digest::of_payload(body.as_bytes()).to_string(),
        "byte_length":body.len(),"offset":offset,"next_offset":end,"done":end==body.len(),"text":&body[offset..end]}))
}
