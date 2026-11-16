//! Producer publication and read-only result access are separate entrypoints.
use super::*;
use ody_application::services::{canonical_evidence_service::CanonicalCycleSnapshot,
    selective_verification::managed::stored_result as objects};
pub(super) fn publish(database:&Path,snapshot:&CanonicalCycleSnapshot,injection_id:&str,_scope:&str,_limitations:&str)->Result<String>{
    let records=snapshot.records();
    let owner=records.iter().find(|r|r.source().record_id()==injection_id).ok_or("result instruction absent")?;
    let injection=ody_domain::canonical_delegation::CompleteDelegatedInjection::decode(owner.source().payload())?;
    if let Some(row)=objects::find(records,injection_id)? {return Ok(objects::short_return(&injection,row)?)}
    let seal=execution::status(records,&execution::run_id(&injection,execution::RESULT_CHECK))?.ok_or("result not sealed")?;
    let binding=records.iter().find(|r|r.source().record_id()==seal.binding_record_id).ok_or("result binding absent")?;
    let (scope,limitations)=objects::explanations(&injection,records)?;
    let payload=managed::result(&injection,records,&scope,&limitations)?;
    let writer=CanonicalEvidenceService::new(CanonicalEvidenceStoreFactory.open_existing(database)?);
    execution::append(&writer,records,snapshot.state(),owner,binding,execution::RESULT_OBJECT_CHECK,
        Event::ResultPublished{payload},&timestamp()?)?;
    let latest=CanonicalEvidenceStoreFactory.load_snapshot(database,injection.cycle_id())?;
    let row=objects::find(latest.records(),injection_id)?.ok_or("published result not readable")?;
    Ok(objects::short_return(&injection,row)?)
}
pub(crate) fn validate_options(options:&CliOptions)->Result<()> {
    options.ensure_only(&["repo-root","cycle-id","injection-record-id","offset","max-bytes","sha256","check-id","format","read-session","read-boundary"])?;
    options.required_non_blank("repo-root")?; options.required_non_blank("cycle-id")?;
    options.required_non_blank("injection-record-id")?;
    match options.value("format") {
        None | Some("page") => {},
        Some("full" | "checks") if options.value("offset").is_none() && options.value("max-bytes").is_none() && options.value("check-id").is_none() => {},
        _ => return Err("result format requires page, full or checks; full/checks cannot select a page or check".into()),
    }
    Ok(())
}
pub(super) fn read(options:&CliOptions)->Result<()> {
    validate_options(options)?;
    let roots=crate::project_context::resolve_project_roots(options.required_non_blank("repo-root")?)?;
    let cycle=options.required_non_blank("cycle-id")?;
    if !cycle.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_')) {return Err("invalid cycle identity".into())}
    let database=roots.bootstrap_root().as_path().join(".xavi/cycles").join(cycle).join("canonical.sqlite3");
    let snapshot=CanonicalEvidenceStoreFactory.load_snapshot(&database,cycle)?;
    let authority=ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    if Path::new(authority.repository_root())!=roots.project_root().as_path() {return Err("result workspace differs".into())}
    let owner=snapshot.records().iter().find(|r|r.source().record_id()==options.required_non_blank("injection-record-id").unwrap_or(""))
        .ok_or("result instruction absent")?;
    let injection=ody_domain::canonical_delegation::CompleteDelegatedInjection::decode(owner.source().payload())?;
    let row=objects::find(snapshot.records(),owner.source().record_id())?.ok_or("immutable result absent; no execution or reconstruction performed")?;
    let offset:usize=options.value("offset").unwrap_or("0").parse()?;
    let max_bytes:usize=options.value("max-bytes").unwrap_or("4096").parse()?;
    let reuse=match (options.value("read-session"),options.value("read-boundary"),options.value("format").unwrap_or("page")) {
        (Some(session),Some(boundary),"page")=>crate::read_reuse::Delivery::prepare(roots.bootstrap_root().as_path(),session,boundary,
            json!({"kind":"verification-result","cycle":cycle,"record":row.source().record_id(),
                "offset":offset,"max_bytes":max_bytes,
                "check_id":options.value("check-id"),"expected_sha256":options.value("sha256")}),row.source().envelope_hash().to_string())
            .map(Some).unwrap_or_else(|error|{eprintln!("Ody 결과 조회 재사용 생략: {error}");None}),
        _=>None,
    };
    if let Some(cache)=&reuse {match cache.replay(&mut std::io::stdout().lock()) {
        Ok(true)=>return Ok(()),Ok(false)=>{},Err(error)=>eprintln!("Ody 결과 조회 재사용 생략: {error}")}}
    if options.value("check-id").is_none() && max_bytes>0 && max_bytes<=65536
        && let Some(cache)=&reuse {
        match cache.range_replay(offset,max_bytes) {
            Ok(Some(mut reused)) => {
                if options.value("sha256").is_some_and(|expected|Some(expected)!=reused["sha256"].as_str()) {return Err("result hash differs".into())}
                let mut commands=Vec::new();
                for range in reused["unread_ranges"].as_array().ok_or("unread ranges absent")? {
                    let mut argv=vec![crate::project_context::current_executable()?.display().to_string(),"verification".into(),"read-result".into(),
                        "--repo-root".into(),roots.bootstrap_root().as_path().display().to_string(),"--cycle-id".into(),cycle.into(),
                        "--injection-record-id".into(),owner.source().record_id().into(),"--offset".into(),range["offset"].to_string(),
                        "--max-bytes".into(),range["max_bytes"].to_string(),"--sha256".into(),reused["sha256"].as_str().ok_or("range digest absent")?.into()];
                    for key in ["read-session","read-boundary"] {if let Some(value)=options.value(key){argv.extend([format!("--{key}"),value.into()]);}}
                    commands.push(argv);
                }
                reused["unread_argv"]=json!(commands);
                use std::io::Write;
                let mut stdout=std::io::stdout().lock();writeln!(stdout,"{reused}")?;stdout.flush()?;return Ok(());
            }
            Ok(None)=>{},Err(error)=>eprintln!("Ody 겹친 구간 재사용 생략: {error}"),
        }
    }
    let payload=objects::payload(&injection,row)?;
    if options.value("sha256").is_some_and(|expected|expected!=Sha256Digest::of_payload(payload.as_bytes()).to_string()) {return Err("result hash differs".into())}
    let mut output=if options.value("format")==Some("full") {
        objects::export(&injection,row)?
    } else if options.value("format")==Some("checks") {
        let matrix=injection.decode_stage8_check_matrix_return(payload.as_bytes())?;
        use ody_domain::canonical_delegation::Stage8CheckState;
        let checks=matrix.rows().iter().map(|item|json!({"id":item.check_id(),"status":match item.state() {
            Stage8CheckState::Pass=>"PASS",Stage8CheckState::Fail=>"FAIL",Stage8CheckState::Unrun=>"UNRUN",
        }})).collect::<Vec<_>>();
        json!({"result_record_id":row.source().record_id(),"sha256":Sha256Digest::of_payload(payload.as_bytes()).to_string(),"checks":checks})
    } else if let Some(check)=options.value("check-id") {
        let matrix=injection.decode_stage8_check_matrix_return(payload.as_bytes())?;
        let detail:serde_json::Value=serde_json::from_slice(matrix.detailed_raw_evidence())?;
        let selected=detail["checks"].as_array().and_then(|checks|checks.iter().find(|item|item["id"]==check)).ok_or("check absent from result")?;
        json!({"result_record_id":row.source().record_id(),"sha256":Sha256Digest::of_payload(payload.as_bytes()).to_string(),"check":selected})
    } else {
        objects::page(&injection,row,offset,max_bytes)?
    };
    if output["done"] == false {
        let mut next=vec![crate::project_context::current_executable()?.display().to_string(),"verification".into(),"read-result".into(),
            "--repo-root".into(),roots.bootstrap_root().as_path().display().to_string(),"--cycle-id".into(),cycle.into(),
            "--injection-record-id".into(),owner.source().record_id().into(),"--offset".into(),output["next_offset"].to_string(),
            "--max-bytes".into(),max_bytes.to_string(),"--sha256".into(),output["sha256"].as_str().ok_or("page digest missing")?.into()];
        for key in ["read-session","read-boundary"] {if let Some(value)=options.value(key){next.extend([format!("--{key}"),value.into()]);}}
        output["next_argv"]=json!(next);
    }
    use std::io::Write;
    let encoded=format!("{output}\n");let mut stdout=std::io::stdout().lock();stdout.write_all(encoded.as_bytes())?;stdout.flush()?;
    if let Some(cache)=reuse {if let Err(error)=cache.delivered(encoded.as_bytes()){eprintln!("Ody 결과 조회 영수증 생략: {error}");}}
    Ok(())
}
