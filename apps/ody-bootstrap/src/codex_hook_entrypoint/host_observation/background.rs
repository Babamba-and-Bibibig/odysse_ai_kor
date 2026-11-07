//! Raw-only supplementary collection. Event ordering and current association supply no authority.
use super::*;
use ody_application::services::raw_evidence_read_service::RawEvidenceReadService;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;

pub(in crate::codex_hook_entrypoint) fn register_collection(root:&Path,request:&ObservationRequest)->EntryResult<bool> {
    if !request.background(){return Err("수집 요청 생성자에는 활동 수집 목적이 필요합니다".into());}
    let store=store::Store::open(root)?;
    let replayed=store.contains_request(request)?;
    store.prepare(request)?;
    Ok(replayed)
}

pub(in crate::codex_hook_entrypoint) fn drain_collection(args:&[String],stdin:&mut impl std::io::Read)->EntryResult<()> {
    let options=CliOptions::parse(args)?;
    options.ensure_only(&["repo-root","installation-id"])?;
    let root=resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
    let root=root.as_path();
    let installation=options.required_non_blank("installation-id")?;
    let target=ProjectCodexHookManager::new(root)?.resolve_dispatch_target()?;
    if target.installation_id()!=installation{return Err("수집 처리기의 설치 정보가 다릅니다".into());}
    let mut bytes=Vec::new();stdin.read_to_end(&mut bytes)?;
    let input=CodexHookInput::parse(bytes)?;
    // Neither Interrupt nor starting/expiring a native wait is a collection
    // trigger. Existing requests remain pending for a substantive real event.
    if input.event_name()=="Interrupt" || input.tool_activity().is_some_and(|tool|matches!(
        tool.delegated_wait_outcome(),Some(ody_project_system::codex_hook::activity::DelegatedWaitOutcome::Pending
            | ody_project_system::codex_hook::activity::DelegatedWaitOutcome::TimedOut))) {
        return Ok(());
    }
    let context=ObservationContext::default();
    drain_pending(root,installation,&context,|request,owner|context.observe_owned(root,request,Some(owner)))
}

pub(in crate::codex_hook_entrypoint) fn drain_pending(
    root:&Path,installation:&str,context:&ObservationContext,
    mut observe:impl FnMut(ObservationRequest,&query::ObservationLock)->ObservationReceipt,
)->EntryResult<()> {
    let _=context.background_remaining();
    let Some(owner)=query::ObservationLock::acquire(root,installation,true)? else{return Ok(())};
    let path=root.join(".xavi/development_trace.sqlite3");
    if !path.exists(){return Ok(());}
    let reader=RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?);
    let mut cursor=0;
    while !context.background_remaining().is_zero() {
        let rows=reader.pending_host_observation_requests(installation,cursor,100)?;
        if rows.is_empty(){break;}
        for row in rows {
            if context.background_remaining().is_zero(){return Ok(());}
            cursor=row.row_id;
            let request=store::decode_request(&row)?;
            if request.identity.installation_id!=installation{return Err("대기 중인 요청이 다른 설치에 속합니다".into());}
            // Foreground unfinished requests remain evidence for their original caller.
            if !request.background(){continue;}
            let _receipt=observe(request,&owner);
        }
    }
    Ok(())
}
