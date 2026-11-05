//! Event-driven observations constrain another wait, never grant execution authority.
use super::*;
use ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot;

const KIND: &str = "DelegatedWaitObservation";
const EVENT_KIND: &str = "DelegatedWaitEventInspected";

fn event_key(root: &RootContext<'_>, input: &CodexHookInput) -> EntryResult<String> {
    Ok(format!(
        "{}-wait-inspected-{}",
        root.cycle_id,
        Sha256Digest::of_payload(&input.storage_bytes()?)
    ))
}

pub(super) fn event_seen(root: &RootContext<'_>, input: &CodexHookInput) -> EntryResult<bool> {
    let path = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    if !path.try_exists()? {
        return Ok(false);
    }
    let reader = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?);
    let Some(row) = reader.show_cycle_event(root.cycle_id, &event_key(root, input)?)? else {
        return Ok(false);
    };
    let body: serde_json::Value = serde_json::from_str(&row.body)?;
    if row.kind_raw != EVENT_KIND
        || row.content_hash.as_deref()
            != Some(Sha256Digest::of_payload(row.body.as_bytes()).to_string().as_str())
        || body["trigger_hash"] != Sha256Digest::of_payload(&input.storage_bytes()?).to_string()
    {
        return Err("wait event inspection receipt differs from its original input".into());
    }
    Ok(true)
}

pub(super) fn mark_event(
    root: &RootContext<'_>,
    input: &CodexHookInput,
    scope: &str,
) -> EntryResult<()> {
    RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(
        Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3"),
    )?)
    .record(&RawEvidenceInput {
        event_id: event_key(root, input)?,
        cycle_id: root.cycle_id.to_owned(),
        user_turn_id: input.runtime_turn_id().map(str::to_owned),
        kind: EVENT_KIND.into(),
        role_name: "Orchestra".into(),
        summary: "실제 입력의 상태 회수 완료; 동일 입력 재수신은 현재 안내만 조회".into(),
        body: json!({"trigger_hash":Sha256Digest::of_payload(&input.storage_bytes()?).to_string(),
            "execution_scope":scope})
        .to_string(),
        metadata_json: json!({"producer":"codex_hook"}).to_string(),
        received_at: captured_at(),
    })?;
    Ok(())
}

pub(super) fn execution_scope(snapshot: &CanonicalCycleSnapshot) -> EntryResult<Option<String>> {
    if DelegatedAttempt::from_active(snapshot.state()).is_err() {
        return Ok(None);
    }
    let view = DelegatedLifecycleService::project_snapshot(snapshot.records(), snapshot.state())?;
    if !view.awaiting_final_return() {
        return Ok(None);
    }
    let Some(injection) = view.injection() else { return Ok(None) };
    let (binding, followup) = match &view {
        DurableDelegatedLifecycleView::RuntimeBound(bound) => {
            (Some(bound.binding_record_id()), None)
        }
        DurableDelegatedLifecycleView::FollowupPending(pending) => {
            (Some(pending.bound().binding_record_id()), pending.pre().map(|pre| pre.record_id()))
        }
        _ => (None, None),
    };
    Ok(Some(
        Sha256Digest::of_payload(
            json!([injection.dispatch_id(), binding, followup,]).to_string().as_bytes(),
        )
        .to_string(),
    ))
}

pub(super) fn record(
    database: &Path,
    root: &RootContext<'_>,
    scope: &str,
    ready: bool,
    notice: &str,
) -> EntryResult<()> {
    let snapshot = open_evidence_read_only(database)?.read_cycle_snapshot(root.cycle_id)?;
    let head = snapshot.records().last().ok_or("wait observation lacks canonical head")?;
    let body = json!({"execution_scope":scope, "ready":ready, "notice":notice,
        "head_id":head.source().record_id(), "head_hash":head.source().envelope_hash().to_string()})
    .to_string();
    RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(
        Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3"),
    )?)
    .record(&RawEvidenceInput {
        event_id: ody_project_system::codex_hook::activity::new_hook_receipt_id()?,
        cycle_id: root.cycle_id.to_owned(),
        user_turn_id: None,
        kind: KIND.into(),
        role_name: "Orchestra".into(),
        summary: "실제 사건의 담당 상태 확인; 실행·완료·재시도 권한이 아님".into(),
        body,
        metadata_json: json!({"producer":"codex_hook", "wait_execution_scope":scope}).to_string(),
        received_at: captured_at(),
    })?;
    Ok(())
}

pub(in crate::codex_hook_entrypoint) fn wait_denial(
    snapshot: &CanonicalCycleSnapshot,
    bootstrap_root: &Path,
    cycle_id: &str,
) -> EntryResult<Option<String>> {
    let Some(scope) = execution_scope(snapshot)? else { return Ok(None) };
    let path = bootstrap_root.join(".xavi/development_trace.sqlite3");
    if !path.try_exists()? {
        return Ok(None);
    }
    let reader = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?);
    let Some(row) =
        reader.latest_cycle_kind_matching(cycle_id, KIND, "wait_execution_scope", &scope)?
    else {
        return Ok(None);
    };
    if row.content_hash.as_deref()
        != Some(Sha256Digest::of_payload(row.body.as_bytes()).to_string().as_str())
    {
        return Err("wait observation body hash mismatch".into());
    }
    let body: serde_json::Value = serde_json::from_str(&row.body)?;
    let metadata: serde_json::Value = serde_json::from_str(&row.metadata_json_raw)?;
    if metadata["producer"] != "codex_hook" {
        return Err("wait observation has another producer".into());
    }
    if body["execution_scope"] != scope {
        return Err("wait observation scope mismatch".into());
    }
    let ready = body["ready"].as_bool().ok_or("wait observation lacks its result")?;
    Ok((!ready).then(|| format!(
        "Ody 추가 위임 대기 거부: 현재 담당의 활성/승인 대기 상태가 확인되지 않았습니다. {}. 원래 실행 근거와 현재 복구 안내를 확인하세요. 중단·재실행·승인을 추정하지 마세요.",
        body["notice"].as_str().unwrap_or("상태 미확인"))))
}
