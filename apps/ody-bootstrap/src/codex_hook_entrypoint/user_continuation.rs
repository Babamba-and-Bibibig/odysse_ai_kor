//! Exact same-session prompt receipts and their state-neutral canonical connection.

use super::*;
use serde_json::{Value, json};
use ody_application::services::{
    raw_evidence_read_service::RawEvidenceReadService,
    raw_evidence_write_service::RawEvidenceWriteService,
};
use ody_domain::raw_evidence::{RawEvidenceInput, RawEvidenceRecord};
use ody_evidence_db::development_trace::{
    sqlite_raw_evidence_reader::SqliteRawEvidenceReader,
    sqlite_raw_evidence_writer::SqliteRawEvidenceWriter,
};

fn raw_reader(root: &RootContext<'_>) -> EntryResult<RawEvidenceReadService> {
    let path = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    Ok(RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?))
}

fn receipt_id(cycle_id: &str, raw: &[u8]) -> String {
    format!("{cycle_id}-codex-user-continuation-receipt-{}", Sha256Digest::of_payload(raw))
}

fn continuation_id(cycle_id: &str, raw: &[u8]) -> String {
    format!("{cycle_id}-codex-user-continuation-{}", Sha256Digest::of_payload(raw))
}

fn authority_source_id(records: &[StoredCanonicalSource]) -> Option<&str> {
    records.iter().rev().find_map(|record| {
        matches!(record.action(), Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::CycleAuthority)
        .then(|| record.source().record_id())
    })
}

fn current_root_id(records: &[StoredCanonicalSource]) -> Option<&str> {
    (0..records.len())
        .rev()
        .find(|position| stored_source_is_formal_turn(records, *position))
        .map(|position| records[position].source().record_id())
}

fn capture_precedes_only_earlier_continuations(
    records: &[StoredCanonicalSource],
    captured_root_id: &str,
    candidate_row_id: i64,
    reader: &RawEvidenceReadService,
    root: &RootContext<'_>,
    installation_id: &str,
) -> EntryResult<bool> {
    let Some(capture_position) = (0..records.len()).find(|position| {
        stored_source_is_formal_turn(records, *position)
            && records[*position].source().record_id() == captured_root_id
    }) else {
        return Ok(false);
    };
    for position in capture_position + 1..records.len() {
        if !stored_source_is_formal_turn(records, position) {
            continue;
        }
        let record = &records[position];
        if matches!(record.action(), Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::RootTurnRecovery)
        {
            // This already validated, state-neutral bridge carries no newer user decision.
            // A prompt received during its host read must still supersede that bridge.
            continue;
        }
        if !matches!(record.action(), Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::UserContinuation)
        {
            return Ok(false);
        }
        let prior_id = receipt_id(root.cycle_id, record.source().payload());
        let Some(prior_receipt) = reader.show_cycle_event(root.cycle_id, &prior_id)? else {
            return Err("canonical continuation lacks its original raw receipt".into());
        };
        let session = record
            .source()
            .runtime()
            .runtime_session_ref()
            .value()
            .ok_or("canonical continuation lacks its session")?;
        let (prior_input, _) = receipt_matches(&prior_receipt, root, installation_id, session)?;
        if prior_input.raw() != record.source().payload() {
            return Err("canonical continuation differs from its raw receipt".into());
        }
        if prior_receipt.row_id >= candidate_row_id {
            return Ok(false);
        }
    }
    Ok(true)
}

fn retain(
    input: &CodexHookInput,
    root: &RootContext<'_>,
    installation_id: &str,
    records: &[StoredCanonicalSource],
) -> EntryResult<RawEvidenceRecord> {
    let prompt = input.user_prompt().ok_or("continuation requires actual UserPromptSubmit")?;
    let event_id = receipt_id(root.cycle_id, input.raw());
    let path = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    let old = if path.exists() {
        raw_reader(root)?.show_cycle_event(root.cycle_id, &event_id)?
    } else {
        None
    };
    let hash = Sha256Digest::of_payload(input.raw()).to_string();
    let metadata_json = if let Some(old) = &old {
        let metadata: Value = serde_json::from_str(&old.metadata_json_raw)?;
        if old.kind_raw != "UserContinuationReceipt"
            || old.body.as_bytes() != input.raw()
            || old.user_turn_id.as_deref() != Some(prompt.turn_id())
            || metadata["session_id"] != prompt.session_id()
            || metadata["turn_id"] != prompt.turn_id()
            || metadata["input_hash"] != hash
            || metadata["installation_id"] != installation_id
            || metadata["project_root"] != root.project_root
            || metadata["repository_root"] != root.bootstrap_root
            || metadata["root_logical_id"] != root.logical_id
        {
            return Err(
                "continuation receipt conflicts with the original input or provenance".into()
            );
        }
        old.metadata_json_raw.clone()
    } else {
        let capture_authority_source_id = authority_source_id(records)
            .ok_or("continuation receipt lacks a durable authority epoch")?;
        let captured_root_record_id =
            current_root_id(records).ok_or("continuation receipt lacks a current formal root")?;
        json!({
            "producer":"codex_hook", "source_kind":"user_continuation_receipt",
            "input_hash":hash, "session_id":prompt.session_id(), "turn_id":prompt.turn_id(),
            "installation_id":installation_id, "project_root":root.project_root,
            "repository_root":root.bootstrap_root, "root_logical_id":root.logical_id,
            "capture_authority_source_id":capture_authority_source_id,
            "captured_root_record_id":captured_root_record_id,
        })
        .to_string()
    };
    let created_at = old.as_ref().map_or_else(captured_at, |row| row.created_at.clone());
    RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(path)?).record(
        &RawEvidenceInput {
            event_id: event_id.clone(),
            cycle_id: root.cycle_id.to_owned(),
            user_turn_id: Some(prompt.turn_id().to_owned()),
            kind: "UserContinuationReceipt".to_owned(),
            role_name: "User".to_owned(),
            summary: "같은 세션 사용자 보충 입력 원문 수신".to_owned(),
            body: std::str::from_utf8(input.raw())?.to_owned(),
            metadata_json,
            received_at: created_at,
        },
    )?;
    raw_reader(root)?
        .show_cycle_event(root.cycle_id, &event_id)?
        .ok_or_else(|| "continuation receipt readback is missing".into())
}

fn receipt_matches(
    row: &RawEvidenceRecord,
    root: &RootContext<'_>,
    installation_id: &str,
    session_id: &str,
) -> EntryResult<(CodexHookInput, Value)> {
    if row.kind_raw != "UserContinuationReceipt" || row.cycle_id != root.cycle_id {
        return Err("continuation receipt kind or cycle differs".into());
    }
    let metadata: Value = serde_json::from_str(&row.metadata_json_raw)?;
    let input = CodexHookInput::parse(row.body.as_bytes())?;
    let prompt = input.user_prompt().ok_or("receipt is not UserPromptSubmit")?;
    if prompt.session_id() != session_id
        || row.user_turn_id.as_deref() != Some(prompt.turn_id())
        || row.event_id != receipt_id(root.cycle_id, input.raw())
        || metadata["input_hash"] != Sha256Digest::of_payload(input.raw()).to_string()
        || metadata["session_id"] != prompt.session_id()
        || metadata["turn_id"] != prompt.turn_id()
        || metadata["installation_id"] != installation_id
        || metadata["project_root"] != root.project_root
        || metadata["repository_root"] != root.bootstrap_root
        || metadata["root_logical_id"] != root.logical_id
    {
        return Err("continuation receipt body and metadata differ".into());
    }
    Ok((input, metadata))
}

fn source_stage(state: CycleState) -> Option<CanonicalStage> {
    match state.view() {
        CycleStateView::Waiting { resume_at, .. } => Some(resume_at),
        CycleStateView::Active(attempt)
        | CycleStateView::ReportCloseOperations(attempt)
        | CycleStateView::Blocked(attempt) => Some(attempt.stage()),
        _ => None,
    }
}

fn attach_one(
    row: &RawEvidenceRecord,
    database: &Path,
    root: &RootContext<'_>,
    installation_id: &str,
    store: &BashAdmissionStore,
) -> EntryResult<bool> {
    let session = metadata_session(row)?;
    let (input, metadata) = receipt_matches(row, root, installation_id, &session)?;
    let prompt = input.user_prompt().ok_or("continuation receipt lacks prompt")?;
    let _lock = store.try_cycle_control_lock()?;
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    let records = snapshot.records();
    let state = snapshot.state();
    let Some(stage) = source_stage(state) else { return Ok(false) };
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(records)?;
    if authority.runtime_session_id() != prompt.session_id()
        || authority_source_id(records) != metadata["capture_authority_source_id"].as_str()
    {
        return Ok(false);
    }
    let Some(captured_root_id) = metadata["captured_root_record_id"].as_str() else {
        return Err("continuation receipt lacks capture root".into());
    };
    if !capture_precedes_only_earlier_continuations(
        records,
        captured_root_id,
        row.row_id,
        &raw_reader(root)?,
        root,
        installation_id,
    )? {
        return Ok(false);
    }
    let id = continuation_id(root.cycle_id, input.raw());
    if let Some(existing) = records.iter().find(|record| record.source().record_id() == id) {
        if existing.source().payload() == input.raw() {
            return Ok(true);
        }
        return Err("continuation canonical replay differs from its exact raw".into());
    }
    let head = records.last().ok_or("continuation lacks canonical predecessor")?;
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id,
            cycle_id: root.cycle_id.to_owned(),
            source_ref: format!(
                "{}:codex-user-continuation:{}",
                root.cycle_id,
                Sha256Digest::of_payload(input.raw())
            ),
            stage,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: row.created_at.clone(),
            runtime: RuntimeProvenance::new(
                known("runtime_session_ref", prompt.session_id())?,
                known("runtime_turn_ref", prompt.turn_id())?,
                known("logical_agent_id", "xavi-user")?,
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![head.source().record_id().to_owned()],
        },
        input.raw().to_vec(),
    )?;
    open_control(database)?.append_user_continuation(root.cycle_id, &source, &authority)?;
    let suffix = resolve_effect_control_suffix(records, state)?;
    let heads = records[suffix.semantic_position()..]
        .iter()
        .map(|record| (record.order().get(), record.source().envelope_hash()))
        .collect::<Vec<_>>();
    store.reject_pending_superseded_by_continuation(prompt.session_id(), &heads)?;
    Ok(true)
}

/// Connects later receipts only when their capture root still leads to the current root through
/// earlier exact continuations. Explicit decisions supersede earlier unconnected prompts.
pub(super) fn attach_pending(
    database: &Path,
    root: &RootContext<'_>,
    installation_id: &str,
    session_id: &str,
) -> EntryResult<Option<CodexHookInput>> {
    if !Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3").exists() {
        return Ok(None);
    }
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records();
    let reader = raw_reader(root)?;
    let latest_connected = records.iter().rev().find(|record| {
        matches!(record.action(), Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::UserContinuation)
    });
    let after_row_id = if let Some(record) = latest_connected {
        let id = receipt_id(root.cycle_id, record.source().payload());
        reader
            .show_cycle_event(root.cycle_id, &id)?
            .ok_or("connected continuation lacks its raw receipt")?
            .row_id
    } else {
        0
    };
    let store = BashAdmissionStore::new(root.bootstrap_root, root.cycle_id)?;
    if let Some(record) = latest_connected {
        let _lock = store.try_cycle_control_lock()?;
        let current = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
        let suffix = resolve_effect_control_suffix(current.records(), current.state())?;
        if let Some(continuation) =
            current.records()[suffix.semantic_position()..].iter().rev().find(|row| {
                matches!(row.action(), Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::UserContinuation)
            })
        {
            let heads = current.records()[suffix.semantic_position()..]
                .iter()
                .filter(|row| row.order() < continuation.order())
                .map(|row| (row.order().get(), row.source().envelope_hash()))
                .collect::<Vec<_>>();
            let session = continuation
                .source()
                .runtime()
                .runtime_session_ref()
                .value()
                .ok_or("connected continuation lacks session")?;
            if continuation.source().record_id() == record.source().record_id() {
                store.reject_pending_superseded_by_continuation(session, &heads)?;
            }
        }
    }
    let mut connected = None;
    for row in reader.user_continuation_receipts(root.cycle_id, session_id, after_row_id)? {
        if attach_one(&row, database, root, installation_id, &store)? {
            connected = Some(CodexHookInput::parse(row.body.as_bytes())?);
        }
    }
    Ok(connected)
}

/// A completed Post keeps its original result even if delayed prompt attachment is unavailable.
pub(super) fn after_post(
    response: CodexHookResponse,
    database: &Path,
    root: &RootContext<'_>,
    installation_id: &str,
    session_id: &str,
) -> CodexHookResponse {
    if let Ok(Some(input)) = attach_pending(database, root, installation_id, session_id) {
        match recover_returns::after_user_input(&input, database, root) {
            Ok(Some(context)) => return response.with_notice(context),
            Err(error) => return response.with_notice(format!("지연 입력 연결 뒤 담당 상태 확인 실패: {error}; 원래 Post 결과와 실행 효과는 유지됩니다")),
            Ok(None) => {}
        }
    }
    response
}

fn metadata_session(row: &RawEvidenceRecord) -> EntryResult<String> {
    let metadata: Value = serde_json::from_str(&row.metadata_json_raw)?;
    Ok(metadata["session_id"].as_str().ok_or("receipt lacks session")?.to_owned())
}

/// Retains the exact prompt first, then connects it if the current control boundary is settled.
pub(super) fn observe(
    input: &CodexHookInput,
    context: &ResolvedProjectHookContext,
    root: &RootContext<'_>,
    authority: &RecoveryAuthority,
    installation_id: &str,
) -> EntryResult<CodexHookResponse> {
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory
        .load_snapshot(context.database_path(), root.cycle_id)?;
    observe_in_snapshot(input, context, root, authority, installation_id, &snapshot)
}

pub(super) fn observe_in_snapshot(
    input: &CodexHookInput,
    context: &ResolvedProjectHookContext,
    root: &RootContext<'_>,
    authority: &RecoveryAuthority,
    installation_id: &str,
    snapshot: &ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot,
) -> EntryResult<CodexHookResponse> {
    if snapshot.state().is_terminal()
        || authority.runtime_session_id() != input.runtime_session_id()
        || input.user_prompt().is_none_or(|prompt| prompt.has_subagent_context())
    {
        return Ok(CodexHookResponse::Continue);
    }
    if let Some(prompt) = input.user_prompt() {
        if snapshot.records().iter().any(|record| {
            let source = record.source();
            source.role() == CanonicalRole::User
                && source.kind() == CanonicalSourceKind::UserBoundary
                && source.runtime().runtime_session_ref().value() == Some(prompt.session_id())
                && source.runtime().runtime_turn_ref().value() == Some(prompt.turn_id())
                && source.payload() == input.raw()
        }) {
            return Ok(CodexHookResponse::Continue);
        }
    }
    let _receipt = retain(input, root, installation_id, snapshot.records())?;
    let attachment =
        attach_pending(context.database_path(), root, installation_id, input.runtime_session_id());
    let connected = attachment.is_ok()
        && ody_evidence_db::CanonicalEvidenceStoreFactory
            .load_snapshot(context.database_path(), root.cycle_id)?.records().iter().any(
            |record| {
                record.source().record_id() == continuation_id(root.cycle_id, input.raw())
                    && record.source().payload() == input.raw()
            },
        );
    if connected {
        let withdrawal_guidance = if snapshot.state().attempt().is_some_and(|attempt| (4..=9).contains(&attempt.stage().number())) {
            current_hook_executable().ok().map(|executable| format!(
                "\n사용자가 명시적으로 실행·GUI·권한 요청·편집 권한을 철회한 경우, 먼저 다음 읽기 argv로 실제 입력·현재 담당을 확인하고 delegation restriction의 공식 기록 argv에 철회 범위와 근거를 제출하세요: {}. 같은 담당의 통지/중단은 저장 결과가 제공한 대상만 사용하며 원래 실행·실제 반환을 보존합니다. 일반 질문을 철회로 추정하지 마세요.",
                json!([executable, "delegation", "restriction", "--repo-root", root.bootstrap_root])
            )).unwrap_or_default()
        } else { String::new() };
        let recovery = recover_returns::after_user_input(input, context.database_path(), root)
            .unwrap_or_else(|error| Some(format!("보충 입력 뒤 담당 상태 확인 실패: {error}; 기존 근거와 승인 범위는 유지됩니다")))
            .unwrap_or_default();
        Ok(CodexHookResponse::AddUserPromptContext {
            context: format!("Ody 보충 입력이 현재 정식 turn에 연결됐습니다. 단계와 기존 승인·담당은 유지되며, 제품 실행은 현재 담당에게만 허용됩니다. 입력 연결은 담당 시작·검사 실행·반환 검토 완료를 뜻하지 않습니다. 저장된 반환과 실행 효과를 먼저 확인하고, 연결 전 snapshot의 명령을 재사용하지 말고 다음 제어 실행 전에 기존 상태 조회로 최신 head와 argv를 확인하세요.\n{recovery}{withdrawal_guidance}"),
        })
    } else {
        Ok(CodexHookResponse::AddUserPromptContext {
            context: "Ody 보충 입력 원문은 보관됐으며 정식 권한 연결은 보류됐습니다. 실행 중인 제어 요청이 있다면 먼저 그 실제 결과를 확인하세요. FinalClose 성공이면 상태 조회를 추가하지 말고 확정된 최종 응답을 전달하세요. 새 turn이나 ‘계속’으로 종료된 싸이클을 재개할 수 없습니다. 미종료 상태일 때만 다음 제어 실행 전에 기존 상태 조회로 최신 head와 argv를 확인하세요.".to_owned(),
        })
    }
}
