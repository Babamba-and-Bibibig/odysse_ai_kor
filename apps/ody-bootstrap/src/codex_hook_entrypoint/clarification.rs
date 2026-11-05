//! Provider answer observation and the protected selection of one clarification response.

use std::fs;
use std::io::Write as _;

use ody_application::services::control_boundary_service::clarification_response_record_is_exact;
use ody_application::services::next_operation_service::{NextOperation, NextOperationContract};

use super::*;

fn candidate_path(database: &Path) -> EntryResult<PathBuf> {
    Ok(database
        .parent()
        .ok_or("clarification database has no parent")?
        .join("clarification-candidate.json"))
}

fn current_wait(
    database: &Path,
    cycle_id: &str,
) -> EntryResult<(NextOperationContract, String, String)> {
    let contract = NextOperationService::project_snapshot(cycle_id, &ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, cycle_id)?)?;
    if contract.operation() != Some(NextOperation::ResumeClarification) {
        return Err("answer selection requires the current UserClarification wait".into());
    }
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, cycle_id)?.into_records();
    let boundary = resolve_settled_control_suffix(&records)?;
    let head = boundary.physical_head();
    if head.order().get() != contract.snapshot_head_order()
        || head.source().envelope_hash().to_string() != contract.snapshot_head_hash().to_string()
    {
        return Err("clarification snapshot changed while observing its question".into());
    }
    let wait = boundary.semantic_subject();
    let Some(PersistedCycleAction::Judgment(action)) = wait.action() else {
        return Err("clarification wait has no judgment".into());
    };
    if action.kind() != JudgmentKind::ClarificationRequired {
        return Err("clarification wait has a different semantic subject".into());
    }
    Ok((contract, wait.source().record_id().to_owned(), action.rationale().to_owned()))
}

pub(super) fn observe(
    input: &CodexHookInput,
    context: &ResolvedProjectHookContext,
    root: &RootContext<'_>,
) -> EntryResult<CodexHookResponse> {
    let (contract, wait_id, rationale) = current_wait(context.database_path(), root.cycle_id)?;
    let digest = Sha256Digest::of_payload(input.raw()).to_string();
    let candidate = serde_json::json!({
        "schema": "xavi.clarification_candidate.v1",
        "cycle_id": root.cycle_id,
        "head_order": contract.snapshot_head_order(),
        "head_hash": contract.snapshot_head_hash().to_string(),
        "wait_record_id": wait_id,
        "captured_at": captured_at(),
        "raw": std::str::from_utf8(input.raw())?,
    });
    let path = candidate_path(context.database_path())?;
    let temporary = path.with_file_name(format!(
        ".clarification-candidate-{}-{}.tmp",
        std::process::id(),
        captured_at(),
    ));
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
    let write_result = (|| -> EntryResult<()> {
        file.write_all(&serde_json::to_vec(&candidate)?)?;
        file.sync_all()?;
        fs::rename(&temporary, &path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result?;
    let executable = current_hook_executable()?;
    let next = render_next_operation(
        &contract,
        RenderContext {
            executable: path_text(&executable, "installed executable")?,
            database: path_text(context.database_path(), "canonical database")?,
            repository_root: Some(root.bootstrap_root),
        },
    )?;
    let guidance = serde_json::json!({
        "schema": "xavi.clarification_candidate.v1",
        "cycle_id": root.cycle_id,
        "wait_record_id": wait_id,
        "waiting_question": rationale,
        "candidate_sha256": digest,
        "selection_rule": "현재 사용자 입력이 저장된 질문에 대한 실제 답변인지 오케스트라가 판단하세요. 상태 문의·무관한 대화·다른 작업 지시는 채택하지 말고 대기를 유지하세요. 답변으로 채택하면 새 키워드를 요청하지 말고 아래 clarify 명령을 현재 턴에서 실행한 뒤 같은 Stage의 다음 동작을 이어가세요. 부분 답변이면 받은 정보를 보존하고 부족한 항목만 다시 ClarificationRequired로 질문하세요. 후보 관측은 계획 승인이나 Stage 전진이 아닙니다.",
        "next_operation": serde_json::from_str::<serde_json::Value>(&next)?,
    });
    Ok(CodexHookResponse::AddUserPromptContext { context: guidance.to_string() }
        .with_notice("답변 후보 보관; 오케스트라의 채택 판단 대기"))
}

/// Reads provider bytes observed by the hook, or the exact already-accepted response on replay.
pub(crate) fn selected_source(
    database: &Path,
    cycle_id: &str,
    record_id: &str,
    candidate_sha256: &str,
) -> EntryResult<CanonicalSourceEnvelope> {
    require_lower_hex_sha256(candidate_sha256, "clarification candidate digest")?;
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, cycle_id)?.into_records();
    if let Some((position, record)) =
        records.iter().enumerate().find(|(_, record)| record.source().record_id() == record_id)
    {
        if !clarification_response_record_is_exact(&records, position)
            || !stored_source_is_formal_turn(&records, position)
            || record.source().payload_hash().to_string() != candidate_sha256
        {
            return Err("clarification replay differs from the stored selected answer".into());
        }
        return Ok(record.source().clone());
    }
    let (contract, wait_id, _) = current_wait(database, cycle_id)?;
    let candidate: serde_json::Value =
        serde_json::from_slice(&fs::read(candidate_path(database)?)?)?;
    if candidate["schema"] != "xavi.clarification_candidate.v1"
        || candidate["cycle_id"] != cycle_id
        || candidate["head_order"].as_u64() != Some(contract.snapshot_head_order())
        || candidate["head_hash"].as_str()
            != Some(contract.snapshot_head_hash().to_string().as_str())
        || candidate["wait_record_id"] != wait_id
    {
        return Err("clarification candidate differs from the current cycle, head or wait".into());
    }
    let raw = candidate["raw"].as_str().ok_or("clarification candidate has no provider bytes")?;
    if Sha256Digest::of_payload(raw.as_bytes()).to_string() != candidate_sha256 {
        return Err("clarification candidate was replaced by a different user input".into());
    }
    let input = CodexHookInput::parse(raw.as_bytes())?;
    let prompt = input.user_prompt().ok_or("clarification candidate is not UserPromptSubmit")?;
    if prompt.prompt().trim().is_empty()
        || user_prompt_intent(prompt.prompt()) != UserPromptIntent::Casual
    {
        return Err(
            "clarification candidate is blank or belongs to a formal marker boundary".into()
        );
    }
    let CycleStateView::Waiting { resume_at, .. } = contract.current_state() else {
        return Err("clarification candidate has no waiting stage".into());
    };
    Ok(CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.to_owned(),
            cycle_id: cycle_id.to_owned(),
            source_ref: format!("codex:UserPromptSubmit:clarification:{candidate_sha256}"),
            stage: resume_at,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: candidate["captured_at"]
                .as_str()
                .ok_or("clarification observation has no timestamp")?
                .to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", prompt.session_id())?,
                ProvenanceRef::known("runtime_turn_ref", prompt.turn_id())?,
                ProvenanceRef::known("logical_agent_id", "xavi-user")?,
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![wait_id],
        },
        input.raw().to_vec(),
    )?)
}

pub(super) fn validate_operation_turn(
    context: &ResolvedProjectHookContext,
    root: &RootContext<'_>,
    session_id: &str,
    turn_id: &str,
    arguments: &[String],
) -> EntryResult<()> {
    if arguments.get(2).map(String::as_str) != Some("clarify") {
        return validate_case4_root_turn(context, root, session_id, turn_id);
    }
    let source = selected_source(
        context.database_path(),
        root.cycle_id,
        exact_argv_option(arguments, "--record-id")?,
        exact_argv_option(arguments, "--candidate-sha256")?,
    )?;
    let control = open_control_read_only(context.database_path())?;
    let authority = control.recovery_authority(root.cycle_id)?;
    validate_root_authority(root, &authority)?;
    if authority.runtime_session_id() != session_id
        || context.runtime_session_id() != Some(session_id)
        || source.runtime().runtime_session_ref().value() != Some(session_id)
        || source.runtime().runtime_turn_ref().value() != Some(turn_id)
    {
        return Err("clarification selection differs from the observed current root turn".into());
    }
    let recovered = control.recover(root.cycle_id, &authority)?;
    if recovered.recovery_integrity() != RecoveryIntegrity::Exact
        || !matches!(
            recovered.compact_continuity(),
            CompactContinuity::NotRequired | CompactContinuity::Matched
        )
    {
        return Err("clarification selection requires exact root recovery continuity".into());
    }
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), root.cycle_id)?.into_records();
    if records.iter().any(|record| record.source().record_id() == source.record_id()) {
        validate_case4_root_turn(context, root, session_id, turn_id)?;
    }
    Ok(())
}
