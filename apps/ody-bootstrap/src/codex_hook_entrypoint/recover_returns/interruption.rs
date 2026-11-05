use super::*;
use ody_domain::canonical_delegation::RuntimeBoundDispatch;
use ody_domain::canonical_recovery::runtime::RuntimeInterruptedTurn;

pub(super) fn retain(
    database: &Path,
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    bound: &RuntimeBoundDispatch,
    followup_pre_id: Option<String>,
    turn: &str,
    evidence: Vec<u8>,
) -> EntryResult<String> {
    let identity = format!(
        "{}\0{}\0{turn}",
        bound.binding_record_id(),
        followup_pre_id.as_deref().unwrap_or("")
    );
    let id = format!(
        "{}-runtime-interrupted-{}",
        root.cycle_id,
        Sha256Digest::of_payload(identity.as_bytes())
    );
    if records.iter().any(|row| row.source().record_id() == id) {
        return Ok(id);
    }
    let injection = bound.reservation().injection();
    let raw_id =
        format!("{}-codex-interrupted-{}", root.cycle_id, Sha256Digest::of_payload(&evidence));
    let path = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    let original = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&path)?)
        .show_cycle_event(root.cycle_id, &raw_id)?;
    let at = original.as_ref().map_or_else(captured_at, |row| row.created_at.clone());
    RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&path)?).record(
        &RawEvidenceInput {
            event_id: raw_id.clone(),
            cycle_id: root.cycle_id.to_owned(),
            user_turn_id: Some(turn.to_owned()),
            kind: "RuntimeTurnInterrupted".into(),
            role_name: format!("{:?}", injection.target_role()),
            summary: "담당 turn 중단 관측; 도구 종료·반환·재실행 권한이 아님".into(),
            body: std::str::from_utf8(&evidence)?.to_owned(),
            metadata_json: json!({"injection_id":bound.reservation().injection_record_id(),
            "agent_id":bound.runtime_agent_id(),"turn_id":turn,"followup_pre_id":followup_pre_id})
            .to_string(),
            received_at: at.clone(),
        },
    )?;
    let head = records.last().ok_or("interruption lacks canonical head")?;
    let data = RuntimeRecoveryEvidence {
        head_id: head.source().record_id().to_owned(),
        head_hash: head.source().envelope_hash(),
        source_hash: Sha256Digest::of_payload(&evidence),
        event: RuntimeRecoveryEvent::InterruptedTurn(RuntimeInterruptedTurn {
            injection_id: bound.reservation().injection_record_id().to_owned(),
            binding_id: bound.binding_record_id().to_owned(),
            followup_pre_id,
            child_turn_id: turn.to_owned(),
        }),
    };
    let authority = RecoveryAuthority::new(
        root.project_root,
        bound.runtime_session_id(),
        injection.expected_logical_parent_id(),
    )?;
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.clone(),
            cycle_id: root.cycle_id.to_owned(),
            source_ref: raw_id.clone(),
            stage: injection.attempt().stage(),
            role: injection.target_role(),
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: at,
            runtime: delegated_runtime(
                &authority,
                turn,
                injection.logical_agent_id(),
                bound.runtime_agent_id(),
            )?,
            related_source_record_ids: runtime_recovery_service::related_ids(&data),
        },
        evidence,
    )?;
    let state = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.state();
    if let Err(error) = runtime_recovery_service::RuntimeRecoveryService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?,
    )
    .append(state, records.len() as u64, source, data)
    {
        retained_returns::record_failure(
            root,
            &raw_id,
            head.source().record_id(),
            injection.target_role(),
            &error.to_string(),
        )?;
        return Err(error);
    }
    Ok(id)
}
