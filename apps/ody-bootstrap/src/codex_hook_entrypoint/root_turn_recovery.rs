//! The host's actual turn lineage reconnects existing authority; no user input is fabricated.

use super::*;
use ody_application::services::control_boundary_service::root_turn_recovery as contract;


pub(super) const CONNECTED: &str = "Ody 호스트 복구 턴을 기존 정식 실행권에 연결했습니다. 승인·단계·담당·저장 결과는 유지됩니다. 연결은 담당 시작·검사 재실행·작업 완료를 뜻하지 않습니다. 저장된 반환이 있으면 먼저 검토하고, 실행 효과가 불명확하면 기존 근거를 확인하세요. 최신 상태의 head와 명령을 조회한 뒤 남은 작업을 계속하세요.";
pub(super) const WAITING: &str = "Ody 작업 중단 / 실행권 연결 대기: 기존 승인·단계·저장 결과는 유지됩니다. 현재 턴의 공식 호스트 계보를 확인할 수 없으면 실제 사용자 보충 입력으로 연결할 수 있습니다. 일반 질문도 보충 입력이 될 수 있으며 Stage3 계획 승인용 계속 표식을 요구하지 마세요. 자동 재시작 안내를 사용자 입력으로 만들거나 같은 거절 명령을 반복하지 마세요. 연결 뒤 저장된 반환과 실행 효과를 먼저 확인하세요.";

pub(super) fn attach(
    input: &CodexHookInput,
    context: &ResolvedProjectHookContext,
    root: &RootContext<'_>,
) -> EntryResult<bool> {
    attach_with_reader(input, context.database_path(), root, |session, previous| {
        let snapshot=ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(),root.cycle_id)?;
        root.observations.for_root(root,host_observation::ObservationPurpose::RootLineage,
            session,None,previous,&format!("root-lineage:{previous}"),snapshot.records()).current_evidence()
    })
}

fn attach_with_reader(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    read: impl FnOnce(&str, &str) -> EntryResult<serde_json::Value>,
) -> EntryResult<bool> {
    let initial = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    if contract::stage(initial.state()).is_none()
        || input.observed_runtime_agent_id().is_some()
        || !(input.is_pre_tool_use() || input.stop().is_some())
        || root_formal_turn_status_in_records(input, initial.records())
            != RootFormalTurnStatus::Casual
    {
        return Ok(false);
    }
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(initial.records())?;
    validate_root_authority(root, &authority)?;
    if input.runtime_session_id() != authority.runtime_session_id() {
        return Ok(false);
    }
    if project_documents::has_pending_closeout(root, initial.records())? {
        return Ok(false);
    }
    let previous = contract::latest_root(initial.records())
        .ok_or("root 복구에 정식 이전 기록이 없습니다")?;
    let previous_turn = previous
        .source()
        .runtime()
        .runtime_turn_ref()
        .value()
        .ok_or("정식 이전 기록에 턴이 없습니다")?;
    let host = read(input.runtime_session_id(), previous_turn)?;
    let store = BashAdmissionStore::new(root.bootstrap_root, root.cycle_id)?;
    let _lock = store.try_cycle_control_lock()?;
    ProjectCodexHookManager::new(root.bootstrap_root)?.require_no_user_stop_request(root.cycle_id)?;
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    if root_formal_turn_status_in_records(input, snapshot.records())
        == RootFormalTurnStatus::Current
    {
        return Ok(false);
    }
    if snapshot.records().last() != initial.records().last() {
        return Err(
            "호스트 관측 중 root 복구의 최신 상태가 변경됐습니다; 현재 상태를 조회하세요".into()
        );
    }
    if project_documents::has_pending_closeout(root, snapshot.records())? {
        return Ok(false);
    }
    let head = snapshot.records().last().ok_or("root 복구에 정식 최신 상태가 없습니다")?;
    let stage =
        contract::stage(snapshot.state()).ok_or("현재 상태에서는 root 복구를 허용하지 않습니다")?;
    let raw = serde_json::to_vec(&serde_json::json!({
        "schema":contract::SCHEMA,
        "previous_root_record_id":previous.source().record_id(),
        "hook_input":std::str::from_utf8(input.raw())?, "host":host,
    }))?;
    let digest = Sha256Digest::of_payload(&raw);
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: format!("{}-codex-root-turn-recovery-{digest}", root.cycle_id),
            cycle_id: root.cycle_id.into(),
            source_ref: format!("{}:codex-root-turn-recovery:{digest}", root.cycle_id),
            stage,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: captured_at(),
            runtime: RuntimeProvenance::new(
                known("runtime_session_ref", input.runtime_session_id())?,
                known(
                    "runtime_turn_ref",
                    input.runtime_turn_id().ok_or("root 복구에 턴이 없습니다")?,
                )?,
                known("logical_agent_id", root.logical_id)?,
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![head.source().record_id().into()],
        },
        raw,
    )?;
    let suffix = resolve_effect_control_suffix(snapshot.records(), snapshot.state())?;
    let heads = snapshot.records()[suffix.semantic_position()..]
        .iter()
        .map(|r| (r.order().get(), r.source().envelope_hash()))
        .collect::<Vec<_>>();
    open_control(database)?.append_root_turn_recovery(root.cycle_id, &source, &authority)?;
    // Only unexecuted reservations are invalidated. In-flight/unknown effects stay intact.
    if let Err(error) =
        store.reject_pending_superseded_by_continuation(input.runtime_session_id(), &heads)
    {
        eprintln!(
            "Ody root 턴은 연결됐지만 실행하지 않은 이전 admission 정리에 실패했습니다: {error}. 현재 head 검증은 여전히 필요합니다."
        );
    }
    Ok(true)
}
