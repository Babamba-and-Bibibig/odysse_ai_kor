//! Composition of provider effect recognition with the current canonical actor and stage.

use super::*;
use ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot;
use ody_application::services::control_boundary_service::{
    ProductEffect, ProductEffectActor, product_effect_gate, verification_evidence_files,
    verification_runtime_directories,
};
use ody_project_system::codex_hook::product_effect::ProductEffectObservation;

/// Case recording and user communication do not execute project work or replay delegation.
/// Keep them usable by the durable current root even when a delegated record is invalid.
pub(super) fn root_case_or_dialogue(
    input: &CodexHookInput,
    bootstrap_root: &Path,
    project_root: &Path,
    cycle_id: &str,
) -> EntryResult<Option<CodexHookResponse>> {
    if !input.is_pre_tool_use() {
        return Ok(None);
    }
    let dialogue = input.tool_activity().is_some_and(|tool| {
        matches!(tool.tool_name,
            "request_user_input" | "request_user_input_async" | "clock.sleep" | "clocksleep"
                | "collaboration.wait_agent" | "collaborationwait_agent")
    });
    let case_addition = ody_project_system::codex_hook::product_effect::is_case_document_addition(input, bootstrap_root);
    if !dialogue && !case_addition {
        return Ok(None);
    }
    let database = bootstrap_root.join(".xavi/cycles").join(cycle_id).join("canonical.sqlite3");
    let snapshot = open_evidence_read_only(&database)?.read_cycle_snapshot(cycle_id)?;
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    let allowed = input.observed_runtime_agent_id().is_none()
        && authority.runtime_session_id() == input.runtime_session_id()
        && Path::new(authority.repository_root()) == project_root
        && !same_root_turn_pre_tool_after_final_close(
            input, snapshot.state().view(), snapshot.records().last().map(|record| record.source()),
        );
    Ok(Some(if allowed {
        // Dialogue remains usable even if a delegation projection is unavailable.
        // Reuse this validated snapshot: native wait takes this early route.
        delegation_control::wait_input(input, cycle_id, &snapshot, bootstrap_root)
            .ok().flatten().unwrap_or(CodexHookResponse::Continue)
    } else {
        CodexHookResponse::DenyPreTool { reason: "Ody Case 기록과 사용자 대화에는 영속 상태의 현재 root가 필요합니다; 프로젝트 실행 권한은 부여하지 않습니다".to_owned() }
    }))
}

pub(super) fn pre(
    input: &CodexHookInput,
    snapshot: &CanonicalCycleSnapshot,
    observation: &ProductEffectObservation,
    cycle_id: &str,
    bootstrap_root: &Path,
    project_root: &Path,
    mut scope_denial: Option<CodexHookResponse>,
) -> EntryResult<Option<CodexHookResponse>> {
    let no_effects = std::collections::BTreeSet::new();
    let effects = match observation {
        ProductEffectObservation::Known(effects) => effects,
        _ if scope_denial.is_none() => return Ok(None),
        _ => &no_effects,
    };
    let records = snapshot.records();
    let state = snapshot.state();
    let is_root = root_formal_turn_status_in_records(input, records)
        == RootFormalTurnStatus::Current
        && input.observed_runtime_agent_id().is_none();
    let delegate = if is_root { None } else { current_child(input, records, state)? };
    let actor = if is_root {
        ProductEffectActor::CurrentRoot
    } else if delegate.is_some() {
        ProductEffectActor::CurrentDelegate
    } else {
        ProductEffectActor::NonCurrent
    };
    let verification = state.attempt().is_some_and(|attempt| attempt.stage() == CanonicalStage::Verification);
    let mut declared = Vec::new();
    let mut runtime = Vec::new();
    if verification
        && (actor == ProductEffectActor::CurrentDelegate
            || actor == ProductEffectActor::CurrentRoot && scope_denial.is_some())
    {
        let view = if let Some(delegate) = delegate {
            delegate
        } else {
            DelegatedLifecycleService::project_snapshot(records, state)?
        };
        if let Some(injection) = view.injection() {
            declared = verification_evidence_files(
                injection.stage_work_input(),
                cycle_id,
                injection.attempt().sequence().get(),
            )?;
            if actor == ProductEffectActor::CurrentDelegate
                && effects.len() == 1 && effects.contains(&ProductEffect::DirectWrite)
                && ody_project_system::codex_hook::product_effect::is_declared_verification_evidence_addition(
                input, bootstrap_root, &declared,
            ) {
                return Ok(None);
            }
            if scope_denial.is_some() {
                runtime = verification_runtime_directories(
                    injection.stage_work_input(),
                    bootstrap_root.to_str().ok_or("BootstrapRoot가 올바른 UTF-8이 아닙니다")?,
                    cycle_id,
                    injection.attempt().sequence().get(),
                );
            }
        }
    }
    if scope_denial.is_some() && actor != ProductEffectActor::NonCurrent {
        let readable = DelegatedLifecycleService::verification_evidence_read_files(records)?;
        use ody_project_system::codex_hook::workspace_scope::{self, WorkspaceMode};
        scope_denial = workspace_scope::pre(input, bootstrap_root, project_root,
            WorkspaceMode::WorkCycle, &declared, &readable, &runtime,
            verification && actor == ProductEffectActor::CurrentDelegate);
    }
    if scope_denial.is_some() {
        return Ok(scope_denial);
    }
    if effects.is_empty() {
        return Ok(None);
    }
    let Err(reason) = product_effect_gate(state, actor, effects) else { return Ok(None) };
    let stage = state.attempt().map_or(0, |attempt| attempt.stage().number());
    let explanation = match reason {
        "WrongActor" => "이 프로그램 작업은 현재 정식 실행 담당만 수행할 수 있습니다",
        "StageDisallowsProductEffect" => "현재 단계에서는 이 프로그램 작업을 허용하지 않습니다",
        _ => "현재 작업 권한 조건이 맞지 않습니다",
    };
    let actor_name = match actor {
        ProductEffectActor::CurrentRoot => "오케스트라",
        ProductEffectActor::CurrentDelegate => "현재 담당",
        ProductEffectActor::NonCurrent => "현재 권한이 확인되지 않은 요청 주체",
    };
    let work = effects.iter().map(|effect| match effect {
        ProductEffect::BuildOrRun => "빌드·실행",
        ProductEffect::Verification => "프로젝트 검사",
        ProductEffect::DirectWrite => "파일 수정",
    }).collect::<Vec<_>>().join(", ");
    let notice = format!(
        "[Ody · 작업싸이클 모드] 실행 거부: {explanation}. 현재 단계: {stage}, 요청 주체: {actor_name}, 작업: {work}. 진단: {reason}. 현재 허용 작업 조회에서 정식 담당과 다음 행동을 확인하세요."
    );
    Ok(Some(CodexHookResponse::DenyPreTool { reason: notice.clone() }.with_notice(notice)))
}

pub(super) fn current_child(
    input: &CodexHookInput,
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<Option<DurableDelegatedLifecycleView>> {
    let Some(agent_id) = input.observed_runtime_agent_id() else { return Ok(None) };
    let Some(turn_id) = input.runtime_turn_id() else { return Ok(None) };
    let CycleStateView::Active(attempt) = state.view() else { return Ok(None) };
    if !stage_uses_delegated_lifecycle(attempt.stage()) {
        return Ok(None);
    }
    let view = DelegatedLifecycleService::project_snapshot(records, state)?;
    let Some(injection) = view.injection() else { return Ok(None) };
    if !injection.attempt().matches_state(state)
        || injection.expected_runtime_session_id() != input.runtime_session_id()
        || view.runtime_agent_id() != Some(agent_id)
    {
        return Ok(None);
    }
    let source = DelegatedLifecycleService::activity_source(
        records,
        input.runtime_session_id(),
        turn_id,
        Some(agent_id),
    )?;
    let source_is_current = source.is_some_and(|source| {
        source.role() == injection.target_role()
            && source.runtime().runtime_session_ref().value() == Some(input.runtime_session_id())
    });
    let current = match &view {
        DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(start) => {
            source_is_current
                && start.boundary().child_runtime_turn_id() == turn_id
                && start.boundary().runtime_agent_id() == agent_id
        }
        DurableDelegatedLifecycleView::DispatchPostObserved(post) => {
            source_is_current
                || post.post_boundary().matches_runtime_agent_candidate(agent_id)
                    && turn_id != injection.expected_runtime_turn_id()
        }
        DurableDelegatedLifecycleView::RuntimeBound(bound) => {
            source_is_current
                && bound.child_runtime_turn_id() == turn_id
                && bound.matches_runtime_agent_id(agent_id)
        }
        DurableDelegatedLifecycleView::FollowupPending(pending) => {
            pending.pre().is_some() && source_is_current && turn_id != pending.predecessor_turn_id()
        }
        _ => false,
    };
    Ok(current.then_some(view))
}
