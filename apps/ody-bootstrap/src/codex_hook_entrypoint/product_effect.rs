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
                ) || tool.delegated_wait_outcome().is_some()
    });
    let case_addition = ody_project_system::codex_hook::product_effect::is_case_document_addition(input, bootstrap_root);
    if !dialogue && !case_addition {
        return Ok(None);
    }
    let database = bootstrap_root.join(".xavi/cycles").join(cycle_id).join("canonical.sqlite3");
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(&database, cycle_id)?;
    if input.observed_runtime_agent_id().is_some()
        && input.tool_activity().is_some_and(|tool| tool.delegated_wait_outcome().is_some())
    {
        return verification_review_wait(input, snapshot.records(), snapshot.state()).map(Some);
    }
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    let allowed = input.observed_runtime_agent_id().is_none()
        && authority.runtime_session_id() == input.runtime_session_id()
        && Path::new(authority.repository_root()) == project_root
        && !same_root_turn_pre_tool_after_final_close(
            input, snapshot.state().view(), snapshot.records().last().map(|record| record.source()),
        );
    Ok(Some(if allowed {
        // Ordinary dialogue is independent of delegation. A native wait must
        // consume the current recovery/return state before optional normalization.
        delegation_control::wait_input(input, cycle_id, &snapshot, bootstrap_root)
            ?.unwrap_or(CodexHookResponse::Continue)
    } else {
        CodexHookResponse::DenyPreTool { reason: "Ody Case 기록과 사용자 대화에는 영속적으로 확인된 현재 root가 필요하며 프로젝트 실행 권한은 부여되지 않습니다".to_owned() }
    }))
}

/// A worker waits for the root's input judgment, not for another delegated result.
/// Keep this in the early dialogue route so root-only checks cannot reject the valid worker.
pub(super) fn verification_review_wait(
    input: &CodexHookInput,
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<CodexHookResponse> {
    use ody_application::services::selective_verification::managed::{self, input_review};
    let denied = |reason: &str| CodexHookResponse::DenyPreTool { reason: reason.into() };
    if !state.attempt().is_some_and(|a| a.stage() == CanonicalStage::Verification) {
        return Ok(denied("Ody 입력 검토 대기는 현재 Stage 8의 원래 검증 담당에게만 허용됩니다"));
    }
    let Some(view) = current_child(input, records, state)? else {
        return Ok(denied("Ody 입력 검토 대기: 현재 주입의 원래 session/turn/담당을 확인할 수 없습니다"));
    };
    let Some(injection) = view.injection().filter(|i| managed::is_managed(i.stage_work_input())) else {
        return Ok(denied("Ody 입력 검토 대기는 검사별 실행 기록을 사용하는 현재 Stage 8 지시가 필요합니다"));
    };
    Ok(match input_review::worker_wait_state(injection, records)? {
        input_review::WorkerWaitState::AwaitingReview => CodexHookResponse::Continue,
        input_review::WorkerWaitState::Reviewed => denied(
            "Ody 입력 검토가 이미 끝났습니다. 통지를 다시 기다리지 말고 원래 주입의 verification review-inputs를 읽으세요. 기존 예약·완료 결과는 유지하며 미예약 검사만 기존 실행권 안에서 계속할 수 있습니다"),
        input_review::WorkerWaitState::ChangeRequired => denied(
            "Ody 입력 검토가 change-required로 끝났습니다. 대기나 추가 실행 대신 원래 주입의 review-inputs를 읽고 실제 결과를 보존해 현재 역할의 보완 또는 미수행 요구를 포함한 보고 검토로 반환하세요"),
        input_review::WorkerWaitState::Sealed => denied(
            "Ody 검사 결과가 이미 봉인됐습니다. 입력 검토 대기로 실행을 재개하지 말고 기존 결과를 조회해 반환하세요"),
        input_review::WorkerWaitState::Returned => denied(
            "Ody 원래 검증 지시는 이미 반환됐습니다. 입력 검토 통지나 대기는 실행 재개 권한이 아닙니다"),
    })
}

pub(super) fn managed_execution_gate(input: &CodexHookInput, snapshot: &CanonicalCycleSnapshot, bootstrap_root: &Path) -> EntryResult<Option<CodexHookResponse>> {
    use ody_project_system::codex_hook::workspace_scope::{check_managed_read, ManagedReadDenial};
    if input.is_pre_tool_use() && input.bash_pre_tool().is_some()
        && matches!(snapshot.state().view(), CycleStateView::Active(a)
            if a.stage() == CanonicalStage::Verification)
    {
        let view = DelegatedLifecycleService::project_snapshot(snapshot.records(), snapshot.state())?;
        if view.injection().is_some_and(|i| ody_application::services::selective_verification::managed::is_managed(i.stage_work_input()))
            && let Err(denial) = check_managed_read(input, bootstrap_root)
        {
            let reason = match denial {
                ManagedReadDenial::DocumentPath(position) => format!(
                    "Git 문서 조회에서 -- 뒤 {position}번째 경로를 허용된 문서로 확인할 수 없습니다. 저장소 위치를 확인하고 와일드카드나 링크 없이 정확한 문서 경로를 지정하세요."
                ),
                ManagedReadDenial::Shell(reason) => reason,
                ManagedReadDenial::Other => "이 Stage 8에서 명령 전체를 허용된 조회로 확인할 수 없습니다. 조회는 경로와 인수를 명시해 별도로 요청하세요. 실제 검사는 주입된 verification run 명령으로 실행하고, 재전달·불명확한 종료는 verification status로 기존 실행을 조회하세요.".into(),
            };
            return Ok(Some(CodexHookResponse::DenyPreTool { reason }));
        }
    }
    Ok(None)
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
    let code_stage = snapshot.state().attempt().is_some_and(|attempt|
        matches!(attempt.stage(), CanonicalStage::Implementation | CanonicalStage::Correction));
    let mut effects = match observation {
        ProductEffectObservation::Known(effects) => effects.clone(),
        _ if scope_denial.is_none() && !code_stage => return Ok(None),
        _ => std::collections::BTreeSet::new(),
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
    let code_injection = delegate.as_ref().and_then(|view| view.injection())
        .filter(|injection| code_stage && injection.stage_code_change_contract_version().is_some_and(|version| version.is_stored_reference()))
        .map(|injection| injection.encode());
    let verification = matches!(state.view(), CycleStateView::Active(attempt)
        if attempt.stage() == CanonicalStage::Verification);
    let mut declared = Vec::new();
    let mut runtime = Vec::new();
    if verification && actor != ProductEffectActor::NonCurrent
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
            if actor != ProductEffectActor::NonCurrent
                && (actor != ProductEffectActor::CurrentRoot || !view.awaiting_final_return())
                && effects.len() == 1 && effects.contains(&ProductEffect::DirectWrite)
                && ody_project_system::codex_hook::product_effect::is_declared_verification_evidence_addition(
                input, bootstrap_root, &declared,
            ) {
                return Ok(None);
            }
            if scope_denial.is_some() {
                runtime = verification_runtime_directories(
                    injection.stage_work_input(),
                    bootstrap_root.to_str().ok_or("BootstrapRoot가 유효한 UTF-8이 아닙니다")?,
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
    let code_paths = if code_injection.is_some() {
        match ody_project_system::codex_hook::product_effect::explicit_code_write_paths(
            input, bootstrap_root, project_root,
        ) {
            Ok(paths) => paths,
            Err(reason) => return Ok(Some(code_capture_denial(&reason))),
        }
    } else { std::collections::BTreeSet::new() };
    if !code_paths.is_empty() { effects.insert(ProductEffect::DirectWrite); }
    if effects.is_empty() {
        return Ok(None);
    }
    // A current identity is necessary, but is not a grant to duplicate assigned
    // execution or edit outside the immutable assignment's output contract.
    if actor == ProductEffectActor::CurrentRoot
        && matches!(state.view(), CycleStateView::Active(attempt)
            if stage_uses_delegated_lifecycle(attempt.stage()))
    {
        let view = DelegatedLifecycleService::project_snapshot(records, state)?;
        if view.awaiting_final_return() {
            return Ok(Some(CodexHookResponse::DenyPreTool { reason:
                "현재 배정된 실행이 아직 반환되지 않았습니다. 같은 제품 작업을 중복 실행하지 말고 기존 담당의 반환을 기다리세요.".into() }));
        }
    }
    if effects.contains(&ProductEffect::DirectWrite) && code_injection.is_none() {
        return Ok(Some(CodexHookResponse::DenyPreTool { reason:
            "이 쓰기는 현재 배정의 코드 원본 보존 또는 선언된 검사 산출물 범위로 확인되지 않았습니다. 역할 이름만으로 제품 변경 권한을 만들지 않습니다.".into() }));
    }
    let Err(reason) = product_effect_gate(state, actor, &effects) else {
        if let Some(encoded) = code_injection.filter(|_| !code_paths.is_empty()) {
            let injection = records.iter().find(|record|
                record.source().kind() == CanonicalSourceKind::InjectionBundle
                    && record.source().payload() == encoded)
                .ok_or("코드 쓰기 주입이 없습니다")?;
            let binding = DelegatedLifecycleService::executing_code_binding(records, injection.source().record_id())?;
            let (before, _) = ody_application::services::code_change_evidence::before_files(
                records, injection.source().record_id(), binding.source().record_id(),
            )?;
            let missing = code_paths.iter().filter(|path| !before.iter().any(|file| &file.path == *path))
                .cloned().collect::<Vec<_>>();
            if !missing.is_empty() {
                return Ok(Some(code_capture_denial(&format!(
                    "현재 담당·시도에 최초 원본이 없는 실제 편집 대상: {}. ProjectRoot={}",
                    missing.join(", "), project_root.display(),
                ))));
            }
        }
        return Ok(None);
    };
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
    let mut notice = format!(
        "[Ody · 작업싸이클 모드] 실행 거부: {explanation}. 현재 단계: {stage}, 요청 주체: {actor_name}, 작업: {work}. 진단: {reason}. 현재 허용 작업 조회에서 정식 담당과 다음 행동을 확인하세요."
    );
    if input.bash_pre_tool().is_some() {
        notice.push_str(&format!(" {}.", input.shell_working_directory_notice()));
    }
    Ok(Some(CodexHookResponse::DenyPreTool { reason: notice.clone() }.with_notice(notice)))
}

fn code_capture_denial(reason: &str) -> CodexHookResponse {
    let notice = format!("[Ody · 코드 변경 근거] 편집 전 거부: {reason}. 주입된 code-evidence capture에 실제 ProjectRoot-relative path와 intent(modify/create/delete)를 제공하고 성공한 첫 before를 확인한 뒤 같은 편집을 수행하세요. 이미 잃은 원본은 현재 파일이나 HEAD로 복원하지 마세요.");
    CodexHookResponse::DenyPreTool { reason: notice.clone() }.with_notice(notice)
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
