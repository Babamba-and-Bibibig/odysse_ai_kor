//! Last-resort operational exit after a proved Ody failure, never after a product FAIL.
use super::*;
use ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot;
use ody_evidence_db::CanonicalEvidenceStoreFactory;

/// Checks original effects before a new admission. Failure keeps maintenance available and
/// never creates a pending replacement cycle just to rediscover the broken predecessor.
pub(super) fn review_before_new_cycle(
    manager: &ProjectCodexHookManager,
    installation: &str,
    bootstrap: &Path,
) -> EntryResult<()> {
    let exits = manager.operational_exits(installation)?;
    let mut reviewed = std::collections::BTreeSet::new();
    for exit in exits {
        if let Some(pending) = &exit.pending_cycle_id {
            review_unadmitted_preparation(bootstrap, pending)?;
        }
        let Some(cycle) = exit.active_cycle_id.as_deref() else { continue };
        if exit.evidence["classification"] == "ody_initial_admission_failed" {
            review_unadmitted_preparation(bootstrap, cycle)?;
            continue;
        }
        review_terminal_effects(bootstrap, cycle)?;
        reviewed.insert(cycle.to_owned());
    }
    for request in manager.user_stop_requests(installation)? {
        if let Some(cycle) = &request.active_cycle_id
            && reviewed.insert(cycle.clone())
        {
            if review_unadmitted_preparation(bootstrap, cycle).is_err() {
                review_terminal_effects(bootstrap, cycle)?;
            }
        }
        if let Some(cycle) = &request.pending_cycle_id
            && reviewed.insert(cycle.clone())
        {
            // A reservation may have been promoted after End passed its final
            // gate. Existing canonical work needs real terminal proof then.
            if review_unadmitted_preparation(bootstrap, cycle).is_err() {
                review_terminal_effects(bootstrap, cycle)?;
            }
        }
    }
    Ok(())
}

fn review_terminal_effects(bootstrap: &Path, cycle: &str) -> EntryResult<()> {
    use ody_application::ports::project_history_store::ProjectHistoryReader;
    use ody_domain::project_history::LifecycleEventKindV1;
    let control = BashAdmissionStore::new(bootstrap, cycle)?;
    let _lock = control.try_cycle_control_lock()?;
    let history = ody_evidence_db::ProjectHistoryStoreFactory::new()
            .open_read_only(bootstrap.join(".xavi/bootstrap_history.sqlite3"))?;
        let projects = history.read_project_ids()?;
        let [project] = projects.as_slice() else {
            return Err("운영 오류 종료 검토에는 정확한 프로젝트 History가 필요합니다".into());
        };
        let lifecycle = history.read_lifecycle(project)?;
        let database = bootstrap.join(".xavi/cycles").join(cycle).join("canonical.sqlite3");
        let snapshot =
            ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, cycle)?;
        if !snapshot.state().is_terminal()
            || !lifecycle.events().iter().any(|event| {
                event.kind() == LifecycleEventKindV1::LogicalCycleTerminalBound
                    && event.logical_cycle_id() == Some(cycle)
            })
        {
            return Err(format!("종료 요청/오류 종료한 싸이클 {cycle}의 정식 후처리가 미완료입니다. 일반 대화·Ody 유지보수는 가능하며, 새 프로젝트 실행 전에 기존 종료 근거를 검토해야 합니다.").into());
        }
        let heads = snapshot
            .records()
            .iter()
            .map(|r| (r.order().get(), r.source().envelope_hash()))
            .collect::<Vec<_>>();
        if !BashAdmissionStore::new(bootstrap, cycle)?
            .unresolved_facts_at_heads_except(&heads, None)?
            .is_empty()
        {
            return Err(format!("종료 요청/오류 종료한 싸이클 {cycle}의 원래 실행 효과가 아직 미확정입니다. 새 프로젝트 실행과 충돌할 수 있어 기존 실행 결과를 먼저 확인해야 합니다.").into());
        }
    Ok(())
}

/// No admission ever happened: an absent or exactly empty preparation needs no invented
/// terminal History. Unknown files, unreadable DBs or any admission evidence still block Start.
fn review_unadmitted_preparation(bootstrap: &Path, cycle: &str) -> EntryResult<()> {
    let directory = bootstrap.join(".xavi/cycles").join(cycle);
    for path in [bootstrap.join(".xavi"), bootstrap.join(".xavi/cycles"), directory.clone()] {
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            _ => return Err("준비 상태 검토에는 심볼릭 링크가 아닌 일반 작업싸이클 디렉터리가 필요합니다".into()),
        }
    }
    let store = BashAdmissionStore::new(bootstrap, cycle)?;
    let _control = store.try_cycle_control_lock()?;
    match std::fs::read_dir(store.admissions_directory()) {
        Ok(mut entries) => {
            if entries.next().is_some() { return Err("준비 영역에 보호된 실행 근거가 있습니다. 검토가 필요합니다".into()); }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let database = directory.join("canonical.sqlite3");
    let database_exists = match std::fs::symlink_metadata(&database) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        _ => return Err("준비 영역의 정식 데이터베이스가 일반 파일이 아닙니다".into()),
    };
    for entry in std::fs::read_dir(&directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let known = matches!(name.to_str(), Some("control.lock" | "bash-admissions" | "canonical.sqlite3.lock-diagnostics"))
            || (database_exists && matches!(name.to_str(), Some("canonical.sqlite3" | "canonical.sqlite3-wal" | "canonical.sqlite3-shm")));
        if !known { return Err(format!("준비 영역에 검토되지 않은 항목 {:?}이(가) 있습니다. 새 실행은 허용되지 않았습니다", name).into()); }
    }
    if database_exists {
        let store = ody_evidence_db::canonical_evidence::sqlite_canonical_evidence_store::SqliteCanonicalEvidenceStore::open_read_only(&database)?;
        if !store.read_cycle_ids()?.is_empty() {
            return Err("준비 영역에 이미 정식 작업이 있습니다. 새 실행은 허용되지 않았습니다".into());
        }
    }
    Ok(())
}

/// Root conversation boundaries retire abandoned preparation reservations. Actual ownership,
/// not time elapsed or a failure counter, determines whether preparation is still running.
pub(super) fn pending_conversation_boundary(
    args: &[String], input: &CodexHookInput, reason: &str,
) -> Option<CodexHookResponse> {
    if input.observed_runtime_agent_id().is_some()
        || (input.user_prompt().is_none() && input.session_start().is_none()) { return None; }
    let confirmed_pending = std::cell::Cell::new(false);
    let inspect = || -> EntryResult<_> {
        let options = CliOptions::parse(args)?;
        options.ensure_only(&["repo-root", "installation-id"])?;
        let bootstrap = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
        let manager = ProjectCodexHookManager::new(bootstrap.as_path())?;
        let installation = options.required_non_blank("installation-id")?;
        if manager.cached_command_is_exactly_disabled(installation)? { return Ok(None); }
        let association = manager.resolve_installed_association(installation)?;
        let pending = match &association {
            ProjectHookAssociation::Pending(cycle) => cycle,
            ProjectHookAssociation::TerminalPending { pending_cycle_id, .. } => pending_cycle_id,
            _ => return Ok(None),
        };
        confirmed_pending.set(true);
        manager.end_idle_preparation(installation, &association,
            &Sha256Digest::of_payload(input.raw()).to_string(), reason, || {
                let database = bootstrap.as_path().join(".xavi/cycles").join(pending).join("canonical.sqlite3");
                let canonical = match CanonicalEvidenceStoreFactory.load_snapshot(&database, pending) {
                    Ok(snapshot) => serde_json::json!({"status":"readable", "records":snapshot.records().len(),
                        "state":format!("{:?}", snapshot.state().view()),
                        "head":snapshot.records().last().map(|row| serde_json::json!({"record_id":row.source().record_id(), "sha256":row.source().envelope_hash().to_string()}))}),
                    Err(error) => serde_json::json!({"status":"unavailable", "error":error.to_string()}),
                };
                let mut evidence = serde_json::json!({"classification":"ody_preparation_abandoned",
                    "failed_boundary":"root-conversation-preparation", "pending_cycle":pending,
                    "hook_input":serde_json::from_slice::<serde_json::Value>(input.raw()).unwrap_or(serde_json::Value::Null),
                    "canonical":canonical, "mutation_owner":"커널 독점 리스 획득",
                    "canonical_completion":"not_claimed", "history_completion":"unconfirmed",
                    "execution_cancellation":"not_performed", "unfinished":"원래 요청과 준비 과정에서 일부 진행된 내용은 모두 보존됩니다. 제품 작업은 어느 것도 완료로 표시하지 않았습니다."});
                let body = serde_json::json!({"schema":"ody.operational-exit-observation.v1", "installation_id":installation,
                    "cycle_id":pending, "reason":reason, "evidence":evidence});
                evidence["database_recording"] = match crate::operational_failure_entrypoint::write(
                    bootstrap.as_path(), pending, input.runtime_turn_id().map(str::to_owned),
                    "ody.operational-exit-observation.v1", body.to_string(), "Ody 준비 종료 관측") {
                        Ok((id, sha256)) => serde_json::json!({"status":"stored", "event_id":id, "body_sha256":sha256}),
                        Err(error) => serde_json::json!({"status":"unavailable", "error":error.to_string()}),
                    };
                evidence
            }).map_err(Into::into)
    };
    match inspect() {
        Ok(None) if confirmed_pending.get() => Some(CodexHookResponse::Continue.with_notice(
            "Ody 시작 준비 잠금의 소유가 아직 남아 있어 예약 후처리를 완료하지 않았습니다. 실행 중인 준비 작업과 기존 잠금의 소유를 보존합니다. 종료 요청의 독립 접수 여부와 정식 종료·실행 취소는 각각 확인해야 합니다.")),
        Ok(None) => None,
        Err(_) if !confirmed_pending.get() => None,
        result => Some(render_exit(result, reason).into_response()),
    }
}

fn unresolved(reason: String) -> terminal::StopBoundaryOutcome {
    // Ending the response cannot claim that a failed save, History binding or release succeeded.
    terminal::StopBoundaryOutcome::new(CodexHookResponse::Continue.with_notice(reason), None)
}

/// Only the original actual terminal Stop may settle remaining History after an exit.
/// This never rebinds a cycle or appends another canonical close.
pub(super) fn reconcile_terminal_stop(
    manager: &ProjectCodexHookManager,
    installation: &str,
    bootstrap: &Path,
    input: &CodexHookInput,
) -> EntryResult<CodexHookResponse> {
    if input.stop().is_none() || input.observed_runtime_agent_id().is_some() {
        return Ok(CodexHookResponse::Continue);
    }
    let project = bootstrap.join("project");
    let mut selected = None;
    for exit in manager.operational_exits(installation)? {
        let database =
            bootstrap.join(".xavi/cycles").join(exit.cycle_id()).join("canonical.sqlite3");
        let Ok(snapshot) = CanonicalEvidenceStoreFactory.load_snapshot(&database, exit.cycle_id())
        else {
            continue;
        };
        if !snapshot.state().is_terminal() {
            continue;
        }
        let authority =
            ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
        let root = RootContext { observations: Default::default(),
            bootstrap_root: path_text(bootstrap, "BootstrapRoot")?,
            project_root: path_text(&project, "ProjectRoot")?,
            cycle_id: exit.cycle_id(),
            logical_id: authority.root_logical_agent_id(),
        };
        validate_root_authority(&root, &authority)?;
        let current = root_formal_turn_status_in_records(input, snapshot.records())
            == RootFormalTurnStatus::Current
            && input.runtime_session_id() == authority.runtime_session_id();
        if !current && !explicit_end_matches_stop(&root, input, &snapshot)? {
            continue;
        }
        if selected.is_some() {
            return Err("보관된 최종 Stop이 둘 이상의 원래 작업싸이클과 일치합니다".into());
        }
        selected = Some((
            exit.cycle_id().to_owned(),
            authority.root_logical_agent_id().to_owned(),
            database,
        ));
    }
    let Some((cycle, logical, database)) = selected else {
        return Ok(CodexHookResponse::Continue);
    };
    let root = RootContext { observations: Default::default(),
        bootstrap_root: path_text(bootstrap, "BootstrapRoot")?,
        project_root: path_text(&project, "ProjectRoot")?,
        cycle_id: &cycle,
        logical_id: &logical,
    };
    terminal::reconcile_archived_terminal_history(input, &database, &root)?;
    Ok(CodexHookResponse::Continue)
}

fn explicit_end_matches_stop(
    root: &RootContext<'_>,
    input: &CodexHookInput,
    snapshot: &CanonicalCycleSnapshot,
) -> EntryResult<bool> {
    if !matches!(snapshot.state().view(), CycleStateView::FinalClose) {
        return Ok(false);
    }
    let Some(last) = snapshot.records().last() else {
        return Ok(false);
    };
    if super::termination::completed_cycle_end_matches_stop(
        Path::new(root.bootstrap_root),
        root.cycle_id,
        last.source(),
        input,
    )? {
        return Ok(true);
    }
    let database = Path::new(root.bootstrap_root)
        .join(".xavi/cycles")
        .join(root.cycle_id)
        .join("canonical.sqlite3");
    let close = ody_application::services::close_lifecycle_service::CloseLifecycleService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(database)?,
    );
    let Ok(evidence) = close.validate_exact_user_termination_final_close(root.cycle_id) else {
        return Ok(false);
    };
    let end = CodexHookInput::read_stored(evidence.exact_user_request())?;
    Ok(end.runtime_session_id() == input.runtime_session_id()
        && end.runtime_turn_id() == input.runtime_turn_id())
}

/// Covers failures before terminal dispatch, including document intent/receipt reads.
/// Exact current-root validation remains in after_failed_stop; an older Stop gets no release.
pub(super) fn failed_stop_routing(
    args: &[String],
    input: &CodexHookInput,
    error: &str,
) -> Option<CodexHookResponse> {
    if input.stop().is_none() || input.observed_runtime_agent_id().is_some() {
        return None;
    }
    let inspect = || -> EntryResult<_> {
        let options = CliOptions::parse(args)?;
        options.ensure_only(&["repo-root", "installation-id"])?;
        let bootstrap = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
        let manager = ProjectCodexHookManager::new(bootstrap.as_path())?;
        let installation = options.required_non_blank("installation-id")?;
        if manager.cached_command_is_exactly_disabled(installation)? {
            return Ok(None);
        }
        let context = manager.resolve_installed_context(installation)?;
        let snapshot = context.shared_snapshot();
        let project = bootstrap.as_path().join("project");
        let root = RootContext { observations: Default::default(),
            bootstrap_root: path_text(bootstrap.as_path(), "BootstrapRoot")?,
            project_root: path_text(&project, "ProjectRoot")?,
            cycle_id: context.cycle_id(),
            logical_id: context.root_logical_agent_id(),
        };
        Ok(Some(
            after_failed_stop(&root, input, &snapshot, "stop-hook-routing", error).into_response(),
        ))
    };
    inspect().ok().flatten()
}

/// The ordinary failure close/terminal reconciliation already failed at this actual root Stop.
/// Preserve its first error and original records; a failing cleanup must not demand more turns.
pub(super) fn after_failed_stop(
    root: &RootContext<'_>,
    input: &CodexHookInput,
    original: &CanonicalCycleSnapshot,
    boundary: &str,
    error: &str,
) -> terminal::StopBoundaryOutcome {
    let attempt = || -> EntryResult<_> {
        if input.stop().is_none() || input.observed_runtime_agent_id().is_some() {
            return Err("오류 종료에는 실제 루트 Stop이 필요합니다".into());
        }
        let database = Path::new(root.bootstrap_root)
            .join(".xavi/cycles")
            .join(root.cycle_id)
            .join("canonical.sqlite3");
        // A successful intervening handoff revokes an older Stop. If the DB itself is broken,
        // retain the previously validated snapshot; never pretend a new read succeeded.
        let fresh =
            ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(&database, root.cycle_id);
        let (snapshot, reread_error) = match &fresh {
            Ok(snapshot) => (snapshot, None),
            Err(error) => (original, Some(error.to_string())),
        };
        let current_root = root_formal_turn_status_in_records(input, snapshot.records())
            == RootFormalTurnStatus::Current;
        let explicit_end = !current_root && explicit_end_matches_stop(root, input, snapshot)?;
        if !explicit_end && !current_root {
            return Err("오래되었거나 확인되지 않은 루트 Stop으로 다른 소유자의 작업싸이클을 종료할 수 없습니다".into());
        }
        let authority =
            ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
        validate_root_authority(root, &authority)?;
        if !explicit_end && input.runtime_session_id() != authority.runtime_session_id() {
            return Err("오류 종료 세션이 현재 루트 권한의 세션과 다릅니다".into());
        }
        let manager = ProjectCodexHookManager::new(root.bootstrap_root)?;
        let status = manager.status()?;
        let installation =
            status.installation_id().ok_or("오류 종료에 설치 식별 정보가 없습니다")?;
        let association = manager.operational_exit_association(installation)?;
        if association == ProjectHookAssociation::Unbound {
            return Ok(None);
        }
        if !matches!(&association, ProjectHookAssociation::Bound(cycle) if cycle == root.cycle_id) {
            return Err("오류 종료 연결이 변경됐습니다; 다른 작업싸이클의 연결은 해제하지 않았습니다".into());
        }
        let source_ref =
            |row: &ody_application::ports::canonical_evidence_store::StoredCanonicalSource| serde_json::json!({"record_id":row.source().record_id(), "sha256":row.source().envelope_hash().to_string()});
        let review =
            ody_application::services::operational_failure_service::latest(snapshot.records());
        let mut evidence = serde_json::json!({
            "classification":"ody_progress_impossible", "failed_boundary":boundary,
            "hook_input":serde_json::from_slice::<serde_json::Value>(input.raw())?,
            "head":snapshot.records().last().map(source_ref),
            "root":ody_application::services::control_boundary_service::root_turn_recovery::latest_root(snapshot.records()).map(source_ref),
            "state":format!("{:?}", snapshot.state().view()),
            "failure_review":review.map(source_ref),
            "failure_review_payload":review.map(|row| String::from_utf8_lossy(row.source().payload()).into_owned()),
            "canonical_reread_error":reread_error,
            "execution_cancellation":"not_performed", "history_completion":"unconfirmed",
            "unfinished":"원래 작업·단계·반환과 FAIL/UNRUN을 보존하세요; 남은 작업은 어느 것도 완료로 표시하지 않았습니다."
        });
        let observation = serde_json::json!({"schema":"ody.operational-exit-observation.v1",
            "installation_id":installation,"cycle_id":root.cycle_id,"reason":error,"evidence":evidence});
        evidence["database_recording"] = match crate::operational_failure_entrypoint::write(
            Path::new(root.bootstrap_root),
            root.cycle_id,
            input.runtime_turn_id().map(str::to_owned),
            "ody.operational-exit-observation.v1",
            observation.to_string(),
            "Ody 오류 종료 관측",
        ) {
            Ok((id, sha256)) => {
                serde_json::json!({"status":"stored","event_id":id,"body_sha256":sha256})
            }
            Err(error) => serde_json::json!({"status":"unavailable","error":error.to_string()}),
        };
        manager
            .end_operational_failure(
                installation,
                &association,
                &Sha256Digest::of_payload(input.raw()).to_string(),
                error,
                evidence,
            )
            .map(Some)
            .map_err(Into::into)
    };
    render_exit(attempt(), error)
}

fn render_exit(
    result: EntryResult<Option<ody_project_system::project_codex_hooks::OperationalExitReceipt>>,
    error: &str,
) -> terminal::StopBoundaryOutcome {
    match result {
        Ok(Some(receipt)) => {
            let db = &receipt.record.evidence["database_recording"];
            let notice = format!(
                "Ody 작업싸이클을 오류로 강제 종료했습니다. 다음 세션에서 이 싸이클을 자동 재개하지 않습니다. 원래 작업·실패·판단·미완료 기록은 보존하며 정상 완료로 처리하지 않았습니다. 오류: {error}\n싸이클: {} · 오류 종료 기록: {} · DB 사건 저장: {} · 연결 영수증 정리: {}. 실행 중인 프로그램의 취소를 뜻하지 않습니다. 일반 대화와 승인된 Ody 유지보수는 계속할 수 있습니다.",
                receipt.record.cycle_id(),
                receipt.record.sha256().unwrap_or_else(|_| "확인 불가".into()),
                db,
                receipt.cleanup_error.as_deref().unwrap_or("완료"),
            );
            unresolved(notice)
        }
        Ok(None) => unresolved(format!(
            "Ody 종료 후 오류: {error}. 현재 연결은 이미 해제되어 있어 종료를 다시 실행하지 않았습니다."
        )),
        Err(exit_error) => unresolved(format!(
            "Ody 진행·종료 오류: {error}\n오류 종료 저장·연결 해제를 확인하지 못했습니다: {exit_error}. 같은 종료를 반복하도록 강제하지 않습니다. 기존 근거와 미완료 작업을 보존하고 저장 실패를 보고하세요. 종료·해제 성공으로 표시하지 마세요."
        )),
    }
}

/// A new actual root conversation boundary can retire an unreadable installed association.
/// It never supplies canonical execution authority or fabricates the old root's Stop.
pub(super) fn unreadable_conversation_boundary(
    args: &[String],
    input: &CodexHookInput,
    original_error: &str,
) -> Option<CodexHookResponse> {
    if let Some(response) = pending_conversation_boundary(args, input, original_error) {
        return Some(response);
    }
    if input.observed_runtime_agent_id().is_some()
        || (input.user_prompt().is_none() && input.session_start().is_none())
    {
        return None;
    }
    let confirmed_context_failure = std::cell::Cell::new(false);
    let inspect = || -> EntryResult<_> {
        let options = CliOptions::parse(args)?;
        options.ensure_only(&["repo-root", "installation-id"])?;
        let bootstrap = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
        let manager = ProjectCodexHookManager::new(bootstrap.as_path())?;
        let installation = options.required_non_blank("installation-id")?;
        if manager.cached_command_is_exactly_disabled(installation)? {
            return Ok(None);
        }
        let association = manager.resolve_installed_association(installation)?;
        let ProjectHookAssociation::Bound(cycle) = &association else {
            return Ok(None);
        };
        // A compact mismatch, user wait, stale input or other routing error with a readable
        // context is not this failure. Recheck independently before publishing the barrier.
        let mut control_guard = None;
        let (classification, context_error) = match manager.resolve_installed_context(installation)
        {
            Err(error) => ("ody_context_unavailable", error.to_string()),
            Ok(context) if context.is_prepared()
                && input.user_prompt().is_some_and(|prompt| user_prompt_intent(prompt.prompt()) == UserPromptIntent::Start) =>
            {
                control_guard = Some(BashAdmissionStore::new(bootstrap.as_path(), cycle)?.try_cycle_control_lock()?);
                ("ody_initial_admission_failed", original_error.to_owned())
            }
            Ok(_)
                if input
                    .user_prompt()
                    .is_some_and(|prompt| is_user_termination_prompt(prompt.prompt())) =>
            {
                // Some lower entrypoints stringify errors. Recheck actual ownership instead of
                // interpreting a live control lock as a failed termination from its error text.
                control_guard = Some(BashAdmissionStore::new(bootstrap.as_path(), cycle)?.try_cycle_control_lock()?);
                ("ody_termination_failed", original_error.to_owned())
            }
            Ok(_) => return Ok(None),
        };
        let _control_guard = control_guard;
        confirmed_context_failure.set(true);
        let mut evidence = serde_json::json!({
            "classification":classification, "failed_boundary":"root-conversation-context",
            "hook_input":serde_json::from_slice::<serde_json::Value>(input.raw())?,
            "context_error":context_error.to_string(), "root_authority":"unavailable; no execution granted",
            "canonical_completion":"unconfirmed", "history_completion":"unconfirmed",
            "execution_cancellation":"not_performed", "unfinished":"원래 작업과 실행 효과는 아직 확인되지 않았습니다; 기존 데이터베이스를 모두 보존하세요."
        });
        let body = serde_json::json!({"schema":"ody.operational-exit-observation.v1",
            "installation_id":installation,"cycle_id":cycle,"reason":original_error,"evidence":evidence});
        evidence["database_recording"] = match crate::operational_failure_entrypoint::write(
            bootstrap.as_path(),
            cycle,
            input.runtime_turn_id().map(str::to_owned),
            "ody.operational-exit-observation.v1",
            body.to_string(),
            "Ody 오류 종료 관측",
        ) {
            Ok((id, sha256)) => {
                serde_json::json!({"status":"stored","event_id":id,"body_sha256":sha256})
            }
            Err(error) => serde_json::json!({"status":"unavailable","error":error.to_string()}),
        };
        manager
            .end_operational_failure(
                installation,
                &association,
                &Sha256Digest::of_payload(input.raw()).to_string(),
                original_error,
                evidence,
            )
            .map(Some)
            .map_err(Into::into)
    };
    match inspect() {
        Ok(None) => None,
        Err(_) if !confirmed_context_failure.get() => None,
        result => Some(render_exit(result, original_error).into_response()),
    }
}
