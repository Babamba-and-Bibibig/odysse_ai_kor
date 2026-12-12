//! Exact, resumable Stage 8 execution. A committed claim is consumed even if its reply is lost.

use crate::CliOptions;
use ody_application::services::{
    canonical_evidence_service::CanonicalEvidenceService,
    control_boundary_service::{self, ControlBoundaryService},
    delegated_lifecycle_service::DelegatedLifecycleService,
    selective_verification::managed::{
        self,
        execution::{self, Event},
    },
};
use ody_domain::canonical_evidence::{CanonicalSourceKind, Sha256Digest};
use ody_evidence_db::CanonicalEvidenceStoreFactory;
use ody_project_system::{
    project_codex_hooks::{ProjectCodexHookManager, ProjectHookState},
    verification_inputs,
};
use serde_json::json;
use std::{
    error::Error,
    fs,
    path::Path,
    process::Stdio,
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

pub(crate) mod diagnostics;
mod compact_wait;
pub(crate) mod evidence;
pub(crate) mod stored_result;

// Deterministic input-arrival probes for the finalization boundary. They are
// absent from production builds and never observe storage by polling.

pub(crate) fn is_command(args: &[String]) -> bool {
    args.get(1).is_some_and(|s| s == "verification")
        && matches!(args.get(2).map(String::as_str), Some("prepare" | "run" | "status" | "result" | "review-inputs" | "read-evidence" | "read-result"))
}

pub(crate) fn matches_scope(args: &[String], root: &Path, injection: Option<&str>) -> bool {
    let Ok(options) = CliOptions::parse(&args[3..]) else { return false };
    options.value("repo-root").and_then(|s| fs::canonicalize(s).ok()).as_deref() == Some(root)
        && (args.get(2).is_some_and(|s| s == "prepare" || s == "status")
            || injection.is_some() && options.value("injection-record-id") == injection)
}

fn timestamp() -> Result<String> {
    Ok(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos().to_string())
}

/// One read-only reply for both query and completed review. No notice is offered
/// for a partial review, a sealed result, or a different/currently returned worker.
pub(crate) fn input_review_reply(
    injection: &ody_domain::canonical_delegation::CompleteDelegatedInjection,
    records: &[ody_application::ports::canonical_evidence_store::StoredCanonicalSource],
    state: ody_domain::canonical_cycle::CycleState,
) -> Result<serde_json::Value> {
    let mut review = managed::input_review::view_with_execution_conditions(injection, records)?;
    let mut notice = None;
    if review["assignment_returned"] == false && review["assignment_sealed"] == false
        && review["state"] != "awaiting-input-review"
        && let Some(id) = review["last_review_record_id"].as_str()
    {
        let view = DelegatedLifecycleService::project_snapshot(records, state)?;
        if view.awaiting_final_return() && view.injection() == Some(injection) {
            notice = view.runtime_agent_id().map(|target| json!({"tool":"followup_task",
                "target":target,"message":managed::input_review::notice_message(id)}));
        }
    }
    review["execution_authorized"] = json!(false);
    review["notify_current_worker"] = json!(notice);
    Ok(review)
}

/// Creates only a new exact output; neither an old output nor a symlink is overwritten.
fn output(root: &Path, relative: &str) -> Result<fs::File> {
    let path = root.join(relative);
    let parent = path.parent().ok_or("출력 부모 디렉터리가 없습니다")?;
    directory(root, parent.strip_prefix(root)?)?;
    Ok(fs::OpenOptions::new().write(true).create_new(true).open(path)?)
}

fn directory(root: &Path, relative: &Path) -> Result<()> {
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return Err("잘못된 출력 경로입니다".into());
        };
        current.push(name);
        match fs::create_dir(&current) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let meta = fs::symlink_metadata(&current)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err("출력 부모가 일반 디렉터리가 아닙니다".into());
        }
    }
    Ok(())
}

pub(crate) fn run(args: &[String]) -> Result<()> {
    let action = args.first().ok_or("prepare, run, status, result, review-inputs 또는 read-evidence가 필요합니다")?;
    let options = CliOptions::parse(&args[1..])?;
    if action == "read-result" { return stored_result::read(&options); }
    if action == "read-evidence" { evidence::validate_options(&options)?; }
    else { options.ensure_only(&[
        "repo-root",
        "input-json",
        "injection-record-id",
        "check-id",
        "run-id",
        "scope",
        "limitations",
    ])?; }
    let roots =
        crate::project_context::resolve_project_roots(options.required_non_blank("repo-root")?)?;
    let root = roots.bootstrap_root().as_path();
    let project = roots.project_root().as_path();
    let status = ProjectCodexHookManager::new(root)?.status()?;
    if status.state() != ProjectHookState::Configured || status.pending_cycle_id().is_some() {
        return Err("관리형 검증에는 검증된 설치 연결이 필요합니다".into());
    }
    let cycle = status.active_cycle_id().ok_or("관리형 검증에는 활성 싸이클이 필요합니다")?;
    if !cycle.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
        return Err("잘못된 싸이클 신원입니다".into());
    }
    let database = root.join(".xavi/cycles").join(cycle).join("canonical.sqlite3");
    let snapshot = CanonicalEvidenceStoreFactory::new().load_snapshot(&database, cycle)?;
    let records = snapshot.records();
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(records)?;
    if Path::new(authority.repository_root()) != project {
        return Err("프로젝트가 싸이클 권위와 다릅니다".into());
    }
    if action == "read-evidence" {
        if snapshot.state().view() == ody_domain::canonical_cycle::CycleStateView::FinalClose {
            return Err("검증 증거로 종료된 작업싸이클을 다시 열 수 없습니다".into());
        }
        return evidence::read(root, cycle, records, &options);
    }
    if action == "status" {
        let receipt = execution::status(records, options.required_non_blank("run-id")?)?
            .ok_or("실행이 없습니다")?;
        println!("{}", evidence::status_view(root, &receipt, records)?);
        return Ok(());
    }
    if action == "prepare" {
        let preparation = (|| -> Result<serde_json::Value> {
            let attempt = snapshot.state().attempt().filter(|a| a.stage().number() == 8)
                .ok_or("prepare에는 현재 Stage 8 시도가 필요합니다")?;
            let raw = options.required_non_blank("input-json")?;
            if !managed::is_managed(raw) {
                return Err("prepare에는 새 관리형 요청이 필요합니다(개정 전에는 v2, v3는 저장된 최신 definition_revision을 포함해야 함)".into());
            }
            let captured = verification_inputs::prepare_request_for_attempt(
                raw, project, cycle, attempt.sequence().get(),
            )?;
            Ok(managed::review(&captured, records)?)
        })();
        let review = preparation.map_err(|error| {
            let diagnostic = database.to_str().ok_or_else(|| "데이터베이스 경로가 UTF-8이 아닙니다".to_owned())
                .and_then(|database| diagnostics::describe(&snapshot, database, project)
                    .map_err(|e| e.to_string()));
            diagnostics::rejected(&error, diagnostic)
        })?;
        println!("{review}");
        return Ok(());
    }
    let injection_id = options.required_non_blank("injection-record-id")?;
    let owner = records
        .iter()
        .find(|r| {
            r.source().record_id() == injection_id
                && r.source().kind() == CanonicalSourceKind::InjectionBundle
        })
        .ok_or("지시가 없습니다")?;
    let injection = ody_domain::canonical_delegation::CompleteDelegatedInjection::decode(
        owner.source().payload(),
    )?;
    if action == "result" && !managed::is_managed(injection.stage_work_input()) {
        options.ensure_only(&["repo-root", "injection-record-id", "input-json"])?;
        DelegatedLifecycleService::executing_code_binding(records, injection_id)?;
        let result = ody_application::services::selective_verification::result::assemble(
            owner, records, options.required_non_blank("input-json")?,
            |path| artifact_digest(root, path).map_err(|e| e.to_string()),
        )?;
        println!("{result}");
        return Ok(());
    }
    managed::definition(&injection)?.ok_or("지시에서 관리형 검증을 선택하지 않았습니다")?;
    if action == "review-inputs" {
        options.ensure_only(&["repo-root", "injection-record-id", "input-json"])?;
        if let Some(request) = options.value("input-json") {
            let writer = CanonicalEvidenceService::new(
                CanonicalEvidenceStoreFactory::new().open_existing(&database)?,
            );
            let id = managed::input_review::append(&writer, records, snapshot.state(), &injection,
                request, &timestamp()?)?;
            // Consume the committed prefix, including this review. A concurrent new
            // input or closure must suppress a stale wake-up recommendation.
            let fresh = CanonicalEvidenceStoreFactory.load_snapshot(&database, injection.cycle_id())?;
            let mut review = input_review_reply(&injection, fresh.records(), fresh.state())?;
            review["review_record_id"] = json!(id);
            println!("{review}");
        } else {
            println!("{}", input_review_reply(&injection, records, snapshot.state())?);
        }
        return Ok(());
    }
    if action == "result" {
        options.ensure_only(&["repo-root", "injection-record-id", "scope", "limitations"])?;
        let scope = options.required_non_blank("scope")?;
        let limitations = options.required_non_blank("limitations")?;
        if let Some(saved) = managed::stored_result::find(records, injection_id)? {
            println!("{}", managed::stored_result::short_return(&injection, saved)?);
            return Ok(());
        }
        let review = managed::input_review::view(&injection, records)?;
        // An unsealed attempt must await review before finalization. A stored
        // seal closes execution, not delivery of its immutable result. The root
        // still must review new inputs before judging that returned result.
        if review["state"] == "awaiting-input-review" && review["assignment_sealed"] != true {
            println!("{}", json!({"input_review":review,"result_sealed":false}));
            return Ok(());
        }
        if execution::status(records, &execution::run_id(&injection, execution::RESULT_CHECK))?.is_none() {
            validate_finished_artifacts(root, records, injection_id)?;
            let after = verification_inputs::capture_for_injection(project, &injection)?.snapshot;
            managed::matches_snapshot(&injection, &after)?;
            let binding = DelegatedLifecycleService::executing_code_binding(records, injection_id)?;
            let writer = CanonicalEvidenceService::new(
                CanonicalEvidenceStoreFactory::new().open_existing(&database)?,
            );
            // Persist the first scope/limitations before the seal. A retry after
            // sealing reads these bytes instead of inventing a replacement.
            if execution::status(records, &execution::run_id(&injection, execution::RESULT_METADATA_CHECK))?.is_none() {
                compact_wait::append(root, project, &database, &writer, &snapshot, owner, binding,
                    execution::RESULT_METADATA_CHECK,
                    Event::ResultMetadata { scope:scope.into(), limitations:limitations.into() }, &timestamp()?)?;
            }
            let sealing = CanonicalEvidenceStoreFactory.load_snapshot(&database, cycle)?;
            let seal = compact_wait::append(
                root, project, &database, &writer, &sealing,
                owner,
                binding,
                execution::RESULT_CHECK,
                Event::Sealed { after },
                &timestamp()?,
            );
            if let Err(error) = seal {
                let latest = CanonicalEvidenceStoreFactory::new().load_snapshot(&database, cycle)?;
                let review = managed::input_review::view(&injection, latest.records())?;
                if (error.confirmed_head_conflict() || matches!(error, execution::AppendError::Validation(_)))
                    && review["state"] == "awaiting-input-review" {
                    if review["assignment_sealed"] == true {
                        println!("{}", stored_result::publish(&database, &latest, injection_id, scope, limitations)?);
                    } else {
                        println!("{}", json!({"input_review":review,"result_sealed":false}));
                    }
                    return Ok(());
                }
                return Err(error.into());
            }
        }
        let latest = CanonicalEvidenceStoreFactory::new().load_snapshot(&database, cycle)?;
        let review = managed::input_review::view(&injection, latest.records())?;
        if review["state"] == "awaiting-input-review" && review["assignment_sealed"] != true {
            println!("{}", json!({"input_review":review,"result_available":false,"result_sealed":false}));
            return Ok(());
        }
        println!("{}", stored_result::publish(&database, &latest, injection_id, scope, limitations)?);
        return Ok(());
    }
    if action != "run" {
        return Err("지원하지 않는 검증 명령입니다".into());
    }
    let check_id = options.required_non_blank("check-id")?;
    let id = execution::run_id(&injection, check_id);
    // A retransmission is a query, including after the actor or attempt has changed.
    if let Some(existing) = execution::status(records, &id)? {
        println!("{}", evidence::status_view(root, &existing, records)?);
        return Ok(());
    }
    let review = managed::input_review::view(&injection, records)?;
    if review["state"] == "awaiting-input-review" {
        println!("{}", json!({"input_review":review,"reservation_committed":false,"execution_started":false}));
        return Ok(());
    }
    let binding = DelegatedLifecycleService::executing_code_binding(records, injection_id)?;
    ody_application::services::delegated_restriction_service::active(records, &injection)?.deny_program_start()?;
    let command = execution::command(&injection, records, check_id)?;
    managed::allow_start(&injection, records, check_id)?;
    let (declared, runtime) = control_boundary_service::verification_command_paths(
        injection.stage_work_input(),
        root.to_str().ok_or("유효하지 않은 루트")?,
        cycle,
        injection.attempt().sequence().get(),
    )?;
    let executable = verification_inputs::command_executable(project, &command)
        .map_err(|error| format!("검증 검사 {check_id:?}: {error}"))?;
    ody_project_system::codex_hook::workspace_scope::verification_command_resolved(
        root,
        project,
        &command,
        &executable,
        &declared,
        &runtime,
    ).map_err(|error| format!("검증 검사 {check_id:?}: {error}. 이번 호출은 예약을 생성하지 않았습니다. 이전 결과를 보존하고 새 시도를 요청하기 전에 현재 정의에 따라 명령을 검토하세요."))?;
    // A valid project path is not permission for the Test delegate to modify product files.
    // Apply the same effect gate as direct host execution to the actual registered argv.
    let workdir = verification_inputs::project_path(project, &command.cwd)?;
    if let ody_project_system::codex_hook::product_effect::ProductEffectObservation::Known(
        effects,
    ) = ody_project_system::codex_hook::product_effect::classify_literal_command_with_environment(
        executable.invocation.to_str().ok_or("잘못된 검증 실행파일 경로입니다")?,
        &command.args,
        &workdir,
        project,
        &command.environment,
    ) {
        control_boundary_service::product_effect_gate(
            snapshot.state(),
            control_boundary_service::ProductEffectActor::CurrentDelegate,
            &effects,
        )
        .map_err(|reason| format!("관리형 검증 명령 거부: {reason}"))?;
    }
    let before = verification_inputs::capture_for_injection(project, &injection)?.snapshot;
    managed::matches_snapshot(&injection, &before)?;
    let writer = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&database)?,
    );
    ProjectCodexHookManager::new(root)?.require_no_user_stop_request(cycle)?;
    let claim = compact_wait::append(
        root, project, &database, &writer, &snapshot,
        owner,
        binding,
        check_id,
        Event::Reserved { before },
        &timestamp()?,
    );
    match claim {
        Ok(true) => {}
        result => {
            let latest = CanonicalEvidenceStoreFactory::new().load_snapshot(&database, cycle)?;
            if let Some(existing) = execution::status(latest.records(), &id)? {
                println!("{}", evidence::status_view(root, &existing, latest.records())?);
                return Ok(());
            }
            let review = managed::input_review::view(&injection, latest.records())?;
            let error = result.err().unwrap_or_else(|| execution::AppendError::Validation(
                "시작 예약이 새로 커밋되지 않았습니다".into()));
            if error.confirmed_head_conflict()
                || matches!(error, execution::AppendError::Validation(_)) && review["state"] == "awaiting-input-review" {
                println!("{}", json!({"state":"reservation-not-committed", "input_review":review,
                    "reservation_committed":false,"execution_started":false,"error":error.to_string(),
                    "instruction":"현재 입력·상태를 검토한 뒤 같은 작업에서 이 미예약 검사만 다시 요청하세요. 이번 저장 경합을 이유로 완료한 검사를 재실행하거나 새 시도를 만들지 마세요."}));
                return Ok(());
            }
            return Err(error.into());
        }
    }
    // Retry a fact append only against a freshly verified canonical head; never retry spawn.
    let record = |event: Event, captured: &str| -> Result<()> {
        let fresh = CanonicalEvidenceStoreFactory::new().load_snapshot(&database, cycle)?;
        compact_wait::append(
                root, project, &database, &writer, &fresh,
                owner,
                binding,
                check_id,
                event,
                captured,
            )?;
        Ok(())
    };
    let paths = execution::output_names(check_id).map(|name| {
        format!(".xavi/validation/{cycle}/stage8-attempt{}/{name}", injection.attempt().sequence())
    });
    let spawn = || -> Result<(std::process::Child, String)> {
        for path in &runtime {
            directory(root, Path::new(path))?;
        }
        let stdout = output(root, &paths[0])?;
        let stderr = output(root, &paths[1])?;
        with_prepared_execution_boundary(root, &database, cycle, &injection, binding.source().record_id(), || {
            // Resolve files/executable after any compact wait, immediately before spawn.
            // Hashing stays outside the control lock. A capture is not an OS write lock.
            let captured = verification_inputs::capture_for_injection(project, &injection)?;
            managed::matches_snapshot(&injection, &captured.snapshot)?;
            let executable = captured.executables.get(check_id).ok_or("캡처된 실행파일이 없습니다")?;
            ody_project_system::codex_hook::workspace_scope::verification_command_resolved(
                root, project, &command, executable, &declared, &runtime,
            )?;
            Ok(captured)
        }, |captured| {
            let executable = captured.executables.get(check_id).ok_or("캡처된 실행 파일이 없습니다")?;
            let mut process = verification_inputs::process_command(project, &command, executable)
                .map_err(|error| format!("검증 항목 {check_id:?} command.cwd {:?}: {error}", command.cwd))?;
            process.stdin(Stdio::null()).stdout(Stdio::from(stdout)).stderr(Stdio::from(stderr));
            // Time capture can fail before spawn; never discard a live child on a clock error.
            let captured = timestamp()?;
            let child = process.spawn()?;
            Ok((child, captured))
        })
    };
    let (mut child, started_at) = match spawn() {
        Ok(started) => started,
        Err(e) => {
            record(Event::NotStarted { error: e.to_string() }, &timestamp()?)?;
            return Err(e);
        }
    };
    let pid = child.id();
    // Recording may wait for compact completion. Keep the child, but release the
    // spawn/control lock first so End and other protected control work can run.
    let start_error = record(Event::Started { pid }, &started_at).err();
    // Even if the Started append loses a race, this is still the one known child.
    // A failed wait remains unresolved; PID absence must never manufacture completion.
    let outcome = child.wait()?;
    let after = verification_inputs::capture_for_injection(project, &injection).map(|c| c.snapshot);
    let mut errors = after.as_ref().err().map(ToString::to_string).into_iter().collect::<Vec<_>>();
    let mut artifacts = Vec::new();
    for path in &paths {
        match fs::read(root.join(path)) {
            Ok(bytes) => artifacts.push(execution::Artifact {
                path: path.clone(),
                sha256: Sha256Digest::of_payload(&bytes).to_string(),
            }),
            Err(error) => errors.push(format!("{path}에서 실제 출력을 사용할 수 없음: {error}")),
        }
    }
    let error = (!errors.is_empty()).then(|| errors.join("; "));
    if let Err(error) = record(Event::Finished {
        pid,
        exit_code: outcome.code(),
        after: after.ok(),
        artifacts,
        error,
    }, &timestamp()?) {
        eprintln!(
            "{}",
            json!({"run_id":id,"pid":pid,"exit_code":outcome.code(),
            "completion_commit":"unconfirmed","instruction":"기존 실행을 조회하세요. 다시 시작하지 마세요"})
        );
        return Err(error);
    }
    let latest = CanonicalEvidenceStoreFactory::new().load_snapshot(&database, cycle)?;
    println!(
        "{}",
        json!({"run":execution::status(latest.records(), &id)?.as_ref().map(|r| evidence::status_view(root, r, latest.records())).transpose()?,
        "start_record_warning":start_error.map(|e|e.to_string())})
    );
    Ok(())
}


fn with_prepared_execution_boundary<P, T>(
    root: &Path,
    database: &Path,
    cycle: &str,
    injection: &ody_domain::canonical_delegation::CompleteDelegatedInjection,
    binding_id: &str,
    mut prepare: impl FnMut() -> Result<P>,
    start: impl FnOnce(P) -> Result<T>,
) -> Result<T> {
    let store = ody_project_system::codex_hook::BashAdmissionStore::new(root, cycle)?;
    let (_lock, latest, prepared) = loop {
        let prepared = prepare()?;
        let lock = store.try_cycle_control_lock()?;
        let latest = CanonicalEvidenceStoreFactory.load_snapshot(database, cycle)?;
        if compact_wait::pending(&latest)? {
            drop(lock);
            compact_wait::wait(root, database, cycle, latest)?;
            continue;
        }
        break (lock, latest, prepared);
    };
    let encoded = injection.encode();
    let owner = latest.records().iter().find(|r| {
        r.source().kind() == CanonicalSourceKind::InjectionBundle && r.source().payload() == encoded
    }).ok_or("예약된 지시가 없습니다")?;
    let binding = DelegatedLifecycleService::executing_code_binding(latest.records(), owner.source().record_id())?;
    if binding.source().record_id() != binding_id {
        return Err("시작 전에 예약된 실행 바인딩이 변경되었습니다".into());
    }
    ody_application::services::delegated_restriction_service::active(latest.records(), injection)?.deny_program_start()?;
    if managed::is_managed(injection.stage_work_input()) {
        managed::input_review::require_unchanged(injection, latest.records())?;
    }
    ProjectCodexHookManager::new(root)?.require_no_user_stop_request(cycle)?;
    start(prepared)
}

fn validate_finished_artifacts(
    root: &Path,
    records: &[ody_application::ports::canonical_evidence_store::StoredCanonicalSource],
    injection_id: &str,
) -> Result<()> {
    for receipt in records.iter().filter(|r| execution::is_record(r)).map(execution::decode) {
        let receipt = receipt?;
        if receipt.injection_record_id != injection_id { continue; }
        if let Event::Finished { artifacts, .. } = receipt.event {
            for artifact in artifacts {
                let path = root.join(&artifact.path);
                if path.canonicalize()? != path
                    || Sha256Digest::of_payload(&fs::read(path)?).to_string() != artifact.sha256 {
                    return Err("실제 실행 출력이 변경되었습니다. 원래 실행 확인 기록을 보존하고 불일치를 확인하세요".into());
                }
            }
        }
    }
    Ok(())
}

/// Evidence assembly only reads exact declared files; symlink components are not evidence.
fn artifact_digest(root: &Path, relative: &str) -> Result<String> {
    let mut path = root.to_path_buf();
    for component in Path::new(relative).components() {
        let std::path::Component::Normal(name) = component else {
            return Err("산출물 경로는 BootstrapRoot 상대 경로여야 합니다".into());
        };
        path.push(name);
        if fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err("산출물 경로에 심볼릭 링크가 있습니다".into());
        }
    }
    if !fs::metadata(&path)?.is_file() {
        return Err("산출물은 일반 파일이어야 합니다".into());
    }
    Ok(Sha256Digest::of_payload(&fs::read(path)?).to_string())
}
