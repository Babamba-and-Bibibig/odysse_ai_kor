//! Installed, actor-scoped capture/seal and selective code-evidence reading.

use crate::CliOptions;
use ody_application::services::canonical_evidence_service::CanonicalEvidenceService;
use ody_application::services::code_change_evidence::{self, FileMeaning};
use ody_application::services::delegated_lifecycle_service::{
    DelegatedLifecycleService, DurableDelegatedLifecycleView,
};
use ody_domain::canonical_evidence::CanonicalSourceKind;
use ody_domain::canonical_evidence::Sha256Digest;
use ody_evidence_db::CanonicalEvidenceStoreFactory;
use ody_project_system::project_codex_hooks::{ProjectCodexHookManager, ProjectHookState};
use serde_json::json;
use std::error::Error;
use std::path::Path;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

pub(crate) const FILE_EVIDENCE_GUIDANCE: &str = "정확한 일반 파일만 캡처하세요. 상위/캐시 디렉터리와 번들 루트는 대상이 아닙니다. create는 아직 없는 향후 파일을 뜻하며 향후 디렉터리를 뜻하지 않습니다. 확장자로 종류를 추론하지 마세요. seal은 보존된 모든 capture 경로를 읽으며 변경 파일의 이유 목록으로 경로를 제외할 수 없습니다. 실패하면 최초 before 근거를 보존하고 정확한 상관관계 첫 줄, 실패한 경로, 보존된 출처/로그, 봉인된 비교의 누락을 포함해 사실대로 반환하세요. capture 기록은 완료된 diff가 아닙니다. 봉인할 파일에 seal 성공을 미리 기록하거나 수신 확인 뒤 성공을 알리기 위해서만 해당 파일을 다시 쓰지 마세요. 이후 정정 seal은 원래 구현 diff를 복원하지 않습니다.";

pub(crate) fn is_command(arguments: &[String]) -> bool {
    arguments.get(1).is_some_and(|group| group == "code-evidence")
        && matches!(
            arguments.get(2).map(String::as_str),
            Some("context" | "capture" | "seal" | "read")
        )
}

pub(crate) fn is_mutation(arguments: &[String]) -> bool {
    matches!(arguments.get(2).map(String::as_str), Some("capture" | "seal"))
}

pub(crate) fn matches_scope(
    arguments: &[String],
    root: &Path,
    injection_id: Option<&str>,
    cycle_id: &str,
) -> bool {
    let Ok(options) = CliOptions::parse(&arguments[3..]) else { return false };
    options.value("cycle-id").is_none_or(|value| value == cycle_id)
        && options.value("repo-root").and_then(|path| std::fs::canonicalize(path).ok()).as_deref()
            == Some(root)
        && (!is_mutation(arguments)
            || options.value("injection-record-id") == injection_id && injection_id.is_some())
}

pub(crate) fn run(args: &[String]) -> Result<()> {
    let command = args.first().ok_or("context, capture, seal 또는 read가 필요합니다")?;
    let options = CliOptions::parse(&args[1..])?;
    options.ensure_only(&[
        "repo-root",
        "injection-record-id",
        "input-json",
        "record-id",
        "path",
        "cycle-id",
    ])?;
    let root =
        crate::project_context::resolve_bootstrap_root(options.required_non_blank("repo-root")?)?;
    let root = root.as_path();
    let manager = ProjectCodexHookManager::new(root)?;
    let status = manager.status()?;
    if status.state() != ProjectHookState::Configured || status.pending_cycle_id().is_some() {
        return Err("코드 근거에는 검증된 설치 연결이 필요합니다".into());
    }
    let selected = if command == "read" { options.value("cycle-id") } else { None };
    if command != "read" && options.value("cycle-id").is_some() {
        return Err("싸이클 선택은 읽기 전용입니다".into());
    }
    if status.active_cycle_id().is_some()
        && selected.is_some()
        && selected != status.active_cycle_id()
    {
        return Err("활성 작업싸이클의 코드 근거 조회는 현재 싸이클 안으로 제한됩니다".into());
    }
    let cycle = selected
        .or(status.active_cycle_id())
        .ok_or("코드 근거 변경에는 활성 작업싸이클이 필요합니다")?;
    if !cycle.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
        return Err("유효하지 않은 싸이클 식별값입니다".into());
    }
    let database = root.join(".xavi/cycles").join(cycle).join("canonical.sqlite3");
    // An inspection must never create a database. Mutations open for write only after authority validation.
    let snapshot = CanonicalEvidenceStoreFactory::new().load_snapshot(&database, cycle)?;
    let records = snapshot.records();
    if command == "read" {
        let record = records
            .iter()
            .find(|record| record.source().record_id() == options.value("record-id").unwrap_or(""))
            .ok_or("코드 근거 기록을 사용할 수 없습니다")?;
        println!("{}", code_change_evidence::inspect(record, options.value("path"))?);
        return Ok(());
    }
    let view = DelegatedLifecycleService::project_snapshot(records, snapshot.state())?;
    let injection = view.injection().ok_or("코드 근거에는 현재 지시 주입이 필요합니다")?;
    if !injection.stage_code_change_contract_version().is_some_and(|version| version.is_stored_reference()) {
        return Err("이 저장된 지시에 참조 코드 계약이 선언되어 있지 않습니다".into());
    }
    let injection_record = records
        .iter()
        .find(|record| {
            record.source().kind() == CanonicalSourceKind::InjectionBundle
                && record.source().payload() == injection.encode()
        })
        .ok_or("지시 주입 원본이 없습니다")?;
    if command == "context" {
        let exe = crate::project_context::current_executable()?;
        let prefix = vec![exe.to_string_lossy().into_owned(), "code-evidence".into()];
        println!(
            "{}",
            json!({"cycle_id":cycle,"injection_record_id":injection_record.source().record_id(),
            "project_root":root.join("project"),
            "capture_argv":[prefix[0],prefix[1],"capture","--repo-root",root,"--injection-record-id",injection_record.source().record_id(),"--input-json","<JSON array of {path:ProjectRoot-relative,intent:modify|create|delete}>"],
            "seal_argv":[prefix[0],prefix[1],"seal","--repo-root",root,"--injection-record-id",injection_record.source().record_id(),"--input-json","<JSON array of {path,reason,language}>"],
            "instruction":format!("첫 수정 전에 capture를 수행하세요. 수정 후 seal을 수행하세요. 후속 진행에서도 최초 before 스냅샷을 유지하세요. seal 성공 후에는 정확한 짧은 seal 반환만 최종 답변에 복사하세요. 루트/검토 담당: code-evidence read --record-id를 사용하고 실제 변경 구간을 보려면 --path를 선택하세요. {FILE_EVIDENCE_GUIDANCE}")})
        );
        return Ok(());
    }
    if options.value("injection-record-id") != Some(injection_record.source().record_id())
        || !(matches!(&view, DurableDelegatedLifecycleView::RuntimeBound(_))
            || matches!(&view, DurableDelegatedLifecycleView::FollowupPending(pending)
                if pending.pre().is_some() && !pending.post_failed()))
    {
        return Err("코드 capture/seal에는 현재 실제 실행 중인 정확한 담당이 필요합니다".into());
    }
    let binding = DelegatedLifecycleService::executing_code_binding(
        records, injection_record.source().record_id(),
    )?;
    let (before, before_sources) = code_change_evidence::before_files(
        records,
        injection_record.source().record_id(),
        binding.source().record_id(),
    )?;
    let project_root = root.join("project");
    let (files, meanings): (_, Option<Vec<FileMeaning>>) = match command.as_str() {
        "capture" => {
            let requests: Vec<ody_project_system::code_snapshot::CaptureRequest> =
                serde_json::from_str(options.required_non_blank("input-json")?)?;
            (ody_project_system::code_snapshot::capture_before(&project_root, &requests, &before)?, None)
        }
        "seal" => {
            let (files, meanings) = prepare_seal(&project_root, &before, &before_sources,
                options.required_non_blank("input-json")?, &injection.delegated_return_correlation_line())?;
            (files, Some(meanings))
        }
        _ => return Err("지원하지 않는 코드 근거 명령입니다".into()),
    };
    let paths = files.iter().map(|file| file.path.clone()).collect::<Vec<_>>();
    let summary = if command == "capture" {
        Some(capture_summary(&project_root, &files, &before)?)
    } else { None };
    if command == "capture" && paths.iter().all(|path| before.iter().any(|file| &file.path == path))
    {
        println!("{}", json!({"first_before_preserved":paths,"cycle_id":cycle,"project_root":project_root,"first_before":summary}));
        return Ok(());
    }
    let writer = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&database)?,
    );
    let captured =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos().to_string();
    let short = code_change_evidence::append(
        &writer,
        records,
        snapshot.state(),
        injection_record,
        binding,
        files,
        meanings,
        &captured,
    )?;
    if command == "seal" {
        print!("{short}");
    } else {
        let captured = paths.iter().filter(|path| !before.iter().any(|file| &file.path == *path)).collect::<Vec<_>>();
        println!("{}", json!({"captured_first_before":captured,"cycle_id":cycle,"project_root":project_root,"first_before":summary}));
    }
    Ok(())
}

fn prepare_seal(
    root: &Path,
    before: &[code_change_evidence::SnapshotFile],
    before_sources: &[String],
    input: &str,
    correlation_line: &str,
) -> Result<(Vec<code_change_evidence::SnapshotFile>, Vec<FileMeaning>)> {
    let meanings = serde_json::from_str(input)?;
    let paths = before.iter().map(|file| file.path.clone()).collect::<Vec<_>>();
    let files = ody_project_system::code_snapshot::capture(root, &paths).map_err(|error| {
        // This failure precedes opening the writer. It says nothing about earlier seals.
        json!({"operation":"code-evidence seal","phase":"read-after-before-append",
            "seal_record_created_by_this_call":false,"error":error.to_string(),
            "preserved_capture_record_ids":before_sources,"captured_paths":paths,
            "failure_return_first_line":correlation_line,
            "guidance":"보존된 capture 참조를 code-evidence read로 읽으세요. 이유 목록에서 캡처된 경로를 제거할 수 없습니다. 최초 before 근거를 보존하고 실패와 봉인된 비교의 누락을 루트 검토를 위해 반환하세요. seal 참조를 조작하거나 before를 현재 파일/Git HEAD로 대체하지 마세요."}).to_string()
    })?;
    Ok((files, meanings))
}

fn capture_summary(
    root: &Path,
    files: &[code_change_evidence::SnapshotFile],
    before: &[code_change_evidence::SnapshotFile],
) -> Result<serde_json::Value> {
    files.iter().map(|file| {
        let bytes = file.bytes()?;
        Ok(json!({"path":file.path,"resolved_path":root.join(&file.path),
            "exists":bytes.is_some(),"sha256":bytes.as_deref().map(|bytes| Sha256Digest::of_payload(bytes).to_string()),
            "preserved":before.iter().any(|old| old.path == file.path)}))
    }).collect::<Result<Vec<_>>>().map(serde_json::Value::Array)
}
