//! Installed command for explicit user withdrawals. No dispatch or stage transition occurs here.

use crate::CliOptions;
use ody_application::services::{
    canonical_evidence_service::CanonicalEvidenceService,
    control_boundary_service::{ControlBoundaryService, root_turn_recovery::latest_root},
    delegated_lifecycle_service::DelegatedLifecycleService,
    delegated_restriction_service as restriction,
};
use ody_domain::canonical_evidence::CanonicalSourceKind;
use ody_evidence_db::CanonicalEvidenceStoreFactory;
use ody_project_system::{
    codex_hook::BashAdmissionStore,
    project_codex_hooks::{ProjectCodexHookManager, ProjectHookState},
};
use serde_json::json;
use std::{error::Error, fs, path::Path};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

pub(crate) fn is_command(args: &[String]) -> bool {
    args.get(1).is_some_and(|v| v == "delegation")
        && args.get(2).is_some_and(|v| v == "restriction")
}

pub(crate) fn matches_scope(
    args: &[String],
    root: &Path,
    injection_id: Option<&str>,
    root_id: Option<&str>,
    is_root: bool,
) -> bool {
    let Ok(options) = CliOptions::parse(&args[3..]) else { return false };
    if options
        .ensure_only(&["repo-root", "injection-record-id", "root-record-id", "input-json"])
        .is_err()
        || options.value("repo-root").and_then(|v| fs::canonicalize(v).ok()).as_deref()
            != Some(root)
    {
        return false;
    }
    if options.value("input-json").is_some() {
        is_root
            && injection_id.is_some()
            && options.value("injection-record-id") == injection_id
            && root_id.is_some()
            && options.value("root-record-id") == root_id
    } else {
        options.value("root-record-id").is_none()
            && options.value("injection-record-id").is_none_or(|id| Some(id) == injection_id)
    }
}

pub(crate) fn run(args: &[String]) -> Result<()> {
    if args.first().map(String::as_str) != Some("restriction") {
        return Err("delegation restriction 명령이 필요합니다".into());
    }
    let options = CliOptions::parse(&args[1..])?;
    options.ensure_only(&["repo-root", "injection-record-id", "root-record-id", "input-json"])?;
    if options.value("input-json").is_none() && options.value("root-record-id").is_some() {
        return Err("root-record-id는 권한 철회 등록에만 사용합니다".into());
    }
    let roots = crate::project_context::resolve_installed_project_roots(
        options.required_non_blank("repo-root")?,
    )?;
    let root = roots.bootstrap_root().as_path();
    let status = ProjectCodexHookManager::new(root)?.status()?;
    if status.state() != ProjectHookState::Configured || status.pending_cycle_id().is_some() {
        return Err("권한 철회에는 검증된 활성 연결이 필요합니다".into());
    }
    let cycle = status.active_cycle_id().ok_or("권한 철회를 적용할 활성 작업싸이클이 없습니다")?;
    let store = BashAdmissionStore::new(root, cycle)?;
    // Serialize the actual registration against root continuation and managed spawn.
    // A failed lock is not permission to repeat an already started external effect.
    let _lock = options.value("input-json").map(|_| store.try_cycle_control_lock()).transpose()?;
    let database = root.join(".xavi/cycles").join(cycle).join("canonical.sqlite3");
    let snapshot = CanonicalEvidenceStoreFactory.load_snapshot(&database, cycle)?;
    let rows = snapshot.records();
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(rows)?;
    if Path::new(authority.repository_root()) != roots.project_root().as_path() {
        return Err("권한 철회 대상 프로젝트가 권한 근거와 다릅니다".into());
    }
    let view = DelegatedLifecycleService::project_snapshot(rows, snapshot.state())?;
    let injection = view.injection().ok_or("현재 담당 배정이 없습니다")?;
    let bytes = injection.encode();
    let owner = rows
        .iter()
        .rev()
        .find(|r| {
            r.source().kind() == CanonicalSourceKind::InjectionBundle
                && r.source().payload() == bytes
        })
        .ok_or("현재 지시가 없습니다")?;
    let id = owner.source().record_id();
    if options.value("injection-record-id").is_some_and(|given| given != id) {
        return Err("권한 철회가 다른 배정을 선택했습니다".into());
    }
    if let Some(request) = options.value("input-json") {
        if options.required_non_blank("injection-record-id")? != id {
            return Err("권한 철회 대상 지시가 변경되었습니다".into());
        }
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
            .to_string();
        restriction::append(
            &CanonicalEvidenceService::new(CanonicalEvidenceStoreFactory.open_existing(&database)?),
            rows,
            snapshot.state(),
            id,
            options.required_non_blank("root-record-id")?,
            request,
            &at,
        )?;
    }
    let fresh = if options.value("input-json").is_some() {
        Some(CanonicalEvidenceStoreFactory.load_snapshot(&database, cycle)?)
    } else {
        None
    };
    let snapshot = fresh.as_ref().unwrap_or(&snapshot);
    let mut reply = restriction::describe(snapshot.records(), snapshot.state(), id)?;
    let executable = crate::project_context::current_executable()?;
    reply["query_argv"] = json!([
        executable,
        "delegation",
        "restriction",
        "--repo-root",
        root,
        "--injection-record-id",
        id
    ]);
    reply["record_argv_prefix"] = json!([
        executable,
        "delegation",
        "restriction",
        "--repo-root",
        root,
        "--injection-record-id",
        id,
        "--root-record-id",
        latest_root(snapshot.records()).ok_or("현재 루트가 없습니다")?.source().record_id()
    ]);
    println!("{reply}");
    Ok(())
}
