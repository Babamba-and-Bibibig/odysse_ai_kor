use std::fs;
use std::path::{Path, PathBuf};

use ody_domain::canonical_evidence::Sha256Digest;

use super::filesystem_helpers::{
    OwnedFile, OwnedStage, ensure_directory, exact_names, integrity, path_exists,
    read_plain, require_directory, require_file, sync_directory, unsafe_path, verify_hash,
    write_new,
};
use super::pointer::{self, CurrentPointer};
use super::{
    ASSET_DIRECTORY, CURRENT_FILE, INDEX_FILE, MANIFEST_FILE, MAX_ASSET_BYTES, MAX_INDEX_BYTES,
    MAX_MANIFEST_BYTES, PUBLICATIONS_DIRECTORY,
    ProjectReportFileExpectations, ProjectReportPublicationId, REPORT_DATA_FILE, SCRIPT_FILE,
    STYLES_FILE, aggregate_artifact_sha256,
};
use crate::project_report_runtime::{
    LoadedProjectReport, ProjectReportDataBundle, ProjectReportPublicationLayout,
    ProjectReportRuntimeResult, PublishedProjectReport, ServedProjectReport,
};

const SERVER_DIRECTORY: &str = "server";
const PROJECT_CURRENT_FILE: &str = "report-current";

struct Layout {
    report_root: PathBuf,
    publications_root: PathBuf,
}

pub(super) fn prepare(
    report_root: &Path,
    publication_id: &ProjectReportPublicationId,
    bundle: &ProjectReportDataBundle<'_>,
) -> ProjectReportRuntimeResult<PublishedProjectReport> {
    let layout = prepare_layout(report_root)?;
    let expected = ProjectReportFileExpectations::from_data_bundle(bundle);
    let final_root = layout.publications_root.join(publication_id.as_str());
    if path_exists(&final_root)? {
        return verify_publication(&final_root, publication_id, expected);
    }

    let mut stage = OwnedStage::create(&layout.publications_root)?;
    write_new(&stage.path.join(REPORT_DATA_FILE), bundle.report_json)?;
    sync_directory(&stage.path)?;
    verify_publication(&stage.path, publication_id, expected)?;

    if let Err(rename_error) = fs::rename(&stage.path, &final_root) {
        if path_exists(&final_root)? {
            let receipt = verify_publication(&final_root, publication_id, expected)?;
            stage.cleanup()?;
            return Ok(receipt);
        }
        return Err(rename_error.into());
    }
    stage.disarm();
    sync_directory(&layout.publications_root)?;
    verify_publication(&final_root, publication_id, expected)
}

pub(super) fn open_existing(
    report_root: &Path,
    publication_id: &ProjectReportPublicationId,
    expected: ProjectReportFileExpectations,
) -> ProjectReportRuntimeResult<PublishedProjectReport> {
    let layout = read_layout(report_root)?;
    verify_publication(
        &layout.publications_root.join(publication_id.as_str()),
        publication_id,
        expected,
    )
}

pub(super) fn find_unique_report_root(
    project_state_root: &Path,
    publication_id: &ProjectReportPublicationId,
) -> ProjectReportRuntimeResult<PathBuf> {
    find_report_root(project_state_root, publication_id)?.ok_or_else(|| {
        integrity(format!("자동 프로젝트 계층에 게시본 {publication_id}가 없습니다"))
    })
}

pub(super) fn find_report_root(
    project_state_root: &Path,
    publication_id: &ProjectReportPublicationId,
) -> ProjectReportRuntimeResult<Option<PathBuf>> {
    require_project_root(project_state_root)?;
    let sessions_root = project_state_root.join("sessions");
    if !path_exists(&sessions_root)? { return Ok(None); }
    require_directory(&sessions_root, "프로젝트 세션 디렉터리")?;
    let mut matching = Vec::new();
    for session in fs::read_dir(&sessions_root)? {
        let session = session?;
        if !session.file_type()?.is_dir() { continue; }
        let cycles_root = session.path().join("cycles");
        if !path_exists(&cycles_root)? { continue; }
        let metadata = fs::symlink_metadata(&cycles_root)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() { continue; }
        for cycle in fs::read_dir(&cycles_root)? {
            let cycle = cycle?;
            if !cycle.file_type()?.is_dir() { continue; }
            let report_root = cycle.path().join("html-report");
            if !path_exists(&report_root)? { continue; }
            if !fs::metadata(&report_root).is_ok_and(|metadata| metadata.is_dir()) { continue; }
            let candidate = report_root.join(PUBLICATIONS_DIRECTORY).join(publication_id.as_str());
            let registered = read_pointer(&report_root.join(CURRENT_FILE))
                .is_ok_and(|(pointer, _)| pointer.publication_id == *publication_id);
            if registered || path_exists(&candidate)? {
                require_directory(&report_root, "싸이클 html-report 디렉터리")?;
                if fs::canonicalize(&report_root)? != report_root {
                    return Err(unsafe_path("선택된 보고서 계층이 정확한 정식 경로가 아닙니다"));
                }
                matching.push(report_root);
            }
        }
    }
    match matching.as_slice() {
        [report_root] => Ok(Some(report_root.clone())),
        [] => Ok(None),
        _ => Err(integrity(format!(
            "자동 프로젝트 계층에 게시본 {publication_id}가 중복됐습니다"
        ))),
    }
}

fn require_project_root(project_state_root: &Path) -> ProjectReportRuntimeResult<()> {
    require_directory(project_state_root, "자동 프로젝트 상태 디렉터리")?;
    if fs::canonicalize(project_state_root)? != project_state_root {
        return Err(unsafe_path("자동 프로젝트 상태 디렉터리는 정확한 정식 경로를 사용해야 합니다"));
    }
    Ok(())
}

fn read_pointer(path: &Path) -> ProjectReportRuntimeResult<(CurrentPointer, Sha256Digest)> {
    let bytes = read_plain(path, Some(pointer::MAX_POINTER_BYTES))?;
    Ok((pointer::decode(&bytes)?, Sha256Digest::of_payload(&bytes)))
}

pub(super) fn project_current_binding(
    project_state_root: &Path,
    required_cycle_id: Option<&str>,
) -> ProjectReportRuntimeResult<(ProjectReportPublicationId, Sha256Digest)> {
    require_project_root(project_state_root)?;
    let (pointer, digest) = read_pointer(&project_state_root.join(PROJECT_CURRENT_FILE))?;
    if let Some(cycle_id) = required_cycle_id {
        let report_root = find_unique_report_root(project_state_root, &pointer.publication_id)?;
        if report_root.parent().and_then(Path::file_name).and_then(|name| name.to_str()) != Some(cycle_id) {
            return Err(integrity("프로젝트 현재 상태가 다른 싸이클에 속합니다"));
        }
        let (cycle_pointer, cycle_digest) = read_pointer(&report_root.join(CURRENT_FILE))?;
        if cycle_pointer.publication_id != pointer.publication_id || cycle_digest != digest {
            return Err(integrity("프로젝트와 싸이클의 현재 포인터가 다릅니다"));
        }
    }
    Ok((pointer.publication_id, digest))
}

pub(super) fn load_project_current(
    project_state_root: &Path,
) -> ProjectReportRuntimeResult<LoadedProjectReport> {
    require_project_root(project_state_root)?;
    let (pointer, _) = read_pointer(&project_state_root.join(PROJECT_CURRENT_FILE))?;
    let root = find_unique_report_root(project_state_root, &pointer.publication_id)?;
    let layout = read_layout(&root)?;
    read_publication(&layout.publications_root.join(pointer.publication_id.as_str()),
        &pointer.publication_id, pointer.expected)
}

pub(super) fn load_named_publication(
    project_state_root: &Path,
    publication_id: &ProjectReportPublicationId,
) -> ProjectReportRuntimeResult<Option<LoadedProjectReport>> {
    let Some(root) = find_report_root(project_state_root, publication_id)? else { return Ok(None); };
    let current = root.join(CURRENT_FILE);
    if !path_exists(&current)? { return Ok(None); }
    let (pointer, _) = read_pointer(&current)?;
    if pointer.publication_id != *publication_id { return Ok(None); }
    let layout = read_layout(&root)?;
    read_publication(&layout.publications_root.join(publication_id.as_str()),
        publication_id, pointer.expected).map(Some)
}

pub(super) fn promote_project_current(
    project_state_root: &Path,
    report_root: &Path,
    published: &PublishedProjectReport,
    expected_pointer_sha256: Sha256Digest,
) -> ProjectReportRuntimeResult<()> {
    require_project_root(project_state_root)?;
    let layout = read_layout(report_root)?;
    let bytes = read_plain(&layout.report_root.join(CURRENT_FILE), Some(pointer::MAX_POINTER_BYTES))?;
    let pointer = pointer::decode(&bytes)?;
    if published.root() != layout.publications_root.join(pointer.publication_id.as_str())
        || bytes != pointer::encode(&pointer.publication_id, ProjectReportFileExpectations::from_receipt(published))
        || Sha256Digest::of_payload(&bytes) != expected_pointer_sha256
    {
        return Err(integrity("검증된 Stage 9 수신과 싸이클 현재 포인터가 다릅니다"));
    }
    write_current_pointer(project_state_root, PROJECT_CURRENT_FILE, &bytes)
}

pub(super) fn promote_current(
    report_root: &Path,
    receipt: &PublishedProjectReport,
) -> ProjectReportRuntimeResult<()> {
    let layout = read_layout(report_root)?;
    let name = receipt
        .root()
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| unsafe_path("게시본 수신 루트에 정식 UTF-8 이름이 없습니다"))?;
    let publication_id = ProjectReportPublicationId::parse(name)?;
    if receipt.root() != layout.publications_root.join(publication_id.as_str()) {
        return Err(unsafe_path("게시본 수신이 이 보고서 저장소에 속하지 않습니다"));
    }
    let expected = ProjectReportFileExpectations::from_receipt(receipt);
    let verified = verify_publication(receipt.root(), &publication_id, expected)?;
    if &verified != receipt {
        return Err(integrity("게시본 수신 필드가 정확한 재조회와 다릅니다"));
    }

    let encoded = pointer::encode(&publication_id, expected);
    write_current_pointer(&layout.report_root, CURRENT_FILE, &encoded)
}

fn write_current_pointer(parent: &Path, name: &str, encoded: &[u8]) -> ProjectReportRuntimeResult<()> {
    let current = parent.join(name);
    if path_exists(&current)? {
        require_file(&current, "현재 보고서 포인터")?;
        if read_plain(&current, Some(pointer::MAX_POINTER_BYTES))? == encoded { return Ok(()); }
    }
    let mut staged = OwnedFile::write(parent, &format!(".{name}-stage"), encoded)?;
    if read_plain(&staged.path, Some(pointer::MAX_POINTER_BYTES))? != encoded {
        return Err(integrity("준비된 현재 포인터의 정확한 바이트 재조회 실패"));
    }
    if path_exists(&current)? { require_file(&current, "현재 보고서 포인터")?; }
    fs::rename(&staged.path, &current)?;
    staged.disarm();
    sync_directory(parent)?;
    if read_plain(&current, Some(pointer::MAX_POINTER_BYTES))? != encoded {
        return Err(integrity("승격된 현재 포인터의 정확한 바이트 재조회 실패"));
    }
    Ok(())
}

pub(super) fn load_current(
    report_root: &Path,
) -> ProjectReportRuntimeResult<PublishedProjectReport> {
    load_current_with_pointer_sha256(report_root).map(|(published, _)| published)
}

pub(super) fn load_current_with_pointer_sha256(
    report_root: &Path,
) -> ProjectReportRuntimeResult<(PublishedProjectReport, Sha256Digest)> {
    let layout = read_layout(report_root)?;
    load_current_from_layout(&layout)
}

pub(super) fn load_current_if_present(
    report_root: &Path,
) -> ProjectReportRuntimeResult<Option<PublishedProjectReport>> {
    load_current_with_pointer_sha256_if_present(report_root)
        .map(|current| current.map(|(published, _)| published))
}

pub(super) fn load_current_with_pointer_sha256_if_present(
    report_root: &Path,
) -> ProjectReportRuntimeResult<Option<(PublishedProjectReport, Sha256Digest)>> {
    let layout = read_report_root(report_root)?;
    let current = layout.report_root.join(CURRENT_FILE);
    if !path_exists(&current)? {
        return Ok(None);
    }
    require_directory(&layout.publications_root, "보고서 게시본 디렉터리")?;
    load_current_from_layout(&layout).map(Some)
}

fn load_current_from_layout(
    layout: &Layout,
) -> ProjectReportRuntimeResult<(PublishedProjectReport, Sha256Digest)> {
    let current = layout.report_root.join(CURRENT_FILE);
    require_file(&current, "현재 보고서 포인터")?;
    let pointer_bytes = read_plain(&current, Some(pointer::MAX_POINTER_BYTES))?;
    let pointer_sha256 = Sha256Digest::of_payload(&pointer_bytes);
    let CurrentPointer { publication_id, expected } = pointer::decode(&pointer_bytes)?;
    let published = verify_publication(
        &layout.publications_root.join(publication_id.as_str()),
        &publication_id,
        expected,
    )?;
    Ok((published, pointer_sha256))
}

fn prepare_layout(report_root: &Path) -> ProjectReportRuntimeResult<Layout> {
    require_directory(report_root, "프로젝트 html-report 디렉터리")?;
    validate_report_root(report_root)?;
    let publications_root = report_root.join(PUBLICATIONS_DIRECTORY);
    ensure_directory(&publications_root, report_root, "보고서 게시본 디렉터리")?;
    validate_report_root(report_root)?;
    Ok(Layout { report_root: report_root.to_path_buf(), publications_root })
}

fn read_layout(report_root: &Path) -> ProjectReportRuntimeResult<Layout> {
    let layout = read_report_root(report_root)?;
    require_directory(&layout.publications_root, "보고서 게시본 디렉터리")?;
    Ok(layout)
}

fn read_report_root(report_root: &Path) -> ProjectReportRuntimeResult<Layout> {
    require_directory(report_root, "프로젝트 html-report 디렉터리")?;
    let publications_root = report_root.join(PUBLICATIONS_DIRECTORY);
    validate_report_root(report_root)?;
    Ok(Layout { report_root: report_root.to_path_buf(), publications_root })
}

fn validate_report_root(root: &Path) -> ProjectReportRuntimeResult<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == PUBLICATIONS_DIRECTORY {
            require_directory(&entry.path(), "보고서 게시본 디렉터리")?;
        } else if name == CURRENT_FILE {
            require_file(&entry.path(), "현재 보고서 포인터")?;
        } else if name == SERVER_DIRECTORY {
            require_directory(&entry.path(), "프로젝트 보고서 서버 상태 디렉터리")?;
        } else {
            return Err(unsafe_path(format!(
                "프로젝트 보고서 루트의 알 수 없는 항목: {}",
                entry.path().display()
            )));
        }
    }
    Ok(())
}

fn verify_publication(
    root: &Path,
    publication_id: &ProjectReportPublicationId,
    expected: ProjectReportFileExpectations,
) -> ProjectReportRuntimeResult<PublishedProjectReport> {
    read_publication(root, publication_id, expected).map(|loaded| loaded.published)
}

pub(super) fn read_publication(
    root: &Path,
    publication_id: &ProjectReportPublicationId,
    expected: ProjectReportFileExpectations,
) -> ProjectReportRuntimeResult<LoadedProjectReport> {
    require_directory(root, "내용 기반 게시본")?;
    let (layout, files) = if path_exists(&root.join(REPORT_DATA_FILE))? {
        exact_names(root, &[REPORT_DATA_FILE])?;
        let report_json = verify_hash(
            &root.join(REPORT_DATA_FILE),
            None,
            expected.manifest_sha256(),
        )?;
        (ProjectReportPublicationLayout::DataOnly, ServedProjectReport::DataOnly { report_json })
    } else {
        exact_names(root, &[ASSET_DIRECTORY, INDEX_FILE, MANIFEST_FILE])?;
        let assets = root.join(ASSET_DIRECTORY);
        require_directory(&assets, "내용 기반 게시본 자원")?;
        exact_names(&assets, &[SCRIPT_FILE, STYLES_FILE])?;
        let index_html = verify_hash(&root.join(INDEX_FILE), Some(MAX_INDEX_BYTES), expected.index_sha256())?;
        let manifest_json = verify_hash(&root.join(MANIFEST_FILE), Some(MAX_MANIFEST_BYTES), expected.manifest_sha256())?;
        let styles_css = verify_hash(&assets.join(STYLES_FILE), Some(MAX_ASSET_BYTES), expected.styles_sha256())?;
        let app_js = verify_hash(&assets.join(SCRIPT_FILE), Some(MAX_ASSET_BYTES), expected.script_sha256())?;
        (ProjectReportPublicationLayout::LegacyBundled, ServedProjectReport::LegacyBundled {
            index_html, manifest_json, styles_css, app_js,
            asset_version: expected.asset_version(),
        })
    };
    if expected.layout().is_some_and(|expected_layout| expected_layout != layout) {
        return Err(integrity(
            "내용 기반 게시본의 실제 파일 배치가 예상 구성과 다릅니다",
        ));
    }
    let published = PublishedProjectReport {
        root: root.to_path_buf(),
        publication_id: Some(publication_id.as_str().to_owned()),
        asset_version: expected.asset_version(),
        artifact_sha256: aggregate_artifact_sha256(expected),
        index_sha256: expected.index_sha256(),
        manifest_sha256: expected.manifest_sha256(),
        styles_sha256: expected.styles_sha256(),
        script_sha256: expected.script_sha256(),
        layout,
    };
    Ok(LoadedProjectReport { published, files })
}
