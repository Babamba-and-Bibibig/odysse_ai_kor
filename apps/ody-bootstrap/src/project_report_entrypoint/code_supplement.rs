//! Additive, hash-verified recovery of historically omitted text diffs.
//! Neither canonical history nor an immutable publication is rewritten.

use super::CliResult;
use crate::CliOptions;
use ody_application::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_application::services::canonical_evidence_service::CanonicalEvidenceService;
use ody_application::services::code_change_evidence::{
    FileMeaning, SnapshotFile, generate_changes,
};
use ody_application::services::delegated_lifecycle_service::followup;
use ody_domain::canonical_evidence::Sha256Digest;
use ody_evidence_db::CanonicalEvidenceStoreFactory;
use ody_project_system::project_codex_hooks::ProjectCodexHookManager;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

const SCHEMA: &str = "xavi.code-diff-supplement.v1";

fn path(root: &Path, source: &StoredCanonicalSource) -> PathBuf {
    root.join(".xavi/cycles")
        .join(source.source().cycle_id())
        .join("code-diff-supplements")
        .join(format!("{}.json", source.source().payload_hash()))
}

fn check_parents(root: &Path, candidate: &Path) -> CliResult<()> {
    let mut current = root.to_path_buf();
    for part in candidate.strip_prefix(root)?.components() {
        let Component::Normal(part) = part else { return Err("유효하지 않은 보완 자료 경로입니다".into()) };
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err("보완 자료는 심볼릭 링크를 따라갈 수 없습니다".into());
            }
            Ok(meta)
                if current == candidate && meta.is_file()
                    || current != candidate && meta.is_dir() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
            _ => return Err("유효하지 않은 보완 자료 파일 종류입니다".into()),
        }
    }
    Ok(())
}

fn validate(source: &StoredCanonicalSource, body: &Value) -> CliResult<Value> {
    if body["schema"] != SCHEMA
        || body["cycle_id"] != source.source().cycle_id()
        || body["source_record_id"] != source.source().record_id()
        || body["source_payload_sha256"] != source.source().payload_hash().to_string()
        || !followup::is_return(source)
        || !matches!(source.source().stage().number(), 5 | 7)
    {
        return Err("보완 자료가 원래 코드 반환과 다릅니다".into());
    }
    let text = std::str::from_utf8(source.source().payload())?;
    let mut split = text.splitn(3, '\n');
    if !split.next().is_some_and(|line| line.starts_with("XAVI_DELEGATED_RETURN_V1:"))
        || split.next() != Some("XAVI_STAGE_CODE_CHANGE_SET_V2")
    {
        return Err("보완 자료에는 원래 V2 파일 목록이 필요합니다".into());
    }
    let original: Value = serde_json::from_str(split.next().ok_or("원래 반환에 JSON이 없습니다")?)?;
    let originals = original["files"].as_array().ok_or("원래 파일 목록이 없습니다")?;
    let before: Vec<SnapshotFile> = serde_json::from_value(body["before"].clone())?;
    let after: Vec<SnapshotFile> = serde_json::from_value(body["after"].clone())?;
    if before.is_empty() {
        return Err("보완 자료가 비어 있습니다".into());
    }
    let mut meanings = Vec::new();
    for old in &before {
        let file = originals
            .iter()
            .find(|file| file["path"] == old.path)
            .ok_or("보완 대상 파일이 원래 반환에 없었습니다")?;
        if !file["hunks"].as_array().is_some_and(Vec::is_empty)
            || !matches!(
                file["diff_unavailable_reason"]["code"].as_str(),
                Some("exceeds-return-bound" | "unrepresentable-lines")
            )
        {
            return Err("보완 자료는 기존 근거나 바이너리 근거를 대체할 수 없습니다".into());
        }
        let new =
            after.iter().find(|new| new.path == old.path).ok_or("보완 자료의 변경 후 자료가 없습니다")?;
        for (snapshot, key) in [(old, "before_sha256"), (new, "after_sha256")] {
            let hash = snapshot
                .bytes()?
                .as_deref()
                .map(|bytes| Sha256Digest::of_payload(bytes).to_string());
            if serde_json::to_value(hash)? != file[key] {
                return Err("보완 자료 바이트가 원래 파일 해시와 다릅니다".into());
            }
        }
        meanings.push(FileMeaning {
            path: old.path.clone(),
            reason: file["reason"].as_str().ok_or("원래 변경 이유가 없습니다")?.into(),
            language: serde_json::from_value(file["language"].clone())?,
        });
    }
    let generated =
        generate_changes(&before, &after, &meanings, original["correction_bases"].clone())?;
    let files = generated["files"].as_array().ok_or("복원된 파일 목록이 없습니다")?;
    if files.iter().any(|file| !file["diff_unavailable_reason"].is_null()) {
        return Err("보완 자료에서 정확한 텍스트 hunk를 복원하지 못했습니다".into());
    }
    for file in files {
        let original = originals
            .iter()
            .find(|original| original["path"] == file["path"])
            .ok_or("원본이 없습니다")?;
        if original["change_kind"] != file["change_kind"] {
            return Err("보완 자료의 파일 변경 종류가 다릅니다".into());
        }
    }
    Ok(
        json!({"availability":"available","source_payload_sha256":source.source().payload_hash().to_string(),
        "provenance":body["provenance"],"files":files,
        "notice":"기존 반환에서 빠졌던 비교를 기록된 전후 SHA-256과 일치하는 원본 바이트로 복원한 보완 자료입니다. 당시 반환·판정·게시본은 그대로 보존됩니다."}),
    )
}

pub(super) fn load(root: &Path, source: &StoredCanonicalSource) -> Value {
    let candidate = path(root, source);
    if !candidate.exists() {
        return Value::Null;
    }
    let result = (|| -> CliResult<Value> {
        check_parents(root, &candidate)?;
        let bytes = fs::read(&candidate)?;
        let body: Value = serde_json::from_slice(&bytes)?;
        let mut result = validate(source, &body)?;
        result["content_sha256"] = json!(Sha256Digest::of_payload(&bytes).to_string());
        Ok(result)
    })();
    result.unwrap_or_else(|error| json!({"availability":"unavailable","reason":error.to_string()}))
}

fn publish(candidate: &Path, bytes: &[u8]) -> CliResult<()> {
    // Publish only a complete synced file. A crash cannot expose a partial final artifact.
    let parent = candidate.parent().ok_or("보완 자료의 상위 경로가 없습니다")?;
    let temporary = parent.join(format!(
        ".supplement-{}-{}.tmp",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()
    ));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&temporary)?;
    let result = (|| -> CliResult<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        match fs::hard_link(&temporary, candidate) {
            Ok(()) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::AlreadyExists
                    && fs::symlink_metadata(candidate)?.is_file()
                    && fs::read(candidate)? == bytes => {}
            Err(error) => return Err(error.into()),
        }
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    drop(file);
    let cleanup = fs::remove_file(&temporary);
    result?;
    cleanup?;
    Ok(())
}

pub(super) fn run(args: &[String]) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "cycle-id", "source-record-id", "input-file"])?;
    let verified =
        crate::project_context::resolve_bootstrap_root(options.required_non_blank("repo-root")?)?;
    let root = verified.as_path();
    let status = ProjectCodexHookManager::new(root)?.status()?;
    if status.active_cycle_id().is_some() || status.pending_cycle_id().is_some() {
        return Err("과거 코드 근거 보완에는 연결 해제 상태의 Ody 유지보수가 필요합니다".into());
    }
    let cycle = options.required_non_blank("cycle-id")?;
    if !cycle.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
        return Err("유효하지 않은 싸이클 식별값입니다".into());
    }
    let database = root.join(".xavi/cycles").join(cycle).join("canonical.sqlite3");
    check_parents(root, &database)?;
    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(database)?,
    );
    let snapshot = evidence.read_cycle_snapshot(cycle)?;
    if !snapshot.state().is_terminal() {
        return Err("보완 자료로 활성 싸이클을 복구할 수 없습니다".into());
    }
    let source = snapshot
        .records()
        .iter()
        .find(|record| {
            record.source().record_id() == options.value("source-record-id").unwrap_or("")
        })
        .ok_or("원래 원본 기록을 찾을 수 없습니다")?;
    let input = Path::new(options.required_non_blank("input-file")?);
    if !fs::symlink_metadata(input)?.is_file() {
        return Err("보완 자료 입력은 일반 파일이어야 합니다".into());
    }
    let body: Value = serde_json::from_slice(&fs::read(input)?)?;
    let result = validate(source, &body)?;
    let bytes = serde_json::to_vec(&body)?;
    let candidate = path(root, source);
    check_parents(root, &candidate)?;
    fs::create_dir_all(candidate.parent().ok_or("보완 자료의 상위 경로가 없습니다")?)?;
    check_parents(root, &candidate)?;
    publish(&candidate, &bytes)?;
    if fs::read(&candidate)? != bytes {
        return Err("다시 읽은 보완 자료가 다릅니다".into());
    }
    println!(
        "{}",
        json!({"path":candidate,"sha256":Sha256Digest::of_payload(&bytes).to_string(),
        "files":result["files"].as_array().map(Vec::len),"original_source_preserved":true})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ody_domain::canonical_cycle::{CanonicalStage, CycleState};
    use ody_domain::canonical_evidence::{
        CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
        CycleStateFingerprint, ProvenanceRef, RuntimeProvenance,
    };
    use std::num::NonZeroU64;

    #[test]
    fn case12_supplement_publication_is_complete_immutable_and_replayable() {
        let folder = std::env::temp_dir().join(format!(
            "ody-case12-publish-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir(&folder).unwrap();
        let path = folder.join("supplement.json");
        publish(&path, b"complete original artifact").unwrap();
        publish(&path, b"complete original artifact").unwrap();
        assert!(publish(&path, b"changed artifact").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"complete original artifact");
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
        fs::remove_file(path).unwrap();
        fs::remove_dir(folder).unwrap();
    }

    #[test]
    fn case12_supplement_rechecks_original_hashes_and_preserves_source() {
        let before = SnapshotFile::new("file.rs".into(), Some(b"old\n")).unwrap();
        let after = SnapshotFile::new("file.rs".into(), Some(b"new\n")).unwrap();
        let body = json!({"schema":"xavi.stage-code-change-set.v2","outcome":"changed","unavailable_reason":null,"correction_bases":[],"files":[{
            "path":"file.rs","change_kind":"modified","language":"rust","reason":"fix", "before_sha256":Sha256Digest::of_payload(b"old\n").to_string(),
            "after_sha256":Sha256Digest::of_payload(b"new\n").to_string(),"hunks":[],"diff_unavailable_reason":{"code":"exceeds-return-bound","detail":"original limitation"}}]});
        let payload = format!(
            "XAVI_DELEGATED_RETURN_V1:{}\nXAVI_STAGE_CODE_CHANGE_SET_V2\n{body}",
            "a".repeat(64)
        );
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "original".into(),
                cycle_id: "cycle-one".into(),
                source_ref: "original-ref".into(),
                stage: CanonicalStage::Implementation,
                role: CanonicalRole::Codegen,
                kind: CanonicalSourceKind::AgentReturn,
                captured_at: "original-time".into(),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::Unavailable,
                ),
                related_source_record_ids: vec![],
            },
            payload.as_bytes(),
        )
        .unwrap();
        let state = CycleStateFingerprint::of(CycleState::start());
        let record = StoredCanonicalSource::new(NonZeroU64::MIN, source, state, state, None);
        let supplement = json!({"schema":SCHEMA,"cycle_id":"cycle-one","source_record_id":"original",
            "source_payload_sha256":record.source().payload_hash().to_string(),"before":[before],"after":[after],"provenance":"original trace"});
        let recovered = validate(&record, &supplement).unwrap();
        assert_eq!(recovered["files"][0]["hunks"][0]["lines"][1]["text"], "new");
        for bad in ["source_payload_sha256", "source_record_id", "cycle_id"] {
            let mut changed = supplement.clone();
            changed[bad] = json!("wrong");
            assert!(validate(&record, &changed).is_err());
        }
        let mut wrong = supplement;
        wrong["after"][0]["bytes_hex"] = json!("00");
        assert!(validate(&record, &wrong).is_err());
        assert_eq!(record.source().payload(), payload.as_bytes());
    }
}
