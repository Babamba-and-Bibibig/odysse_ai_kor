//! Read-only original evidence selected by an already verified immutable publication.

use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};
use ody_application::ports::canonical_evidence_store::{
    CanonicalEvidenceStore, StoredCanonicalSource,
};
use ody_application::services::control_boundary_service::verification_evidence_files;
use ody_domain::canonical_delegation::CompleteDelegatedInjection;
use ody_domain::canonical_evidence::Sha256Digest;
use ody_evidence_db::CanonicalEvidenceStoreFactory;
use ody_report_runtime::project_report_runtime::PersistentProjectReportSelection;

use super::{CliResult, trust};

pub(super) fn load(
    root: &Path,
    selection: &PersistentProjectReportSelection,
    cycle_id: &str,
    order: u64,
) -> CliResult<Option<Vec<u8>>> {
    let Some(publication) = trust::load_for_serving(root, selection)? else { return Ok(None) };
    let Some(bytes) = publication.report_json()? else { return Ok(None) };
    let report: Value = serde_json::from_slice(bytes)?;
    let Some((reference, attempt, stage)) = select_reference(&report, cycle_id, order)? else {
        return Ok(None);
    };
    // Membership comes from the immutable report, not a request-supplied source ID or file path.
    let database = plain_file(root, &format!(".xavi/cycles/{cycle_id}/canonical.sqlite3"))?;
    let store = CanonicalEvidenceStoreFactory::new().open_read_only(database)?;
    let record = read_reference(&store, cycle_id, reference)?;
    let payload = record.source().payload();
    let filtered = ody_project_system::codex_return_source::filtered_evidence_payload(payload)?;
    let text = std::str::from_utf8(&filtered).ok();
    let payload_hex = text.is_none().then(|| {
        use std::fmt::Write as _;
        let mut hex = String::with_capacity(filtered.len() * 2);
        for byte in &filtered {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    });
    let prompt = CompleteDelegatedInjection::decode(payload)
        .ok()
        .and_then(|injection| String::from_utf8(injection.exact_prompt().to_vec()).ok());
    let artifacts = if stage == 8
        && attempt.pointer("/orchestration_exchange/agent_return/reference") == Some(reference)
    {
        verification_artifacts(root, &store, cycle_id, attempt, payload)
    } else {
        Vec::new()
    };
    Ok(Some(serde_json::to_vec(&json!({
        "schema": "xavi-report-evidence-v1", "cycle_id": cycle_id,
        "reference": reference, "text": text, "payload_hex": payload_hex, "prompt": prompt,
        "filtered": filtered != payload, "content_sha256": Sha256Digest::of_payload(&filtered).to_string(),
        "artifacts": artifacts,
        "code_diff_supplement": super::code_supplement::load(root, &record),
    }))?))
}

fn select_reference<'a>(
    report: &'a Value,
    cycle: &str,
    order: u64,
) -> CliResult<Option<(&'a Value, &'a Value, u64)>> {
    let mut selected = None;
    for group in ["sessions", "unsequenced_legacy"] {
        for segment in report[group]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|session| session["segments"].as_array().into_iter().flatten())
        {
            if segment["logical_cycle_id"].as_str() != Some(cycle)
                || segment
                    .pointer("/canonical_cutoff/cycle_order")
                    .and_then(Value::as_u64)
                    .is_none_or(|cutoff| order > cutoff)
            {
                continue;
            }
            for stage in segment["stages"].as_array().into_iter().flatten() {
                for attempt in stage["attempts"].as_array().into_iter().flatten() {
                    for evidence in attempt["raw_evidence"].as_array().into_iter().flatten() {
                        let reference = &evidence["reference"];
                        if reference["record_order"].as_u64() != Some(order) {
                            continue;
                        }
                        if selected.is_some_and(|(prior, _, _)| prior != reference) {
                            return Err(
                                "게시본에 충돌하는 근거 참조가 있습니다".into()
                            );
                        }
                        selected = Some((
                            reference,
                            attempt,
                            stage["stage"].as_u64().ok_or("단계가 없습니다")?,
                        ));
                    }
                }
            }
        }
    }
    Ok(selected)
}

fn read_reference(
    store: &dyn CanonicalEvidenceStore,
    cycle: &str,
    reference: &Value,
) -> CliResult<StoredCanonicalSource> {
    let id = reference["record_id"].as_str().ok_or("원문 식별 정보가 없습니다")?;
    let record = store.read_source(cycle, id)?.ok_or("참조된 원문을 사용할 수 없습니다")?;
    let payload_hash = record.source().payload_hash().to_string();
    if reference["record_order"].as_u64() != Some(record.order().get())
        || reference["source_ref"].as_str() != Some(record.source().source_ref())
        || reference["payload_sha256"].as_str() != Some(payload_hash.as_str())
    {
        return Err("원문이 변경 불가능한 게시본 참조와 다릅니다".into());
    }
    Ok(record)
}

fn verification_artifacts(
    root: &Path,
    store: &dyn CanonicalEvidenceStore,
    cycle: &str,
    attempt: &Value,
    returned: &[u8],
) -> Vec<Value> {
    let declared = (|| -> CliResult<(Vec<String>, Option<Value>)> {
        let reference = attempt
            .pointer("/orchestration_exchange/injection/reference")
            .ok_or("주입 참조를 사용할 수 없습니다")?;
        let record = read_reference(store, cycle, reference)?;
        let injection = CompleteDelegatedInjection::decode(record.source().payload())?;
        if injection.attempt().stage().number() != 8
            || Some(injection.attempt().sequence().get()) != attempt["sequence"].as_u64()
        {
            return Err("검증 입력 식별 정보가 일치하지 않습니다".into());
        }
        let paths = verification_evidence_files(
            injection.stage_work_input(),
            cycle,
            injection.attempt().sequence().get(),
        )?;
        let matrix = injection.decode_stage8_check_matrix_return(returned)?;
        let details = serde_json::from_slice::<Value>(matrix.detailed_raw_evidence()).ok();
        Ok((paths, details))
    })();
    let Ok((paths, details)) = declared else { return Vec::new() };
    paths
        .into_iter()
        .map(|path| match read_artifact(root, &path, returned, details.as_ref()) {
            Ok((text, digest)) => {
                json!({"path":path, "availability":"available", "text":text, "sha256":digest})
            }
            Err(_) => json!({"path":path, "availability":"unavailable",
                "reason":"선언된 검증 파일을 당시 반환 근거와 대조할 수 없습니다."}),
        })
        .collect()
}

fn read_artifact(
    root: &Path,
    path: &str,
    returned: &[u8],
    details: Option<&Value>,
) -> CliResult<(String, String)> {
    if let Some(details) = details.filter(|value| value["schema"] == "xavi.stage8-report-evidence.v1") {
        let artifacts = details["artifacts"].as_array().ok_or("산출물 연결이 없습니다")?;
        let matches = artifacts.iter().filter(|artifact| artifact["path"].as_str() == Some(path))
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err("산출물에는 기록된 경로와 해시의 연결이 정확히 하나여야 합니다".into());
        }
        let expected = matches[0]["sha256"].as_str().ok_or("산출물 해시가 없습니다")?;
        let bytes = std::fs::read(plain_file(root, path)?)?;
        let digest = Sha256Digest::of_payload(&bytes).to_string();
        if expected != digest {
            return Err("산출물이 기록된 해시와 다릅니다".into());
        }
        return Ok((String::from_utf8(bytes)?, digest));
    }
    let returned = std::str::from_utf8(returned)?;
    // Declarations authorize the path; the actual return must bind the retained bytes too.
    if !returned.contains(&format!("`{path}`")) {
        return Err("반환이 선언된 산출물을 명시적으로 식별하지 않습니다".into());
    }
    let bytes = std::fs::read(plain_file(root, path)?)?;
    let digest = Sha256Digest::of_payload(&bytes).to_string();
    let hashes = returned
        .match_indices("SHA-256")
        .filter_map(|(offset, marker)| {
            let rest = returned[offset + marker.len()..].trim_start_matches(|c: char| {
                c.is_whitespace() || matches!(c, ':' | '=' | '`' | '"')
            });
            let hash = rest.get(..64)?;
            (hash.bytes().all(|b| b.is_ascii_hexdigit())
                && !rest.as_bytes().get(64).is_some_and(u8::is_ascii_hexdigit))
            .then(|| hash.to_ascii_lowercase())
        })
        .collect::<std::collections::BTreeSet<_>>();
    // Legacy prose has no typed file-to-digest mapping. Multiple distinct digests are ambiguous.
    if hashes.len() != 1 || !hashes.contains(digest.as_str()) {
        return Err("산출물 바이트에 명확히 기록된 단일 해시가 없습니다".into());
    }
    Ok((String::from_utf8(bytes)?, digest))
}

fn plain_file(root: &Path, relative: &str) -> CliResult<PathBuf> {
    let mut path = root.to_path_buf();
    for component in Path::new(relative).components() {
        let Component::Normal(part) = component else {
            return Err("근거 경로가 상대 경로가 아닙니다".into());
        };
        path.push(part);
        if std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err("근거 경로에 심볼릭 링크가 있습니다".into());
        }
    }
    if !std::fs::metadata(&path)?.is_file() {
        return Err("근거가 일반 파일이 아닙니다".into());
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case13_selects_only_published_cycle_sources_within_the_cutoff() {
        let reference = json!({"record_order":23,"record_id":"return-5",
            "source_ref":"source:return-5","payload_sha256":"a".repeat(64)});
        let report = json!({"sessions":[{"segments":[{
            "logical_cycle_id":"cycle-one", "canonical_cutoff":{"cycle_order":57},
            "stages":[{"stage":5,"attempts":[{"sequence":5,
                "raw_evidence":[{"reference":reference}]}]}]
        }]}]});
        let selected = select_reference(&report, "cycle-one", 23).unwrap().unwrap();
        assert_eq!(selected.0, &reference);
        assert_eq!(selected.2, 5);
        assert!(select_reference(&report, "cycle-two", 23).unwrap().is_none());
        assert!(select_reference(&report, "cycle-one", 24).unwrap().is_none());
        let mut changed = report.clone();
        changed["sessions"][0]["segments"][0]["canonical_cutoff"]["cycle_order"] = json!(22);
        assert!(select_reference(&changed, "cycle-one", 23).unwrap().is_none());
        let mut duplicate = report["sessions"][0]["segments"][0].clone();
        duplicate["stages"][0]["attempts"][0]["raw_evidence"][0]["reference"]["payload_sha256"] =
            json!("b".repeat(64));
        let mut conflicted = report;
        conflicted["sessions"][0]["segments"].as_array_mut().unwrap().push(duplicate);
        assert!(select_reference(&conflicted, "cycle-one", 23).is_err());
    }

    #[test]
    fn case13_artifact_requires_recorded_path_and_exact_retained_bytes() {
        let root = std::env::temp_dir().join(format!(
            "ody-case13-artifact-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let text = "{\"checks\":[{\"id\":\"DOC-SCOPE\",\"result\":\"PASS\"}]}\n";
        let hash = Sha256Digest::of_payload(text.as_bytes()).to_string();
        std::fs::write(root.join("results.json"), text).unwrap();
        let returned = format!("증거: `results.json`\nSHA-256 `{hash}`");
        assert_eq!(
            read_artifact(&root, "results.json", returned.as_bytes(), None).unwrap(),
            (text.to_owned(), hash)
        );
        assert!(
            read_artifact(&root, "results.json", b"path and digest were not recorded", None).is_err()
        );
        let identifiers = format!(
            "XAVI_DELEGATED_RETURN_V1:{}\ncycle-{}\n{returned}",
            "c".repeat(64),
            "a".repeat(64)
        );
        assert!(read_artifact(&root, "results.json", identifiers.as_bytes(), None).is_ok());
        let ambiguous = format!("{returned}\n SHA-256 `{}`", "b".repeat(64));
        assert!(read_artifact(&root, "results.json", ambiguous.as_bytes(), None).is_err());
        std::fs::write(root.join("results.json"), b"changed after the check").unwrap();
        assert!(read_artifact(&root, "results.json", returned.as_bytes(), None).is_err());
        assert!(plain_file(&root, "../results.json").is_err());
        assert!(plain_file(&root, "/results.json").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("results.json"), root.join("link.json")).unwrap();
            assert!(plain_file(&root, "link.json").is_err());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn case15_artifacts_bind_each_declared_path_to_its_own_digest() {
        let root = std::env::temp_dir().join(format!("ody-case15-artifacts-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let mut bindings = Vec::new();
        for (path, content) in [("results.json", "{\"commands\":[]}"), ("comparison.json", "{\"same\":true}")] {
            std::fs::write(root.join(path), content).unwrap();
            bindings.push(json!({"path":path,"sha256":Sha256Digest::of_payload(content.as_bytes()).to_string()}));
        }
        let details = json!({"schema":"xavi.stage8-report-evidence.v1","artifacts":bindings});
        for path in ["results.json", "comparison.json"] {
            assert!(read_artifact(&root, path, b"", Some(&details)).is_ok());
        }
        assert!(read_artifact(&root, "undeclared.json", b"", Some(&details)).is_err());
        let mut duplicate = details.clone();
        duplicate["artifacts"].as_array_mut().unwrap().push(bindings[0].clone());
        assert!(read_artifact(&root, "results.json", b"", Some(&duplicate)).is_err());
        let mut swapped = details.clone();
        swapped["artifacts"][0]["sha256"] = bindings[1]["sha256"].clone();
        assert!(read_artifact(&root, "results.json", b"", Some(&swapped)).is_err());
        std::fs::write(root.join("results.json"), b"changed").unwrap();
        assert!(read_artifact(&root, "results.json", b"", Some(&details)).is_err());
        std::fs::remove_file(root.join("comparison.json")).unwrap();
        assert!(read_artifact(&root, "comparison.json", b"", Some(&details)).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
