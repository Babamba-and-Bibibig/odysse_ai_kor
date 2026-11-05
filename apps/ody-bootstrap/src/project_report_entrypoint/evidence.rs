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
                                "publication contains conflicting evidence references".into()
                            );
                        }
                        selected = Some((
                            reference,
                            attempt,
                            stage["stage"].as_u64().ok_or("missing stage")?,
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
    let id = reference["record_id"].as_str().ok_or("missing source identity")?;
    let record = store.read_source(cycle, id)?.ok_or("referenced source is unavailable")?;
    let payload_hash = record.source().payload_hash().to_string();
    if reference["record_order"].as_u64() != Some(record.order().get())
        || reference["source_ref"].as_str() != Some(record.source().source_ref())
        || reference["payload_sha256"].as_str() != Some(payload_hash.as_str())
    {
        return Err("source differs from immutable publication reference".into());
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
            .ok_or("injection reference is unavailable")?;
        let record = read_reference(store, cycle, reference)?;
        let injection = CompleteDelegatedInjection::decode(record.source().payload())?;
        if injection.attempt().stage().number() != 8
            || Some(injection.attempt().sequence().get()) != attempt["sequence"].as_u64()
        {
            return Err("verification input identity mismatch".into());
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
    if let Some(details) = details.filter(|value| matches!(value["schema"].as_str(),
        Some("xavi.stage8-report-evidence.v1" | "xavi.stage8-check-matrix.v2"))) {
        let artifacts = details["artifacts"].as_array().ok_or("missing artifact bindings")?;
        let matches = artifacts.iter().filter(|artifact| artifact["path"].as_str() == Some(path))
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err("artifact requires exactly one recorded path-to-digest binding".into());
        }
        let expected = matches[0]["sha256"].as_str().ok_or("missing artifact digest")?;
        let bytes = std::fs::read(plain_file(root, path)?)?;
        let digest = Sha256Digest::of_payload(&bytes).to_string();
        if expected != digest {
            return Err("artifact differs from its recorded digest".into());
        }
        return Ok((String::from_utf8(bytes)?, digest));
    }
    let returned = std::str::from_utf8(returned)?;
    // Declarations authorize the path; the actual return must bind the retained bytes too.
    if !returned.contains(&format!("`{path}`")) {
        return Err("return does not explicitly identify the declared artifact".into());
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
        return Err("artifact bytes lack one unambiguous recorded digest".into());
    }
    Ok((String::from_utf8(bytes)?, digest))
}


fn plain_file(root: &Path, relative: &str) -> CliResult<PathBuf> {
    let mut path = root.to_path_buf();
    for component in Path::new(relative).components() {
        let Component::Normal(part) = component else {
            return Err("non-relative evidence path".into());
        };
        path.push(part);
        if std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err("evidence path contains a symbolic link".into());
        }
    }
    if !std::fs::metadata(&path)?.is_file() {
        return Err("evidence is not a regular file".into());
    }
    Ok(path)
}
