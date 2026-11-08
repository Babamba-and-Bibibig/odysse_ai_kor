//! Resolve existing evidence from its original execution, independently of new-run permission.

use super::*;
use execution::{Event, Receipt};

/// Verified provenance passed to a filesystem adapter. This grants no execution or write effect.
#[derive(Debug, Clone, Serialize)]
pub struct Source {
    /// Original execution and instruction identity.
    pub receipt: Receipt,
    /// Exact BootstrapRoot-relative file.
    pub path: String,
    /// Digest captured at completion, when the original receipt actually contains one.
    pub original_sha256: Option<String>,
    /// Whether authority comes from an artifact, exact declaration or exclusive output argument.
    pub authority: &'static str,
}

/// Current roots may inspect an earlier run in the same cycle; a current Test may only read its
/// own instruction. The caller verifies the current runtime actor, never a caller-supplied role.
pub fn resolve(
    records: &[StoredCanonicalSource],
    cycle: &str,
    run: &str,
    path: &str,
    bootstrap: &str,
    current_test_injection: Option<&str>,
    is_root: bool,
) -> Result<Source> {
    require(
        is_root || current_test_injection.is_some(),
        "evidence needs the current root or Test",
    )?;
    require(plain_runtime_suffix(path), "evidence path must be an exact bootstrap-relative file")?;
    let receipt = execution::status(records, run)?.ok_or("original verification run is absent")?;
    require(
        is_root || current_test_injection == Some(receipt.injection_record_id.as_str()),
        "evidence belongs to another Test instruction",
    )?;
    let owner = records
        .iter()
        .find(|r| {
            r.source().record_id() == receipt.injection_record_id
                && r.source().kind() == CanonicalSourceKind::InjectionBundle
        })
        .ok_or("original verification instruction is absent")?;
    let injection =
        CompleteDelegatedInjection::decode(owner.source().payload()).map_err(|e| e.to_string())?;
    require(
        injection.cycle_id() == cycle && owner.source().cycle_id() == cycle,
        "evidence belongs to another cycle",
    )?;
    let Event::Finished { artifacts, .. } = &receipt.event else {
        return Err(
            "evidence requires an observed completed run; inspect its original status".into()
        );
    };
    // Replay the selected run against its original prefixes, never today's inputs or actor.
    for (index, record) in records.iter().enumerate().filter(|(_, r)| execution::is_record(r)) {
        if execution::decode(record)?.run_id == run {
            execution::validate_record(record, &records[..index])?;
        }
    }
    let original_sha256 = artifacts.iter().find(|a| a.path == path).map(|a| a.sha256.clone());
    let declared = crate::services::control_boundary_service::verification_evidence_files(
        injection.stage_work_input(),
        cycle,
        injection.attempt().sequence().get(),
    )?;
    let authority = if original_sha256.is_some() {
        "finished-artifact"
    } else if declared.iter().any(|p| p == path) {
        "original-instruction-declaration"
    } else {
        let work = plan(&injection)?.ok_or("original managed plan is absent")?;
        require(
            exclusive_output(&work, &injection, records, &receipt.check_id, path, bootstrap)?,
            "evidence provenance is unconfirmed: file is neither declared nor in this check's exclusive output runtime",
        )?;
        "check-output-runtime"
    };
    Ok(Source { receipt, path: path.into(), original_sha256, authority })
}

fn exclusive_output(
    work: &Work,
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
    check_id: &str,
    path: &str,
    bootstrap: &str,
) -> Result<bool> {
    let Some(runtime) = &work.runtime_paths else { return Ok(false) };
    let prefix = format!(
        ".xavi/validation/{}/stage8-attempt{}/",
        injection.cycle_id(),
        injection.attempt().sequence()
    );
    let root_prefix = format!("{bootstrap}/");
    for output in &runtime.output_roots {
        let relative = output.strip_prefix(&root_prefix).unwrap_or(output);
        if !plain_runtime_suffix(relative)
            || !relative
                .strip_prefix(&prefix)
                .is_some_and(|s| s.starts_with("runtime/") || s.starts_with("tmp/"))
            || !path.starts_with(&format!("{relative}/"))
        {
            continue;
        }
        let absolute = format!("{bootstrap}/{relative}");
        let mut owners = Vec::new();
        for check in &work.checks {
            let command = execution::command(injection, records, &check.id)?;
            if command.args.iter().any(|a| {
                a == &absolute
                    || a == relative
                    || a.strip_prefix(&root_prefix).unwrap_or(a).strip_prefix(&prefix).is_some()
                        && (a.starts_with(&format!("{absolute}/"))
                            || absolute.starts_with(&format!("{a}/"))
                            || a.starts_with(&format!("{relative}/"))
                            || relative.starts_with(&format!("{a}/")))
            }) {
                owners.push(check.id.as_str());
            }
        }
        if owners == [check_id] {
            return Ok(true);
        }
    }
    Ok(false)
}
