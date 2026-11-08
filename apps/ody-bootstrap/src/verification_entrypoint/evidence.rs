//! Exact CLI and bounded output for existing evidence. No verification mutation occurs here.

use super::*;
use ody_application::{
    ports::canonical_evidence_store::StoredCanonicalSource,
    services::selective_verification::managed::evidence as provenance,
};
use ody_project_system::verification_evidence::Page;

pub(crate) fn validate_options(options: &CliOptions) -> Result<()> {
    options.ensure_only(&[
        "repo-root",
        "run-id",
        "path",
        "member",
        "offset",
        "max-bytes",
        "sha256",
    ])?;
    for name in ["repo-root", "run-id", "path"] {
        options.required_non_blank(name)?;
    }
    let offset = options.value("offset").unwrap_or("0").parse::<u64>()?;
    if options.value("max-bytes").unwrap_or("8192").parse::<usize>()? == 0 {
        return Err("max-bytes must be positive".into());
    }
    if offset > 0 && options.value("sha256").is_none() {
        return Err("continuation requires the previous observed sha256".into());
    }
    if options
        .value("sha256")
        .is_some_and(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("sha256 must be the supplied previous page digest".into());
    }
    Ok(())
}

pub(crate) fn argv(root: &Path, run: &str, path: &str) -> Result<Vec<String>> {
    Ok(vec![
        crate::project_context::current_executable()?.to_string_lossy().into_owned(),
        "verification".into(),
        "read-evidence".into(),
        "--repo-root".into(),
        root.to_string_lossy().into_owned(),
        "--run-id".into(),
        run.into(),
        "--path".into(),
        path.into(),
    ])
}

pub(crate) fn status_view(
    root: &Path,
    receipt: &execution::Receipt,
    records: &[StoredCanonicalSource],
) -> Result<serde_json::Value> {
    let mut value = execution::view(receipt);
    let owner = records
        .iter()
        .find(|r| r.source().record_id() == receipt.injection_record_id)
        .ok_or("run instruction absent")?;
    let injection = ody_domain::canonical_delegation::CompleteDelegatedInjection::decode(
        owner.source().payload(),
    )?;
    if let Some(prerequisites) =
        ody_application::services::selective_verification::managed::prerequisites::view(
            &injection, records,
        )?
    {
        value["success_prerequisites"] = prerequisites;
    }
    if let Event::Finished { artifacts, .. } = &receipt.event {
        value["read_evidence_argv"] =
            json!(argv(root, &receipt.run_id, "<exact declared file or check output file>")?);
        value["artifact_read_argv"] = json!(
            artifacts
                .iter()
                .map(|a| argv(root, &receipt.run_id, &a.path))
                .collect::<Result<Vec<_>>>()?
        );
    }
    Ok(value)
}

pub(super) fn read(
    root: &Path,
    cycle: &str,
    records: &[StoredCanonicalSource],
    options: &CliOptions,
) -> Result<()> {
    let run = options.required_non_blank("run-id")?;
    let path = options.required_non_blank("path")?;
    let member = options.value("member");
    let result = (|| -> Result<String> {
        let source = provenance::resolve(
            records,
            cycle,
            run,
            path,
            root.to_str().ok_or("BootstrapRoot is not UTF-8")?,
            None,
            true,
        )?;
        let budget = options.value("max-bytes").unwrap_or("8192").parse::<usize>()?;
        let page = ody_project_system::verification_evidence::read(
            root,
            path,
            member,
            source.original_sha256.as_deref(),
            options.value("sha256"),
            options.value("offset").unwrap_or("0").parse()?,
            budget,
        )?;
        render(&source, &page, argv(root, run, path)?, member, budget)
    })();
    match result {
        Ok(output) => { println!("{output}"); Ok(()) }
        Err(error) => Err(format!("evidence read failed (run={run}, path={path}, member={member:?}): {error}; original execution and FAIL/UNRUN are unchanged").into()),
    }
}

fn render(
    source: &provenance::Source,
    page: &Page,
    mut base: Vec<String>,
    member: Option<&str>,
    budget: usize,
) -> Result<String> {
    if let Some(member) = member {
        base.extend(["--member".into(), member.into()]);
    }
    base.extend([
        "--max-bytes".into(),
        budget.to_string(),
        "--sha256".into(),
        page.observed_sha256.clone(),
    ]);
    // Preserve exact log text; a page may end in a partial UTF-8 sequence, but never begins in one.
    let text = match std::str::from_utf8(&page.bytes) {
        Ok(text) => text,
        Err(error) if error.error_len().is_none() => {
            std::str::from_utf8(&page.bytes[..error.valid_up_to()])?
        }
        Err(_) => return Err("selected evidence is not UTF-8 text at this offset".into()),
    };
    let output = |length: usize| {
        let end = page.offset + length as u64;
        let done = end == page.total_bytes;
        let mut next = base.clone();
        next.extend(["--offset".into(), end.to_string()]);
        json!({"run_id":source.receipt.run_id,"injection_record_id":source.receipt.injection_record_id,
            "binding_record_id":source.receipt.binding_record_id,"check_id":source.receipt.check_id,
            "execution":execution::view(&source.receipt)["observation"],"path":source.path,"authority":source.authority,
            "original_sha256":source.original_sha256,"observed_sha256":page.observed_sha256,
            "member":page.member,"member_sha256":page.member_sha256,
            "offset":page.offset,"byte_length":length,"total_bytes":page.total_bytes,
            "content":&text[..length],"done":done,"next_argv":if done {None} else {Some(next)}}).to_string()
    };
    // Completing the read removes next_argv, so the final candidate can be smaller than
    // an intermediate page. Try it before the monotonic search over partial responses.
    let full = output(text.len());
    if full.len() + 1 <= budget && (!text.is_empty() || page.offset == page.total_bytes) {
        return Ok(full);
    }
    let boundaries: Vec<usize> =
        text.char_indices().map(|(i, _)| i).chain(std::iter::once(text.len())).collect();
    let mut low = 0;
    let mut high = boundaries.len() - 1;
    while low < high {
        let midpoint = low + (high - low).div_ceil(2);
        if output(boundaries[midpoint]).len() + 1 <= budget {
            low = midpoint;
        } else {
            high = midpoint - 1;
        }
    }
    let length = boundaries[low];
    let result = output(length);
    if result.len() + 1 > budget || length == 0 && page.offset < page.total_bytes {
        return Err("max-bytes cannot hold evidence identity, continuation and any text; increase the output budget".into());
    }
    Ok(result)
}
