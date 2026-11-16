//! Reuse completed document work only along the admitted closeout's exact lineage.
use super::*;

pub(super) fn previous(root: &RootContext<'_>, pending: &Value) -> EntryResult<Option<Value>> {
    let mut current = pending.clone();
    let mut lineage = BTreeSet::new();
    loop {
        if current["session"] != pending["session"] || current["kind"] != pending["kind"]
            || current["documents"] != pending["documents"] {
            break;
        }
        let id = current["id"].as_str().ok_or("missing closeout lineage id")?;
        if !lineage.insert(id.to_owned()) {
            return Err("project closeout review lineage repeats".into());
        }
        if current.get("reentry_transition").is_some() { break }
        let Some(parent) = current["supersedes"].as_str() else { break };
        current = read_event(root, parent)?.ok_or("previous closeout review disappeared")?;
    }
    let path = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    if !path.exists() { return Ok(None) }
    let reader = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?);
    let mut before = None;
    while let Some(row) = reader.latest_cycle_summary(root.cycle_id, "ProjectDocuments", "closeout_complete", before)? {
        before = Some(row.row_id);
        let mut review = decode_event(&row)?;
        let Some(id) = review["pending_id"].as_str() else { continue };
        if !lineage.contains(id) || review["session"] != pending["session"] { continue }
        let receipt = completion_id(id, &review["documents"]);
        if row.event_id != receipt { return Err("closeout review identity differs".into()) }
        // Historical/current exact completions remain readable. Inheritance additionally
        // requires successful output, not merely prepared text or a matching file hash.
        if review["pending_id"] != pending["id"] {
            if pending["kind"] != "normal" { continue }
            let Some(delivery) = review["ender_delivery_id"].as_str() else { continue };
            if read_event(root, &format!("{delivery}-delivered"))?.is_none() { continue }
        }
        review["receipt"] = json!(receipt);
        return Ok(Some(review));
    }
    Ok(None)
}

/// A restored file set may already have an exact completion at this same immutable
/// pending input. Prefer it over a later review of different bytes (A→B→A).
/// Normal unchanged reads need no additional lookup; no other owner's receipt is used.
pub(super) fn for_documents(root: &RootContext<'_>, pending: &Value, files: &Value) -> EntryResult<Option<Value>> {
    let latest = previous(root, pending)?;
    if latest.as_ref().is_some_and(|review| review["documents"] == *files) {
        return Ok(latest);
    }
    let id = pending["id"].as_str().ok_or("missing closeout id")?;
    let receipt = completion_id(id, files);
    let Some(mut exact) = read_event(root, &receipt)? else { return Ok(latest) };
    if exact["phase"] != "closeout_complete" || exact["pending_id"] != pending["id"]
        || exact["session"] != pending["session"] || exact["documents"] != *files {
        return Err("restored document completion differs from its exact owner or bytes".into());
    }
    requests::validate_review(root, pending, &exact["review"])?;
    exact["receipt"] = json!(receipt);
    Ok(Some(exact))
}

pub(super) fn complete(root: &RootContext<'_>, pending: &Value, files: &Value, basis: Option<&Value>) -> EntryResult<bool> {
    let Some(basis) = basis else { return Ok(false) };
    if basis["documents"] != *files { return Ok(false) }
    let sources = requests::sources(root, pending)?;
    Ok(requests::validate_sources(&sources, &basis["review"]).is_ok())
}

pub(super) fn merge_requests(root: &RootContext<'_>, pending: &Value, review: &mut Value, basis: Option<&Value>) -> EntryResult<()> {
    let mut entries = basis.and_then(|b| b["review"]["requests"].as_array()).cloned().unwrap_or_default();
    if let Some(new) = review.get("requests") {
        let mut seen = BTreeSet::new();
        for entry in new.as_array().ok_or("requests must be an array")? {
            if !seen.insert(entry["source_id"].clone().to_string()) {
                return Err("duplicate request judgment".into());
            }
            if let Some(old) = entries.iter().find(|old| old["source_id"] == entry["source_id"]) {
                if old != entry { return Err("previous request judgment must be preserved".into()) }
            } else { entries.push(entry.clone()); }
        }
    }
    review["requests"] = json!(entries);
    requests::validate_review(root, pending, review)
}
