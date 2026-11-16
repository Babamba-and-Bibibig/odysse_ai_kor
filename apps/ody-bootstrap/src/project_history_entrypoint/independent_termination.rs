//! Reconcile an authenticated stop barrier before allocating a replacement cycle.
use super::*;
use ody_domain::canonical_evidence::Sha256Digest;
use ody_domain::project_history::IndependentTerminationV1;
use ody_project_system::codex_hook::CodexHookInput;
use ody_project_system::project_codex_hooks::ProjectCodexHookManager;

/// Called only after actual root Start recognition and original execution-effect review.
/// This observes an independent termination, never a canonical FinalClose/automatic Stop.
pub(crate) fn prepare_history_for_start(
    manager: &ProjectCodexHookManager,
    installation: &str,
    bootstrap: &Path,
    project: &Path,
    input: &CodexHookInput,
    captured_at: &str,
) -> EntryResult<()> {
    let Some((project_id, proof)) =
        inspect_history_for_start(manager, installation, bootstrap, project)?
    else {
        return Ok(());
    };
    let history_path = resolve_history_path(bootstrap.to_str().ok_or("non-UTF8 BootstrapRoot")?)?;
    ProjectHistoryReconciliationService::new(
        ProjectHistoryStoreFactory::new().open_existing(&history_path)?,
    )
    .reconcile_independent_termination(
        &project_id,
        captured_at,
        input.runtime_session_id(),
        input.runtime_turn_id().ok_or("new Start requires an actual root turn")?,
        &proof,
    )?;
    Ok(())
}

fn inspect_history_for_start(
    manager: &ProjectCodexHookManager,
    installation: &str,
    bootstrap: &Path,
    project: &Path,
) -> EntryResult<Option<(String, IndependentTerminationV1)>> {
    let history_path = resolve_history_path(bootstrap.to_str().ok_or("non-UTF8 BootstrapRoot")?)?;
    match std::fs::symlink_metadata(&history_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
        _ => return Err("next Start requires a readable plain History database".into()),
    }
    let factory = ProjectHistoryStoreFactory::new();
    let reader = factory.open_read_only(&history_path)?;
    let projects = reader.read_project_ids()?;
    let project_id = match projects.as_slice() {
        [] => return Ok(None),
        [project_id] => project_id,
        _ => return Err("next Start found ambiguous project identities".into()),
    };
    let lifecycle = reader.read_lifecycle(project_id)?;
    let segment = lifecycle.state().segments().last().ok_or("History has no current segment")?;
    let cycle = segment.logical_cycle_id();
    let database = bootstrap.join(".xavi/cycles").join(cycle).join("canonical.sqlite3");
    let snapshot = CanonicalEvidenceStoreFactory.load_snapshot(&database, cycle)?;
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    if Some(authority.repository_root()) != project.to_str() {
        return Err("History predecessor belongs to another project root".into());
    }
    if lifecycle.phase() == LifecyclePhaseV1::TerminalBound {
        // Preserve the existing normal completion contract and its original Stop evidence.
        return Ok(None);
    }
    let last = snapshot.records().last().ok_or("History predecessor has no canonical prefix")?;
    let prefixes =
        CanonicalPrefixReadService::new(CanonicalEvidenceStoreFactory.open_read_only(&database)?);
    let prefix = prefixes.read_prefix(cycle, last.order(), last.source().record_id())?;
    let cutoff = CanonicalAnchorV1::new(
        last.source().record_id(),
        last.order().get(),
        last.source().envelope_hash(),
        last.after_state().digest(),
        1,
        prefix.digest(),
    )?;
    // Verify that the stored History entry still refers to this original canonical chain.
    let entry = lifecycle.state().segment_entry_anchors().last().ok_or("missing History entry")?;
    let entry_order = std::num::NonZeroU64::new(entry.canonical_cycle_order())
        .ok_or("invalid History entry order")?;
    let entry_prefix = prefixes.read_prefix(cycle, entry_order, entry.canonical_record_id())?;
    let entry_record = snapshot
        .records()
        .iter()
        .find(|record| record.order() == entry_order)
        .ok_or("History entry is outside the original canonical chain")?;
    if entry.canonical_envelope_hash() != entry_record.source().envelope_hash()
        || entry.canonical_after_state_hash() != entry_record.after_state().digest()
        || entry.canonical_prefix_digest() != entry_prefix.digest()
    {
        return Err("History predecessor entry differs from the original canonical chain".into());
    }
    for anchor in lifecycle
        .stage9_snapshots()
        .iter()
        .filter(|publication| publication.triggering_cycle_id() == cycle)
        .map(|publication| publication.report_close_anchor())
        .chain(lifecycle.current_terminal_prepared().map(|prepared| prepared.final_close_anchor()))
    {
        let order = std::num::NonZeroU64::new(anchor.cycle_order())
            .ok_or("invalid History cutoff order")?;
        let prefix = prefixes.read_prefix(cycle, order, anchor.record_id())?;
        let record = snapshot
            .records()
            .iter()
            .find(|record| record.order() == order)
            .ok_or("History cutoff is outside the original canonical chain")?;
        if anchor.envelope_hash() != record.source().envelope_hash()
            || anchor.after_state_hash() != record.after_state().digest()
            || anchor.prefix_digest() != prefix.digest()
        {
            return Err(
                "History publication/termination differs from the original canonical chain".into(),
            );
        }
    }
    let request = manager.user_stop_request_for_cycle(installation, cycle)?;
    let exit = manager.read_operational_exit(installation, cycle)?;
    let mut candidates = Vec::new();
    if let Some(request) = request {
        let original = CodexHookInput::parse(request.input.clone())?;
        let reason =
            original.user_prompt().ok_or("stop record has no original user prompt")?.prompt();
        candidates.push(IndependentTerminationV1::new(
            cycle,
            installation,
            Sha256Digest::of_payload(&serde_json::to_vec(&request)?),
            true,
            reason,
            cutoff.clone(),
        )?);
    }
    if let Some(exit) = exit {
        candidates.push(IndependentTerminationV1::new(
            cycle,
            installation,
            Sha256Digest::of_payload(&serde_json::to_vec(&exit)?),
            exit.evidence["classification"] == "user_termination",
            exit.reason,
            cutoff,
        )?);
    }
    // A later optional cleanup receipt cannot replace the original evidence chosen on retry.
    let previous = lifecycle.events().iter().find_map(|event| {
        event.independent_termination().filter(|proof| proof.logical_cycle_id() == cycle)
    });
    let proof = match previous {
        Some(previous) => candidates.into_iter().find(|candidate| candidate == previous)
            .ok_or("independent termination proof or canonical cutoff changed")?,
        None => candidates.into_iter().next()
            .ok_or("History predecessor has neither normal completion nor an authenticated independent termination")?,
    };
    Ok(Some((project_id.clone(), proof)))
}
