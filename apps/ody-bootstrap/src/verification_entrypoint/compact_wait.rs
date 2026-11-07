//! Compact-only continuation of one uncommitted receipt, never a process retry.
use super::*;
use ody_application::ports::canonical_evidence_store::{CanonicalEvidenceStore, StoredCanonicalSource};
use ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot;
use ody_domain::canonical_control::CompactContinuity;



fn capture_current(project: &Path, definition: &managed::Definition) -> Result<managed::Snapshot> {
    Ok(verification_inputs::capture(project, definition)?)
}

fn continuity(snapshot: &CanonicalCycleSnapshot) -> Result<CompactContinuity> {
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    Ok(ControlBoundaryService::project_recovery(snapshot, &authority)?.compact_continuity())
}

fn latest_compact_has_post(snapshot: &CanonicalCycleSnapshot) -> bool {
    use ody_domain::canonical_evidence::{PersistedControlKind, PersistedCycleAction};
    let records = snapshot.records();
    let pre = records.iter().rposition(|r| matches!(r.action(),
        Some(PersistedCycleAction::Control(a)) if a.kind() == PersistedControlKind::PreCompact));
    pre.and_then(|i| records.get(i + 1)).is_some_and(|r| matches!(r.action(),
        Some(PersistedCycleAction::Control(a)) if a.kind() == PersistedControlKind::PostCompact))
}

pub(super) fn pending(snapshot: &CanonicalCycleSnapshot) -> Result<bool> {
    // The canonical store enforces adjacency: an unresolved Pre is the head.
    // Ordinary verification must not acquire a second full recovery projection.
    if !snapshot.records().last().is_some_and(|r| matches!(r.action(),
        Some(ody_domain::canonical_evidence::PersistedCycleAction::Control(a))
            if a.kind() == ody_domain::canonical_evidence::PersistedControlKind::PreCompact)) {
        return Ok(false);
    }
    match continuity(snapshot)? {
        CompactContinuity::Pending => Ok(true),
        CompactContinuity::Matched | CompactContinuity::NotRequired => Ok(false),
        CompactContinuity::Mismatch => Err("문맥 압축 연속성이 일치하지 않습니다. 자동 계속 처리는 금지됩니다".into()),
    }
}

/// The caller owns no transaction/control lock. Head reads only wake the full
/// validated snapshot reader; they never authorize a write or a process start.
pub(super) fn wait(
    root: &Path, database: &Path, cycle: &str, mut snapshot: CanonicalCycleSnapshot,
) -> Result<CanonicalCycleSnapshot> {
    if !pending(&snapshot)? {
        // Post may have committed before our first read. A cleared gate alone is
        // insufficient: interruption can clear the newest Pre while recovery still
        // reports an older successfully matched compact.
        if latest_compact_has_post(&snapshot) && continuity(&snapshot)? == CompactContinuity::Matched {
            return Ok(snapshot);
        }
        return Err("문맥 압축이 정확히 대응하는 계속 처리 없이 끝났습니다. 원래 실행을 보존하세요".into());
    }
    eprintln!("[Ody] 문맥 압축이 끝나기를 기다립니다. 검사를 새로 실행하지 않습니다.");
    let reader = CanonicalEvidenceStoreFactory.open_read_only(database)?;
    let manager = ProjectCodexHookManager::new(root)?;
    let installation = manager.resolve_dispatch_target()?;
    // Derive the observed head from the same snapshot, so a Post arriving before
    // the first polling read cannot be missed.
    let mut observed = snapshot.records().last().map(|r| (r.order(), r.after_state()));
    loop {
        // This read can only cancel waiting; it cannot authorize continuation.
        // Recheck installation trust at the effect boundary, not every poll.
        if let Some(request) = manager.observe_user_stop_for_cycle(installation.installation_id(), cycle)? {
            return Err(format!("사용자 중지 요청 {}에 따라 문맥 압축 후 계속 처리가 금지됩니다", request.request_id).into());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        let head = reader.read_head(cycle)?.map(|h| (h.last_order(), h.state()));
        if head == observed { continue; }
        snapshot = CanonicalEvidenceStoreFactory.load_snapshot(database, cycle)?;
        observed = snapshot.records().last().map(|r| (r.order(), r.after_state()));
        match continuity(&snapshot)? {
            CompactContinuity::Pending => {}
            CompactContinuity::Matched if latest_compact_has_post(&snapshot) => {
                manager.require_no_user_stop_request(cycle)?;
                return Ok(snapshot);
            }
            _ => return Err("문맥 압축이 정확히 대응하는 계속 처리 없이 끝났습니다. 원래 실행을 보존하세요".into()),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn append(
    root: &Path, project: &Path, database: &Path,
    writer: &CanonicalEvidenceService, snapshot: &CanonicalCycleSnapshot,
    owner: &StoredCanonicalSource, binding: &StoredCanonicalSource, check: &str,
    mut event: Event, captured_at: &str,
) -> std::result::Result<bool, execution::AppendError> {
    let mut captured = captured_at.to_owned();
    let mut result = execution::append_checked(writer, snapshot.records(), snapshot.state(),
        owner, binding, check, event.clone(), &captured);
    loop {
        match &result {
            Err(error) if error.confirmed_compact_pending() => {}
            _ => return result,
        }
        let mut resume = || -> Result<CanonicalCycleSnapshot> {
            let cycle = owner.source().cycle_id();
            let fresh = CanonicalEvidenceStoreFactory.load_snapshot(database, cycle)?;
            let fresh = wait(root, database, cycle, fresh)?;
            ProjectCodexHookManager::new(root)?.require_no_user_stop_request(cycle)?;
            let injection = ody_domain::canonical_delegation::CompleteDelegatedInjection::decode(owner.source().payload())?;
            // Actual observations retain their original bytes/time. A reservation
            // or seal that never committed must observe current files again.
            if matches!(event, Event::Reserved { .. } | Event::Sealed { .. }) {
                let definition = managed::definition(&injection)?.ok_or("관리형 정의가 없습니다")?;
                let current = capture_current(project, &definition)?;
                managed::matches_snapshot(&injection, &current)?;
                if matches!(event, Event::Sealed { .. }) {
                    validate_finished_artifacts(root, fresh.records(), owner.source().record_id())?;
                    event = Event::Sealed { after: current };
                } else {
                    event = Event::Reserved { before: current };
                }
                captured = timestamp()?;
            }
            Ok(fresh)
        };
        let fresh = resume().map_err(|e| execution::AppendError::Validation(e.to_string()))?;
        result = execution::append_checked(writer, fresh.records(), fresh.state(),
            owner, binding, check, event.clone(), &captured);
    }
}
