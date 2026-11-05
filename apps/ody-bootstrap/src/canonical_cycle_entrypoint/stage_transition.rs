use super::*;
use ody_application::services::{
    control_boundary_service::root_turn_recovery::latest_root, stage_transition as transition,
};

pub(super) fn prepare(args: &[String]) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "repo-root"])?;
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(
        options.required_non_blank("db")?,
        options.required_non_blank("cycle-id")?,
    )?;
    let result = transition::describe(snapshot.records(), snapshot.state())?;
    writeln!(io::stdout().lock(), "{result}")?;
    Ok(())
}

fn options(args: &[String]) -> CliResult<CliOptions> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "repo-root", "record-id", "input-json"])?;
    if options.required_non_blank("input-json")? != "stdin" {
        return Err("전환 input-json은 보호된 stdin 입력이어야 합니다".into());
    }
    Ok(options)
}

pub(super) fn preflight(args: &[String], bytes: &[u8]) -> CliResult<()> {
    let options = options(args)?;
    let records = open_read_only_evidence(options.required_non_blank("db")?)?
        .read_cycle(options.required_non_blank("cycle-id")?)?;
    let (state, position, _) = mutation_state(&records, options.required_non_blank("record-id")?)?;
    if let Some(existing) = records.get(position) {
        let data = transition::decode(existing.source())?;
        let request: transition::Request = serde_json::from_slice(bytes)?;
        if data.request != request {
            return Err("전환 재생에서 원래 검토가 변경됐습니다".into());
        }
        transition::validate_record(existing, &records[..position])?;
        return Ok(());
    }
    transition::preflight(&records[..position], state, bytes)?;
    Ok(())
}

pub(super) fn submit(args: &[String], input: Vec<u8>) -> CliResult<ProtectedMutationOutcome> {
    let options = options(args)?;
    let database = options.required_non_blank("db")?;
    let cycle = options.required_non_blank("cycle-id")?;
    let id = options.required_non_blank("record-id")?;
    let service = open_evidence(database)?;
    let rows = service.read_cycle(cycle)?;
    let (state, position, timestamp) = mutation_state(&rows, id)?;
    let prior = &rows[..position];
    if let Some(existing) = rows.get(position) {
        if !transition::is_record(existing)
            || transition::decode(existing.source())?.request
                != serde_json::from_slice::<transition::Request>(&input)?
        {
            return Err("전환 재생이 확정된 동작과 다릅니다".into());
        }
        transition::validate_record(existing, prior)?;
        writeln!(
            io::stdout().lock(),
            "{}",
            serde_json::json!({"cycle_id": cycle, "record_id": id, "replay": true})
        )?;
        return Ok(ProtectedMutationOutcome::ExactStoredReplay);
    }
    transition::append(
        &service,
        prior,
        state,
        prior.last().ok_or("전환 최신 기록이 없습니다")?.source().record_id(),
        latest_root(prior).ok_or("전환 root가 없습니다")?.source().record_id(),
        id,
        &input,
        &timestamp,
    )?;
    // The canonical CAS already succeeded. Do not turn a secondary-store failure into an
    // ambiguous request to execute that transition again. The next protected operation
    // reconciles this exact anchor before any new work or close effects.
    let reconciliation_error =
        reconcile_before_operation(args).err().map(|error| error.to_string());
    writeln!(
        io::stdout().lock(),
        "{}",
        serde_json::json!({"cycle_id": cycle, "record_id": id,
        "replay": false, "history_reconciliation_error": reconciliation_error})
    )?;
    Ok(ProtectedMutationOutcome::FreshExecution)
}

pub(super) fn reconcile_before_operation(args: &[String]) -> CliResult<()> {
    use ody_application::ports::project_history_store::ProjectHistoryReader;
    use ody_application::services::project_history_publication_service::ProjectHistoryPublicationService;
    let options = CliOptions::parse(args)?;
    let (Some(database), Some(cycle)) = (options.value("db"), options.value("cycle-id")) else {
        return Ok(());
    };
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, cycle)?;
    let rows = snapshot.records();
    let Some(transition) = rows.iter().rev().find(|row| transition::is_record(row)) else {
        return Ok(());
    };
    if transition::decode(transition.source())?.superseded_close.is_empty() {
        return Ok(());
    }
    let root = inferred_status_bootstrap_root(Path::new(database), cycle)?
        .ok_or("전환 조정에는 정확히 설치된 작업싸이클 데이터베이스가 필요합니다")?;
    let store = ody_evidence_db::ProjectHistoryStoreFactory::new()
        .open_existing(root.join(".xavi/bootstrap_history.sqlite3"))?;
    let ids = store.read_project_ids()?;
    let [project_id] = ids.as_slice() else {
        return Err("전환에는 프로젝트 이력 식별 정보가 하나 필요합니다".into());
    };
    let lifecycle = store.read_lifecycle(project_id)?;
    if lifecycle.stage9_snapshots().last().is_none_or(|publication| {
        publication.triggering_cycle_id() != cycle
            || publication.report_close_anchor().cycle_order() >= transition.order().get()
    }) {
        return Ok(());
    }
    let anchor = stored_anchor(database, cycle, transition)?;
    ProjectHistoryPublicationService::new(store).reconcile_report_revision(
        project_id,
        rows,
        transition.source().record_id(),
        anchor,
    )?;
    Ok(())
}
