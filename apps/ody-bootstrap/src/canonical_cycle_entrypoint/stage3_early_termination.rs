use super::*;
use ody_application::services::stage3_early_termination;

pub(super) fn prepare(args: &[String]) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "repo-root"])?;
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(
        options.required_non_blank("db")?,
        options.required_non_blank("cycle-id")?,
    )?;
    writeln!(
        io::stdout().lock(),
        "{}",
        stage3_early_termination::describe(snapshot.records(), snapshot.state())?
    )?;
    Ok(())
}
fn options(args: &[String]) -> CliResult<CliOptions> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "repo-root", "record-id", "input-json"])?;
    if options.required_non_blank("input-json")? != "stdin" {
        return Err("early-terminate requires protected stdin".into());
    }
    Ok(options)
}
pub(super) fn preflight(args: &[String], bytes: &[u8]) -> CliResult<()> {
    let options = options(args)?;
    let rows = open_read_only_evidence(options.required_non_blank("db")?)?
        .read_cycle(options.required_non_blank("cycle-id")?)?;
    let (state, position, _) = mutation_state(&rows, options.required_non_blank("record-id")?)?;
    if let Some(existing) = rows.get(position) {
        if !stage3_early_termination::is_record(existing)
            || stage3_early_termination::decode(existing.source())?.request
                != serde_json::from_slice::<stage3_early_termination::Request>(bytes)?
        {
            return Err("early-terminate replay changed the original review".into());
        }
        stage3_early_termination::validate_record(existing, &rows[..position])?;
    }
    stage3_early_termination::preflight(&rows[..position], state, bytes)?;
    Ok(())
}
pub(super) fn submit(args: &[String], input: Vec<u8>) -> CliResult<ProtectedMutationOutcome> {
    let options = options(args)?;
    let cycle = options.required_non_blank("cycle-id")?;
    let id = options.required_non_blank("record-id")?;
    let service = open_evidence(options.required_non_blank("db")?)?;
    let rows = service.read_cycle(cycle)?;
    let (state, position, at) = mutation_state(&rows, id)?;
    if let Some(existing) = rows.get(position) {
        if !stage3_early_termination::is_record(existing)
            || stage3_early_termination::decode(existing.source())?.request
                != serde_json::from_slice::<stage3_early_termination::Request>(&input)?
        {
            return Err("early-terminate replay differs from the committed review".into());
        }
        stage3_early_termination::validate_record(existing, &rows[..position])?;
        writeln!(
            io::stdout().lock(),
            "{}",
            serde_json::json!({"cycle_id":cycle,"record_id":id,"state":"EarlyTerminated","replay":true,
                "briefing":stage3_early_termination::briefing(&rows, existing,"종료 이력·연결 정리는 실제 root Stop에서 확인합니다.")?})
        )?;
        return Ok(ProtectedMutationOutcome::ExactStoredReplay);
    }
    stage3_early_termination::append(&service, &rows[..position], state, id, &input, &at)?;
    let stored = service.read_cycle(cycle)?;
    let row = stored.last().ok_or("early termination readback absent")?;
    writeln!(
        io::stdout().lock(),
        "{}",
        serde_json::json!({"cycle_id":cycle,"record_id":id,"state":"EarlyTerminated","replay":false,
            "briefing":stage3_early_termination::briefing(&stored,row,"종료 이력·연결 정리는 실제 root Stop에서 확인합니다.")?})
    )?;
    Ok(ProtectedMutationOutcome::FreshExecution)
}
