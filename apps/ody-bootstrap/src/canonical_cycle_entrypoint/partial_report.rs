use super::*;
use ody_application::services::partial_report;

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
        partial_report::describe(snapshot.records(), snapshot.state())?
    )?;
    Ok(())
}
fn options(args: &[String]) -> CliResult<CliOptions> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "repo-root", "record-id", "input-json"])?;
    if options.required_non_blank("input-json")? != "stdin" {
        return Err("partial-report에는 보호 대상 stdin이 필요합니다".into());
    }
    Ok(options)
}
pub(super) fn preflight(args: &[String], bytes: &[u8]) -> CliResult<()> {
    let options = options(args)?;
    let rows = open_read_only_evidence(options.required_non_blank("db")?)?
        .read_cycle(options.required_non_blank("cycle-id")?)?;
    let (state, position, _) = mutation_state(&rows, options.required_non_blank("record-id")?)?;
    if let Some(existing) = rows.get(position) {
        if !partial_report::is_record(existing)
            || partial_report::decode(existing.source())?.request
                != serde_json::from_slice::<partial_report::Request>(bytes)?
        {
            return Err("partial-report 재현이 원래 검토를 변경했습니다".into());
        }
        partial_report::validate_record(existing, &rows[..position])?;
        return Ok(()); // exact legacy replay; prospective correction routing does not rewrite history
    }
    partial_report::preflight(&rows[..position], state, bytes)?;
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
        if !partial_report::is_record(existing)
            || partial_report::decode(existing.source())?.request
                != serde_json::from_slice::<partial_report::Request>(&input)?
        {
            return Err("partial-report 재현이 커밋된 검토와 다릅니다".into());
        }
        partial_report::validate_record(existing, &rows[..position])?;
        writeln!(
            io::stdout().lock(),
            "{}",
            serde_json::json!({"cycle_id":cycle,"record_id":id,"replay":true})
        )?;
        return Ok(ProtectedMutationOutcome::ExactStoredReplay);
    }
    partial_report::append(&service, &rows[..position], state, id, &input, &at)?;
    writeln!(
        io::stdout().lock(),
        "{}",
        serde_json::json!({"cycle_id":cycle,"record_id":id,"replay":false})
    )?;
    Ok(ProtectedMutationOutcome::FreshExecution)
}
