//! Output receipts are separate from prepared/read context. They prove stdout, not understanding.
use super::*;

const MARKER: &str = "ody_project_document_delivery: ";

pub(super) fn ender_delivery(
    root: &RootContext<'_>,
    pending: &Value,
    ender: &str,
) -> EntryResult<Value> {
    let trace = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    let compact = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(trace)?)
        .list_cycle(root.cycle_id)?
        .into_iter()
        .rev()
        .find_map(|row| {
            if !matches!(row.kind_raw.as_str(), "PreCompact" | "PostCompact" | "SessionStart") {
                return None;
            }
            let input = CodexHookInput::parse(row.body.as_bytes()).ok()?;
            (pending["session"] == input.runtime_session_id()
                && input.observed_runtime_agent_id().is_none()
                && (row.kind_raw != "SessionStart"
                    || input
                        .session_start()
                        .is_some_and(|start| start.source() == Some("compact"))))
            .then_some(row.row_id)
        });
    let mut value = json!({"phase":"project_ender_output_prepared", "cycle":root.cycle_id,
        "session":pending["session"], "head":pending["head"], "ender_sha256":digest(ender.as_bytes()),
        "compact_row":compact});
    value["id"] =
        json!(format!("project-ender-output-v1-{}", digest(value.to_string().as_bytes())));
    record_event(root, value["id"].as_str().unwrap(), value.clone())?;
    Ok(value)
}

pub(super) fn marker(value: &Value) -> String {
    format!("\n{MARKER}{}", json!({"cycle":value["cycle"], "id":value["id"]}))
}

pub(super) fn acknowledge_context(root: &RootContext<'_>, context: &str) -> EntryResult<()> {
    let Some(marker) = context.lines().last().and_then(|line| line.strip_prefix(MARKER)) else {
        return Ok(());
    };
    let reference: Value = serde_json::from_str(marker)?;
    if reference["cycle"] != root.cycle_id {
        return Err("프로젝트 문서 출력이 다른 싸이클에 속합니다".into());
    }
    let id = reference["id"].as_str().ok_or("문서 출력 id가 없습니다")?;
    let prepared = read_event(root, id)?.ok_or("문서 출력에 준비 영수증이 없습니다")?;
    if !matches!(
        prepared["phase"].as_str(),
        Some("project_ender_output_prepared" | "closeout_followup_pending")
    ) {
        return Err("알 수 없는 프로젝트 문서 출력 영수증입니다".into());
    }
    if read_event(root, &format!("{id}-delivered"))?.is_some() {
        return Ok(());
    }
    record_event(
        root,
        &format!("{id}-delivered"),
        json!({"phase":"project_document_output_delivered",
        "prepared_id":id, "session":prepared["session"], "context":context,
        "context_sha256":digest(context.as_bytes())}),
    )
}

pub(super) fn acknowledge_output(args: &[String], response: &CodexHookResponse) -> EntryResult<()> {
    let context = match response.control_response() {
        CodexHookResponse::AddUserPromptContext { context }
        | CodexHookResponse::Block { reason: context } => context,
        _ => return Ok(()),
    };
    let Some(marker) = context.lines().last().and_then(|line| line.strip_prefix(MARKER)) else {
        return Ok(());
    };
    let reference: Value = serde_json::from_str(marker)?;
    let options = CliOptions::parse(args)?;
    let bootstrap = options.required_non_blank("repo-root")?;
    let project = Path::new(bootstrap).join("project");
    acknowledge_context(
        &RootContext {
            bootstrap_root: bootstrap,
            project_root: path_text(&project, "project")?,
            cycle_id: reference["cycle"].as_str().ok_or("문서 출력의 싸이클이 없습니다")?,
            logical_id: "orchestra",
        },
        context,
    )
}
