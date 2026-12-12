//! Composition root for project identity, trace inspection, and canonical-cycle commands.


mod canonical_cycle_entrypoint;
mod code_evidence_entrypoint;
mod codex_hook_entrypoint;
mod host_observation_entrypoint;
mod cycle_create_entrypoint;
mod cycle_summary;
mod delegated_prompt_file;
mod delegated_restriction_entrypoint;
mod operational_failure_entrypoint;
mod next_operation_renderer;
mod project_context;
mod project_history_entrypoint;
mod project_profile_entrypoint;
mod project_report_entrypoint;
mod short_term_memory_entrypoint;
mod verification_entrypoint;
mod retained_output;
mod read_reuse;
#[path = "../../../systems/ody-assist/mod.rs"]
mod work_assist;

use std::env;
use std::error::Error;
use std::path::PathBuf;

use ody_application::services::raw_evidence_read_service::RawEvidenceReadService;
use ody_domain::raw_evidence::RawEvidenceRecord;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;

const DEFAULT_TRACE_DB_PATH: &str = ".xavi/development_trace.sqlite3";
const PROTECTED_CYCLE_ROUTE: &str = "__ody-cycle-mutation";

pub(crate) fn is_codex_agent_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let invoked_as = env::args_os()
        .next()
        .map(PathBuf::from)
        .ok_or("ody 호출에 argv[0]이 없습니다")?;
    let args = env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() {
        print_help();
        return Ok(());
    }
    if is_help_request(&args) {
        if matches!(args.as_slice(), [group, command, _] if group == "cycle" && command == "failure-review") {
            println!("{FAILURE_REVIEW_HELP}");
        } else {
            print_help();
        }
        return Ok(());
    }
    if args.first().is_some_and(|value| value == "trace") {
        return run_trace(&args[1..]);
    }
    if args.first().is_some_and(|value| value == "assist") {
        return work_assist::run(&args[1..]);
    }
    if args.first().is_some_and(|value| value == "output") {
        return retained_output::run(&args[1..]);
    }
    if args.first().is_some_and(|value| value == "hook") {
        return codex_hook_entrypoint::run(&args[1..], &invoked_as);
    }
    if args.first().is_some_and(|value| value == PROTECTED_CYCLE_ROUTE) {
        return codex_hook_entrypoint::run_protected_cycle(&args[1..]);
    }
    if args.first().is_some_and(|value| value == ody_project_system::host_observation_process::READ_COMMAND) {
        return host_observation_entrypoint::run(&args[1..]);
    }
    if args.first().is_some_and(|value| value == "cycle") {
        return canonical_cycle_entrypoint::run(&args[1..]);
    }
    if args.first().is_some_and(|value| value == "code-evidence") {
        return code_evidence_entrypoint::run(&args[1..]);
    }
    if args.first().is_some_and(|value| value == "verification") {
        return verification_entrypoint::run(&args[1..]);
    }
    if args.first().is_some_and(|value| value == "delegation") {
        return delegated_restriction_entrypoint::run(&args[1..]);
    }
    if args.first().is_some_and(|value| value == "memory") {
        return short_term_memory_entrypoint::run(&args[1..]);
    }
    if args.first().is_some_and(|value| value == "project-docs") {
        return codex_hook_entrypoint::project_documents::run(&args[1..]);
    }
    if args.first().is_some_and(|value| value == "project") {
        let command = args.get(1).ok_or("프로젝트 명령이 없습니다. connect가 필요합니다")?;
        return project_profile_entrypoint::run(command, &args[2..]);
    }
    if args.first().is_some_and(|value| value == "report") {
        let command =
            args.get(1).ok_or("보고서 명령이 없습니다. start, status, stop 또는 open이 필요합니다")?;
        return project_report_entrypoint::run(command, &args[2..]);
    }
    Err(format!("지원하지 않는 ody 명령: {:?}", args[0]).into())
}

/// Static help never reads workspace state or starts the named operation.
pub(crate) fn is_help_request(args: &[String]) -> bool {
    let flag = |value: &str| matches!(value, "help" | "--help" | "-h");
    match args {
        [value] => flag(value),
        [group, value] => matches!(group.as_str(), "cycle" | "memory" | "hook" | "report" | "project" | "trace" | "project-docs" | "verification" | "delegation" | "assist" | "output" | "code-evidence") && flag(value),
        [group, command, value] => flag(value) && matches!((group.as_str(), command.as_str()),
            ("memory", "save" | "list" | "read" | "restore") | ("cycle", "failure-review")),
        _ => false,
    }
}

fn run_trace(args: &[String]) -> Result<(), Box<dyn Error + Send + Sync>> {
    let Some(command) = args.first() else {
        print_help();
        return Ok(());
    };
    match command.as_str() {
        "list" => list_trace(&CliOptions::parse(&args[1..])?),
        "show" => show_trace(&CliOptions::parse(&args[1..])?),
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        _ => Err(format!("지원하지 않는 trace 명령: {command:?}").into()),
    }
}

fn read_service(
    options: &CliOptions,
) -> Result<RawEvidenceReadService, Box<dyn Error + Send + Sync>> {
    let path = options.value("db").unwrap_or(DEFAULT_TRACE_DB_PATH);
    Ok(RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?))
}

fn list_trace(options: &CliOptions) -> Result<(), Box<dyn Error + Send + Sync>> {
    options.ensure_only(&["cycle-id", "db"])?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    for record in read_service(options)?.list_cycle(cycle_id)? {
        println!("{}", render_record(&record));
    }
    Ok(())
}

fn show_trace(options: &CliOptions) -> Result<(), Box<dyn Error + Send + Sync>> {
    options.ensure_only(&["cycle-id", "event-id", "db"])?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let event_id = options.required_non_blank("event-id")?;
    let record = read_service(options)?.show_cycle_event(cycle_id, event_id)?.ok_or_else(|| {
        format!("싸이클 {cycle_id:?}에서 원본 근거 이벤트를 찾을 수 없습니다: {event_id:?}")
    })?;
    println!("{}", render_record(&record));
    Ok(())
}

fn render_record(record: &RawEvidenceRecord) -> String {
    format!(
        "{{\"id\":{},\"event_id\":{},\"cycle_id\":{},\"user_turn_id\":{},\"kind\":{},\"role_name\":{},\"summary\":{},\"body\":{},\"metadata_json\":{},\"sequence_no\":{},\"content_hash\":{},\"created_at\":{}}}",
        record.row_id,
        json_string(&record.event_id),
        json_string(&record.cycle_id),
        json_optional(record.user_turn_id.as_deref()),
        json_string(&record.kind_raw),
        json_optional(record.role_name.as_deref()),
        json_string(&record.summary),
        json_string(&record.body),
        json_string(&record.metadata_json_raw),
        record.sequence_no.map_or_else(|| "null".to_owned(), |value| value.to_string()),
        json_optional(record.content_hash.as_deref()),
        json_string(&record.created_at),
    )
}

fn json_optional(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_owned(), json_string)
}

pub(crate) fn json_string(value: &str) -> String {
    let mut output = String::with_capacity(value.len() + 2);
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            value if value.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(output, "\\u{:04x}", u32::from(value));
            }
            value => output.push(value),
        }
    }
    output.push('"');
    output
}

const FAILURE_REVIEW_HELP: &str = "cycle failure-review --repo-root <BootstrapRoot>\
    \n    현재 연결된 루트로 최신 관측을 읽으세요. --db, --cycle-id와 --root-record-id는 생략하세요.\
    \n    원래 오류, 현재 근거와 가능한 교정을 확인하세요. 기존 대기와 이전 효과를 보존하세요.\
    \n    Ody가 진행할 수 없을 때만 record_argv_prefix를 사용하고(--root-record-id 포함) 다음을 추가하세요\
    \n    --input-json <one JSON object with observation_id, classification=ody_progress_impossible, reason, unfinished>.\
    \n    제출하면 즉시 실행이 종료됩니다. 거절된 입력이나 프로젝트 FAIL/UNRUN만으로는 종료가 정당화되지 않습니다.";

fn print_help() {
    println!(
        "ody 명령어:\n\
         \n  project connect --repo-root <BootstrapRoot> --project-name <exact-safe-name>\
         \n  report start --repo-root <BootstrapRoot> [--port <n>]\
         \n  report status|stop --repo-root <BootstrapRoot>\
         \n  report open --repo-root <BootstrapRoot> [--port <n>]\
         \n  report supplement-code --repo-root <BootstrapRoot> --cycle-id <id> --source-record-id <id> --input-file <verified-before-after.json>\
         \n  code-evidence context --repo-root <BootstrapRoot>\
         \n  verification prepare --repo-root <BootstrapRoot> --input-json <fresh-v2-or-revised-v3-request>\
         \n  verification run --repo-root <BootstrapRoot> --injection-record-id <id> --check-id <id>\
         \n  verification status --repo-root <BootstrapRoot> --run-id <id>\
         \n  verification read-evidence --repo-root <BootstrapRoot> --run-id <id> --path <exact-file> [--member <tar-member> --offset <bytes> --max-bytes <reply-budget> --sha256 <previous-page-hash>]\
         \n  delegation restriction --repo-root <BootstrapRoot> [--injection-record-id <id> --root-record-id <id> --input-json <explicit-user-withdrawal>]\
         \n  verification result --repo-root <BootstrapRoot> --injection-record-id <id> --scope <observed-coverage> --limitations <limits>\
         \n  code-evidence capture|seal --repo-root <BootstrapRoot> --injection-record-id <id> --input-json <paths-or-meanings>\
         \n  code-evidence read --repo-root <BootstrapRoot> --record-id <id> [--path <ProjectRoot-relative-file>] [--cycle-id <id>]\
         \n  hook setup-plan --repo-root <path> --installation-id <64hex>\
         \n  hook setup --repo-root <path> --installation-id <64hex> --candidate-sha256 <64hex> [--restart-pointer <db#cycle>]\
         \n  hook status --repo-root <path>\
         \n  hook disable|rollback --repo-root <path>\
         \n  memory save|list|read|restore --repo-root <path> --session-id <id> [--task <name>] [--input-json <notes>] [--query <text>] [--id <hash>] [--sections remaining,next_action|all] [--scope <saved-scope|all(list-only)>] [--batch-id <hash> --cursor <entry:page>]\
         \n  project-docs status|finish --repo-root <path> --cycle-id <id> --session-id <id> --turn-id <id> [--input-json <document-review>]\
         \n  cycle status --db <path> --cycle-id <id> [--repo-root <path>] [--format actionable|full] [--known-work-input-sha256 <64hex>]\
         \n  {FAILURE_REVIEW_HELP}\
         \n  cycle transition --db <path> --cycle-id <id> [--repo-root <path>]\
         \n  cycle transition --db <path> --cycle-id <id> --repo-root <path> --record-id <id> --input-json stdin\
         \n  cycle context|verify|summary --db <path> --cycle-id <id>\
         \n    context --delegated-review --repo-root <BootstrapRoot> [--instruction-content inline|references]\
         \n  cycle prompt --db <path> --cycle-id <id> --snapshot-head-order <n>\
         \n    --snapshot-head-hash <64hex> --dispatch-id <id> --injection-record-id <id>\
         \n    --prompt-sha256 <64hex> --prompt-byte-length <n> [--repo-root <BootstrapRoot>] [--format reference|fields]\
         \n    fields는 검증된 프롬프트 필드를 JSON으로 출력합니다. 기본 동작은 --repo-root가 있으면 파일 참조를, 없으면 정확한 바이트를 출력합니다.\
         \n  assist page|select|delegation|commands|verification|definition|diagnostic|case-append (--input-json <observed-data> | --input-stdin true) --max-bytes <total-output-budget> [--offset <UTF-8-byte-offset> --sha256 <original-hash>]\
         \n  output read --repo-root <BootstrapRoot> --id <supplied-reference> --max-bytes <total-output-budget> [--offset <UTF-8-byte-offset> --sha256 <original-hash>]\
         \n  trace list --cycle-id <id> [--db <path>]\
         \n  trace show --cycle-id <id> --event-id <id> [--db <path>]"
    );
}

pub(crate) struct CliOptions {
    pairs: Vec<(String, String)>,
}

impl CliOptions {
    pub(crate) fn parse(args: &[String]) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let mut pairs = Vec::new();
        let mut index = 0;
        while index < args.len() {
            let key = args[index]
                .strip_prefix("--")
                .ok_or_else(|| format!("예상하지 않은 위치 인수: {:?}", args[index]))?;
            let value = args.get(index + 1).ok_or_else(|| format!("--{key} 값이 없습니다"))?;
            if value.starts_with("--") {
                return Err(format!("--{key} 값이 없습니다").into());
            }
            if pairs.iter().any(|(candidate, _)| candidate == key) {
                return Err(format!("--{key} 옵션이 중복됐습니다").into());
            }
            pairs.push((key.to_owned(), value.clone()));
            index += 2;
        }
        Ok(Self { pairs })
    }

    pub(crate) fn value(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find_map(|(candidate, value)| (candidate == key).then_some(value.as_str()))
    }

    pub(crate) fn required(&self, key: &str) -> Result<&str, Box<dyn Error + Send + Sync>> {
        self.value(key).ok_or_else(|| format!("--{key}가 없습니다").into())
    }

    pub(crate) fn required_non_blank(
        &self,
        key: &str,
    ) -> Result<&str, Box<dyn Error + Send + Sync>> {
        let value = self.required(key)?;
        if value.trim().is_empty() {
            Err(format!("--{key}는 비어 있을 수 없습니다").into())
        } else {
            Ok(value)
        }
    }

    pub(crate) fn ensure_only(&self, allowed: &[&str]) -> Result<(), Box<dyn Error + Send + Sync>> {
        for (key, _) in &self.pairs {
            if !allowed.contains(&key.as_str()) {
                return Err(format!("지원하지 않는 옵션 --{key}").into());
            }
        }
        Ok(())
    }
}
