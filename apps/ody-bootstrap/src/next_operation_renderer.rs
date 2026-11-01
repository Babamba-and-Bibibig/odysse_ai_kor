use crate::json_string;
use std::fmt::Debug;
use ody_application::services::next_operation_service::{
    DecisionAlternative, DelegationLaunchContract, NextOperation, NextOperationContract,
    RequiredInput, RequiredInputOrigin,
};
use ody_domain::canonical_evidence::Sha256Digest;

mod recovery;

#[derive(Debug, Clone, Copy)]
pub(crate) struct RenderContext<'a> {
    pub(crate) executable: &'a str,
    pub(crate) database: &'a str,
    pub(crate) repository_root: Option<&'a str>,
}

pub(crate) const MAXIMUM_STDIN_BYTE_LENGTH: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct StdinBinding {
    input: Option<String>,
    expected_sha256_argv_index: usize,
    exact_byte_length_argv_index: usize,
    expected_sha256: Option<String>,
    exact_byte_length: Option<usize>,
    maximum_byte_length: usize,
    plan_sha256_option: Option<&'static str>,
    plan_byte_length_option: Option<&'static str>,
}

impl StdinBinding {
    pub(crate) fn input(&self) -> Option<&str> {
        self.input.as_deref()
    }

    pub(crate) const fn expected_sha256_argv_index(&self) -> usize {
        self.expected_sha256_argv_index
    }

    pub(crate) const fn exact_byte_length_argv_index(&self) -> usize {
        self.exact_byte_length_argv_index
    }

    pub(crate) fn expected_sha256(&self) -> Option<&str> {
        self.expected_sha256.as_deref()
    }

    pub(crate) const fn exact_byte_length(&self) -> Option<usize> {
        self.exact_byte_length
    }

    pub(crate) const fn maximum_byte_length(&self) -> usize {
        self.maximum_byte_length
    }


    pub(crate) const fn plan_sha256_option(&self) -> Option<&'static str> {
        self.plan_sha256_option
    }

    pub(crate) const fn plan_byte_length_option(&self) -> Option<&'static str> {
        self.plan_byte_length_option
    }
}

#[derive(Debug, Clone)]
pub(crate) struct OperationIntent {
    operation: NextOperation,
    snapshot_head_order: u64,
    snapshot_head_hash: String,
    command: Command,
    stdin: Option<StdinBinding>,
}

impl OperationIntent {
    pub(crate) const fn operation(&self) -> NextOperation {
        self.operation
    }

    pub(crate) const fn snapshot_head_order(&self) -> u64 {
        self.snapshot_head_order
    }

    pub(crate) fn snapshot_head_hash(&self) -> &str {
        &self.snapshot_head_hash
    }


    pub(crate) fn stdin_binding(&self) -> Option<&StdinBinding> {
        self.stdin.as_ref()
    }

    pub(crate) fn materialized_argv_mismatches(&self, actual: &[String]) -> Vec<String> {
        self.command.materialized_argv_mismatches(actual)
    }
}

pub(crate) fn render(contract: &NextOperationContract, context: RenderContext<'_>) -> String {
    let refresh = refresh_command(contract, context);
    let initial_review = contract.initial_review_operation();
    let followup_review = contract.followup_review_operation();
    let omission_report = contract.omission_report_operation();
    let runtime_recovery = contract.runtime_recovery_operation();
    let stage_transition = contract.stage_transition_operation();
    let mut stdin_delivery = std::collections::BTreeMap::new();
    for operation in [Some(contract), initial_review.as_ref(), followup_review.as_ref(), omission_report.as_ref(), runtime_recovery.as_ref(), stage_transition.as_ref()].into_iter().flatten() {
        if operation.operation().is_some_and(is_mutating_operation) {
            let payload = operation.inputs().iter().any(|input| input.origin() == RequiredInputOrigin::StdinPayload);
            stdin_delivery.insert(if payload { "payload" } else { "empty" }, stdin_delivery_instructions(payload));
        }
    }
    let auxiliary = |operation: &NextOperationContract| {
        format!("{{{}}}", render_operation_fields(operation, context))
    };
    format!(
        "{{\"schema\":\"xavi.next_operation.v1\",\
         \"snapshot\":{{\"cycle_id\":{},\"head_order\":{},\"head_hash\":{}}},\
         \"state\":{},\"stage\":{},\"attempt\":{},{},\"stdin_delivery_instructions\":{},\
         \"project_shell_command_usage\":\"프로젝트 프로그램 명령에는 project_shell_command_prefix를 적용하세요. 공통 Ody 문서와 지시 파일은 절대 경로로 읽고 BootstrapRoot 상대 문서 읽기 앞에는 프로젝트 접두 명령을 붙이지 마세요. Git 문서 조회는 -C로 BootstrapRoot를 명시적으로 선택해야 합니다. 공식 Ody 실행파일/argv는 cd, 환경 래퍼, 리디렉션 없이 단독 명령으로 제출하세요. actionable에서는 해당 argv/argv_bindings를 직접 사용하세요. 별도 inline_input 객체는 full 뷰에만 있습니다.\",\
         \"refresh_argv\":{},\"refresh_argv_bindings\":{},\"launch\":{},\"delegation_recovery\":{},\"initial_review\":{},\"followup_review\":{},\"followup_launch\":{},\"prepared_instruction\":{},\"omission_report\":{},\"delegated_review_argv\":{},\"runtime_recovery\":{},\"runtime_recovery_context\":{},\"stage_transition\":{},\"observed_timing\":{},\"verification_view\":{}}}",
        json_string(contract.cycle_id()),
        contract.snapshot_head_order(),
        json_string(&contract.snapshot_head_hash().to_string()),
        debug_value(contract.current_state()),
        optional_debug(contract.current_stage()),
        contract
            .current_attempt()
            .map_or_else(|| "null".to_owned(), |attempt| attempt.get().to_string()),
        render_operation_fields(contract, context),
        serde_json::json!(stdin_delivery),
        slot_array(&refresh.argv),
        json_array(refresh.bindings.iter().map(render_binding)),
        contract
            .launch()
            .map_or_else(|| "null".to_owned(), |launch| render_launch(launch, context)),
        recovery::render_recovery(contract),
        initial_review.as_ref().map_or_else(|| "null".to_owned(), auxiliary),
        followup_review.as_ref().map_or_else(|| "null".to_owned(), auxiliary),
        contract.followup_launch().map_or_else(
            || "null".to_owned(),
            |(target, message)| {
                format!(
                    "{{\"tool\":\"followup_task\",\"target\":{},\"message\":{}}}",
                    json_string(target),
                    json_string(message)
                )
            }
        ),
        contract.preparation().map_or_else(
            || "null".to_owned(),
            |material| {
                format!(
                    "{{\"material\":{},\"read_argv\":{}}}",
                    render_launch(material, context),
                    slot_array(&launch_command(contract, context).argv)
                )
            }
        ),
        omission_report.as_ref().map_or_else(|| "null".to_owned(), auxiliary),
        if let Some(repository_root) = context.repository_root.filter(|_| omission_report.is_some())
        {
            serde_json::json!([
                "cycle",
                "context",
                "--db",
                context.database,
                "--cycle-id",
                contract.cycle_id(),
                "--repo-root",
                repository_root,
                "--delegated-review",
                "--instruction-content",
                "references"
            ])
            .to_string()
        } else {
            "null".to_owned()
        },
        runtime_recovery.as_ref().map_or_else(|| "null".to_owned(), auxiliary),
        serde_json::json!(contract.runtime_recovery_context()).to_string(),
        stage_transition.as_ref().map_or_else(|| "null".to_owned(), auxiliary),
        serde_json::json!(contract.observed_timing()).to_string(),
        serde_json::json!(contract.verification_view()).to_string(),
    )
}

fn render_operation_fields(contract: &NextOperationContract, context: RenderContext<'_>) -> String {
    let intent = operation_intent(contract, context);
    let empty_command = Command::default();
    let command = intent.as_ref().map_or(&empty_command, |intent| &intent.command);
    format!(
        "\"disposition\":{},\"operation\":{},\"execution_requirement\":{},\
         \"execution_environment\":{},\"completion\":{},\"required_inputs\":{},\"alternatives\":{},\
         \"boundary\":{},\"effect\":{},\"unavailable_reason\":{},\"return_validation_error\":{},\
         \"executable\":{},\"argv\":{},\"argv_bindings\":{},\"stdin\":{},\"inline_input\":{},\"project_shell_command_prefix\":{}",
        debug_value(contract.disposition()),
        optional_debug(contract.operation()),
        debug_value(contract.execution_requirement()),
        execution_environment_metadata(contract.operation()),
        completion_metadata(contract.operation()),
        json_array(contract.inputs().iter().map(render_input)),
        json_array(contract.alternatives().iter().map(render_alternative)),
        optional_debug(contract.boundary()),
        debug_value(contract.effect()),
        optional_string(contract.unavailable_reason()),
        optional_string(contract.return_validation_error()),
        json_string(context.executable),
        slot_array(&command.argv),
        json_array(command.bindings.iter().map(render_binding)),
        stdin_metadata(intent.as_ref().and_then(OperationIntent::stdin_binding)),
        inline_input_metadata(command, intent.as_ref().and_then(OperationIntent::stdin_binding)),
        context.repository_root.map(|root| crate::delegated_prompt_file::project_shell_prefix(std::path::Path::new(root))).map_or(serde_json::Value::Null, serde_json::Value::String),
    )
}

fn inline_input_metadata(command: &Command, binding: Option<&StdinBinding>) -> serde_json::Value {
    let Some(binding) = binding.filter(|binding| binding.input().is_some()) else {
        return serde_json::Value::Null;
    };
    let mut argv = command.argv.clone();
    let mut mechanical = Vec::new();
    for index in 0..argv.len().saturating_sub(1) {
        if matches!(argv[index].as_deref(), Some("--stdin-sha256" | "--stdin-byte-length" | "--plan-sha256" | "--plan-byte-length")) {
            argv[index + 1] = Some("auto".to_owned());
            mechanical.push(index + 1);
        }
    }
    argv.push(Some("--stdin-text".to_owned()));
    let source_index = argv.len();
    argv.push(None);
    let mut bindings: serde_json::Value = serde_json::from_str(&json_array(command.bindings.iter()
        .filter(|item| !mechanical.contains(&item.index)).map(render_binding))).expect("encoded bindings");
    bindings.as_array_mut().unwrap().push(serde_json::json!({
        "index":source_index,"input":binding.input(),"origin":"StdinPayload",
        "choices":[],"resolved":false,"value":null,"omission_span":null,
    }));
    serde_json::json!({"argv":argv,"argv_bindings":bindings,"source_argv_index":source_index,
        "input":binding.input(),"process_stdin":"empty EOF","tty":false,
        "instructions":"Preferred for text within the host argv capacity: fill the semantic argv bindings and source_argv_index from the preserved UTF-8 text, shell-quote each complete argument, and submit once with empty stdin. Ody calculates and verifies hash/length from the authenticated argument. Do not implement SHA256, probe a PTY or send chunks for this path. For text exceeding the host argv capacity, use the existing argv/stdin transport. Never truncate or automatically retry a started mutation."})
}

/// A display projection only: execution intent, authority and full inspection remain unchanged.
pub(crate) fn render_actionable(
    contract: &NextOperationContract,
    context: RenderContext<'_>,
) -> Result<String, serde_json::Error> {
    let mut value: serde_json::Value = serde_json::from_str(&render(contract, context))?;
    let mut additional = Vec::new();
    for key in ["initial_review", "followup_review", "omission_report", "runtime_recovery"] {
        if let Some(operation) = value.as_object_mut().and_then(|object| object.remove(key)) {
            if !operation.is_null() {
                additional.push(serde_json::json!({
                    "operation": operation["operation"],
                    "disposition": operation["disposition"],
                }));
            }
        }
    }
    if contract.operation() != Some(NextOperation::RuntimeRecovery) {
        if let Some(object) = value.as_object_mut() {
            object.remove("runtime_recovery_context");
        }
    }
    let needed_delivery = match value["stdin"]["origin"].as_str() {
        Some("Empty") => Some("empty"),
        Some(_) => Some("payload"),
        None => None,
    };
    if let Some(instructions) = value["stdin_delivery_instructions"].as_object_mut() {
        instructions.retain(|key, _| Some(key.as_str()) == needed_delivery);
    }
    if value["inline_input"].is_object() {
        let inline = value.as_object_mut().unwrap().remove("inline_input").unwrap();
        value["argv"] = inline["argv"].clone();
        value["argv_bindings"] = inline["argv_bindings"].clone();
        value["stdin"] = serde_json::json!({"origin":"InlineArgument","input":inline["input"],
            "source_argv_index":inline["source_argv_index"],"process_stdin":"empty EOF","tty":false,
            "require_eof":true,"maximum_byte_length":MAXIMUM_STDIN_BYTE_LENGTH});
        value["stdin_delivery_instructions"] = serde_json::json!({"inline":inline["instructions"]});
        if contract.operation() == Some(NextOperation::FinalClose) {
            value["execution_environment"]["prepare_before_tool_start"] = serde_json::json!(["exact_summary_text"]);
        }
    }
    let mut details = refresh_command(contract, context);
    // Refresh uses the smaller display; full remains the existing inspection contract.
    if let Some(format) = details.argv.last_mut() {
        *format = Some("full".to_owned());
    }
    value["view"] = serde_json::json!("actionable");
    value["assistance"] = serde_json::json!({
        "argv_prefix":[context.executable,"assist"],
        "operations":crate::work_assist::OPERATIONS,
        "usage":"이미 관측한 JSON을 --input-json 또는 --input-stdin true로 제공하고 --max-bytes로 전체 출력 한도를 명시하세요. 아직 읽지 않은 페이지는 이전 페이지의 --offset과 --sha256을 함께 사용해 이어 읽으세요. 이 기능은 자료만 준비하며 원래 argv·출처·행위자·검증기가 권위를 유지합니다."
    });
    value["additional_operations"] = serde_json::json!(additional);
    value["details_argv"] = serde_json::json!(details.argv);
    value["details_argv_bindings"] =
        serde_json::from_str(&json_array(details.bindings.iter().map(render_binding)))?;
    if let Some(checks) = value["verification_view"]["checks"].as_array_mut() {
        for check in checks {
            if let Some(check) = check.as_object_mut() {
                if let Some(inputs) = check.remove("inputs") {
                    check.insert("inputs_sha256".into(), serde_json::json!(Sha256Digest::of_payload(inputs.to_string().as_bytes()).to_string()));
                }
            }
        }
        value["verification_view"]["input_detail"] = serde_json::json!("이미 검토한 검사 입력을 사용하세요. 전체 식별 정보가 필요하면 details_argv로 복원하세요. 해시는 영향 검토를 대신하지 않습니다.");
    }
    serde_json::to_string(&value)
}

pub(crate) fn operation_intent(
    contract: &NextOperationContract,
    context: RenderContext<'_>,
) -> Option<OperationIntent> {
    let operation = contract.operation()?;
    let mut command = operation_command(contract, context, operation);
    let stdin = append_stdin_binding(&mut command, contract, operation);
    Some(OperationIntent {
        operation,
        snapshot_head_order: contract.snapshot_head_order(),
        snapshot_head_hash: contract.snapshot_head_hash().to_string(),
        command,
        stdin,
    })
}

const fn execution_environment_metadata(operation: Option<NextOperation>) -> &'static str {
    match operation {
        Some(NextOperation::FinalClose) => {
            "{\"consumer\":\"model\",\
             \"report_server\":{\"when\":\"report_exists\",\"address\":\"127.0.0.1\",\"lifecycle\":\"persistent\",\"action\":\"start_or_connect\"},\
             \"listener_restricted_environment\":{\"when\":\"report_exists_and_loopback_access_is_restricted\",\"request_on\":\"first_final_close_tool_call\",\"sandbox_permissions\":\"require_escalated\",\"request_user_tool_execution_permission\":true,\"automatically_grants_permission\":false,\"replaces_user_approval\":false},\
             \"retry\":\"PreEffectRejected means FinalClose did not start: use a new tool call with approved permissions and the current operation. Never retry a completed FinalClose to change stored report access; exact replay preserves its result.\",\
             \"prepare_before_tool_start\":[\"summary_bytes\",\"summary_sha256\",\"summary_byte_length\",\"pty_chunks\"],\
             \"preserve\":{\"admitted_formal_root_session_and_turn\":true},\
             \"approval_boundary\":{\"tool_execution_permission_is_distinct_from_canonical_stage3_plan_approval\":true,\"new_chat_marker_required\":false}}"
        }
        _ => "null",
    }
}

const fn completion_metadata(operation: Option<NextOperation>) -> &'static str {
    match operation {
        Some(NextOperation::FinalClose) => {
            "{\"on_success_return_mode\":\"ToolJsonFieldValueOnlyByteExact\",\
             \"json_field\":\"frozen_user_response\",\
             \"further_tool_calls_allowed\":false,\"commentary_allowed\":false}"
        }
        None
        | Some(NextOperation::AppendOrchestraPlan)
        | Some(NextOperation::ReviewStageTransition)
        | Some(NextOperation::RuntimeRecovery)
        | Some(NextOperation::SubmitJudgment)
        | Some(NextOperation::SubmitPlanDecision)
        | Some(NextOperation::ResumeClarification)
        | Some(NextOperation::ReserveDelegatedDispatch)
        | Some(NextOperation::ReviewDelegatedDispatch)
        | Some(NextOperation::RecordDelegationOmission)
        | Some(NextOperation::ReserveDelegatedFollowup)
        | Some(NextOperation::LaunchReservedFollowup)
        | Some(NextOperation::LaunchReservedDelegation)
        | Some(NextOperation::RecordReportClose)
        | Some(NextOperation::JudgeStage9Close)
        | Some(NextOperation::RecordReportPresentation)
        | Some(NextOperation::DelegationRecovery)
        | Some(NextOperation::RefreshStatus) => "null",
    }
}

#[derive(Debug, Clone, Default)]
struct Command {
    argv: Vec<Option<String>>,
    bindings: Vec<ArgvBinding>,
}

#[derive(Debug, Clone)]
struct ArgvBinding {
    index: usize,
    input: String,
    origin: RequiredInputOrigin,
    choices: Vec<String>,
    value: Option<String>,
    omission_span: Option<[usize; 2]>,
}
impl Command {
    fn literal(&mut self, value: impl Into<String>) {
        self.argv.push(Some(value.into()));
    }
    fn bind(&mut self, input: &RequiredInput, value: Option<&str>) {
        let value = value.map(str::to_owned);
        let omission_span = (!input.required() && value.is_none())
            .then_some([self.argv.len() - 1, self.argv.len() + 1]);
        self.bindings.push(ArgvBinding {
            index: self.argv.len(),
            input: input.name().to_owned(),
            origin: input.origin(),
            choices: input.allowed_values().iter().map(|value| cli_token(value)).collect(),
            value: value.clone(),
            omission_span,
        });
        self.argv.push(value);
    }
    fn option(&mut self, flag: &str, input: &RequiredInput, value: Option<&str>) {
        self.literal(flag);
        self.bind(input, value);
    }

    fn unresolved_metadata(&mut self, flag: &str, input: &str) -> usize {
        self.literal(flag);
        let index = self.argv.len();
        self.bindings.push(ArgvBinding {
            index,
            input: input.to_owned(),
            origin: RequiredInputOrigin::CallerGenerated,
            choices: Vec::new(),
            value: None,
            omission_span: None,
        });
        self.argv.push(None);
        index
    }

    fn resolved_metadata(&mut self, flag: &str, value: impl Into<String>) -> usize {
        self.literal(flag);
        let index = self.argv.len();
        self.literal(value);
        index
    }

    fn materialized_argv_mismatches(&self, actual: &[String]) -> Vec<String> {
        let mut mismatches = Vec::new();
        let mut slot_index = 0;
        let mut actual_index = 0;
        while slot_index < self.argv.len() {
            if let Some(binding) = self
                .bindings
                .iter()
                .find(|binding| binding.omission_span.is_some_and(|span| span[0] == slot_index))
            {
                let [_, end] = binding.omission_span.expect("matched as present");
                let expected_flag = self.argv[slot_index].as_deref();
                if actual.get(actual_index).map(String::as_str) != expected_flag {
                    slot_index = end;
                    continue;
                }
            }
            let binding = self.bindings.iter().find(|binding| binding.index == slot_index);
            let matches = actual.get(actual_index).is_some_and(|actual_value| {
                match self.argv[slot_index].as_deref() {
                    Some(expected) => expected == actual_value,
                    None => binding.is_some_and(|binding| {
                        binding.choices.is_empty()
                            || binding.choices.iter().any(|choice| choice == actual_value)
                    }),
                }
            });
            if !matches {
                mismatches.push(binding.map_or_else(
                    || format!("slot[{slot_index}]"),
                    |binding| binding.input.clone(),
                ));
            }
            slot_index += 1;
            actual_index += 1;
        }
        if actual_index != actual.len() {
            mismatches.push("length".into());
        }
        mismatches
    }
}

fn operation_command(
    contract: &NextOperationContract,
    context: RenderContext<'_>,
    operation: NextOperation,
) -> Command {
    if operation == NextOperation::LaunchReservedFollowup {
        return Command::default();
    }
    if operation == NextOperation::LaunchReservedDelegation {
        return launch_command(contract, context);
    }
    let mut command = Command::default();
    command.literal("cycle");
    if operation == NextOperation::SubmitPlanDecision {
        command.bind(input(contract, "decision"), None);
    } else {
        command.literal(operation_subcommand(operation));
    }
    ["--db", context.database, "--cycle-id", contract.cycle_id()]
        .into_iter()
        .for_each(|value| command.literal(value));
    if is_mutating_operation(operation) {
        [
            "--snapshot-head-order".to_owned(),
            contract.snapshot_head_order().to_string(),
            "--snapshot-head-hash".to_owned(),
            contract.snapshot_head_hash().to_string(),
        ]
        .into_iter()
        .for_each(|value| command.literal(value));
    }
    append_operation_inputs(&mut command, contract, context, operation);
    command
}

pub(crate) const fn is_mutating_operation(operation: NextOperation) -> bool {
    matches!(
        operation,
        NextOperation::AppendOrchestraPlan
            | NextOperation::ReviewStageTransition
            | NextOperation::RuntimeRecovery
            | NextOperation::SubmitJudgment
            | NextOperation::SubmitPlanDecision
            | NextOperation::ResumeClarification
            | NextOperation::ReserveDelegatedDispatch
            | NextOperation::ReviewDelegatedDispatch
            | NextOperation::RecordDelegationOmission
            | NextOperation::ReserveDelegatedFollowup
            | NextOperation::RecordReportClose
            | NextOperation::JudgeStage9Close
            | NextOperation::RecordReportPresentation
            | NextOperation::FinalClose
            | NextOperation::DelegationRecovery
    )
}

fn append_stdin_binding(
    command: &mut Command,
    contract: &NextOperationContract,
    operation: NextOperation,
) -> Option<StdinBinding> {
    if !is_mutating_operation(operation) {
        return None;
    }
    let input =
        contract.inputs().iter().find(|input| input.origin() == RequiredInputOrigin::StdinPayload);
    let empty_sha256 = Sha256Digest::of_payload(&[]).to_string();
    let (expected_sha256_argv_index, exact_byte_length_argv_index) = if input.is_some() {
        (
            command.unresolved_metadata("--stdin-sha256", "stdin_sha256"),
            command.unresolved_metadata("--stdin-byte-length", "stdin_byte_length"),
        )
    } else {
        (
            command.resolved_metadata("--stdin-sha256", empty_sha256.clone()),
            command.resolved_metadata("--stdin-byte-length", "0"),
        )
    };
    let maximum_byte_length = if input.is_some() { MAXIMUM_STDIN_BYTE_LENGTH } else { 0 };
    command.literal("--stdin-maximum-byte-length");
    command.literal(maximum_byte_length.to_string());
    command.literal("--stdin-require-eof");
    command.literal("true");
    Some(StdinBinding {
        input: input.map(|input| input.name().to_owned()),
        expected_sha256_argv_index,
        exact_byte_length_argv_index,
        expected_sha256: input.is_none().then_some(empty_sha256),
        exact_byte_length: input.is_none().then_some(0),
        maximum_byte_length,
        plan_sha256_option: (operation == NextOperation::AppendOrchestraPlan)
            .then_some("plan-sha256"),
        plan_byte_length_option: (operation == NextOperation::AppendOrchestraPlan)
            .then_some("plan-byte-length"),
    })
}

fn append_operation_inputs(
    command: &mut Command,
    contract: &NextOperationContract,
    context: RenderContext<'_>,
    operation: NextOperation,
) {
    match operation {
        NextOperation::RecordDelegationOmission => {}
        NextOperation::RuntimeRecovery | NextOperation::ReviewStageTransition => {
            unresolved_options(command, contract, &[("--record-id", "record_id")]);
            if operation == NextOperation::ReviewStageTransition {
                command.literal("--input-json");
                command.literal("stdin");
            }
            if let Some(root) = context.repository_root {
                command.resolved_metadata("--repo-root", root);
            } else {
                command.unresolved_metadata("--repo-root", "repository_root");
            }
        }
        NextOperation::ReviewDelegatedDispatch => {
            unresolved_options(command, contract, &[("--record-id", "record_id")]);
            command.literal("--injection-record-id");
            command.literal(
                contract
                    .preparation()
                    .expect("projected initial instruction")
                    .injection_record_id(),
            );
        }
        NextOperation::ReserveDelegatedFollowup => {
            unresolved_options(command, contract, &[("--record-id", "record_id")]);
            command.literal("--result-record-id");
            command.literal(contract.followup_result_record_id().expect("projected latest result"));
        }
        NextOperation::LaunchReservedFollowup => {}
        NextOperation::ResumeClarification => unresolved_options(
            command,
            contract,
            &[("--record-id", "record_id"), ("--candidate-sha256", "candidate_sha256")],
        ),
        NextOperation::AppendOrchestraPlan => unresolved_options(
            command,
            contract,
            &[
                ("--record-id", "record_id"),
                ("--revision", "plan_revision"),
                ("--plan-sha256", "plan_sha256"),
                ("--plan-byte-length", "plan_byte_length"),
            ],
        ),
        NextOperation::SubmitJudgment => {
            unresolved_options(
                command,
                contract,
                &[
                    ("--record-id", "record_id"),
                    ("--kind", "judgment_kind"),
                    ("--rationale", "rationale"),
                ],
            );
            if let Some(source) = contract.inputs().iter().find(|input| input.name() == "source_record_id") {
                command.resolved_metadata("--source-record-id", &source.allowed_values()[0]);
            }
        }
        NextOperation::SubmitPlanDecision => unresolved_options(
            command,
            contract,
            &[
                ("--record-id", "record_id"),
                ("--revision", "plan_revision"),
                ("--approved-scope", "approved_scope"),
            ],
        ),
        NextOperation::ReserveDelegatedDispatch => {
            unresolved_options(
                command,
                contract,
                &[
                    ("--record-id", "record_id"),
                    ("--dispatch-id", "dispatch_id"),
                    ("--logical-agent-id", "logical_agent_id"),
                    ("--purpose", "purpose"),
                ],
            );
            command.option(
                "--repo-root",
                input(contract, "repository_root"),
                context.repository_root,
            );
        }
        NextOperation::RecordReportClose | NextOperation::JudgeStage9Close => {
            unresolved_options(command, contract, &[("--record-id", "record_id")]);
            command.option(
                "--repo-root",
                input(contract, "repository_root"),
                context.repository_root,
            );
        }
        NextOperation::RecordReportPresentation => {
            unresolved_options(command, contract, &[("--record-id", "record_id")]);
            command.option(
                "--repo-root",
                input(contract, "repository_root"),
                context.repository_root,
            );
        }
        NextOperation::FinalClose => {
            unresolved_options(
                command,
                contract,
                &[
                    ("--record-id", "record_id"),
                    ("--rationale", "rationale"),
                    ("--residual-risk", "residual_risk"),
                ],
            );
            command.option(
                "--repo-root",
                input(contract, "repository_root"),
                context.repository_root,
            );
        }
        NextOperation::RefreshStatus => command.option(
            "--repo-root",
            input(contract, "repository_root"),
            context.repository_root,
        ),
        NextOperation::LaunchReservedDelegation | NextOperation::DelegationRecovery => {}
    }
}

fn unresolved_options(
    command: &mut Command,
    contract: &NextOperationContract,
    options: &[(&str, &str)],
) {
    for &(flag, name) in options {
        let input = input(contract, name);
        let value = match (input.origin(), input.allowed_values()) {
            (RequiredInputOrigin::Known, [value]) => Some(value.as_str()),
            _ => None,
        };
        command.option(flag, input, value);
    }
}

fn launch_command(contract: &NextOperationContract, context: RenderContext<'_>) -> Command {
    let Some(launch) = contract.launch().or_else(|| contract.preparation()) else {
        return Command::default();
    };
    let values = [
        "cycle".to_owned(),
        "prompt".to_owned(),
        "--db".to_owned(),
        context.database.to_owned(),
        "--cycle-id".to_owned(),
        contract.cycle_id().to_owned(),
        "--snapshot-head-order".to_owned(),
        contract.snapshot_head_order().to_string(),
        "--snapshot-head-hash".to_owned(),
        contract.snapshot_head_hash().to_string(),
        "--dispatch-id".to_owned(),
        launch.dispatch_id().to_owned(),
        "--injection-record-id".to_owned(),
        launch.injection_record_id().to_owned(),
        "--prompt-sha256".to_owned(),
        launch.prompt_hash().to_string(),
        "--prompt-byte-length".to_owned(),
        launch.prompt_byte_length().to_string(),
    ];
    let mut command =
        Command { argv: values.into_iter().map(Some).collect(), bindings: Vec::new() };
    if let Some(bootstrap_root) = context.repository_root {
        command.literal("--repo-root");
        command.literal(bootstrap_root);
    }
    if contract.preparation().is_some() {
        command.literal("--format");
        command.literal("fields");
    }
    command
}

fn refresh_command(contract: &NextOperationContract, context: RenderContext<'_>) -> Command {
    let mut argv = ["cycle", "status", "--db", context.database, "--cycle-id", contract.cycle_id()]
        .into_iter()
        .map(|value| Some(value.to_owned()))
        .collect::<Vec<_>>();
    let value = context.repository_root.map(str::to_owned);
    let omission_span = value.is_none().then_some([6, 8]);
    argv.extend([Some("--repo-root".to_owned()), value.clone()]);
    argv.extend([Some("--format".to_owned()), Some("actionable".to_owned())]);
    let binding = ArgvBinding {
        index: 7,
        input: "repository_root".to_owned(),
        origin: RequiredInputOrigin::Known,
        choices: Vec::new(),
        value,
        omission_span,
    };
    Command { argv, bindings: vec![binding] }
}

const fn operation_subcommand(operation: NextOperation) -> &'static str {
    match operation {
        NextOperation::ReviewStageTransition => "transition",
        NextOperation::AppendOrchestraPlan => "plan",
        NextOperation::SubmitJudgment => "judge",
        NextOperation::ResumeClarification => "clarify",
        NextOperation::SubmitPlanDecision | NextOperation::LaunchReservedDelegation => {
            unreachable!()
        }
        NextOperation::ReserveDelegatedDispatch => "dispatch",
        NextOperation::ReviewDelegatedDispatch => "dispatch-review",
        NextOperation::RecordDelegationOmission => "omission-report",
        NextOperation::ReserveDelegatedFollowup => "followup-review",
        NextOperation::LaunchReservedFollowup => unreachable!(),
        NextOperation::RecordReportClose => "report-close",
        NextOperation::JudgeStage9Close => "stage9-close",
        NextOperation::RecordReportPresentation => "report-presentation",
        NextOperation::FinalClose => "final-close",
        NextOperation::RefreshStatus => "status",
        NextOperation::DelegationRecovery => "delegation-recovery",
        NextOperation::RuntimeRecovery => "recovery",
    }
}

fn input<'a>(contract: &'a NextOperationContract, name: &str) -> &'a RequiredInput {
    contract
        .inputs()
        .iter()
        .find(|input| input.name() == name)
        .unwrap_or_else(|| panic!("next-operation contract lacks required input {name:?}"))
}

fn stdin_metadata(binding: Option<&StdinBinding>) -> String {
    binding.map_or_else(
        || "null".to_owned(),
        |binding| {
            format!(
                "{{\"input\":{},\"origin\":{},\"resolved\":{},\"value\":null,\
                 \"expected_sha256\":{{\"option\":\"--stdin-sha256\",\"argv_index\":{},\
                 \"resolved\":{},\"value\":{}}},\"exact_byte_length\":{{\
                 \"option\":\"--stdin-byte-length\",\"argv_index\":{},\"resolved\":{},\
                 \"value\":{}}},\"maximum_byte_length\":{},\"require_eof\":true,\
                 \"delivery_instructions\":{},\"plan_specific_sha256_option\":{},\
                 \"plan_specific_byte_length_option\":{}}}",
                binding.input().map_or_else(|| "null".to_owned(), json_string),
                if binding.input().is_some() { "\"StdinPayload\"" } else { "\"Empty\"" },
                binding.input().is_none(),
                binding.expected_sha256_argv_index(),
                binding.expected_sha256().is_some(),
                binding.expected_sha256().map_or_else(|| "null".to_owned(), json_string),
                binding.exact_byte_length_argv_index(),
                binding.exact_byte_length().is_some(),
                binding
                    .exact_byte_length()
                    .map_or_else(|| "null".to_owned(), |value| value.to_string()),
                binding.maximum_byte_length(),
                json_string(if binding.input().is_some() {
                    "Use stdin_delivery_instructions.payload in this next_operation."
                } else {
                    "Use stdin_delivery_instructions.empty in this next_operation."
                }),
                binding
                    .plan_sha256_option()
                    .map_or_else(|| "null".to_owned(), |value| json_string(&format!("--{value}"))),
                binding
                    .plan_byte_length_option()
                    .map_or_else(|| "null".to_owned(), |value| json_string(&format!("--{value}"))),
            )
        },
    )
}

fn stdin_delivery_instructions(payload: bool) -> &'static str {
    if payload {
        "Prepare the complete stdin delivery frame before starting the command. \
         Compute its length, hash and chunks from the preserved bytes inside tool code and keep \
         them in tool variables; do not print or reconstruct the payload/chunk array through model \
         responses. Once admitted, send the prepared finite sequence in one awaited tool-code loop, \
         checking every result; an unexpected process exit is an error, never permission to restart \
         the command or recursively retry transmission. \
         Preserve exact bytes: do not add a newline or otherwise transform them. This exec tool's non-TTY mode provides \
         empty stdin only. MacOsCanonicalPtyVEOF is the currently verified macOS canonical PTY \
         mode and may be used only after verifying ICANON=true, PC_MAX_CANON>=1024, and VEOF \
         control-character delivery (Ctrl-D in the verified configuration). For printable UTF-8 \
         with LF/tab controls, split only at UTF-8 \
         boundaries into chunks of at most 512 bytes. Send chunks sequentially. When a chunk has a \
         non-empty suffix after its last LF, send that chunk and the flush VEOF together in the same \
         write_stdin call. When a chunk ends in LF, send the chunk unchanged without VEOF. Use \
         yield_time_ms=1 for payload writes and await each call before sending the next chunk; \
         the receiver is still waiting for stdin, so do not add a completion wait per chunk. \
         After all payload bytes are \
         flushed, send one separate write_stdin call containing only VEOF with an empty canonical \
         input buffer to signal EOF, then wait for that same native session to complete. Return only \
         the exit/result needed for judgment; keep echoed payload and chunks in tool variables. The 4 MiB \
         authenticated maximum is \
         not a transport guarantee. If terminal controls, CR bytes, or environment behavior are \
         uncertain, do not alter bytes or assume success. This mode has been verified only with one \
         2227-byte Korean single-line payload and a 20020-byte Korean/LF payload with a non-LF tail \
         on macOS; the latter used 40 sequential writes with yield_time_ms=1 and exact hash/bytes/EOF."
    } else {
        "This is the exact-empty-input path: send no payload bytes and start the command with stdin \
         already at EOF. The current exec tool's non-TTY mode is valid only for this empty-input \
         path; do not apply the payload chunk/VEOF procedure."
    }
}

fn render_binding(binding: &ArgvBinding) -> String {
    format!(
        "{{\"index\":{},\"input\":{},\"origin\":{},\"choices\":{},\
         \"resolved\":{},\"value\":{},\"omission_span\":{}}}",
        binding.index,
        json_string(&binding.input),
        debug_value(binding.origin),
        string_array(&binding.choices),
        binding.value.is_some(),
        binding.value.as_deref().map_or_else(|| "null".to_owned(), json_string),
        binding.omission_span.map_or_else(
            || "null".to_owned(),
            |[start, end]| format!("{{\"start\":{start},\"end_exclusive\":{end}}}")
        ),
    )
}

fn cli_token(value: &str) -> String {
    match value {
        "PlanReadyForApproval" => "plan-ready".to_owned(),
        _ => value.chars().fold(String::new(), |mut token, character| {
            if character.is_ascii_uppercase() && !token.is_empty() {
                token.push('-');
            }
            token.push(character.to_ascii_lowercase());
            token
        }),
    }
}
fn render_input(input: &RequiredInput) -> String {
    format!(
        "{{\"name\":{},\"origin\":{},\"required\":{},\"format\":{},\
         \"non_blank\":{},\"allowed_values\":{},\"constraints\":{}}}",
        json_string(input.name()),
        debug_value(input.origin()),
        input.required(),
        json_string(input.format()),
        input.non_blank(),
        string_array(input.allowed_values()),
        string_array(input.constraints()),
    )
}

fn render_alternative(alternative: &DecisionAlternative) -> String {
    format!(
        "{{\"judgment\":{},\"decision\":{},\"effect\":{}}}",
        debug_value(alternative.judgment()),
        debug_value(alternative.decision()),
        debug_value(alternative.effect()),
    )
}

fn render_launch(launch: &DelegationLaunchContract, context: RenderContext<'_>) -> String {
    let prompt_file = context.repository_root.map_or(serde_json::Value::Null, |root| {
        crate::delegated_prompt_file::reference(
            std::path::Path::new(root),
            launch.prompt_hash(),
            launch.prompt_byte_length(),
        )
    });
    format!(
        "{{\"dispatch_id\":{},\"injection_record_id\":{},\"injection_hash\":{},\
         \"logical_agent_id\":{},\"expected_logical_parent_id\":{},\
         \"expected_runtime_session_id\":{},\"expected_runtime_turn_id\":{},\
         \"target_role\":{},\"purpose\":{},\"prompt_sha256\":{},\"prompt_byte_length\":{},\"prompt_file\":{},\
         \"expected_boundary\":{}}}",
        json_string(launch.dispatch_id()),
        json_string(launch.injection_record_id()),
        json_string(&launch.injection_hash().to_string()),
        json_string(launch.logical_agent_id()),
        json_string(launch.expected_logical_parent_id()),
        json_string(launch.expected_runtime_session_id()),
        json_string(launch.expected_runtime_turn_id()),
        debug_value(launch.target_role()),
        json_string(launch.purpose()),
        json_string(&launch.prompt_hash().to_string()),
        launch.prompt_byte_length(),
        prompt_file,
        debug_value(launch.expected_boundary()),
    )
}

fn debug_value(value: impl Debug) -> String {
    json_string(&format!("{value:?}"))
}
fn optional_debug(value: Option<impl Debug>) -> String {
    value.map_or_else(|| "null".to_owned(), debug_value)
}
fn optional_string(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_owned(), json_string)
}
fn string_array(values: &[String]) -> String {
    json_array(values.iter().map(|value| json_string(value)))
}
fn slot_array(values: &[Option<String>]) -> String {
    json_array(
        values.iter().map(|value| value.as_deref().map_or_else(|| "null".to_owned(), json_string)),
    )
}
fn json_array(values: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", values.into_iter().collect::<Vec<_>>().join(","))
}
