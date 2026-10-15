use std::num::NonZeroU64;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use serde_json::Value;
use ody_application::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CanonicalCycleHead, CanonicalEvidenceStore, CanonicalSourceCommit,
    CanonicalStoreResult, StoredCanonicalSource,
};
use ody_application::services::next_operation_service::{
    ExpectedEffect, NextOperation, NextOperationContract, NextOperationDisposition,
    NextOperationExecutionRequirement, NextOperationService, RequiredInput, RequiredInputOrigin,
};
use ody_domain::canonical_control::RecoveryAuthority;
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, CompleteDelegatedInjectionInput, DelegatedApprovalAuthority,
    DelegatedPlanAuthority, ReportInjectionContract,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    CycleStateFingerprint, PersistedControlKind, PersistedCycleAction, ProvenanceRef,
    RuntimeProvenance, Sha256Digest,
};

use super::{
    Command, RenderContext, append_stdin_binding, cli_token, completion_metadata, operation_intent,
    render,
};

pub(crate) const CYCLE_ID: &str = "renderer-cycle";
const SESSION_ID: &str = "renderer-session";
const ROOT_TURN_ID: &str = "renderer-root-turn";
const ROOT_LOGICAL_ID: &str = "renderer-root";
const USER_LOGICAL_ID: &str = "renderer-user";
const PLAN_ID: &str = "renderer-plan";
const APPROVAL_ID: &str = "renderer-approval";
const APPROVED_ID: &str = "renderer-approved";
const INJECTION_ID: &str = "renderer-injection";
const DISPATCH_ID: &str = "renderer-dispatch";
const LOGICAL_AGENT_ID: &str = "planning_agent";
const PLAN: &str = "render the exact next operation";
const PLAN_REVISION: &str = "renderer-plan-v1";
const APPROVED_SCOPE: &str = "shared next-operation renderer";
const RAW_PROMPT_SECRET: &str = "RAW_PROMPT_SECRET_MUST_NOT_RENDER";

pub(crate) struct LaunchFixture {
    pub(crate) records: Vec<StoredCanonicalSource>,
    pub(crate) exact_prompt: Vec<u8>,
    pub(crate) snapshot_head_hash: String,
    pub(crate) dispatch_id: String,
    pub(crate) injection_record_id: String,
    pub(crate) injection_hash: String,
    pub(crate) logical_agent_id: String,
    pub(crate) expected_logical_parent_id: String,
    pub(crate) expected_runtime_session_id: String,
    pub(crate) expected_runtime_turn_id: String,
    pub(crate) target_role: String,
    pub(crate) prompt_sha256: String,
    pub(crate) expected_boundary: String,
}

pub(crate) fn launch_fixture() -> LaunchFixture {
    let (mut records, state) = foundation();
    let injection = CompleteDelegatedInjection::new_with_return_correlation(
        state,
        CompleteDelegatedInjectionInput {
            cycle_id: CYCLE_ID.to_owned(),
            dispatch_id: DISPATCH_ID.to_owned(),
            target_role: CanonicalRole::Planning,
            logical_agent_id: LOGICAL_AGENT_ID.to_owned(),
            expected_logical_parent_id: ROOT_LOGICAL_ID.to_owned(),
            expected_runtime_session_id: SESSION_ID.to_owned(),
            expected_runtime_turn_id: ROOT_TURN_ID.to_owned(),
            purpose: "perform exact Stage 4 responsibility".to_owned(),
            relevant_context: "minimal seven-row renderer fixture".to_owned(),
            work_information: RAW_PROMPT_SECRET.to_owned(),
            expected_output: "one exact delegated result".to_owned(),
            approved_scope: APPROVED_SCOPE.to_owned(),
            approval_evidence_record_id: APPROVAL_ID.to_owned(),
            orchestra_plan: PLAN.to_owned(),
            orchestra_plan_revision: PLAN_REVISION.to_owned(),
            orchestra_plan_record_id: PLAN_ID.to_owned(),
            stage_work_input: RAW_PROMPT_SECRET.to_owned(),
            architecture_constraints: "dependencies point inward".to_owned(),
            existing_structure_constraints: "reuse canonical contracts".to_owned(),
            cautions: "do not expose raw prompt bytes".to_owned(),
            key_information: "launch is snapshot-bound".to_owned(),
            previous_judgment_record_id: APPROVED_ID.to_owned(),
            previous_next_decision: NextDecision::Enter(CanonicalStage::ImplementationPlanning),
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "render exact argv metadata".to_owned(),
            stop_criteria: "stop on stale contract".to_owned(),
        },
    )
    .expect("Stage 4 injection fixture must validate");
    let exact_prompt = injection.exact_prompt().to_vec();
    let injection_hash = Sha256Digest::of_payload(&injection.encode()).to_string();
    let prompt_sha256 = injection.prompt_hash().to_string();
    let expected_boundary = "DelegatedPre".to_owned();
    push(
        &mut records,
        envelope(
            INJECTION_ID,
            CanonicalStage::ImplementationPlanning,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::InjectionBundle,
            root_runtime(),
            injection.required_source_record_ids().into_iter().map(str::to_owned).collect(),
            injection.encode(),
        ),
        state,
        state,
        None,
    );
    LaunchFixture {
        snapshot_head_hash: records
            .last()
            .expect("injection is the fixture head")
            .source()
            .envelope_hash()
            .to_string(),
        records,
        exact_prompt,
        dispatch_id: DISPATCH_ID.to_owned(),
        injection_record_id: INJECTION_ID.to_owned(),
        injection_hash,
        logical_agent_id: LOGICAL_AGENT_ID.to_owned(),
        expected_logical_parent_id: ROOT_LOGICAL_ID.to_owned(),
        expected_runtime_session_id: SESSION_ID.to_owned(),
        expected_runtime_turn_id: ROOT_TURN_ID.to_owned(),
        target_role: "Planning".to_owned(),
        prompt_sha256,
        expected_boundary,
    }
}

pub(crate) fn counting_store(
    records: Vec<StoredCanonicalSource>,
) -> (CountingStore, Arc<AtomicUsize>) {
    let reads = Arc::new(AtomicUsize::new(0));
    (CountingStore(Arc::clone(&reads), records), reads)
}

pub(crate) struct CountingStore(Arc<AtomicUsize>, Vec<StoredCanonicalSource>);

pub(crate) fn rendered_final_close_for_test(database: &str, repository_root: &str) -> Value {
    let contract = final_report_contract(
        final_report_state(),
        NextOperationDisposition::Ready,
        Some(NextOperation::FinalClose),
        final_close_inputs(),
        ExpectedEffect::FinalClose,
    );
    let rendered = render(
        &contract,
        RenderContext {
            executable: "/opt/ody/ody-bootstrap",
            database,
            repository_root: Some(repository_root),
        },
    );
    serde_json::from_str(&rendered).expect("FinalClose test rendering must be JSON")
}

impl CanonicalEvidenceStore for CountingStore {
    fn commit(
        &self,
        _command: &CanonicalSourceCommit,
    ) -> CanonicalStoreResult<CanonicalCommitReceipt> {
        unreachable!("next-operation inspection must remain read-only")
    }

    fn read_source(
        &self,
        _cycle_id: &str,
        _record_id: &str,
    ) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
        unreachable!("next-operation inspection must not read individual rows")
    }

    fn read_cycle(&self, _cycle_id: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(self.1.clone())
    }

    fn read_head(&self, _cycle_id: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
        unreachable!("next-operation inspection must not issue a second head read")
    }
}

#[test]
fn reserve_dispatch_binds_bootstrap_root_for_prompt_files_in_every_stage() {
    let (_, stage4) = foundation();
    let stage9 = [
        (JudgmentKind::AcceptedForCodegen, NextDecision::Enter(CanonicalStage::Implementation)),
        (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review)),
        (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction)),
        (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification)),
        (JudgmentKind::AcceptedForReport, NextDecision::Enter(CanonicalStage::ReportClose)),
    ]
    .into_iter()
    .fold(stage4, |state, (judgment, decision)| {
        state
            .apply_judgment(judgment, "advance reserve renderer fixture", decision)
            .expect("reserve renderer fixture must advance")
            .next_state()
    });
    let database = "/repo/.xavi/cycles/renderer-cycle/canonical.sqlite3";
    let context = RenderContext {
        executable: "/opt/ody/ody-bootstrap",
        database,
        repository_root: Some("/repo"),
    };

    let stage4_value: Value = serde_json::from_str(&render(
        &final_report_contract(
            stage4,
            NextOperationDisposition::Ready,
            Some(NextOperation::ReserveDelegatedDispatch),
            reserve_dispatch_inputs(false),
            ExpectedEffect::StateUnchanged,
        ),
        context,
    ))
    .expect("Stage 4 reserve rendering must be JSON");
    assert_eq!(
        stage4_value["execution_requirement"],
        "SameAdmittedFormalRootTurnWithoutUserBoundary"
    );
    let stage4_head_hash =
        stage4_value["snapshot"]["head_hash"].as_str().expect("head hash must render");
    assert_eq!(
        stage4_value["argv"],
        serde_json::json!([
            "cycle",
            "dispatch",
            "--db",
            database,
            "--cycle-id",
            CYCLE_ID,
            "--snapshot-head-order",
            "1",
            "--snapshot-head-hash",
            stage4_head_hash,
            "--record-id",
            null,
            "--dispatch-id",
            null,
            "--logical-agent-id",
            null,
            "--purpose",
            null,
            "--repo-root",
            "/repo",
            "--stdin-sha256",
            null,
            "--stdin-byte-length",
            null,
            "--stdin-maximum-byte-length",
            "4194304",
            "--stdin-require-eof",
            "true"
        ])
    );
    assert_eq!(stage4_value["stdin"]["input"], "stage_work_input");
    assert_eq!(stage4_value["stdin"]["maximum_byte_length"], 4 * 1024 * 1024);
    assert_eq!(stage4_value["stdin"]["require_eof"], true);
    assert!(!stage4_value["stdin"].to_string().contains("60-second"));

    let stage9_value: Value = serde_json::from_str(&render(
        &final_report_contract(
            stage9,
            NextOperationDisposition::Ready,
            Some(NextOperation::ReserveDelegatedDispatch),
            reserve_dispatch_inputs(true),
            ExpectedEffect::StateUnchanged,
        ),
        context,
    ))
    .expect("Stage 9 reserve rendering must be JSON");
    assert_eq!(
        stage9_value["execution_requirement"],
        "SameAdmittedFormalRootTurnWithoutUserBoundary"
    );
    let stage9_head_hash =
        stage9_value["snapshot"]["head_hash"].as_str().expect("head hash must render");
    let empty_sha256 = Sha256Digest::of_payload(&[]).to_string();
    assert_eq!(
        stage9_value["argv"],
        serde_json::json!([
            "cycle",
            "dispatch",
            "--db",
            database,
            "--cycle-id",
            CYCLE_ID,
            "--snapshot-head-order",
            "1",
            "--snapshot-head-hash",
            stage9_head_hash,
            "--record-id",
            null,
            "--dispatch-id",
            null,
            "--logical-agent-id",
            null,
            "--purpose",
            null,
            "--repo-root",
            "/repo",
            "--stdin-sha256",
            empty_sha256,
            "--stdin-byte-length",
            "0",
            "--stdin-maximum-byte-length",
            "0",
            "--stdin-require-eof",
            "true"
        ])
    );
    assert_eq!(stage9_value["stdin"]["origin"], "Empty");
    assert_eq!(stage9_value["stdin"]["exact_byte_length"]["value"], 0);
    assert_eq!(stage9_value["stdin"]["maximum_byte_length"], 0);
    assert_eq!(stage9_value["stdin"]["require_eof"], true);
    assert_eq!(stage9_value["argv_bindings"][4]["input"], "repository_root");
    assert_eq!(stage9_value["argv_bindings"][4]["origin"], "Known");
    assert_eq!(stage9_value["argv_bindings"][4]["value"], "/repo");
}

#[test]
fn append_plan_renders_exact_byte_expectation_argv_and_inputs() {
    let (records, _) = foundation();
    let database = "/repo/.xavi/cycles/renderer-cycle/canonical.sqlite3";
    let contract = NextOperationService::new(counting_store(records[..2].to_vec()).0)
        .inspect(CYCLE_ID)
        .expect("accepted Stage 1 should render the Stage 2 plan command");
    let rendered = render(
        &contract,
        RenderContext { executable: "/opt/ody/ody-bootstrap", database, repository_root: None },
    );
    let value: Value = serde_json::from_str(&rendered).expect("plan rendering must be JSON");
    let head_hash = value["snapshot"]["head_hash"].as_str().expect("head hash must render");

    assert_eq!(
        value["argv"],
        serde_json::json!([
            "cycle",
            "plan",
            "--db",
            database,
            "--cycle-id",
            CYCLE_ID,
            "--snapshot-head-order",
            "2",
            "--snapshot-head-hash",
            head_hash,
            "--record-id",
            null,
            "--revision",
            null,
            "--plan-sha256",
            null,
            "--plan-byte-length",
            null,
            "--stdin-sha256",
            null,
            "--stdin-byte-length",
            null,
            "--stdin-maximum-byte-length",
            "4194304",
            "--stdin-require-eof",
            "true"
        ])
    );
    assert_eq!(
        value["argv_bindings"]
            .as_array()
            .expect("plan argv bindings must be an array")
            .iter()
            .map(|binding| binding["input"].as_str().expect("binding input must be a string"))
            .collect::<Vec<_>>(),
        [
            "record_id",
            "plan_revision",
            "plan_sha256",
            "plan_byte_length",
            "stdin_sha256",
            "stdin_byte_length",
        ],
    );
    assert_eq!(value["argv_bindings"][2]["index"], 15);
    assert_eq!(value["argv_bindings"][3]["index"], 17);
    assert_eq!(value["argv_bindings"][4]["index"], 19);
    assert_eq!(value["argv_bindings"][5]["index"], 21);
    assert_eq!(value["stdin"]["input"], "plan_text");
    assert_eq!(value["stdin"]["plan_specific_sha256_option"], "--plan-sha256");
    assert_eq!(value["stdin"]["plan_specific_byte_length_option"], "--plan-byte-length");
}

#[test]
fn case4_operation_intent_reuses_the_public_renderer_command_without_json_reparse() {
    let (records, _) = foundation();
    let database = "/repo/.xavi/cycles/renderer-cycle/canonical.sqlite3";
    let contract = NextOperationService::new(counting_store(records[..2].to_vec()).0)
        .inspect(CYCLE_ID)
        .expect("accepted Stage 1 should expose one plan intent");
    let context =
        RenderContext { executable: "/opt/ody/ody-bootstrap", database, repository_root: None };
    let intent = operation_intent(&contract, context).expect("plan intent must exist");
    let value: Value = serde_json::from_str(&render(&contract, context))
        .expect("the same plan intent must render as JSON");

    assert_eq!(intent.operation(), NextOperation::AppendOrchestraPlan);
    assert_eq!(intent.snapshot_head_order(), contract.snapshot_head_order());
    assert_eq!(intent.snapshot_head_hash(), contract.snapshot_head_hash().to_string());
    assert_eq!(value["argv"], serde_json::json!(intent.argv_slots()));
    assert_eq!(intent.stdin_binding().expect("plan stdin binding").input(), Some("plan_text"));

    let mut materialized = intent
        .argv_slots()
        .iter()
        .map(|slot| slot.clone().unwrap_or_else(|| "bound-value".to_owned()))
        .collect::<Vec<_>>();
    assert!(intent.materialized_argv_mismatches(&materialized).is_empty());
    materialized[7] = "stale-order".to_owned();
    materialized[9] = "private-hash-value".to_owned();
    assert_eq!(intent.materialized_argv_mismatches(&materialized), ["slot[7]", "slot[9]"]);
    let launch = NextOperationService::new(counting_store(launch_fixture().records).0).inspect(CYCLE_ID).unwrap();
    assert_auxiliary_commands(&launch);
}

pub(crate) fn assert_auxiliary_commands(contract: &NextOperationContract) {
    let context = RenderContext { executable: "/opt/ody/ody-bootstrap", database: "/bootstrap/canonical.sqlite3",
        repository_root: Some("/bootstrap") };
    let text = render(contract, context);
    let value: Value = serde_json::from_str(&text).unwrap();
    let compact = super::render_actionable(contract, context).unwrap();
    eprintln!("ODY_ACTIONABLE_BYTES full={} actionable={}", text.len(), compact.len());
    let actionable: Value = serde_json::from_str(&compact).unwrap();
    for key in ["schema", "snapshot", "stage", "attempt", "disposition", "operation", "required_inputs",
        "alternatives", "execution_requirement", "completion", "boundary", "effect",
        "unavailable_reason", "return_validation_error", "launch",
        "prepared_instruction", "delegated_review_argv", "followup_launch", "refresh_argv_bindings",
        "project_shell_command_usage"] {
        assert_eq!(actionable[key], value[key], "actionable view changed {key}");
    }
    if value["inline_input"].is_object() {
        assert_eq!(actionable["argv"], value["inline_input"]["argv"]);
        assert_eq!(actionable["argv_bindings"], value["inline_input"]["argv_bindings"]);
        assert_eq!(actionable["stdin"]["origin"], "InlineArgument");
        assert!(actionable["stdin_delivery_instructions"]["inline"].as_str().unwrap().contains("Ody calculates and verifies"));
    } else {
        for key in ["argv", "argv_bindings", "stdin"] { assert_eq!(actionable[key], value[key]); }
    }
    let mut environment = value["execution_environment"].clone();
    if value["inline_input"].is_object() && contract.operation() == Some(NextOperation::FinalClose) {
        environment["prepare_before_tool_start"] = serde_json::json!(["exact_summary_text"]);
    }
    assert_eq!(actionable["execution_environment"], environment);
    assert_eq!(actionable["details_argv"].as_array().unwrap().last().unwrap(), "full");
    assert_eq!(actionable["refresh_argv"].as_array().unwrap().last().unwrap(), "actionable");
    assert_eq!(actionable["details_argv_bindings"], value["refresh_argv_bindings"]);
    let available: Vec<_> = ["followup_review", "omission_report", "runtime_recovery"].iter()
        .filter_map(|key| (!value[key].is_null()).then(|| value[key]["operation"].clone())).collect();
    let listed: Vec<_> = actionable["additional_operations"].as_array().unwrap().iter()
        .map(|operation| operation["operation"].clone()).collect();
    assert_eq!(listed, available, "auxiliary operations must remain discoverable");
    if contract.runtime_recovery_operation().is_some() && contract.operation() != Some(NextOperation::RuntimeRecovery) {
        assert!(compact.len() < text.len(), "normal execution must omit unused recovery payloads");
    }
    assert_eq!(text.matches("\"snapshot\":").count(), 1);
    for operation in [&value, &value["followup_review"], &value["omission_report"], &value["runtime_recovery"]] {
        let stdin = &operation["stdin"];
        if stdin.is_null() { continue; }
        let kind = if stdin["origin"] == "Empty" { "empty" } else { "payload" };
        assert_eq!(stdin["delivery_instructions"], format!("Use stdin_delivery_instructions.{kind} in this next_operation."));
        let instructions = value["stdin_delivery_instructions"][kind].as_str().unwrap();
        assert!(instructions.contains("EOF"), "complete delivery instructions must remain available");
        if kind == "payload" {
            assert!(instructions.contains("yield_time_ms=1"));
            assert!(instructions.contains("wait for that same native session to complete"));
        }
        assert_eq!(text.matches(&crate::json_string(instructions)).count(), 1);
    }
    for (name, auxiliary) in [("followup_review", contract.followup_review_operation()),
        ("omission_report", contract.omission_report_operation()), ("runtime_recovery", contract.runtime_recovery_operation())] {
        let Some(auxiliary) = auxiliary else { assert!(value[name].is_null()); continue };
        let rendered = &value[name];
        let intent = operation_intent(&auxiliary, context).unwrap();
        assert_eq!(rendered["argv"], serde_json::json!(intent.argv_slots()));
        assert_eq!(rendered["operation"], format!("{:?}", auxiliary.operation().unwrap()));
        assert_eq!(rendered["disposition"], format!("{:?}", auxiliary.disposition()));
        assert_eq!(rendered["execution_requirement"], format!("{:?}", auxiliary.execution_requirement()));
        assert_eq!(rendered["executable"], context.executable);
        assert!(rendered["completion"].is_null());
        assert!(rendered["execution_environment"].is_null());
        let binding = intent.stdin_binding().unwrap();
        let expected: Value = serde_json::from_str(&super::stdin_metadata(Some(binding))).unwrap();
        assert_eq!(rendered["stdin"], expected);
        assert!(!rendered["required_inputs"].as_array().unwrap().is_empty());
        for forbidden in ["snapshot", "state", "refresh_argv", "followup_review", "omission_report", "runtime_recovery"] {
            assert!(rendered.get(forbidden).is_none(), "{name} repeated {forbidden}");
        }
    }
}

#[test]
fn execution_requirement_separates_mutating_operations_from_refresh_and_none() {
    let state = final_report_state();
    for operation in [
        NextOperation::AppendOrchestraPlan,
        NextOperation::SubmitJudgment,
        NextOperation::SubmitPlanDecision,
        NextOperation::ReserveDelegatedDispatch,
        NextOperation::LaunchReservedDelegation,
        NextOperation::RecordReportClose,
        NextOperation::JudgeStage9Close,
        NextOperation::RecordReportPresentation,
        NextOperation::FinalClose,
    ] {
        let contract = final_report_contract(
            state,
            NextOperationDisposition::Ready,
            Some(operation),
            Vec::new(),
            ExpectedEffect::StateUnchanged,
        );
        assert_eq!(
            contract.execution_requirement(),
            NextOperationExecutionRequirement::SameAdmittedFormalRootTurnWithoutUserBoundary,
            "{operation:?} must require its admitted formal root turn"
        );
    }

    for operation in [None, Some(NextOperation::RefreshStatus)] {
        let contract = final_report_contract(
            state,
            NextOperationDisposition::Ready,
            operation,
            Vec::new(),
            ExpectedEffect::NoMutation,
        );
        assert_eq!(
            contract.execution_requirement(),
            NextOperationExecutionRequirement::Standard,
            "{operation:?} must retain the standard execution requirement"
        );
    }
}

#[test]
fn final_close_execution_environment_is_specific() {
    let final_close = rendered_final_close_for_test("/bootstrap/canonical.sqlite3", "/bootstrap");
    let environment = &final_close["execution_environment"];
    assert_eq!(final_close["operation"], "FinalClose");
    assert!(final_close.as_object().unwrap().contains_key("return_validation_error"));
    assert!(final_close["return_validation_error"].is_null());
    assert_eq!(final_close["completion"], serde_json::json!({
        "on_success_return_mode":"ToolJsonFieldValueOnlyByteExact", "json_field":"frozen_user_response",
        "further_tool_calls_allowed":false, "commentary_allowed":false,
    }));
    assert_eq!(environment["consumer"], "model");
    assert_eq!(environment["report_server"], serde_json::json!({
        "when": "report_exists", "address": "127.0.0.1", "lifecycle": "persistent", "action": "start_or_connect"
    }));
    assert_eq!(environment["listener_restricted_environment"], serde_json::json!({
        "when": "report_exists_and_loopback_access_is_restricted",
        "request_on": "first_final_close_tool_call", "sandbox_permissions": "require_escalated",
        "request_user_tool_execution_permission": true, "automatically_grants_permission": false,
        "replaces_user_approval": false
    }));
    assert_eq!(environment["prepare_before_tool_start"], serde_json::json!([
        "summary_bytes", "summary_sha256", "summary_byte_length", "pty_chunks"
    ]));
    let retry = environment["retry"].as_str().unwrap();
    assert!(retry.contains("PreEffectRejected"));
    assert!(retry.contains("new tool call with approved permissions"));
    assert!(retry.contains("Never retry a completed FinalClose"));
    assert_eq!(environment["preserve"]["admitted_formal_root_session_and_turn"], true);
    assert!(environment["preserve"].get("one_use_admission_validity_seconds").is_none());
    assert_eq!(environment["approval_boundary"]["tool_execution_permission_is_distinct_from_canonical_stage3_plan_approval"], true);
    assert_eq!(environment["approval_boundary"]["new_chat_marker_required"], false);
    assert_eq!(super::execution_environment_metadata(None), "null");

    let presentation = final_report_contract(final_report_state(), NextOperationDisposition::Ready,
        Some(NextOperation::RecordReportPresentation), presentation_inputs(), ExpectedEffect::StateUnchanged);
    let rendered = render(&presentation, RenderContext {
        executable: "/opt/ody/ody-bootstrap", database: "/bootstrap/canonical.sqlite3",
        repository_root: Some("/bootstrap"),
    });
    let presentation: Value = serde_json::from_str(&rendered).expect("presentation rendering must be JSON");
    assert_eq!(presentation["operation"], "RecordReportPresentation");
    assert_eq!(presentation["execution_environment"], Value::Null);
}

#[test]
fn case4_non_payload_mutations_bind_exact_empty_stdin_with_zero_maximum() {
    let state = final_report_state();
    let empty_sha256 = Sha256Digest::of_payload(&[]).to_string();
    for operation in [
        NextOperation::SubmitPlanDecision,
        NextOperation::RecordReportClose,
        NextOperation::JudgeStage9Close,
        NextOperation::RecordReportPresentation,
    ] {
        let contract = final_report_contract(
            state,
            NextOperationDisposition::Ready,
            Some(operation),
            Vec::new(),
            ExpectedEffect::StateUnchanged,
        );
        let mut command = Command::default();
        let binding = append_stdin_binding(&mut command, &contract, operation)
            .expect("every non-payload mutation must bind exact empty stdin");

        assert_eq!(binding.input(), None, "{operation:?}");
        assert_eq!(binding.expected_sha256(), Some(empty_sha256.as_str()), "{operation:?}");
        assert_eq!(binding.exact_byte_length(), Some(0), "{operation:?}");
        assert_eq!(binding.maximum_byte_length(), 0, "{operation:?}");
        assert!(binding.require_eof(), "{operation:?}");
    }
}

#[test]
fn completion_metadata_is_final_close_specific() {
    assert_eq!(
        completion_metadata(Some(NextOperation::FinalClose)),
        "{\"on_success_return_mode\":\"ToolJsonFieldValueOnlyByteExact\",\
         \"json_field\":\"frozen_user_response\",\
         \"further_tool_calls_allowed\":false,\"commentary_allowed\":false}",
    );
    for operation in [
        None,
        Some(NextOperation::AppendOrchestraPlan),
        Some(NextOperation::SubmitJudgment),
        Some(NextOperation::SubmitPlanDecision),
        Some(NextOperation::ReserveDelegatedDispatch),
        Some(NextOperation::LaunchReservedDelegation),
        Some(NextOperation::RecordReportClose),
        Some(NextOperation::JudgeStage9Close),
        Some(NextOperation::RecordReportPresentation),
        Some(NextOperation::RefreshStatus),
    ] {
        assert_eq!(completion_metadata(operation), "null", "{operation:?}");
    }
}

#[test]
fn legacy_report_presentation_renders_exact_replay_without_active_server_inputs() {
    let final_report_state = final_report_state();
    let presentation_contract = final_report_contract(
        final_report_state,
        NextOperationDisposition::Ready,
        Some(NextOperation::RecordReportPresentation),
        presentation_inputs(),
        ExpectedEffect::StateUnchanged,
    );
    assert_eq!(
        presentation_contract.execution_requirement(),
        NextOperationExecutionRequirement::SameAdmittedFormalRootTurnWithoutUserBoundary
    );

    let executable = "/opt/ody/ody-bootstrap";
    let database = "/bootstrap/.xavi/cycles/renderer-cycle/canonical.sqlite3";
    let repository_root = "/bootstrap";
    let rendered = render(
        &presentation_contract,
        RenderContext { executable, database, repository_root: Some(repository_root) },
    );
    let value: Value =
        serde_json::from_str(&rendered).expect("presentation rendering must be JSON");
    let presentation_head_hash =
        value["snapshot"]["head_hash"].as_str().expect("head hash must render");
    let empty_sha256 = Sha256Digest::of_payload(&[]).to_string();
    assert_eq!(value["schema"], "xavi.next_operation.v1");
    assert_eq!(value["stage"], "FinalReport");
    assert_eq!(value["operation"], "RecordReportPresentation");
    assert_eq!(value["execution_requirement"], "SameAdmittedFormalRootTurnWithoutUserBoundary");
    assert_eq!(value["completion"], Value::Null);
    assert_eq!(value["executable"], executable);
    assert_eq!(
        value["argv"],
        serde_json::json!([
            "cycle",
            "report-presentation",
            "--db",
            database,
            "--cycle-id",
            CYCLE_ID,
            "--snapshot-head-order",
            "1",
            "--snapshot-head-hash",
            presentation_head_hash,
            "--record-id",
            null,
            "--repo-root",
            repository_root,
            "--stdin-sha256",
            empty_sha256,
            "--stdin-byte-length",
            "0",
            "--stdin-maximum-byte-length",
            "0",
            "--stdin-require-eof",
            "true"
        ])
    );
    assert_eq!(
        value["argv_bindings"],
        serde_json::json!([
            {"index": 11, "input": "record_id", "origin": "CallerGenerated", "choices": [],
             "resolved": false, "value": null, "omission_span": null},
            {"index": 13, "input": "repository_root", "origin": "Known", "choices": [],
             "resolved": true, "value": repository_root, "omission_span": null}
        ])
    );
    assert_eq!(
        value["refresh_argv"],
        serde_json::json!([
            "cycle",
            "status",
            "--db",
            database,
            "--cycle-id",
            CYCLE_ID,
            "--repo-root",
            repository_root,
            "--format",
            "actionable"
        ])
    );
    assert_eq!(
        value["refresh_argv_bindings"],
        serde_json::json!([
            {"index": 7, "input": "repository_root", "origin": "Known", "choices": [],
             "resolved": true, "value": repository_root, "omission_span": null}
        ])
    );
    assert_eq!(value["launch"], Value::Null);

    for operation in [NextOperation::RecordReportClose, NextOperation::JudgeStage9Close] {
        let contract = final_report_contract(
            final_report_state,
            NextOperationDisposition::Ready,
            Some(operation),
            Vec::new(),
            ExpectedEffect::StateUnchanged,
        );
        assert_eq!(
            contract.execution_requirement(),
            NextOperationExecutionRequirement::SameAdmittedFormalRootTurnWithoutUserBoundary,
            "{operation:?} must require its admitted formal root turn"
        );
    }

    // This models only the immediate FinalCloseReady projection, not the resolver transition.
    let final_close_contract = final_report_contract(
        final_report_state,
        NextOperationDisposition::Ready,
        Some(NextOperation::FinalClose),
        final_close_inputs(),
        ExpectedEffect::FinalClose,
    );
    assert_eq!(
        final_close_contract.execution_requirement(),
        NextOperationExecutionRequirement::SameAdmittedFormalRootTurnWithoutUserBoundary
    );
    let rendered = render(
        &final_close_contract,
        RenderContext { executable, database, repository_root: Some(repository_root) },
    );
    let value: Value = serde_json::from_str(&rendered).expect("FinalClose rendering must be JSON");
    let final_close_head_hash =
        value["snapshot"]["head_hash"].as_str().expect("head hash must render");
    assert_eq!(
        value["completion"],
        serde_json::json!({
            "on_success_return_mode": "ToolJsonFieldValueOnlyByteExact",
            "json_field": "frozen_user_response",
            "further_tool_calls_allowed": false,
            "commentary_allowed": false
        })
    );
    assert_eq!(
        value["argv"],
        serde_json::json!([
            "cycle",
            "final-close",
            "--db",
            database,
            "--cycle-id",
            CYCLE_ID,
            "--snapshot-head-order",
            "1",
            "--snapshot-head-hash",
            final_close_head_hash,
            "--record-id",
            null,
            "--rationale",
            null,
            "--residual-risk",
            null,
            "--repo-root",
            repository_root,
            "--stdin-sha256",
            null,
            "--stdin-byte-length",
            null,
            "--stdin-maximum-byte-length",
            "4194304",
            "--stdin-require-eof",
            "true"
        ])
    );
    assert_eq!(
        value["argv_bindings"],
        serde_json::json!([
            {"index": 11, "input": "record_id", "origin": "CallerGenerated", "choices": [],
             "resolved": false, "value": null, "omission_span": null},
            {"index": 13, "input": "rationale", "origin": "CallerGenerated", "choices": [],
             "resolved": false, "value": null, "omission_span": null},
            {"index": 15, "input": "residual_risk", "origin": "Optional", "choices": [],
             "resolved": false, "value": null,
             "omission_span": {"start": 14, "end_exclusive": 16}},
            {"index": 17, "input": "repository_root", "origin": "Known", "choices": [],
             "resolved": true, "value": repository_root, "omission_span": null},
            {"index": 19, "input": "stdin_sha256", "origin": "CallerGenerated", "choices": [],
             "resolved": false, "value": null, "omission_span": null},
            {"index": 21, "input": "stdin_byte_length", "origin": "CallerGenerated", "choices": [],
             "resolved": false, "value": null, "omission_span": null}
        ])
    );
    assert_eq!(value["stdin"]["input"], "summary_body");
    assert_eq!(value["stdin"]["maximum_byte_length"], 4 * 1024 * 1024);
    assert_eq!(value["stdin"]["require_eof"], true);
    assert!(!rendered.contains("--outcome"));
    assert!(!rendered.contains("--missing-evidence"));

    let terminal_state = final_report_state
        .apply_judgment(
            JudgmentKind::FinalCloseReady,
            "complete renderer contract fixture",
            NextDecision::FinalClose,
        )
        .expect("renderer terminal state transition must validate")
        .next_state();
    let no_operation_contract = final_report_contract(
        terminal_state,
        NextOperationDisposition::Terminal,
        None,
        Vec::new(),
        ExpectedEffect::NoMutation,
    );
    assert_eq!(
        no_operation_contract.execution_requirement(),
        NextOperationExecutionRequirement::Standard
    );
    let rendered = render(
        &no_operation_contract,
        RenderContext { executable, database, repository_root: Some(repository_root) },
    );
    let value: Value = serde_json::from_str(&rendered).expect("terminal rendering must be JSON");
    assert_eq!(value["execution_requirement"], "Standard");
    assert_eq!(value["completion"], Value::Null);
}

fn presentation_inputs() -> Vec<RequiredInput> {
    vec![
        RequiredInput::new(
            "record_id",
            RequiredInputOrigin::CallerGenerated,
            true,
            "utf8",
            true,
            Vec::new(),
            vec![
                "비어 있을 수 없습니다".to_owned(),
                "싸이클 내에서 고유하거나 정확한 재생 기록을 선택해야 합니다".to_owned(),
            ],
        ),
        RequiredInput::new(
            "repository_root",
            RequiredInputOrigin::Known,
            true,
            "absolute_path",
            true,
            Vec::new(),
            vec!["정확히 검증된 Bootstrap Git 루트로 해석되어야 합니다".to_owned()],
        ),
    ]
}

fn reserve_dispatch_inputs(stage9: bool) -> Vec<RequiredInput> {
    let mut inputs = vec![
        RequiredInput::new(
            "record_id",
            RequiredInputOrigin::CallerGenerated,
            true,
            "utf8",
            true,
            Vec::new(),
            Vec::new(),
        ),
        RequiredInput::new(
            "dispatch_id",
            RequiredInputOrigin::CallerGenerated,
            true,
            "utf8",
            true,
            Vec::new(),
            Vec::new(),
        ),
        RequiredInput::new(
            "logical_agent_id",
            RequiredInputOrigin::CallerGenerated,
            true,
            "lowercase_agent_name",
            true,
            Vec::new(),
            Vec::new(),
        ),
    ];
    inputs.push(RequiredInput::new("purpose", RequiredInputOrigin::CallerGenerated, true, "utf8", true, Vec::new(), Vec::new()));
    if !stage9 {
        inputs.push(RequiredInput::new("repository_root", RequiredInputOrigin::Known, true, "absolute_path", true, Vec::new(), Vec::new()));
    }
    inputs.push(RequiredInput::new(
        if stage9 { "repository_root" } else { "stage_work_input" },
        if stage9 { RequiredInputOrigin::Known } else { RequiredInputOrigin::StdinPayload },
        true,
        if stage9 { "absolute_path" } else { "bytes" },
        true,
        Vec::new(),
        Vec::new(),
    ));
    inputs
}

fn final_close_inputs() -> Vec<RequiredInput> {
    vec![
        RequiredInput::new(
            "record_id",
            RequiredInputOrigin::CallerGenerated,
            true,
            "utf8",
            true,
            Vec::new(),
            vec![
                "비어 있을 수 없습니다".to_owned(),
                "싸이클 내에서 고유하거나 정확한 재생 기록을 선택해야 합니다".to_owned(),
            ],
        ),
        RequiredInput::new(
            "rationale",
            RequiredInputOrigin::CallerGenerated,
            true,
            "utf8",
            true,
            Vec::new(),
            vec!["비어 있을 수 없습니다".to_owned()],
        ),
        RequiredInput::new(
            "residual_risk",
            RequiredInputOrigin::Optional,
            false,
            "utf8",
            true,
            Vec::new(),
            vec!["남은 위험이 없으면 생략하세요".to_owned()],
        ),
        RequiredInput::new(
            "repository_root",
            RequiredInputOrigin::Known,
            true,
            "absolute_path",
            true,
            Vec::new(),
            vec!["정확히 검증된 Bootstrap Git 루트로 해석되어야 합니다".to_owned()],
        ),
        RequiredInput::new(
            "summary_body",
            RequiredInputOrigin::StdinPayload,
            true,
            "bytes",
            true,
            Vec::new(),
            vec!["정확하고 비어 있지 않은 UTF-8 요약 본문".to_owned()],
        ),
    ]
}

pub(crate) fn final_report_state() -> CycleState {
    let (_, state) = foundation();
    [
        (JudgmentKind::AcceptedForCodegen, NextDecision::Enter(CanonicalStage::Implementation)),
        (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review)),
        (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction)),
        (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification)),
        (JudgmentKind::AcceptedForReport, NextDecision::Enter(CanonicalStage::ReportClose)),
        (JudgmentKind::AcceptedForCloseOperations, NextDecision::ContinueReportClose),
        (JudgmentKind::Stage9Complete, NextDecision::Enter(CanonicalStage::FinalReport)),
    ]
    .into_iter()
    .fold(state, |state, (judgment, decision)| {
        state
            .apply_judgment(judgment, "advance renderer contract fixture", decision)
            .expect("renderer contract state transition must validate")
            .next_state()
    })
}

fn final_report_contract(
    state: CycleState,
    disposition: NextOperationDisposition,
    operation: Option<NextOperation>,
    inputs: Vec<RequiredInput>,
    effect: ExpectedEffect,
) -> NextOperationContract {
    let (current_stage, current_attempt) = state
        .attempt()
        .map(|attempt| (Some(attempt.stage()), Some(attempt.sequence())))
        .unwrap_or((None, None));
    NextOperationContract::new(
        CYCLE_ID,
        1,
        Sha256Digest::of_payload(b"renderer-final-report-head"),
        state.view(),
        current_stage,
        current_attempt,
        disposition,
        operation,
        inputs,
        Vec::new(),
        None,
        effect,
        None,
        None,
    )
}

#[test]
fn unreviewed_dispatch_renders_review_and_bound_prompt_without_raw_prompt() {
    let fixture = launch_fixture();
    let record_count = fixture.records.len();
    assert_eq!(record_count, 7);
    let (store, reads) = counting_store(fixture.records.clone());
    let contract = NextOperationService::new(store)
        .inspect(CYCLE_ID)
        .expect("unreviewed instruction should require an explicit review");
    assert_eq!(reads.load(Ordering::SeqCst), 1);

    let rendered = render(
        &contract,
        RenderContext {
            executable: "/opt/ody/ody-bootstrap",
            database: "/repo/.xavi/cycles/renderer-cycle/canonical.sqlite3",
            repository_root: Some("/repo"),
        },
    );
    let value: Value = serde_json::from_str(&rendered).expect("renderer output must be JSON");
    let prompt_byte_length = fixture.exact_prompt.len().to_string();
    let expected_argv = vec![
        "cycle",
        "prompt",
        "--db",
        "/repo/.xavi/cycles/renderer-cycle/canonical.sqlite3",
        "--cycle-id",
        CYCLE_ID,
        "--snapshot-head-order",
        "7",
        "--snapshot-head-hash",
        &fixture.snapshot_head_hash,
        "--dispatch-id",
        &fixture.dispatch_id,
        "--injection-record-id",
        &fixture.injection_record_id,
        "--prompt-sha256",
        &fixture.prompt_sha256,
        "--prompt-byte-length",
        &prompt_byte_length,
        "--repo-root",
        "/repo",
        "--format",
        "fields",
    ];
    assert_eq!(value["schema"], "xavi.next_operation.v1");
    assert_eq!(value["snapshot"]["cycle_id"], CYCLE_ID);
    assert_eq!(value["snapshot"]["head_order"], record_count);
    assert_eq!(value["execution_requirement"], "SameAdmittedFormalRootTurnWithoutUserBoundary");
    assert_eq!(value["operation"], "ReviewDelegatedDispatch");
    assert_eq!(value["disposition"], "DecisionRequired");
    assert_eq!(value["launch"], Value::Null);
    assert_eq!(value["argv"], serde_json::json!([
        "cycle", "dispatch-review", "--db",
        "/repo/.xavi/cycles/renderer-cycle/canonical.sqlite3",
        "--cycle-id", CYCLE_ID, "--snapshot-head-order", "7",
        "--snapshot-head-hash", fixture.snapshot_head_hash,
        "--record-id", null, "--injection-record-id", fixture.injection_record_id,
        "--stdin-sha256", null, "--stdin-byte-length", null,
        "--stdin-maximum-byte-length", "4194304", "--stdin-require-eof", "true"
    ]));
    assert_eq!(value["stdin"]["input"], "review_json");
    assert_eq!(value["prepared_instruction"]["read_argv"], serde_json::json!(expected_argv));
    assert_eq!(
        value["refresh_argv"],
        serde_json::json!([
            "cycle",
            "status",
            "--db",
            "/repo/.xavi/cycles/renderer-cycle/canonical.sqlite3",
            "--cycle-id",
            CYCLE_ID,
            "--repo-root",
            "/repo",
            "--format",
            "actionable"
        ])
    );
    assert_eq!(value["refresh_argv_bindings"][0]["index"], 7);
    assert_eq!(value["refresh_argv_bindings"][0]["input"], "repository_root");
    assert_eq!(value["refresh_argv_bindings"][0]["origin"], "Known");
    assert_eq!(value["refresh_argv_bindings"][0]["choices"], serde_json::json!([]));
    assert_eq!(value["refresh_argv_bindings"][0]["resolved"], true);
    assert_eq!(value["refresh_argv_bindings"][0]["value"], "/repo");
    assert_eq!(value["refresh_argv_bindings"][0]["omission_span"], Value::Null);
    assert_eq!(value["prepared_instruction"]["material"]["dispatch_id"], fixture.dispatch_id);
    assert_eq!(value["prepared_instruction"]["material"]["injection_record_id"], fixture.injection_record_id);
    assert_eq!(value["prepared_instruction"]["material"]["injection_hash"], fixture.injection_hash);
    assert_eq!(value["prepared_instruction"]["material"]["logical_agent_id"], fixture.logical_agent_id);
    assert_eq!(value["prepared_instruction"]["material"]["expected_logical_parent_id"], fixture.expected_logical_parent_id);
    assert_eq!(value["prepared_instruction"]["material"]["expected_runtime_session_id"], fixture.expected_runtime_session_id);
    assert_eq!(value["prepared_instruction"]["material"]["expected_runtime_turn_id"], fixture.expected_runtime_turn_id);
    assert_eq!(value["prepared_instruction"]["material"]["target_role"], fixture.target_role);
    assert_eq!(value["prepared_instruction"]["material"]["purpose"], "perform exact Stage 4 responsibility");
    assert_eq!(value["prepared_instruction"]["material"]["prompt_sha256"], fixture.prompt_sha256);
    assert_eq!(value["prepared_instruction"]["material"]["prompt_byte_length"], fixture.exact_prompt.len());
    assert_eq!(value["prepared_instruction"]["material"]["prompt_file"]["path"], format!("/repo/.xavi/codex-hooks/delegated-inputs/{}.txt", fixture.prompt_sha256));
    assert_eq!(value["prepared_instruction"]["material"]["prompt_file"]["sha256"], fixture.prompt_sha256);
    assert_eq!(value["prepared_instruction"]["material"]["expected_boundary"], fixture.expected_boundary);
    assert!(value["prepared_instruction"]["material"].get("exact_prompt").is_none());
    assert!(value["prepared_instruction"]["material"].get("prompt").is_none());
    assert!(!rendered.contains(RAW_PROMPT_SECRET));
    assert!(value.get("shell").is_none());
    assert!(value.get("command").is_none());
}

#[test]
fn unresolved_parser_inputs_are_null_slots_with_typed_bindings() {
    let fixture = launch_fixture();
    let database = "/repo/.xavi/cycles/renderer-cycle/canonical.sqlite3";
    let contract = NextOperationService::new(counting_store(fixture.records[..1].to_vec()).0)
        .inspect(CYCLE_ID)
        .expect("Stage 1 snapshot should require a judgment");
    let rendered = render(
        &contract,
        RenderContext { executable: "/opt/ody/ody-bootstrap", database, repository_root: None },
    );
    let value: Value = serde_json::from_str(&rendered).expect("judgment rendering must be JSON");
    let head_hash = value["snapshot"]["head_hash"].as_str().expect("head hash must render");
    assert_eq!(
        value["argv"],
        serde_json::json!([
            "cycle",
            "judge",
            "--db",
            database,
            "--cycle-id",
            CYCLE_ID,
            "--snapshot-head-order",
            "1",
            "--snapshot-head-hash",
            head_hash,
            "--record-id",
            null,
            "--kind",
            null,
            "--rationale",
            null,
            "--stdin-sha256",
            null,
            "--stdin-byte-length",
            null,
            "--stdin-maximum-byte-length",
            "4194304",
            "--stdin-require-eof",
            "true"
        ])
    );
    assert_eq!(value["argv_bindings"][0]["index"], 11);
    assert_eq!(value["argv_bindings"][0]["input"], "record_id");
    assert_eq!(value["argv_bindings"][0]["omission_span"], Value::Null);
    assert_eq!(value["argv_bindings"][1]["index"], 13);
    assert_eq!(value["argv_bindings"][1]["input"], "judgment_kind");
    assert_eq!(value["argv_bindings"][1]["origin"], "SemanticChoice");
    assert!(value["argv_bindings"][1]["choices"].as_array().is_some_and(|v| !v.is_empty()));
    assert_eq!(value["argv_bindings"][2]["index"], 15);
    assert_eq!(value["argv_bindings"][3]["index"], 17);
    assert_eq!(value["argv_bindings"][4]["index"], 19);
    assert_eq!(value["stdin"]["input"], "exact_source_bytes");
    assert_eq!(value["stdin"]["resolved"], false);
    assert_eq!(value["stdin"]["value"], Value::Null);
    assert_eq!(value["refresh_argv"][0], "cycle");
    assert_eq!(value["refresh_argv"][7], Value::Null);
    assert_eq!(value["refresh_argv_bindings"][0]["index"], 7);
    assert_eq!(value["refresh_argv_bindings"][0]["input"], "repository_root");
    assert_eq!(value["refresh_argv_bindings"][0]["origin"], "Known");
    assert_eq!(value["refresh_argv_bindings"][0]["choices"], serde_json::json!([]));
    assert_eq!(value["refresh_argv_bindings"][0]["resolved"], false);
    assert_eq!(value["refresh_argv_bindings"][0]["value"], Value::Null);
    assert_eq!(
        value["refresh_argv_bindings"][0]["omission_span"],
        serde_json::json!({"start": 6, "end_exclusive": 8})
    );
    let span = &value["refresh_argv_bindings"][0]["omission_span"];
    let start = span["start"].as_u64().expect("span start must be u64") as usize;
    let end = span["end_exclusive"].as_u64().expect("span end must be u64") as usize;
    let mut materialized = value["refresh_argv"].as_array().expect("argv must be an array").clone();
    materialized.drain(start..end);
    assert_eq!(
        Value::Array(materialized),
        serde_json::json!(["cycle", "status", "--db", database, "--cycle-id", CYCLE_ID, "--format", "actionable"])
    );
    assert!(!rendered.contains("<Known:"));
    assert!(!rendered.contains("<StdinPayload:"));
}

#[test]
fn plan_decision_command_remains_an_unresolved_semantic_choice() {
    let fixture = launch_fixture();
    let database = "/repo/.xavi/cycles/renderer-cycle/canonical.sqlite3";
    let contract = NextOperationService::new(counting_store(fixture.records[..4].to_vec()).0)
        .inspect(CYCLE_ID)
        .expect("waiting Stage 3 snapshot should require the user's plan decision");
    let rendered = render(
        &contract,
        RenderContext {
            executable: "/opt/ody/ody-bootstrap",
            database,
            repository_root: Some("/repo"),
        },
    );
    let value: Value = serde_json::from_str(&rendered).expect("decision rendering must be JSON");
    let head_hash = value["snapshot"]["head_hash"].as_str().expect("head hash must render");
    let empty_sha256 = Sha256Digest::of_payload(&[]).to_string();
    assert_eq!(
        value["argv"],
        serde_json::json!([
            "cycle",
            null,
            "--db",
            database,
            "--cycle-id",
            CYCLE_ID,
            "--snapshot-head-order",
            "4",
            "--snapshot-head-hash",
            head_hash,
            "--record-id",
            null,
            "--revision",
            null,
            "--approved-scope",
            null,
            "--stdin-sha256",
            empty_sha256,
            "--stdin-byte-length",
            "0",
            "--stdin-maximum-byte-length",
            "0",
            "--stdin-require-eof",
            "true"
        ])
    );
    assert_eq!(value["argv_bindings"][0]["index"], 1);
    assert_eq!(value["argv_bindings"][0]["input"], "decision");
    assert_eq!(value["argv_bindings"][0]["choices"], serde_json::json!(["approve", "correct"]));
    assert_eq!(value["argv_bindings"][0]["resolved"], false);
    assert_eq!(value["argv_bindings"][0]["value"], Value::Null);
    assert_eq!(value["stdin"]["origin"], "Empty");
    assert_eq!(value["stdin"]["exact_byte_length"]["value"], 0);
}

#[test]
fn choice_adapter_matches_the_official_parser_vocabulary() {
    for (semantic, official) in [
        ("RequestAccepted", "request-accepted"),
        ("PlanReadyForApproval", "plan-ready"),
        ("ClarificationRequired", "clarification-required"),
        ("Approved", "approved"),
        ("AcceptedForCodegen", "accepted-for-codegen"),
        ("AcceptedForReview", "accepted-for-review"),
        ("AcceptedFixList", "accepted-fix-list"),
        ("AcceptedForTest", "accepted-for-test"),
        ("AcceptedForReport", "accepted-for-report"),
        ("VerificationCorrectionRequired", "verification-correction-required"),
        ("AcceptedForCloseOperations", "accepted-for-close-operations"),
        ("PlanRevisionRequired", "plan-revision-required"),
        ("CorrectionRequiresStage2", "correction-requires-stage2"),
        ("RetryPlanning", "retry-planning"),
        ("RetryCodegen", "retry-codegen"),
        ("RetryReview", "retry-review"),
        ("RetryCorrection", "retry-correction"),
        ("RetryTest", "retry-test"),
        ("RetryReport", "retry-report"),
        ("Rejected", "rejected"),
        ("Failed", "failed"),
        ("Blocked", "blocked"),
        ("Incomplete", "incomplete"),
        ("Approve", "approve"),
        ("Correct", "correct"),
        ("Complete", "complete"),
    ] {
        assert_eq!(cli_token(semantic), official);
    }
}

fn foundation() -> (Vec<StoredCanonicalSource>, CycleState) {
    let mut records = Vec::new();
    let start = CycleState::start();
    let recovery = RecoveryAuthority::new("/repo", SESSION_ID, ROOT_LOGICAL_ID)
        .expect("recovery authority fixture must validate");
    let authority = PersistedCycleAction::control(
        start,
        PersistedControlKind::CycleAuthority,
        recovery.encode(),
    )
    .expect("cycle authority fixture must validate");
    push(
        &mut records,
        envelope(
            "renderer-request",
            CanonicalStage::UserRequest,
            CanonicalRole::User,
            CanonicalSourceKind::UserBoundary,
            user_runtime(),
            Vec::new(),
            b"render next operation".to_vec(),
        ),
        start,
        start,
        Some(authority),
    );
    let accepted = start
        .apply_judgment(
            JudgmentKind::RequestAccepted,
            "request accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .expect("request fixture must advance");
    let stage_two = accepted.next_state();
    push_judgment(&mut records, "renderer-request-accepted", "renderer-request", start, &accepted);
    let plan = DelegatedPlanAuthority::new(PLAN, PLAN_REVISION)
        .expect("plan authority fixture must validate");
    push(
        &mut records,
        envelope(
            PLAN_ID,
            CanonicalStage::OrchestraPlan,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraPlan,
            root_runtime(),
            vec!["renderer-request-accepted".to_owned()],
            plan.encode(),
        ),
        stage_two,
        stage_two,
        None,
    );
    let ready = stage_two
        .apply_judgment(
            JudgmentKind::PlanReadyForApproval,
            "plan ready",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .expect("plan fixture must wait");
    let waiting = ready.next_state();
    push_judgment(&mut records, "renderer-plan-ready", PLAN_ID, stage_two, &ready);
    let approval = DelegatedApprovalAuthority::new(APPROVED_SCOPE)
        .expect("approval authority fixture must validate");
    let resume = PersistedCycleAction::approval_wait_resume(waiting, approval.encode())
        .expect("approval resume fixture must validate");
    let stage_three = waiting
        .resume_wait(WaitReason::UserApproval)
        .expect("approval fixture must resume Stage 3");
    push(
        &mut records,
        envelope(
            APPROVAL_ID,
            CanonicalStage::UserApproval,
            CanonicalRole::User,
            CanonicalSourceKind::UserApproval,
            user_runtime(),
            vec!["renderer-plan-ready".to_owned(), PLAN_ID.to_owned()],
            b"approved renderer scope".to_vec(),
        ),
        waiting,
        stage_three,
        Some(resume),
    );
    let approved = stage_three
        .apply_judgment(
            JudgmentKind::Approved,
            "scope approved",
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        )
        .expect("approval fixture must enter Stage 4");
    push_judgment(&mut records, APPROVED_ID, APPROVAL_ID, stage_three, &approved);
    (records, approved.next_state())
}

fn push_judgment(
    records: &mut Vec<StoredCanonicalSource>,
    id: &str,
    related: &str,
    before: CycleState,
    transition: &ody_domain::canonical_cycle::StateTransition,
) {
    push(
        records,
        envelope(
            id,
            before.attempt().expect("judgment state has an attempt").stage(),
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            root_runtime(),
            vec![related.to_owned()],
            format!("judgment:{id}").into_bytes(),
        ),
        before,
        transition.next_state(),
        Some(PersistedCycleAction::from_transition(transition)),
    );
}

fn push(
    records: &mut Vec<StoredCanonicalSource>,
    source: CanonicalSourceEnvelope,
    before: CycleState,
    after: CycleState,
    action: Option<PersistedCycleAction>,
) {
    let order = NonZeroU64::new(records.len() as u64 + 1).expect("fixture order is nonzero");
    records.push(StoredCanonicalSource::new(
        order,
        source,
        CycleStateFingerprint::of(before),
        CycleStateFingerprint::of(after),
        action,
    ));
}

fn envelope(
    record_id: &str,
    stage: CanonicalStage,
    role: CanonicalRole,
    kind: CanonicalSourceKind,
    runtime: RuntimeProvenance,
    related_source_record_ids: Vec<String>,
    payload: Vec<u8>,
) -> CanonicalSourceEnvelope {
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.to_owned(),
            cycle_id: CYCLE_ID.to_owned(),
            source_ref: format!("fixture:{record_id}"),
            stage,
            role,
            kind,
            captured_at: "renderer-fixture-time".to_owned(),
            runtime,
            related_source_record_ids,
        },
        payload,
    )
    .expect("canonical renderer source fixture must validate")
}

fn user_runtime() -> RuntimeProvenance {
    RuntimeProvenance::new(
        known("runtime_session_id", SESSION_ID),
        known("runtime_turn_id", "renderer-user-turn"),
        known("logical_agent_id", USER_LOGICAL_ID),
        ProvenanceRef::NotApplicable,
        ProvenanceRef::NotApplicable,
    )
}

fn root_runtime() -> RuntimeProvenance {
    RuntimeProvenance::new(
        known("runtime_session_id", SESSION_ID),
        known("runtime_turn_id", ROOT_TURN_ID),
        known("logical_agent_id", ROOT_LOGICAL_ID),
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    )
}

fn known(field: &'static str, value: &str) -> ProvenanceRef {
    ProvenanceRef::known(field, value).expect("known renderer provenance must validate")
}
