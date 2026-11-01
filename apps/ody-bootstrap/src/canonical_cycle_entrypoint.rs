//! Explicit-path CLI composition for advancing and inspecting one canonical cycle.

use std::error::Error;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ody_application::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CommitDisposition, StoredCanonicalSource,
};
use ody_application::services::canonical_evidence_service::{
    CanonicalCycleSnapshot, CanonicalEvidenceService, CanonicalPrefixReadService,
};
use ody_application::services::close_lifecycle_service::{
    CloseLifecycleService, FinalCloseAppend,
};
use ody_application::services::control_boundary_service::{
    ControlBoundaryService, resolve_settled_control_suffix,
};
use ody_application::services::delegated_lifecycle_service::{
    DelegatedLifecycleService, DurableDelegatedLifecycleView, validate_delegated_identities_are_fresh,
};
use ody_application::services::next_operation_service::NextOperationService;
use ody_application::services::selective_verification;
use ody_application::services::stage_report_evidence_decoder::{
    ResolvedStage7CorrectionSourceV1, decode_stage_review_finding_set_v1,
    stage7_work_input_for_new_reservation,
};
use ody_domain::canonical_close::{
    CloseCheck, CloseCheckOutcome, FinalReportEvidence, FinalReportEvidenceInput,
    FinalReportOutcome, FinalReportPresentationRef, ReportArtifactEvidence, ReportCloseEvidence,
    ReportCloseEvidenceInput, Stage9CommittedReceiptV1, Stage9PermanentRejectionV1,
    Stage9PublicationBinding, Stage9PublicationOutcomeEvidenceV1, Stage9PublicationOutcomeV1,
    Stage10ReportAccessObservationV1,
};
use ody_domain::canonical_control::{PlanAuthorityLink, RecoveryAuthority};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, CompleteDelegatedInjectionInput, DelegatedApprovalAuthority,
    DelegatedAttempt, DelegatedPlanAuthority, ReportInjectionContract,
    STORED_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT, STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT,
    STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT, STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT,
    STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V2,
    STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V3,
    STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V4, Stage9ReporterContractVersion,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind, CycleStateFingerprint,
    PersistedCycleAction, ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use ody_domain::canonical_presentation::{PresentationAttemptOutcome, ReportPresentationEvidence};
use ody_domain::project_history::{CanonicalAnchorV1, Stage9ArtifactSetV1};
use ody_domain::project_report::ReportEvidenceReference;

use crate::codex_hook_entrypoint::stored_source_is_formal_turn;
use crate::next_operation_renderer::{RenderContext, render as render_next_operation};
use crate::{CliOptions, is_codex_agent_name, json_string};

type CliResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

mod delegation_recovery;
mod followup;
mod initial_review;
pub(crate) mod omission_report;
mod runtime_recovery;
mod stage_transition;
use delegation_recovery::delegation_recovery;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProtectedMutationOutcome {
    FreshExecution,
    ExactStoredReplay,
}

impl ProtectedMutationOutcome {
    fn from_receipt(receipt: CanonicalCommitReceipt) -> Self {
        match receipt.disposition() {
            CommitDisposition::Appended => Self::FreshExecution,
            CommitDisposition::AlreadyPresent => Self::ExactStoredReplay,
        }
    }
}

/// Runs one read-only canonical-cycle inspection command.
pub(crate) fn run(args: &[String]) -> CliResult<()> {
    let Some(command) = args.first() else {
        return Err("싸이클 명령이 없습니다".into());
    };
    match command.as_str() {
        "transition" if !args.iter().any(|arg| arg == "--input-json") => stage_transition::prepare(&args[1..]),
        "status" => status(&args[1..]),
        "context" => {
            if args.iter().any(|arg| arg == "--delegated-review") {
                omission_report::context(&args[1..])
            } else {
                inspect(&args[1..], print_context)
            }
        }
        "verify" => inspect(&args[1..], print_verification),
        "summary" => inspect(&args[1..], crate::cycle_summary::print),
        "prompt" => prompt(&args[1..]),
        "create"
        | "plan"
        | "judge"
        | "clarify"
        | "approve"
        | "correct"
        | "dispatch"
        | "followup-review"
        | "dispatch-review"
        | "omission-report"
        | "delegation-recovery"
        | "recovery"
        | "transition"
        | "report-close"
        | "stage9-close"
        | "report-presentation"
        | "final-close" => {
            Err(format!("싸이클 변경 명령 {command:?}에는 보호 훅의 실행 승인이 필요합니다")
                .into())
        }
        _ => Err(format!("지원하지 않는 싸이클 명령: {command:?}").into()),
    }
}

/// Reject known invalid submissions before consuming their protected execution authority.
pub(crate) fn validate_protected_input(args: &[String], input: &[u8]) -> CliResult<()> {
    if args.first().is_some_and(|command| command == "transition") {
        stage_transition::preflight(&args[1..], input)?;
    } else if args.first().is_some_and(|command| command == "plan") {
        prepare_plan_append(&args[1..], input.to_vec())?;
    } else if args.first().is_some_and(|command| command == "dispatch-review") {
        // Share the execution decoder without consulting state or starting an effect.
        ody_application::services::delegated_lifecycle_service::initial_review::InitialReviewInput::decode(input)?;
    } else if args.first().is_some_and(|command| command == "recovery") {
        runtime_recovery::preflight(&args[1..], input)?;
    } else if args.first().is_some_and(|command| command == "dispatch") {
        let options = CliOptions::parse(&args[1..])?;
        let records = open_read_only_evidence(options.required_non_blank("db")?)?
            .read_cycle(options.required_non_blank("cycle-id")?)?;
        let (state, order, _) = mutation_state(&records, options.required_non_blank("record-id")?)?;
        if records.get(order).is_none() {
            validate_delegated_identities_are_fresh(
                DelegatedAttempt::from_active(state)?,
                options.required_non_blank("dispatch-id")?,
                options.required_non_blank("logical-agent-id")?,
                &records[..order],
            )?;
            if state.attempt().is_some_and(|a| a.stage() == CanonicalStage::Verification) {
                let text = std::str::from_utf8(input)?;
                let authority = ControlBoundaryService::recovery_authority_from_snapshot(&records[..order])?;
                let project = Path::new(authority.repository_root());
                crate::verification_entrypoint::diagnostics::dispatch_preparation(
                    project, options.required_non_blank("db")?, &records[..order], || {
                        let captured = ody_project_system::verification_inputs::prepare_request(text, project)?;
                        Ok(selective_verification::preflight(&captured, &records[..order])?)
                    })?;
            }
        }
    }
    Ok(())
}

pub(crate) fn run_protected(
    args: &[String],
    exact_input: Vec<u8>,
) -> CliResult<ProtectedMutationOutcome> {
    let command = args.first().ok_or("보호된 싸이클 변경 명령이 없습니다")?;
    let operation_args = &args[1..];
    stage_transition::reconcile_before_operation(operation_args)?;
    match command.as_str() {
        "transition" => stage_transition::submit(operation_args, exact_input),
        "plan" => append_plan_with_input(operation_args, exact_input),
        "judge" => append_judgment_with_input(operation_args, exact_input),
        "clarify" => {
            require_empty_input(exact_input).and_then(|()| resume_clarification(operation_args))
        }
        "dispatch" => reserve_dispatch_with(operation_args, || Ok(exact_input)),
        "followup-review" => followup::review(operation_args, exact_input),
        "dispatch-review" => initial_review::review(operation_args, exact_input),
        "delegation-recovery" => delegation_recovery(operation_args, exact_input),
        "recovery" => runtime_recovery::submit(operation_args, exact_input),
        "final-close" => final_close_with_input(operation_args, exact_input),
        "approve" => {
            require_empty_input(exact_input).and_then(|()| append_approval(operation_args))
        }
        "correct" => {
            require_empty_input(exact_input).and_then(|()| append_correction(operation_args))
        }
        "report-close" => {
            require_empty_input(exact_input).and_then(|()| record_report_close(operation_args))
        }
        "stage9-close" => {
            require_empty_input(exact_input).and_then(|()| judge_stage9_close(operation_args))
        }
        "report-presentation" => require_empty_input(exact_input)
            .and_then(|()| record_report_presentation(operation_args)),
        "create" => Err("싸이클 생성에는 별도의 보호된 실행 승인 경로가 필요합니다".into()),
        _ => Err(format!("지원하지 않는 보호된 싸이클 변경: {command:?}").into()),
    }
}

fn require_empty_input(input: Vec<u8>) -> CliResult<()> {
    if input.is_empty() {
        Ok(())
    } else {
        Err("입력 본문을 받지 않는 보호된 싸이클 변경에 표준 입력 바이트가 전달됐습니다".into())
    }
}

fn status(args: &[String]) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "repo-root", "format", "known-work-input-sha256"])?;
    let actionable = match options.value("format") {
        None | Some("full") => false,
        Some("actionable") => true,
        Some(_) => return Err("싸이클 상태 형식은 actionable 또는 full이어야 합니다".into()),
    };
    let known_work_input = options.value("known-work-input-sha256");
    if let Some(hash) = known_work_input {
        if !actionable || hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("known-work-input-sha256에는 actionable 형식과 64자리 16진수 해시가 필요합니다".into());
        }
    }
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let project_roots = if options.value("repo-root").is_some() {
        let roots = crate::project_context::resolve_project_roots(
            options.required_non_blank("repo-root")?,
        )?;
        require_exact_cycle_database(
            roots.bootstrap_root().as_path(),
            cycle_id,
            Path::new(database),
        )?;
        Some(roots)
    } else {
        None
    };
    let inferred_root = if project_roots.is_none() {
        inferred_status_bootstrap_root(Path::new(database), cycle_id)?
    } else {
        None
    };
    let repository_root = project_roots
        .as_ref()
        .map(|roots| roots.bootstrap_root().as_path())
        .or(inferred_root.as_deref())
        .map(|root| root.to_str().ok_or("저장소 루트는 올바른 UTF-8이어야 합니다"))
        .transpose()?;
    let executable = canonical_executable()?;
    let context = RenderContext { executable: &executable, database, repository_root };
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, cycle_id)?;
    if let Some(known_hash) = known_work_input {
        let mut output = Vec::new();
        write_snapshot_status(&snapshot, cycle_id, context, actionable, &mut output)?;
        let mut value: serde_json::Value = serde_json::from_slice(&output)?;
        let prepared = &mut value["next_operation"]["prepared_instruction"];
        if prepared.is_object() {
            let reference = prepared["fields"]["stage_work_input"].as_str().and_then(|text| {
                let hash = Sha256Digest::of_payload(text.as_bytes()).to_string();
                hash.eq_ignore_ascii_case(known_hash).then(|| serde_json::json!({
                    "sha256": hash, "byte_length": text.len(),
                }))
            });
            prepared["known_work_input_match"] = reference.is_some().into();
            if let Some(reference) = reference {
                prepared["fields"].as_object_mut().ok_or("준비된 필드가 없습니다")?.remove("stage_work_input");
                prepared["reused_fields"] = serde_json::json!({"stage_work_input": reference});
            }
        }
        writeln!(io::stdout().lock(), "{value}")?;
        Ok(())
    } else {
        write_snapshot_status(&snapshot, cycle_id, context, actionable, &mut io::stdout().lock())
    }
}

fn inferred_status_bootstrap_root(database: &Path, cycle_id: &str) -> CliResult<Option<PathBuf>> {
    let canonical = std::fs::canonicalize(database)?;
    let Some(cycle_directory) = canonical.parent() else { return Ok(None) };
    let Some(cycles_directory) = cycle_directory.parent() else { return Ok(None) };
    let Some(ody_directory) = cycles_directory.parent() else { return Ok(None) };
    if canonical.file_name().and_then(|name| name.to_str()) != Some("canonical.sqlite3")
        || cycle_directory.file_name().and_then(|name| name.to_str()) != Some(cycle_id)
        || cycles_directory.file_name().and_then(|name| name.to_str()) != Some("cycles")
        || ody_directory.file_name().and_then(|name| name.to_str()) != Some(".xavi")
    {
        return Ok(None);
    }
    let root = ody_directory.parent().ok_or("정식 데이터베이스에 Bootstrap 루트가 없습니다")?;
    require_exact_cycle_database(root, cycle_id, database)?;
    Ok(Some(root.to_path_buf()))
}

fn prompt(args: &[String]) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&[
        "db",
        "cycle-id",
        "snapshot-head-order",
        "snapshot-head-hash",
        "dispatch-id",
        "injection-record-id",
        "prompt-sha256",
        "prompt-byte-length",
        "repo-root",
        "format",
    ])?;
    let include_fields = match options.value("format") {
        None | Some("reference") => false,
        Some("fields") => true,
        Some(_) => return Err("싸이클 지시 형식은 reference 또는 fields여야 합니다".into()),
    };
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let bootstrap_root = prompt_bootstrap_root(&options, database, cycle_id)?;
    let expected = PromptExpectation {
        snapshot_head_order: parse_u64(&options, "snapshot-head-order")?,
        snapshot_head_hash: options.required_non_blank("snapshot-head-hash")?.to_owned(),
        dispatch_id: options.required_non_blank("dispatch-id")?.to_owned(),
        injection_record_id: options.required_non_blank("injection-record-id")?.to_owned(),
        prompt_sha256: options.required_non_blank("prompt-sha256")?.to_owned(),
        prompt_byte_length: parse_usize(&options, "prompt-byte-length")?,
    };
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, cycle_id)?;
    write_snapshot_prompt(
        &snapshot,
        cycle_id,
        &expected,
        bootstrap_root.as_deref(),
        include_fields,
        &mut io::stdout().lock(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PromptExpectation {
    snapshot_head_order: u64,
    snapshot_head_hash: String,
    dispatch_id: String,
    injection_record_id: String,
    prompt_sha256: String,
    prompt_byte_length: usize,
}


fn write_snapshot_status(
    snapshot: &CanonicalCycleSnapshot,
    cycle_id: &str,
    context: RenderContext<'_>,
    actionable: bool,
    writer: &mut impl Write,
) -> CliResult<()> {
    let contract = NextOperationService::project_snapshot(cycle_id, snapshot)?;
    let contract = if let Some(bootstrap_root) = context.repository_root {
        crate::codex_hook_entrypoint::constrain_next_operation(
            contract,
            Path::new(bootstrap_root),
            Path::new(context.database),
        )?
    } else {
        contract
    };
    let next_operation = if actionable {
        let mut value: serde_json::Value = serde_json::from_str(
            &crate::next_operation_renderer::render_actionable(&contract, context)?,
        )?;
        if let Some(preparation) = contract.preparation() {
            value["prepared_instruction"]["fields"] = prompt_fields(preparation.exact_prompt())?;
            value["prepared_instruction"]["review_instruction"] = serde_json::json!(
                "dispatch-review 전에 이 정식 필드들을 검토하세요. 현재 상태에서 가져온 내용이므로 이 내용이 있으면 지시를 별도로 조회할 필요가 없습니다. 위임받은 담당은 여전히 지시 파일 전체를 읽어야 합니다."
            );
            if let Some(reference) = value["prepared_instruction"]["material"]["prompt_file"].as_object_mut() {
                reference["read_instruction"] = serde_json::json!(
                    "루트 검토에는 이 응답의 prepared_instruction.fields를 사용하세요. 위임받는 담당을 위해 이 정확한 파일 참조를 유지하세요."
                );
            }
        }
        value.to_string()
    } else {
        render_next_operation(&contract, context)
    };
    writeln!(
        writer,
        "{{\"cycle_id\":{},\"row_count\":{},\"state\":{},\"next_operation\":{}}}",
        json_string(contract.cycle_id()),
        contract.snapshot_head_order(),
        json_string(&format!("{:?}", contract.current_state())),
        next_operation,
    )?;
    Ok(())
}


fn write_snapshot_prompt(
    snapshot: &CanonicalCycleSnapshot,
    cycle_id: &str,
    expected: &PromptExpectation,
    bootstrap_root: Option<&Path>,
    include_fields: bool,
    writer: &mut impl Write,
) -> CliResult<()> {
    let contract = NextOperationService::project_snapshot(cycle_id, snapshot)?;
    let Some(launch) = contract.launch().or_else(|| contract.preparation()) else {
        return Err("다음 작업 계약이 오래됐습니다".into());
    };
    if contract.snapshot_head_order() != expected.snapshot_head_order
        || contract.snapshot_head_hash().to_string() != expected.snapshot_head_hash
        || launch.dispatch_id() != expected.dispatch_id
        || launch.injection_record_id() != expected.injection_record_id
        || launch.prompt_hash().to_string() != expected.prompt_sha256
        || launch.prompt_byte_length() != expected.prompt_byte_length
    {
        return Err("다음 작업 계약이 오래됐습니다".into());
    }
    if let Some(bootstrap_root) = bootstrap_root {
        crate::delegated_prompt_file::materialize(
            bootstrap_root,
            launch.exact_prompt(),
            launch.prompt_hash(),
        )?;
    }
    if bootstrap_root.is_some() || include_fields {
        let mut output = serde_json::json!({
            "dispatch_id": launch.dispatch_id(),
            "injection_record_id": launch.injection_record_id(),
            "logical_agent_id": launch.logical_agent_id(),
            "purpose": launch.purpose(),
        });
        if include_fields {
            output["prompt_sha256"] = launch.prompt_hash().to_string().into();
            output["prompt_byte_length"] = launch.prompt_byte_length().into();
            output["fields"] = prompt_fields(launch.exact_prompt())?;
        } else if let Some(root) = bootstrap_root {
            output["prompt_file"] = crate::delegated_prompt_file::reference(
                root,
                launch.prompt_hash(),
                launch.prompt_byte_length(),
            );
        }
        writeln!(writer, "{}", output,)?;
    } else {
        writer.write_all(launch.exact_prompt())?;
    }
    Ok(())
}

fn prompt_fields(exact_prompt: &[u8]) -> CliResult<serde_json::Value> {
    Ok(ody_domain::canonical_delegation::read_delegated_prompt_fields(exact_prompt)?
        .into_iter()
        .map(|(key, value)| (key.to_owned(), serde_json::Value::from(value)))
        .collect::<serde_json::Map<_, _>>()
        .into())
}

fn prompt_bootstrap_root(
    options: &CliOptions,
    database: &str,
    cycle_id: &str,
) -> CliResult<Option<std::path::PathBuf>> {
    let Some(root) = options.value("repo-root") else { return Ok(None) };
    let root = std::fs::canonicalize(root)?;
    root.to_str().ok_or("BootstrapRoot가 올바른 UTF-8이 아닙니다")?;
    require_exact_cycle_database(&root, cycle_id, Path::new(database))?;
    Ok(Some(root))
}

fn canonical_executable() -> CliResult<String> {
    let executable = std::fs::canonicalize(std::env::current_exe()?)?;
    executable
        .into_os_string()
        .into_string()
        .map_err(|_| "현재 실행 파일 경로는 올바른 UTF-8이어야 합니다".into())
}

fn parse_u64(options: &CliOptions, key: &str) -> CliResult<u64> {
    options
        .required_non_blank(key)?
        .parse()
        .map_err(|_| format!("--{key}는 부호 없는 정수여야 합니다").into())
}

fn parse_usize(options: &CliOptions, key: &str) -> CliResult<usize> {
    options
        .required_non_blank(key)?
        .parse()
        .map_err(|_| format!("--{key}는 부호 없는 정수여야 합니다").into())
}

fn inspect(args: &[String], operation: fn(&str, &str) -> CliResult<()>) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id"])?;
    operation(options.required_non_blank("db")?, options.required_non_blank("cycle-id")?)
}

fn resume_clarification(args: &[String]) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "record-id", "candidate-sha256"])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let source = crate::codex_hook_entrypoint::clarification::selected_source(
        Path::new(database),
        cycle_id,
        options.required_non_blank("record-id")?,
        options.required_non_blank("candidate-sha256")?,
    )?;
    let result = open_control(database)?.resume_clarification(cycle_id, source)?;
    let receipt = result.receipt();
    print_receipt(cycle_id, receipt);
    Ok(ProtectedMutationOutcome::from_receipt(receipt))
}

fn append_plan_with_input(
    args: &[String],
    raw_plan: Vec<u8>,
) -> CliResult<ProtectedMutationOutcome> {
    let (database, cycle_id, source) = prepare_plan_append(args, raw_plan)?;
    let receipt = open_control(&database)?.append_plan(&cycle_id, &source)?;
    print_receipt(&cycle_id, receipt);
    Ok(ProtectedMutationOutcome::from_receipt(receipt))
}

/// Uses the same read-only preparation before execution and immediately before the append.
fn prepare_plan_append(
    args: &[String],
    raw_plan: Vec<u8>,
) -> CliResult<(String, String, CanonicalSourceEnvelope)> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&[
        "db",
        "cycle-id",
        "record-id",
        "revision",
        "plan-sha256",
        "plan-byte-length",
    ])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let record_id = options.required_non_blank("record-id")?;
    let revision = options.required_non_blank("revision")?;
    let expected_plan_sha256 = options.required_non_blank("plan-sha256")?;
    let expected_plan_byte_length = parse_usize(&options, "plan-byte-length")?;
    let plan = validate_exact_plan_input(
        raw_plan,
        expected_plan_sha256,
        expected_plan_byte_length,
        revision,
    )?;

    let evidence = open_read_only_evidence(database)?;
    let records = evidence.read_cycle(cycle_id)?;
    let (state, order, captured_at) = mutation_state(&records, record_id)?;
    if !matches!(
        state.attempt(),
        Some(attempt) if attempt.stage() == CanonicalStage::OrchestraPlan
    ) {
        return Err("작업싸이클 계획에는 활성 Stage 2가 필요합니다".into());
    }
    let existing = records.get(order).filter(|record| record.source().record_id() == record_id);
    let payload = plan.encode();
    let source = if let Some(existing) = existing {
        nondelegated_replay_source(
            existing,
            record_id,
            cycle_id,
            CanonicalStage::OrchestraPlan,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraPlan,
            payload,
        )?
    } else {
        let previous = nondelegated_mutation_subject(&records, order)?;
        let authority = ControlBoundaryService::recovery_authority_from_snapshot(&records)?;
        let turn_id = durable_root_turn(&records[..order], &authority)?;
        source(
            record_id,
            cycle_id,
            CanonicalStage::OrchestraPlan,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraPlan,
            captured_at,
            root_provenance(&authority, turn_id)?,
            vec![previous.source().record_id().to_owned()],
            payload,
        )?
    };
    ControlBoundaryService::validate_plan_from_snapshot(cycle_id, &source, &records)?;
    Ok((database.to_owned(), cycle_id.to_owned(), source))
}

#[allow(clippy::too_many_lines)]
fn append_judgment_with_input(
    args: &[String],
    mut payload: Vec<u8>,
) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "record-id", "kind", "rationale", "source-record-id"])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let record_id = options.required_non_blank("record-id")?;
    let rationale = options.required_non_blank("rationale")?;
    let stored_source_id = optional_value(&options, "source-record-id")?;
    if stored_source_id.is_some() && !payload.is_empty() {
        return Err("저장 원문 판단의 표준 입력은 정확히 비어 있어야 합니다".into());
    }
    if stored_source_id.is_none() && payload.is_empty() {
        return Err("싸이클 판단의 표준 입력에는 정확한 원문 바이트가 있어야 합니다".into());
    }

    let evidence = open_evidence(database)?;
    let records = evidence.read_cycle(cycle_id)?;
    let (state, order, captured_at) = mutation_state(&records, record_id)?;
    let active_stage = state.attempt().ok_or("싸이클 판단에는 활성 단계가 필요합니다")?.stage();
    let (kind, next) = judgment(options.required_non_blank("kind")?, active_stage)?;
    let delegated_judgment =
        matches!(state.view(), CycleStateView::Active(_)) && is_delegated_stage(active_stage);
    if let Some(source_id) = stored_source_id.filter(|_| !delegated_judgment) {
        let plan = nondelegated_mutation_subject(&records, order)?;
        let current_state = CycleStateFingerprint::of(state);
        if active_stage != CanonicalStage::OrchestraPlan
            || plan.source().record_id() != source_id
            || plan.source().stage() != CanonicalStage::OrchestraPlan
            || plan.source().role() != CanonicalRole::Orchestra
            || plan.source().kind() != CanonicalSourceKind::OrchestraPlan
            || plan.action().is_some()
            || plan.before_state() != current_state
            || plan.after_state() != current_state
        {
            return Err("판단 원문이 현재 Stage 2 계획과 다릅니다".into());
        }
        payload = DelegatedPlanAuthority::decode(plan.source().payload())?
            .orchestra_plan().as_bytes().to_vec();
    }
    let delegated_result_context = if delegated_judgment {
        match DelegatedLifecycleService::project_snapshot(&records[..order], state)? {
            DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) => {
                if let Some(source_id) = stored_source_id {
                    if source_id != result.return_record_id() {
                        return Err("판단 원문이 현재 미판정 반환과 다릅니다".into());
                    }
                    payload = result.exact_payload().to_vec();
                }
                if result.stage9_reporter_contract_version()
                    .is_some_and(Stage9ReporterContractVersion::uses_compact_entries)
                    && kind == JudgmentKind::AcceptedForCloseOperations
                    && next == NextDecision::ContinueReportClose
                {
                    let bootstrap_root = Path::new(database)
                        .ancestors()
                        .nth(4)
                        .ok_or("Stage 9 채택에는 Bootstrap이 소유한 싸이클 데이터베이스가 필요합니다")?;
                    require_exact_cycle_database(bootstrap_root, cycle_id, Path::new(database))?;
                    ody_report_runtime::project_cycle_catalog_reader::ProjectCycleCatalogReader::open(bootstrap_root)?
                        .with_evidence_payload_filter(ody_project_system::codex_return_source::filtered_evidence_payload)
                        .validate_stage9_reporter_result(&result)?;
                }
                Some((
                    result.return_record_id().to_owned(),
                    result
                        .bound()
                        .reservation()
                        .injection()
                        .expected_runtime_session_id()
                        .to_owned(),
                    result.bound().reservation().injection().expected_runtime_turn_id().to_owned(),
                    result.bound().reservation().injection_record_id().to_owned(),
                ))
            }
            _ if stored_source_id.is_some() => {
                return Err("저장 원문 판단에는 현재의 미판정 위임 반환이 필요합니다".into());
            }
            _ => None,
        }
    } else {
        None
    };
    let existing = records.get(order).filter(|record| record.source().record_id() == record_id);
    let previous = if !delegated_judgment && existing.is_some() {
        None
    } else if delegated_judgment {
        Some(judgment_subject_record(
            &records,
            order,
            delegated_result_context.as_ref().map(|(record_id, _, _, _)| record_id.as_str()),
        )?)
    } else {
        Some(nondelegated_mutation_subject(&records, order)?)
    };
    if previous.is_some_and(|previous| {
        matches!(
            previous.action(),
            Some(PersistedCycleAction::WaitResume(resume))
                if resume.reason() == WaitReason::UserApproval
        )
    }) {
        let previous = previous.expect("존재함을 확인했습니다");
        let exact_plan_decision = match kind {
            JudgmentKind::Approved => previous.source().kind() == CanonicalSourceKind::UserApproval,
            JudgmentKind::CorrectionRequiresStage2 => {
                previous.source().kind() == CanonicalSourceKind::UserBoundary
            }
            _ => true,
        };
        if !exact_plan_decision {
            return Err("싸이클 판단이 정확한 계획 결정 원문과 일치하지 않습니다".into());
        }
    }
    let (authority, turn_id) = if !delegated_judgment && existing.is_some() {
        (None, None)
    } else {
        let authority = open_control(database)?.recovery_authority(cycle_id)?;
        let turn_id = durable_root_turn(&records[..order], &authority)?.to_owned();
        (Some(authority), Some(turn_id))
    };
    let mut related_source_record_ids = existing.filter(|_| !delegated_judgment).map_or_else(
        || {
            vec![
                previous
                    .expect("새 판단 또는 위임 판단에 의미상 대상이 있습니다")
                    .source()
                    .record_id()
                    .to_owned(),
            ]
        },
        |existing| existing.source().related_source_record_ids().to_vec(),
    );
    if let Some((_, expected_session, expected_turn, injection_record_id)) =
        delegated_result_context.as_ref()
    {
        let authority = authority.as_ref().ok_or("위임 판단에 실행 권한이 없습니다")?;
        let turn_id = turn_id.as_deref().ok_or("위임 판단에 루트 턴이 없습니다")?;
        if expected_session != authority.runtime_session_id() || expected_turn != turn_id {
            let injection_position = records[..order]
                .iter()
                .position(|record| record.source().record_id() == injection_record_id)
                .ok_or("새 정식 루트의 결과 채택에서 정확한 주입 내용을 찾을 수 없습니다")?;
            let adoption = (injection_position + 1..order)
                .rev()
                .find(|position| {
                    let record = &records[*position];
                    record.source().stage() == active_stage
                        && stored_source_is_formal_turn(&records, *position)
                        && record.source().runtime().runtime_session_ref().value()
                            == Some(authority.runtime_session_id())
                        && record.source().runtime().runtime_turn_ref().value() == Some(turn_id)
                })
                .map(|position| &records[position])
                .ok_or(
                    "새 정식 루트의 결과 판단에는 정확한 정식 채택 경계가 필요합니다",
                )?;
            related_source_record_ids.push(adoption.source().record_id().to_owned());
        }
    }
    let source = if let Some(existing) = existing.filter(|_| !delegated_judgment) {
        nondelegated_replay_source(
            existing,
            record_id,
            cycle_id,
            active_stage,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            payload,
        )?
    } else {
        let runtime = if !delegated_judgment {
            root_provenance(
                authority.as_ref().ok_or("싸이클 판단에 실행 권한이 없습니다")?,
                turn_id.as_deref().ok_or("싸이클 판단에 루트 턴이 없습니다")?,
            )?
        } else {
            root_provenance(
                authority.as_ref().ok_or("위임 판단에 실행 권한이 없습니다")?,
                turn_id.as_deref().ok_or("위임 판단에 루트 턴이 없습니다")?,
            )?
        };
        source(
            record_id,
            cycle_id,
            active_stage,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            captured_at,
            runtime,
            related_source_record_ids,
            payload,
        )?
    };
    let appended = if delegated_judgment {
        open_delegated(database)?.judge_result(
            state,
            order as u64,
            source,
            kind,
            rationale,
            next,
        )?
    } else {
        open_control(database)?
            .append_nondelegated_judgment(cycle_id, source, kind, rationale, next)?
    };
    let receipt = appended.receipt();
    print_receipt(cycle_id, receipt);
    Ok(ProtectedMutationOutcome::from_receipt(receipt))
}

pub(crate) fn judgment_subject_record<'a>(
    records: &'a [StoredCanonicalSource],
    order: usize,
    delegated_result_record_id: Option<&str>,
) -> CliResult<&'a StoredCanonicalSource> {
    if let Some(result_record_id) = delegated_result_record_id {
        return records[..order]
            .iter()
            .find(|record| record.source().record_id() == result_record_id)
            .ok_or_else(|| {
                "싸이클 판단에서 정확한 미판정 위임 반환을 찾을 수 없습니다".into()
            });
    }
    records
        .get(order.wrapping_sub(1))
        .ok_or_else(|| "싸이클 판단에는 판단할 원문 하나가 필요합니다".into())
}

fn nondelegated_mutation_subject<'a>(
    records: &'a [StoredCanonicalSource],
    order: usize,
) -> CliResult<&'a StoredCanonicalSource> {
    Ok(resolve_settled_control_suffix(&records[..order])?.semantic_subject())
}

#[allow(clippy::too_many_arguments)]
fn nondelegated_replay_source(
    existing: &StoredCanonicalSource,
    record_id: &str,
    cycle_id: &str,
    stage: CanonicalStage,
    role: CanonicalRole,
    kind: CanonicalSourceKind,
    payload: Vec<u8>,
) -> CliResult<CanonicalSourceEnvelope> {
    Ok(CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.to_owned(),
            cycle_id: cycle_id.to_owned(),
            source_ref: existing.source().source_ref().to_owned(),
            stage,
            role,
            kind,
            captured_at: existing.source().captured_at().to_owned(),
            runtime: existing.source().runtime().clone(),
            related_source_record_ids: existing.source().related_source_record_ids().to_vec(),
        },
        payload,
    )?)
}

#[derive(Clone, Copy)]
enum PlanDecision {
    Approval,
    Correction,
}

fn append_approval(args: &[String]) -> CliResult<ProtectedMutationOutcome> {
    append_plan_decision(args, PlanDecision::Approval)
}

fn append_correction(args: &[String]) -> CliResult<ProtectedMutationOutcome> {
    append_plan_decision(args, PlanDecision::Correction)
}

fn append_plan_decision(
    args: &[String],
    decision: PlanDecision,
) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "record-id", "revision", "approved-scope"])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let record_id = options.required_non_blank("record-id")?;
    let revision = options.required_non_blank("revision")?;
    let approved_scope = options.required_non_blank("approved-scope")?;

    let evidence = open_evidence(database)?;
    let records = evidence.read_cycle(cycle_id)?;
    let (_, order, _) = mutation_state(&records, record_id)?;
    let prefix = &records[..order];
    if let Some(existing) =
        records.get(order).filter(|record| record.source().record_id() == record_id)
    {
        let source = nondelegated_replay_source(
            existing,
            record_id,
            cycle_id,
            CanonicalStage::UserApproval,
            CanonicalRole::User,
            match decision {
                PlanDecision::Approval => CanonicalSourceKind::UserApproval,
                PlanDecision::Correction => CanonicalSourceKind::UserBoundary,
            },
            existing.source().payload().to_vec(),
        )?;
        let link = PlanAuthorityLink::new(record_id, revision, approved_scope)?;
        let control = open_control(database)?;
        let appended = match decision {
            PlanDecision::Approval => control.resume_approval(cycle_id, source, &link)?,
            PlanDecision::Correction => control.resume_correction(cycle_id, source, &link)?,
        };
        let receipt = appended.receipt();
        print_receipt(cycle_id, receipt);
        return Ok(ProtectedMutationOutcome::from_receipt(receipt));
    }
    let pending = resolve_settled_control_suffix(prefix)?.semantic_subject();
    if pending.action().is_some()
        || pending.source().stage() != CanonicalStage::UserApproval
        || pending.source().role() != CanonicalRole::User
        || pending.source().kind() != CanonicalSourceKind::UserBoundary
    {
        return Err("싸이클 승인에는 실제 대기 중인 사용자 입력이 필요합니다".into());
    }
    let [wait_id, plan_id] = pending.source().related_source_record_ids() else {
        return Err("대기 중인 사용자 입력은 해당 대기 판단과 계획을 식별해야 합니다".into());
    };
    let previous = prefix
        .iter()
        .find(|record| record.source().record_id() == wait_id)
        .ok_or("싸이클 승인에는 저장된 Stage 2 대기 판단이 필요합니다")?;
    let plan = prefix
        .iter()
        .find(|record| record.source().record_id() == plan_id)
        .ok_or("싸이클 승인에는 저장된 오케스트라 계획이 필요합니다")?;
    let source = source(
        record_id,
        cycle_id,
        CanonicalStage::UserApproval,
        CanonicalRole::User,
        match decision {
            PlanDecision::Approval => CanonicalSourceKind::UserApproval,
            PlanDecision::Correction => CanonicalSourceKind::UserBoundary,
        },
        pending.source().captured_at().to_owned(),
        pending.source().runtime().clone(),
        vec![
            previous.source().record_id().to_owned(),
            plan.source().record_id().to_owned(),
            pending.source().record_id().to_owned(),
        ],
        pending.source().payload().to_vec(),
    )?;
    let link = PlanAuthorityLink::new(plan.source().record_id(), revision, approved_scope)?;
    let control = open_control(database)?;
    let appended = match decision {
        PlanDecision::Approval => control.resume_approval(cycle_id, source, &link)?,
        PlanDecision::Correction => control.resume_correction(cycle_id, source, &link)?,
    };
    let receipt = appended.receipt();
    print_receipt(cycle_id, receipt);
    Ok(ProtectedMutationOutcome::from_receipt(receipt))
}


#[allow(clippy::too_many_lines)]
fn reserve_dispatch_with(
    args: &[String],
    read_work_input: impl FnOnce() -> CliResult<Vec<u8>>,
) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&[
        "db",
        "cycle-id",
        "record-id",
        "dispatch-id",
        "logical-agent-id",
        "purpose",
        "repo-root",
    ])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let bootstrap_root = prompt_bootstrap_root(&options, database, cycle_id)?;
    let record_id = options.required_non_blank("record-id")?;
    let dispatch_id = options.required_non_blank("dispatch-id")?;
    let logical_agent_id = options.required_non_blank("logical-agent-id")?;
    if !is_codex_agent_name(logical_agent_id) {
        return Err(
            "--logical-agent-id must use only lowercase letters, digits, and underscores".into()
        );
    }
    let evidence = open_evidence(database)?;
    let records = evidence.read_cycle(cycle_id)?;
    let (state, order, captured_at) = mutation_state(&records, record_id)?;
    let prefix = &records[..order];
    let attempt = DelegatedAttempt::from_active(state)?;
    if let Some(stored) = records.get(order) {
        let injection = stored_dispatch_injection(stored.source())?;
        if options.value("purpose").is_some_and(|purpose| purpose != injection.purpose()) {
            return Err("--purpose differs from the stored dispatch purpose".into());
        }
        let appended = open_delegated(database)?.reserve_dispatch(
            state,
            order as u64,
            stored.source().clone(),
            injection,
        )?;
        let outcome = print_dispatch_reservation(
            cycle_id,
            appended.reservation().injection(),
            &appended.receipt(),
            bootstrap_root.as_deref(),
        )?;
        return Ok(outcome);
    }
    let purpose = options.required_non_blank("purpose")?;
    let authority = open_control(database)?.recovery_authority(cycle_id)?;
    let turn_id = durable_root_turn(prefix, &authority)?;
    let plan_record = prefix
        .iter()
        .rev()
        .find(|record| record.source().kind() == CanonicalSourceKind::OrchestraPlan)
        .ok_or("cycle dispatch requires a durable orchestra plan")?;
    let plan = DelegatedPlanAuthority::decode(plan_record.source().payload())?;
    let approval_record = prefix
        .iter()
        .rev()
        .find(|record| record.source().kind() == CanonicalSourceKind::UserApproval)
        .ok_or("cycle dispatch requires durable user approval")?;
    let approval = approval_authority(approval_record)?;
    let previous = prefix
        .iter()
        .rev()
        .find(|record| matches!(record.action(), Some(PersistedCycleAction::Judgment(_))))
        .ok_or("cycle dispatch requires a previous judgment")?;
    let Some(PersistedCycleAction::Judgment(previous_action)) = previous.action() else {
        return Err("cycle dispatch requires a durable previous judgment".into());
    };
    let reporter_contract_version = (attempt.stage() == CanonicalStage::ReportClose)
        .then_some(if prefix.iter().any(ody_application::services::stage_transition::is_record) { Stage9ReporterContractVersion::V5 } else { Stage9ReporterContractVersion::V4 });
    let mut reporter_handoff = None;
    let caller_stage_work_input = if attempt.stage() == CanonicalStage::ReportClose {
        let project_roots = crate::project_context::resolve_project_roots(
            options.required_non_blank("repo-root")?,
        )?;
        let bootstrap_root = project_roots.bootstrap_root().as_path();
        let project_root = project_roots.project_root().as_path();
        require_exact_cycle_database(bootstrap_root, cycle_id, Path::new(database))?;
        let project_text = project_root.to_str().ok_or("report project root is not valid UTF-8")?;
        if authority.repository_root() != project_text {
            return Err("report 저장소 루트 differs from durable cycle authority".into());
        }
        let stage8_cutoff_record = ody_application::services::stage_transition::report_verification_basis(prefix)?;
        let stage8_cutoff = stored_anchor(database, cycle_id, stage8_cutoff_record)?;
        let selected_version = reporter_contract_version
            .ok_or("Stage 9 reporter dispatch lacks its selected contract version")?;
        let handoff = crate::project_report_entrypoint::prepare_stage9_reporter_handoff(
            bootstrap_root,
            project_root,
            cycle_id,
            attempt.sequence(),
            &stage8_cutoff,
            selected_version,
        )?;
        let expected_format = stage9_reporter_declaration(selected_version).0;
        if handoff.reporter_contract_version() != selected_version
            || handoff.format_identifier() != expected_format
        {
            return Err(
                "Stage 9 reporter handoff differs from the selected contract version".into()
            );
        }
        let stage_work_input = handoff.stage_work_input().to_owned();
        reporter_handoff = Some(handoff);
        stage_work_input
    } else {
        let stage_work_input = String::from_utf8(read_work_input()?)
            .map_err(|_| "cycle dispatch stdin must be exact UTF-8 work input")?;
        if stage_work_input.trim().is_empty() {
            return Err("cycle dispatch stdin must not be blank".into());
        }
        stage_work_input
    };
    let stage_work_input = if attempt.stage() == CanonicalStage::Correction {
        if let Some(original) =
            ody_application::services::delegation_recovery_service::recovery_injection_for_retry(
                prefix, previous,
            )?
        {
            ody_application::services::delegation_recovery_service::preserved_stage7_work_input(
                &original,
            )?
            .to_owned()
        } else {
            let correction_source =
                resolved_stage7_correction_source(prefix, previous, previous_action.next())?;
            stage7_work_input_for_new_reservation(&caller_stage_work_input, &correction_source)?
        }
    } else if attempt.stage() == CanonicalStage::Verification {
        let project = Path::new(authority.repository_root());
        crate::verification_entrypoint::diagnostics::dispatch_preparation(project, database, prefix, || {
            let captured = ody_project_system::verification_inputs::prepare_request(&caller_stage_work_input, project)?;
            Ok(selective_verification::prepare(&captured, prefix, attempt,
                authority.runtime_session_id(), &turn_id)?)
        })?
    } else {
        caller_stage_work_input.clone()
    };
    let verification_files = if attempt.stage() == CanonicalStage::Verification {
        ody_application::services::control_boundary_service::verification_evidence_files(
            &stage_work_input,
            cycle_id,
            attempt.sequence().get(),
        )?
    } else { Vec::new() };
    let report_contract = if attempt.stage() == CanonicalStage::ReportClose {
        ReportInjectionContract::required(
            "accepted-stage8-canonical-prefix",
            "no-code-change",
            "explicit-unavailable",
            "structured-data-only",
            "not-applicable",
        )
    } else {
        ReportInjectionContract::NotApplicable
    };
    let work_information = if attempt.stage() == CanonicalStage::ReportClose {
        reporter_handoff
            .as_ref()
            .ok_or("Stage 9 reporter dispatch lacks its frozen handoff")?
            .format_identifier()
            .to_owned()
    } else if attempt.stage() == CanonicalStage::Correction {
        caller_stage_work_input
    } else {
        stage_work_input.clone()
    };
    let (expected_output, cautions, key_information, success_criteria, stop_criteria) =
        delegated_execution_contract(attempt.stage(), reporter_contract_version)?;
    let expected_output = if attempt.stage() == CanonicalStage::Verification
        && selective_verification::is_declared(&stage_work_input) {
        if serde_json::from_str::<serde_json::Value>(&stage_work_input)?.get("schema").and_then(serde_json::Value::as_str)
            == Some(selective_verification::managed::REVISION_PLAN_SCHEMA) {
            ody_domain::canonical_delegation::revised_matrix::OUTPUT_CONTRACT
        } else { ody_domain::canonical_delegation::STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT }
    } else if attempt.stage() == CanonicalStage::Correction
        && stage_work_input.starts_with("XAVI_STAGE7_WORK_INPUT_V2\n") {
        ody_domain::canonical_delegation::STORED_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT_V4
    } else { expected_output };
    let shared_starter = bootstrap_root.as_deref()
        .or_else(|| Path::new(authority.repository_root()).parent())
        .ok_or("위임 대상 ProjectRoot에 BootstrapRoot가 없습니다")?.join("starter.md");
    let cautions = format!(
        "{cautions}; {}#shared-agent-guidance와 role_starter_path 전체 및 현재 과제를 읽으세요; \
         루트 전용 starter/00-05 시작 절차는 반복하지 마세요. 명령 완료 대기·출력 처리·요청된 문서 범위는 \
         해당 문서의 규칙을 따르세요. 제품 셸 명령은 ProjectRoot로 cd하는 명령으로 시작해야 합니다: \
         호스트 Bash 훅은 workdir을 생략할 수 있습니다. Ody 문서는 절대 경로로 읽고 \
         제공된 공식 Ody argv는 단독 명령으로 호출하세요. Ody DB·지시/반환·보고서·검증 기록은 \
         허용된 동작을 통해 BootstrapRoot에 보관하세요.",
        shared_starter.display(),
    );
    let cautions = if ody_application::services::stage_transition::is_record(previous) {
        let transition = ody_application::services::stage_transition::decode(previous.source())?;
        format!("{cautions}; {}", ody_application::services::stage_transition::instruction_context(&transition)?)
    } else { cautions };
    let cautions = if matches!(attempt.stage(), CanonicalStage::Implementation | CanonicalStage::Correction) {
        let root = bootstrap_root.as_deref().or_else(|| Path::new(authority.repository_root()).parent())
            .ok_or("코드 근거의 ProjectRoot에 상위 BootstrapRoot가 없습니다")?;
        let executable = crate::project_context::current_executable()?;
        let capture = serde_json::json!([executable, "code-evidence", "capture", "--repo-root", root,
            "--injection-record-id", record_id, "--input-json", "<JSON array of {path:ProjectRoot-relative,intent:modify|create|delete}>"]);
        let seal = serde_json::json!([executable, "code-evidence", "seal", "--repo-root", root,
            "--injection-record-id", record_id, "--input-json", "<JSON array of {path,reason,language} for all changed captured files>"]);
        format!("{cautions}; 수정 전 capture_argv={capture}를 사용하고 수정 후 seal_argv={seal}를 사용하세요; \
            cd·리디렉션·환경 변수 래퍼 없이 이 정확한 Ody 명령을 직접 사용하세요; \
            범위 훅은 이 공식 동작을 프로젝트 명령과 별도로 검증합니다; \
            seal 성공 후에는 뒤따르는 줄바꿈이나 설명문 없이 정확히 그 짧은 참조만 반환하세요; \
            경로는 BootstrapRoot/project 기준 상대 경로입니다(project/ 접두부를 추가하지 마세요); \
            modify/delete에는 기존 파일이 필요하고 create는 최초 capture 시 경로가 존재하지 않아야 합니다; \
            수정 전에 반환된 resolved_path, exists와 최초 before의 sha256을 확인하세요; \
            후속 진행에서도 최초 before를 보존하고 누락된 근거를 다시 작성하지 마세요; {}",
            crate::code_evidence_entrypoint::FILE_EVIDENCE_GUIDANCE)
    } else { cautions };
    let cautions = if matches!(attempt.stage(), CanonicalStage::Review | CanonicalStage::Correction) {
        let root = bootstrap_root.as_deref().or_else(|| Path::new(authority.repository_root()).parent())
            .ok_or("검토 대상 ProjectRoot에 BootstrapRoot 부모가 없습니다")?;
        let executable = crate::project_context::current_executable()?;
        let read = serde_json::json!([executable, "code-evidence", "read", "--repo-root", root,
            "--record-id", "<evidence_record_id from the supplied implementation/correction return>"]);
        format!("{cautions}; code_evidence_read_argv={read}; 제공된 절대 실행파일을 \
            cd·환경 대입·redirect 래퍼나 명령 이름 탐색 없이 직접 사용한다. \
            저장된 구현 반환에서 근거 기록 binding만 바꾸고 실제 hunk를 검토할 때는 \
            --path <exact changed path>를 추가한다")
    } else { cautions };
    let cautions = if attempt.stage() == CanonicalStage::Correction {
        let work = ody_application::services::stage_report_evidence_decoder::decode_stage7_work_input(&stage_work_input)?;
        let id = work.correction_source().return_record_id();
        let record = prefix.iter().find(|record| record.source().record_id() == id)
            .ok_or("검증된 이전 기록에 선택된 정정 반환이 없습니다")?;
        let evidence = serde_json::json!({"source":{"record_id":id,
            "source_ref":record.source().source_ref(),"sha256":record.source().payload_hash().to_string()},
            "text":std::str::from_utf8(record.source().payload())?});
        format!("{cautions}; correction_evidence={evidence}; 정정 전에 이 정확한 지적 사항 또는 실패 검사와 그 원문을 읽으세요; 현재 정형 correction_source가 권위를 유지합니다")
    } else { cautions };
    let cautions = if attempt.stage() == CanonicalStage::Verification {
        use ody_application::services::control_boundary_service::{
            VERIFICATION_EVIDENCE_PATH_CONTRACT, VERIFICATION_RUNTIME_PATH_CONTRACT,
            verification_runtime_directories,
        };
        let work = serde_json::from_str::<serde_json::Value>(&stage_work_input).ok();
        let runtime_bootstrap = bootstrap_root.as_deref()
            .or_else(|| Path::new(authority.repository_root()).parent())
            .ok_or("검증 대상 ProjectRoot에 상위 BootstrapRoot가 없습니다")?;
        let temporary = runtime_bootstrap
            .join(".xavi/validation").join(cycle_id)
            .join(format!("stage8-attempt{}/tmp", attempt.sequence()));
        let mut environment = serde_json::json!({
            "working_directory": authority.repository_root(),
            "TMPDIR": temporary,
        });
        if let Some(supplied) = work.as_ref().and_then(|work| work.get("runtime_paths"))
            .and_then(serde_json::Value::as_object) {
            environment.as_object_mut().unwrap().extend(supplied.clone());
        }
        let runtime_directories = serde_json::to_string(&verification_runtime_directories(
            &stage_work_input,
            runtime_bootstrap.to_str().ok_or("BootstrapRoot가 올바른 UTF-8이 아닙니다")?,
            cycle_id,
            attempt.sequence().get(),
        ))?;
        let evidence_prefix = format!(".xavi/validation/{cycle_id}/stage8-attempt{}/", attempt.sequence());
        let evidence_names = serde_json::to_string(&verification_files.iter()
            .map(|path| path.strip_prefix(&evidence_prefix).unwrap_or(path)).collect::<Vec<_>>())?;
        let managed = selective_verification::managed::is_managed(&stage_work_input);
        let evidence_contract = if managed {
            "관리형 V2의 증거 선언은 정확한 파일 읽기만 허용하며 실행 출력은 공식 runner만 작성합니다. 선언은 담당의 runner 밖 mkdir, redirect, Add File 또는 제품 준비를 허용하지 않습니다."
        } else { VERIFICATION_EVIDENCE_PATH_CONTRACT };
        let preparation_contract = if managed {
            "runner가 선언된 runtime 디렉터리를 만들고 출력을 캡처합니다. 실행 전에 작업 입력의 선행 산출물, 담당 역할·단계, 완료 근거와 호스트 요구사항을 읽으세요. 제품 준비는 권한이 있는 Implementation/Correction 역할이 이미 완료했거나, 등록된 완전한 검사의 일부로 명시적으로 검토되어야 합니다. 준비만을 품질 PASS로 등록하지 마세요. 선행조건이 없으면 root 검토와 Stage 7 수정을 위해 UNRUN과 구체적인 누락 조건을 보존하세요. 수정 권한을 얻으려고 검사 실패를 만들어내지 마세요."
        } else {
            "첫 명령 전에 선언된 TMPDIR을 만들고 caller가 명시한 runtime_paths 환경을 보존하세요. 현재 검증 담당은 현재 시도에 정확히 선언된 tmp/runtime 디렉터리와 선언된 증거 파일의 상위 디렉터리를 준비할 수 있습니다. verification_evidence_files에 있는 새 파일만 만들고 직접 캡처로 원문 바이트를 보존하며 기존 증거를 덮어쓰지 마세요."
        };
        format!(
            "{cautions}; {key_information}; 구체적인 execution_environment: {environment}; \
             환경 표시만으로 경로 접근 권한이 부여되지는 않습니다; {evidence_contract} \
             현재 증거 디렉터리 기준의 유효 verification_evidence_files: {evidence_names}; \
             빈 목록은 설명문에 출력 파일명이 있더라도 선언된 Ody 증거 파일이 없다는 뜻입니다; \
             {VERIFICATION_RUNTIME_PATH_CONTRACT} \
             BootstrapRoot 기준의 유효 Ody runtime 디렉터리: {runtime_directories}; \
             {preparation_contract} 제품 출력은 승인된 작업 입력의 경로를 사용합니다; \
             BootstrapRoot 기준 현재 검증 증거 디렉터리: \
             .xavi/validation/{cycle_id}/stage8-attempt{}/; JSON 데이터 인수는 데이터이며 파일시스템 경로가 아닙니다; 첫 \
             필수 명령 전에 명시적인 사용자 제외를 현재 작업 입력과 실제 명령 분기에 대응시키세요; \
             제외된 효과를 요청하거나 수행하지 마세요. OS 동의, 호스트 샌드박스 권한과 \
             알려진 TCP 리스너·네트워크 의존성을 구분하세요. 포함된 검사는 기존 승인이 정확한 현재 호출을 \
             포괄하지 않을 때만 최초 시작 전에 필요한 호스트 권한을 받으세요; \
             이전 주입의 성공과 Ody 단계 승인은 호스트 권한을 부여하지 않습니다",
            attempt.sequence(),
        )
    } else {
        cautions
    };
    let cautions = if attempt.stage() == CanonicalStage::Verification
        && selective_verification::managed::is_managed(&stage_work_input) {
        let executable = crate::project_context::current_executable()?;
        let root = bootstrap_root.as_deref().or_else(|| Path::new(authority.repository_root()).parent())
            .ok_or("검증에 BootstrapRoot가 없습니다")?;
        let run = serde_json::json!([executable,"verification","run","--repo-root",root,
            "--injection-record-id",record_id,"--check-id","<selected check ID>"]);
        let result = serde_json::json!([executable,"verification","result","--repo-root",root,
            "--injection-record-id",record_id,"--scope","<observed coverage>","--limitations","<actual limitations>"]);
        let status = serde_json::json!([executable,"verification","status","--repo-root",root,"--run-id","<returned run_id>"]);
        let review = serde_json::json!([executable,"verification","review-inputs","--repo-root",root,"--injection-record-id",record_id]);
        format!("{cautions}; MANAGED V2/V3: run_argv={run}; result_argv={result}; status_argv={status}; review_inputs_argv={review}; \
            status_argv는 기존 run_id를 읽습니다; input-json 없는 review_inputs_argv는 입력 검토와 assignment_sealed/assignment_returned 상태를 읽습니다; \
            진행 상황이나 차단된 대기를 확인할 때는 이 조회들을 사용하고 result_argv는 절대 사용하지 마세요; \
            awaiting-input-review는 FAIL이나 봉인 요청 또는 최종 반환이 아닙니다; 현재의 미봉인·미반환 원래 담당만 폴링 없이 해당 검토를 기다립니다; \
            검토가 이미 완료되어 훅이 대기를 건너뛰면 즉시 review_inputs_argv를 읽으세요; \
            followup_task 검토 알림은 깨우기 위한 힌트일 뿐 대체 지시가 아닙니다; 본문을 권한 근거로 삼지 말고 저장된 검토를 읽으세요; send_message는 절대 사용하지 마세요; \
            변경 없음으로 검토되었고 assignment_sealed=false와 assignment_returned=false일 때만 기존 실행 보호 조건하에서 원래의 미예약 검사를 계속하세요; \
            선택된 검사는 execution_order에 따라 run_argv로만 실행하세요; 이 프로그램이 출력의 상위 디렉터리를 만들고 원문 출력을 캡처합니다; \
            내장된 명령을 별도로 실행하거나 프로그램 출력 파일을 미리 만들거나 덮어쓰지 마세요; 반복 실행 요청은 원래 상태를 반환합니다; \
            미확정 예약·시작은 같은 실행을 관측해야 하며 새 프로세스를 시작하면 안 됩니다; 첫 FAIL에서 중단하세요; \
            result_argv는 이번 시도를 확정·봉인하고 최종 전체 입력을 캡처하며 정확히 상관관계가 연결된 반환을 생성합니다; 검사 범위·한계 설명만 제공하세요; \
            awaiting-input-review 응답은 봉인을 미루지만 이 명령을 조회로 바꾸지는 않습니다; 실제 PASS/FAIL/UNRUN과 그 사유를 확정할 때만 호출하세요; \
            봉인 후에는 더 새 입력이 검토 대기 중이어도 원래 result_argv로 불변 결과를 조회하고 실제 최종 반환을 제출하세요; \
            봉인 후에는 알림을 기다리거나 남은 검사를 실행하지 마세요; 루트는 반환을 판단하기 전에 새 입력을 검토해야 합니다; \
            environment_sensitive는 PASS 재사용을 제어하며 호스트 권한을 제어하지 않습니다; 최초 시작 전에 작업 입력의 호스트 조건과 사용자 제외를 \
            이 주입·검사와 정확히 제공된 run_argv에 적용하세요; \
            완료되었거나 불확실한 예약은 호스트 권한을 바꾸어 재시작할 수 없습니다; \
            정의 버전 2의 argument_bindings는 실행기가 정식 싸이클·시도를 바탕으로 해석하며 내장 argv를 편집해 해석하지 않습니다; v3의 definition_revision과 coverage는 저장된 전환으로 고정됩니다; 제외된 요구사항은 UNRUN과 정확한 하위 검사 한계로 보존하고 생성된 결과를 절대 편집하지 마세요")
    } else if attempt.stage() == CanonicalStage::Verification {
        let executable = crate::project_context::current_executable()?;
        let root = bootstrap_root.as_deref().or_else(|| Path::new(authority.repository_root()).parent())
            .ok_or("검증에 BootstrapRoot가 없습니다")?;
        let result = serde_json::json!([executable,"verification","result","--repo-root",root,
            "--injection-record-id",record_id,"--input-json","<ody.stage8-result-input.v1 JSON>"]);
        format!("{cautions}; result_argv={result}; 검사를 재실행하지 말고 이 읽기 전용 명령으로 최종 반환을 조립하세요; \
            입력 schema=ody.stage8-result-input.v1, scope/limitations=비어 있지 않은 문자열, \
            checks=[{{id,state:PASS|FAIL|UNRUN,name,method,actual_result}}], artifacts=[정확히 선언된 근거 이름 또는 BootstrapRoot 상대 경로]; \
            선택 v1에는 실제 관측의 verification={{frozen_before,frozen_after,executed}}도 필요합니다; \
            관측하지 않은 입력을 계획된 해시로 대체하지 마세요; 프로그램이 상관관계와 직접 채택 출처를 복사하고, \
            파일 해시를 계산하며 기존 반환 계약을 검증합니다; 출력 원문을 그대로 제출하세요; \
            형식 오류는 입력 정정만 허용하며 새 실행이나 FAIL/UNRUN 대체를 허용하지 않습니다")
    } else { cautions };
    let restriction_root = bootstrap_root.as_deref().or_else(|| Path::new(authority.repository_root()).parent())
        .ok_or("철회 조회에 BootstrapRoot가 없습니다")?;
    let restriction_argv = serde_json::json!([crate::project_context::current_executable()?, "delegation", "restriction",
        "--repo-root", restriction_root, "--injection-record-id", record_id]);
    let cautions = format!("{cautions}; user_withdrawal_query_argv={restriction_argv}; 저장된 철회 알림이나 효과 거부가 도착하면 \
        이 원래 배정의 제한 상태를 읽으세요. 알림 본문을 새 작업 권한 근거로 삼지 마세요. \
        철회된 신규 효과만 중단하고 이미 시작된 호출과 실제 결과를 보존하며 허용된 독립 작업은 계속하세요. \
        중단 요청, 턴 중단, 프로세스 취소와 최종 반환은 서로 별개의 사실입니다; \
        반환된 배정을 재시작하거나 취소 사실을 만들어내지 마세요. 사용자 철회의 의미는 루트만 기록합니다.");
    let injection_input = CompleteDelegatedInjectionInput {
        cycle_id: cycle_id.to_owned(),
        dispatch_id: dispatch_id.to_owned(),
        target_role: attempt.expected_role(),
        logical_agent_id: logical_agent_id.to_owned(),
        expected_logical_parent_id: authority.root_logical_agent_id().to_owned(),
        expected_runtime_session_id: authority.runtime_session_id().to_owned(),
        expected_runtime_turn_id: turn_id.to_owned(),
        purpose: purpose.to_owned(),
        relevant_context: "approved plan and current durable evidence".to_owned(),
        work_information,
        expected_output: expected_output.to_owned(),
        approved_scope: approval.approved_scope().to_owned(),
        approval_evidence_record_id: approval_record.source().record_id().to_owned(),
        orchestra_plan: plan.orchestra_plan().to_owned(),
        orchestra_plan_revision: plan.orchestra_plan_revision().to_owned(),
        orchestra_plan_record_id: plan_record.source().record_id().to_owned(),
        stage_work_input,
        architecture_constraints: "dependencies point inward".to_owned(),
        existing_structure_constraints: "reuse the canonical SQLite v1 store".to_owned(),
        cautions,
        key_information: key_information.to_owned(),
        previous_judgment_record_id: previous.source().record_id().to_owned(),
        previous_next_decision: previous_action.next(),
        report_contract,
        success_criteria: success_criteria.to_owned(),
        stop_criteria: format!(
            "{stop_criteria}; if required input remains unavailable and work cannot continue, \
             finish with the exact delegated correlation first line and a factual \
             account of the blocker, required input, and work already performed. Use the normal \
             expected_output contract when it can truthfully express that result; otherwise return \
             the factual account for review, not a fabricated successful structured result. Stage 8 \
             must preserve actual FAIL and unexecuted UNRUN entries; followup cannot convert a \
             failed or unrun check to PASS in the same attempt. The root reviews the actual final \
             return before registering any followup execution"
        ),
    };
    let injection =
        CompleteDelegatedInjection::new_with_return_correlation(state, injection_input)?;
    if let Some(selected_version) = reporter_contract_version {
        let handoff = reporter_handoff
            .as_ref()
            .ok_or("Stage 9 reporter injection lacks its frozen handoff")?;
        if injection.stage9_reporter_contract_version() != Some(selected_version)
            || injection.work_information() != handoff.format_identifier()
            || injection.stage_work_input() != handoff.stage_work_input()
        {
            return Err("Stage 9 reporter injection differs from its frozen version binding".into());
        }
    }
    let mut related =
        injection.required_source_record_ids().into_iter().map(str::to_owned).collect::<Vec<_>>();
    if let DurableDelegatedLifecycleView::DispatchReserved(previous) =
        DelegatedLifecycleService::project_snapshot(prefix, state)?
    {
        let review = ody_application::services::delegated_lifecycle_service::initial_review::revision_review(prefix, previous.injection_record_id())?
            .ok_or("revised dispatch requires the current preparation's Revise review")?;
        related.extend([previous.injection_record_id().to_owned(), review.record_id().to_owned()]);
    }
    let source = source(
        record_id,
        cycle_id,
        attempt.stage(),
        CanonicalRole::Orchestra,
        CanonicalSourceKind::InjectionBundle,
        captured_at,
        root_provenance(&authority, turn_id)?,
        related,
        injection.encode(),
    )?;
    let appended =
        open_delegated(database)?.reserve_dispatch(state, order as u64, source, injection)?;
    print_dispatch_reservation(
        cycle_id,
        appended.reservation().injection(),
        &appended.receipt(),
        bootstrap_root.as_deref(),
    )
}

fn stored_dispatch_injection(
    stored: &CanonicalSourceEnvelope,
) -> CliResult<CompleteDelegatedInjection> {
    if stored.kind() != CanonicalSourceKind::InjectionBundle {
        return Err("cycle dispatch replay selected a non-injection source".into());
    }
    Ok(CompleteDelegatedInjection::decode(stored.payload())?)
}

fn resolved_stage7_correction_source(
    records: &[StoredCanonicalSource],
    previous_judgment: &StoredCanonicalSource,
    previous_next_decision: NextDecision,
) -> CliResult<ResolvedStage7CorrectionSourceV1> {
    if ody_application::services::stage_transition::is_record(previous_judgment) {
        use ody_application::services::stage_transition;
        let data = stage_transition::decode(previous_judgment.source())?;
        if data.request.target != 7 { return Err("전환이 정정을 선택하지 않았습니다".into()); }
        if !data.request.findings.is_empty() {
            return Ok(ResolvedStage7CorrectionSourceV1::from_transition(
                stage_transition::SourceRef::of(previous_judgment),
                data.request.findings.iter().map(|f| f.id.clone()).collect(),
            )?);
        }
        let selected = data.request.retained_artifacts.iter().filter_map(|artifact|
            records.iter().find(|row| row.source().record_id() == artifact.record_id))
            .find(|row| row.source().stage() == CanonicalStage::Review)
            .ok_or("전환에 보존된 검토나 뒤늦게 발견된 지적 사항이 없습니다")?;
        return resolved_stage7_correction_source(records, selected, NextDecision::Enter(CanonicalStage::Correction));
    }
    let Some(PersistedCycleAction::Judgment(previous_action)) = previous_judgment.action() else {
        return Err("Stage 7 reservation authority is not a persisted judgment".into());
    };
    let expected_source_stage = match (previous_judgment.source().stage(), previous_next_decision) {
        (CanonicalStage::Review, NextDecision::Enter(CanonicalStage::Correction)) => {
            CanonicalStage::Review
        }
        (CanonicalStage::Verification, NextDecision::Enter(CanonicalStage::Correction)) => {
            CanonicalStage::Verification
        }
        (CanonicalStage::Correction, NextDecision::RetryCurrent) => CanonicalStage::Correction,
        _ => return Err("Stage 7 reservation lacks one exact correction-source judgment".into()),
    };
    if previous_action.expected_stage() != expected_source_stage
        || previous_action.next() != previous_next_decision
    {
        return Err("Stage 7 correction-source judgment stage or next decision changed".into());
    }
    let judgment_position = records
        .iter()
        .position(|record| record.source().record_id() == previous_judgment.source().record_id())
        .ok_or("Stage 7 correction-source judgment is not in the canonical prefix")?;
    let return_record_id = previous_judgment
        .source()
        .related_source_record_ids()
        .first()
        .ok_or("Stage 7 correction-source judgment lacks its delegated return")?;
    let return_position = records
        .iter()
        .position(|record| record.source().record_id() == return_record_id)
        .ok_or("Stage 7 correction-source return is not in the canonical prefix")?;
    if return_position >= judgment_position
        || previous_judgment
            .source()
            .related_source_record_ids()
            .iter()
            .filter(|record_id| *record_id == return_record_id)
            .count()
            != 1
    {
        return Err("Stage 7 correction-source return is forward or duplicated".into());
    }
    let return_record = &records[return_position];
    if !ody_application::services::delegated_lifecycle_service::followup::is_return(return_record)
        || return_record.source().stage() != expected_source_stage
    {
        return Err("Stage 7 correction-source judgment selected a non-return source".into());
    }
    let [injection_record_id, _binding_record_id] =
        return_record.source().related_source_record_ids()
    else {
        return Err("Stage 7 correction-source return lacks exact injection/binding lineage".into());
    };
    let matching_injections = records[..return_position]
        .iter()
        .filter(|record| record.source().record_id() == injection_record_id)
        .collect::<Vec<_>>();
    let [injection_record] = matching_injections.as_slice() else {
        return Err(
            "Stage 7 correction-source return has missing or duplicate injection lineage".into()
        );
    };
    if injection_record.source().kind() != CanonicalSourceKind::InjectionBundle
        || injection_record.source().stage() != expected_source_stage
    {
        return Err("Stage 7 correction-source return names a non-injection source".into());
    }
    let injection = CompleteDelegatedInjection::decode(injection_record.source().payload())?;
    if injection.attempt().stage() != expected_source_stage
        || injection.attempt().sequence() != previous_action.expected_attempt_sequence()
    {
        return Err("Stage 7 correction-source injection has a different stage".into());
    }
    let same_attempt_records = records[..return_position]
        .iter()
        .filter(|record| record.before_state() == injection.state_fingerprint())
        .collect::<Vec<_>>();
    let selected =
        ody_application::services::delegated_lifecycle_service::initial_review::select_injection(
            &same_attempt_records,
        )?;
    if selected.map(|r| r.source().record_id()) != Some(injection_record_id.as_str()) {
        return Err(
            "Stage 7 correction-source return does not consume its selected instruction".into()
        );
    }
    if expected_source_stage == CanonicalStage::Correction {
        if !injection.declares_stage7_work_input_v1() && !injection.stage_work_input().starts_with("XAVI_STAGE7_WORK_INPUT_V2\n") {
            return Err("Stage 7 재시도에 원래의 엄격한 작업 입력 권한 근거가 없습니다".into());
        }
        return Ok(ody_application::services::stage_report_evidence_decoder::decode_stage7_work_input(injection.stage_work_input())?
            .correction_source()
            .clone());
    }
    let source_reference = report_evidence_reference(return_record)?;
    if expected_source_stage == CanonicalStage::Review {
        if !injection.declares_stage_review_finding_set_contract() {
            return Err("Stage 7 review source lacks the strict finding contract".into());
        }
        let review = decode_stage_review_finding_set_v1(
            Some(return_record.source().payload()),
            &injection.delegated_return_correlation_line(),
            source_reference,
        )?;
        return Ok(ResolvedStage7CorrectionSourceV1::from_stage6_review(
            injection.attempt().sequence(),
            &review,
        ));
    }
    injection.decode_stage8_check_matrix_return(return_record.source().payload())?;
    Ok(ResolvedStage7CorrectionSourceV1::from_stage8_verification(
        injection.attempt().sequence(),
        &source_reference,
    ))
}

fn report_evidence_reference(record: &StoredCanonicalSource) -> CliResult<ReportEvidenceReference> {
    Ok(ReportEvidenceReference::new(
        record.order(),
        record.source().record_id(),
        record.source().source_ref(),
        record.source().payload_hash(),
    )?)
}

fn print_dispatch_reservation(
    cycle_id: &str,
    injection: &CompleteDelegatedInjection,
    receipt: &CanonicalCommitReceipt,
    bootstrap_root: Option<&Path>,
) -> CliResult<ProtectedMutationOutcome> {
    write_dispatch_reservation(
        cycle_id,
        injection,
        receipt,
        bootstrap_root,
        &mut io::stdout().lock(),
    )?;
    Ok(ProtectedMutationOutcome::from_receipt(*receipt))
}

fn write_dispatch_reservation(
    cycle_id: &str,
    injection: &CompleteDelegatedInjection,
    receipt: &CanonicalCommitReceipt,
    bootstrap_root: Option<&Path>,
    writer: &mut impl Write,
) -> CliResult<()> {
    let mut output = serde_json::json!({
        "cycle_id": cycle_id,
        "order": receipt.order().get(),
        "disposition": format!("{:?}", receipt.disposition()),
        "envelope_hash": receipt.envelope_hash().to_string(),
        "logical_agent_id": injection.logical_agent_id(),
        "purpose": injection.purpose(),
    });
    if let Some(bootstrap_root) = bootstrap_root {
        crate::delegated_prompt_file::materialize(
            bootstrap_root,
            injection.exact_prompt(),
            injection.prompt_hash(),
        )?;
        output["prompt_file"] = crate::delegated_prompt_file::reference(
            bootstrap_root,
            injection.prompt_hash(),
            injection.exact_prompt().len(),
        );
    } else {
        output["exact_prompt"] = std::str::from_utf8(injection.exact_prompt())?.into();
    }
    writeln!(writer, "{output}")?;
    Ok(())
}

fn delegated_execution_contract(
    stage: CanonicalStage,
    reporter_contract_version: Option<Stage9ReporterContractVersion>,
) -> CliResult<(&'static str, &'static str, &'static str, &'static str, &'static str)> {
    if stage == CanonicalStage::ReportClose {
        let selected_version = reporter_contract_version
            .ok_or("Stage 9 execution contract lacks its selected reporter version")?;
        return Ok((
            stage9_reporter_declaration(selected_version).1,
            "source-record-ids-must-match-visible-attempt",
            "raw-return-and-orchestra-judgment-remain-separate",
            "all-stage1-through-stage8-presentations-decode",
            "missing-or-mismatched-source-evidence",
        ));
    }
    if reporter_contract_version.is_some() {
        return Err("a non-Stage 9 dispatch cannot select a reporter contract version".into());
    }
    if stage == CanonicalStage::Verification {
        return Ok((
            STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT,
            "실행 또는 결과 근거를 조작하지 마세요. Stage 9 재조회까지 모든 검증 근거를 \
             보존하고 갱신·삭제·이동·덮어쓰기를 하지 마세요. 관리형 v2는 runner가 생성한 출력만 \
             허용하며 기존 자유형 출력 파일은 명시적으로 선언해야 합니다.",
            "Test starter의 실행·근거·입력 검토 규칙을 모두 적용하세요. \
             exit_code와 명시된 결과 계약을 확인하세요; 진단 stderr만으로 FAIL이 되지는 않습니다. \
             runner 또는 선언된 직접 캡처로 원문 바이트를 보존하고 모델에 보이는 출력에서 \
             복원하지 마세요. 동일성·해시는 도구 코드 안에서 비교하세요. 필수 실시간 검수를 \
             유지하세요: EOF는 입력 부재이며 checkpoint 통과가 아닙니다. 승인된 작업에 브라우저 검증이 포함될 때만 \
             BootstrapRoot의 skills/ody_skills/references/browser-verification.md를 \
             먼저 읽으세요. 경과 시간 만료로 실행 권한이 부여되거나 제거되지 않습니다.",
            "모든 필수 검사를 실제 근거와 사유를 갖춘 PASS·FAIL·UNRUN으로 반환하세요; \
             실제 반환은 루트 검토 전까지 미판정 상태입니다.",
            "첫 예상 밖 필수 검사 실패 또는 필수 근거 불일치 뒤에는 \
             남은 검사를 중단하고 FAIL/UNRUN을 보존하세요. 계획된 negative 검사는 \
             해당 계약으로 판단하세요. 같은 시도에서 제품·테스트·fixture 코드를 수정하거나 실패한 검사를 \
             재실행하지 마세요. 보조 오류만으로 실행 중인 프로세스를 종료하거나 \
             필수 실시간 검수를 우회하지 마세요; Test starter의 교정 절차를 따르세요.",
        ));
    }
    if matches!(stage, CanonicalStage::Implementation | CanonicalStage::Correction) {
        return Ok((
            STORED_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT,
            "do not infer changes from the worktree; represent only exact changes made by this attempt",
            "Ody code-evidence 문맥이 정확한 capture/seal argv를 제공한다; 프로그램이 발급한 참조만 반환한다",
            "수정 전에 capture하고 수정 후 seal하며 정확한 저장 근거 참조를 반환한다",
            "최초 before snapshot이 없으면 멈춘다; 모델 반환 분량에 맞추려고 큰 텍스트 diff를 생략하지 않는다",
        ));
    }
    if stage == CanonicalStage::Review {
        return Ok((
            STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT,
            "제품 파일을 수정하거나 이번 정확한 검수 시도 밖의 지적을 추정하지 않는다; 구현 반환이 XAVI_STAGE_CODE_CHANGE_REFERENCE_V1이면 설치된 Ody의 code-evidence read --repo-root <BootstrapRoot> --record-id <evidence_record_id>를 사용하고 --path로 실제 hunk를 선택한다; 짧은 참조만 보지 말고 저장된 변경과 직접 호출자를 검토한다",
            "canonical source identity is attached by the caller and must not be emitted",
            "return one exact structured finding set",
            "stop on missing exact review evidence",
        ));
    }
    Ok((
        "one exact raw delegated result",
        "실행 또는 결과 근거를 조작하지 마세요",
        "원문 반환은 오케스트라 검토 전까지 미판정 상태입니다",
        "the exact typed result is durable",
        "stop on missing exact evidence",
    ))
}

const fn stage9_reporter_declaration(
    version: Stage9ReporterContractVersion,
) -> (&'static str, &'static str) {
    match version {
        Stage9ReporterContractVersion::V1 => {
            ("xavi.stage9-reporter-evidence.v1", STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT)
        }
        Stage9ReporterContractVersion::V2 => {
            ("xavi.stage9-reporter-evidence.v2", STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V2)
        }
        Stage9ReporterContractVersion::V3 => {
            ("xavi.stage9-reporter-evidence.v3", STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V3)
        }
        Stage9ReporterContractVersion::V4 => {
            ("xavi.stage9-reporter-evidence.v4", STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V4)
        }
        Stage9ReporterContractVersion::V5 => {
            ("xavi.stage9-reporter-evidence.v5", ody_domain::canonical_delegation::STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V5)
        }
    }
}

#[allow(clippy::too_many_lines)]
fn record_report_close(args: &[String]) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "record-id", "repo-root"])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let record_id = options.required_non_blank("record-id")?;
    let project_roots =
        crate::project_context::resolve_project_roots(options.required_non_blank("repo-root")?)?;
    let bootstrap_root = project_roots.bootstrap_root().as_path();
    let project_root = project_roots.project_root().as_path();
    require_exact_cycle_database(bootstrap_root, cycle_id, Path::new(database))?;
    let evidence = open_evidence(database)?;
    let records = evidence.read_cycle(cycle_id)?;
    let (state, order, captured_at) = mutation_state(&records, record_id)?;
    let prefix = &records[..order];
    let reporter_injection = prefix
        .iter()
        .rev()
        .find(|record| {
            record.source().stage() == CanonicalStage::ReportClose
                && record.source().kind() == CanonicalSourceKind::InjectionBundle
        })
        .ok_or("report close requires the Stage 9 reporter injection")?;
    let reporter_judgment = prefix
        .iter()
        .rev()
        .find(|record| {
            record.source().stage() == CanonicalStage::ReportClose
                && matches!(record.action(), Some(PersistedCycleAction::Judgment(_)))
        })
        .ok_or("report close requires the accepted Stage 9 reporter judgment")?;
    let reporter_return_id = reporter_judgment
        .source()
        .related_source_record_ids()
        .first()
        .ok_or("report close judgment lacks its accepted reporter return")?;
    let reporter_return = prefix
        .iter()
        .find(|record| {
            record.source().record_id() == reporter_return_id
                && record.source().stage() == CanonicalStage::ReportClose
                && ody_application::services::delegated_lifecycle_service::followup::is_return(
                    record,
                )
        })
        .ok_or("report close requires the exact accepted Stage 9 reporter return")?;

    let close = open_close(database)?;
    let reporter_result = close.validate_stage9_reporter_acceptance(
        cycle_id,
        state,
        order as u64,
        reporter_injection.source().record_id(),
        reporter_return.source().record_id(),
        reporter_judgment.source().record_id(),
    )?;

    let authority = open_control(database)?.recovery_authority(cycle_id)?;
    let project_text = project_root.to_str().ok_or("report project root is not valid UTF-8")?;
    if authority.repository_root() != project_text {
        return Err("report 저장소 루트 differs from durable cycle authority".into());
    }
    let report_prefix = CanonicalPrefixReadService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(database)?,
    )
    .read_prefix(
        cycle_id,
        reporter_judgment.order(),
        reporter_judgment.source().record_id(),
    )?;
    let report_anchor = CanonicalAnchorV1::new(
        reporter_judgment.source().record_id(),
        reporter_judgment.order().get(),
        reporter_judgment.source().envelope_hash(),
        reporter_judgment.after_state().digest(),
        1,
        report_prefix.digest(),
    )?;
    let (source, report) = if let Some(stored) = records.get(order) {
        if stored.source().record_id() != record_id
            || stored.source().kind() != CanonicalSourceKind::ReportClose
        {
            return Err("report-close recovery selected a different canonical source".into());
        }
        let source = stored.source().clone();
        let report = ReportCloseEvidence::decode(source.payload())?;
        let binding = report
            .publication()
            .ok_or("stored report-close lacks its 내용 기반 게시본 binding")?;
        let published =
            crate::project_report_entrypoint::open_existing_stage9(bootstrap_root, &report)?;
        let inputs = crate::project_report_entrypoint::recover_stage9_inputs(
            bootstrap_root,
            project_root,
            cycle_id,
            report_anchor.clone(),
            &reporter_result,
            binding,
        )?;
        let artifact_set = Stage9ArtifactSetV1::new(
            published.index_sha256(),
            published.manifest_sha256(),
            published.styles_sha256(),
            published.script_sha256(),
            published.asset_version(),
        );
        if published.publication_id() != Some(binding.publication_id())
            || artifact_set.aggregate_digest() != binding.artifact_set_hash()
            || inputs.is_empty()
        {
            return Err("stored report-close local preparation differs from exact readback".into());
        }
        (source, report)
    } else {
        let delivery = crate::project_report_entrypoint::prepare_stage9(
            bootstrap_root,
            project_root,
            cycle_id,
            report_anchor.clone(),
            &reporter_result,
        )?;
        let artifacts = delivery
            .artifacts()
            .into_iter()
            .map(|(kind, location, hash)| {
                let location =
                    location.to_str().ok_or("report artifact path is not valid UTF-8")?;
                Ok(ReportArtifactEvidence::new(kind, location, hash, Some(hash), Some(hash))?)
            })
            .collect::<CliResult<Vec<_>>>()?;
        let audited =
            prefix.iter().map(|record| record.source().record_id().to_owned()).collect::<Vec<_>>();
        let binding = Stage9PublicationBinding::new(
            delivery.publication_id()?,
            delivery.input_snapshot_hash(),
            delivery.artifact_set().aggregate_digest(),
            delivery.artifact_set().asset_version(),
        )?;
        let (code_change, evidence_audit, publish, readiness) = (
            passed("accepted Stage 9 reporter evidence is durable")?,
            passed("all canonical rows through the reporter judgment were read")?,
            passed("content-addressed pending report passed exact file readback")?,
            passed("one immutable structured report-data artifact passed exact readback")?,
        );
        let report = ReportCloseEvidence::new(
            state,
            ReportCloseEvidenceInput {
                cycle_id: cycle_id.to_owned(),
                reporter_injection_record_id: reporter_injection.source().record_id().to_owned(),
                reporter_injection_hash: reporter_injection.source().payload_hash(),
                reporter_return_record_id: reporter_return.source().record_id().to_owned(),
                reporter_judgment_record_id: reporter_judgment.source().record_id().to_owned(),
                audited_source_record_ids: audited.clone(),
                publication: Some(binding),
                artifacts,
                code_change,
                evidence_audit,
                publish,
                readiness,
                server: None,
                server_lifecycle: None,
                browser: None,
                missing_evidence: Vec::new(),
                rationale: "content-addressed Stage 9 artifacts and readback are complete"
                    .to_owned(),
            },
        )?;
        let turn_id = durable_root_turn(prefix, &authority)?;
        let source = source(
            record_id,
            cycle_id,
            CanonicalStage::ReportClose,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::ReportClose,
            captured_at,
            root_provenance(&authority, turn_id)?,
            audited,
            report.encode(),
        )?;
        (source, report)
    };
    let appended = close.record_report_close(state, order as u64, source.clone())?;
    if report.outcome() != ody_domain::canonical_close::ReportCloseOutcome::Prepared {
        return Err("report-close must remain a local prepared result".into());
    }
    let receipt = appended.receipt();
    print_receipt(cycle_id, receipt);
    Ok(ProtectedMutationOutcome::from_receipt(receipt))
}

#[allow(clippy::too_many_lines)]
fn judge_stage9_close(args: &[String]) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "record-id", "repo-root"])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let record_id = options.required_non_blank("record-id")?;
    let project_roots =
        crate::project_context::resolve_project_roots(options.required_non_blank("repo-root")?)?;
    let bootstrap_root = project_roots.bootstrap_root().as_path();
    let project_root = project_roots.project_root().as_path();
    require_exact_cycle_database(bootstrap_root, cycle_id, Path::new(database))?;
    let evidence = open_evidence(database)?;
    let records = evidence.read_cycle(cycle_id)?;
    let (state, order, captured_at) = mutation_state(&records, record_id)?;
    if let Some(stored) = records.get(order) {
        if stored.source().record_id() != record_id
            || stored.source().kind() != CanonicalSourceKind::OrchestraJudgment
            || stored.source().stage() != CanonicalStage::ReportClose
        {
            return Err("Stage 9 outcome recovery selected a different canonical source".into());
        }
        let stored_outcome = Stage9PublicationOutcomeEvidenceV1::decode(stored.source().payload())?;
        match stored_outcome.outcome() {
            Stage9PublicationOutcomeV1::PermanentlyRejected(_) => {
                let appended = open_close(database)?.judge_stage9_close(
                    state,
                    order as u64,
                    stored.source().clone(),
                )?;
                let receipt = appended.receipt();
                print_receipt(cycle_id, receipt);
                return Ok(ProtectedMutationOutcome::from_receipt(receipt));
            }
            Stage9PublicationOutcomeV1::Committed(receipt) => {
                if let Some((current, current_pointer_sha256)) =
                    crate::project_report_entrypoint::load_current_stage9_if_present(
                        bootstrap_root,
                        project_root,
                        cycle_id,
                    )?
                {
                    let current_artifact_set = Stage9ArtifactSetV1::new(
                        current.index_sha256(),
                        current.manifest_sha256(),
                        current.styles_sha256(),
                        current.script_sha256(),
                        current.asset_version(),
                    );
                    if current.publication_id() != Some(receipt.current_publication_id())
                        || current_pointer_sha256 != receipt.current_pointer_sha256()
                        || &current_artifact_set != receipt.current_artifact_set()
                    {
                        return Err(
                            "stored Stage 9 outcome differs from exact current readback".into()
                        );
                    }
                    let appended = open_close(database)?.judge_stage9_close(
                        state,
                        order as u64,
                        stored.source().clone(),
                    )?;
                    let receipt = appended.receipt();
                    print_receipt(cycle_id, receipt);
                    return Ok(ProtectedMutationOutcome::from_receipt(receipt));
                }
            }
        }
    }
    let report = records[..order]
        .iter()
        .skip(ody_application::services::stage_transition::report_epoch_start(&records[..order]))
        .filter(|record| record.source().kind() == CanonicalSourceKind::ReportClose)
        .collect::<Vec<_>>();
    let [report] = report.as_slice() else {
        return Err("Stage 9 close judgment requires one exact report-close aggregate".into());
    };
    let report_evidence = ReportCloseEvidence::decode(report.source().payload())?;
    let binding = report_evidence
        .publication()
        .ok_or("Stage 9 close judgment requires a prepared publication binding")?;
    let report_prefix_order =
        report.order().get().checked_sub(1).ok_or("Stage 9 report-close order must be non-zero")?;
    let close = open_close(database)?;
    let reporter_result = close.validate_stage9_reporter_acceptance(
        cycle_id,
        state,
        report_prefix_order,
        report_evidence.reporter_injection_record_id(),
        report_evidence.reporter_return_record_id(),
        report_evidence.reporter_judgment_record_id(),
    )?;
    let report_close_anchor = stored_anchor(database, cycle_id, report)?;
    let report_cutoff = records[..order]
        .iter()
        .find(|record| record.source().record_id() == report_evidence.reporter_judgment_record_id())
        .ok_or("Stage 9 close judgment lacks its report input cutoff")?;
    let report_cutoff_anchor = stored_anchor(database, cycle_id, report_cutoff)?;
    let published =
        crate::project_report_entrypoint::open_existing_stage9(bootstrap_root, &report_evidence)?;
    let inputs = crate::project_report_entrypoint::recover_stage9_inputs(
        bootstrap_root,
        project_root,
        cycle_id,
        report_cutoff_anchor,
        &reporter_result,
        binding,
    )?;
    let artifact_set = Stage9ArtifactSetV1::new(
        published.index_sha256(),
        published.manifest_sha256(),
        published.styles_sha256(),
        published.script_sha256(),
        published.asset_version(),
    );
    let runtime_session_id = report
        .source()
        .runtime()
        .runtime_session_ref()
        .value()
        .ok_or("Stage 9 report-close lacks 실행 세션 식별 정보")?;
    let runtime_turn_id = report
        .source()
        .runtime()
        .runtime_turn_ref()
        .value()
        .ok_or("Stage 9 report-close lacks runtime turn identity")?;
    let bootstrap_text =
        bootstrap_root.to_str().ok_or("Stage 9 BootstrapRoot가 올바른 UTF-8이 아닙니다")?;
    let project_text = project_root.to_str().ok_or("Stage 9 ProjectRoot가 올바른 UTF-8이 아닙니다")?;
    let report_receipt = CanonicalCommitReceipt::new(
        CommitDisposition::AlreadyPresent,
        report.order(),
        report.source().envelope_hash(),
        report.after_state(),
    );
    let publication_outcome = match crate::project_history_entrypoint::persist_stage9_publication(
        crate::project_history_entrypoint::Stage9PublicationCompositionInput {
            bootstrap_root: bootstrap_text,
            project_root: project_text,
            canonical_database: Path::new(database),
            logical_cycle_id: cycle_id,
            captured_at: report.source().captured_at(),
            runtime_session_id,
            runtime_turn_id,
            report_close_source: report.source(),
            report_close_receipt: report_receipt,
            artifact_set: artifact_set.clone(),
            inputs: inputs.clone(),
        },
    )? {
        crate::project_history_entrypoint::Stage9PublicationCompositionOutcome::Committed {
            project_id,
            event,
            snapshot,
            trusted_publication_ids,
        } => {
            if snapshot.publication_id() != binding.publication_id()
                || snapshot.input_snapshot_hash() != binding.input_snapshot_hash()
                || snapshot.artifact_set() != &artifact_set
                || snapshot.inputs() != inputs
            {
                return Err("Project History Stage 9 receipt differs from prepared input".into());
            }
            crate::project_report_entrypoint::promote_stage9(
                bootstrap_root,
                &published,
                &trusted_publication_ids,
            )?;
            let (current, current_pointer_sha256) =
                crate::project_report_entrypoint::load_current_stage9(
                    bootstrap_root,
                    project_root,
                    cycle_id,
                )?;
            crate::project_report_entrypoint::publish_stage9_selection(
                bootstrap_root, &current, current_pointer_sha256,
            )?;
            let current_artifact_set = Stage9ArtifactSetV1::new(
                current.index_sha256(),
                current.manifest_sha256(),
                current.styles_sha256(),
                current.script_sha256(),
                current.asset_version(),
            );
            let current_id = current
                .publication_id()
                .ok_or("trusted current Stage 9 publication lacks an identity")?;
            Stage9PublicationOutcomeV1::Committed(Stage9CommittedReceiptV1::new(
                project_id,
                event.event_id(),
                event.project_order(),
                event.hash(),
                event.after_state_hash(),
                current_id,
                current_pointer_sha256,
                current_artifact_set,
            )?)
        }
        crate::project_history_entrypoint::Stage9PublicationCompositionOutcome::PermanentlyRejected {
            project_id,
            history_order,
            history_event_hash,
            history_state_hash,
            segment_id,
            supplied_cutoff,
            durable_cutoff,
        } => Stage9PublicationOutcomeV1::PermanentlyRejected(Stage9PermanentRejectionV1::new(
            project_id,
            history_order,
            history_event_hash,
            history_state_hash,
            segment_id,
            *supplied_cutoff,
            *durable_cutoff,
        )?),
    };
    let outcome = Stage9PublicationOutcomeEvidenceV1::new(
        state,
        cycle_id,
        report_close_anchor,
        binding.clone(),
        publication_outcome,
        "Project History and current publication outcome passed exact classification",
    )?;
    let authority = open_control(database)?.recovery_authority(cycle_id)?;
    let source_runtime =
        root_provenance(&authority, durable_root_turn(&records[..order], &authority)?)?;
    let source = source(
        record_id,
        cycle_id,
        CanonicalStage::ReportClose,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        captured_at,
        source_runtime,
        vec![report.source().record_id().to_owned()],
        outcome.encode(),
    )?;
    let appended = close.judge_stage9_close(state, order as u64, source)?;
    let receipt = appended.receipt();
    print_receipt(cycle_id, receipt);
    Ok(ProtectedMutationOutcome::from_receipt(receipt))
}

fn record_report_presentation(args: &[String]) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "record-id", "repo-root"])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let record_id = options.required_non_blank("record-id")?;
    let project_roots =
        crate::project_context::resolve_project_roots(options.required_non_blank("repo-root")?)?;
    let bootstrap_root = project_roots.bootstrap_root().as_path();
    require_exact_cycle_database(bootstrap_root, cycle_id, Path::new(database))?;
    let evidence = open_evidence(database)?;
    let records = evidence.read_cycle(cycle_id)?;
    let presentations = records
        .iter()
        .filter(|record| record.source().kind() == CanonicalSourceKind::ReportPresentation)
        .collect::<Vec<_>>();
    let [stored] = presentations.as_slice() else {
        return Err(if presentations.is_empty() {
            "report presentation is legacy exact-replay only; no durable XRP1 record exists".into()
        } else {
            "report presentation exact replay rejects duplicate XRP1 records".into()
        });
    };
    if stored.source().record_id() != record_id {
        return Err("presentation recovery selected a different canonical source".into());
    }
    let (state, order, _) = mutation_state(&records, record_id)?;
    let appended =
        open_close(database)?.record_presentation(state, order as u64, stored.source().clone())?;
    if appended.receipt().disposition() != CommitDisposition::AlreadyPresent {
        return Err("presentation recovery did not return the stored append".into());
    }
    print_presentation_receipt(cycle_id, appended.receipt(), appended.evidence());
    Ok(ProtectedMutationOutcome::ExactStoredReplay)
}

struct FinalCloseLineage<'a> {
    report_record: &'a StoredCanonicalSource,
    stage9_judgment: &'a StoredCanonicalSource,
    presentation_record: Option<&'a StoredCanonicalSource>,
    report: ReportCloseEvidence,
}

fn final_close_lineage(prefix: &[StoredCanonicalSource]) -> CliResult<FinalCloseLineage<'_>> {
    let report_record = prefix
        .iter()
        .rev()
        .find(|record| record.source().kind() == CanonicalSourceKind::ReportClose)
        .ok_or("final close requires the Stage 9 report aggregate")?;
    let report = ReportCloseEvidence::decode(report_record.source().payload())?;
    let stage9_judgment = prefix
        .iter()
        .rev()
        .find(|record| {
            matches!(
                record.action(),
                Some(PersistedCycleAction::Judgment(action))
                    if action.kind() == JudgmentKind::Stage9Complete
            )
        })
        .ok_or("final close requires the Stage 9 completion judgment")?;
    let presentation_records = prefix
        .iter()
        .skip(ody_application::services::stage_transition::report_epoch_start(prefix))
        .filter(|record| record.source().kind() == CanonicalSourceKind::ReportPresentation)
        .collect::<Vec<_>>();
    let presentation_record = match presentation_records.as_slice() {
        [] => None,
        [record] => {
            let presentation = ReportPresentationEvidence::decode(record.source().payload())?;
            if presentation.stage9_close_record_id() != report_record.source().record_id()
                || presentation.stage9_judgment_record_id() != stage9_judgment.source().record_id()
            {
                return Err(
                    "final close presentation lineage differs from Stage 9 completion".into()
                );
            }
            Some(*record)
        }
        _ => return Err("final close rejects duplicate report presentation records".into()),
    };
    Ok(FinalCloseLineage { report_record, stage9_judgment, presentation_record, report })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FinalCloseCompletion {
    receipt: CanonicalCommitReceipt,
    observation: Option<Stage10ReportAccessObservationV1>,
    frozen_user_response: String,
}

impl FinalCloseCompletion {
    fn from_append(appended: &FinalCloseAppend) -> Self {
        Self {
            receipt: appended.receipt(),
            observation: appended.evidence().report_access().cloned(),
            frozen_user_response: appended.frozen_user_response().to_owned(),
        }
    }

    const fn receipt(&self) -> CanonicalCommitReceipt {
        self.receipt
    }

    fn observation(&self) -> Option<&Stage10ReportAccessObservationV1> {
        self.observation.as_ref()
    }

    fn frozen_user_response(&self) -> &str {
        &self.frozen_user_response
    }
}

fn append_current_final_close<T>(
    state: CycleState,
    input: FinalReportEvidenceInput,
    base_source: CanonicalSourceEnvelope,
    prepare: impl FnOnce(CanonicalSourceEnvelope) -> CliResult<T>,
    acquire: impl FnOnce(&T) -> CliResult<Stage10ReportAccessObservationV1>,
    append: impl FnOnce(T, CanonicalSourceEnvelope) -> CliResult<FinalCloseCompletion>,
) -> CliResult<FinalCloseCompletion> {
    let source_input = base_source.input().clone();
    let prepared = prepare(base_source)?;
    let observation = acquire(&prepared)?;
    let frozen_user_response = observation.compose_v1(&input.user_summary_input)?;
    let final_evidence = FinalReportEvidence::new_current(
        state,
        input,
        observation.clone(),
        frozen_user_response.clone(),
    )?;
    let current_source = CanonicalSourceEnvelope::new(source_input, final_evidence.encode())?;
    let completion = append(prepared, current_source)?;
    if completion.observation() != Some(&observation)
        || completion.frozen_user_response() != frozen_user_response.as_str()
    {
        return Err("durable FinalClose completion differs from the composed response".into());
    }
    Ok(completion)
}

fn exact_summary_body(raw: Vec<u8>) -> CliResult<String> {
    let summary_body =
        String::from_utf8(raw).map_err(|_| "final close stdin must be exact UTF-8 summary body")?;
    if summary_body.trim().is_empty() {
        return Err("final close summary body must not be blank".into());
    }
    Ok(summary_body)
}

fn validate_final_close_replay_fields(
    options: &CliOptions,
    summary_body: &str,
    stored: &FinalReportEvidence,
) -> CliResult<()> {
    if stored.report_access().is_none() {
        if let Some(outcome) = optional_value(options, "outcome")? {
            if stored.outcome() != final_outcome(outcome)? {
                return Err("final-close replay outcome differs from the durable outcome".into());
            }
        }
        if stored.user_summary_input() != summary_body {
            return Err("final-close replay summary body differs from the durable input".into());
        }
        return Ok(());
    }

    let rationale = options.required_non_blank("rationale")?;
    if stored.user_summary_input() != summary_body {
        return Err("final-close replay summary body differs from the durable input".into());
    }
    if stored.rationale() != rationale {
        return Err("final-close replay rationale differs from the durable input".into());
    }
    if let Some(outcome) = optional_value(options, "outcome")? {
        if outcome != final_outcome_token(stored.outcome()) {
            return Err("final-close replay outcome differs from the durable outcome".into());
        }
    }
    if let Some(missing_evidence) = optional_value(options, "missing-evidence")? {
        if stored.missing_evidence().len() != 1
            || stored.missing_evidence()[0].as_str() != missing_evidence
        {
            return Err("final-close replay missing evidence differs from the durable input".into());
        }
    }
    if let Some(residual_risk) = optional_value(options, "residual-risk")? {
        if stored.residual_risks().len() != 1
            || stored.residual_risks()[0].as_str() != residual_risk
        {
            return Err("final-close replay residual risk differs from the durable input".into());
        }
    }
    Ok(())
}

fn render_final_close_report_access(
    observation: Option<&Stage10ReportAccessObservationV1>,
) -> String {
    match observation {
        Some(Stage10ReportAccessObservationV1::Ready {
            scope,
            project_report_url,
            publication_id,
            current_pointer_sha256,
        }) => format!(
            "{{\"kind\":\"Ready\",\"scope\":{},\"project_report_url\":{},\
             \"publication_id\":{},\"current_pointer_sha256\":{}}}",
            json_string(&format!("{scope:?}")),
            json_string(project_report_url),
            json_string(publication_id),
            json_string(&current_pointer_sha256.to_string()),
        ),
        Some(Stage10ReportAccessObservationV1::Unavailable {
            stable_code,
            exact_detail,
            expected_publication_id,
        }) => format!(
            "{{\"kind\":\"Unavailable\",\"stable_code\":{},\"exact_detail\":{},\
             \"expected_publication_id\":{}}}",
            json_string(&format!("{stable_code:?}")),
            json_string(exact_detail),
            json_string(expected_publication_id),
        ),
        None => "null".to_owned(),
    }
}

fn write_final_close_completion(
    completion: FinalCloseCompletion,
    writer: &mut impl Write,
) -> CliResult<ProtectedMutationOutcome> {
    let receipt = completion.receipt();
    let rendered = format!(
        "{{\"schema\":\"xavi.final_close_completion.v1\",\"version\":1,\
         \"receipt\":{{\"disposition\":{},\"order\":{},\"envelope_hash\":{},\
         \"state_fingerprint\":{}}},\"report_access\":{},\"frozen_user_response\":{}}}",
        json_string(&format!("{:?}", receipt.disposition())),
        receipt.order(),
        json_string(&receipt.envelope_hash().to_string()),
        json_string(&receipt.state().digest().to_string()),
        render_final_close_report_access(completion.observation()),
        json_string(completion.frozen_user_response()),
    );
    writer.write_all(rendered.as_bytes())?;
    Ok(ProtectedMutationOutcome::from_receipt(receipt))
}

fn final_close_with_input(
    args: &[String],
    raw_summary_body: Vec<u8>,
) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&[
        "db",
        "cycle-id",
        "record-id",
        "repo-root",
        "outcome",
        "rationale",
        "missing-evidence",
        "residual-risk",
    ])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let record_id = options.required_non_blank("record-id")?;
    let bootstrap_root_argument = options.required_non_blank("repo-root")?;
    let project_roots = crate::project_context::resolve_project_roots(bootstrap_root_argument)?;
    let bootstrap_root = project_roots.bootstrap_root().as_path();
    let project_root = project_roots.project_root().as_path();
    require_exact_cycle_database(bootstrap_root, cycle_id, Path::new(database))?;
    let summary_body = exact_summary_body(raw_summary_body)?;
    let evidence = open_evidence(database)?;
    let records = evidence.read_cycle(cycle_id)?;
    let authority = open_control(database)?.recovery_authority(cycle_id)?;
    let project_text =
        project_root.to_str().ok_or("final close project root is not valid UTF-8")?;
    if authority.repository_root() != project_text {
        return Err("final close 저장소 루트 differs from durable cycle authority".into());
    }
    let (state, order, captured_at) = mutation_state(&records, record_id)?;
    if let Some(stored) = records.get(order) {
        if stored.source().record_id() != record_id
            || stored.source().kind() != CanonicalSourceKind::FinalClose
        {
            return Err("final-close recovery selected a different canonical source".into());
        }
        let stored_evidence = FinalReportEvidence::decode(stored.source().payload())?;
        validate_final_close_replay_fields(&options, summary_body.as_str(), &stored_evidence)?;
        let appended =
            open_close(database)?.final_close(state, order as u64, stored.source().clone())?;
        let completion = FinalCloseCompletion::from_append(&appended);
        if completion.receipt().disposition() != CommitDisposition::AlreadyPresent {
            return Err("final-close recovery did not return the stored append".into());
        }
        return write_final_close_completion(completion, &mut io::stdout().lock());
    }
    let rationale = options.required_non_blank("rationale")?;
    let (outcome, missing_evidence, residual_risks) = normal_final_close_fields(&options)?;
    let prefix = &records[..order];
    let lineage = final_close_lineage(prefix)?;
    let reviewed =
        prefix.iter().map(|record| record.source().record_id().to_owned()).collect::<Vec<_>>();
    let final_input = FinalReportEvidenceInput {
        cycle_id: cycle_id.to_owned(),
        stage9_close_record_id: lineage.report_record.source().record_id().to_owned(),
        stage9_judgment_record_id: lineage.stage9_judgment.source().record_id().to_owned(),
        presentation: lineage
            .presentation_record
            .map(|record| {
                FinalReportPresentationRef::new(
                    record.source().record_id(),
                    record.source().payload_hash(),
                )
            })
            .transpose()?,
        reviewed_source_record_ids: reviewed.clone(),
        artifact_manifest_hash: lineage.report.artifact_manifest_hash(),
        outcome,
        report_location: lineage
            .report
            .report_location()
            .ok_or("complete report lacks its index artifact")?
            .to_owned(),
        rationale: rationale.to_owned(),
        user_summary_input: summary_body,
        missing_evidence,
        residual_risks,
    };
    let base_evidence = FinalReportEvidence::new(state, final_input.clone())?;
    let turn_id = durable_root_turn(prefix, &authority)?;
    crate::codex_hook_entrypoint::project_documents::require_normal_closeout(
        bootstrap_root, project_root, cycle_id, prefix, authority.runtime_session_id(), turn_id,
    )?;
    let base_source = source(
        record_id,
        cycle_id,
        CanonicalStage::FinalReport,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::FinalClose,
        captured_at,
        root_provenance(&authority, turn_id)?,
        reviewed,
        base_evidence.encode(),
    )?;
    let close = open_close(database)?;
    let completion = append_current_final_close(
        state,
        final_input,
        base_source,
        |source| Ok(close.prepare_final_close(state, order as u64, source)?),
        |prepared| {
            Ok(crate::project_report_entrypoint::acquire_stage10_report_access(
                bootstrap_root,
                project_root,
                bootstrap_root_argument,
                cycle_id,
                prepared.current_publication_id(),
                prepared.current_pointer_sha256(),
            )?)
        },
        |prepared, source| {
            let appended = close.append_prepared_final_close(prepared, source)?;
            Ok(FinalCloseCompletion::from_append(&appended))
        },
    )?;
    write_final_close_completion(completion, &mut io::stdout().lock())
}

fn print_context(database_path: &str, cycle_id: &str) -> CliResult<()> {
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database_path, cycle_id)?;
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    let root_turn = durable_root_turn(snapshot.records(), &authority)?;
    println!(
        "{{\"cycle_id\":{},\"repository_root\":{},\"runtime_session_id\":{},\"root_turn_id\":{},\"root_logical_agent_id\":{}}}",
        json_string(cycle_id),
        json_string(authority.repository_root()),
        json_string(authority.runtime_session_id()),
        json_string(root_turn),
        json_string(authority.root_logical_agent_id()),
    );
    Ok(())
}

fn print_verification(database_path: &str, cycle_id: &str) -> CliResult<()> {
    let evidence = open_read_only_evidence(database_path)?;
    let row_count = evidence.read_cycle(cycle_id)?.len();
    drop(evidence);

    let close = CloseLifecycleService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(database_path)?,
    );
    let verified = close.validate_exact_final_close(cycle_id)?;
    println!(
        "{{\"cycle_id\":{},\"row_count\":{},\"outcome\":{},\"report_location\":{},\"user_summary_input\":{}}}",
        json_string(cycle_id),
        row_count,
        json_string(&format!("{:?}", verified.outcome())),
        json_string(verified.report_location()),
        json_string(verified.user_summary_input())
    );
    Ok(())
}

fn open_read_only_evidence(database: &str) -> CliResult<CanonicalEvidenceService> {
    Ok(CanonicalEvidenceService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(database)?,
    ))
}

fn open_evidence(database: &str) -> CliResult<CanonicalEvidenceService> {
    Ok(CanonicalEvidenceService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?,
    ))
}

fn open_control(database: &str) -> CliResult<ControlBoundaryService> {
    Ok(ControlBoundaryService::new(open_evidence(database)?))
}

fn open_delegated(database: &str) -> CliResult<DelegatedLifecycleService> {
    Ok(DelegatedLifecycleService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?,
    ))
}

fn open_close(database: &str) -> CliResult<CloseLifecycleService> {
    Ok(CloseLifecycleService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?,
    ))
}

fn passed(detail: &str) -> CliResult<CloseCheck> {
    Ok(CloseCheck::new(CloseCheckOutcome::Passed, detail)?)
}

fn optional_value<'a>(options: &'a CliOptions, key: &str) -> CliResult<Option<&'a str>> {
    let Some(value) = options.value(key) else {
        return Ok(None);
    };
    if value.trim().is_empty() {
        Err(format!("--{key}는 비어 있을 수 없습니다").into())
    } else {
        Ok(Some(value))
    }
}

fn approval_authority(record: &StoredCanonicalSource) -> CliResult<DelegatedApprovalAuthority> {
    let Some(PersistedCycleAction::WaitResume(action)) = record.action() else {
        return Err("approval record lacks its typed wait-resume authority".into());
    };
    let payload =
        action.authority_payload().ok_or("approval record lacks approved-scope authority")?;
    Ok(DelegatedApprovalAuthority::decode(payload)?)
}

fn stored_anchor(
    database: &str,
    cycle_id: &str,
    record: &StoredCanonicalSource,
) -> CliResult<CanonicalAnchorV1> {
    let receipt = CanonicalCommitReceipt::new(
        CommitDisposition::AlreadyPresent,
        record.order(),
        record.source().envelope_hash(),
        record.after_state(),
    );
    crate::project_history_entrypoint::canonical_anchor(
        Path::new(database),
        cycle_id,
        record.source(),
        receipt,
    )
}

fn mutation_state(
    records: &[StoredCanonicalSource],
    record_id: &str,
) -> CliResult<(CycleState, usize, String)> {
    let position = records
        .iter()
        .position(|record| record.source().record_id() == record_id)
        .unwrap_or(records.len());
    let state = replay_prefix(&records[..position])?;
    let captured_at = records
        .get(position)
        .map_or_else(captured_at, |record| record.source().captured_at().to_owned());
    Ok((state, position, captured_at))
}

fn replay_prefix(records: &[StoredCanonicalSource]) -> CliResult<CycleState> {
    let mut state = CycleState::start();
    for record in records {
        state = record.validate_replay(state)?;
    }
    Ok(state)
}

#[allow(clippy::too_many_arguments)]
fn source(
    record_id: &str,
    cycle_id: &str,
    stage: CanonicalStage,
    role: CanonicalRole,
    kind: CanonicalSourceKind,
    captured_at: String,
    runtime: RuntimeProvenance,
    related_source_record_ids: Vec<String>,
    payload: Vec<u8>,
) -> CliResult<CanonicalSourceEnvelope> {
    let hash = Sha256Digest::of_payload(&payload);
    Ok(CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.to_owned(),
            cycle_id: cycle_id.to_owned(),
            source_ref: format!("xavi-bootstrap:{record_id}:{hash}"),
            stage,
            role,
            kind,
            captured_at,
            runtime,
            related_source_record_ids,
        },
        payload,
    )?)
}

fn root_provenance(
    authority: &ody_domain::canonical_control::RecoveryAuthority,
    turn_id: &str,
) -> CliResult<RuntimeProvenance> {
    Ok(RuntimeProvenance::new(
        known("runtime_session_ref", authority.runtime_session_id())?,
        known("runtime_turn_ref", turn_id)?,
        known("logical_agent_id", authority.root_logical_agent_id())?,
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    ))
}

pub(crate) fn durable_root_turn<'a>(
    records: &'a [StoredCanonicalSource],
    authority: &RecoveryAuthority,
) -> CliResult<&'a str> {
    records
        .iter()
        .enumerate()
        .rev()
        .find_map(|(position, record)| {
            let runtime = record.source().runtime();
            let exact_session =
                runtime.runtime_session_ref().value() == Some(authority.runtime_session_id());
            (exact_session && stored_source_is_formal_turn(records, position))
                .then(|| runtime.runtime_turn_ref().value())
                .flatten()
        })
        .or_else(|| {
            records.iter().rev().find_map(|record| {
                let runtime = record.source().runtime();
                (runtime.runtime_session_ref().value() == Some(authority.runtime_session_id())
                    && runtime.logical_agent_id().value()
                        == Some(authority.root_logical_agent_id()))
                .then(|| runtime.runtime_turn_ref().value())
                .flatten()
            })
        })
        .ok_or_else(|| "cycle mutation requires one durable actual root turn".into())
}

fn known(field: &'static str, value: &str) -> CliResult<ProvenanceRef> {
    Ok(ProvenanceRef::known(field, value)?)
}

fn judgment(value: &str, active_stage: CanonicalStage) -> CliResult<(JudgmentKind, NextDecision)> {
    match value {
        "request-accepted" => {
            Ok((JudgmentKind::RequestAccepted, NextDecision::Enter(CanonicalStage::OrchestraPlan)))
        }
        "plan-ready" => Ok((
            JudgmentKind::PlanReadyForApproval,
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )),
        "clarification-required" => Ok((
            JudgmentKind::ClarificationRequired,
            NextDecision::Wait { reason: WaitReason::UserClarification, resume_at: active_stage },
        )),
        "approved" => Ok((
            JudgmentKind::Approved,
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        )),
        "accepted-for-codegen" => Ok((
            JudgmentKind::AcceptedForCodegen,
            NextDecision::Enter(CanonicalStage::Implementation),
        )),
        "accepted-for-review" => {
            Ok((JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review)))
        }
        "accepted-fix-list" => {
            Ok((JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction)))
        }
        "accepted-for-test" => {
            Ok((JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification)))
        }
        "accepted-for-report" => {
            Ok((JudgmentKind::AcceptedForReport, NextDecision::Enter(CanonicalStage::ReportClose)))
        }
        "verification-correction-required" => Ok((
            JudgmentKind::VerificationCorrectionRequired,
            NextDecision::Enter(CanonicalStage::Correction),
        )),
        "verification-plan-revision-required" => Ok((
            JudgmentKind::VerificationPlanRevisionRequired,
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )),
        "accepted-for-close-operations" => {
            Ok((JudgmentKind::AcceptedForCloseOperations, NextDecision::ContinueReportClose))
        }
        "plan-revision-required" => {
            Ok((JudgmentKind::PlanRevisionRequired, NextDecision::RetryCurrent))
        }
        "correction-requires-stage2" => Ok((
            JudgmentKind::CorrectionRequiresStage2,
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )),
        "retry-planning" => Ok((JudgmentKind::RetryPlanning, NextDecision::RetryCurrent)),
        "retry-codegen" => Ok((JudgmentKind::RetryCodegen, NextDecision::RetryCurrent)),
        "retry-review" => Ok((JudgmentKind::RetryReview, NextDecision::RetryCurrent)),
        "retry-correction" => Ok((JudgmentKind::RetryCorrection, NextDecision::RetryCurrent)),
        "retry-test" => Ok((JudgmentKind::RetryTest, NextDecision::RetryCurrent)),
        "retry-report" => Ok((JudgmentKind::RetryReport, NextDecision::RetryCurrent)),
        "rejected" => Ok((JudgmentKind::Rejected, NextDecision::RemainBlocked)),
        "failed" => Ok((JudgmentKind::Failed, NextDecision::RemainBlocked)),
        "blocked" => Ok((JudgmentKind::Blocked, NextDecision::RemainBlocked)),
        "incomplete" => Ok((JudgmentKind::Incomplete, NextDecision::RemainBlocked)),
        _ => Err(format!("unsupported cycle judgment kind: {value:?}").into()),
    }
}

fn final_outcome(value: &str) -> CliResult<FinalReportOutcome> {
    match value {
        "complete" => Ok(FinalReportOutcome::Complete),
        "failed" => Ok(FinalReportOutcome::Failed),
        "blocked" => Ok(FinalReportOutcome::Blocked),
        "incomplete" => Ok(FinalReportOutcome::Incomplete),
        _ => Err(format!("unsupported final report outcome: {value:?}").into()),
    }
}

const fn final_outcome_token(outcome: FinalReportOutcome) -> &'static str {
    match outcome {
        FinalReportOutcome::Complete => "complete",
        FinalReportOutcome::Failed => "failed",
        FinalReportOutcome::Blocked => "blocked",
        FinalReportOutcome::Incomplete => "incomplete",
    }
}

fn normal_final_close_fields(
    options: &CliOptions,
) -> CliResult<(FinalReportOutcome, Vec<String>, Vec<String>)> {
    if options.value("outcome").is_some() {
        return Err("--outcome is accepted only for exact replay of a durable FinalClose".into());
    }
    if options.value("missing-evidence").is_some() {
        return Err(
            "--missing-evidence is accepted only for exact replay of a durable FinalClose".into()
        );
    }
    let residual_risks =
        optional_value(options, "residual-risk")?.into_iter().map(str::to_owned).collect();
    Ok((FinalReportOutcome::Complete, Vec::new(), residual_risks))
}

fn is_delegated_stage(stage: CanonicalStage) -> bool {
    matches!(
        stage,
        CanonicalStage::ImplementationPlanning
            | CanonicalStage::Implementation
            | CanonicalStage::Review
            | CanonicalStage::Correction
            | CanonicalStage::Verification
            | CanonicalStage::ReportClose
    )
}


fn validate_exact_plan_input(
    raw_plan: Vec<u8>,
    expected_sha256: &str,
    expected_byte_length: usize,
    revision: &str,
) -> CliResult<DelegatedPlanAuthority> {
    if raw_plan.len() != expected_byte_length {
        return Err("cycle plan stdin byte length does not match --plan-byte-length".into());
    }
    if Sha256Digest::of_payload(&raw_plan).to_string() != expected_sha256 {
        return Err("cycle plan stdin SHA-256 does not match --plan-sha256".into());
    }
    let plan_text = String::from_utf8(raw_plan)
        .map_err(|_| "cycle plan stdin must be exact UTF-8 plan text")?;
    Ok(DelegatedPlanAuthority::new(plan_text, revision)?)
}

fn print_receipt(cycle_id: &str, receipt: CanonicalCommitReceipt) {
    println!(
        "{{\"cycle_id\":{},\"order\":{},\"disposition\":{},\"envelope_hash\":{}}}",
        json_string(cycle_id),
        receipt.order(),
        json_string(&format!("{:?}", receipt.disposition())),
        json_string(&receipt.envelope_hash().to_string())
    );
}

fn print_presentation_receipt(
    cycle_id: &str,
    receipt: CanonicalCommitReceipt,
    evidence: &ReportPresentationEvidence,
) {
    let server_url = evidence.server_url().map_or_else(|| "null".to_owned(), json_string);
    println!(
        "{{\"cycle_id\":{},\"order\":{},\"disposition\":{},\"envelope_hash\":{},\
         \"publication_id\":{},\"server_url\":{},\"server_outcome\":{},\
         \"server_detail\":{},\"browser_mode\":\"app_owned_private_chrome\",\
         \"browser_outcome\":{},\"browser_detail\":{}}}",
        json_string(cycle_id),
        receipt.order(),
        json_string(&format!("{:?}", receipt.disposition())),
        json_string(&receipt.envelope_hash().to_string()),
        json_string(evidence.publication_id()),
        server_url,
        json_string(presentation_outcome_text(evidence.server().outcome())),
        json_string(evidence.server().detail()),
        json_string(presentation_outcome_text(evidence.browser().outcome())),
        json_string(evidence.browser().detail()),
    );
}

const fn presentation_outcome_text(outcome: PresentationAttemptOutcome) -> &'static str {
    match outcome {
        PresentationAttemptOutcome::Succeeded => "succeeded",
        PresentationAttemptOutcome::Failed => "failed",
        PresentationAttemptOutcome::Blocked => "blocked",
    }
}

fn require_exact_cycle_database(
    bootstrap_root: &Path,
    cycle_id: &str,
    supplied_database: &Path,
) -> CliResult<()> {
    let mut components = Path::new(cycle_id).components();
    if !matches!(components.next(), Some(Component::Normal(value)) if value.to_str() == Some(cycle_id))
        || components.next().is_some()
    {
        return Err("logical cycle identity is not one safe path component".into());
    }
    let expected_bootstrap_database =
        bootstrap_root.join(".xavi/cycles").join(cycle_id).join("canonical.sqlite3");
    for (label, path) in [
        ("supplied 정식 데이터베이스", supplied_database),
        ("repository cycle database", expected_bootstrap_database.as_path()),
    ] {
        let metadata = std::fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Err(format!("{label} is not one regular non-symlink file").into());
        }
    }
    if std::fs::canonicalize(supplied_database)?
        != std::fs::canonicalize(&expected_bootstrap_database)?
    {
        return Err("supplied 정식 데이터베이스 is not the repository cycle database".into());
    }
    Ok(())
}

fn captured_at() -> String {
    let nanos =
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_nanos());
    format!("unix-nanos:{nanos}")
}
