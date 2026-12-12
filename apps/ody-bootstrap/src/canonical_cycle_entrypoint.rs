//! Explicit-path CLI composition for advancing and inspecting one canonical cycle.

use std::error::Error;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ody_application::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CommitDisposition, StoredCanonicalSource,
};
use ody_application::ports::canonical_evidence_store::CanonicalEvidenceStore;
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
use ody_domain::canonical_control::{PlanAuthorityLink, RecoveryAuthority, UserIngressKind};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, DelegatedApprovalAuthority,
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
use crate::operational_failure_entrypoint::RejectedOperation;
use crate::{CliOptions, is_codex_agent_name, json_string};

type CliResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

mod delegation_recovery;
mod followup;
mod initial_review;
pub(crate) mod omission_report;
mod runtime_recovery;
mod stage_transition;
mod partial_report;
mod stage3_early_termination;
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
        "early-terminate" if !args.iter().any(|arg| arg == "--input-json") => stage3_early_termination::prepare(&args[1..]),
        "partial-report" if !args.iter().any(|arg| arg == "--input-json") => partial_report::prepare(&args[1..]),
        "transition" if !args.iter().any(|arg| arg == "--input-json") => stage_transition::prepare(&args[1..]),
        "status" => status(&args[1..]),
        "context" => {
            if args.iter().any(|arg| arg == "--delegated-review") {
                omission_report::context(&args[1..])
            } else {
                cached_inspect(&args[1..], "context")
            }
        }
        "failure-review" => crate::operational_failure_entrypoint::run(&args[1..]),
        "verify" => inspect(&args[1..], print_verification),
        "summary" => cached_inspect(&args[1..], "summary"),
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
        | "partial-report"
        | "early-terminate"
        | "transition"
        | "report-close"
        | "stage9-close"
        | "report-presentation"
        | "final-close" => {
            Err(format!("작업싸이클 변경 명령 {command:?}에는 보호된 훅의 실행 허용 검증이 필요합니다")
                .into())
        }
        _ => Err(format!("지원하지 않는 싸이클 명령: {command:?}").into()),
    }
}

/// Reject known invalid submissions before consuming their protected execution authority.
pub(crate) fn validate_protected_input(args: &[String], input: &[u8]) -> CliResult<()> {
    prepare_protected_input(args, input, None).map(|_| ())
}

pub(crate) fn prepare_protected_input(
    args: &[String],
    input: &[u8],
    prepare_report: Option<&mut bool>,
) -> CliResult<Option<PreparedDispatch>> {
    if args.first().is_some_and(|command| command == "early-terminate") {
        stage3_early_termination::preflight(&args[1..], input)?;
    }
    if args.first().is_some_and(|command| command == "partial-report") {
        partial_report::preflight(&args[1..], input)?;
    }
    if args.first().is_some_and(|command| command == "transition") {
        stage_transition::preflight(&args[1..], input)?;
    } else if args.first().is_some_and(|command| command == "plan") {
        prepare_plan_append(&args[1..], input.to_vec())?;
    } else if args.first().is_some_and(|command| command == "approve" || command == "correct") {
        if !input.is_empty() {
            return Err("작업싸이클 승인·정정에는 빈 stdin이 필요합니다".into());
        }
        let decision = if args[0] == "approve" { PlanDecision::Approval } else { PlanDecision::Correction };
        prepare_plan_decision(&args[1..], decision)?;
    } else if args.first().is_some_and(|command| command == "dispatch-review") {
        // Share the execution decoder without consulting state or starting an effect.
        ody_application::services::delegated_lifecycle_service::initial_review::InitialReviewInput::decode(input)?;
    } else if args.first().is_some_and(|command| command == "recovery") {
        runtime_recovery::preflight(&args[1..], input)?;
    } else if args.first().is_some_and(|command| command == "dispatch") {
        let options = CliOptions::parse(&args[1..])?;
        let (dispatch_id, logical_agent_id) = dispatch_identity(&options)?;
        let records = open_read_only_evidence(options.required_non_blank("db")?)?
            .read_cycle(options.required_non_blank("cycle-id")?)?;
        let (state, order, _) = mutation_state(&records, options.required_non_blank("record-id")?)?;
        if records.get(order).is_none() {
            options.required_non_blank("purpose")?;
            validate_delegated_identities_are_fresh(
                DelegatedAttempt::from_active(state)?,
                dispatch_id,
                logical_agent_id,
                &records[..order],
            )?;
            if let Some(started) = prepare_report
                && state.attempt().is_some_and(|a| a.stage() == CanonicalStage::ReportClose)
            {
                *started = true;
                return Ok(Some(prepare_dispatch(&options, &records, || Ok(input.to_vec()))?));
            }
            if state.attempt().is_some_and(|a| a.stage() == CanonicalStage::Verification) {
                let text = std::str::from_utf8(input)?;
                let authority = ControlBoundaryService::recovery_authority_from_snapshot(&records[..order])?;
                let project = Path::new(authority.repository_root());
                crate::verification_entrypoint::diagnostics::dispatch_preparation(
                    project, options.required_non_blank("db")?, &records[..order], || {
                        let captured = ody_project_system::verification_inputs::prepare_request_for_attempt(
                            text, project, options.required_non_blank("cycle-id")?,
                            DelegatedAttempt::from_active(state)?.sequence().get(),
                        )?;
                        Ok(selective_verification::preflight(&captured, &records[..order])?)
                    })?;
            }
        }
    }
    Ok(None)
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
        "partial-report" => partial_report::submit(operation_args, exact_input),
        "early-terminate" => stage3_early_termination::submit(operation_args, exact_input),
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

pub(crate) fn prepare_recovery_observation(args:&[String],input:&[u8],origin:&str,session:&str)->CliResult<Option<crate::codex_hook_entrypoint::PreparedRecoveryObservation>> {
    if args.first().is_none_or(|command|command!="recovery"){return Ok(None);}
    runtime_recovery::prepare_observation(&args[1..],input,origin,session)
}

pub(crate) fn run_prepared_recovery(args:&[String],input:Vec<u8>,prepared:&crate::codex_hook_entrypoint::PreparedRecoveryObservation)->CliResult<runtime_recovery::DeferredRecoveryOutput> {
    if args.first().is_none_or(|command|command!="recovery"){return Err("준비된 복구로 다른 명령을 실행할 수 없습니다".into());}
    stage_transition::reconcile_before_operation(&args[1..])?;
    runtime_recovery::submit_prepared(&args[1..],input,prepared)
}

fn require_empty_input(input: Vec<u8>) -> CliResult<()> {
    if input.is_empty() {
        Ok(())
    } else {
        Err("입력 본문을 받지 않는 보호된 싸이클 변경에 표준 입력 바이트가 전달됐습니다".into())
    }
}

fn status(args: &[String]) -> CliResult<()> {
    status_to(args, &mut io::stdout().lock())
}

pub(crate) fn status_to(args: &[String], writer: &mut impl Write) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "repo-root", "format", "known-work-input-sha256", "read-session", "read-boundary"])?;
    let actionable = match options.value("format") {
        None | Some("full") => false,
        Some("actionable") => true,
        Some(_) => return Err("cycle status format은 actionable 또는 full이어야 합니다".into()),
    };
    let known_work_input = options.value("known-work-input-sha256");
    if let Some(hash) = known_work_input {
        if !actionable || hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("known-work-input-sha256에는 actionable 형식과 64-hex 다이제스트가 필요합니다".into());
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
        .map(|root| root.to_str().ok_or("저장소 루트는 유효한 UTF-8이어야 합니다"))
        .transpose()?;
    if let Some(root) = repository_root {
        if let Some((user_requested, detail)) = crate::project_report_entrypoint::terminal_control(Path::new(root), cycle_id)? {
            let output = serde_json::json!({"cycle_id":cycle_id,
                "terminal_control":true,"status":if user_requested { "interrupted" } else { "failed" },
                "detail":detail,"next_operation":{"kind":"terminated","new_execution_allowed":false},
                "canonical_completion":"not_implied","external_cancellation":"unconfirmed"});
            writeln!(writer, "{output}")?;
            return Ok(());
        }
    }
    let executable = canonical_executable()?;
    let context = RenderContext { executable: &executable, database, repository_root };
    // A pre-effect rejection changes the trace without advancing the canonical
    // head. Use the same indexed read for the cache version and the advice.
    let rejection = repository_root.and_then(|root| RejectedOperation::latest(Path::new(root), cycle_id));
    let reuse = (|| -> CliResult<Option<crate::read_reuse::Delivery>> {
        let (Some(root),Some(session),Some(boundary))=(repository_root,options.value("read-session"),options.value("read-boundary")) else {return Ok(None)};
        let head=ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(database)?.read_head(cycle_id)?.ok_or("status에 헤드가 없습니다")?;
        let mut version=format!("{:?}:{}",head,crate::read_reuse::external_version(Path::new(root),cycle_id)?);
        if let Some(rejected) = &rejection {
            version.push_str(&format!(":failure-review-v1:{}:{executable}", rejected.id));
        }
        Ok(Some(crate::read_reuse::Delivery::prepare(Path::new(root),session,boundary,
            serde_json::json!({"kind":"cycle-status","cycle":cycle_id,"actionable":actionable,"known_work_input":known_work_input,"spawn_settings_version":1}),version)?))
    })().unwrap_or_else(|error|{eprintln!("Ody 조회 재사용 생략: {error}");None});
    if let Some(cache)=&reuse {
        match cache.replay(writer) {Ok(true)=>return Ok(()),Ok(false)=>{},Err(error)=>eprintln!("Ody 조회 재사용 생략: {error}")}
    }
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, cycle_id)?;
    if let Some(known_hash) = known_work_input {
        let mut output = Vec::new();
        let reusable = write_snapshot_status(&snapshot, cycle_id, context, actionable, reuse.as_ref(), rejection.as_ref(), &mut output)?;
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
        let output=format!("{value}\n");
        crate::read_reuse::deliver(reuse.as_ref().filter(|_| reusable), output.as_bytes(), writer)?;
        Ok(())
    } else {
        let mut output=Vec::new();
        let reusable = write_snapshot_status(&snapshot, cycle_id, context, actionable, reuse.as_ref(), rejection.as_ref(), &mut output)?;
        crate::read_reuse::deliver(reuse.as_ref().filter(|_| reusable), &output, writer)?;
        Ok(())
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
        Some(_) => return Err("cycle prompt 형식은 reference 또는 fields여야 합니다".into()),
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
    delivery: Option<&crate::read_reuse::Delivery>,
    rejection: Option<&RejectedOperation>,
    writer: &mut impl Write,
) -> CliResult<bool> {
    let contract = NextOperationService::project_snapshot(cycle_id, snapshot)?;
    let contract = if let Some(bootstrap_root) = context.repository_root {
        crate::codex_hook_entrypoint::constrain_next_operation_from_snapshot(
            contract,
            Path::new(bootstrap_root),
            snapshot, None,
        )?
    } else {
        contract
    };
    let review = rejection
        .filter(|rejected| rejected.is_current(snapshot, &contract))
        .zip(context.repository_root)
        .map(|(rejected, root)| rejected.guidance(Path::new(context.executable), Path::new(root)));
    let next_operation = if actionable {
        let mut value = crate::next_operation_renderer::actionable_value(&contract, context)?;
        if let Some(key) = delivery.and_then(|delivery| delivery.guidance_key(&value)) {
            value["guidance_sha256"] = key.into();
        }
        if let Some(preparation) = contract.preparation() {
            value["prepared_instruction"]["fields"] = prompt_fields(preparation.exact_prompt())?;
            value["prepared_instruction"]["review_instruction"] = serde_json::json!(
                "dispatch-review 전에 이 정본 필드를 검토하세요. 이 필드는 이 \
                 스냅샷에서 가져온 것입니다. 이 내용을 사용할 수 있으면 별도의 프롬프트 조회는 필요하지 않습니다. \
                 위임 작업자는 여전히 자신의 프롬프트 파일 전체를 읽어야 합니다."
            );
            if let Some(reference) = value["prepared_instruction"]["material"]["prompt_file"].as_object_mut() {
                reference["read_instruction"] = serde_json::json!(
                    "루트 검토에는 이 응답의 prepared_instruction.fields를 사용하세요. \
                     위임 작업자를 위해 이 정확한 파일 참조를 유지하세요."
                );
            }
        }
        if let Some(review) = review {
            value["failure_review"] = review;
        }
        value.to_string()
    } else {
        let rendered = render_next_operation(&contract, context);
        if let Some(review) = review {
            let mut value: serde_json::Value = serde_json::from_str(&rendered)?;
            value["failure_review"] = review;
            value.to_string()
        } else {
            rendered
        }
    };
    writeln!(
        writer,
        "{{\"cycle_id\":{},\"row_count\":{},\"state\":{},\"next_operation\":{}}}",
        json_string(contract.cycle_id()),
        contract.snapshot_head_order(),
        json_string(&format!("{:?}", contract.current_state())),
        next_operation,
    )?;
    // A user can edit the model selection without changing the canonical cycle head.
    Ok(contract.launch().is_none())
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
        if contract.launch().is_some() && let Some(stage) = contract.current_stage() {
            let (key, selection) = crate::next_operation_renderer::spawn_selection(
                bootstrap_root, stage.number());
            output[key] = selection;
        }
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

fn cached_inspect(args: &[String], kind: &str) -> CliResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "read-session", "read-boundary"])?;
    let database = options.required_non_blank("db")?;
    let cycle = options.required_non_blank("cycle-id")?;
    let root = inferred_status_bootstrap_root(Path::new(database), cycle)?;
    if let Some(root) = &root {
        if let Some((user, detail)) = crate::project_report_entrypoint::terminal_control(root, cycle)? {
            writeln!(io::stdout().lock(), "{}", serde_json::json!({"cycle_id":cycle,
                "terminal_control":true,"status":if user {"interrupted"} else {"failed"},
                "detail":detail,"new_execution_allowed":false}))?;
            return Ok(());
        }
    }
    let reuse = (|| -> CliResult<Option<crate::read_reuse::Delivery>> {
        let (Some(root), Some(session), Some(boundary)) = (&root, options.value("read-session"), options.value("read-boundary")) else { return Ok(None) };
        let head = ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(database)?.read_head(cycle)?.ok_or("조회에 최신 기록이 없습니다")?;
        Ok(Some(crate::read_reuse::Delivery::prepare(root, session, boundary,
            serde_json::json!({"kind":kind,"cycle":cycle}), format!("{:?}:{}",head,crate::read_reuse::external_version(root,cycle)?))?))
    })().unwrap_or_else(|error| {eprintln!("Ody 조회 재사용 생략: {error}");None});
    if let Some(cache) = &reuse { match cache.replay(&mut io::stdout().lock()) {
        Ok(true) => return Ok(()), Ok(false) => {}, Err(error) => eprintln!("Ody 조회 재사용 생략: {error}")
    }}
    let output = if kind == "summary" { crate::cycle_summary::read(Path::new(database),cycle)?.to_json() }
        else { context_json(database,cycle)? };
    let output = format!("{output}\n");
    crate::read_reuse::deliver(reuse.as_ref(), output.as_bytes(), &mut io::stdout().lock())?;
    Ok(())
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
                    ody_report_runtime::project_cycle_catalog_reader::ProjectCycleCatalogReader::open(bootstrap_root)?.with_terminal_control_reader(crate::project_report_entrypoint::terminal_control)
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
        let previous = previous.expect("checked as present");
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
                    .expect("new or delegated judgment has a semantic subject")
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
    let (database, cycle_id, source, link) = prepare_plan_decision(args, decision)?;
    let control = open_control(&database)?;
    let appended = match decision {
        PlanDecision::Approval => control.resume_approval(&cycle_id, source, &link)?,
        PlanDecision::Correction => control.resume_correction(&cycle_id, source, &link)?,
    };
    let receipt = appended.receipt();
    print_receipt(&cycle_id, receipt);
    Ok(ProtectedMutationOutcome::from_receipt(receipt))
}

/// Same read-only preparation at preflight and immediately before the service append.
fn prepare_plan_decision(
    args: &[String],
    decision: PlanDecision,
) -> CliResult<(String, String, CanonicalSourceEnvelope, PlanAuthorityLink)> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["db", "cycle-id", "record-id", "revision", "approved-scope"])?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let record_id = options.required_non_blank("record-id")?;
    let revision = options.required_non_blank("revision")?;
    let approved_scope = options.required_non_blank("approved-scope")?;
    let kind = match decision {
        PlanDecision::Approval => CanonicalSourceKind::UserApproval,
        PlanDecision::Correction => CanonicalSourceKind::UserBoundary,
    };
    let records = open_read_only_evidence(database)?.read_cycle(cycle_id)?;
    let (_, order, _) = mutation_state(&records, record_id)?;
    let prefix = &records[..order];
    let source = if let Some(existing) = records.get(order) {
        nondelegated_replay_source(existing, record_id, cycle_id,
            CanonicalStage::UserApproval, CanonicalRole::User, kind,
            existing.source().payload().to_vec())?
    } else {
        let pending = resolve_settled_control_suffix(prefix)?.semantic_subject();
        if pending.action().is_some()
            || pending.source().stage() != CanonicalStage::UserApproval
            || pending.source().role() != CanonicalRole::User
            || pending.source().kind() != CanonicalSourceKind::UserBoundary
        {
            return Err("작업 주기 승인에는 실제 대기 중인 사용자 프롬프트가 필요합니다".into());
        }
        let [wait_id, plan_id] = pending.source().related_source_record_ids() else {
            return Err("대기 중인 사용자 프롬프트는 해당 대기 판정과 계획을 식별해야 합니다".into());
        };
        source(record_id, cycle_id, CanonicalStage::UserApproval, CanonicalRole::User, kind,
            pending.source().captured_at().to_owned(), pending.source().runtime().clone(),
            vec![wait_id.clone(), plan_id.clone(), pending.source().record_id().to_owned()],
            pending.source().payload().to_vec())?
    };
    let plan_id = source.related_source_record_ids().get(1)
        .ok_or("작업 주기 승인에는 영속 저장된 오케스트라 계획이 필요합니다")?;
    let link = PlanAuthorityLink::new(plan_id, revision, approved_scope)?;
    let ingress = match decision {
        PlanDecision::Approval => UserIngressKind::Approval,
        PlanDecision::Correction => UserIngressKind::Correction,
    };
    ControlBoundaryService::validate_plan_decision_from_snapshot(cycle_id, &source, ingress, &link, &records)?;
    Ok((database.to_owned(), cycle_id.to_owned(), source, link))
}


#[allow(clippy::too_many_lines)]
fn reserve_dispatch_with(
    args: &[String],
    read_work_input: impl FnOnce() -> CliResult<Vec<u8>>,
) -> CliResult<ProtectedMutationOutcome> {
    let options = CliOptions::parse(args)?;
    let records = open_read_only_evidence(options.required_non_blank("db")?)?
        .read_cycle(options.required_non_blank("cycle-id")?)?;
    prepare_dispatch(&options, &records, read_work_input)?.commit()
}

pub(crate) struct PreparedDispatch {
    database: String,
    root: Option<std::path::PathBuf>,
    state: CycleState,
    order: u64,
    source: CanonicalSourceEnvelope,
    injection: CompleteDelegatedInjection,
    reporter: Option<(crate::project_report_entrypoint::ReporterDispatchInput, CanonicalAnchorV1)>,
}

impl PreparedDispatch {
    pub(crate) fn validate_before_effect(&self) -> CliResult<()> {
        let (report, expected) = self.reporter.as_ref().ok_or("준비된 보고서가 없습니다")?;
        if expected.cycle_order() != self.order
            || expected.after_state_hash() != ody_domain::canonical_evidence::CycleStateFingerprint::of(self.state).digest()
        {
            return Err("준비된 보고서가 정식 기준점과 다릅니다".into());
        }
        validate_report_head(Path::new(&self.database), self.source.cycle_id(), expected)?;
        report.check_history(self.root.as_deref().ok_or("보고서 루트가 없습니다")?, false)?;
        Ok(())
    }

    pub(crate) fn commit(self) -> CliResult<ProtectedMutationOutcome> {
        let result = self.reserve()?;
        result.emit(&mut io::stdout().lock())?;
        Ok(result.outcome())
    }

    pub(crate) fn reserve(self) -> CliResult<CommittedDispatch> {
        if let Some((report, _)) = &self.reporter {
            if report.needs_reconciliation() {
                stage_transition::reconcile_before_operation(&[
                    "--db".into(),
                    self.database.clone(),
                    "--cycle-id".into(),
                    self.source.cycle_id().into(),
                ])?;
                report.check_history(self.root.as_deref().ok_or("보고서 루트가 없습니다")?, true)?;
            }
            report.file.publish()?;
        }
        let appended = open_delegated(&self.database)?.reserve_dispatch(
            self.state,
            self.order,
            self.source,
            self.injection,
        )?;
        Ok(CommittedDispatch { appended, root: self.root })
    }
}

fn validate_report_head(database: &Path, cycle: &str, expected: &CanonicalAnchorV1) -> CliResult<()> {
    let (records, digests) =
        ody_evidence_db::CanonicalEvidenceStoreFactory.load_report_cycle(database, cycle)?;
    let head = records.last().ok_or("보고서 위임 헤드가 없습니다")?;
    if head.order().get() != expected.cycle_order()
        || head.source().record_id() != expected.record_id()
        || head.after_state().digest() != expected.after_state_hash()
        || head.source().envelope_hash() != expected.envelope_hash()
    {
        return Err("준비 후 보고서 위임 헤드가 변경되었습니다".into());
    }
    if digests.last() != Some(&expected.prefix_digest()) {
        return Err("보고서 위임의 정식 기록 접두 구간이 변경되었습니다".into());
    }
    Ok(())
}

/// The canonical receipt exists even if the caller disconnects before receiving its prompt.
pub(crate) struct CommittedDispatch {
    appended: ody_application::services::delegated_lifecycle_service::DispatchReservationAppend,
    root: Option<std::path::PathBuf>,
}

impl CommittedDispatch {
    pub(crate) fn outcome(&self) -> ProtectedMutationOutcome {
        ProtectedMutationOutcome::from_receipt(self.appended.receipt())
    }

    pub(crate) fn emit(&self, writer: &mut impl Write) -> CliResult<()> {
        let injection = self.appended.reservation().injection();
        write_dispatch_reservation(injection.cycle_id(), injection, &self.appended.receipt(), self.root.as_deref(), writer)?;
        writer.flush()?;
        Ok(())
    }
}

fn report_contract_version(
    basis: &StoredCanonicalSource,
    prefix: &[StoredCanonicalSource],
) -> Stage9ReporterContractVersion {
    if ody_application::services::partial_report::is_record(basis) {
        Stage9ReporterContractVersion::V11
    } else if matches!(basis.action(), Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::AcceptedIncompleteForReport)
    {
        Stage9ReporterContractVersion::V10
    } else if prefix.iter().any(ody_application::services::stage_transition::is_record) {
        Stage9ReporterContractVersion::V9
    } else {
        Stage9ReporterContractVersion::V8
    }
}

fn dispatch_identity(options: &CliOptions) -> CliResult<(&str, &str)> {
    options.ensure_only(&[
        "db",
        "cycle-id",
        "record-id",
        "dispatch-id",
        "logical-agent-id",
        "purpose",
        "repo-root",
    ])?;
    let dispatch_id = options.required_non_blank("dispatch-id")?;
    let logical_agent_id = options.required_non_blank("logical-agent-id")?;
    if !is_codex_agent_name(logical_agent_id) {
        return Err(
            "--logical-agent-id에는 영문 소문자, 숫자, 밑줄만 사용할 수 있습니다".into()
        );
    }
    Ok((dispatch_id, logical_agent_id))
}

fn prepare_dispatch(
    options: &CliOptions,
    records: &[StoredCanonicalSource],
    read_work_input: impl FnOnce() -> CliResult<Vec<u8>>,
) -> CliResult<PreparedDispatch> {
    let (dispatch_id, logical_agent_id) = dispatch_identity(options)?;
    let database = options.required_non_blank("db")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    let bootstrap_root = prompt_bootstrap_root(options, database, cycle_id)?;
    let record_id = options.required_non_blank("record-id")?;
    let (state, order, captured_at) = mutation_state(records, record_id)?;
    let prefix = &records[..order];
    let attempt = DelegatedAttempt::from_active(state)?;
    if let Some(stored) = records.get(order) {
        let injection = stored_dispatch_injection(stored.source())?;
        if options.value("purpose").is_some_and(|purpose| purpose != injection.purpose()) {
            return Err("--purpose가 저장된 위임 목적과 다릅니다".into());
        }
        return Ok(PreparedDispatch {
            database: database.into(),
            root: bootstrap_root,
            state,
            order: order as u64,
            source: stored.source().clone(),
            injection,
            reporter: None,
        });
    }
    let purpose = options.required_non_blank("purpose")?;
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(prefix)?;
    let turn_id = durable_root_turn(prefix, &authority)?;
    let partial_basis = if attempt.stage() == CanonicalStage::ReportClose {
        let basis = ody_application::services::stage_transition::report_verification_basis(prefix)?;
        if ody_application::services::partial_report::is_record(basis) {
            Some((basis, ody_application::services::partial_report::decode(basis.source())?))
        } else { None }
    } else { None };
    let injection_authority = if let Some((basis, data)) = &partial_basis {
        ody_domain::canonical_delegation::DelegatedInjectionAuthority::ReportOnly {
            report_entry_record_id: basis.source().record_id().into(), intake_record_id: data.intake.record_id.clone(),
            approved: ody_application::services::partial_report::approved_authority(data, prefix)?,
        }
    } else {
        let plan_record = prefix.iter().rev().find(|r| r.source().kind() == CanonicalSourceKind::OrchestraPlan)
            .ok_or("작업싸이클 위임에는 영구 저장된 오케스트라 계획이 필요합니다")?;
        let plan = DelegatedPlanAuthority::decode(plan_record.source().payload())?;
        let approval_record = prefix.iter().rev().find(|r| r.source().kind() == CanonicalSourceKind::UserApproval)
            .ok_or("작업싸이클 위임에는 영구 저장된 사용자 승인이 필요합니다")?;
        let approval = approval_authority(approval_record)?;
        ody_domain::canonical_delegation::DelegatedInjectionAuthority::Approved(
            ody_domain::canonical_delegation::ApprovedDelegationAuthority {
                approved_scope: approval.approved_scope().into(), approval_evidence_record_id: approval_record.source().record_id().into(),
                orchestra_plan: plan.orchestra_plan().into(), orchestra_plan_revision: plan.orchestra_plan_revision().into(),
                orchestra_plan_record_id: plan_record.source().record_id().into(),
            })
    };
    let previous = prefix
        .iter()
        .rev()
        .find(|record| matches!(record.action(), Some(PersistedCycleAction::Judgment(_))))
        .ok_or("작업싸이클 위임에는 이전 판단이 필요합니다")?;
    let Some(PersistedCycleAction::Judgment(previous_action)) = previous.action() else {
        return Err("작업싸이클 위임에는 영구 저장된 이전 판단이 필요합니다".into());
    };
    let reporter_basis = (attempt.stage() == CanonicalStage::ReportClose)
        .then(|| ody_application::services::stage_transition::report_verification_basis(prefix))
        .transpose()?;
    let reporter_contract_version =
        reporter_basis.map(|basis| report_contract_version(basis, prefix));
    let mut reporter = None;
    let caller_stage_work_input = if attempt.stage() == CanonicalStage::ReportClose {
        let project_roots = crate::project_context::resolve_project_roots(
            options.required_non_blank("repo-root")?,
        )?;
        let bootstrap_root = project_roots.bootstrap_root().as_path();
        let project_root = project_roots.project_root().as_path();
        require_exact_cycle_database(bootstrap_root, cycle_id, Path::new(database))?;
        let project_text = project_root.to_str().ok_or("보고서 프로젝트 루트가 유효한 UTF-8이 아닙니다")?;
        if authority.repository_root() != project_text {
            return Err("보고서 저장소 루트가 영구 저장된 작업싸이클 권한 근거와 다릅니다".into());
        }
        let stage8_cutoff_record = reporter_basis.ok_or("9단계 보고 담당 위임에 선택된 보고 근거가 없습니다")?;
        let stage8_cutoff = stored_anchor(database, cycle_id, stage8_cutoff_record)?;
        let selected_version = reporter_contract_version
            .ok_or("9단계 보고 담당 위임에 선택된 계약 버전이 없습니다")?;
        let report = crate::project_report_entrypoint::plan_reporter_dispatch(
            bootstrap_root,
            project_root,
            cycle_id,
            attempt.sequence(),
            &stage8_cutoff,
            selected_version,
        )?;
        let handoff = &report.file.handoff;
        let expected_format = stage9_reporter_declaration(selected_version).0;
        if handoff.reporter_contract_version() != selected_version
            || handoff.format_identifier() != expected_format
        {
            return Err(
                "9단계 보고 담당 인계가 선택된 계약 버전과 다릅니다".into()
            );
        }
        let stage_work_input = handoff.stage_work_input().to_owned();
        let head = prefix.last().ok_or("보고서 위임 헤드가 없습니다")?;
        let anchor = if head.order() == stage8_cutoff_record.order() {
            stage8_cutoff
        } else {
            stored_anchor(database, cycle_id, head)?
        };
        reporter = Some((report, anchor));
        stage_work_input
    } else {
        let stage_work_input = String::from_utf8(read_work_input()?)
            .map_err(|_| "작업싸이클 위임의 stdin은 정확한 UTF-8 작업 입력이어야 합니다")?;
        if stage_work_input.trim().is_empty() {
            return Err("작업싸이클 위임의 stdin은 공백뿐이어서는 안 됩니다".into());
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
            let captured = ody_project_system::verification_inputs::prepare_request_for_attempt(
                &caller_stage_work_input, project, cycle_id, attempt.sequence().get(),
            )?;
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
        reporter
            .as_ref()
            .map(|(report, _)| &report.file.handoff)
            .ok_or("9단계 보고 담당 위임에 고정된 인계 자료가 없습니다")?
            .format_identifier()
            .to_owned()
    } else if attempt.stage() == CanonicalStage::Correction {
        caller_stage_work_input
    } else {
        stage_work_input.clone()
    };
    let (expected_output, cautions, key_information, success_criteria, stop_criteria) =
        delegated_execution_contract(attempt.stage(), reporter_contract_version)?;
    let independent_checks = attempt.stage() == CanonicalStage::Verification
        && serde_json::from_str::<serde_json::Value>(&stage_work_input).ok()
        .is_some_and(|v| v["managed"]["definition"]["version"] == 3);
    let stop_criteria = if independent_checks {
        "실제 FAIL을 각각 보존하세요. 전체 입력과 검사별 입력이 변경되지 않았고 실행 종료가 확인된 뒤에만 독립적인 선택 검사를 계속하세요. 선언된 requires_success, 준비 불가, 제외 사항 또는 미확정 선행 조건은 이에 의존하는 검사만 차단합니다. 효과 미확정, 공통 입력 변경, 실제 철회 또는 검토된 입력 변경이 있으면 새 실행을 중지하세요. 독립적인 선택 검사 중 실행 가능한 검사가 남아 있는 동안에는 예약을 반복하거나 봉인하지 마세요."
    } else { stop_criteria };
    let expected_output = if attempt.stage() == CanonicalStage::Verification
        && selective_verification::is_declared(&stage_work_input) {
        selective_verification::output_contract(&stage_work_input)?.ok_or("선언된 검증 출력이 없습니다")?
    } else if attempt.stage() == CanonicalStage::Correction
        && stage_work_input.starts_with("XAVI_STAGE7_WORK_INPUT_V2\n") {
        ody_domain::canonical_delegation::STORED_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT_V4
    } else { expected_output };
    let stored_output;
    let expected_output = if attempt.stage() == CanonicalStage::Verification
        && selective_verification::managed::is_managed(&stage_work_input) {
        stored_output = format!("{expected_output}\n{}", ody_domain::canonical_delegation::STORED_STAGE8_RESULT_DIRECTIVE);
        stored_output.as_str()
    } else { expected_output };
    let shared_starter = bootstrap_root.as_deref()
        .or_else(|| Path::new(authority.repository_root()).parent())
        .ok_or("위임받은 작업자의 ProjectRoot에 BootstrapRoot가 없습니다")?.join("starter.md");
    let cautions = format!(
        "{cautions}; {}#shared-agent-guidance와 role_starter_path/현재 작업 전체를 읽으세요. \
         루트 전용 starter/00-05 시작 절차를 읽는 것이 아닙니다. 명령 대기, 출력 \
         처리 및 요청된 문서 범위는 해당 문서가 규정합니다. 제품 셸 명령은 cd로 \
         ProjectRoot로 이동하며 시작해야 합니다. 호스트 Bash 훅은 workdir을 생략할 수 있습니다. Ody 문서는 절대 경로로 읽으세요. \
         제공된 공식 Ody argv는 단독으로 호출하세요. Ody DB, 지시/반환, 보고서 \
         및 검증 기록은 허가된 작업을 사용하여 BootstrapRoot에 보관하세요.",
        shared_starter.display(),
    );
    let cautions = if ody_application::services::stage_transition::is_record(previous) {
        let transition = ody_application::services::stage_transition::decode(previous.source())?;
        format!("{cautions}; {}", ody_application::services::stage_transition::instruction_context(&transition)?)
    } else { cautions };
    let cautions = if matches!(attempt.stage(), CanonicalStage::Implementation | CanonicalStage::Correction) {
        let root = bootstrap_root.as_deref().or_else(|| Path::new(authority.repository_root()).parent())
            .ok_or("코드 근거용 ProjectRoot에 상위 BootstrapRoot가 없습니다")?;
        let executable = crate::project_context::current_executable()?;
        let capture = serde_json::json!([executable, "code-evidence", "capture", "--repo-root", root,
            "--injection-record-id", record_id, "--input-json", "<JSON 배열: {path:ProjectRoot-relative,intent:modify|create|delete}>"]);
        let seal = serde_json::json!([executable, "code-evidence", "seal", "--repo-root", root,
            "--injection-record-id", record_id, "--input-json", "<JSON 배열: {path,reason,language}, 변경된 모든 캡처 파일에 대해>"]);
        format!("{cautions}; 편집 전에는 capture_argv={capture}를, 편집 후에는 seal_argv={seal}를 사용하세요. \
            이 정확한 Ody 명령을 cd/리다이렉션/환경 래퍼 없이 직접 사용하세요. \
            범위 훅은 이 공식 작업을 프로젝트 명령과 별도로 검증합니다. \
            seal 성공 후에는 뒤에 줄바꿈이나 설명을 붙이지 말고 정확한 짧은 참조만 반환하세요. \
            경로는 BootstrapRoot/project 기준 상대 경로입니다(다른 project/ 접두사를 추가하지 마세요). \
            modify/delete에는 기존 파일이 필요하며 create에는 최초 capture 시 파일이 없어야 합니다. \
            편집 전에 반환된 resolved_path, exists 및 최초 변경 전 sha256을 확인하세요. \
            후속 작업에서도 최초 변경 전 상태를 보존하고 누락된 근거를 다시 만들어 쓰지 마세요. {}",
            crate::code_evidence_entrypoint::FILE_EVIDENCE_GUIDANCE)
    } else { cautions };
    let cautions = if matches!(attempt.stage(), CanonicalStage::Review | CanonicalStage::Correction) {
        let root = bootstrap_root.as_deref().or_else(|| Path::new(authority.repository_root()).parent())
            .ok_or("검토용 ProjectRoot에 상위 BootstrapRoot가 없습니다")?;
        let executable = crate::project_context::current_executable()?;
        let read = serde_json::json!([executable, "code-evidence", "read", "--repo-root", root,
            "--record-id", "<evidence_record_id: 제공된 구현/수정 반환에 있는 값>"]);
        format!("{cautions}; code_evidence_read_argv={read}; 제공된 이 절대 경로 실행파일을 \
            cd/환경/리다이렉션 래퍼나 명령 이름 탐색 없이 직접 사용하세요. \
            저장된 구현 반환의 근거 레코드 바인딩만 교체하고, 실제 변경 덩어리를 검사할 때는 \
            --path <정확한 변경 경로>를 추가하세요")
    } else { cautions };
    let cautions = if attempt.stage() == CanonicalStage::Correction {
        let work = ody_application::services::stage_report_evidence_decoder::decode_stage7_work_input(&stage_work_input)?;
        let id = work.correction_source().return_record_id();
        let record = prefix.iter().find(|record| record.source().record_id() == id)
            .ok_or("확정된 수정 반환이 검증된 기록 접두 구간에 없습니다")?;
        let evidence = serde_json::json!({"source":{"record_id":id,
            "source_ref":record.source().source_ref(),"sha256":record.source().payload_hash().to_string()},
            "text":std::str::from_utf8(record.source().payload())?});
        format!("{cautions}; correction_evidence={evidence}; 수정 전에 이 정확한 지적 사항 또는 실패한 검사와 그 원문 근거를 읽으세요. 현재 타입 지정 correction_source가 계속 권한 근거입니다")
    } else { cautions };
    let cautions = if attempt.stage() == CanonicalStage::Verification {
        use ody_application::services::control_boundary_service::{
            VERIFICATION_EVIDENCE_PATH_CONTRACT, VERIFICATION_RUNTIME_PATH_CONTRACT,
            verification_runtime_directories,
        };
        let work = serde_json::from_str::<serde_json::Value>(&stage_work_input).ok();
        let runtime_bootstrap = bootstrap_root.as_deref()
            .or_else(|| Path::new(authority.repository_root()).parent())
            .ok_or("검증용 ProjectRoot에 상위 BootstrapRoot가 없습니다")?;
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
            runtime_bootstrap.to_str().ok_or("BootstrapRoot가 유효한 UTF-8이 아닙니다")?,
            cycle_id,
            attempt.sequence().get(),
        ))?;
        let evidence_prefix = format!(".xavi/validation/{cycle_id}/stage8-attempt{}/", attempt.sequence());
        let evidence_names = serde_json::to_string(&verification_files.iter()
            .map(|path| path.strip_prefix(&evidence_prefix).unwrap_or(path)).collect::<Vec<_>>())?;
        let managed = selective_verification::managed::is_managed(&stage_work_input);
        let evidence_contract = if managed {
            "관리형 검증 증거 선언은 정확히 지정된 파일을 읽을 권한을 부여하며, 실행 출력은 공식 러너만 작성합니다. 이 선언은 위임 작업자가 러너 외부에서 mkdir, 리디렉션, Add File 또는 제품 준비를 수행할 권한을 부여하지 않습니다."
        } else { VERIFICATION_EVIDENCE_PATH_CONTRACT };
        let preparation_contract = if managed {
            "실행기는 선언된 런타임 디렉터리를 만들고 출력을 캡처합니다. 실행 전에 작업 입력의 선행 산출물, 담당 역할/단계, 완료 근거 및 호스트 요구 사항을 읽으세요. 제품 준비는 권한이 있는 Implementation/Correction 역할이 이미 완료했거나, 등록된 전체 검사의 일부로 명시적으로 검토되어 있어야 합니다. 준비 작업만을 품질 PASS로 등록하지 마세요. 선행 조건이 누락되면 루트 검토와 보고를 위해 UNRUN 및 구체적인 누락 조건을 보존하세요. 8단계는 앞 단계의 제품 작업을 수행해서는 안 됩니다. 수정 권한을 얻으려고 실패한 검사를 만들어 내지 마세요."
        } else {
            "첫 명령 전에 선언된 TMPDIR을 만들고 호출자가 명시한 runtime_paths 환경을 보존하세요. 현재 검증 작업자는 정확히 현재 시도에 선언된 임시/런타임 디렉터리와 선언된 근거 파일의 상위 디렉터리를 준비할 수 있습니다. 새 파일은 verification_evidence_files에만 만드세요. 직접 캡처하여 원시 바이트를 보존하고 기존 근거를 절대 덮어쓰지 마세요."
        };
        format!(
            "{cautions}; {key_information}; 구체적인 execution_environment: {environment}; \
             환경 표시만으로 경로 접근 권한이 부여되지는 않습니다. {evidence_contract} \
             현재 근거 디렉터리 기준 상대 경로로 표시한 유효 verification_evidence_files: {evidence_names}; \
             설명에 출력 파일명이 있어도 목록이 비어 있으면 선언된 Ody 근거 파일은 없습니다. \
             {VERIFICATION_RUNTIME_PATH_CONTRACT} \
             유효한 Ody 런타임 디렉터리의 BootstrapRoot 기준 상대 경로: {runtime_directories}; \
             {preparation_contract} 제품 출력에는 승인된 작업 입력의 경로를 사용합니다. \
             현재 검증 근거 디렉터리의 BootstrapRoot 기준 상대 경로: \
             .xavi/validation/{cycle_id}/stage8-attempt{}/; JSON 데이터 인수는 데이터이지 파일시스템 경로가 아닙니다. \
             첫 필수 명령 전에 사용자가 명시한 제외 사항을 현재 작업 입력 및 실제 명령 분기와 대조하세요. \
             제외된 효과를 요청하거나 수행하지 마세요. OS 동의, 호스트 샌드박스 권한 및 \
             알려진 TCP 리스너/네트워크 의존성을 구분하세요. 포함된 검사에 필요한 호스트 권한은 \
             기존 허가가 정확한 현재 호출을 포함하지 않는 경우에만 최초 시작 전에 받으세요. \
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
            .ok_or("검증에 필요한 BootstrapRoot가 없습니다")?;
        let run = serde_json::json!([executable,"verification","run","--repo-root",root,
            "--injection-record-id",record_id,"--check-id","<선택된 검사 ID>"]);
        let result = serde_json::json!([executable,"verification","result","--repo-root",root,
            "--injection-record-id",record_id,"--scope","<관측된 검사 범위>","--limitations","<실제 한계>"]);
        let status = serde_json::json!([executable,"verification","status","--repo-root",root,"--run-id","<반환된 run_id>"]);
        let read_evidence = serde_json::json!([executable,"verification","read-evidence","--repo-root",root,
            "--run-id","<반환된 run_id>","--path","<정확히 선언된 파일 또는 검사 출력 파일>"]);
        let read_result = serde_json::json!([executable,"verification","read-result","--repo-root",root,"--cycle-id",cycle_id,
            "--injection-record-id",record_id,"--offset","0","--max-bytes","4096"]);
        let review = serde_json::json!([executable,"verification","review-inputs","--repo-root",root,"--injection-record-id",record_id]);
        let failure_policy = if independent_checks {
            "definition.version=3: requires_success는 성공해야 하는 선행 검사를 지정하며 execution_order는 선택된 실행의 순서만 정합니다. 입력이 변경되지 않은 상태에서 FAIL이 확인되면 독립 검사를 계속하세요. 차단됨/미확정/사용 불가인 검사마다 UNRUN인 이유를 설명하세요. 과거 결과의 채택은 선행 검사가 성공한 뒤에만 현재 PASS가 됩니다. 실제로 기록된 철회나 검토된 입력 변경으로 실행을 중지하는 경우가 아니면 최종 봉인 전에 실행 가능한 모든 선택 검사를 실행하세요"
        } else { "레거시 definition.version=1/2: 첫 FAIL에서 중지합니다. 나머지 선택 검사는 UNRUN입니다" };
        format!("{cautions}; MANAGED V2/V3: run_argv={run}; result_argv={result}; status_argv={status}; review_inputs_argv={review}; read_evidence_argv={read_evidence}; read_result_argv={read_result}; \
            read_evidence_argv는 기존의 완료된 실행 로그를 읽으며, 일반 tar 구성원 하나를 --member로 읽는 경우도 포함합니다. FAIL 후나 봉인 후에도 읽을 수 있습니다; \
            status artifact_read_argv로 정확한 stdout/stderr를 읽고, 제한된 크기의 페이지를 읽으려면 반환된 next_argv를 따르십시오. 읽기 오류는 실행 결과나 권한을 바꾸지 않습니다; \
            status_argv는 기존 run_id를 조회합니다. review_inputs_argv는 input-json 없이 사용하면 input-review 및 assignment_sealed/assignment_returned 상태를 읽습니다; \
            진행 상황이나 차단된 대기를 확인할 때는 이러한 조회를 사용하고, result_argv는 절대 사용하지 마십시오; \
            awaiting-input-review는 FAIL도, 봉인 요청도, 최종 반환도 아닙니다. 아직 봉인되지 않았고 반환도 하지 않은 원래의 현재 작업자만 폴링 없이 해당 검토를 기다립니다; \
            검토가 이미 완료되어 훅이 대기를 건너뛰면 즉시 review_inputs_argv를 읽으십시오; \
            followup_task 검토 알림은 깨우기 힌트일 뿐, 대체 지시가 아닙니다. 알림 본문을 권한 근거로 삼지 말고 저장된 검토를 읽으십시오. send_message는 절대 사용하지 마십시오; \
            변경이 없다는 검토 후에도 assignment_sealed=false 및 assignment_returned=false인 동안에만 기존 실행 보호 조건에 따라 원래의 아직 예약되지 않은 검사만 계속하십시오; \
            선택한 검사는 run_argv를 통해서만 execution_order 순서대로 실행하십시오. 이 프로그램이 출력 상위 디렉터리를 만들고 원시 출력을 캡처합니다; \
            내장된 명령을 별도로 실행하거나 프로그램 출력 파일을 준비하거나 덮어쓰지 마십시오. 실행 요청을 반복하면 원래 상태가 반환됩니다; \
            예약/시작 상태가 확정되지 않았다면 동일한 실행을 관찰해야 하며, 새 프로세스를 시작해서는 안 됩니다; {failure_policy}; \
            result_argv는 원래의 scope/limitations를 저장하고, 이번 시도를 봉인하며, 변경 불가능한 전체 증거를 게시한 뒤 정확히 상관관계가 연결된 짧은 참조만 반환합니다. read_result_argv는 실행 없이 저장된 바이트를 페이지별로 읽습니다. coverage/limitations에 관한 서술만 제공하십시오; \
            이 명령의 awaiting-input-review 응답은 봉인을 미루지만, 명령을 조회로 바꾸지는 않습니다. 실제 PASS/FAIL/UNRUN과 그 사유를 확정할 때만 호출하십시오; \
            봉인 후에는 더 새로운 입력이 검토를 기다리더라도 원래의 result_argv로 변경 불가능한 결과를 가져와 실제 최종 반환을 제출하십시오; \
            봉인 후에는 알림을 기다리거나 나머지 검사를 실행하지 마십시오. 루트는 반환을 판정하기 전에 새 입력을 검토해야 합니다; \
            environment_sensitive는 PASS 재사용을 제어하며 호스트 권한을 제어하지 않습니다. 작업 입력의 호스트 조건과 사용자 제외 사항을 \
            최초 시작 전에 이번 지시 주입/검사 및 정확히 제공된 run_argv에 적용하십시오; \
            완료되었거나 상태가 불확실한 예약은 호스트 권한을 변경해도 절대 다시 시작하지 않습니다; \
            definition 버전 2 및 3의 argument_bindings는 실행기가 정규 작업 주기/시도에서 해석하며, 내장된 argv를 편집하여 해석해서는 안 됩니다. 요청의 v3 definition_revision 및 coverage는 저장된 전환에 의해 고정됩니다. 제외된 요구 사항은 UNRUN으로 보존하고 하위 검사의 제한 사항을 정확히 유지하십시오. 생성된 결과는 절대 편집하지 마십시오")
    } else if attempt.stage() == CanonicalStage::Verification {
        let executable = crate::project_context::current_executable()?;
        let root = bootstrap_root.as_deref().or_else(|| Path::new(authority.repository_root()).parent())
            .ok_or("검증에 필요한 BootstrapRoot가 없습니다")?;
        let result = serde_json::json!([executable,"verification","result","--repo-root",root,
            "--injection-record-id",record_id,"--input-json","<ody.stage8-result-input.v1 JSON>"]);
        format!("{cautions}; result_argv={result}; 검사를 다시 실행하지 말고 이 읽기 전용 명령으로 최종 반환을 구성하세요. \
            입력 schema=ody.stage8-result-input.v1, scope/limitations=공백뿐이지 않은 문자열, \
            checks=[{{id,state:PASS|FAIL|UNRUN,name,method,actual_result}}], artifacts=[정확히 선언된 근거 이름 또는 부트스트랩 루트 기준 상대 경로]; \
            선택형 v1에는 실제 관측에 따른 verification={{frozen_before,frozen_after,executed}}도 필요합니다. \
            관측하지 않은 입력에 계획된 해시를 대신 사용하지 마세요. 프로그램이 상관 정보와 직접 채택 원본을 복사하고 \
            파일 해시를 계산하며 기존 반환 계약을 검증합니다. 출력을 그대로 제출하세요. \
            형식 오류는 입력 정정만 허용하며 새 실행이나 FAIL/UNRUN 대체는 절대 허용하지 않습니다")
    } else { cautions };
    let restriction_root = bootstrap_root.as_deref().or_else(|| Path::new(authority.repository_root()).parent())
        .ok_or("철회 조회에 필요한 BootstrapRoot가 없습니다")?;
    let restriction_argv = serde_json::json!([crate::project_context::current_executable()?, "delegation", "restriction",
        "--repo-root", restriction_root, "--injection-record-id", record_id]);
    let cautions = format!("{cautions}; user_withdrawal_query_argv={restriction_argv}; 저장된 철회 알림이나 효과 거부가 도착하면 \
        이 원래 할당의 제한 상태를 읽으세요. 알림 텍스트를 새 작업의 권한 근거로 삼지 마세요. \
        철회된 새 효과만 중지하고, 이미 시작된 호출과 실제 결과는 보존하며, 허용된 독립 작업은 계속하세요. \
        중단 요청, 턴 중단, 프로세스 취소 및 최종 반환은 서로 별개의 사실입니다. \
        반환한 할당을 다시 시작하거나 취소 사실을 만들어 내지 마세요. 사용자 철회의 의미는 루트만 기록합니다.");
    let injection_input = ody_domain::canonical_delegation::DelegatedInjectionData {
        cycle_id: cycle_id.to_owned(),
        dispatch_id: dispatch_id.to_owned(),
        target_role: attempt.expected_role(),
        logical_agent_id: logical_agent_id.to_owned(),
        expected_logical_parent_id: authority.root_logical_agent_id().to_owned(),
        expected_runtime_session_id: authority.runtime_session_id().to_owned(),
        expected_runtime_turn_id: turn_id.to_owned(),
        purpose: purpose.to_owned(),
        relevant_context: "현재 영구 저장된 근거와 명시적으로 선택된 지시 권한 근거".to_owned(),
        work_information,
        expected_output: expected_output.to_owned(),
        authority: injection_authority,
        stage_work_input,
        architecture_constraints: "의존성은 안쪽을 향합니다".to_owned(),
        existing_structure_constraints: "정식 SQLite v1 저장소를 재사용하세요".to_owned(),
        cautions,
        key_information: key_information.to_owned(),
        previous_judgment_record_id: previous.source().record_id().to_owned(),
        previous_next_decision: previous_action.next(),
        report_contract,
        success_criteria: success_criteria.to_owned(),
        stop_criteria: format!(
            "{stop_criteria}; 필수 입력을 계속 사용할 수 없어 작업을 진행할 수 없다면 \
             정확한 위임 반환 상관 행을 첫 줄에 쓰고, 차단 요인, 필요한 입력 및 \
             이미 수행한 작업에 관한 사실 설명으로 마무리하세요. 그 결과를 사실대로 표현할 수 있으면 일반 \
             expected_output 계약을 사용하세요. 그렇지 않으면 성공한 구조화 결과를 꾸며 내지 말고 \
             검토를 위해 사실 설명을 반환하세요. 8단계는 \
             실제 FAIL과 미실행 UNRUN 항목을 보존해야 합니다. 후속 작업은 같은 시도에서 \
             실패했거나 실행하지 않은 검사를 PASS로 바꿀 수 없습니다. 루트는 후속 실행을 등록하기 전에 실제 최종 \
             반환을 검토합니다"
        ),
    };
    let injection =
        CompleteDelegatedInjection::new_with_authority(state, injection_input)?;
    if let Some(selected_version) = reporter_contract_version {
        let handoff = reporter
            .as_ref()
            .map(|(report, _)| &report.file.handoff)
            .ok_or("9단계 보고 담당 주입에 고정된 인계 자료가 없습니다")?;
        if injection.stage9_reporter_contract_version() != Some(selected_version)
            || injection.work_information() != handoff.format_identifier()
            || injection.stage_work_input() != handoff.stage_work_input()
        {
            return Err("9단계 보고 담당 주입이 고정된 버전 바인딩과 다릅니다".into());
        }
    }
    let mut related =
        injection.required_source_record_ids().into_iter().map(str::to_owned).collect::<Vec<_>>();
    if let DurableDelegatedLifecycleView::DispatchReserved(previous) =
        DelegatedLifecycleService::project_snapshot(prefix, state)?
    {
        let review = ody_application::services::delegated_lifecycle_service::initial_review::revision_review(prefix, previous.injection_record_id())?
            .ok_or("수정된 위임에는 현재 준비 지시에 대한 Revise 검토가 필요합니다")?;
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
    Ok(PreparedDispatch {
        database: database.into(),
        root: bootstrap_root,
        state,
        order: order as u64,
        source,
        injection,
        reporter,
    })
}

fn stored_dispatch_injection(
    stored: &CanonicalSourceEnvelope,
) -> CliResult<CompleteDelegatedInjection> {
    if stored.kind() != CanonicalSourceKind::InjectionBundle {
        return Err("작업 주기 작업 배정 재현에서 주입이 아닌 출처를 선택했습니다".into());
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
        return Err("7단계 예약 권한의 근거가 영속 저장된 판정이 아닙니다".into());
    };
    let expected_source_stage = match (previous_judgment.source().stage(), previous_next_decision) {
        (CanonicalStage::Review, NextDecision::Enter(CanonicalStage::Correction)) => {
            CanonicalStage::Review
        }
        (CanonicalStage::Verification, NextDecision::Enter(CanonicalStage::Correction)) => {
            CanonicalStage::Verification
        }
        (CanonicalStage::Correction, NextDecision::RetryCurrent) => CanonicalStage::Correction,
        _ => return Err("7단계 예약에 정확한 수정 출처 판정 하나가 없습니다".into()),
    };
    if previous_action.expected_stage() != expected_source_stage
        || previous_action.next() != previous_next_decision
    {
        return Err("7단계 수정 출처 판정의 단계 또는 다음 결정이 변경되었습니다".into());
    }
    let judgment_position = records
        .iter()
        .position(|record| record.source().record_id() == previous_judgment.source().record_id())
        .ok_or("7단계 수정 출처 판정이 정본 접두 구간에 없습니다")?;
    let return_record_id = previous_judgment
        .source()
        .related_source_record_ids()
        .first()
        .ok_or("7단계 수정 출처 판정에 해당 위임 반환이 없습니다")?;
    let return_position = records
        .iter()
        .position(|record| record.source().record_id() == return_record_id)
        .ok_or("7단계 수정 출처 반환이 정본 접두 구간에 없습니다")?;
    if return_position >= judgment_position
        || previous_judgment
            .source()
            .related_source_record_ids()
            .iter()
            .filter(|record_id| *record_id == return_record_id)
            .count()
            != 1
    {
        return Err("7단계 수정 출처 반환이 전방 참조이거나 중복됩니다".into());
    }
    let return_record = &records[return_position];
    if !ody_application::services::delegated_lifecycle_service::followup::is_return(return_record)
        || return_record.source().stage() != expected_source_stage
    {
        return Err("7단계 수정 출처 판정이 반환이 아닌 출처를 선택했습니다".into());
    }
    let [injection_record_id, _binding_record_id] =
        return_record.source().related_source_record_ids()
    else {
        return Err("7단계 수정 출처 반환에 정확한 주입/바인딩 계보가 없습니다".into());
    };
    let matching_injections = records[..return_position]
        .iter()
        .filter(|record| record.source().record_id() == injection_record_id)
        .collect::<Vec<_>>();
    let [injection_record] = matching_injections.as_slice() else {
        return Err(
            "7단계 수정 출처 반환의 주입 계보가 누락되었거나 중복됩니다".into()
        );
    };
    if injection_record.source().kind() != CanonicalSourceKind::InjectionBundle
        || injection_record.source().stage() != expected_source_stage
    {
        return Err("7단계 수정 출처 반환이 주입이 아닌 출처를 지정합니다".into());
    }
    let injection = CompleteDelegatedInjection::decode(injection_record.source().payload())?;
    if injection.attempt().stage() != expected_source_stage
        || injection.attempt().sequence() != previous_action.expected_attempt_sequence()
    {
        return Err("7단계 수정 출처 주입의 단계가 다릅니다".into());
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
            "7단계 수정 출처 반환이 선택된 지침을 사용하지 않습니다".into()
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
            return Err("7단계 검토 출처에 엄격한 지적 사항 계약이 없습니다".into());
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
    selective_verification::validate_return_with_records(&injection,
        return_record.source().payload(), &records[..return_position])?;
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
    let (key, selection) = crate::next_operation_renderer::spawn_selection(
        bootstrap_root, injection.attempt().stage().number());
    output[key] = selection;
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

const REPORT_CONTENT_GUIDANCE: &str = "처음 읽는 사람을 위해 작성하세요. 최종 시도의 요약에서는 \
    목적, 실제 변경, 관측된 효과, 실패 지점과 원인 또는 불확실성, 사용자 조치(없으면 없음), \
    다음 수정과 검사를 연결해 설명하세요. 부분 수행이면 마지막으로 도달한 단계와 검사를 생략한 이유를 제시하세요. \
    각 항목의 출처만 사용하고 누락된 근거를 표시하세요. 용어는 역할로 정의하세요. 제목과 본문 \
    및 표에서 검사 이름을 밝히고 각 PASS, FAIL 또는 UNRUN을 설명하세요. ID만으로는 결과를 설명할 수 없습니다. \
    중요한 조건을 보존하고 추론과 관측, 작성한 코드와 동작이 \
    검증된 코드를 구분하며 보고 완료와 제품 완료도 구분하세요. 변경 없음 주장은 비교 근거로 뒷받침하세요. \
    버전이 명시된 정확한 필드, 상관관계 줄, 출처 식별 정보와 원래 근거를 유지하세요.";

fn delegated_execution_contract(
    stage: CanonicalStage,
    reporter_contract_version: Option<Stage9ReporterContractVersion>,
) -> CliResult<(&'static str, &'static str, &'static str, &'static str, &'static str)> {
    if stage == CanonicalStage::ReportClose {
        let selected_version = reporter_contract_version
            .ok_or("9단계 실행 계약에 선택된 보고자 버전이 없습니다")?;
        return Ok((
            stage9_reporter_declaration(selected_version).1,
            REPORT_CONTENT_GUIDANCE,
            "원시 반환과 오케스트라의 판단은 분리해서 유지",
            "제공된 모든 항목을 디코딩할 수 있으며 근거로 확인된 결과를 설명합니다.",
            "출처 근거가 없거나 일치하지 않음",
        ));
    }
    if reporter_contract_version.is_some() {
        return Err("9단계가 아닌 작업 배정에서는 보고자 계약 버전을 선택할 수 없습니다".into());
    }
    if stage == CanonicalStage::Verification {
        return Ok((
            STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT,
            "실행이나 결과 근거를 만들어내지 마세요. 모든 검증 근거를 \
             Stage 9 재조회까지 보존하고 갱신·삭제·이동·덮어쓰기를 하지 마세요. Managed v2는 \
             실행기가 생성한 출력만 허용하며, 기존 방식의 출력 파일은 명시적으로 선언해야 합니다.",
            "Test starter의 실행·근거·입력 검토 규칙 전체를 적용하세요. \
             exit_code와 명시적인 결과 계약을 확인하세요. 진단용 stderr만으로는 FAIL이 아닙니다. \
             실행기나 선언된 직접 캡처를 통해 원시 바이트를 보존하세요. 이를 \
             모델에 표시된 출력으로 재구성하지 마세요. 식별 정보와 해시는 도구 코드에서 비교하세요. \
             필수 실시간 검토를 유지하세요. EOF는 입력 누락이며 검사 지점 통과가 아닙니다. 관리형 \
             실행기의 stdin은 닫혀 있으며 프로그램의 실시간 입력은 지원하지 않습니다. definition3의 \
             command.input_mode를 선언하세요. 대화형 입력 요구는 preparation-unavailable이지 PASS가 아닙니다. \
             query_grants_execution은 조회 권한으로만 해석하세요. current_execution은 \
             현재 시작·확정 조건을 설명합니다. 더 이상 권장되지 않는 execution_authorized 별칭은 \
             기존 권한을 철회하지 않습니다. 실행 전에 필요한 긍정 조건을 다시 확인합니다. \
             외부 PTY와 root의 review-inputs는 프로그램 stdin을 제공할 수 없습니다. 권한이 부여된 \
             네이티브/자유 형식 경로만 실시간 입력을 사용할 수 있으며 관리형 정의를 하위 방식으로 바꾸지 마세요. \
             승인된 작업에 브라우저 검증이 포함된 경우에만 먼저 \
             skills/ody_skills/references/browser-verification.md를 BootstrapRoot 아래에서 읽으세요. \
             경과 시간의 만료만으로 실행 권한이 부여되거나 제거되지는 않습니다.",
            "각 필수 검사의 PASS, FAIL 또는 UNRUN, 이유와 근거를 반환하세요. 준비 실패 시 \
             도달한 검사와 수행하지 못한 비교를 구분하세요. root가 반환을 검토합니다.",
            "첫 예상 밖 필수 검사 실패 또는 필수 근거 불일치가 발생하면 \
             남은 검사를 중지하고 FAIL/UNRUN을 보존하세요. 계획된 부정 검사는 \
             해당 계약에 따라 평가하세요. 제품·테스트·픽스처 코드를 수정하거나 실패한 검사를 \
             같은 시도에서 다시 실행하지 마세요. 보조 오류만으로 실행 중인 프로세스를 종료하거나 \
             필수 실시간 검토를 건너뛰지 마세요. Test starter의 정정 절차를 따르세요.",
        ));
    }
    if matches!(stage, CanonicalStage::Implementation | CanonicalStage::Correction) {
        return Ok((
            STORED_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT,
            "이번 시도의 변경만 보고하고 작업 트리에서 추론하지 마세요. 새 테스트는 \
             준비 입력을 API와 대조하고 범위 안에서 비교까지 추적하세요.",
            "Ody code-evidence context가 정확한 capture/seal 인수 목록을 제공합니다. 프로그램이 발급한 참조만 반환하세요",
            "capture로 수정 전 상태를 저장하고, seal로 수정 후 상태를 확정한 뒤, 저장된 근거의 정확한 참조를 반환하세요",
            "최초 수정 전 스냅샷이 없으면 중지하세요. 모델 반환 크기에 맞추려고 큰 텍스트 변경 내역을 생략하지 마세요",
        ));
    }
    if stage == CanonicalStage::Review {
        return Ok((
            STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT,
            "제품 파일을 수정하거나 이번 정확한 검토 시도 범위 밖의 지적 사항을 추론하지 마세요. XAVI_STAGE_CODE_CHANGE_REFERENCE_V1 구현 반환의 경우 설치된 Ody의 code-evidence read --repo-root <BootstrapRoot> --record-id <evidence_record_id>를 사용하고 실제 변경 구간은 --path로 선택하세요. 간략한 참조만 보지 말고 저장된 변경과 직접 호출자를 검토하세요",
            "정식 출처 식별 정보는 호출자가 첨부하므로 출력하지 마세요",
            "변경된 테스트는 준비 입력부터 API를 거쳐 비교까지 추적하세요. 정확한 \
             지적 사항 집합을 반환하거나 Review starter에 따라 누락된 근거를 밝히세요.",
            "정확한 검토 근거가 없으면 중지하세요",
        ));
    }
    Ok((
        "정확한 원시 위임 결과 하나",
        "실행 또는 결과 근거를 조작하지 마세요",
        "원문 반환은 오케스트라 검토 전까지 미판정 상태입니다",
        "타입이 지정된 정확한 결과가 영속 저장됨",
        "정확한 증거가 누락되면 중단하세요",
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
        Stage9ReporterContractVersion::V7 => {
            ("xavi.stage9-reporter-evidence.v7", ody_domain::canonical_delegation::STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V7)
        }
        Stage9ReporterContractVersion::V6 => {
            ("xavi.stage9-reporter-evidence.v6", ody_domain::canonical_delegation::STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V6)
        }
        Stage9ReporterContractVersion::V8 => (
            "xavi.stage9-reporter-evidence.v8",
            ody_domain::canonical_delegation::STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V8,
        ),
        Stage9ReporterContractVersion::V9 => (
            "xavi.stage9-reporter-evidence.v9",
            ody_domain::canonical_delegation::STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V9,
        ),
        Stage9ReporterContractVersion::V10 => (
            "xavi.stage9-reporter-evidence.v10",
            ody_domain::canonical_delegation::STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V10,
        ),
        Stage9ReporterContractVersion::V11 => (
            "xavi.stage9-reporter-evidence.v11",
            ody_domain::canonical_delegation::STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V11,
        ),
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
        .ok_or("보고 마감에는 9단계 보고자 주입이 필요합니다")?;
    let reporter_judgment = prefix
        .iter()
        .rev()
        .find(|record| {
            record.source().stage() == CanonicalStage::ReportClose
                && matches!(record.action(), Some(PersistedCycleAction::Judgment(_)))
        })
        .ok_or("보고 마감에는 수락된 9단계 보고자 판정이 필요합니다")?;
    let reporter_return_id = reporter_judgment
        .source()
        .related_source_record_ids()
        .first()
        .ok_or("보고 마감 판정에 수락된 보고자 반환이 없습니다")?;
    let reporter_return = prefix
        .iter()
        .find(|record| {
            record.source().record_id() == reporter_return_id
                && record.source().stage() == CanonicalStage::ReportClose
                && ody_application::services::delegated_lifecycle_service::followup::is_return(
                    record,
                )
        })
        .ok_or("보고 마감에는 수락된 정확한 9단계 보고자 반환이 필요합니다")?;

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
    let project_text = project_root.to_str().ok_or("보고서 프로젝트 루트가 유효한 UTF-8이 아닙니다")?;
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
            return Err("report-close 복구에서 다른 정본 출처를 선택했습니다".into());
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
            return Err("저장된 report-close 로컬 준비 내용이 정확한 재조회 결과와 다릅니다".into());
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
                    location.to_str().ok_or("보고서 산출물 경로가 유효한 UTF-8이 아닙니다")?;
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
        return Err("report-close는 로컬에서 준비된 결과로 유지되어야 합니다".into());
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
            return Err("9단계 결과 복구에서 다른 정본 출처를 선택했습니다".into());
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
                            "저장된 9단계 결과가 정확한 현재 재조회 결과와 다릅니다".into()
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
        return Err("9단계 마감 판정에는 정확한 report-close 집계 하나가 필요합니다".into());
    };
    let report_evidence = ReportCloseEvidence::decode(report.source().payload())?;
    let binding = report_evidence
        .publication()
        .ok_or("9단계 마감 판정에는 준비된 게시 바인딩이 필요합니다")?;
    let report_prefix_order =
        report.order().get().checked_sub(1).ok_or("9단계 report-close 순서는 0이 아니어야 합니다")?;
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
        .ok_or("9단계 마감 판정에 보고 입력의 마감 경계가 없습니다")?;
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
        .ok_or("9단계 report-close에 런타임 턴 식별자가 없습니다")?;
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
                return Err("프로젝트 이력의 9단계 영수증이 준비된 입력과 다릅니다".into());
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
                .ok_or("신뢰된 현재 9단계 게시물에 식별자가 없습니다")?;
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
            "보고서 표시는 레거시 정확 재현만 허용합니다. 영속 저장된 XRP1 기록이 없습니다".into()
        } else {
            "보고서 표시의 정확 재현은 중복 XRP1 기록을 거부합니다".into()
        });
    };
    if stored.source().record_id() != record_id {
        return Err("표시 복구에서 다른 정본 출처를 선택했습니다".into());
    }
    let (state, order, _) = mutation_state(&records, record_id)?;
    let appended =
        open_close(database)?.record_presentation(state, order as u64, stored.source().clone())?;
    if appended.receipt().disposition() != CommitDisposition::AlreadyPresent {
        return Err("표시 복구가 저장된 추가 기록을 반환하지 않았습니다".into());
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
        .ok_or("최종 마감에는 9단계 보고 집계가 필요합니다")?;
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
        .ok_or("최종 마감에는 9단계 완료 판정이 필요합니다")?;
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
                    "최종 마감의 표시 계보가 9단계 완료와 다릅니다".into()
                );
            }
            Some(*record)
        }
        _ => return Err("최종 마감은 중복 보고서 표시 기록을 거부합니다".into()),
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
        return Err("영속 저장된 FinalClose 완료 내용이 구성된 응답과 다릅니다".into());
    }
    Ok(completion)
}

fn exact_summary_body(raw: Vec<u8>) -> CliResult<String> {
    let summary_body =
        String::from_utf8(raw).map_err(|_| "최종 마감의 stdin은 정확한 UTF-8 요약 본문이어야 합니다")?;
    if summary_body.trim().is_empty() {
        return Err("최종 마감 요약 본문은 공백뿐이거나 비어 있으면 안 됩니다".into());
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
                return Err("final-close 재현 결과가 영속 저장된 결과와 다릅니다".into());
            }
        }
        if stored.user_summary_input() != summary_body {
            return Err("final-close 재현 요약 본문이 영속 저장된 입력과 다릅니다".into());
        }
        return Ok(());
    }

    let rationale = options.required_non_blank("rationale")?;
    if stored.user_summary_input() != summary_body {
        return Err("final-close 재현 요약 본문이 영속 저장된 입력과 다릅니다".into());
    }
    if stored.rationale() != rationale {
        return Err("final-close 재현 사유가 영속 저장된 입력과 다릅니다".into());
    }
    if let Some(outcome) = optional_value(options, "outcome")? {
        if outcome != final_outcome_token(stored.outcome()) {
            return Err("final-close 재현 결과가 영속 저장된 결과와 다릅니다".into());
        }
    }
    if let Some(missing_evidence) = optional_value(options, "missing-evidence")? {
        if stored.missing_evidence().len() != 1
            || stored.missing_evidence()[0].as_str() != missing_evidence
        {
            return Err("final-close 재현의 누락 증거가 영속 저장된 입력과 다릅니다".into());
        }
    }
    if let Some(residual_risk) = optional_value(options, "residual-risk")? {
        if stored.residual_risks().len() != 1
            || stored.residual_risks()[0].as_str() != residual_risk
        {
            return Err("final-close 재현의 잔여 위험이 영속 저장된 입력과 다릅니다".into());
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
        project_root.to_str().ok_or("최종 마감 프로젝트 루트가 유효한 UTF-8이 아닙니다")?;
    if authority.repository_root() != project_text {
        return Err("final close 저장소 루트 differs from durable cycle authority".into());
    }
    let (state, order, captured_at) = mutation_state(&records, record_id)?;
    if let Some(stored) = records.get(order) {
        if stored.source().record_id() != record_id
            || stored.source().kind() != CanonicalSourceKind::FinalClose
        {
            return Err("final-close 복구에서 다른 정본 출처를 선택했습니다".into());
        }
        let stored_evidence = FinalReportEvidence::decode(stored.source().payload())?;
        validate_final_close_replay_fields(&options, summary_body.as_str(), &stored_evidence)?;
        let appended =
            open_close(database)?.final_close(state, order as u64, stored.source().clone())?;
        let completion = FinalCloseCompletion::from_append(&appended);
        if completion.receipt().disposition() != CommitDisposition::AlreadyPresent {
            return Err("final-close 복구가 저장된 추가 기록을 반환하지 않았습니다".into());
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
            .ok_or("완료된 보고서에 인덱스 산출물이 없습니다")?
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

fn context_json(database_path: &str, cycle_id: &str) -> CliResult<String> {
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database_path, cycle_id)?;
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    let root_turn = durable_root_turn(snapshot.records(), &authority)?;
    Ok(serde_json::json!({"cycle_id":cycle_id,"repository_root":authority.repository_root(),
        "runtime_session_id":authority.runtime_session_id(),"root_turn_id":root_turn,
        "root_logical_agent_id":authority.root_logical_agent_id()}).to_string())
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
        return Err("승인 기록에 타입이 지정된 대기 재개 권한이 없습니다".into());
    };
    let payload =
        action.authority_payload().ok_or("승인 기록에 승인 범위 권한이 없습니다")?;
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
        .ok_or_else(|| "작업 주기 변경에는 영속 저장된 실제 루트 턴 하나가 필요합니다".into())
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
        "accepted-incomplete-for-report" => Ok((JudgmentKind::AcceptedIncompleteForReport,
            NextDecision::Enter(CanonicalStage::ReportClose))),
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
        _ => Err(format!("지원하지 않는 작업 주기 판정 종류: {value:?}").into()),
    }
}

fn final_outcome(value: &str) -> CliResult<FinalReportOutcome> {
    match value {
        "complete" => Ok(FinalReportOutcome::Complete),
        "failed" => Ok(FinalReportOutcome::Failed),
        "blocked" => Ok(FinalReportOutcome::Blocked),
        "incomplete" => Ok(FinalReportOutcome::Incomplete),
        _ => Err(format!("지원하지 않는 최종 보고 결과: {value:?}").into()),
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
        return Err("--outcome은 영속 저장된 FinalClose의 정확 재현에만 허용됩니다".into());
    }
    if options.value("missing-evidence").is_some() {
        return Err(
            "--missing-evidence는 영속 저장된 FinalClose의 정확 재현에만 허용됩니다".into()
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
        return Err("작업 주기 계획 stdin의 바이트 길이가 --plan-byte-length와 일치하지 않습니다".into());
    }
    if Sha256Digest::of_payload(&raw_plan).to_string() != expected_sha256 {
        return Err("작업 주기 계획 stdin의 SHA-256이 --plan-sha256과 일치하지 않습니다".into());
    }
    let plan_text = String::from_utf8(raw_plan)
        .map_err(|_| "작업 주기 계획의 stdin은 정확한 UTF-8 계획 텍스트여야 합니다")?;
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
        return Err("논리적 작업 주기 식별자가 안전한 단일 경로 구성 요소가 아닙니다".into());
    }
    let expected_bootstrap_database =
        bootstrap_root.join(".xavi/cycles").join(cycle_id).join("canonical.sqlite3");
    for (label, path) in [
        ("supplied 정식 데이터베이스", supplied_database),
        ("저장소 작업 주기 데이터베이스", expected_bootstrap_database.as_path()),
    ] {
        let metadata = std::fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Err(format!("{label}은(는) 심볼릭 링크가 아닌 단일 일반 파일이 아닙니다").into());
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
