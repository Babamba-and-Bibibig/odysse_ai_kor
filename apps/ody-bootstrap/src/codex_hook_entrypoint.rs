//! Explicit-path Codex hook composition for the bootstrap binary.

use std::error::Error;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use ody_application::ports::canonical_evidence_store::{
    CanonicalCommitEffect, CanonicalCommitReceipt, CanonicalStoreErrorKind, CommitDisposition,
    StoredCanonicalSource,
};
use ody_application::services::canonical_evidence_service::{
    CanonicalEvidenceService, CanonicalEvidenceServiceError,
};
use ody_application::services::control_boundary_service::{
    ControlBoundaryService, formal_owner_handoff_record_is_exact, recovery_handoff_record_is_exact,
    resolve_delegated_control_suffix, resolve_settled_control_suffix,
    stored_formal_owner_source_is_exact,
};
use ody_application::services::delegated_lifecycle_service::{
    DelegatedLifecycleError, DelegatedLifecycleService, DurableDelegatedLifecycleView,
};
use ody_application::services::next_operation_service::{
    NextOperation, NextOperationContract, NextOperationExecutionConstraint, NextOperationService,
};
use ody_domain::canonical_close::UserTerminationEvidenceV1;
use ody_domain::canonical_control::{CompactContinuity, RecoveryAuthority, RecoveryIntegrity};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, DelegatedAttempt, DelegatedDispatchBoundary,
    DelegatedDispatchCorrelation, DelegatedDispatchPhase, EarlyStopBoundary,
    ObservedDelegatedDispatch, ObservedEarlyStop, PendingDelegatedDispatch, RuntimeBoundDispatch,
    RuntimeIdentityCandidate, RuntimeStartBoundary,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    PersistedControlKind, PersistedCycleAction, ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use ody_project_system::codex_hook::{
    ActiveCycleContext, BashAdmission, BashAdmissionExecutionKind, BashAdmissionPostOutcome,
    BashAdmissionStore, BashStdinExpectation, BashToolObservation, CodexHookInput,
    CodexHookNoticeKind, CodexHookResponse, CompactPhase, DelegatedDispatchResultObservation, HookRoute,
    SubagentObservation, SubagentStopObservation, generate_hook_admission_token, route_compact,
    route_uncomposed_boundary,
};
use ody_project_system::project_codex_hooks::{
    ProjectCodexHookManager, ProjectHookAssociation, ProjectHookBoundCycleState,
    ProjectHookDispatchTarget, ProjectHookRestoreDisposition, ProjectHookSetupDisposition,
    ProjectHookSetupInput, ProjectHookState, ProjectHookStatus, ResolvedProjectHookContext,
};

use crate::cycle_create_entrypoint::prepare_empty_cycle;
use crate::next_operation_renderer::{
    OperationIntent, RenderContext, operation_intent, render_actionable as render_next_operation,
};
use crate::project_context::{
    VerifiedProjectRoots, resolve_hook_management_root, resolve_cycle_context,
    resolve_installed_bootstrap_root, resolve_installed_project_roots, resolve_project_roots,
};
use crate::project_history_entrypoint::{
    DetectedContinuationCompositionInput, FirstAdmissionCompositionInput, RecoveryPlanningInput,
    TerminalBindingCompositionInput, TerminalCompositionDisposition,
    TerminalPreparationCompositionInput, apply_recovery_plan, persist_first_admission,
    persist_terminal_bound, plan_cross_session_recovery, require_exact_terminal_prepared,
    require_terminal_bound_for_next_cycle,
};
use crate::{CliOptions, is_codex_agent_name, json_string};

type EntryResult<T> = Result<T, Box<dyn Error + Send + Sync>>;


fn resolve_hook_project_roots(input: &str) -> EntryResult<VerifiedProjectRoots> {
    resolve_installed_project_roots(input)
}

fn current_hook_executable() -> EntryResult<PathBuf> {
    Ok(std::fs::canonicalize(crate::project_context::current_executable()?)?)
}

use ody_application::services::close_lifecycle_service::is_user_termination_prompt;

pub(crate) const FORMAL_CYCLE_START_MARKER: &str = ody_domain::cycle_prompt::START;
pub(crate) const FORMAL_CYCLE_PLAN_DECISION_MARKER: &str = ody_domain::cycle_prompt::CONTINUE;
pub(crate) const FORMAL_CYCLE_RECOVERY_MARKER: &str = ody_domain::cycle_prompt::RECOVER;
pub(crate) const FORMAL_CYCLE_END_MARKER: &str =
    ody_application::services::close_lifecycle_service::EXACT_USER_TERMINATION_MARKER;

mod activity_trace;
mod stage_notice;
mod read_phase;
mod host_observation;
mod document_sources;
use read_phase::HookReadPhase;
pub(crate) mod clarification;
mod delegation_cleanup;
mod delegation_control;
mod withdrawal;
mod verification_reads;
mod followup;
mod operational_tokens;
mod product_effect;
pub(crate) mod project_documents;
mod recover_returns;
mod retained_returns;
mod terminal;
mod operational_failure;
mod operational_exit;
mod termination;
mod user_continuation;
mod root_turn_recovery;
use terminal::{StopReleaseAuthority, route_stop_boundary};
use termination::route_cycle_end_request;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UserPromptIntent {
    Casual,
    Start,
    PlanDecision,
    Recovery,
    End,
    Ambiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShellQuote {
    Unquoted,
    Single,
    Double,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BashCommandTarget {
    Unrelated,
    PublicReadOnly,
    PublicMutation,
    ProtectedMutation,
    InternalHook,
    OtherOdy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Case4BashPreGuard {
    Pass,
    IrrelevantBash,
    BoundMutation,
    Deny(String),
}

fn bash_command_target(arguments: &[String], executable: &str) -> BashCommandTarget {
    if arguments.first().map(String::as_str) != Some(executable) {
        return BashCommandTarget::Unrelated;
    }
    if arguments.get(1).is_some_and(|value| {
        matches!(value.as_str(), "protected-cycle" | crate::PROTECTED_CYCLE_ROUTE)
    }) {
        return BashCommandTarget::ProtectedMutation;
    }
    if arguments.get(1).is_some_and(|value| value == "hook")
        && arguments
            .get(2)
            .is_some_and(|value| matches!(value.as_str(), "dispatch-project" | "handle-project"))
    {
        return BashCommandTarget::InternalHook;
    }
    if !arguments.get(1).is_some_and(|value| value == "cycle") {
        return BashCommandTarget::OtherOdy;
    }
    match arguments.get(2).map(String::as_str) {
        Some("transition" | "partial-report" | "early-terminate") if !arguments.iter().any(|arg| arg == "--input-json") => {
            BashCommandTarget::PublicReadOnly
        }
        Some("status" | "context" | "verify" | "summary" | "prompt") => {
            BashCommandTarget::PublicReadOnly
        }
        Some(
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
            | "partial-report"
            | "early-terminate"
            | "report-close"
            | "stage9-close"
            | "report-presentation"
            | "final-close",
        ) => BashCommandTarget::PublicMutation,
        _ => BashCommandTarget::OtherOdy,
    }
}

fn public_read_only_command(arguments: &[String], executable: &str) -> bool {
    bash_command_target(arguments, executable) == BashCommandTarget::PublicReadOnly
        || arguments.first().map(String::as_str) == Some(executable)
            && arguments.get(1).is_some_and(|value| value == "trace")
            && arguments.get(2).is_some_and(|value| matches!(value.as_str(), "list" | "show"))
}

fn case4_bash_pre_guard(input: &CodexHookInput) -> EntryResult<Case4BashPreGuard> {
    let Some(observation) = input.bash_pre_tool() else {
        return Ok(Case4BashPreGuard::Pass);
    };
    let current_executable = current_hook_executable()?;
    let executable = path_text(&current_executable, "현재 실행파일")?;
    Ok(case4_bash_pre_guard_for_command(observation.command(), executable))
}

fn case4_bash_pre_guard_for_command(command: &str, executable: &str) -> Case4BashPreGuard {
    let Ok(arguments) = parse_single_shell_command(command) else {
        return Case4BashPreGuard::IrrelevantBash;
    };
    case4_bash_pre_guard_for_arguments(&arguments, executable)
}

fn case4_bash_pre_guard_for_arguments(arguments: &[String], executable: &str) -> Case4BashPreGuard {
    match bash_command_target(arguments, executable) {
        BashCommandTarget::ProtectedMutation | BashCommandTarget::InternalHook => {
            Case4BashPreGuard::Deny(
                "Ody 보호/내부 훅 명령은 Bash를 통해 직접 호출할 수 없습니다"
                    .to_owned(),
            )
        }
        BashCommandTarget::PublicMutation
            if arguments.get(2).is_some_and(|command| command == "create") =>
        {
            Case4BashPreGuard::Deny(
                "Ody 작업 사이클 생성은 정식 Start 훅만 담당합니다".to_owned(),
            )
        }
        BashCommandTarget::PublicMutation => Case4BashPreGuard::BoundMutation,
        BashCommandTarget::Unrelated
        | BashCommandTarget::PublicReadOnly
        | BashCommandTarget::OtherOdy => Case4BashPreGuard::IrrelevantBash,
    }
}

fn project_prefixed_mutation_notice(command: &str, prefix: &str, executable: &str) -> Option<String> {
    let arguments = parse_single_shell_command(command.strip_prefix(prefix)?).ok()?;
    (bash_command_target(&arguments, executable) == BashCommandTarget::PublicMutation).then(|| {
        "Ody 공식 제어 제출 형식이 맞지 않습니다: project_shell_command_prefix는 프로젝트 프로그램 명령용입니다. 제공된 executable·argv를 각 인수별로 quote한 단독 명령으로 제출하세요. cd·redirect·환경 대입을 붙이지 마세요. 이번 제출은 실행·저장되지 않았으며 다른 정상 활동의 권한은 바뀌지 않습니다. 직접 DB 쓰기 금지는 유지됩니다.".to_owned()
    })
}

fn case4_bash_post_is_relevant(input: &CodexHookInput) -> EntryResult<Option<bool>> {
    let Some(observation) = input.bash_post_tool() else {
        return Ok(None);
    };
    let current_executable = current_hook_executable()?;
    let executable = path_text(&current_executable, "현재 실행파일")?;
    let Ok(arguments) = parse_single_shell_command(observation.command()) else {
        return Ok(Some(false));
    };
    Ok(Some(matches!(
        bash_command_target(&arguments, executable),
        BashCommandTarget::PublicMutation | BashCommandTarget::ProtectedMutation
    )))
}

pub(crate) fn parse_single_shell_command(command: &str) -> EntryResult<Vec<String>> {
    let mut arguments = Vec::new();
    let mut argument = String::new();
    let mut started = false;
    let mut quote = ShellQuote::Unquoted;
    let mut characters = command.chars().peekable();

    while let Some(character) = characters.next() {
        if character == '\0' || (quote == ShellQuote::Unquoted && matches!(character, '\n' | '\r'))
        {
            return Err(
                "Bash 입장 검증에는 NUL이 없고 따옴표 밖의 줄 경계가 없는 명령이 필요합니다"
                    .into(),
            );
        }
        match quote {
            ShellQuote::Single => {
                if character == '\'' {
                    quote = ShellQuote::Unquoted;
                } else {
                    argument.push(character);
                }
            }
            ShellQuote::Double => match character {
                '"' => quote = ShellQuote::Unquoted,
                '$' | '`' => {
                    return Err(
                        "Bash 입장 검증은 큰따옴표로 묶인 인수 내부의 확장을 거부합니다".into()
                    );
                }
                '\\' => {
                    let escaped =
                        characters.next().ok_or("Bash 입장 검증은 끝에 남은 이스케이프 문자를 거부합니다")?;
                    if matches!(escaped, '\0' | '\n' | '\r') {
                        return Err("Bash 입장 검증은 이스케이프된 줄 경계를 거부합니다".into());
                    }
                    if matches!(escaped, '"' | '\\') {
                        argument.push(escaped);
                    } else {
                        argument.push('\\');
                        argument.push(escaped);
                    }
                }
                _ => argument.push(character),
            },
            ShellQuote::Unquoted => match character {
                character if character.is_whitespace() => {
                    if started {
                        arguments.push(std::mem::take(&mut argument));
                        started = false;
                    }
                }
                '\'' => {
                    quote = ShellQuote::Single;
                    started = true;
                }
                '"' => {
                    quote = ShellQuote::Double;
                    started = true;
                }
                '\\' => {
                    let escaped =
                        characters.next().ok_or("Bash 입장 검증은 끝에 남은 이스케이프 문자를 거부합니다")?;
                    if matches!(escaped, '\0' | '\n' | '\r') {
                        return Err("Bash 입장 검증은 이스케이프된 줄 경계를 거부합니다".into());
                    }
                    argument.push(escaped);
                    started = true;
                }
                ';' | '|' | '&' | '<' | '>' | '(' | ')' | '$' | '`' | '*' | '?' | '[' | ']'
                | '{' | '}' | '~' | '#' | '!' => {
                    return Err("Bash 입장 검증은 셸 연산자나 확장 구문을 거부합니다".into());
                }
                _ => {
                    argument.push(character);
                    started = true;
                }
            },
        }
    }
    if quote != ShellQuote::Unquoted {
        return Err("Bash 입장 검증은 따옴표가 닫히지 않은 인수를 거부합니다".into());
    }
    if started {
        arguments.push(argument);
    }
    if arguments.is_empty() {
        return Err("Bash 입장 검증에는 비어 있지 않은 명령 하나가 필요합니다".into());
    }
    Ok(arguments)
}

fn encode_single_shell_command(arguments: &[String]) -> EntryResult<String> {
    if arguments.is_empty() {
        return Err("보호 대상 Bash 명령에는 인수가 하나 이상 필요합니다".into());
    }
    arguments
        .iter()
        .map(|argument| {
            if argument.contains('\0') {
                return Err("보호 대상 Bash 인수에 지원하지 않는 바이트가 있습니다".into());
            }
            Ok(format!("'{}'", argument.replace('\'', "'\\''")))
        })
        .collect::<EntryResult<Vec<_>>>()
        .map(|quoted| quoted.join(" "))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedStdinExpectation {
    sha256: String,
    byte_length: u64,
    maximum_byte_length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Case4Snapshot {
    head_order: u64,
    head_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Case4InstallationBinding {
    association_sha256: String,
    executable_path: PathBuf,
    executable_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProtectedInvocation {
    admission_id: String,
    raw_token: String,
    template: Vec<String>,
}

fn exact_argv_option<'a>(arguments: &'a [String], flag: &str) -> EntryResult<&'a str> {
    let mut matches =
        arguments.iter().enumerate().filter(|(_, argument)| argument.as_str() == flag);
    let (index, _) = matches.next().ok_or_else(|| format!("보호 실행 의도 {flag}가 없습니다"))?;
    if matches.next().is_some() {
        return Err(format!("보호 실행 의도 {flag}가 중복되었습니다").into());
    }
    arguments
        .get(index + 1)
        .map(String::as_str)
        .filter(|value| !value.is_empty() && !value.starts_with("--"))
        .ok_or_else(|| format!("보호 실행 의도 {flag}의 값이 없습니다").into())
}

fn parse_stdin_expectation(arguments: &[String]) -> EntryResult<ParsedStdinExpectation> {
    let sha256 = exact_argv_option(arguments, "--stdin-sha256")?;
    if sha256.len() != 64
        || !sha256.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("보호 실행 의도의 stdin SHA-256은 소문자 16진수여야 합니다".into());
    }
    let byte_length = exact_argv_option(arguments, "--stdin-byte-length")?
        .parse::<u64>()
        .map_err(|_| "보호 실행 의도의 stdin 바이트 길이는 부호 없는 정수여야 합니다")?;
    let maximum_byte_length = exact_argv_option(arguments, "--stdin-maximum-byte-length")?
        .parse::<u64>()
        .map_err(|_| "보호 실행 의도의 stdin 최댓값은 부호 없는 정수여야 합니다")?;
    if maximum_byte_length > crate::next_operation_renderer::MAXIMUM_STDIN_BYTE_LENGTH as u64
        || byte_length > maximum_byte_length
    {
        return Err("보호 실행 의도의 stdin 길이가 해당 작업의 한도를 초과합니다".into());
    }
    if exact_argv_option(arguments, "--stdin-require-eof")? != "true" {
        return Err("보호 실행 의도의 stdin은 EOF를 필수로 요구해야 합니다".into());
    }
    if arguments.get(2).is_some_and(|command| command == "plan")
        && (exact_argv_option(arguments, "--plan-sha256")? != sha256
            || exact_argv_option(arguments, "--plan-byte-length")?
                .parse::<u64>()
                .map_err(|_| "계획의 바이트 길이는 부호 없는 정수여야 합니다")?
                != byte_length)
    {
        return Err("계획 전용 stdin 메타데이터가 보호 바인딩과 다릅니다".into());
    }
    Ok(ParsedStdinExpectation { sha256: sha256.to_owned(), byte_length, maximum_byte_length })
}

/// Materialize mechanical metadata from the exact caller-authored argument. The observed
/// command remains unchanged in the admission; only the operation argv is normalized.
fn inline_input_arguments(arguments: &[String]) -> EntryResult<(Vec<String>, Option<String>)> {
    let Some(index) = arguments.iter().position(|arg| arg == "--stdin-text") else {
        return Ok((arguments.to_vec(), None));
    };
    if index + 2 != arguments.len() || index < 3 {
        return Err("--stdin-text는 정확한 텍스트 값 하나를 갖는 마지막 옵션이어야 합니다".into());
    }
    let payload = arguments[index + 1].clone();
    let hash = Sha256Digest::of_payload(payload.as_bytes()).to_string();
    let length = payload.len().to_string();
    let mut normalized = arguments[..index].to_vec();
    for (flag, value) in [("--stdin-sha256", &hash), ("--stdin-byte-length", &length),
        ("--plan-sha256", &hash), ("--plan-byte-length", &length)] {
        if flag.starts_with("--plan-") && arguments.get(2).map(String::as_str) != Some("plan") {
            continue;
        }
        let supplied = exact_argv_option(&normalized, flag)?;
        if supplied != "auto" && supplied != value {
            return Err(format!("{flag}가 정확한 인라인 입력과 다릅니다").into());
        }
        let position = normalized.iter().position(|arg| arg == flag).unwrap();
        normalized[position + 1] = value.clone();
    }
    Ok((normalized, Some(payload)))
}

fn parse_case4_snapshot(arguments: &[String]) -> EntryResult<Case4Snapshot> {
    let head_order = exact_argv_option(arguments, "--snapshot-head-order")?
        .parse::<u64>()
        .map_err(|_| "보호 실행 의도의 스냅샷 순서는 부호 없는 정수여야 합니다")?;
    let head_hash = exact_argv_option(arguments, "--snapshot-head-hash")?;
    require_lower_hex_sha256(head_hash, "보호 실행 의도의 스냅샷 해시")?;
    Ok(Case4Snapshot { head_order, head_hash: head_hash.to_owned() })
}

fn require_lower_hex_sha256(value: &str, field: &str) -> EntryResult<()> {
    if value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(format!("{field}는 소문자 16진수 SHA-256이어야 합니다").into())
    }
}

fn case4_operation_name(command: &str) -> EntryResult<&'static str> {
    Ok(match command {
        "transition" => "ReviewStageTransition",
        "partial-report" => "ReviewPartialReport",
        "early-terminate" => "TerminatePlanChange",
        "plan" => "AppendOrchestraPlan",
        "judge" => "SubmitJudgment",
        "clarify" => "ResumeClarification",
        "approve" | "correct" => "SubmitPlanDecision",
        "dispatch" => "ReserveDelegatedDispatch",
        "followup-review" => "ReserveDelegatedFollowup",
        "dispatch-review" => "ReviewDelegatedDispatch",
        "omission-report" => "RecordDelegationOmission",
        "delegation-recovery" => "DelegationRecovery",
        "recovery" => "RuntimeRecovery",
        "report-close" => "RecordReportClose",
        "stage9-close" => "JudgeStage9Close",
        "report-presentation" => "RecordReportPresentation",
        "final-close" => "FinalClose",
        "create" => return Err("작업싸이클 생성은 계속 정식 Start 훅만 담당합니다".into()),
        _ => return Err(format!("지원하지 않는 보호된 작업싸이클 변경: {command:?}").into()),
    })
}

fn case4_live_intent_mismatches(
    admission: &BashAdmission,
    intent: &OperationIntent,
) -> Vec<String> {
    let mut mismatches = Vec::new();
    for (field, matches) in [
        ("operation", admission.operation() == format!("{:?}", intent.operation())),
        ("snapshot_order", admission.snapshot_head_order() == intent.snapshot_head_order()),
        ("snapshot_hash", admission.snapshot_head_hash() == intent.snapshot_head_hash()),
        (
            "executable",
            admission.original_argv().first().is_some_and(|executable| {
                Path::new(executable) == admission.canonical_executable_path()
            }),
        ),
    ] {
        if !matches {
            mismatches.push(field.to_owned());
        }
    }
    mismatches.extend(
        intent
            .materialized_argv_mismatches(admission.original_argv().get(1..).unwrap_or_default())
            .into_iter()
            .map(|field| format!("argv.{field}")),
    );
    if let Some(binding) = intent.stdin_binding() {
        let expected = admission.stdin();
        for (field, matches) in [
            (
                "stdin_maximum_byte_length",
                expected.maximum_byte_length() == binding.maximum_byte_length() as u64,
            ),
            (
                "stdin_sha256",
                binding.expected_sha256().is_none_or(|hash| hash == expected.sha256()),
            ),
            (
                "stdin_byte_length",
                binding
                    .exact_byte_length()
                    .is_none_or(|length| length as u64 == expected.byte_length()),
            ),
        ] {
            if !matches {
                mismatches.push(field.to_owned());
            }
        }
    } else {
        mismatches.push("stdin_binding".into());
    }
    mismatches
}

fn protected_argv_template(
    executable: &Path,
    bootstrap_root: &Path,
    installation_id: &str,
    cycle_id: &str,
    observation: BashToolObservation<'_>,
) -> EntryResult<Vec<String>> {
    Ok(vec![
        path_text(executable, "설치된 실행 파일")?.to_owned(),
        crate::PROTECTED_CYCLE_ROUTE.to_owned(),
        "--repo-root".to_owned(),
        path_text(bootstrap_root, "BootstrapRoot")?.to_owned(),
        "--installation-id".to_owned(),
        installation_id.to_owned(),
        "--cycle-id".to_owned(),
        cycle_id.to_owned(),
        "--runtime-session-id".to_owned(),
        observation.session_id().to_owned(),
        "--runtime-turn-id".to_owned(),
        observation.turn_id().to_owned(),
        "--tool-use-id".to_owned(),
        observation.tool_use_id().to_owned(),
    ])
}

fn parse_protected_invocation(
    arguments: &[String],
    executable: &str,
) -> EntryResult<ProtectedInvocation> {
    if arguments.len() < 6
        || arguments.first().map(String::as_str) != Some(executable)
        || arguments.get(1).map(String::as_str) != Some(crate::PROTECTED_CYCLE_ROUTE)
        || arguments.get(arguments.len() - 4).map(String::as_str) != Some("--admission-id")
        || arguments.get(arguments.len() - 2).map(String::as_str) != Some("--admission-token")
    {
        return Err("보호 대상 Bash 호출이 정확한 직접 래퍼 형식을 사용하지 않습니다".into());
    }
    let admission_id = arguments[arguments.len() - 3].clone();
    let raw_token = arguments[arguments.len() - 1].clone();
    require_lower_hex_sha256(&admission_id, "실행 허용 ID")?;
    require_lower_hex_sha256(&raw_token, "실행 허용 토큰")?;
    let template = arguments[..arguments.len() - 4].to_vec();
    let options = CliOptions::parse(&template[2..])?;
    options.ensure_only(&[
        "repo-root",
        "installation-id",
        "cycle-id",
        "runtime-session-id",
        "runtime-turn-id",
        "tool-use-id",
    ])?;
    for field in [
        "repo-root",
        "installation-id",
        "cycle-id",
        "runtime-session-id",
        "runtime-turn-id",
        "tool-use-id",
    ] {
        options.required_non_blank(field)?;
    }
    Ok(ProtectedInvocation { admission_id, raw_token, template })
}

fn strip_case4_metadata(arguments: &[String]) -> EntryResult<Vec<String>> {
    if arguments.first().map(String::as_str) != Some("cycle") {
        return Err("보호 대상 원래 argv는 cycle로 시작해야 합니다".into());
    }
    let mut stripped = Vec::with_capacity(arguments.len());
    let mut index = 1;
    while index < arguments.len() {
        if matches!(
            arguments[index].as_str(),
            "--snapshot-head-order"
                | "--snapshot-head-hash"
                | "--stdin-sha256"
                | "--stdin-byte-length"
                | "--stdin-maximum-byte-length"
                | "--stdin-require-eof"
        ) {
            if arguments.get(index + 1).is_none() {
                return Err(
                    format!("보호 메타데이터 {}의 값이 없습니다", arguments[index]).into()
                );
            }
            index += 2;
        } else {
            stripped.push(arguments[index].clone());
            index += 1;
        }
    }
    if stripped.is_empty() {
        return Err("보호 대상 작업 사이클 변경에 하위 명령이 없습니다".into());
    }
    Ok(stripped)
}

fn read_case4_stdin(
    stdin: &mut impl Read,
    expectation: &BashStdinExpectation,
) -> EntryResult<Vec<u8>> {
    if expectation.byte_length() > expectation.maximum_byte_length()
        || expectation.maximum_byte_length()
            > crate::next_operation_renderer::MAXIMUM_STDIN_BYTE_LENGTH as u64
    {
        return Err("보호 대상 stdin이 인증된 작업 한도를 초과합니다".into());
    }
    let expected = usize::try_from(expectation.byte_length())
        .map_err(|_| "보호 대상 stdin 바이트 길이를 이 프로세스에서 표현할 수 없습니다")?;
    let read_limit =
        expectation.byte_length().checked_add(1).ok_or("보호 대상 stdin 읽기 한도에서 오버플로가 발생했습니다")?;
    let mut bytes = Vec::with_capacity(expected.saturating_add(1));
    stdin.take(read_limit).read_to_end(&mut bytes)?;
    if bytes.len() != expected {
        return Err(if bytes.len() > expected {
            "보호 대상 stdin에 인증된 정확한 길이를 넘는 후행 바이트가 있습니다".into()
        } else {
            "보호 대상 stdin이 인증된 정확한 길이에 도달하기 전에 EOF에 도달했습니다".into()
        });
    }
    if Sha256Digest::of_payload(&bytes).to_string() != expectation.sha256() {
        return Err("보호 대상 stdin SHA-256이 인증된 바인딩과 다릅니다".into());
    }
    Ok(bytes)
}

fn case4_association_sha256(
    status: &ProjectHookStatus,
    target: &ProjectHookDispatchTarget,
    context: &ResolvedProjectHookContext,
    bootstrap_root: &Path,
    project_root: &Path,
) -> EntryResult<String> {
    let values = [
        status.installation_id().ok_or("구성된 훅 상태에 설치 ID가 없습니다")?,
        status.active_cycle_id().ok_or("구성된 훅 상태에 활성 작업 사이클이 없습니다")?,
        status
            .installed_hooks_sha256()
            .ok_or("구성된 훅 상태에 설치된 훅의 다이제스트가 없습니다")?,
        path_text(
            status.stable_gate_path().ok_or("구성된 훅 상태에 고정 게이트 경로가 없습니다")?,
            "고정 관문",
        )?,
        status.stable_gate_sha256().ok_or("구성된 훅 상태에 고정 게이트 다이제스트가 없습니다")?,
        path_text(target.executable_path(), "설치된 실행 파일")?,
        status.executable_sha256().ok_or("구성된 훅 상태에 실행 파일 다이제스트가 없습니다")?,
        path_text(bootstrap_root, "BootstrapRoot")?,
        path_text(project_root, "ProjectRoot")?,
        path_text(context.database_path(), "정식 데이터베이스")?,
        context.cycle_id(),
        context.root_logical_agent_id(),
        context.runtime_session_id().ok_or("구성된 훅 문맥에 런타임 세션이 없습니다")?,
    ];
    let mut bytes = b"xavi:case4-hook-association:v1".to_vec();
    for value in values {
        bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
        bytes.extend_from_slice(value.as_bytes());
    }
    Ok(Sha256Digest::of_payload(&bytes).to_string())
}

fn validate_case4_installation(
    manager: &ProjectCodexHookManager,
    installation_id: &str,
    context: &ResolvedProjectHookContext,
    bootstrap_root: &Path,
    project_root: &Path,
) -> EntryResult<Case4InstallationBinding> {
    match manager.resolve_installed_association(installation_id)? {
        ProjectHookAssociation::Bound(cycle_id) if cycle_id == context.cycle_id() => {}
        _ => return Err("보호 대상 변경에는 정확히 결속된 작업 사이클 연결이 필요합니다".into()),
    }
    let status = manager.status()?;
    if status.state() != ProjectHookState::Configured
        || status.installation_id() != Some(installation_id)
        || status.active_cycle_id() != Some(context.cycle_id())
    {
        return Err("보호 대상 변경에는 정확히 일치하는 구성된 훅 설치 하나가 필요합니다".into());
    }
    let target = manager.resolve_dispatch_target()?;
    if target.installation_id() != installation_id {
        return Err("고정 게이트 대상의 설치 식별 정보가 다릅니다".into());
    }
    let target_path = std::fs::canonicalize(target.executable_path())?;
    if target_path != target.executable_path() || current_hook_executable()? != target_path {
        return Err("현재 실행 파일이 정확한 고정 게이트 페이로드가 아닙니다".into());
    }
    if context.bootstrap_root() != bootstrap_root
        || context.cycle_id() != status.active_cycle_id().unwrap_or_default()
        || context.project_root() != Some(path_text(project_root, "ProjectRoot")?)
        || std::fs::canonicalize(context.database_path())? != context.database_path()
    {
        return Err("설치된 문맥이 정확한 보호 대상 루트들과 다릅니다".into());
    }
    let executable_sha256 = status
        .executable_sha256()
        .ok_or("구성된 훅 상태에 실행 파일 다이제스트가 없습니다")?
        .to_owned();
    require_lower_hex_sha256(&executable_sha256, "설치된 실행 파일 digest")?;
    Ok(Case4InstallationBinding {
        association_sha256: case4_association_sha256(
            &status,
            &target,
            context,
            bootstrap_root,
            project_root,
        )?,
        executable_path: target_path,
        executable_sha256,
    })
}

fn validate_case4_root_turn(
    context: &ResolvedProjectHookContext,
    root: &RootContext<'_>,
    runtime_session_id: &str,
    runtime_turn_id: &str,
) -> EntryResult<()> {
    let authority =
        open_control_read_only(context.database_path())?.recovery_authority(context.cycle_id())?;
    validate_root_authority(root, &authority)?;
    if authority.runtime_session_id() != runtime_session_id
        || context.runtime_session_id() != Some(runtime_session_id)
    {
        return Err("Bash 실행 허용의 런타임 세션이 영속 루트 권한과 다릅니다".into());
    }
    let records =
        ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), context.cycle_id())?.into_records();
    let Some(current) = records
        .iter()
        .enumerate()
        .rev()
        .find(|(position, _)| stored_source_is_root_control_turn(&records, *position))
        .map(|(_, record)| record)
    else {
        return Err("Bash 실행 허용에 영속적으로 기록된 정식 루트 턴이 없습니다".into());
    };
    if current.source().runtime().runtime_session_ref().value() != Some(runtime_session_id)
        || current.source().runtime().runtime_turn_ref().value() != Some(runtime_turn_id)
    {
        return Err("Bash admission이 현재 정식 root turn에 연결되지 않았습니다. 현재 응답에 정식 실행 권한이 연결되지 않았습니다. 같은 명령을 반복하지 말고 실제 사용자 보충 입력의 연결 여부를 확인하세요. 자동 재시작·Stop 안내는 사용자 입력이 아니며, 연결 후 최신 head와 명령을 다시 조회해야 합니다".into());
    }
    Ok(())
}

fn case4_operation_intent(
    context: &ResolvedProjectHookContext,
    root: &RootContext<'_>,
    executable: &Path,
    requested_operation: &str,
    authenticated_pending_id: Option<&str>,
) -> EntryResult<Option<OperationIntent>> {
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory
        .load_snapshot(context.database_path(), context.cycle_id())?;
    let contract = NextOperationService::project_snapshot(context.cycle_id(), &snapshot)?;
    let contract = constrain_next_operation_from_snapshot(
        contract,
        Path::new(root.bootstrap_root),
        &snapshot,
        authenticated_pending_id,
    )?;
    let contract = if requested_operation == "ReserveDelegatedFollowup"
        && contract.operation() != Some(ody_application::services::next_operation_service::NextOperation::ReserveDelegatedFollowup)
    {
        let Some(review) = contract.followup_review_operation() else { return Ok(None); };
        review
    } else if requested_operation == "ReviewDelegatedDispatch"
        && contract.operation() != Some(ody_application::services::next_operation_service::NextOperation::ReviewDelegatedDispatch)
    {
        let Some(review) = contract.initial_review_operation() else { return Ok(None); };
        review
    } else if requested_operation == "RecordDelegationOmission" {
        let Some(report) = contract.omission_report_operation() else { return Ok(None); };
        report
    } else if requested_operation == "ReviewPartialReport"
        && contract.operation() != Some(NextOperation::ReviewPartialReport)
    {
        let Some(review) = contract.partial_report_operation() else { return Ok(None); };
        review
    } else if requested_operation == "ReviewStageTransition" {
        let Some(review) = contract.stage_transition_operation() else { return Ok(None); };
        review
    } else if requested_operation == "RuntimeRecovery" {
        let Some(review) = contract.runtime_recovery_operation() else { return Ok(None); };
        review
    } else { contract };
    let render_context = RenderContext {
        executable: path_text(executable, "설치된 실행 파일")?,
        database: path_text(context.database_path(), "정식 데이터베이스")?,
        repository_root: Some(root.bootstrap_root),
    };
    Ok(operation_intent(&contract, render_context))
}

fn case4_replay_has_canonical_anchor(admission: &BashAdmission) -> EntryResult<bool> {
    if admission.operation() == "RecordDelegationOmission" {
        return crate::canonical_cycle_entrypoint::omission_report::replay_has_anchor(admission);
    }
    let record_id = exact_argv_option(admission.original_argv(), "--record-id")?;
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(admission.canonical_database_path(), admission.cycle_id())?.into_records();
    let order = usize::try_from(admission.snapshot_head_order())
        .map_err(|_| "허용된 스냅샷 순서를 이 프로세스에서 표현할 수 없습니다")?;
    let snapshot_matches = if order == 0 {
        admission.snapshot_head_hash() == Sha256Digest::of_payload(&[]).to_string()
    } else {
        records.get(order - 1).is_some_and(|record| {
            record.order().get() as usize == order
                && record.source().envelope_hash().to_string() == admission.snapshot_head_hash()
        })
    };
    let effect_matches = records.get(order).is_some_and(|record| {
        record.order().get() as usize == order.saturating_add(1)
            && record.source().record_id() == record_id
    });
    Ok(snapshot_matches && effect_matches)
}

fn case4_presentation_has_xrp1_anchor(admission: &BashAdmission) -> EntryResult<bool> {
    let record_id = exact_argv_option(admission.original_argv(), "--record-id")?;
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(admission.canonical_database_path(), admission.cycle_id())?.into_records();
    let presentations = records
        .iter()
        .filter(|record| record.source().kind() == CanonicalSourceKind::ReportPresentation)
        .collect::<Vec<_>>();
    Ok(matches!(presentations.as_slice(), [record] if record.source().record_id() == record_id))
}

fn classify_case4_execution(
    admission: &BashAdmission,
    store: &BashAdmissionStore,
    context: &ResolvedProjectHookContext,
    root: &RootContext<'_>,
    executable: &Path,
    authenticated_pending_id: Option<&str>,
) -> EntryResult<BashAdmissionExecutionKind> {
    let intent = case4_operation_intent(
        context,
        root,
        executable,
        admission.operation(),
        authenticated_pending_id,
    )?;
    let mismatches = intent.as_ref().map(|intent| case4_live_intent_mismatches(admission, intent));
    let live_matches = mismatches.as_ref().is_some_and(Vec::is_empty);
    if admission.operation() == "RecordReportPresentation" {
        return if live_matches && case4_presentation_has_xrp1_anchor(admission)? {
            Ok(BashAdmissionExecutionKind::ExactStoredReplay)
        } else {
            Err("보고서 제시에는 현재 유효한 레거시 재현 작업과 정확한 XRP1 앵커 하나가 필요합니다"
                .into())
        };
    }
    if live_matches {
        return Ok(BashAdmissionExecutionKind::FreshExecution);
    }
    if store.has_conclusive_exact_intent(admission)?
        && case4_replay_has_canonical_anchor(admission)?
    {
        return Ok(BashAdmissionExecutionKind::ExactStoredReplay);
    }
    let detail = match (intent, mismatches) {
        (Some(intent), Some(fields)) => format!(
            "제출된 작업={}, head={}; 현재 작업={:?}, head={}; 불일치 필드: {}",
            admission.operation(),
            admission.snapshot_head_order(),
            intent.operation(),
            intent.snapshot_head_order(),
            fields.join(", "),
        ),
        _ => format!(
            "현재 유효한 작업이 없습니다; 제출된 작업={}, head={}",
            admission.operation(),
            admission.snapshot_head_order()
        ),
    };
    Err(format!("Bash 변경이 현재 동작 및 정확히 일치하는 저장된 재생 모두와 다릅니다: {detail}. 현재 상태를 조회한 뒤 판단 근거를 다시 확인하세요.").into())
}

#[allow(clippy::too_many_arguments)]
fn build_case4_admission(
    installation_id: &str,
    observation: BashToolObservation<'_>,
    arguments: &[String],
    snapshot: &Case4Snapshot,
    stdin: &ParsedStdinExpectation,
    operation: &str,
    execution_kind: BashAdmissionExecutionKind,
    binding: &Case4InstallationBinding,
    context: &ResolvedProjectHookContext,
    bootstrap_root: &Path,
    project_root: &Path,
) -> EntryResult<BashAdmission> {
    let protected_argv = protected_argv_template(
        &binding.executable_path,
        bootstrap_root,
        installation_id,
        context.cycle_id(),
        observation,
    )?;
    Ok(BashAdmission::new(
        installation_id,
        &binding.association_sha256,
        &binding.executable_sha256,
        observation,
        bootstrap_root.to_path_buf(),
        binding.executable_path.clone(),
        project_root.to_path_buf(),
        context.database_path().to_path_buf(),
        context.cycle_id(),
        snapshot.head_order,
        &snapshot.head_hash,
        execution_kind,
        operation,
        arguments.to_vec(),
        protected_argv,
        BashStdinExpectation::new(&stdin.sha256, stdin.byte_length, stdin.maximum_byte_length)?,
    )?)
}

#[allow(clippy::too_many_arguments)]
fn issue_case4_bash_admission(
    manager: &ProjectCodexHookManager,
    installation_id: &str,
    context: &ResolvedProjectHookContext,
    root: &RootContext<'_>,
    bootstrap_root: &Path,
    project_root: &Path,
    observation: BashToolObservation<'_>,
    arguments: &[String],
    input: &CodexHookInput,
) -> EntryResult<CodexHookResponse> {
    let (normalized, _) = inline_input_arguments(arguments)?;
    let arguments = normalized.as_slice();
    clarification::validate_operation_turn(
        context,
        root,
        observation.session_id(),
        observation.turn_id(),
        arguments,
    )?;
    let binding = validate_case4_installation(
        manager,
        installation_id,
        context,
        bootstrap_root,
        project_root,
    )?;
    if arguments.first().map(String::as_str)
        != Some(path_text(&binding.executable_path, "설치된 실행 파일")?)
    {
        return Err("Bash mutation must directly invoke the exact 설치된 실행 파일".into());
    }
    let command = arguments.get(2).ok_or("Bash 변경에 작업 사이클 하위 명령이 없습니다")?;
    let operation = case4_operation_name(command)?;
    let snapshot = parse_case4_snapshot(arguments)?;
    let stdin = parse_stdin_expectation(arguments)?;
    let store = BashAdmissionStore::new(bootstrap_root, context.cycle_id())?;
    let _control_lock = store.try_cycle_control_lock()?;
    clarification::validate_operation_turn(
        context,
        root,
        observation.session_id(),
        observation.turn_id(),
        arguments,
    )?;
    let provisional = build_case4_admission(
        installation_id,
        observation,
        arguments,
        &snapshot,
        &stdin,
        operation,
        BashAdmissionExecutionKind::FreshExecution,
        &binding,
        context,
        bootstrap_root,
        project_root,
    )?;
    let execution_kind = classify_case4_execution(
        &provisional,
        &store,
        context,
        root,
        &binding.executable_path,
        None,
    )?;
    if operation == "FinalClose" && execution_kind == BashAdmissionExecutionKind::FreshExecution {
        let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), root.cycle_id)?.into_records();
        if let Some(reason) = project_documents::prepare(root, &records, input, "normal", "정상 완료")? {
            return Ok(CodexHookResponse::DenyPreTool { reason });
        }
    }
    let admission = if execution_kind == BashAdmissionExecutionKind::FreshExecution {
        provisional
    } else {
        build_case4_admission(
            installation_id,
            observation,
            arguments,
            &snapshot,
            &stdin,
            operation,
            execution_kind,
            &binding,
            context,
            bootstrap_root,
            project_root,
        )?
    };
    let raw_token = generate_hook_admission_token()?;
    let issue = store.issue(&admission, &raw_token)?;
    let protected =
        admission.materialize_protected_argv(issue.admission_id(), issue.raw_token())?;
    let command = encode_single_shell_command(&protected)?;
    Ok(CodexHookResponse::AllowPreToolWithUpdatedInput {
        updated_input: observation.updated_input_with_command(&command)?,
    })
}

fn route_case4_bash_pre(
    manager: &ProjectCodexHookManager,
    installation_id: &str,
    context: &ResolvedProjectHookContext,
    root: &RootContext<'_>,
    bootstrap_root: &Path,
    project_root: &Path,
    input: &CodexHookInput,
) -> EntryResult<Option<CodexHookResponse>> {
    let Some(observation) = input.bash_pre_tool() else { return Ok(None) };
    let target = manager.resolve_dispatch_target()?;
    let executable = path_text(target.executable_path(), "설치된 실행 파일")?;
    let Ok(arguments) = parse_single_shell_command(observation.command()) else {
        return Ok(None);
    };
    let target_kind = bash_command_target(&arguments, executable);
    match target_kind {
        BashCommandTarget::Unrelated
        | BashCommandTarget::PublicReadOnly
        | BashCommandTarget::OtherOdy => Ok(None),
        BashCommandTarget::ProtectedMutation | BashCommandTarget::InternalHook => {
            Ok(Some(CodexHookResponse::DenyPreTool {
                reason:
                    "Ody 보호/내부 훅 명령은 Bash를 통해 직접 호출할 수 없습니다"
                        .to_owned(),
            }))
        }
        BashCommandTarget::PublicMutation
            if arguments.get(2).is_some_and(|command| command == "create") =>
        {
            Ok(Some(CodexHookResponse::DenyPreTool {
                reason: "Ody 작업 사이클 생성은 정식 Start 훅만 담당합니다".to_owned(),
            }))
        }
        BashCommandTarget::PublicMutation => {
            let response = issue_case4_bash_admission(
                manager,
                installation_id,
                context,
                root,
                bootstrap_root,
                project_root,
                observation,
                &arguments,
                input,
            )
            .unwrap_or_else(|error| CodexHookResponse::DenyPreTool {
                reason: format!("Ody 보호 대상 Bash 실행 허용 거부: {error}"),
            });
            Ok(Some(response))
        }
    }
}

fn reconcile_case4_bash_post(
    manager: &ProjectCodexHookManager,
    installation_id: &str,
    context: &ResolvedProjectHookContext,
    bootstrap_root: &Path,
    input: &CodexHookInput,
    observations_replayed: &mut Option<bool>,
) -> EntryResult<Option<CodexHookResponse>> {
    let Some(observation) = input.bash_post_tool() else { return Ok(None) };
    (|| -> EntryResult<Option<CodexHookResponse>> {
        let store = BashAdmissionStore::new(bootstrap_root, context.cycle_id())?;
        let target = manager.resolve_dispatch_target()?;
        let executable = path_text(target.executable_path(), "설치된 실행 파일")?;
        let parsed = parse_single_shell_command(observation.command()).ok();
        let outcome = if let Some(arguments) = parsed.as_ref()
            && bash_command_target(arguments, executable) == BashCommandTarget::ProtectedMutation
        {
            let invocation = parse_protected_invocation(arguments, executable)?;
            Some(store.reconcile_protected_post(
                observation,
                &invocation.admission_id,
                &invocation.raw_token,
                &invocation.template,
            )?)
        } else {
            store.reconcile_post(observation)?
        };
        let Some(outcome) = outcome else { return Ok(None) };
        if outcome.admission().installation_id() != installation_id
            || outcome.admission().cycle_id() != context.cycle_id()
            || outcome.admission().canonical_database_path() != context.database_path()
        {
            return Err("Bash Post의 실행 허용이 현재 활성화된 설치 문맥과 다릅니다".into());
        }
        if matches!(outcome, BashAdmissionPostOutcome::PartialOrUnknownEffect { .. }) {
            return Ok(Some(CodexHookResponse::AddPostToolContext {
                context: case4_bash_post_diagnostic(
                    bootstrap_root,
                    input,
                    observation,
                    "Ody 명령 실행이 시작됐지만 결과를 확정하지 못했습니다(PartialOrUnknownEffect). 저장된 재실행 금지 상태를 유지합니다. 같은 명령을 다시 실행하지 마세요.",
                ),
            }.with_notice_kind(CodexHookNoticeKind::Error, "보호 명령의 실행 결과 미확인 · 같은 명령을 재실행하지 마세요.")));
        }
        if matches!(outcome, BashAdmissionPostOutcome::FreshExecution { .. }) {
            let notice = match activity_trace::record_command_sources(
                context, bootstrap_root, input, outcome.admission(),
            ) {
                Ok((replayed, notice)) => {
                    *observations_replayed =
                        Some(observations_replayed.unwrap_or(true) && replayed);
                    notice
                }
                Err(error) => {
                    *observations_replayed = Some(false);
                    return Ok(Some(CodexHookResponse::AddPostToolContext {
                        context: format!("명령 결과는 확정됐으나 활동 기록에 실패했습니다: {error}"),
                    }.with_notice_kind(CodexHookNoticeKind::Error, "명령 결과 확인 · 활동 기록 실패")));
                }
            };
            let notice = notice.unwrap_or_else(|| match outcome.admission().operation() {
                "ResumeClarification" => "사용자 답변으로 작업 재개",
                _ => "명령 실행 결과 확인",
            }.to_owned());
            return Ok(Some(CodexHookResponse::Continue.with_notice(notice)));
        }
        if matches!(outcome, BashAdmissionPostOutcome::PreEffectRejected { .. }) {
            return Ok(Some(CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error, "보호 명령 실행 전 거부 확인")));
        }
        if matches!(outcome, BashAdmissionPostOutcome::ConfirmedNoEffect { .. }) {
            return Ok(Some(CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error,
                "판단 기록의 미커밋 확인; 새 실행은 별도 입장 검증 필요",
            )));
        }
        Ok(Some(CodexHookResponse::Continue))
    })()
    .map_err(|error| {
        case4_bash_post_diagnostic(
            bootstrap_root,
            input,
            observation,
            &format!(
                "Ody 실행 후 확인 훅 자체가 실패했습니다: {error}\n명령 결과와 실행 상태를 확인하기 전에는 자동으로 재실행하지 마세요."
            ),
        )
        .into()
    })
}

fn case4_bash_post_diagnostic(
    bootstrap_root: &Path,
    input: &CodexHookInput,
    observation: BashToolObservation<'_>,
    status: &str,
) -> String {
    // Post output is an opaque JSON value. Do not guess a stderr field or infer success from it.
    let mut original = match observation.tool_response() {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(text)) if text.trim().is_empty() => None,
        Some(serde_json::Value::Object(fields)) if fields.is_empty() => None,
        Some(serde_json::Value::Array(items)) if items.is_empty() => None,
        Some(value) => Some(value.to_string()),
    };
    let mut status = status.to_owned();
    // The runner may echo the protected command in its output. Never repeat its one-use token.
    // Redact before retaining the diagnostic as well as before presenting its excerpt.
    if let Ok(arguments) = parse_single_shell_command(observation.command()) {
        for pair in arguments.windows(2) {
            if pair[0] == "--admission-token" && !pair[1].is_empty() {
                status = status.replace(&pair[1], "[REDACTED]");
                if let Some(original) = &mut original {
                    *original = original.replace(&pair[1], "[REDACTED]");
                }
            }
        }
    }
    let Some(original) = original else {
        return format!("{status}\n원래 오류 미확보: 전달된 도구 응답이 없습니다.");
    };
    let diagnostic = format!("{status}\n원래 도구 응답:\n{original}");
    if original.len() < 8192 {
        return diagnostic;
    }
    let retained = (|| -> EntryResult<serde_json::Value> {
        let encoded = CodexHookResponse::AddPostToolContext { context: diagnostic.clone() }
            .encode(input)?;
        crate::retained_output::reference(
            bootstrap_root, input, &encoded, &current_hook_executable()?,
        )
    })();
    match retained {
        Ok(argv) => {
            let mut end = 4096;
            while !original.is_char_boundary(end) {
                end -= 1;
            }
            format!(
                "{status}\n원래 도구 응답 일부(call_id={}):\n{}\n[이후 원문은 저장된 진단에 보존]\nOdy exact output reference: {argv}. 필요한 누락 구간만 next_offset·sha256으로 이어 읽으세요. 참조는 token을 가린 이 호출의 전체 Ody 진단이며 실행 성공이나 재실행 권한이 아닙니다.",
                serde_json::json!(observation.tool_use_id()), &original[..end],
            )
        }
        Err(error) => format!(
            "{diagnostic}\nOdy 진단 원문 보관 실패; 원래 응답을 직접 전달합니다: {error}"
        ),
    }
}

fn user_prompt_intent(prompt: &str) -> UserPromptIntent {
    use ody_domain::cycle_prompt::{Action, Input, CURRENT};
    match CURRENT.input(prompt) {
        Input::Plain => UserPromptIntent::Casual,
        Input::Ambiguous => UserPromptIntent::Ambiguous,
        Input::Command(Action::Start) => UserPromptIntent::Start,
        Input::Command(Action::Continue) => UserPromptIntent::PlanDecision,
        Input::Command(Action::Recover) => UserPromptIntent::Recovery,
        Input::Command(Action::End) => UserPromptIntent::End,
    }
}

fn mismatched_control_prompt(
    intent: Option<UserPromptIntent>,
    bound_nonterminal_cycle: bool,
) -> Option<CodexHookResponse> {
    let reason = match (intent, bound_nonterminal_cycle) {
        (Some(UserPromptIntent::Start), true) => format!(
            "Ody 제어 입력 거부: 종료되지 않은 작업싸이클이 이미 연결되어 있습니다. {FORMAL_CYCLE_PLAN_DECISION_MARKER:?}는 Waiting(UserApproval, resume_at=UserApproval) 상태에서 같은 세션의 Stage 3 계획 승인 또는 정정에만 사용하며, 첫 비어 있지 않은 줄의 맨 앞에 정확한 표식 {FORMAL_CYCLE_RECOVERY_MARKER:?}를 쓰면 세션 인계를 요청합니다. {FORMAL_CYCLE_START_MARKER:?}는 활성 작업싸이클이 연결되어 있지 않을 때의 진입에만 사용합니다. 종료하려면 첫 비어 있지 않은 줄의 맨 앞에 {FORMAL_CYCLE_END_MARKER:?}를 쓰세요"
        ),
        (Some(UserPromptIntent::PlanDecision), false) => format!(
            "Ody 계획 판단 입력 거부: 같은 세션의 Stage 3 계획 판단을 기다리는, 연결된 미종료 작업싸이클이 없습니다. 첫 비어 있지 않은 줄이 {FORMAL_CYCLE_START_MARKER:?}로 시작하는 입력으로 새 작업싸이클을 시작하세요. {FORMAL_CYCLE_PLAN_DECISION_MARKER:?}는 복구나 일반적인 진행을 허가하지 않습니다. 종료하려면 첫 비어 있지 않은 줄의 맨 앞에 {FORMAL_CYCLE_END_MARKER:?}를 쓰세요"
        ),
        (Some(UserPromptIntent::Recovery), false) => format!(
            "Ody 복구 입력 거부: 세션 인계가 가능한, 연결된 미종료 작업싸이클이 없습니다. 첫 비어 있지 않은 줄이 {FORMAL_CYCLE_START_MARKER:?}로 시작하는 입력으로 새 작업싸이클을 시작하세요. 세션 인계에는 첫 비어 있지 않은 줄이 정확한 표식 {FORMAL_CYCLE_RECOVERY_MARKER:?}로 시작하는 입력이 필요합니다. 종료하려면 첫 비어 있지 않은 줄의 맨 앞에 {FORMAL_CYCLE_END_MARKER:?}를 쓰세요"
        ),
        _ => return None,
    };
    Some(CodexHookResponse::Block { reason })
}

fn validate_case4_protected_live(
    manager: &ProjectCodexHookManager,
    installation_id: &str,
    admission: &BashAdmission,
    admission_id: &str,
    store: &BashAdmissionStore,
    bootstrap_root: &Path,
    project_root: &Path,
) -> EntryResult<()> {
    if admission.execution_kind() == BashAdmissionExecutionKind::FreshExecution {
        termination::require_no_stop_request(manager, installation_id, admission.cycle_id())?;
    }
    let context = manager.resolve_installed_context(installation_id)?;
    validate_resolved_context_roots(&context, bootstrap_root, project_root)?;
    if context.cycle_id() != admission.cycle_id()
        || context.database_path() != admission.canonical_database_path()
        || bootstrap_root != admission.canonical_bootstrap_root()
        || project_root != admission.canonical_project_root()
    {
        return Err("보호 실행 허용의 경로나 작업 사이클이 현재 유효한 문맥과 다릅니다".into());
    }
    let root = RootContext { observations: Default::default(),
        cycle_id: context.cycle_id(),
        bootstrap_root: path_text(bootstrap_root, "BootstrapRoot")?,
        project_root: path_text(project_root, "ProjectRoot")?,
        logical_id: context.root_logical_agent_id(),
    };
    let binding = validate_case4_installation(
        manager,
        installation_id,
        &context,
        bootstrap_root,
        project_root,
    )?;
    if binding.association_sha256 != admission.association_sha256()
        || binding.executable_sha256 != admission.executable_sha256()
        || binding.executable_path != admission.canonical_executable_path()
    {
        return Err("보호 실행 허용이 현재 유효한 설치 바인딩과 다릅니다".into());
    }
    clarification::validate_operation_turn(
        &context,
        &root,
        admission.runtime_session_id(),
        admission.runtime_turn_id(),
        admission.original_argv(),
    )?;
    let execution_kind = classify_case4_execution(
        admission,
        store,
        &context,
        &root,
        &binding.executable_path,
        Some(admission_id),
    )?;
    if execution_kind != admission.execution_kind() {
        return Err("보호 실행 허용의 실행 종류가 효과 발생 전에 변경되었습니다".into());
    }
    if admission.operation() == "FinalClose" && execution_kind == BashAdmissionExecutionKind::FreshExecution {
        let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), root.cycle_id)?.into_records();
        project_documents::require_normal_closeout(
            bootstrap_root, project_root, root.cycle_id, &records,
            admission.runtime_session_id(), admission.runtime_turn_id(),
        )?;
    }
    Ok(())
}

pub(crate) fn run_protected_cycle(args: &[String]) -> EntryResult<()> {
    run_protected_cycle_with_io(args, &mut io::stdin().lock())
}

fn validate_case4_execution_environment(
    operation: &str,
    execution_kind: BashAdmissionExecutionKind,
    check_report_environment: impl FnOnce() -> EntryResult<()>,
) -> EntryResult<()> {
    if operation == "FinalClose" && execution_kind == BashAdmissionExecutionKind::FreshExecution {
        check_report_environment()?;
    }
    Ok(())
}

fn run_protected_cycle_with_io(args: &[String], stdin: &mut impl Read) -> EntryResult<()> {
    run_protected_cycle_with_preparer(args,stdin,crate::canonical_cycle_entrypoint::prepare_recovery_observation)
}

fn run_protected_cycle_with_preparer(args:&[String],stdin:&mut impl Read,
    mut prepare_observation:impl FnMut(&[String],&[u8],&str,&str)->EntryResult<Option<PreparedRecoveryObservation>>,
)->EntryResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&[
        "repo-root",
        "installation-id",
        "cycle-id",
        "runtime-session-id",
        "runtime-turn-id",
        "tool-use-id",
        "admission-id",
        "admission-token",
    ])?;
    let repo_root = options.required_non_blank("repo-root")?;
    let installation_id = options.required_non_blank("installation-id")?;
    let cycle_id = options.required_non_blank("cycle-id")?;
    for field in ["runtime-session-id", "runtime-turn-id", "tool-use-id"] {
        options.required_non_blank(field)?;
    }
    let admission_id = options.required_non_blank("admission-id")?;
    let raw_token = options.required_non_blank("admission-token")?;
    let roots = resolve_hook_project_roots(repo_root)?;
    let bootstrap_root = roots.bootstrap_root().as_path();
    let project_root = roots.project_root().as_path();
    let manager = ProjectCodexHookManager::new(bootstrap_root)?;
    let store = BashAdmissionStore::new(bootstrap_root, cycle_id)?;
    let executable = current_hook_executable()?;
    let mut actual_argv = vec![
        path_text(&executable, "현재 실행 파일")?.to_owned(),
        crate::PROTECTED_CYCLE_ROUTE.to_owned(),
    ];
    actual_argv.extend_from_slice(args);
    let admission = store.authenticate_pending(admission_id, raw_token)?;

    let reject_before_execution = |error: &dyn std::fmt::Display,
                                   report: bool|
     -> Box<dyn std::error::Error + Send + Sync> {
        let rejected = store.reject_pending(admission_id, raw_token);
        if report {
            use ody_application::services::operational_failure_service::{
                FailureEffect, FailurePoint,
            };
            let effect =
                if rejected.is_ok() { FailureEffect::NotStarted } else { FailureEffect::Unknown };
            eprintln!(
                "{}",
                crate::operational_failure_entrypoint::diagnostic(
                    bootstrap_root,
                    admission.canonical_database_path(),
                    cycle_id,
                    FailurePoint::ProtectedOperation,
                    admission.operation(),
                    admission_id,
                    &error.to_string().replace(raw_token, "[redacted]"),
                    effect
                )
            );
        }
        match rejected {
            Ok(_) => format!("Ody 보호 변경 작업의 실행 전 거부 PreEffectRejected: {error}").into(),
            Err(reason) => format!("Ody 보호 변경 작업이 효과 발생 전에 실패했습니다({error}). 최종 거부 처리도 실패했습니다: {reason}").into(),
        }
    };
    let mut preparing_report = false;
    let prepared = (|| -> EntryResult<(Vec<String>, Vec<u8>,Option<PreparedRecoveryObservation>,Option<crate::canonical_cycle_entrypoint::PreparedDispatch>)> {
        admission.verify_materialized_protected_argv(admission_id, raw_token, &actual_argv)?;
        if admission.installation_id() != installation_id
            || admission.cycle_id() != cycle_id
            || admission.runtime_session_id() != options.required_non_blank("runtime-session-id")?
            || admission.runtime_turn_id() != options.required_non_blank("runtime-turn-id")?
            || admission.tool_use_id() != options.required_non_blank("tool-use-id")?
        {
            return Err("보호 호출 식별 정보가 실행 허가와 다릅니다".into());
        }
        validate_case4_protected_live(
            &manager,
            installation_id,
            &admission,
            admission_id,
            &store,
            bootstrap_root,
            project_root,
        )?;
        validate_case4_execution_environment(
            admission.operation(),
            admission.execution_kind(),
            crate::project_report_entrypoint::require_report_execution_environment,
        )?;
        let mutation_args = strip_case4_metadata(
            admission
                .original_argv()
                .get(1..)
                .ok_or("보호된 원래 argv에 실행파일이 없습니다")?,
        )?;
        let original = parse_single_shell_command(admission.command())?;
        let (normalized, inline) = inline_input_arguments(&original)?;
        let exact_input = if let Some(payload) = inline {
            if normalized != admission.original_argv() {
                return Err("인라인 입력이 인증된 작업 argv와 다릅니다".into());
            }
            let mut extra = [0_u8];
            if stdin.read(&mut extra)? != 0 {
                return Err("인라인 입력을 사용하려면 프로세스 stdin이 비어 있고 EOF 상태여야 합니다".into());
            }
            read_case4_stdin(&mut io::Cursor::new(payload.into_bytes()), admission.stdin())?
        } else {
            read_case4_stdin(stdin, admission.stdin())?
        };
        let dispatch=crate::canonical_cycle_entrypoint::prepare_protected_input(&mutation_args,&exact_input,Some(&mut preparing_report))?;
        let recovery=prepare_observation(&mutation_args,&exact_input,
            admission_id,admission.runtime_session_id())?;
        Ok((mutation_args, exact_input,recovery,dispatch))
    })();
    let (mutation_args, exact_input, prepared_recovery, prepared_dispatch) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => return Err(reject_before_execution(&error, preparing_report)),
    };

    let _control_lock = match store.try_cycle_control_lock() {
        Ok(lock) => lock,
        Err(error) => {
            let _ = store.reject_pending(admission_id, raw_token);
            return Err(format!("Ody 보호 변경 작업을 시작하지 않았습니다: {error}").into());
        }
    };
    if let Err(error) = validate_case4_protected_live(
        &manager,
        installation_id,
        &admission,
        admission_id,
        &store,
        bootstrap_root,
        project_root,
    ) {
        let _ = store.reject_pending(admission_id, raw_token);
        return Err(format!("Ody 보호 변경 작업 PreEffectRejected: {error}").into());
    }

    if let Some(prepared)=&prepared_recovery {
        if let Err(error)=prepared.validate_before_effect(admission.canonical_database_path(),cycle_id,&exact_input)
            .and_then(|()|crate::canonical_cycle_entrypoint::validate_protected_input(&mutation_args,&exact_input)) {
            let _=store.reject_pending(admission_id,raw_token);
            return Err(format!("Ody 보호 복구 작업 PreEffectRejected: {error}").into());
        }
    }
    if let Some(dispatch) = &prepared_dispatch {
        if let Err(error) = dispatch.validate_before_effect().and_then(|()| {
            termination::require_no_stop_request(&manager, installation_id, cycle_id)
        }) {
            return Err(reject_before_execution(&error, true));
        }
    }
    if let Err(error) = store.begin_execution(admission_id, raw_token) {
        return Err(match store.reject_pending(admission_id, raw_token) {
            Ok(_) => format!(
                "Ody 보호 변경 작업은 canonical 실행을 시작하지 않았으며 PreEffectRejected로 분류됐습니다: {error}"
            )
            .into(),
            Err(classification_error) => format!(
                "Ody 보호 변경 작업이 효과를 시작하지 않은 채 시작 단계에서 실패했습니다 ({error}); 실행 허가가 이미 소진됐거나 영속 상태를 확인할 수 없으므로 재시도는 금지됩니다: {classification_error}"
            )
            .into(),
        });
    }
    let report_started = prepared_dispatch.is_some();
    let mut dispatch_output = None;
    let mut recovery_output=None;
    let result = if let Some(prepared)=&prepared_recovery {
        crate::canonical_cycle_entrypoint::run_prepared_recovery(&mutation_args,exact_input,prepared).map(|output|{
            let outcome=output.outcome;recovery_output=Some(output);outcome
        })
    } else if let Some(dispatch) = prepared_dispatch {
        dispatch.reserve().map(|output| {
            let outcome = output.outcome();
            dispatch_output = Some(output);
            outcome
        })
    }else if admission.operation() == "RecordDelegationOmission" {
        crate::canonical_cycle_entrypoint::omission_report::record(&admission, exact_input)
    } else {
        crate::canonical_cycle_entrypoint::run_protected(&mutation_args, exact_input)
    };
    let outcome = match result {
        Ok(crate::canonical_cycle_entrypoint::ProtectedMutationOutcome::FreshExecution) => {
            BashAdmissionExecutionKind::FreshExecution
        }
        Ok(crate::canonical_cycle_entrypoint::ProtectedMutationOutcome::ExactStoredReplay) => {
            BashAdmissionExecutionKind::ExactStoredReplay
        }
        Err(error) => {
            let confirmed_no_commit = admission.operation() == "SubmitJudgment"
                && matches!(
                    error.downcast_ref::<DelegatedLifecycleError>(),
                    Some(DelegatedLifecycleError::Evidence(
                        CanonicalEvidenceServiceError::Store(store_error)
                    )) if store_error.commit_effect() == CanonicalCommitEffect::ConfirmedNoCommit
                );
            use ody_application::services::operational_failure_service::{FailureEffect, FailurePoint};
            let redacted = error.to_string().replace(raw_token, "[redacted]");
            let message = if confirmed_no_commit || report_started
                || crate::operational_failure_entrypoint::required_operation_failure(error.as_ref())
            {
                crate::operational_failure_entrypoint::diagnostic(bootstrap_root,
                    admission.canonical_database_path(), cycle_id, FailurePoint::ProtectedOperation,
                    admission.operation(), admission_id, &redacted,
                    if confirmed_no_commit { FailureEffect::ConfirmedNoCommit } else { FailureEffect::Unknown })
            } else {
                crate::operational_failure_entrypoint::indeterminate_execution(bootstrap_root,
                    admission.canonical_database_path(), cycle_id, admission.operation(),
                    admission_id, &redacted)
            };
            eprintln!("{message}");
            if confirmed_no_commit {
                match store.mark_confirmed_no_effect(admission_id) {
                    Ok(_) => {
                        return Err(format!(
                            "Ody SubmitJudgment의 canonical 추가 기록이 커밋되지 않았음을 확인했습니다: {error}"
                        )
                        .into());
                    }
                    Err(classification_error) => {
                        let _ = store.mark_indeterminate(admission_id);
                        return Err(format!(
                            "Ody SubmitJudgment의 추가 기록은 커밋되지 않았지만 실행 허가 분류에 실패했습니다; 재시도는 금지됩니다: {classification_error}; 원래 오류: {error}"
                        )
                        .into());
                    }
                }
            }
            let _ = store.mark_indeterminate(admission_id);
            return Err(format!(
                "Ody 보호 변경 작업은 실행 시작 후 PartialOrUnknownEffect 상태입니다: {error}"
            )
            .into());
        }
    };
    let completion:EntryResult<()>=match store.complete_execution(admission_id, outcome) {
        Ok(BashAdmissionPostOutcome::FreshExecution { .. }
        | BashAdmissionPostOutcome::ExactStoredReplay { .. }) => Ok(()),
        Ok(BashAdmissionPostOutcome::PartialOrUnknownEffect { .. }) => Err(
            "Ody 보호 변경 작업의 결과가 허가된 실행 종류와 다릅니다; 재시도는 금지됩니다"
                .into(),
        ),
        Ok(BashAdmissionPostOutcome::PreEffectRejected { .. }) => {
            Err("실행 중인 실행 허가가 예기치 않게 PreEffectRejected 상태로 바뀌었습니다".into())
        }
        Ok(BashAdmissionPostOutcome::ConfirmedNoEffect { .. }) => {
            Err("실행 중인 실행 허가가 예기치 않게 ConfirmedNoEffect 상태로 바뀌었습니다".into())
        }
        Err(error) => {
            let _ = store.mark_indeterminate(admission_id);
            eprintln!("{}", crate::operational_failure_entrypoint::diagnostic(bootstrap_root,
                admission.canonical_database_path(), cycle_id,
                ody_application::services::operational_failure_service::FailurePoint::ProtectedOperation,
                admission.operation(), admission_id, &error.to_string().replace(raw_token, "[redacted]"),
                ody_application::services::operational_failure_service::FailureEffect::Committed));
            Err(format!(
                "Ody 보호 변경 작업의 결과를 영속적으로 분류하지 못해 PartialOrUnknownEffect 상태입니다: {error}"
            )
            .into())
        }
    };
    completion?;
    drop(_control_lock);
    if let Some(output) = dispatch_output {
        output.emit(&mut io::stdout().lock()).map_err(|error| format!(
            "보고서 예약은 커밋되고 분류되었지만 프롬프트 전달에 실패했습니다: {error}"
        ))?;
    }
    if let Some(output)=recovery_output {
        let notice=host_observation::prepare_notice(bootstrap_root,installation_id,
            admission.runtime_session_id(),&Sha256Digest::of_payload(admission_id.as_bytes()).to_string())
            .unwrap_or_else(|error|{eprintln!("Ody 관측 결과 안내 준비 실패; 원래 제어 응답은 유지합니다: {error}");None});
        let encoded=output.emit(&mut io::stdout().lock(),notice.as_ref().map(|notice|notice.text.as_str()))
            .map_err(|error|format!("RecoverReturn 영수증은 커밋되고 분류됐지만 출력에 실패했습니다: {error}"))?;
        if let Some(notice)=notice && let Err(error)=notice.acknowledge(&encoded) {
            eprintln!("Ody 관측 안내는 출력됐지만 전달 영수증 저장은 실패했습니다: {error}");
        }
    }
    Ok(())
}

pub(crate) fn run(args: &[String], invoked_as: &Path) -> EntryResult<()> {
    if args.first().is_some_and(|command| command == "dispatch-project") {
        return dispatch_project(&args[1..], invoked_as);
    }
    if args.first().is_some_and(|command| matches!(command.as_str(),"handle-project"|"observe-project")) {
        validate_handle_project_process(&args[1..], invoked_as)?;
        if dispatch_check_only(&CliOptions::parse(&args[1..])?)? {
            writeln!(io::stdout().lock(), "{{\"hook_entry\":\"ready\",\"mutated\":false}}")?;
            return Ok(());
        }
    }
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    run_with_io(args, &mut stdin, &mut stdout)
}

fn validate_handle_project_process(args: &[String], invoked_as: &Path) -> EntryResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "installation-id", "check-only"])?;
    dispatch_check_only(&options)?;
    let roots = resolve_hook_project_roots(options.required_non_blank("repo-root")?)?;
    let manager = ProjectCodexHookManager::new(roots.bootstrap_root().as_path())?;
    let target = manager.resolve_dispatch_target()?;
    if target.installation_id() != options.required_non_blank("installation-id")?
        || invoked_as != target.executable_path()
        || current_hook_executable()? != target.executable_path()
    {
        return Err(
            "internal hook handler requires the exact active 설치된 실행 파일 provenance"
                .into(),
        );
    }
    Ok(())
}

fn run_with_io(args: &[String], stdin: &mut impl Read, stdout: &mut impl Write) -> EntryResult<()> {
    run_with_activity_reader(
        args,
        stdin,
        stdout,
        &mut |_,_|Err("제어 훅은 부가 호스트 IO를 수행할 수 없습니다".into()),
    )
}

fn run_with_activity_reader(
    args: &[String],
    stdin: &mut impl Read,
    stdout: &mut impl Write,
    read_activity: &mut impl FnMut(&str, &str) -> EntryResult<Vec<serde_json::Value>>,
) -> EntryResult<()> {
    let Some(command) = args.first() else {
        return Err(
            "훅 명령이 없습니다 (setup-plan, setup, status, disable, rollback, dispatch-project 또는 handle-project 필요)"
                .into(),
        );
    };
    match command.as_str() {
        "setup-plan" => setup_plan(&args[1..], stdout),
        "setup" => setup_project(&args[1..], stdout),
        "status" => status_project(&args[1..], stdout),
        "disable" => restore_project(&args[1..], stdout, false),
        "rollback" => restore_project(&args[1..], stdout, true),
        "handle-project" => handle_project(&args[1..], stdin, stdout, read_activity),
        "observe-project" => host_observation::drain_collection(&args[1..],stdin),
        _ => Err(format!("지원하지 않는 훅 명령: {command:?}").into()),
    }
}

fn dispatch_project(args: &[String], invoked_as: &Path) -> EntryResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "check-only","channel"])?;
    let handler=match options.value("channel") {
        None|Some("control")=>"handle-project",
        Some("observation")=>"observe-project",
        Some(_)=>return Err("훅 디스패치 채널은 control 또는 observation이어야 합니다".into()),
    };
    let check_only = dispatch_check_only(&options)?;
    let verified_bootstrap_root = resolve_installed_bootstrap_root(options.required_non_blank("repo-root")?)?;
    let bootstrap_root = verified_bootstrap_root.as_path();
    let manager = ProjectCodexHookManager::new(bootstrap_root)?;
    let target = validate_dispatch_project_process(&manager, invoked_as)?;
    #[cfg(unix)]
    {
        let mut command = Command::new(target.executable_path());
        command.args(["hook", handler, "--repo-root"])
            .arg(bootstrap_root)
            .args(["--installation-id", target.installation_id()]);
        if check_only {
            command.args(["--check-only", "true"]);
        }
        let error = command.exec();
        return Err(error.into());
    }
    #[cfg(not(unix))]
    Err("고정 프로젝트 훅 디스패치에는 Unix 프로세스 교체가 필요합니다".into())
}

fn dispatch_check_only(options: &CliOptions) -> EntryResult<bool> {
    match options.value("check-only") {
        None => Ok(false),
        Some("true") => Ok(true),
        Some(_) => Err("check-only에는 true만 사용할 수 있습니다".into()),
    }
}

fn validate_dispatch_project_process(
    manager: &ProjectCodexHookManager,
    invoked_as: &Path,
) -> EntryResult<ProjectHookDispatchTarget> {
    let target = manager.resolve_dispatch_target()?;
    if target.stable_gate_path() != invoked_as
        || target.stable_gate_path() != current_hook_executable()?.as_path()
    {
        return Err(
            "내부 훅 디스패처에는 정확하고 불변인 고정 게이트 출처 증명이 필요합니다".into()
        );
    }
    Ok(target)
}

fn setup_plan(args: &[String], stdout: &mut impl Write) -> EntryResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "installation-id"])?;
    let verified_bootstrap_root = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
    let bootstrap_root = verified_bootstrap_root.as_path();
    let installation_id = options.required_non_blank("installation-id")?;
    let source_executable = std::fs::canonicalize(std::env::current_exe()?)?;
    let plan = ProjectCodexHookManager::new(bootstrap_root)?
        .setup_plan(&source_executable, installation_id)?;
    writeln!(
        stdout,
        "{{\"status\":\"planned\",\"repository_root\":{},\"installation_id\":{},\"candidate_sha256\":{},\"original_hooks_sha256\":{},\"installed_hooks_sha256\":{},\"stable_gate_sha256\":{},\"executable_sha256\":{},\"mutated\":false}}",
        json_string(path_text(bootstrap_root, "BootstrapRoot")?),
        json_string(&plan.installation_id),
        json_string(&plan.candidate_sha256),
        json_optional(plan.original_hooks_sha256.as_deref()),
        json_string(&plan.installed_hooks_sha256),
        json_string(&plan.stable_gate_sha256),
        json_string(&plan.executable_sha256),
    )?;
    Ok(())
}

fn setup_project(args: &[String], stdout: &mut impl Write) -> EntryResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&[
        "repo-root",
        "installation-id",
        "candidate-sha256",
        "restart-pointer",
    ])?;
    let verified_bootstrap_root = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
    let bootstrap_root = verified_bootstrap_root.as_path();
    let project_root = bootstrap_root.join("project");
    let (legacy_repair_database_path, legacy_repair_cycle_id) = options
        .value("restart-pointer")
        .map(|pointer| resolve_cycle_context(bootstrap_root, &project_root, pointer))
        .transpose()?
        .map_or((None, None), |(database, cycle)| (Some(database), Some(cycle)));
    let source_executable = std::fs::canonicalize(std::env::current_exe()?)?;
    let receipt = ProjectCodexHookManager::new(bootstrap_root)?.setup(&ProjectHookSetupInput {
        source_executable,
        installation_id: options.required_non_blank("installation-id")?.into(),
        candidate_sha256: options.required_non_blank("candidate-sha256")?.into(),
        legacy_repair_database_path,
        legacy_repair_cycle_id,
    })?;
    let disposition = match receipt.disposition() {
        ProjectHookSetupDisposition::Installed => "installed",
        ProjectHookSetupDisposition::AlreadyConfigured => "already_configured",
        ProjectHookSetupDisposition::PayloadUpdated => "payload_updated",
        ProjectHookSetupDisposition::ConfigurationUpdated => "configuration_updated",
        ProjectHookSetupDisposition::Rebound => "rebound",
    };
    let fresh_session_required = matches!(
        receipt.disposition(),
        ProjectHookSetupDisposition::Installed | ProjectHookSetupDisposition::ConfigurationUpdated
    );
    // A healthy receipt alone cannot establish that the immutable gate can
    // enter the current payload. Check the real processes without a hook event.
    #[cfg(unix)]
    {
        let gate = receipt.stable_gate_path().ok_or("setup에 고정 훅 관문이 없습니다")?;
        for channel in ["control","observation"] {
        let check = Command::new(gate)
            .args(["hook", "dispatch-project", "--repo-root"])
            .arg(bootstrap_root).args(["--channel",channel,"--check-only", "true"]).output()?;
        let ready = serde_json::from_slice::<serde_json::Value>(&check.stdout).ok()
            .is_some_and(|value| value["hook_entry"] == "ready" && value["mutated"] == false);
        if !check.status.success() || !ready {
            return Err(format!("설치된 훅 진입점 확인 실패: {}",
                String::from_utf8_lossy(&check.stderr).trim_end()).into());
        }
        }
    }
    writeln!(
        stdout,
        "{{\"status\":{},\"repository_root\":{},\"bound_cycle_id\":{},\"installation_id\":{},\"stable_gate_path\":{},\"stable_gate_sha256\":{},\"executable_path\":{},\"executable_sha256\":{},\"installed_hooks_sha256\":{},\"configured\":true,\"formal_admission\":\"first_nonblank_line_starts_with_exact_{FORMAL_CYCLE_START_MARKER}\",\"formal_plan_decision\":\"same_session_stage3_waiting_userapproval_first_nonblank_line_starts_with_exact_{FORMAL_CYCLE_PLAN_DECISION_MARKER}\",\"session_handoff\":\"automatic_first_root_UserPromptSubmit_of_bound_cycle\",\"manual_recovery\":\"first_nonblank_line_starts_with_exact_{FORMAL_CYCLE_RECOVERY_MARKER}\",\"cycle_end_admission\":\"first_nonblank_line_starts_with_exact_{FORMAL_CYCLE_END_MARKER}\",\"fresh_session_required\":{},\"uninstall_required\":true}}",
        json_string(disposition),
        json_string(path_text(bootstrap_root, "BootstrapRoot")?),
        json_optional(receipt.active_cycle_id()),
        json_string(receipt.installation_id()),
        json_optional(receipt.stable_gate_path().and_then(|path| path.to_str()),),
        json_optional(receipt.stable_gate_sha256()),
        json_string(path_text(receipt.executable_path(), "프로젝트 로컬 실행 파일")?),
        json_string(receipt.executable_sha256()),
        json_string(receipt.installed_hooks_sha256()),
        fresh_session_required,
    )?;
    Ok(())
}

fn status_project(args: &[String], stdout: &mut impl Write) -> EntryResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root"])?;
    let verified_bootstrap_root = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
    let bootstrap_root = verified_bootstrap_root.as_path();
    let manager = ProjectCodexHookManager::new(bootstrap_root)?;
    let status = manager.status()?;
    let exits = status.installation_id().map(|id| manager.operational_exits(id)).transpose()?.unwrap_or_default();
    let exits = exits.iter().map(|exit| serde_json::json!({"cycle_id":exit.cycle_id(), "reason":exit.reason, "record_sha256":exit.sha256().ok(), "database_recording":exit.evidence.get("database_recording"), "normal_completion":false})).collect::<Vec<_>>();
    let configured = status.state() == ProjectHookState::Configured;
    let uninstall_required = status.state() != ProjectHookState::Disabled;
    writeln!(
        stdout,
        "{{\"status\":{},\"repository_root\":{},\"installation_id\":{},\"bound_cycle_id\":{},\"pending_cycle_id\":{},\"bound_cycle_state\":{},\"installed_hooks_sha256\":{},\"stable_gate_path\":{},\"stable_gate_sha256\":{},\"executable_sha256\":{},\"configured\":{},\"formal_admission\":\"first_nonblank_line_starts_with_exact_{FORMAL_CYCLE_START_MARKER}\",\"formal_plan_decision\":\"same_session_stage3_waiting_userapproval_first_nonblank_line_starts_with_exact_{FORMAL_CYCLE_PLAN_DECISION_MARKER}\",\"session_handoff\":\"automatic_first_root_UserPromptSubmit_of_bound_cycle\",\"manual_recovery\":\"first_nonblank_line_starts_with_exact_{FORMAL_CYCLE_RECOVERY_MARKER}\",\"cycle_end_admission\":\"first_nonblank_line_starts_with_exact_{FORMAL_CYCLE_END_MARKER}\",\"operational_exits\":{},\"operational_exit_cleanup_pending\":{},\"uninstall_required\":{}}}",
        json_string(project_hook_state_name(status.state())),
        json_string(path_text(bootstrap_root, "BootstrapRoot")?),
        json_optional(status.installation_id()),
        json_optional(status.active_cycle_id()),
        json_optional(status.pending_cycle_id()),
        json_optional(status.bound_cycle_state().map(bound_cycle_state_name)),
        json_optional(status.installed_hooks_sha256()),
        json_optional(status.stable_gate_path().and_then(|path| path.to_str())),
        json_optional(status.stable_gate_sha256()),
        json_optional(status.executable_sha256()),
        configured,
        serde_json::to_string(&exits)?,
        status.operational_exit().is_some(),
        uninstall_required,
    )?;
    Ok(())
}

fn restore_project(args: &[String], stdout: &mut impl Write, rollback: bool) -> EntryResult<()> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root"])?;
    let verified_bootstrap_root = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
    let bootstrap_root = verified_bootstrap_root.as_path();
    let manager = ProjectCodexHookManager::new(bootstrap_root)?;
    let codex_thread_id = current_codex_thread_id()?;
    let disposition = if rollback {
        rollback_after_preflight(
            || {
                manager.preflight_rollback(Some(&codex_thread_id))?;
                Ok(())
            },
            || crate::project_report_entrypoint::lock_for_rollback(bootstrap_root),
            |guard| {
                crate::project_report_entrypoint::stop_for_rollback_locked(bootstrap_root, guard)
            },
            |guard| {
                crate::project_report_entrypoint::require_stopped_for_rollback_locked(
                    bootstrap_root,
                    guard,
                )
            },
            |_| Ok(manager.rollback(Some(&codex_thread_id))?),
        )?
    } else {
        manager.disable(Some(&codex_thread_id))?
    };
    let status = match disposition {
        ProjectHookRestoreDisposition::Restored => "restored",
        ProjectHookRestoreDisposition::ConfigurationRestoredArtifactsRetained => {
            "configuration_restored_artifacts_retained"
        }
        ProjectHookRestoreDisposition::AlreadyDisabled => "already_disabled",
        ProjectHookRestoreDisposition::CleanupCompleted => "cleanup_completed",
    };
    let artifacts_retained = matches!(
        disposition,
        ProjectHookRestoreDisposition::ConfigurationRestoredArtifactsRetained
    );
    writeln!(
        stdout,
        "{{\"status\":{},\"operation\":{},\"repository_root\":{},\"configured\":false,\"artifacts_retained\":{},\"fresh_session_required\":{},\"uninstall_required\":{}}}",
        json_string(status),
        json_string(if rollback { "rollback" } else { "disable" }),
        json_string(path_text(bootstrap_root, "BootstrapRoot")?),
        artifacts_retained,
        artifacts_retained,
        artifacts_retained,
    )?;
    Ok(())
}

fn rollback_after_preflight<Guard, T>(
    preflight: impl FnOnce() -> EntryResult<()>,
    acquire_report_lifecycle: impl FnOnce() -> EntryResult<Guard>,
    stop_report_server: impl FnOnce(&Guard) -> EntryResult<()>,
    require_absent_server_state: impl FnOnce(&Guard) -> EntryResult<()>,
    cleanup_hook_artifacts: impl FnOnce(&Guard) -> EntryResult<T>,
) -> EntryResult<T> {
    preflight()?;
    let guard = acquire_report_lifecycle()?;
    stop_report_server(&guard)?;
    require_absent_server_state(&guard)?;
    cleanup_hook_artifacts(&guard)
}


#[allow(clippy::too_many_lines)]
fn handle_project(
    args: &[String],
    stdin: &mut impl Read,
    stdout: &mut impl Write,
    _read_activity: &mut impl FnMut(&str, &str) -> EntryResult<Vec<serde_json::Value>>,
) -> EntryResult<()> {
    let mut raw = Vec::new();
    stdin.read_to_end(&mut raw)?;
    let input = CodexHookInput::parse(raw)?;
    if let Some(response) = termination::accept_end_before_observation(args, &input)? {
        let end_state = Ok(stage_notice::NoticeState { label: "사용자 종료 요청".into(), closeout: None });
        stdout.write_all(&stage_notice::event_output(args, &input, &response, Some(&end_state), &mut HookReadPhase::default())?)?;
        stdout.flush()?;
        if let Err(error)=project_documents::acknowledge_output(args,&response) {
            eprintln!("Ody 프로젝트 문맥은 출력됐지만 전달 영수증 저장은 실패했습니다: {error}");
        }
        return Ok(());
    }
    // A stopped trace owner cannot consume the native control-hook deadline. The formal
    // End path above never enters the supplementary database.
    let _observation_budget = ody_evidence_db::development_trace::TraceAccessBudget::new(
        std::time::Duration::from_millis(if input.event_name() == "Interrupt" {
            250
        } else {
            1500
        }),
    );
    let mut trace_errors = Vec::new();
    let mut reads = HookReadPhase::for_hook(args);
    let queue_only = input.is_pre_tool_use()
        && input.tool_activity().is_some_and(|tool| {
            tool.kind == ody_project_system::codex_hook::activity::ToolActivityKind::QueueOnly
        });
    let start = input.subagent_start().is_some();
    let trace = if queue_only || start {
        None
    } else {
        match activity_trace::ActivityTrace::resolve_in_phase(args, &input, &mut reads) {
            Ok(trace) => trace,
            Err(error) => {
                trace_errors.push(error.to_string());
                None
            }
        }
    };
    if ((input.stop().is_some() && trace.is_none())
        || input
            .user_prompt()
            .is_some_and(|prompt| is_user_termination_prompt(prompt.prompt())))
        && let Err(error) = activity_trace::observe_unlinked_conversation_receipt_in_phase(args, &input, &mut reads)
    {
        trace_errors.push(error.to_string());
    }
    // A stored input alone does not prove its decision or canonical effects were recorded.
    // Suppress a notice only when every observation made by this delivery is a replay.
    let tool_observation = trace.as_ref().map(|trace| trace.observe_tool_in_phase(&input, &mut reads)).transpose();
    let mut replayed = match tool_observation {
        Ok(Some(Some(receipt))) => {
            Some(matches!(receipt, ody_domain::raw_evidence::RawEvidenceAppend::Replayed(_)))
        }
        Err(error) => {
            trace_errors.push(error.to_string());
            None
        }
        _ => None,
    };
    if trace.as_ref().is_some_and(|trace| trace.accepted_user_prompt_replay(&input)) {
        replayed = Some(true);
    }
    if let Some(trace) = &trace
        && let Err(error) = trace.observe_runtime_receipt_in_phase(&input, &mut reads)
    {
        trace_errors.push(error.to_string());
    }
    // Observation cannot grant authority to a later effect. Routing starts a fresh interval.
    reads.clear();
    let response = handle_project_response_in_phase(args, &input, &mut replayed, &mut reads);
    // Routing may append, recover a return, or release an association. SessionStart normally
    // observes; operational-exit paths explicitly clear reads after retiring a broken association.
    if input.session_start().is_none() {
        reads.clear();
    }
    let trace_was_missing = trace.is_none();
    let trace = if trace_was_missing && !start {
        match activity_trace::ActivityTrace::resolve_in_phase(args, &input, &mut reads) {
            Ok(trace) => trace,
            Err(error) => {
                trace_errors.push(error.to_string());
                None
            }
        }
    } else {
        trace
    };
    if let Some(trace) = &trace {
        // Queue policy is decided before storage. A newly attached formal turn can also
        // become observable during routing; retain its received call exactly once.
        if trace_was_missing {
            match trace.observe_tool_in_phase(&input, &mut reads) {
                Ok(Some(receipt)) => {
                    replayed = Some(
                        replayed.unwrap_or(true)
                            && matches!(
                                receipt,
                                ody_domain::raw_evidence::RawEvidenceAppend::Replayed(_)
                            ),
                    );
                }
                Ok(None) => {}
                Err(error) => trace_errors.push(error.to_string()),
            }
        }
        match trace.observe_boundary_in_phase(&input, &mut reads) {
            Ok(Some(boundary_replayed)) => {
                replayed = Some(replayed.unwrap_or(true) && boundary_replayed);
            }
            Ok(None) => {}
            Err(error) => trace_errors.push(error.to_string()),
        }
        // A supplementary request receipt says nothing about delivery of the
        // control response (for example a necessary reconnect/Stop notice).
        if let Err(error)=trace.request_collection(args,&input) {
            trace_errors.push(format!("Codex 대화·웹 활동 수집: {error}"));
        }
        if let Ok(response) = &response {
            match trace.observe_decision_in_phase(&input, response, &mut reads) {
                Ok(Some(receipt)) => {
                    replayed = Some(
                        replayed.unwrap_or(true)
                            && matches!(
                                receipt,
                                ody_domain::raw_evidence::RawEvidenceAppend::Replayed(_)
                            ),
                    );
                }
                Ok(None) => {}
                Err(error) => trace_errors.push(error.to_string()),
            }
        }
    }
    if input.user_prompt().is_some() || input.session_start().is_some() {
        match activity_trace::observe_unlinked_conversation_receipt_in_phase(args, &input, &mut reads) {
            Ok(Some(receipt)) => {
                replayed = Some(
                    replayed.unwrap_or(true)
                        && matches!(
                            receipt,
                            ody_domain::raw_evidence::RawEvidenceAppend::Replayed(_)
                        ),
                );
            }
            Ok(None) => {}
            Err(error) => trace_errors.push(error.to_string()),
        }
    }
    if trace.is_none()
        && trace_errors.is_empty()
        && let Ok(response) = &response
    {
        match activity_trace::observe_unconfirmed_decision_in_phase(args, &input, response, &mut reads) {
            Ok(Some(receipt)) => {
                replayed = Some(matches!(
                    receipt,
                    ody_domain::raw_evidence::RawEvidenceAppend::Replayed(_)
                ))
            }
            Ok(None) => {}
            Err(error) => trace_errors.push(error.to_string()),
        }
    }
    let mut response = match response {
        Ok(response) => response,
        Err(error) => {
            let notice = crate::operational_failure_entrypoint::hook_diagnostic(args,
                &Sha256Digest::of_payload(input.raw()).to_string(), &error.to_string());
            return Err(format!("{notice}\n활동 기록 확인: {}", trace_errors.join("; ")).into());
        }
    };
    // Resolve the closeout label only for the matching user operation or an actual diagnostic.
    let show_state = input.user_prompt().is_some_and(|p| is_user_termination_prompt(p.prompt()))
        || (input.session_start().is_none() && replayed != Some(true)
            && stage_notice::event_action(&response).is_some());
    let display = show_state.then(|| stage_notice::current_in_phase(args, &mut reads));
    if let Some(Ok(display)) = &display {
        response = display.accept_user_closeout(&input, response);
    }
    if input.is_observation_only() && trace.is_none()
        && !matches!(response.control_response(), CodexHookResponse::DenyPermission { .. }) {
        response = response.without_notice();
    }
    if let Some(tool) = input.tool_activity() && let Some(failure) = tool.failure_notice() {
        let prior = match &response {
            CodexHookResponse::WithNotice { kind: CodexHookNoticeKind::Error, notice: Some(text), .. }
                if text != &failure => format!(" · {text}"),
            _ => String::new(),
        };
        let actor = trace.as_ref().map_or("도구", activity_trace::ActivityTrace::notice_actor);
        response = response.with_notice_kind(CodexHookNoticeKind::Error,
            format!("{failure}{prior} · {actor} · {} · 호출 {}", tool.tool_name, tool.call_id));
    }
    if replayed == Some(true) && input.session_start().is_none() {
        response = response.without_notice();
    }
    if !trace_errors.is_empty() {
        if matches!(response.control_response(), CodexHookResponse::Continue)
            && input.tool_activity().is_some_and(|tool| tool.response.is_some())
        {
            response = CodexHookResponse::AddPostToolContext {
                context: format!(
                    "Ody 활동 기록 실패. 원래 도구 결과는 유지합니다: {}",
                    trace_errors.join("; ")
                ),
            };
        }
        let failure = input
            .tool_activity()
            .and_then(|tool| tool.failure_notice())
            .map_or_else(String::new, |notice| format!("{notice}; "));
        response =
            response.with_notice_kind(CodexHookNoticeKind::Error, format!("{failure}활동 기록 실패: {}", trace_errors.join("; ")));
    }
    if response.denial_summary().is_some() && replayed != Some(true)
        && let Some(notice) = activity_trace::tool_notice(&input, &response, trace.as_ref()) {
        let kind = activity_trace::tool_notice_kind(&input, &response);
        response = response.with_notice_kind(kind, notice);
    }
    let response = project_documents::recover_output(args, &input, response);
    let response = document_sources::after_hook(args, &input, response);
    let response = crate::short_term_memory_entrypoint::after_hook(args, &input, response);
    let observation_notice = host_observation::prepare_hook_notice(args, &input)
        .unwrap_or_else(|error| {
            eprintln!("Ody 관측 결과 안내 준비 실패; 원래 제어 응답은 유지합니다: {error}");
            None
        });
    let response = match (CliOptions::parse(args), current_hook_executable()) {
        (Ok(options), Ok(executable)) => match options.value("repo-root") {
            Some(root) => crate::read_reuse::rewrite(Path::new(root), &input, response, &executable),
            None => response,
        },
        _ => response,
    };
    let encoded = stage_notice::event_output(args, &input, &response, display.as_ref(), &mut reads)?;
    let progress = trace.as_ref().and_then(|trace| {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos();
        match trace.prepare_report_in_phase(&input, &response, replayed, now, &mut reads) {
            Ok(progress) => progress,
            Err(error) => {
                eprintln!("Ody 중간보고 문맥 준비 실패; 원래 제어와 도구 결과는 유지합니다: {error}");
                None
            }
        }
    });
    let (encoded, progress) = match progress {
        Some(progress) => match progress.decorate(&encoded) {
            Ok(decorated) => (decorated, Some(progress)),
            Err(error) => {
                eprintln!("Ody 중간보고 문맥 조합 실패; 원래 응답은 유지합니다: {error}");
                (encoded, None)
            }
        },
        None => (encoded, None),
    };
    let (encoded, observation_notice) = if let Some(notice) = observation_notice {
        match notice.decorate(&encoded) {
            Ok(decorated)=>(decorated,Some(notice)),
            Err(error)=>{
                eprintln!("Ody 관측 결과 안내 준비 실패; 원래 제어 응답은 유지합니다: {error}");
                (encoded,None)
            }
        }
    } else { (encoded,None) };
    let encoded = if encoded.len() < 8192 { encoded } else { (|| -> EntryResult<Vec<u8>> {
        let options = CliOptions::parse(args)?;
        let root = Path::new(options.required_non_blank("repo-root")?);
        crate::retained_output::decorate(root, &input, &encoded, &current_hook_executable()?)
    })().unwrap_or_else(|error| {
        eprintln!("Ody 출력 원문 참조를 보관하지 못했습니다; 원래 응답은 유지합니다: {error}");
        encoded
    }) };
    stdout.write_all(&encoded)?;
    stdout.flush()?;
    if let Some(notice) = &observation_notice && let Err(error) = notice.acknowledge(&encoded) {
        eprintln!("Ody 관측 안내는 출력됐지만 전달 영수증 저장은 실패했습니다: {error}");
    }
    if let Err(error) = document_sources::acknowledge_output(args, &input, &response) {
        eprintln!("Ody 문서 동기화 알림 영수증 저장 실패: {error}");
    }
    if let Err(error) = project_documents::acknowledge_output(args, &response) {
        eprintln!("Ody 프로젝트 문맥은 출력됐지만 전달 영수증 저장은 실패했습니다: {error}");
    }
    if let Some(progress) = &progress && let Err(error) = progress.acknowledge() {
        eprintln!("Ody 중간보고 문맥은 출력됐지만 영수증 저장은 실패했습니다: {error}");
    }
    if let Err(error) = crate::short_term_memory_entrypoint::acknowledge_output(args, &input, &response) {
        eprintln!("Ody 기억 복원 결과는 출력됐지만 영수증을 저장하지 못했습니다: {error}");
    }
    Ok(())
}


fn handle_project_response_in_phase(
    args: &[String],
    input: &CodexHookInput,
    observations_replayed: &mut Option<bool>,
    reads: &mut HookReadPhase,
) -> EntryResult<CodexHookResponse> {
    reads.observations.set_hook_trigger(input)?;
    if let Some(response) = termination::accept_end_before_observation(args, input)? {
        return Ok(response);
    }
    if let Some(response) = termination::resume_accepted_stop(args, input, reads)? {
        return Ok(response);
    }
    if let Some(response) = operational_exit::pending_conversation_boundary(
        args, input, "작업싸이클 준비 예약은 남아 있지만 현재 준비 작업을 소유한 주체가 없습니다",
    ) {
        reads.clear();
        return Ok(response);
    }
    if project_documents::is_handoff_continuation(args, input)? {
        return Ok(CodexHookResponse::Continue);
    }
    let user_prompt_intent = input.user_prompt().map(|prompt| user_prompt_intent(prompt.prompt()));
    if input.session_start().is_some() {
        return Ok(active_session_notice_in_phase(args, reads).unwrap_or_else(|error| {
            if let Some(response) = operational_exit::unreadable_conversation_boundary(args, input, &error.to_string()) {
                reads.clear();
                return response;
            }
            CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error, stage_notice::with_label(&format!(
                "Ody 시작 상태를 확인하지 못했습니다: {error}. 작업싸이클을 자동 재개하지 않습니다. 기존 연결을 확인한 뒤 수동 복구 {FORMAL_CYCLE_RECOVERY_MARKER} 또는 종료 {FORMAL_CYCLE_END_MARKER}를 선택하세요."
            ), stage_notice::unavailable_label()))
        }));
    }
    if input.is_observation_only() {
        return Ok(withdrawal::permission(args, input, reads).unwrap_or_else(|error| {
            CodexHookResponse::DenyPermission { message: format!("Ody 사용자 철회 확인 실패: {error}. 기존 권한 요청의 승인·취소 결과로 간주하지 마세요.") }
        }));
    }
    if user_prompt_intent == Some(UserPromptIntent::Ambiguous) {
        let response = CodexHookResponse::Block {
            reason: format!(
                "Ody 제어 입력 거부: 첫 명령 줄에는 {FORMAL_CYCLE_START_MARKER:?}, {FORMAL_CYCLE_PLAN_DECISION_MARKER:?}, {FORMAL_CYCLE_RECOVERY_MARKER:?}, {FORMAL_CYCLE_END_MARKER:?} 중 둘 이상을 포함할 수 없습니다. 명령은 첫 비어 있지 않은 줄의 맨 앞에서 시작하며, 이후 줄은 내용으로 보존됩니다."
            ),
        };
        return Ok(response);
    }
    if user_prompt_intent == Some(UserPromptIntent::Casual) {
        let response = casual_recovery_notice_best_effort_in_phase(args, &input, reads);
        return Ok(if input.user_prompt().is_some_and(|prompt|
            ody_domain::cycle_prompt::CURRENT.needs_guidance(prompt.prompt())) {
            let guidance = format!(
                "Ody 명령 입력 안내: 첫 비어 있지 않은 줄의 맨 앞에 아래 표식을 정확히 쓰세요. 표식 뒤에는 설명을 붙일 수 있습니다.\n시작: {FORMAL_CYCLE_START_MARKER}\n계획 승인·정정: {FORMAL_CYCLE_PLAN_DECISION_MARKER}\n수동 복구: {FORMAL_CYCLE_RECOVERY_MARKER}\n수동 종료: {FORMAL_CYCLE_END_MARKER}\n이번 입력은 명령으로 실행하지 않았으며 일반 내용으로 전달합니다. 사례 설명이나 인용이었다면 다시 입력할 필요가 없습니다."
            );
            match response {
                CodexHookResponse::WithNotice { response, notice, .. } => CodexHookResponse::WithNotice {
                    response,
                    kind: CodexHookNoticeKind::Error,
                    notice: Some(match notice {
                        Some(existing) => format!("{existing}\n{guidance}"),
                        None => guidance,
                    }),
                },
                other => other.with_notice_kind(CodexHookNoticeKind::Error, guidance),
            }
        } else { response });
    }
    let static_help = input.bash_pre_tool().is_some_and(|bash| {
        parse_single_shell_command(bash.command()).ok().is_some_and(|arguments| {
            current_hook_executable().ok().is_some_and(|executable| {
                arguments.first().map(String::as_str) == executable.to_str()
                    && crate::is_help_request(&arguments[1..])
            })
        })
    });
    let bash_pre_guard = case4_bash_pre_guard(&input)?;
    if let Case4BashPreGuard::Deny(reason) = &bash_pre_guard {
        return Ok(CodexHookResponse::DenyPreTool { reason: reason.clone() });
    }
    let bash_post_relevance = case4_bash_post_is_relevant(&input)?;
    if bash_post_relevance == Some(false)
        || (matches!(&bash_pre_guard, Case4BashPreGuard::IrrelevantBash) && args.is_empty())
    {
        return Ok(CodexHookResponse::Continue);
    }
    let relevant_bash_post = bash_post_relevance == Some(true);
    let requires_mode = ody_project_system::codex_hook::workspace_scope::requires_mode(input);
    let mut known_product_effect = false;
    (|| -> EntryResult<CodexHookResponse> {
        let options = CliOptions::parse(args)?;
        options.ensure_only(&["repo-root", "installation-id"])?;
        let verified_bootstrap = resolve_installed_bootstrap_root(options.required_non_blank("repo-root")?)?;
        let bootstrap_root = verified_bootstrap.as_path();
        let expected_project_root = bootstrap_root.join("project");
        let project_root = expected_project_root.as_path();
        let project_prefix = crate::delegated_prompt_file::project_shell_prefix(bootstrap_root);
        let prefixed_public_read = input.bash_pre_tool().is_some_and(|bash| {
            bash.command().strip_prefix(&project_prefix)
                .and_then(|command| parse_single_shell_command(command).ok())
                .zip(current_hook_executable().ok())
                .is_some_and(|(arguments, executable)| executable.to_str()
                    .is_some_and(|path| public_read_only_command(&arguments, path)))
        });
        let product_effect = if prefixed_public_read {
            ody_project_system::codex_hook::product_effect::ProductEffectObservation::NoKnownProductEffect
        } else {
            ody_project_system::codex_hook::product_effect::classify(input, bootstrap_root, project_root)
        };
        known_product_effect = matches!(
            &product_effect,
            ody_project_system::codex_hook::product_effect::ProductEffectObservation::Known(_)
        );
        let installation_id = options.required_non_blank("installation-id")?;
        let manager = ProjectCodexHookManager::new(bootstrap_root)?;
        if manager.cached_command_is_exactly_disabled(installation_id)? {
            return Ok(if matches!(&bash_pre_guard, Case4BashPreGuard::BoundMutation) {
                CodexHookResponse::DenyPreTool {
                    reason: "Ody 보호 대상 Bash 실행 허용 거부: 고정 훅 설치가 비활성화되어 있습니다"
                        .to_owned(),
                }
            } else {
                CodexHookResponse::Continue
            });
        }
        let association = match manager.resolve_installed_association(installation_id) {
            Ok(association) => association,
            Err(error) => {
                if static_help {
                    return Ok(CodexHookResponse::Continue);
                }
                if matches!(product_effect, ody_project_system::codex_hook::product_effect::ProductEffectObservation::Known(_)) {
                    return Ok(CodexHookResponse::DenyPreTool {
                        reason: format!("Ody 제품에 대한 효과 거부 (AssociationUnavailable): {error}"),
                    });
                }
                if matches!(&bash_pre_guard, Case4BashPreGuard::BoundMutation) {
                    return Ok(CodexHookResponse::DenyPreTool {
                        reason: format!(
                            "Ody 보호 대상 Bash 실행 허용 거부: 설치된 연결이 충돌하거나 유효하지 않습니다: {error}"
                        ),
                    });
                }
                return association_failure_response(
                    input,
                    format!(
                        "Ody 복구 검사가 안전을 위해 차단되었습니다: 설치된 연결이 충돌하거나 유효하지 않습니다: {error}"
                    ),
                );
            }
        };
        if let Some(response) = delegation_control::detached_end_interrupt(
            &manager, installation_id, &association, bootstrap_root, input,
        )? {
            return Ok(response);
        }
        let stop_cycles: Vec<&str> = match &association {
            ProjectHookAssociation::Bound(cycle) | ProjectHookAssociation::Pending(cycle) => vec![cycle],
            ProjectHookAssociation::TerminalPending { active_cycle_id, pending_cycle_id } => vec![active_cycle_id, pending_cycle_id],
            ProjectHookAssociation::Unbound => vec![],
        };
        for cycle in stop_cycles {
            if user_prompt_intent == Some(UserPromptIntent::Start) {
                termination::require_no_stop_request(&manager, installation_id, cycle)?;
            }
            if let Some(denial) = termination::stop_request_gate(&manager, installation_id, cycle, bootstrap_root, input)? {
                return Ok(denial);
            }
        }
        if static_help {
            // Help needs no successful cycle/delegation replay, but must preserve an
            // already proven frozen FinalClose turn just like every other Pre tool.
            if let ProjectHookAssociation::Bound(cycle_id) = &association {
                let database = bootstrap_root.join(".xavi/cycles").join(cycle_id).join("canonical.sqlite3");
                if let Ok(snapshot) = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(&database, cycle_id)
                {
                    if same_root_turn_pre_tool_after_final_close(
                        input, snapshot.state().view(), snapshot.records().last().map(|record| record.source()),
                    ) {
                        return Ok(final_close_pre_tool_denial());
                    }
                }
            }
            return Ok(CodexHookResponse::Continue);
        }
        if let ProjectHookAssociation::Bound(cycle_id) = &association {
            if let Some(response) = product_effect::root_case_or_dialogue(
                input, bootstrap_root, project_root, cycle_id,
            )? {
                return Ok(response);
            }
        }
        if !matches!(&association, ProjectHookAssociation::Unbound)
            || user_prompt_intent == Some(UserPromptIntent::Start)
        {
            resolve_hook_project_roots(options.required_non_blank("repo-root")?)?;
        }
        // Only exact Ody control commands retain their existing protected admission path.
        // Ordinary file/command work is scoped before the Unbound early return as well.
        if let Some(bash) = input.bash_pre_tool()
            && let Some(reason) = project_prefixed_mutation_notice(
                bash.command(), &project_prefix,
                path_text(&current_hook_executable()?, "설치된 실행 파일")?,
            )
        {
            return Ok(CodexHookResponse::DenyPreTool { reason });
        }
        let code_command = input.bash_pre_tool().and_then(|bash| {
            let prefixed_read = bash.command().strip_prefix(&project_prefix);
            let arguments = parse_single_shell_command(prefixed_read.unwrap_or(bash.command())).ok()?;
            let executable = current_hook_executable().ok()?;
            (arguments.first().map(String::as_str) == executable.to_str()
                && crate::code_evidence_entrypoint::is_command(&arguments)
                // The generated cwd prefix must not hide a formal read from the
                // actor/cycle checks below. Capture/seal keep their exact argv contract.
                && (prefixed_read.is_none() || arguments.get(2).is_some_and(|value| value == "read")))
                .then_some(arguments)
        });
        if code_command.as_ref().is_some_and(|arguments|
            crate::code_evidence_entrypoint::is_mutation(arguments))
            && !matches!(&association, ProjectHookAssociation::Bound(_)) {
            return Ok(CodexHookResponse::DenyPreTool {
                reason: "코드 capture/seal은 현재 Stage 5/7 담당만 사용할 수 있습니다".into(),
            });
        }
        let verification_command = input.bash_pre_tool().and_then(|bash| {
            let arguments = parse_single_shell_command(bash.command()).ok()?;
            (arguments.first().map(String::as_str) == current_hook_executable().ok()?.to_str()
                && crate::verification_entrypoint::is_command(&arguments)).then_some(arguments)
        });
        let failure_command = input.bash_pre_tool().and_then(|bash| {
            let arguments = parse_single_shell_command(bash.command()).ok()?;
            (arguments.first().map(String::as_str) == current_hook_executable().ok()?.to_str()
                && crate::operational_failure_entrypoint::is_command(&arguments)).then_some(arguments)
        });
        if failure_command.is_some() && !matches!(&association, ProjectHookAssociation::Bound(_)) {
            return Ok(CodexHookResponse::DenyPreTool { reason: "실패 검토에는 현재 결속된 루트가 필요합니다".into() });
        }
        let restriction_command = input.bash_pre_tool().and_then(|bash| {
            let arguments = parse_single_shell_command(bash.command()).ok()?;
            (arguments.first().map(String::as_str) == current_hook_executable().ok()?.to_str()
                && crate::delegated_restriction_entrypoint::is_command(&arguments)).then_some(arguments)
        });
        if restriction_command.is_some() && !matches!(&association, ProjectHookAssociation::Bound(_)) {
            return Ok(CodexHookResponse::DenyPreTool { reason: "사용자 철회 기록은 현재 연결된 작업싸이클에서만 가능합니다".into() });
        }
        let assist_command = input.bash_pre_tool().and_then(|bash| {
            let arguments = parse_single_shell_command(bash.command()).ok()?;
            (arguments.first().map(String::as_str) == current_hook_executable().ok()?.to_str()
                && arguments.get(1).is_some_and(|group| group == "assist")
                && crate::work_assist::valid_args(&arguments[2..])).then_some(arguments)
        });
        let output_command = input.bash_pre_tool().and_then(|bash| {
            let arguments = parse_single_shell_command(bash.command()).ok()?;
            (arguments.first().map(String::as_str) == current_hook_executable().ok()?.to_str()
                && arguments.get(1).is_some_and(|group| group == "output")
                && crate::retained_output::valid_args(&arguments[2..])).then_some(arguments)
        });
        if let Some(arguments) = &output_command {
            if !crate::retained_output::command_matches_actor(&arguments[2..], bootstrap_root, input)? {
                return Ok(CodexHookResponse::DenyPreTool { reason: "출력 참조가 다른 작업공간·세션·에이전트에 속합니다".into() });
            }
        }
        if (assist_command.is_some() || output_command.is_some()) && matches!(&association, ProjectHookAssociation::Unbound)
            && input.observed_runtime_agent_id().is_some()
        {
            return Ok(CodexHookResponse::DenyPreTool { reason: "유지보수 보조 도구는 루트만 사용할 수 있습니다".into() });
        }
        if !matches!(&association, ProjectHookAssociation::Bound(_))
            && let Some(arguments) = verification_reads::exact(input, bootstrap_root)
            && arguments.get(2).map(String::as_str) == Some("read-result") {
            let options=CliOptions::parse(&arguments[3..])?;
            let cycle=options.required_non_blank("cycle-id")?;
            if !cycle.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_')) {return Err("결과의 작업싸이클 식별자가 유효하지 않습니다".into());}
            let database=bootstrap_root.join(".xavi/cycles").join(cycle).join("canonical.sqlite3");
            let snapshot=ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database,cycle)?;
            return Ok(if verification_reads::allowed(input,&snapshot,bootstrap_root)? {CodexHookResponse::Continue}
                else if input.event_name() == "PermissionRequest" {
                    CodexHookResponse::DenyPermission {message:"저장된 결과 조회 주체가 원래 작업싸이클 권한과 다릅니다".into()}
                } else {CodexHookResponse::DenyPreTool {reason:"저장된 결과 조회 주체가 원래 작업싸이클 권한과 다릅니다".into()}});
        }
        if verification_command.is_some() && !matches!(&association, ProjectHookAssociation::Bound(_)) {
            return Ok(CodexHookResponse::DenyPreTool { reason: "관리형 검증에는 활성 작업싸이클이 필요합니다".into() });
        }
        let memory_command = input.bash_pre_tool().and_then(|bash| {
            let arguments = parse_single_shell_command(bash.command()).ok()?;
            if !crate::short_term_memory_entrypoint::is_command(&arguments) { return None; }
            let executable = current_hook_executable().ok()?;
            let program = Path::new(&arguments[0]);
            (executable.to_str() == Some(arguments[0].as_str())
                || program.file_name()?.to_str()?.starts_with("xavi-bootstrap-"))
                .then_some((bash, arguments, executable))
        });
        let document_command = input.bash_pre_tool().and_then(|bash| {
            let arguments = parse_single_shell_command(bash.command()).ok()?;
            let executable = current_hook_executable().ok()?;
            (arguments.first().map(String::as_str) == executable.to_str()
                && project_documents::is_command(&arguments)).then_some(arguments)
        });
        if document_command.is_some() && !matches!(&association, ProjectHookAssociation::Bound(_)) {
            return Ok(CodexHookResponse::DenyPreTool {
                reason: "project-docs에는 진행 중인 프로젝트 문서 마감이 필요합니다; Ody 유지보수는 프로젝트 쓰기 권한을 부여하지 않습니다".into(),
            });
        }
        let mut memory_response = CodexHookResponse::Continue;
        if let Some((bash, arguments, active)) = &memory_command {
            if input.observed_runtime_agent_id().is_some()
                || !crate::short_term_memory_entrypoint::actor_command_matches(arguments, bootstrap_root, input.runtime_session_id())
            {
                return Ok(CodexHookResponse::DenyPreTool {
                    reason: "Ody 메모리에는 현재 루트와 정확히 일치하는 작업공간/세션이 필요합니다".to_owned(),
                });
            }
            if !matches!(association, ProjectHookAssociation::Unbound | ProjectHookAssociation::Bound(_)) {
                return Ok(CodexHookResponse::DenyPreTool {
                    reason: "Ody 메모리에는 확정된 작업공간 연결이 필요합니다".to_owned(),
                });
            }
            if !ody_project_system::short_term_memory::MemoryStore::enabled(bootstrap_root).unwrap_or(false) {
                return Ok(CodexHookResponse::DenyPreTool {
                    reason: "Ody 메모리를 사용할 수 없습니다. ./ody memory status를 확인하세요.".to_owned(),
                });
            }
            if active.to_str() != Some(arguments[0].as_str()) {
                // An update can replace the payload between UserPromptSubmit and PreToolUse.
                // Validate just the retained artifact, then emit only the CURRENT executable.
                if !manager.matches_retained_payload(Path::new(&arguments[0]), active).unwrap_or(false) {
                    return Ok(CodexHookResponse::DenyPreTool {
                        reason: "Ody 메모리가 이전 실행파일을 검증하지 못했습니다. 현재 메모리 명령을 사용하세요.".to_owned(),
                    });
                }
                let mut updated = arguments.clone();
                updated[0] = path_text(active, "설치된 실행파일")?.to_owned();
                memory_response = CodexHookResponse::AllowPreToolWithUpdatedInput {
                    updated_input: bash.updated_input_with_command(&encode_single_shell_command(&updated)?)?,
                };
            }
        }
        let ody_control = input.bash_pre_tool().is_some_and(|bash| {
            // The supplied project prefix is also valid for read-only DB inspection.
            // Mutations retain the exact single-command admission contract.
            let prefixed_read = bash.command().strip_prefix(&project_prefix);
            parse_single_shell_command(prefixed_read.unwrap_or(bash.command())).ok().is_some_and(|arguments| {
                current_hook_executable().ok().and_then(|path| path.to_str().map(str::to_owned))
                    .is_some_and(|executable| {
                        public_read_only_command(&arguments, &executable)
                            || prefixed_read.is_none()
                                && bash_command_target(&arguments, &executable) == BashCommandTarget::PublicMutation
                            || arguments.first() == Some(&executable)
                                && match arguments.get(1).map(String::as_str).zip(arguments.get(2).map(String::as_str)) {
                                    Some(("hook", "status") | ("report", "start" | "status" | "stop" | "open")) => prefixed_read.is_none(),
                                    _ => false,
                                }
                    })
            })
        }) || memory_command.is_some() || code_command.is_some() || document_command.is_some() || verification_command.is_some() || restriction_command.is_some() || assist_command.is_some() || output_command.is_some();
        let scope_denial = if !ody_control || matches!(&association, ProjectHookAssociation::Unbound)
            && input.observed_runtime_agent_id().is_some()
        {
            use ody_project_system::codex_hook::workspace_scope::{self, WorkspaceMode};
            let mode = if matches!(&association, ProjectHookAssociation::Unbound) {
                WorkspaceMode::Maintenance
            } else {
                WorkspaceMode::WorkCycle
            };
            workspace_scope::pre(input, bootstrap_root, project_root, mode, &[], &[], &[], false)
        } else {
            None
        };
        if !matches!(&association, ProjectHookAssociation::Bound(_)) {
            if let Some(response) = scope_denial.clone() {
                return Ok(response);
            }
        }
        // Maintenance must reject delegation before this former early queue/control route.
        // In a cycle, the existing assignment-specific gate still owns permission.
        if input.tool_activity().is_some_and(|tool| {
            use ody_project_system::codex_hook::activity::ToolActivityKind;
            matches!(tool.kind, ToolActivityKind::QueueOnly | ToolActivityKind::InterruptAgent)
        }) {
            return delegation_control::pre(args, input);
        }
        if user_prompt_intent == Some(UserPromptIntent::End) {
            return route_cycle_end_request(
                &manager,
                bootstrap_root,
                project_root,
                installation_id,
                &association,
                &input,
                reads,
            );
        }
        let mut context = match association {
            ProjectHookAssociation::Bound(cycle) => {
                let context = reads.context_for_cycle(bootstrap_root, installation_id, &cycle)?;
                let legacy_project_root =
                    case5_legacy_project_root(&context, bootstrap_root)?;
                let initial_snapshot = context.shared_snapshot();
                let state = initial_snapshot.state();
                if input.stop().is_some() && matches!(state.view(), CycleStateView::FinalClose | CycleStateView::EarlyTerminated(_)) {
                    let records = initial_snapshot.records();
                    let joined_root = input.observed_runtime_agent_id().is_none()
                        && records.iter().enumerate().any(|(position, record)| {
                            stored_source_is_root_control_turn(records, position)
                                && record.source().runtime().runtime_session_ref().value()
                                    == Some(input.runtime_session_id())
                        });
                    let explicit_end = if joined_root {
                        false
                    } else if let Some(final_close) = records.last() {
                        termination::completed_cycle_end_matches_stop(
                            bootstrap_root, context.cycle_id(), final_close.source(), input,
                        )?
                    } else {
                        false
                    };
                    if !joined_root && !explicit_end {
                        return Ok(CodexHookResponse::Continue.without_notice());
                    }
                }
                if case5_legacy_terminal_stop_recovery(
                    state.is_terminal(),
                    legacy_project_root,
                    &input,
                ) {
                    let legacy_project_root = legacy_project_root.ok_or(
                        "Case 5 종료 연결 복구에 레거시 ProjectRoot가 없습니다",
                    )?;
                    return Ok(match recover_case5_terminal_association(
                        &manager,
                        bootstrap_root,
                        legacy_project_root,
                        installation_id,
                        &context,
                        &input,
                    ) {
                        Ok(()) => CodexHookResponse::Continue,
                        Err(error) => CodexHookResponse::Block {
                            reason: format!(
                                "Ody Case 5 종료 연결 복구가 안전을 위해 차단되었습니다: {error}"
                            ),
                        },
                    });
                }
                validate_resolved_context_roots(&context, bootstrap_root, project_root)?;
                let document_root = RootContext { observations: std::rc::Rc::clone(&reads.observations),
                    cycle_id: context.cycle_id(), bootstrap_root: path_text(bootstrap_root, "BootstrapRoot")?,
                    project_root: path_text(project_root, "ProjectRoot")?, logical_id: context.root_logical_agent_id(),
                };
                let document_boundary = input.stop().is_some() || document_command.is_some()
                    || known_product_effect || matches!(&bash_pre_guard, Case4BashPreGuard::BoundMutation);
                let has_document_closeout = document_boundary
                    && project_documents::pending(&document_root, initial_snapshot.records(), input)?.is_some();
                let needs_root_attachment = !state.is_terminal()
                    && !has_document_closeout
                    && (input.is_pre_tool_use() || input.stop().is_some())
                    && input.observed_runtime_agent_id().is_none()
                    && context.runtime_session_id() == Some(input.runtime_session_id())
                    && root_formal_turn_status_in_records(&input, initial_snapshot.records())
                        == RootFormalTurnStatus::Casual;
                if needs_root_attachment {
                    let attach_root = RootContext { observations: std::rc::Rc::clone(&reads.observations),
                        cycle_id: context.cycle_id(),
                        bootstrap_root: path_text(bootstrap_root, "BootstrapRoot")?,
                        project_root: path_text(project_root, "ProjectRoot")?,
                        logical_id: context.root_logical_agent_id(),
                    };
                    if let Err(error) = user_continuation::attach_pending(
                        context.database_path(), &attach_root, installation_id,
                        input.runtime_session_id(),
                    ) {
                        if known_product_effect {
                            let category = if error.to_string().contains("cycle control lock is busy") {
                                "ControlBusy"
                            } else {
                                "ContinuationPending"
                            };
                            let reason=if category == "ControlBusy" {format!("Ody 제품 효과 거부 ({category}): {error}")}
                                else {crate::operational_failure_entrypoint::hook_diagnostic(args,
                                    &Sha256Digest::of_payload(input.raw()).to_string(),&format!("필수 루트 보충 입력 연결 실패: {error}"))};
                            return Ok(CodexHookResponse::DenyPreTool { reason });
                        }
                        // The original protected/delegation owner still rejects an unproven
                        // turn. A failed supplemental read cannot replace that decision.
                    }
                    match root_turn_recovery::attach(input, &context, &attach_root) {
                        Ok(true) if matches!(&bash_pre_guard, Case4BashPreGuard::BoundMutation) => {
                            // This command was constructed from the preceding head. Let the
                            // existing admission producer derive its next command from the new one.
                            return Ok(CodexHookResponse::DenyPreTool {
                                reason: root_turn_recovery::CONNECTED.into(),
                            });
                        }
                        Err(error) if matches!(&bash_pre_guard, Case4BashPreGuard::BoundMutation) => {
                            let busy=error.downcast_ref::<ody_project_system::codex_hook::BashAdmissionError>()
                                == Some(&ody_project_system::codex_hook::BashAdmissionError::ControlBusy);
                            let reason=if busy {format!("{} 확인 결과: {error}", root_turn_recovery::WAITING)} else {
                                crate::operational_failure_entrypoint::hook_diagnostic(args,
                                    &Sha256Digest::of_payload(input.raw()).to_string(),&format!("필수 루트 실행권 연결 실패: {error}"))};
                            return Ok(CodexHookResponse::DenyPreTool { reason });
                        }
                        _ => {}
                    }
                }
                let snapshot = if needs_root_attachment {
                    reads.clear();
                    reads.snapshot(context.database_path(), context.cycle_id())?
                } else {
                    initial_snapshot
                };
                let records = snapshot.records();
                let state = snapshot.state();
                if let Some(receipt) = activity_trace::observe_unconfirmed_start(
                    bootstrap_root, context.cycle_id(), records, input,
                )? {
                    *observations_replayed = Some(matches!(
                        receipt, ody_domain::raw_evidence::RawEvidenceAppend::Replayed(_)
                    ));
                }
                if same_root_turn_pre_tool_after_final_close(
                    &input,
                    state.view(),
                    records.last().map(|record| record.source()),
                ) {
                    return Ok(final_close_pre_tool_denial());
                }
                let bound_root = RootContext { observations: std::rc::Rc::clone(&reads.observations),
                    cycle_id: context.cycle_id(),
                    bootstrap_root: path_text(bootstrap_root, "BootstrapRoot")?,
                    project_root: path_text(project_root, "ProjectRoot")?,
                    logical_id: context.root_logical_agent_id(),
                };
                if let Some(outcome) = operational_failure::route(input, context.database_path(), &bound_root, &snapshot)? {
                    return Ok(outcome.into_response());
                }
                if let Some(arguments) = &failure_command {
                    let is_root = input.observed_runtime_agent_id().is_none()
                        && root_formal_turn_status_in_records(input, records) == RootFormalTurnStatus::Current;
                    let root_id = ody_application::services::control_boundary_service::root_turn_recovery::latest_root(records)
                        .map(|r| r.source().record_id());
                    return Ok(match crate::operational_failure_entrypoint::validate_scope(arguments, bootstrap_root, root_id, is_root) {
                        Ok(()) => CodexHookResponse::Continue,
                        Err(error) => CodexHookResponse::DenyPreTool {
                            reason: if is_root {
                                format!("{error}. 다음 명령으로 조회하세요: cycle failure-review --repo-root <BootstrapRoot>.")
                            } else { error.to_string() },
                        },
                    });
                }
                if let Some(response) = project_documents::pre(
                    &bound_root, records, input, document_command.as_deref(),
                )? {
                    return Ok(response);
                }
                if input.stop().is_some()
                    && let Some(outcome) = project_documents::resume_stop(&context, &bound_root, input)?
                {
                    let released = outcome.release_authority().is_some();
                    let release = release_terminal_cycle_after_stop(
                        &manager, installation_id, &context, input, &bound_root, outcome.release_authority(),
                    );
                    let response = outcome.into_response();
                    if let Err(error) = release {
                        return Ok(operational_exit::after_failed_stop(
                            &bound_root, input, &snapshot, "association-release", &error.to_string(),
                        ).into_response());
                    }
                    return if released {
                        project_documents::after_release(&bound_root, context.database_path(), input, response).map(stage_notice::ended)
                    } else { Ok(response) };
                }
                if input.subagent_start().is_some() {
                    return reconcile_delegated_event(
                        context.database_path(),
                        &bound_root,
                        |records, state| {
                            if subagent_start_is_formal_in_snapshot(&input, records, state)? {
                                route_subagent_start_in_snapshot(
                                    &input,
                                    context.database_path(),
                                    &bound_root,
                                    records,
                                    state,
                                )
                            } else {
                                Ok(CodexHookResponse::Continue)
                            }
                        },
                    );
                }
                if input.is_pre_tool_use()
                    && input.tool_activity().is_some_and(|tool| {
                        use ody_project_system::codex_hook::activity::ToolActivityKind;
                        tool.kind == ToolActivityKind::TriggerTurn
                    })
                    && (formal_activity_source(&records, input)?.is_some()
                        || followup::targets_formal_worker(input, &records))
                {
                    return followup::pre(input, context.database_path(), &bound_root);
                }
                if assist_command.is_some() || output_command.is_some() {
                    let root = input.observed_runtime_agent_id().is_none()
                        && root_formal_turn_status_in_records(input, records) == RootFormalTurnStatus::Current;
                    let allowed = root || product_effect::current_child(input, records, state)?.is_some();
                    return Ok(if allowed { CodexHookResponse::Continue } else {
                        CodexHookResponse::DenyPreTool { reason: "보조 도구에는 현재 루트 또는 배정된 담당 권한이 필요합니다; 제공된 JSON만 변환합니다".into() }
                    });
                }
                if let Some(arguments) = &restriction_command {
                    if !matches!(state.view(), CycleStateView::Active(attempt)
                        if stage_uses_delegated_lifecycle(attempt.stage()))
                    {
                        return Ok(CodexHookResponse::DenyPreTool {
                            reason: "철회에는 활성 위임 배정이 필요합니다".into(),
                        });
                    }
                    let is_root = input.observed_runtime_agent_id().is_none()
                        && root_formal_turn_status_in_records(input, records) == RootFormalTurnStatus::Current;
                    let delegate = product_effect::current_child(input, records, state)?;
                    let view = DelegatedLifecycleService::project_snapshot(records, state)?;
                    let encoded = view.injection().map(CompleteDelegatedInjection::encode);
                    let injection_id = records.iter().rev().find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle
                        && encoded.as_deref() == Some(r.source().payload())).map(|r| r.source().record_id());
                    let root_id = ody_application::services::control_boundary_service::root_turn_recovery::latest_root(records)
                        .map(|r| r.source().record_id());
                    let allowed = (is_root || delegate.is_some())
                        && crate::delegated_restriction_entrypoint::matches_scope(arguments, bootstrap_root, injection_id, root_id, is_root);
                    return Ok(if allowed { CodexHookResponse::Continue } else { CodexHookResponse::DenyPreTool {
                        reason: "사용자 철회는 현재 root만 기록할 수 있으며 조회도 같은 담당·지시·작업공간에 결속되어야 합니다".into(),
                    }});
                }
                if let Some(arguments) = &verification_command {
                    if arguments.get(2).is_some_and(|a| a == "read-evidence" || a == "read-result") {
                        return Ok(if verification_reads::allowed(input, &snapshot, bootstrap_root)? {
                            CodexHookResponse::Continue
                        } else { CodexHookResponse::DenyPreTool {
                            reason: "근거 조회에는 현재 루트 또는 원래의 현재 Test 담당과 검증된 동일 작업싸이클의 실행/파일이 필요합니다".into(),
                        }});
                    }
                    if !matches!(state.view(), CycleStateView::Active(attempt)
                        if stage_uses_delegated_lifecycle(attempt.stage()))
                    {
                        return Ok(CodexHookResponse::DenyPreTool {
                            reason: "검증에는 활성 위임 배정이 필요합니다".into(),
                        });
                    }
                    let delegate = product_effect::current_child(input, records, state)?;
                    let view = DelegatedLifecycleService::project_snapshot(records, state)?;
                    let injection = view.injection();
                    let injection_id = injection.and_then(|i| records.iter().find(|r|
                        r.source().kind() == CanonicalSourceKind::InjectionBundle && r.source().payload() == i.encode()))
                        .map(|r| r.source().record_id());
                    let root = root_formal_turn_status_in_records(input, records) == RootFormalTurnStatus::Current;
                    let action = arguments.get(2).map(String::as_str);
                    let managed = injection.is_some_and(|i| ody_application::services::selective_verification::managed::is_managed(i.stage_work_input()));
                    let actor = match action {
                        Some("review-inputs") => managed && ((root && input.observed_runtime_agent_id().is_none())
                            || delegate.is_some() && crate::CliOptions::parse(&arguments[3..])
                                .is_ok_and(|options| options.value("input-json").is_none())),
                        Some("prepare") => root && state.attempt().is_some_and(|a| a.stage() == CanonicalStage::Verification),
                        Some("run") => delegate.is_some() && managed,
                        Some("result") => delegate.is_some() && injection.is_some_and(|i|
                            i.attempt().stage() == CanonicalStage::Verification && i.declares_stage8_check_matrix_contract()),
                        Some("status") => root || delegate.is_some(),
                        _ => false,
                    };
                    let allowed = actor && crate::verification_entrypoint::matches_scope(arguments, bootstrap_root, injection_id);
                    return Ok(if allowed { CodexHookResponse::Continue } else { CodexHookResponse::DenyPreTool {
                        reason: "검증에는 현재 담당, 정확한 지시와 작업공간이 필요합니다".into(),
                    }});
                }
                if let Some(arguments) = &code_command {
                    let delegate = product_effect::current_child(input, records, state)?;
                    let injection_id = delegate.as_ref().and_then(|view| view.injection()).and_then(|injection|
                        records.iter().find(|record| record.source().kind() == CanonicalSourceKind::InjectionBundle
                            && record.source().payload() == injection.encode())).map(|record| record.source().record_id());
                    let mutation = crate::code_evidence_entrypoint::is_mutation(arguments);
                    let reader = root_formal_turn_status_in_records(input, records) == RootFormalTurnStatus::Current
                        || delegate.is_some();
                    let allowed = reader && (!mutation || delegate.as_ref().and_then(|view|view.injection())
                        .is_some_and(|injection| injection.stage_code_change_contract_version().is_some_and(|version| version.is_stored_reference())))
                        && crate::code_evidence_entrypoint::matches_scope(arguments, bootstrap_root, injection_id, context.cycle_id());
                    return Ok(if allowed { CodexHookResponse::Continue } else { CodexHookResponse::DenyPreTool {
                        reason: "코드 근거에는 현재 실행 주체, 정확한 지시 주입과 작업공간이 필요합니다".into(),
                    }});
                }
                if let Some((_, arguments, _)) = &memory_command {
                    // FinalClose freezes the canonical turn. Working notes still belong to
                    // the durable current root in a later conversation turn, not to a child
                    // or an earlier formal turn, and do not resume project execution.
                    let terminal_root = matches!(state.view(), CycleStateView::FinalClose | CycleStateView::EarlyTerminated(_))
                        && root_formal_turn_status_in_records(input, records) == RootFormalTurnStatus::Casual
                        && input.runtime_turn_id().is_some()
                        && ControlBoundaryService::recovery_authority_from_snapshot(records)?.runtime_session_id()
                            == input.runtime_session_id()
                        && DelegatedLifecycleService::activity_source(records, input.runtime_session_id(),
                            input.runtime_turn_id().unwrap(), None)?.is_none();
                    let allowed = context.runtime_session_id() == Some(input.runtime_session_id())
                        && (root_formal_turn_status_in_records(input, records) == RootFormalTurnStatus::Current
                            || terminal_root)
                        && crate::short_term_memory_entrypoint::actor_command_matches(arguments, bootstrap_root, input.runtime_session_id());
                    return Ok(if allowed { memory_response } else {
                        CodexHookResponse::DenyPreTool { reason: "Ody 메모리에는 현재 정식 루트와 정확히 일치하는 작업공간/세션이 필요합니다".to_owned() }
                    });
                }
                if !ody_control && let Some(response) = withdrawal::pre(input, &snapshot, bootstrap_root)? {
                    return Ok(response);
                }
                if !ody_control && let Some(response) = product_effect::managed_execution_gate(input, &snapshot, bootstrap_root)? {
                    return Ok(response);
                }
                if let Some(response) = product_effect::pre(
                    input, &snapshot, &product_effect, context.cycle_id(), bootstrap_root,
                    project_root, scope_denial,
                )? {
                    return Ok(response);
                }
                if matches!(&bash_pre_guard, Case4BashPreGuard::IrrelevantBash) {
                    return Ok(CodexHookResponse::Continue);
                }
                if let Some(response) = delegation_control::wait_input(input, context.cycle_id(), &snapshot, bootstrap_root)? {
                    return Ok(response);
                }
                if relevant_bash_post {
                    let response = reconcile_case4_bash_post(
                        &manager,
                        installation_id,
                        &context,
                        bootstrap_root,
                        &input,
                        observations_replayed,
                    )?
                    .unwrap_or(CodexHookResponse::Continue);
                    return Ok(user_continuation::after_post(
                        response, context.database_path(), &bound_root, installation_id,
                        input.runtime_session_id(),
                    ));
                }
                if let Some(response) = route_case4_bash_pre(
                    &manager,
                    installation_id,
                    &context,
                    &bound_root,
                    bootstrap_root,
                    project_root,
                    &input,
                )? {
                    return Ok(response);
                }
                if !context.is_prepared() && input.user_prompt().is_some() {
                    let control = open_control_read_only(context.database_path())?;
                    let authority = match control.recovery_authority(context.cycle_id()) {
                        Ok(authority) => authority,
                        Err(error) => {
                            return Ok(CodexHookResponse::Block {
                                reason: format!(
                                    "Ody 복구 검사가 안전을 위해 차단되었습니다: 영속 권한이 유효하지 않습니다: {error}"
                                ),
                            });
                        }
                    };
                    if let Err(error) = validate_root_authority(&bound_root, &authority) {
                        return Ok(CodexHookResponse::Block {
                            reason: format!(
                                "Ody 복구 검사가 안전을 위해 차단되었습니다: 루트 권한이 다릅니다: {error}"
                            ),
                        });
                    }
                    if context.runtime_session_id() != Some(authority.runtime_session_id()) {
                        return Ok(CodexHookResponse::Block {
                            reason: "Ody 복구 검사가 안전을 위해 차단되었습니다: 결속된 연결이 영속 복구 권한과 다릅니다."
                                .to_owned(),
                        });
                    }
                    let recovered = match control.recover(context.cycle_id(), &authority) {
                        Ok(recovered) => recovered,
                        Err(error) => {
                            return Ok(CodexHookResponse::Block {
                                reason: format!(
                                    "Ody 복구 검사가 안전을 위해 차단되었습니다: 정본 복구가 유효하지 않습니다: {error}"
                                ),
                            });
                        }
                    };
                    if recovered.recovery_integrity() != RecoveryIntegrity::Exact {
                        return Ok(CodexHookResponse::Block {
                            reason: "Ody 복구 검사가 안전을 위해 차단되었습니다: 정본 복구 무결성이 정확히 일치하지 않습니다."
                                .to_owned(),
                        });
                    }
                }
                let admitted_nonterminal = !state.is_terminal()
                    && (0..records.len())
                        .any(|position| stored_source_is_formal_turn(&records, position));
                let exact_start_replay = user_prompt_intent == Some(UserPromptIntent::Start)
                    && exact_stored_start_prompt_replay(&records, &input);
                if let Some(response) = mismatched_control_prompt(
                    user_prompt_intent,
                    admitted_nonterminal && !exact_start_replay,
                ) {
                    return Ok(response);
                }
                context
            }
            ProjectHookAssociation::Unbound => {
                if memory_command.is_some() {
                    return Ok(memory_response);
                }
                if input.stop().is_some() {
                    return Ok(operational_exit::reconcile_terminal_stop(&manager, installation_id, bootstrap_root, input)
                        .unwrap_or_else(|error| CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error, format!(
                            "Ody 오류 종료의 남은 이력 처리를 완료하지 못했습니다: {error}. 자동 재개 연결은 해제된 상태이며 같은 작업을 반복하도록 강제하지 않습니다."
                        ))));
                }
                if matches!(&bash_pre_guard, Case4BashPreGuard::BoundMutation) {
                    return Ok(CodexHookResponse::DenyPreTool {
                        reason: "Ody 보호 대상 Bash 실행 허용 거부: 결속된 작업 사이클이 없습니다"
                            .to_owned(),
                    });
                }
                if input.user_prompt().is_none() {
                    return Ok(CodexHookResponse::Continue);
                }
                if let Some(response) = mismatched_control_prompt(user_prompt_intent, false) {
                    return Ok(response);
                }
                if let Err(error) = operational_exit::review_before_new_cycle(&manager, installation_id, bootstrap_root) {
                    return Ok(CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error, format!(
                        "새 작업싸이클을 시작하지 않았습니다. 이전 오류 종료의 실행·기록 검토가 필요합니다: {error}. 현재 일반 대화와 Ody 유지보수는 계속할 수 있습니다."
                    )));
                }
                if let Err(error) = crate::project_history_entrypoint::prepare_history_for_start(
                    &manager, installation_id, bootstrap_root, project_root, input, &captured_at(),
                ) {
                    return Ok(CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error, format!(
                        "새 작업싸이클을 시작하지 않았습니다. 이전 싸이클의 이력과 종료 근거 확인이 필요합니다: {error}. 현재 일반 대화와 Ody 유지보수는 계속할 수 있습니다."
                    )));
                }
                let cycle_id = formal_cycle_id(project_root, &input)?;
                manager.bind_initial_cycle(installation_id, &cycle_id, |cycle_id| {
                    prepare_empty_cycle(bootstrap_root, cycle_id)
                })?;
                manager.resolve_installed_context(installation_id)?
            }
            ProjectHookAssociation::Pending(_) => {
                if matches!(product_effect, ody_project_system::codex_hook::product_effect::ProductEffectObservation::Known(_)) {
                    return Ok(CodexHookResponse::DenyPreTool {
                        reason: "Ody 제품에 대한 효과 거부 (AssociationUnavailable): 작업 사이클 연결이 대기 중입니다".to_owned(),
                    });
                }
                if matches!(&bash_pre_guard, Case4BashPreGuard::IrrelevantBash) {
                    return Ok(CodexHookResponse::Continue);
                }
                if matches!(&bash_pre_guard, Case4BashPreGuard::BoundMutation) {
                    return Ok(CodexHookResponse::DenyPreTool {
                        reason: "Ody 보호 대상 Bash 실행 허용 거부: 작업 사이클 연결이 대기 중입니다"
                            .to_owned(),
                    });
                }
                return association_failure_response(
                    input,
                    "Ody 복구 검사가 안전을 위해 차단되었습니다: 설치된 연결이 대기 중이며 정확히 결속된 작업 사이클 권한이 없습니다."
                        .to_owned(),
                );
            }
            ProjectHookAssociation::TerminalPending { .. } => {
                if matches!(product_effect, ody_project_system::codex_hook::product_effect::ProductEffectObservation::Known(_)) {
                    return Ok(CodexHookResponse::DenyPreTool {
                        reason: "Ody 제품에 대한 효과 거부 (AssociationUnavailable): 종료 연결이 대기 중입니다".to_owned(),
                    });
                }
                if matches!(&bash_pre_guard, Case4BashPreGuard::BoundMutation) {
                    return Ok(CodexHookResponse::DenyPreTool {
                        reason: "Ody 보호 대상 Bash 실행 허용 거부: 종료 후 후속 작업 사이클 연결이 대기 중입니다"
                            .to_owned(),
                    });
                }
                if input.user_prompt().is_none() {
                    return Ok(CodexHookResponse::Continue);
                }
                if let Some(response) = mismatched_control_prompt(user_prompt_intent, false) {
                    return Ok(response);
                }
                let prior = manager.resolve_installed_context(installation_id)?;
                validate_resolved_context_roots(&prior, bootstrap_root, project_root)?;
                let prior_root = RootContext { observations: std::rc::Rc::clone(&reads.observations),
                    cycle_id: prior.cycle_id(),
                    bootstrap_root: path_text(bootstrap_root, "BootstrapRoot")?,
                    project_root: path_text(project_root, "ProjectRoot")?,
                    logical_id: prior.root_logical_agent_id(),
                };
                require_terminal_bound_for_next_cycle(
                    prior_root.bootstrap_root, prior.database_path(), prior_root.project_root,
                    prior_root.cycle_id, prior_root.logical_id, input.runtime_session_id(),
                )?;
                rebind_terminal_context(
                    &manager,
                    bootstrap_root,
                    project_root,
                    installation_id,
                    &input,
                )?
            }
        };
        validate_resolved_context_roots(&context, bootstrap_root, project_root)?;
        let stop_snapshot =
            ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), context.cycle_id())?;
        let state = stop_snapshot.state();
        if input.user_prompt().is_some() && state.is_terminal() {
            let replay_root = RootContext { observations: std::rc::Rc::clone(&reads.observations),
                cycle_id: context.cycle_id(),
                bootstrap_root: path_text(bootstrap_root, "BootstrapRoot")?,
                project_root: path_text(project_root, "ProjectRoot")?,
                logical_id: context.root_logical_agent_id(),
            };
            if reconcile_exact_formal_prompt_replay(&input, context.database_path(), &replay_root)?
            {
                return next_operation_response(context.database_path(), &replay_root).map(CodexHookResponse::without_notice);
            }
            require_terminal_bound_for_next_cycle(
                replay_root.bootstrap_root,
                context.database_path(),
                replay_root.project_root,
                replay_root.cycle_id,
                replay_root.logical_id,
                input.runtime_session_id(),
            )?;
            context = rebind_terminal_context(
                &manager,
                bootstrap_root,
                project_root,
                installation_id,
                &input,
            )?;
        }
        if context.is_prepared() {
            require_prepared_formal_cycle_identity(context.cycle_id(), project_root, &input)?;
        }
        let root = RootContext { observations: std::rc::Rc::clone(&reads.observations),
            cycle_id: context.cycle_id(),
            bootstrap_root: path_text(bootstrap_root, "BootstrapRoot")?,
            project_root: path_text(project_root, "ProjectRoot")?,
            logical_id: context.root_logical_agent_id(),
        };
        if input.subagent_stop().is_some()
            && let Some(response) = delegation_cleanup::route(&input, context.database_path(), &root)? {
            return Ok(response);
        }
        if input.subagent_stop().is_some() {
            match delegated_child_is_formal(&input, &context) {
                Ok(true) => {}
                Ok(false) => return Ok(CodexHookResponse::Continue),
                Err(error) if input.subagent_stop().is_some() => {
                    let reason = format!("Ody 반환 원문 귀속 검증 실패: {error}");
                    return Ok(if input.subagent_stop().is_some_and(|stop| stop.stop_hook_active()) {
                        CodexHookResponse::Continue.with_notice(reason)
                    } else { CodexHookResponse::Block { reason } });
                }
                Err(error) => return Err(error),
            }
        } else if input.user_prompt().is_none()
            && !terminal_stop_bypasses_root_turn_filter(&input, state.view())
        {
            let records =
                ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), context.cycle_id())?.into_records();
            match root_formal_turn_status_in_records(&input, &records) {
                RootFormalTurnStatus::Current => {}
                _ if current_root_stop_requires_durable_decision(&input, &records)? => {}
                RootFormalTurnStatus::Superseded | RootFormalTurnStatus::Casual
                    if input.delegated_dispatch().is_some() => {
                    return Ok(CodexHookResponse::DenyPreTool {
                        reason: "Ody 프로젝트 훅 거부: 선택된 위임 Pre에는 현재 정식 루트 턴이 필요합니다"
                            .to_owned(),
                    });
                }
                RootFormalTurnStatus::Superseded
                    if input.delegated_dispatch_result().is_some()
                        && superseded_post_may_complete(&context)? => {}
                RootFormalTurnStatus::Superseded
                    if input.delegated_dispatch_result().is_some() =>
                {
                    return Err(
                        "선택된 위임 Post 식별 정보가 이전 정식 루트 턴에 속합니다"
                            .into(),
                    );
                }
                RootFormalTurnStatus::Superseded | RootFormalTurnStatus::Casual => {
                    return Ok(CodexHookResponse::Continue);
                }
            }
        }

        let state =
            ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), context.cycle_id())?.state();
        if exact_stage4_timeout_correction_route(&input, context.database_path(), &root)? {
            return route_stage4_timeout_correction(&input, context.database_path(), &root);
        }
        if let Some(response) = recover_returns::after_wait_notification(
            input, context.database_path(), &root,
            recover_returns::codex_sessions_root,
        )? {
            return Ok(response);
        }
        if input.stop().is_some() {
            let recovered = recover_returns::inspect(context.database_path(), &root, true)
                .unwrap_or_else(|error| recover_returns::RecoveryInspection {
                    notice: format!("반환 원문 복구 검사 실패: {error}"), recovery_failure_basis: Some(error.to_string()), observation_status: None,
                    approval_wait_head: None,
                });
            let outcome = terminal::route_stop_after_recovery(
                &input,
                context.database_path(),
                &root,
                recovered,
            )?;
            let release_authority = outcome.release_authority();
            let response = outcome.into_response();
            if let Err(error) = release_terminal_cycle_after_stop(
                &manager,
                installation_id,
                &context,
                &input,
                &root,
                release_authority,
            ) {
                if release_authority == Some(StopReleaseAuthority::PlanChange) {
                    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), context.cycle_id())?;
                    let row = snapshot.records().last().ok_or("조기 종료 원본 근거가 없습니다")?;
                    return Ok(CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error,
                        ody_application::services::stage3_early_termination::briefing(snapshot.records(), row,
                            &format!("종료 이력은 결속됐지만 연결 정리는 미완료입니다: {error}. 같은 종료 기록의 정리만 재시도하세요."))?));
                }
                return Ok(operational_exit::after_failed_stop(
                    &root, input, &stop_snapshot, "association-release", &error.to_string(),
                ).into_response());
            }
            if release_authority == Some(StopReleaseAuthority::PlanChange) {
                let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), context.cycle_id())?;
                let row = snapshot.records().last().ok_or("조기 종료 원본 근거가 없습니다")?;
                let briefing = ody_application::services::stage3_early_termination::briefing(
                    snapshot.records(), row, "종료 이력 결속과 작업싸이클 연결 정리를 완료했습니다. HTML 보고서는 생성하지 않았습니다.")?;
                return Ok(response.with_notice_kind(CodexHookNoticeKind::StageEnded, briefing));
            }
            return if release_authority.is_some() {
                let response = project_documents::after_release(&root, context.database_path(), input, response)?;
                Ok(stage_notice::ended(response))
            } else { Ok(response) };
        }
        let delegated_view = match state.view() {
            CycleStateView::Active(attempt)
                if stage_uses_delegated_lifecycle(attempt.stage()) =>
            {
                Some(
                    open_delegated_read_only(context.database_path())?
                        .project(context.cycle_id(), state)?,
                )
            }
            _ => None,
        };
        let resumable_active = delegated_view.is_some();
        if input.user_prompt().is_some()
            && reconcile_exact_formal_prompt_replay(&input, context.database_path(), &root)?
        {
            return next_operation_response(context.database_path(), &root).map(CodexHookResponse::without_notice);
        }
        let ongoing_state_accepts_recovery = match state.view() {
            CycleStateView::Active(attempt)
                if stage_uses_delegated_lifecycle(attempt.stage()) =>
            {
                resumable_active
            }
            CycleStateView::Active(_) | CycleStateView::ReportCloseOperations(_) => true,
            CycleStateView::Waiting {
                reason: WaitReason::UserApproval | WaitReason::UserClarification,
                ..
            } => true,
            _ => false,
        };
        let active_recovery = ongoing_state_accepts_recovery
            && incoming_runtime_recovery_supersedes_stored(
                &input,
                context.database_path(),
                context.cycle_id(),
            )?;
        if active_recovery {
            return route_ongoing_runtime_recovery(
                &input,
                context.database_path(),
                &root,
            );
        }
        if matches!(state.view(), CycleStateView::Blocked(_)) {
            let should_handoff =
                user_prompt_intent == Some(UserPromptIntent::Recovery)
                    && matches!(input.classify(), HookRoute::RootUserBoundaryCandidate)
                    && incoming_runtime_recovery_supersedes_stored(
                        &input,
                        context.database_path(),
                        context.cycle_id(),
                    )?;
            return if should_handoff {
                persist_runtime_handoff(&input, context.database_path(), &root)?;
                next_operation_response(context.database_path(), &root)
            } else if user_prompt_intent == Some(UserPromptIntent::PlanDecision) {
                Ok(CodexHookResponse::Block {
                    reason: format!(
                        "Ody 계획 판단 입력 거부: {FORMAL_CYCLE_PLAN_DECISION_MARKER:?}는 같은 세션의 Stage 3 Waiting(UserApproval, resume_at=UserApproval) 경계에서만 사용하며, 차단 상태의 복구를 허가하지 않습니다. 지원되는 새 정식 root 인계에는 첫 비어 있지 않은 줄이 정확한 표식 {FORMAL_CYCLE_RECOVERY_MARKER:?}로 시작하는 입력이 필요합니다. 종료하려면 첫 비어 있지 않은 줄의 맨 앞에 {FORMAL_CYCLE_END_MARKER:?}를 쓰세요"
                    ),
                })
            } else if user_prompt_intent == Some(UserPromptIntent::Recovery) {
                Ok(CodexHookResponse::Block {
                    reason: format!(
                        "Ody 복구 입력 거부: 이 차단된 작업싸이클의 현재 경계에는 정확히 지원되는 새 정식 root 인계가 없습니다. 복구에는 새로운 정식 root의 (session, turn) 쌍과 첫 비어 있지 않은 줄이 정확한 표식 {FORMAL_CYCLE_RECOVERY_MARKER:?}로 시작하는 입력이 필요합니다. 종료하려면 첫 비어 있지 않은 줄의 맨 앞에 {FORMAL_CYCLE_END_MARKER:?}를 쓰세요"
                    ),
                })
            } else {
                Ok(CodexHookResponse::Continue)
            };
        }
        if context.is_prepared() {
            match input.classify() {
                HookRoute::RootSessionBoundaryCandidate | HookRoute::RootUserBoundaryCandidate => {}
                _ => {
                    return Err(
                        "준비된 작업 사이클에는 최초 SessionStart 또는 UserPromptSubmit이 필요합니다".into()
                    );
                }
            }
        }
        let response =
            route(&input, context.database_path(), Some(context.cycle_id()), Some(&root))?;
        let controlled_post = input.is_post_tool_use()
            && (input.delegated_dispatch_result().is_some()
                || input.tool_activity().is_some_and(|tool| {
                    use ody_project_system::codex_hook::activity::ToolActivityKind;
                    tool.kind == ToolActivityKind::TriggerTurn
                }));
        Ok(if controlled_post {
            user_continuation::after_post(
                response, context.database_path(), &root, installation_id,
                input.runtime_session_id(),
            )
        } else {
            response
        })
    })()
    .or_else(|error| {
        if error.downcast_ref::<ody_project_system::codex_hook::BashAdmissionError>()
            == Some(&ody_project_system::codex_hook::BashAdmissionError::ControlBusy) {
            return association_failure_response(input, error.to_string());
        }
        if input.stop().is_some()
            && error.downcast_ref::<ody_project_system::codex_hook::BashAdmissionError>()
                != Some(&ody_project_system::codex_hook::BashAdmissionError::ControlBusy)
            && let Some(response) = operational_exit::failed_stop_routing(args, input, &error.to_string()) {
            reads.clear();
            return Ok(response);
        }
        if let Some(response) = operational_exit::unreadable_conversation_boundary(args, input, &error.to_string()) {
            reads.clear();
            return Ok(response);
        }
        if known_product_effect || requires_mode {
            let reason = error.to_string();
            let category = if reason.contains("cycle control lock is busy") {
                "ControlBusy"
            } else {
                "AssociationUnavailable"
            };
            let notice = if category == "ControlBusy" {format!("[Ody] 현재 실행 경계 대기: {reason}")} else {
                crate::operational_failure_entrypoint::hook_diagnostic(args,
                    &Sha256Digest::of_payload(input.raw()).to_string(),&reason)
            };
            Ok(CodexHookResponse::DenyPreTool { reason: notice.clone() }.with_notice(notice))
        } else if input.delegated_dispatch().is_some() {
            Ok(CodexHookResponse::DenyPreTool {
                reason: format!("Ody 프로젝트 훅 거부: {error}"),
            })
        } else {
            Err(error)
        }
    })
}

fn association_failure_response(
    input: &CodexHookInput,
    reason: String,
) -> EntryResult<CodexHookResponse> {
    if input.is_pre_tool_use() {
        return Ok(CodexHookResponse::DenyPreTool { reason });
    }
    if input.tool_activity().is_some() {
        return Ok(CodexHookResponse::AddPostToolContext { context: reason.clone() }.with_notice_kind(CodexHookNoticeKind::Error, reason));
    }
    if input.stop().is_some() {
        // An unavailable installation cannot authorize mutation. It also cannot force
        // unlimited model turns to repair the same unavailable association.
        return Ok(CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error, reason));
    }
    if input.user_prompt().is_some()
        || input.subagent_stop().is_some_and(|stop| !stop.stop_hook_active())
    {
        return Ok(CodexHookResponse::Block { reason });
    }
    Err(reason.into())
}

fn casual_recovery_notice_best_effort_in_phase(
    args: &[String],
    input: &CodexHookInput,
    reads: &mut HookReadPhase,
) -> CodexHookResponse {
    casual_recovery_notice_in_phase(args, input, reads).unwrap_or_else(|error| {
        if let Some(response) = operational_exit::unreadable_conversation_boundary(args, input, &error.to_string()) {
            reads.clear();
            return response;
        }
        CodexHookResponse::AddUserPromptContext {
            context: format!("Ody 자동 연결을 완료하지 못했습니다: {error}. 기존 작업싸이클과 단계 제한은 유지됩니다. 저장된 근거를 확인한 뒤 수동 복구 {FORMAL_CYCLE_RECOVERY_MARKER} 또는 종료 {FORMAL_CYCLE_END_MARKER}를 선택할 수 있습니다. 복구 표식은 절차 요청이며 저장 무결성 오류의 해결을 보장하지 않습니다. 자동 연결 실패·도구 거부·응답 Stop·사용자 종료를 구분하여 실제 실패 범위와 필요한 결정을 설명하세요."),
        }.with_notice_kind(CodexHookNoticeKind::Error, format!("Ody 자동 연결 실패: {error}"))
    })
}

fn active_session_notice_in_phase(args: &[String], reads: &mut HookReadPhase) -> EntryResult<CodexHookResponse> {
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "installation-id"])?;
    let bootstrap = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
    let manager = ProjectCodexHookManager::new(bootstrap.as_path())?;
    let installation = options.required_non_blank("installation-id")?;
    if manager.cached_command_is_exactly_disabled(installation)? {
        return Ok(CodexHookResponse::Continue.with_notice(stage_notice::with_label(
            "Ody 훅이 비활성화되어 작업싸이클 상태를 확인하지 않았습니다. 기존 연결 상태를 확인하기 전에는 작업싸이클을 자동 재개하지 마세요.",
            "비활성 · Stage 미조회",
        )));
    }
    let (cycle, pending) = match manager.resolve_installed_association(installation)? {
        ProjectHookAssociation::Unbound => {
            return Ok(CodexHookResponse::Continue.with_notice(stage_notice::with_label(
                "일반모드(Ody 유지보수)입니다. 현재 연결된 작업싸이클이 없습니다. Ody 영역을 읽고 수정할 수 있으며 project/는 읽기만 허용합니다. 프로젝트의 쓰기·실행·검사·빌드·설치는 허용하지 않습니다.",
                "일반 모드",
            )));
        }
        ProjectHookAssociation::Pending(cycle) => {
            return Ok(CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error, stage_notice::with_label(&format!(
                "Ody 작업싸이클 {cycle}의 시작 준비가 완료되지 않았습니다. 작업 설명을 아직 확인할 수 없으며 자동 재개하지 않습니다. 기존 시작 입력과 저장 상태를 확인하세요."
            ), "시작 대기")));
        }
        ProjectHookAssociation::Bound(cycle) => (cycle, String::new()),
        ProjectHookAssociation::TerminalPending {
            active_cycle_id,
            pending_cycle_id,
        } => (
            active_cycle_id,
            format!(" 다음 싸이클 {pending_cycle_id}의 시작 준비도 미완료입니다."),
        ),
    };
    let roots = resolve_hook_project_roots(options.required_non_blank("repo-root")?)?;
    let context = reads.context_for_cycle(bootstrap.as_path(), installation, &cycle)?;
    validate_resolved_context_roots(
        &context,
        roots.bootstrap_root().as_path(),
        roots.project_root().as_path(),
    )?;
    let snapshot = context.snapshot();
    let state = snapshot.state();
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    let recovered = ControlBoundaryService::project_recovery(snapshot, &authority)?;
    if recovered.recovery_integrity() != RecoveryIntegrity::Exact
        || !matches!(
            recovered.compact_continuity(),
            CompactContinuity::NotRequired | CompactContinuity::Matched
        )
    {
        return Err("세션 시작에는 정확히 일치하는 복구와 압축 연속성이 필요합니다".into());
    }
    let display = stage_notice::for_cycle(&RootContext { observations: Default::default(),
        cycle_id: context.cycle_id(),
        bootstrap_root: path_text(roots.bootstrap_root().as_path(), "BootstrapRoot")?,
        project_root: path_text(roots.project_root().as_path(), "ProjectRoot")?,
        logical_id: context.root_logical_agent_id(),
    }, snapshot.records(), state)?;
    let status = if let Some(notice) = display.startup_closeout(&cycle) {
        notice
    } else if let Some(notice) = suspended_cycle_notice(&cycle, state) {
        notice
    } else if state.is_terminal() {
        terminal_cycle_notice(context.database_path(), &RootContext { observations: Default::default(),
            cycle_id: context.cycle_id(),
            bootstrap_root: path_text(roots.bootstrap_root().as_path(), "BootstrapRoot")?,
            project_root: path_text(roots.project_root().as_path(), "ProjectRoot")?,
            logical_id: context.root_logical_agent_id(),
        })?
    } else {
            let stage = match state.view() {
                CycleStateView::Waiting { resume_at, .. } => resume_at,
                _ => state.attempt().expect("nonterminal cycle has an attempt").stage(),
            };
            format!(
                "Ody 작업싸이클 모드: 미완료 싸이클 {cycle}, Stage {}. 기존 승인·단계·담당·결과를 보존했습니다. 세션 시작은 실행 재개 완료가 아닙니다. 다음 실제 도구/Stop 경계에서 같은 부모의 공식 복구 계보를 확인해 연결하며, 확인할 수 없으면 실제 사용자 보충 입력의 연결을 기다립니다. 저장된 반환을 먼저 검토하고 담당·검사를 임의로 다시 만들지 마세요.",
                stage.number(),
            )
    };
    let kind = if matches!(state.view(), CycleStateView::Blocked(_) | CycleStateView::InterruptHandoffPending(_)) {
        CodexHookNoticeKind::Error
    } else { CodexHookNoticeKind::Status };
    Ok(CodexHookResponse::Continue.with_notice_kind(kind, stage_notice::with_label(&format!(
        "{status} 작업: {}.{pending}",
        cycle_request_summary(snapshot.records()),
    ), &display.label)))
}

fn suspended_cycle_notice(cycle: &str, state: CycleState) -> Option<String> {
    match state.view() {
        CycleStateView::Blocked(_) => Some(format!(
            "Ody 작업싸이클 {cycle}은 오류로 진행이 중지된 상태이며 자동으로 연결하거나 재개하지 않습니다. 기본은 Stage10까지 완료하는 것입니다. 치명적 오류로 진행·허용된 복구가 불가능한데 완료 원칙 때문에 같은 실패만 무익하게 반복하게 되는 경우에는 강제 종료하고, 실제 오류·복구 결과·보존한 작업·남은 일을 사용자에게 보고하며 현재 root가 ody_doc/03_defects_and_cases.md에 문제·관측 근거를 추가하세요. 예외를 입증하려고 불필요한 반복이나 대기 시간을 채우지 마세요. 이 예외 판단과 실제 root Stop 뒤 정식 미완료 종료·이력 결속·연결 해제를 구분하고, 기록이나 종료 처리도 막히면 가능한 근거와 미완료를 보존해 알리세요. 실제 해제 전에는 해제 완료로 표시하지 마세요. Stop이 도착하지 않은 기존 연결에는 수동 복구 {FORMAL_CYCLE_RECOVERY_MARKER} 또는 종료 {FORMAL_CYCLE_END_MARKER}도 사용할 수 있습니다.")),
        CycleStateView::InterruptHandoffPending(_) | CycleStateView::InterruptedHandoffComplete => Some(format!(
            "Ody 작업싸이클 {cycle}은 중단 인계 상태입니다. 수동 복구 {FORMAL_CYCLE_RECOVERY_MARKER} 또는 종료 {FORMAL_CYCLE_END_MARKER}를 선택하기 전에는 기존 상태와 제한을 유지합니다.")),
        _ => None,
    }
}

fn terminal_cycle_notice(_database: &Path, root: &RootContext<'_>) -> EntryResult<String> {
    Ok(format!("Ody 작업싸이클 {}의 종료 기록은 저장되어 있으며 실제 root Stop의 종료 이력 결속·자동 연결 해제가 남아 있습니다. 종료 키워드를 다시 요구하거나 완료한 Stage를 재실행하지 마세요. 저장된 근거로 남은 종료 처리를 확인하세요.", root.cycle_id))
}

fn cycle_request_summary(records: &[StoredCanonicalSource]) -> String {
    records
        .iter()
        .find_map(|record| {
            let source = record.source();
            if source.role() != CanonicalRole::User
                || source.kind() != CanonicalSourceKind::UserBoundary
                || source.stage() != CanonicalStage::UserRequest
            {
                return None;
            }
            let input = CodexHookInput::read_stored(source.payload()).ok()?;
            let prompt = input
                .user_prompt()?
                .prompt()
                .replace(FORMAL_CYCLE_START_MARKER, "");
            let mut chars = prompt.trim().chars();
            let mut summary: String = chars
                .by_ref()
                .take(120)
                .map(|character| {
                    if character.is_whitespace() {
                        ' '
                    } else {
                        character
                    }
                })
                .collect();
            if chars.next().is_some() {
                summary.push('…');
            }
            (!summary.is_empty()).then_some(summary)
        })
        .unwrap_or_else(|| "최초 요청 설명을 확인할 수 없습니다".to_owned())
}

fn casual_recovery_notice_in_phase(
    args: &[String],
    input: &CodexHookInput,
    reads: &mut HookReadPhase,
) -> EntryResult<CodexHookResponse> {
    let Some(prompt) = input.user_prompt() else {
        return Ok(CodexHookResponse::Continue);
    };
    if user_prompt_intent(prompt.prompt()) != UserPromptIntent::Casual {
        return Ok(CodexHookResponse::Continue);
    }

    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "installation-id"])?;
    let verified_bootstrap = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
    let bootstrap_root = verified_bootstrap.as_path();
    let installation_id = options.required_non_blank("installation-id")?;
    let manager = ProjectCodexHookManager::new(bootstrap_root)?;
    if manager.cached_command_is_exactly_disabled(installation_id)? {
        return Ok(CodexHookResponse::Continue);
    }
    let ProjectHookAssociation::Bound(cycle) =
        manager.resolve_installed_association(installation_id)?
    else {
        return Ok(CodexHookResponse::Continue);
    };
    let project_roots = resolve_hook_project_roots(options.required_non_blank("repo-root")?)?;
    let project_root = project_roots.project_root().as_path();
    if let Some(cwd) = prompt.working_directory() {
        let cwd = Path::new(cwd).canonicalize()?;
        if !cwd.starts_with(bootstrap_root) && !cwd.starts_with(project_root) {
            // A host-internal session can inherit the hook installation without
            // becoming the user working in either verified workspace root.
            return Ok(CodexHookResponse::Continue);
        }
    }
    let context = reads.context_for_cycle(bootstrap_root, installation_id, &cycle)?;
    if context.is_prepared() {
        return Ok(CodexHookResponse::Continue);
    }
    validate_resolved_context_roots(&context, bootstrap_root, project_root)?;
    let root = RootContext { observations: std::rc::Rc::clone(&reads.observations),
        cycle_id: context.cycle_id(),
        bootstrap_root: path_text(bootstrap_root, "BootstrapRoot")?,
        project_root: path_text(project_root, "ProjectRoot")?,
        logical_id: context.root_logical_agent_id(),
    };
    let snapshot = context.snapshot();
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    validate_root_authority(&root, &authority)?;
    if context.runtime_session_id() != Some(authority.runtime_session_id()) {
        return Err("결속된 세션이 정본 복구 권한과 다릅니다".into());
    }
    let recovered = ControlBoundaryService::project_recovery(snapshot, &authority)?;
    if recovered.recovery_integrity() != RecoveryIntegrity::Exact
        || !matches!(
            recovered.compact_continuity(),
            CompactContinuity::NotRequired | CompactContinuity::Matched
        )
    {
        return Err("자동 계속 진행에는 정확히 일치하는 복구와 압축 연속성이 필요합니다".into());
    }
    let state = recovered.state();
    if let Some(response) = project_documents::continue_on_prompt_in_snapshot(
        &root, &context, input, installation_id, snapshot,
    )? {
        return Ok(response);
    }
    if let Some(context) = suspended_cycle_notice(context.cycle_id(), state) {
        return Ok(CodexHookResponse::AddUserPromptContext { context });
    }
    if state.is_terminal() {
        return Ok(CodexHookResponse::AddUserPromptContext {
            context: terminal_cycle_notice(context.database_path(), &root)?,
        });
    }
    let records = snapshot.records();
    if input.observed_runtime_agent_id().is_some()
        || records.iter().any(|record| {
            record.source().runtime().runtime_agent_id().value() == Some(input.runtime_session_id())
        })
    {
        return Err("자식 입력은 정식 루트를 인계받을 수 없습니다".into());
    }
    if reconcile_exact_formal_prompt_replay(input, context.database_path(), &root)? {
        if matches!(
            state.view(),
            CycleStateView::Waiting { reason: WaitReason::UserClarification, .. }
        ) && authority.runtime_session_id() == input.runtime_session_id()
            && records.last().is_some_and(|record| record.source().payload() == input.raw())
        {
            return clarification::observe(input, &context, &root, None);
        }
        return next_operation_response(context.database_path(), &root);
    }
    if authority.runtime_session_id() == input.runtime_session_id() {
        if matches!(
            state.view(),
            CycleStateView::Waiting { reason: WaitReason::UserClarification, .. }
        ) {
            let continuation =
                user_continuation::observe_in_snapshot(input, &context, &root, &authority, installation_id, snapshot);
            let continuation_text = match &continuation {
                Ok(CodexHookResponse::AddUserPromptContext { context }) => Some(context.as_str()),
                _ => None,
            };
            let candidate = clarification::observe(input, &context, &root, continuation_text).unwrap_or_else(|error| {
                CodexHookResponse::AddUserPromptContext {
                    context: format!("Ody 답변 후보를 보관하지 못했습니다: {error}. 저장된 대기는 유지됩니다. 원문이나 사용자 이벤트를 만들어 재개하지 마세요."),
                }
            });
            return Ok(match continuation {
                Ok(CodexHookResponse::Continue | CodexHookResponse::AddUserPromptContext { .. }) => candidate,
                Ok(response) => response,
                Err(error) => CodexHookResponse::AddUserPromptContext {
                    context: format!(
                        "Ody 보충 입력은 보관되지 않았습니다: {error}. 현재 단계와 권한은 유지됩니다."
                    ),
                },
            });
        }
        return user_continuation::observe_in_snapshot(input, &context, &root, &authority, installation_id, snapshot);
    }
    let response = route_ongoing_runtime_recovery(input, context.database_path(), &root)?;
    if matches!(state.view(), CycleStateView::Waiting { reason: WaitReason::UserClarification, .. })
    {
        return clarification::observe(input, &context, &root, None);
    }
    Ok(response)
}

fn recover_case5_terminal_association(
    manager: &ProjectCodexHookManager,
    bootstrap_root: &Path,
    project_root: &str,
    installation_id: &str,
    context: &ResolvedProjectHookContext,
    input: &CodexHookInput,
) -> EntryResult<()> {
    let stop = input
        .stop()
        .ok_or("Case 5 종료 연결 복구에는 실제 Stop 경계가 필요합니다")?;
    let bootstrap_root = path_text(bootstrap_root, "BootstrapRoot")?;
    let preparation = TerminalPreparationCompositionInput {
        bootstrap_root: &bootstrap_root,
        project_root,
        canonical_database: context.database_path(),
        root_logical_agent_id: context.root_logical_agent_id(),
        logical_cycle_id: context.cycle_id(),
    };
    require_exact_terminal_prepared(&preparation)?;

    let captured_at = captured_at();
    let disposition = persist_terminal_bound(&TerminalBindingCompositionInput {
        bootstrap_root: &bootstrap_root,
        project_root,
        canonical_database: context.database_path(),
        root_logical_agent_id: context.root_logical_agent_id(),
        logical_cycle_id: context.cycle_id(),
        captured_at: &captured_at,
        runtime_session_id: stop.session_id(),
        runtime_turn_id: stop.turn_id(),
        stop_hook_active: stop.stop_hook_active(),
    })?;
    match disposition {
        TerminalCompositionDisposition::Appended
        | TerminalCompositionDisposition::AlreadyPresent => {}
        TerminalCompositionDisposition::NotTerminal => {
            return Err("Case 5 종료 연결 did not reach an exact disposition".into());
        }
    }
    require_terminal_bound_for_next_cycle(
        &bootstrap_root,
        context.database_path(),
        project_root,
        context.cycle_id(),
        context.root_logical_agent_id(),
        stop.session_id(),
    )?;
    manager.release_terminal_cycle(installation_id, context.cycle_id())?;
    Ok(())
}

fn case5_legacy_project_root<'a>(
    context: &'a ResolvedProjectHookContext,
    bootstrap_root: &Path,
) -> EntryResult<Option<&'a str>> {
    if context.bootstrap_root() != bootstrap_root {
        return Err("확인된 훅 문맥이 검증된 BootstrapRoot와 다릅니다".into());
    }
    let bootstrap_root = path_text(bootstrap_root, "BootstrapRoot")?;
    Ok(context.project_root().filter(|stored_project_root| {
        case5_legacy_project_root_matches(
            context.is_prepared(),
            stored_project_root,
            &bootstrap_root,
        )
    }))
}

fn case5_legacy_project_root_matches(
    prepared: bool,
    stored_project_root: &str,
    bootstrap_root: &str,
) -> bool {
    !prepared && stored_project_root == bootstrap_root
}

fn case5_legacy_terminal_stop_recovery(
    terminal: bool,
    legacy_project_root: Option<&str>,
    input: &CodexHookInput,
) -> bool {
    terminal && legacy_project_root.is_some() && input.stop().is_some()
}

fn release_terminal_cycle_after_stop(
    manager: &ProjectCodexHookManager,
    installation_id: &str,
    context: &ResolvedProjectHookContext,
    input: &CodexHookInput,
    root: &RootContext<'_>,
    release_authority: Option<StopReleaseAuthority>,
) -> EntryResult<()> {
    match release_authority {
        None => return Ok(()),
        Some(StopReleaseAuthority::FinalClose | StopReleaseAuthority::PlanChange) => {
            require_terminal_bound_for_next_cycle(
                root.bootstrap_root,
                context.database_path(),
                root.project_root,
                root.cycle_id,
                root.logical_id,
                input.runtime_session_id(),
            )?;
        }
    }
    manager.release_terminal_cycle(installation_id, context.cycle_id())?;
    Ok(())
}

fn validate_resolved_context_roots(
    context: &ResolvedProjectHookContext,
    bootstrap_root: &Path,
    project_root: &Path,
) -> EntryResult<()> {
    if context.bootstrap_root() != bootstrap_root {
        return Err("확인된 훅 문맥이 검증된 BootstrapRoot와 다릅니다".into());
    }
    let expected_project_root = path_text(project_root, "ProjectRoot")?;
    match (context.is_prepared(), context.project_root()) {
        (true, None) => Ok(()),
        (false, Some(stored_project_root)) if stored_project_root == expected_project_root => {
            Ok(())
        }
        (true, Some(_)) => {
            Err("준비된 훅 문맥에 예기치 않게 영속 ProjectRoot 식별 정보가 있습니다".into())
        }
        (false, None) => Err("비어 있지 않은 훅 문맥에 영속 ProjectRoot 식별 정보가 없습니다".into()),
        (false, Some(_)) => Err("영속 훅 문맥이 도출된 ProjectRoot와 다릅니다".into()),
    }
}

fn rebind_terminal_context(
    manager: &ProjectCodexHookManager,
    bootstrap_root: &Path,
    project_root: &Path,
    installation_id: &str,
    input: &CodexHookInput,
) -> EntryResult<ResolvedProjectHookContext> {
    let cycle_id = formal_cycle_id(project_root, input)?;
    let receipt = manager.rebind_terminal_cycle(installation_id, &cycle_id, |cycle_id| {
        prepare_empty_cycle(bootstrap_root, cycle_id)
    })?;
    let context = manager.resolve_installed_context(receipt.installation_id())?;
    validate_resolved_context_roots(&context, bootstrap_root, project_root)?;
    Ok(context)
}

fn formal_cycle_id(project_root: &Path, input: &CodexHookInput) -> EntryResult<String> {
    let prompt = input.user_prompt().ok_or("정식 작업 사이클 식별 정보에는 UserPromptSubmit이 필요합니다")?;
    let mut exact_boundary =
        format!("{}\0{}\0{}\0", project_root.display(), prompt.session_id(), prompt.turn_id())
            .into_bytes();
    exact_boundary.extend_from_slice(input.raw());
    let identity = Sha256Digest::of_payload(&exact_boundary);
    Ok(format!("cycle-formal-{identity}"))
}

fn require_prepared_formal_cycle_identity(
    prepared_cycle_id: &str,
    project_root: &Path,
    input: &CodexHookInput,
) -> EntryResult<()> {
    if !prepared_cycle_id.starts_with("cycle-formal-") {
        return Ok(());
    }
    let expected_cycle_id = formal_cycle_id(project_root, input)?;
    if prepared_cycle_id != expected_cycle_id {
        return Err(format!(
            "준비된 정식 작업 사이클 {prepared_cycle_id:?}는 다른 정확한 사용자 경계에 속합니다"
        )
        .into());
    }
    Ok(())
}

fn stored_prompt_matches(prompt: &str, action: ody_domain::cycle_prompt::Action) -> bool {
    use ody_domain::cycle_prompt::{CURRENT, STORED_PROFILES};
    [CURRENT].into_iter().chain(STORED_PROFILES).any(|markers| markers.stored_only(prompt, action))
}

fn exact_stored_start_prompt_replay(
    records: &[StoredCanonicalSource],
    input: &CodexHookInput,
) -> bool {
    let Some(prompt) = input.user_prompt() else {
        return false;
    };
    stored_prompt_matches(prompt.prompt(), ody_domain::cycle_prompt::Action::Start)
        && records.iter().enumerate().any(|(position, record)| {
            record.source().payload() == input.raw()
                && record.source().runtime().runtime_session_ref().value()
                    == Some(prompt.session_id())
                && record.source().runtime().runtime_turn_ref().value() == Some(prompt.turn_id())
                && stored_source_is_formal_turn(records, position)
        })
}

fn reconcile_exact_formal_prompt_replay(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<bool> {
    let prompt = input.user_prompt().ok_or("정식 재현에는 UserPromptSubmit이 필요합니다")?;
    let canonical = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    let records = canonical.records();
    let Some((record_index, record)) = records.iter().enumerate().find(|(_, record)| {
        record.source().role() == CanonicalRole::User
            && record.source().kind() == CanonicalSourceKind::UserBoundary
            && record.source().payload() == input.raw()
            && record.source().runtime().runtime_session_ref().value() == Some(prompt.session_id())
            && record.source().runtime().runtime_turn_ref().value() == Some(prompt.turn_id())
    }) else {
        return Ok(false);
    };
    let is_first_request = record.source().stage() == CanonicalStage::UserRequest
        && !records[..record_index].iter().any(|prior| {
            prior.source().role() == CanonicalRole::User
                && prior.source().kind() == CanonicalSourceKind::UserBoundary
                && prior.source().stage() == CanonicalStage::UserRequest
        });
    let previous_owner = (0..record_index)
        .rev()
        .find(|position| stored_source_is_formal_turn(records, *position))
        .and_then(|position| records.get(position));
    let crosses_session = previous_owner.is_some_and(|previous_owner| {
        previous_owner.source().runtime().runtime_session_ref().value()
            != record.source().runtime().runtime_session_ref().value()
    });
    let stored_input = CodexHookInput::read_stored(record.source().payload())?;
    let stored_prompt =
        stored_input.user_prompt().ok_or("저장된 정식 재현이 UserPromptSubmit이 아닙니다")?;
    if is_first_request {
        if !stored_prompt_matches(stored_prompt.prompt(), ody_domain::cycle_prompt::Action::Start)
            || !stored_source_is_formal_turn(records, record_index)
        {
            return Err("저장된 최초 요청 재현에 정확한 시작 표식이 없습니다".into());
        }
        let receipt = CanonicalCommitReceipt::new(
            CommitDisposition::AlreadyPresent,
            record.order(),
            record.source().envelope_hash(),
            record.after_state(),
        );
        persist_first_admission(&FirstAdmissionCompositionInput {
            bootstrap_root: root.bootstrap_root,
            project_root: root.project_root,
            canonical_database: database,
            root_logical_agent_id: root.logical_id,
            logical_cycle_id: root.cycle_id,
            prompt: stored_prompt.prompt(),
            source: record.source(),
            receipt,
        })?;
    } else {
        if !stored_source_is_formal_turn(records, record_index) {
            return Err(
                "저장된 정식 담당자 재현에 정확한 복구 또는 레거시 계속/시작 경계가 없습니다"
                    .into(),
            );
        }
        if !crosses_session {
            return Ok(true);
        }
        let receipt = CanonicalCommitReceipt::new(
            CommitDisposition::AlreadyPresent,
            record.order(),
            record.source().envelope_hash(),
            record.after_state(),
        );
        let plan = plan_cross_session_recovery(&RecoveryPlanningInput {
            bootstrap_root: root.bootstrap_root,
            project_root: root.project_root,
            root_logical_agent_id: root.logical_id,
            canonical_database: database,
            logical_cycle_id: root.cycle_id,
        })?;
        apply_recovery_plan(
            plan,
            &DetectedContinuationCompositionInput {
                bootstrap_root: root.bootstrap_root,
                project_root: root.project_root,
                root_logical_agent_id: root.logical_id,
                canonical_database: database,
                logical_cycle_id: root.cycle_id,
                source_owner_record_id: previous_owner
                    .ok_or("세션 간 재현에 이전 정식 담당자가 없습니다")?
                    .source()
                    .record_id(),
                destination_source: record.source(),
                destination_receipt: receipt,
            },
        )?;
    }
    Ok(true)
}

/// Repairs only the cross-store gap left after the canonical Stage 1 request was committed but
/// before its project-history composition completed. A byte-exact replay of the original Start or
/// an exact new-formal-root Recovery marker may request this reconciliation; neither a casual prompt
/// nor a different Start prompt gains recovery authority.
fn reconcile_stranded_first_admission(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<bool> {
    let prompt = input
        .user_prompt()
        .ok_or("미완결 최초 실행 허용의 정합성 복구에는 UserPromptSubmit이 필요합니다")?;
    let intent = user_prompt_intent(prompt.prompt());
    // Old-language input is eligible only when it is the exact stored Start below.
    let possible_stored_start = stored_prompt_matches(prompt.prompt(), ody_domain::cycle_prompt::Action::Start);
    if !possible_stored_start && intent != UserPromptIntent::Recovery {
        return Ok(false);
    }
    let canonical = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    let records = canonical.records();
    let [record] = records else {
        return Ok(false);
    };
    if record.order().get() != 1
        || record.source().stage() != CanonicalStage::UserRequest
        || record.source().role() != CanonicalRole::User
        || record.source().kind() != CanonicalSourceKind::UserBoundary
        || !stored_source_is_formal_turn(records, 0)
    {
        return Err("정본 작업 사이클에 정확한 정식 최초 요청 하나가 없습니다".into());
    }
    if !matches!(
        canonical.state().view(),
        CycleStateView::Active(attempt)
            if attempt.stage() == CanonicalStage::UserRequest
                && attempt.sequence().get() == 1
    ) {
        return Ok(false);
    }
    let stored_input = CodexHookInput::read_stored(record.source().payload())?;
    let stored_prompt =
        stored_input.user_prompt().ok_or("저장된 최초 요청이 UserPromptSubmit이 아닙니다")?;
    if !stored_prompt_matches(stored_prompt.prompt(), ody_domain::cycle_prompt::Action::Start) {
        return Err("저장된 최초 요청에 정확한 Start 권한이 없습니다".into());
    }
    let exact_original_start = possible_stored_start
        && record.source().payload() == input.raw()
        && stored_prompt.session_id() == prompt.session_id()
        && stored_prompt.turn_id() == prompt.turn_id();
    let exact_new_session_recovery =
        intent == UserPromptIntent::Recovery && prompt.session_id() != stored_prompt.session_id();
    if !exact_original_start && !exact_new_session_recovery {
        return Ok(false);
    }
    let receipt = CanonicalCommitReceipt::new(
        CommitDisposition::AlreadyPresent,
        record.order(),
        record.source().envelope_hash(),
        record.after_state(),
    );
    persist_first_admission(&FirstAdmissionCompositionInput {
        bootstrap_root: root.bootstrap_root,
        project_root: root.project_root,
        canonical_database: database,
        root_logical_agent_id: root.logical_id,
        logical_cycle_id: root.cycle_id,
        prompt: stored_prompt.prompt(),
        source: record.source(),
        receipt,
    })?;
    Ok(true)
}

fn cycle_has_formal_turn(context: &ResolvedProjectHookContext) -> EntryResult<bool> {
    let records =
        ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), context.cycle_id())?.into_records();
    Ok((0..records.len()).any(|position| stored_source_is_formal_turn(&records, position)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootFormalTurnStatus {
    Current,
    Superseded,
    Casual,
}

fn terminal_stop_bypasses_root_turn_filter(
    input: &CodexHookInput,
    state_view: CycleStateView,
) -> bool {
    input.stop().is_some()
        && matches!(
            state_view,
            CycleStateView::InterruptedHandoffComplete | CycleStateView::FinalClose | CycleStateView::EarlyTerminated(_)
        )
}

fn final_close_pre_tool_denial() -> CodexHookResponse {
    CodexHookResponse::DenyPreTool {
        reason: format!(
            "Ody 프로젝트 훅 거부: PreToolUse가 동일한 root 런타임 turn의 영속 FinalClose 이후에 도착했습니다. \
             FinalClose는 종료 상태이며 새 turn이나 ‘계속’ 입력으로 재개되지 않습니다. \
             확정된 최종 응답을 전달하고 실제 root Stop의 종료 결속·연결 해제를 따르세요. \
             해제 후 Ody 유지보수는 현재 승인 안에서, 새 제품 변경은 {FORMAL_CYCLE_START_MARKER} 접수 후 처리하세요."
        ),
    }
}

fn same_root_turn_pre_tool_after_final_close(
    input: &CodexHookInput,
    state_view: CycleStateView,
    canonical_head: Option<&CanonicalSourceEnvelope>,
) -> bool {
    if !input.is_pre_tool_use() || !matches!(state_view, CycleStateView::FinalClose | CycleStateView::EarlyTerminated(_)) {
        return false;
    }
    let (Some(turn_id), Some(final_close)) = (input.runtime_turn_id(), canonical_head) else {
        return false;
    };
    (final_close.kind() == CanonicalSourceKind::FinalClose || matches!(state_view, CycleStateView::EarlyTerminated(_)))
        && final_close.runtime().runtime_session_ref().value() == Some(input.runtime_session_id())
        && final_close.runtime().runtime_turn_ref().value() == Some(turn_id)
}

fn formal_activity_source<'a>(
    records: &'a [StoredCanonicalSource],
    input: &CodexHookInput,
) -> EntryResult<Option<(&'a CanonicalSourceEnvelope, CanonicalRole)>> {
    let Some(turn) = input.runtime_turn_id() else { return Ok(None) };
    if let Some(root) = records.iter().enumerate().rev().find(|(position, record)| {
        stored_source_is_root_control_turn(records, *position)
            && record.source().runtime().runtime_session_ref().value()
                == Some(input.runtime_session_id())
            && record.source().runtime().runtime_turn_ref().value() == Some(turn)
    }) {
        return Ok(Some((root.1.source(), CanonicalRole::Orchestra)));
    }
    let delegated = DelegatedLifecycleService::activity_source(
        records,
        input.runtime_session_id(),
        turn,
        input.observed_runtime_agent_id(),
    )?;
    if let Some(child) = delegated {
        return Ok(Some((child, child.role())));
    }
    // Observation-only child hooks may carry the parent's session ID and omit agent_id.
    // A unique durable child turn is sufficient for trace attribution, never execution rights.
    if !input.is_observation_only() && !matches!(input.classify(), HookRoute::Compact(_)) {
        return Ok(None);
    }
    if !records.iter().enumerate().any(|(position, record)| {
        stored_source_is_root_control_turn(records, position)
            && record.source().runtime().runtime_session_ref().value()
                == Some(input.runtime_session_id())
    }) {
        return Ok(None);
    }
    let children = records
        .iter()
        .filter_map(|record| {
            let source = record.source();
            (source.role() != CanonicalRole::Orchestra
                && source.role() != CanonicalRole::User
                && source.runtime().runtime_turn_ref().value() == Some(turn)
                && source.runtime().runtime_agent_id().value().is_some())
            .then_some(source)
        })
        .collect::<Vec<_>>();
    let Some(agent_id) =
        children.first().and_then(|child| child.runtime().runtime_agent_id().value())
    else {
        return Ok(None);
    };
    if children.iter().any(|child| child.runtime().runtime_agent_id().value() != Some(agent_id)) {
        return Ok(None);
    }
    Ok(children.last().map(|child| (*child, child.role())))
}

// A new conversational turn does not release the current root from unfinished work.
// This admits only Stop inspection, never execution or delegated authority.
fn current_root_stop_requires_durable_decision(
    input: &CodexHookInput,
    records: &[StoredCanonicalSource],
) -> EntryResult<bool> {
    if input.stop().is_none() || input.observed_runtime_agent_id().is_some() {
        return Ok(false);
    }
    let current_session = records
        .iter()
        .enumerate()
        .rev()
        .find(|(position, _)| stored_source_is_root_control_turn(records, *position))
        .and_then(|(_, record)| record.source().runtime().runtime_session_ref().value());
    if current_session != Some(input.runtime_session_id()) {
        return Ok(false);
    }
    Ok(!matches!(
        formal_activity_source(records, input)?,
        Some((_, role)) if role != CanonicalRole::Orchestra
    ))
}


fn root_formal_turn_status_in_records(
    input: &CodexHookInput,
    records: &[StoredCanonicalSource],
) -> RootFormalTurnStatus {
    let Some(turn_id) = input.runtime_turn_id() else {
        return RootFormalTurnStatus::Casual;
    };
    let mut formal = records
        .iter()
        .enumerate()
        .filter(|(position, _)| stored_source_is_root_control_turn(&records, *position))
        .map(|(_, record)| record);
    let matched = formal.clone().any(|record| {
        record.source().runtime().runtime_session_ref().value() == Some(input.runtime_session_id())
            && record.source().runtime().runtime_turn_ref().value() == Some(turn_id)
    });
    let current = formal.next_back().is_some_and(|record| {
        record.source().runtime().runtime_session_ref().value() == Some(input.runtime_session_id())
            && record.source().runtime().runtime_turn_ref().value() == Some(turn_id)
    });
    if current {
        RootFormalTurnStatus::Current
    } else if matched {
        RootFormalTurnStatus::Superseded
    } else {
        RootFormalTurnStatus::Casual
    }
}

fn superseded_post_may_complete(context: &ResolvedProjectHookContext) -> EntryResult<bool> {
    let state =
        ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), context.cycle_id())?.state();
    Ok(matches!(
        open_delegated_read_only(context.database_path())?.project(context.cycle_id(), state),
        Ok(DurableDelegatedLifecycleView::DispatchPreObserved(_)
            | DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(_)
            | DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_)
            | DurableDelegatedLifecycleView::DispatchPostObserved(_)
            | DurableDelegatedLifecycleView::RuntimeBound(_)
            | DurableDelegatedLifecycleView::FollowupPending(_)
            | DurableDelegatedLifecycleView::ResultReceivedUnjudged(_))
    ))
}

fn incoming_runtime_recovery_supersedes_stored(
    input: &CodexHookInput,
    database: &Path,
    cycle_id: &str,
) -> EntryResult<bool> {
    let Some(prompt) = input.user_prompt() else { return Ok(false) };
    if user_prompt_intent(prompt.prompt()) != UserPromptIntent::Recovery {
        return Ok(false);
    }
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, cycle_id)?.into_records();
    let Some(previous) = records
        .iter()
        .enumerate()
        .rev()
        .find(|(position, _)| stored_source_is_formal_turn(&records, *position))
        .map(|(_, record)| record)
    else {
        return Ok(false);
    };
    Ok(previous.source().runtime().runtime_session_ref().value() != Some(prompt.session_id())
        || previous.source().runtime().runtime_turn_ref().value() != Some(prompt.turn_id()))
}

pub(crate) fn stored_source_is_formal_turn(
    records: &[StoredCanonicalSource],
    position: usize,
) -> bool {
    let Some(record) = records.get(position) else { return false };
    if ody_application::services::control_boundary_service::formal_owner_handoff_record_is_exact(
        records, position,
    ) {
        return true;
    }
    if matches!(record.action(), Some(PersistedCycleAction::Control(action))
        if matches!(action.kind(), PersistedControlKind::UserContinuation | PersistedControlKind::RootTurnRecovery))
    {
        return ody_application::services::control_boundary_service::current_formal_root_record_is_exact(
            records, position,
        );
    }
    let source = record.source();
    if source.role() != CanonicalRole::User || source.kind() != CanonicalSourceKind::UserBoundary {
        return false;
    }
    let Ok(input) = CodexHookInput::read_stored(source.payload()) else {
        return false;
    };
    let Some(prompt) = input.user_prompt() else { return false };
    let is_first_request = source.stage() == CanonicalStage::UserRequest
        && !records[..position].iter().any(|prior| {
            prior.source().role() == CanonicalRole::User
                && prior.source().kind() == CanonicalSourceKind::UserBoundary
                && prior.source().stage() == CanonicalStage::UserRequest
        });
    // A previously accepted clarification keeps its typed authority even when prompt grammar
    // changes; reclassifying its text must not convert or invalidate the stored WaitResume.
    if source.runtime().runtime_session_ref().value() == Some(prompt.session_id())
        && source.runtime().runtime_turn_ref().value() == Some(prompt.turn_id())
        && ody_application::services::control_boundary_service::clarification_response_record_is_exact(
            records, position,
        )
    {
        return true;
    }
    use ody_domain::cycle_prompt::{Action, CURRENT, STORED_PROFILES};
    [CURRENT].into_iter().chain(STORED_PROFILES).any(|markers| {
        let exact_prompt = if is_first_request {
            markers.stored_only(prompt.prompt(), Action::Start)
        } else {
            [Action::Start, Action::Continue, Action::Recover].into_iter()
                .any(|action| markers.stored_only(prompt.prompt(), action))
        };
        let exact_prompt = exact_prompt
            && source.runtime().runtime_session_ref().value() == Some(prompt.session_id())
            && source.runtime().runtime_turn_ref().value() == Some(prompt.turn_id());
        let active_delegated_stage = matches!(
            source.stage(),
            CanonicalStage::ImplementationPlanning
                | CanonicalStage::Implementation
                | CanonicalStage::Review
                | CanonicalStage::Correction
                | CanonicalStage::Verification
                | CanonicalStage::ReportClose
        );
        if !exact_prompt {
            return false;
        }
        if markers.stored_only(prompt.prompt(), Action::Recover) {
            return recovery_handoff_record_is_exact(records, position);
        }
        is_first_request
            || if active_delegated_stage {
                formal_owner_handoff_record_is_exact(records, position)
            } else {
                stored_formal_owner_source_is_exact(records, position)
            }
    })
}

fn stored_source_is_root_control_turn(records: &[StoredCanonicalSource], position: usize) -> bool {
    if stored_source_is_formal_turn(records, position) {
        return true;
    }
    let Some(record) = records.get(position) else { return false };
    let Some(PersistedCycleAction::Judgment(action)) = record.action() else { return false };
    if action.kind() != JudgmentKind::UserTerminated
        || record.source().role() != CanonicalRole::User
        || record.source().kind() != CanonicalSourceKind::FinalClose
    {
        return false;
    }
    let Ok(evidence) = UserTerminationEvidenceV1::decode(record.source().payload()) else {
        return false;
    };
    let Ok(input) = CodexHookInput::parse(evidence.exact_user_request()) else { return false };
    let Some(prompt) = input.user_prompt() else { return false };
    stored_prompt_matches(prompt.prompt(), ody_domain::cycle_prompt::Action::End)
        && record.source().runtime().runtime_session_ref().value() == Some(prompt.session_id())
        && record.source().runtime().runtime_turn_ref().value() == Some(prompt.turn_id())
}

fn delegated_child_is_formal(
    input: &CodexHookInput,
    context: &ResolvedProjectHookContext,
) -> EntryResult<bool> {
    if !cycle_has_formal_turn(context)? {
        return Ok(false);
    }
    if input.subagent_stop().is_some() {
        return subagent_stop_is_formal(input, context);
    }
    Ok(false)
}

fn subagent_start_is_formal_in_snapshot(
    input: &CodexHookInput,
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<bool> {
    let sessions = recover_returns::codex_sessions_root().ok();
    subagent_start_is_formal_in_snapshot_with_sessions(input, records, state, sessions.as_deref())
}

fn subagent_start_is_formal_in_snapshot_with_sessions(
    input: &CodexHookInput,
    records: &[StoredCanonicalSource],
    state: CycleState,
    sessions: Option<&Path>,
) -> EntryResult<bool> {
    let observation = input.subagent_start().ok_or("정식 Start 게이트에는 SubagentStart가 필요합니다")?;
    if DelegatedAttempt::from_active(state).is_err()
        || !(0..records.len()).any(|position| stored_source_is_formal_turn(records, position))
    {
        return Ok(false);
    }
    let matches_selected = |injection: &CompleteDelegatedInjection,
                            pre_id: &str,
                            post_id: Option<&str>|
     -> EntryResult<bool> {
        if observation.session_id() != injection.expected_runtime_session_id() {
            return Ok(false);
        }
        let pre = records
            .iter()
            .find(|record| record.source().record_id() == pre_id)
            .ok_or("선택된 생성 호출의 Pre 원본이 없습니다")?;
        let post = post_id
            .map(|id| {
                records
                    .iter()
                    .find(|record| record.source().record_id() == id)
                    .ok_or("선택된 생성 호출의 Post 원본이 없습니다")
            })
            .transpose()?;
        let Some(sessions) = sessions else { return Ok(false) };
        ody_project_system::codex_return_source::started_child_matches_selected_spawn(
            sessions,
            pre.source().payload(),
            post.map(|record| record.source().payload()),
            input.raw(),
            &format!("/root/{}", injection.logical_agent_id()),
        )
        .map_err(Into::into)
    };
    Ok(match DelegatedLifecycleService::project_snapshot(records, state)? {
        DurableDelegatedLifecycleView::DispatchPreObserved(ref pending) => {
            matches_selected(pending.reservation().injection(), pending.pre_record_id(), None)?
        }
        DurableDelegatedLifecycleView::FollowupPending(p) => {
            p.bound().matches_runtime_agent_id(observation.agent_id())
        }
        DurableDelegatedLifecycleView::DispatchPostObserved(pending) => {
            if pending.post_boundary().runtime_agent_candidate().is_some() {
                pending.post_boundary().matches_runtime_agent_candidate(observation.agent_id())
            } else {
                matches_selected(
                    pending.reservation().injection(),
                    pending.pre_record_id(),
                    Some(pending.post_record_id()),
                )?
            }
        }
        DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(started) => {
            started.boundary().matches_runtime_agent_id(observation.agent_id())
        }
        DurableDelegatedLifecycleView::RuntimeBound(bound) => {
            bound.matches_runtime_agent_id(observation.agent_id())
        }
        DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) => {
            result.bound().matches_runtime_agent_id(observation.agent_id())
        }
        DurableDelegatedLifecycleView::AwaitingInjection(_)
        | DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_)
        | DurableDelegatedLifecycleView::DispatchReserved(_) => false,
    })
}

fn subagent_stop_is_formal(
    input: &CodexHookInput,
    context: &ResolvedProjectHookContext,
) -> EntryResult<bool> {
    let records =
        ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), context.cycle_id())?.into_records();
    Ok(retained_returns::identify(input, &records)?.is_some())
}

fn start_boundary_matches(
    boundary: &RuntimeStartBoundary,
    observation: SubagentObservation<'_>,
) -> bool {
    boundary.runtime_session_id() == observation.session_id()
        && boundary.child_runtime_turn_id() == observation.turn_id()
        && boundary.matches_runtime_agent_id(observation.agent_id())
        && boundary.runtime_agent_type() == observation.agent_type()
}

fn early_stop_boundary_matches(
    boundary: &EarlyStopBoundary,
    observation: SubagentObservation<'_>,
) -> bool {
    boundary.runtime_session_id() == observation.session_id()
        && boundary.child_runtime_turn_id() == observation.turn_id()
        && boundary.matches_runtime_agent_id(observation.agent_id())
        && boundary.runtime_agent_type() == observation.agent_type()
}

fn bound_start_matches(
    bound: &ody_domain::canonical_delegation::RuntimeBoundDispatch,
    observation: SubagentObservation<'_>,
) -> bool {
    bound.runtime_session_id() == observation.session_id()
        && bound.child_runtime_turn_id() == observation.turn_id()
        && bound.matches_runtime_agent_id(observation.agent_id())
        && bound.runtime_agent_type().is_none_or(|value| value == observation.agent_type())
}

#[allow(clippy::too_many_lines)]
fn route_ongoing_runtime_recovery(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<CodexHookResponse> {
    let prompt = input.user_prompt().ok_or("런타임 복구에는 UserPromptSubmit이 필요합니다")?;
    reconcile_stranded_first_admission(input, database, root)?;
    let return_notice = recover_returns::prepare_recovery(database, root)?;
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    let records = snapshot.records();
    let state = snapshot.state();
    let attempt = state.attempt().ok_or("런타임 복구에는 활성 시도가 필요합니다")?;
    let handoff_stage = match state.view() {
        CycleStateView::Waiting { resume_at, .. } => resume_at,
        _ => attempt.stage(),
    };
    let raw_hash = Sha256Digest::of_payload(input.raw());
    let record_id = runtime_handoff_record_id(root.cycle_id, raw_hash);
    let source = if let Some(existing) =
        records.iter().find(|record| record.source().record_id() == record_id)
    {
        if existing.source().payload() != input.raw() {
            return Err("런타임 복구 재현이 영속 증거와 다릅니다".into());
        }
        existing.source().clone()
    } else {
        let latest = records.last().ok_or("런타임 복구에 정본 head가 없습니다")?;
        CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id,
                cycle_id: root.cycle_id.to_owned(),
                source_ref: format!("{}:codex-runtime-handoff:{raw_hash}", root.cycle_id),
                stage: handoff_stage,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::UserBoundary,
                captured_at: captured_at(),
                runtime: RuntimeProvenance::new(
                    known("runtime_session_ref", prompt.session_id())?,
                    known("runtime_turn_ref", prompt.turn_id())?,
                    known("logical_agent_id", "xavi-user")?,
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: vec![latest.source().record_id().to_owned()],
            },
            input.raw().to_vec(),
        )?
    };
    let prior_owner_end = records
        .iter()
        .position(|record| record.source().record_id() == source.record_id())
        .unwrap_or(records.len());
    let previous_owner = (0..prior_owner_end)
        .rev()
        .find(|position| stored_source_is_formal_turn(&records, *position))
        .and_then(|position| records.get(position))
        .ok_or("런타임 복구에 이전에 허용된 정식 담당자가 없습니다")?;
    let crosses_session = previous_owner.source().runtime().runtime_session_ref().value()
        != Some(prompt.session_id());
    let authority =
        RecoveryAuthority::new(root.project_root, prompt.session_id(), root.logical_id)?;
    let recovery_plan = crosses_session
        .then(|| {
            plan_cross_session_recovery(&RecoveryPlanningInput {
                bootstrap_root: root.bootstrap_root,
                project_root: root.project_root,
                root_logical_agent_id: root.logical_id,
                canonical_database: database,
                logical_cycle_id: root.cycle_id,
            })
        })
        .transpose()?;
    if let Some(plan) = recovery_plan {
        plan.require_canonical_append_allowed()?;
    }
    let token_boundary = (crosses_session && prior_owner_end == records.len())
        .then(|| operational_tokens::capture(root, &records))
        .flatten();
    let receipt =
        open_control(database)?.append_runtime_handoff(root.cycle_id, &source, &authority)?;
    if let Some(boundary) = token_boundary {
        boundary.seal(database, root.cycle_id, &source, &receipt);
    }
    if let Some(plan) = recovery_plan {
        apply_recovery_plan(
            plan,
            &DetectedContinuationCompositionInput {
                bootstrap_root: root.bootstrap_root,
                project_root: root.project_root,
                root_logical_agent_id: root.logical_id,
                canonical_database: database,
                logical_cycle_id: root.cycle_id,
                source_owner_record_id: previous_owner.source().record_id(),
                destination_source: &source,
                destination_receipt: receipt,
            },
        )?;
    }
    let handoff_evidence = open_evidence_read_only(database)?;
    let handoff_state = handoff_evidence.replay_cycle(root.cycle_id)?;
    if handoff_state != state || handoff_state.attempt() != Some(attempt) {
        return Err("런타임 복구 인계가 정확한 Stage 또는 시도를 변경했습니다".into());
    }
    next_operation_response(database, root).map(|response| {
        if return_notice.is_empty() { response } else { response.with_notice(return_notice) }
    })
}

fn stage_uses_delegated_lifecycle(stage: CanonicalStage) -> bool {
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

#[allow(clippy::too_many_lines)]
fn persist_runtime_handoff(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<()> {
    let prompt = input.user_prompt().ok_or("런타임 인계에는 UserPromptSubmit이 필요합니다")?;
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    let records = snapshot.records();
    let state = snapshot.state();
    let handoff_attempt = state.attempt().ok_or("런타임 인계에는 활성 시도가 필요합니다")?;
    let handoff_stage = handoff_attempt.stage();
    let raw_hash = Sha256Digest::of_payload(input.raw());
    let record_id = format!("{}-codex-runtime-handoff-{raw_hash}", root.cycle_id);
    let source = if let Some(existing) =
        records.iter().find(|record| record.source().record_id() == record_id)
    {
        if existing.source().payload() != input.raw() {
            return Err("런타임 인계 재현이 영속 증거와 다릅니다".into());
        }
        existing.source().clone()
    } else {
        let latest = records.last().ok_or("런타임 인계에 정본 head가 없습니다")?;
        CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id,
                cycle_id: root.cycle_id.to_owned(),
                source_ref: format!("{}:codex-runtime-handoff:{raw_hash}", root.cycle_id),
                stage: handoff_stage,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::UserBoundary,
                captured_at: captured_at(),
                runtime: RuntimeProvenance::new(
                    known("runtime_session_ref", prompt.session_id())?,
                    known("runtime_turn_ref", prompt.turn_id())?,
                    known("logical_agent_id", "xavi-user")?,
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: vec![latest.source().record_id().to_owned()],
            },
            input.raw().to_vec(),
        )?
    };
    let prior_owner_end = records
        .iter()
        .position(|record| record.source().record_id() == source.record_id())
        .unwrap_or(records.len());
    let previous_owner = (0..prior_owner_end)
        .rev()
        .find(|position| stored_source_is_formal_turn(&records, *position))
        .and_then(|position| records.get(position))
        .ok_or("런타임 인계에 이전에 허용된 정식 담당자가 없습니다")?;
    let crosses_session = previous_owner.source().runtime().runtime_session_ref().value()
        != Some(prompt.session_id());
    let authority =
        RecoveryAuthority::new(root.project_root, prompt.session_id(), root.logical_id)?;
    let recovery_plan = crosses_session
        .then(|| {
            plan_cross_session_recovery(&RecoveryPlanningInput {
                bootstrap_root: root.bootstrap_root,
                project_root: root.project_root,
                root_logical_agent_id: root.logical_id,
                canonical_database: database,
                logical_cycle_id: root.cycle_id,
            })
        })
        .transpose()?;
    if let Some(plan) = recovery_plan {
        plan.require_canonical_append_allowed()?;
    }
    let token_boundary = (crosses_session && prior_owner_end == records.len())
        .then(|| operational_tokens::capture(root, &records))
        .flatten();
    let receipt =
        open_control(database)?.append_runtime_handoff(root.cycle_id, &source, &authority)?;
    if let Some(boundary) = token_boundary {
        boundary.seal(database, root.cycle_id, &source, &receipt);
    }
    if let Some(plan) = recovery_plan {
        apply_recovery_plan(
            plan,
            &DetectedContinuationCompositionInput {
                bootstrap_root: root.bootstrap_root,
                project_root: root.project_root,
                root_logical_agent_id: root.logical_id,
                canonical_database: database,
                logical_cycle_id: root.cycle_id,
                source_owner_record_id: previous_owner.source().record_id(),
                destination_source: &source,
                destination_receipt: receipt,
            },
        )?;
    }
    Ok(())
}

fn exact_stage4_timeout_correction_route(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<bool> {
    if !matches!(input.classify(), HookRoute::RootUserBoundaryCandidate) {
        return Ok(false);
    }
    let prompt =
        input.user_prompt().ok_or("Stage 4 시간 초과 정정에는 UserPromptSubmit이 필요합니다")?;
    let intent = user_prompt_intent(prompt.prompt());
    let stored_legacy_handoff_replay =
        [ody_domain::cycle_prompt::Action::Start, ody_domain::cycle_prompt::Action::Continue,
         ody_domain::cycle_prompt::Action::Recover].into_iter()
            .any(|action| stored_prompt_matches(prompt.prompt(), action))
            && exact_runtime_handoff_replay(input, database, root.cycle_id)?;
    if intent != UserPromptIntent::Recovery && !stored_legacy_handoff_replay {
        return Ok(false);
    }
    let Ok(preflight) =
        open_delegated_read_only(database)?.preflight_stage4_timeout_correction(root.cycle_id)
    else {
        return Ok(false);
    };
    if preflight.requires_handoff() {
        return incoming_runtime_recovery_supersedes_stored(input, database, root.cycle_id);
    }
    let Some(handoff_record_id) = preflight.handoff_record_id() else {
        return Ok(false);
    };
    let raw_hash = Sha256Digest::of_payload(input.raw());
    Ok(handoff_record_id == runtime_handoff_record_id(root.cycle_id, raw_hash)
        && exact_runtime_handoff_replay(input, database, root.cycle_id)?)
}

fn route_stage4_timeout_correction(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<CodexHookResponse> {
    let prompt =
        input.user_prompt().ok_or("Stage 4 시간 초과 정정에는 UserPromptSubmit이 필요합니다")?;
    persist_runtime_handoff(input, database, root)?;

    let preflight =
        open_delegated_read_only(database)?.preflight_stage4_timeout_correction(root.cycle_id)?;
    let handoff_record_id = preflight
        .handoff_record_id()
        .ok_or("Stage 4 시간 초과 정정에 정확한 런타임 인계가 없습니다")?;
    if preflight.requires_handoff() {
        return Err("Stage 4 시간 초과 정정이 런타임 인계를 영속 저장하지 않았습니다".into());
    }
    let raw_hash = Sha256Digest::of_payload(input.raw());
    if handoff_record_id != runtime_handoff_record_id(root.cycle_id, raw_hash) {
        return Err("Stage 4 시간 초과 정정 인계가 정확한 프롬프트와 다릅니다".into());
    }
    let handoff_captured_at = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records()
        .into_iter()
        .find(|record| record.source().record_id() == handoff_record_id)
        .ok_or("Stage 4 시간 초과 정정 인계 원본이 없습니다")?
        .source()
        .captured_at()
        .to_owned();
    let authority = open_control_read_only(database)?.recovery_authority(root.cycle_id)?;
    validate_root_authority(root, &authority)?;
    if authority.runtime_session_id() != prompt.session_id() {
        return Err("Stage 4 시간 초과 정정 세션이 영속 권한과 다릅니다".into());
    }
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: format!("{}-codex-stage4-timeout-correction-{raw_hash}", root.cycle_id),
            cycle_id: root.cycle_id.to_owned(),
            source_ref: format!("{}:codex-stage4-timeout-correction:{raw_hash}", root.cycle_id),
            stage: CanonicalStage::ImplementationPlanning,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: handoff_captured_at,
            runtime: root_boundary_provenance(&authority, prompt.turn_id())?,
            related_source_record_ids: vec![
                preflight.blocked_judgment_record_id().to_owned(),
                handoff_record_id.to_owned(),
            ],
        },
        input.raw().to_vec(),
    )?;
    open_delegated(database)?.append_stage4_timeout_correction(source)?;
    next_operation_response(database, root)
}

fn exact_runtime_handoff_replay(
    input: &CodexHookInput,
    database: &Path,
    cycle_id: &str,
) -> EntryResult<bool> {
    let Some(prompt) = input.user_prompt() else { return Ok(false) };
    let raw_hash = Sha256Digest::of_payload(input.raw());
    let record_id = runtime_handoff_record_id(cycle_id, raw_hash);
    Ok(ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, cycle_id)?.into_records().iter().any(|record| {
        record.source().record_id() == record_id
            && record.source().payload() == input.raw()
            && record.source().role() == CanonicalRole::User
            && record.source().kind() == CanonicalSourceKind::UserBoundary
            && record.source().runtime().runtime_session_ref().value() == Some(prompt.session_id())
            && record.source().runtime().runtime_turn_ref().value() == Some(prompt.turn_id())
    }))
}

fn runtime_handoff_record_id(cycle_id: &str, raw_hash: Sha256Digest) -> String {
    format!("{cycle_id}-codex-runtime-handoff-{raw_hash}")
}

fn project_hook_state_name(state: ProjectHookState) -> &'static str {
    match state {
        ProjectHookState::Disabled => "disabled",
        ProjectHookState::Configured => "configured",
        ProjectHookState::OriginalConfigurationWithReceipt => "original_configuration_with_receipt",
        ProjectHookState::ConfigurationDrifted => "configuration_drifted",
        ProjectHookState::ExecutableMissing => "executable_missing",
        ProjectHookState::ExecutableDrifted => "executable_drifted",
        ProjectHookState::ContextInvalid => "context_invalid",
    }
}

fn bound_cycle_state_name(state: ProjectHookBoundCycleState) -> &'static str {
    match state {
        ProjectHookBoundCycleState::Prepared => "prepared",
        ProjectHookBoundCycleState::Nonterminal => "nonterminal",
        ProjectHookBoundCycleState::Terminal => "terminal",
    }
}

fn json_optional(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_owned(), json_string)
}

fn current_codex_thread_id() -> EntryResult<String> {
    match std::env::var("CODEX_THREAD_ID") {
        Ok(value) if value.trim().is_empty() => Err("CODEX_THREAD_ID는 공백이거나 비어 있으면 안 됩니다".into()),
        Ok(value) => Ok(value),
        Err(std::env::VarError::NotPresent) => Err(
            "CODEX_THREAD_ID를 사용할 수 없습니다; 훅 변경에는 내부에서 도출된 Codex 세션 식별 정보가 필요합니다"
                .into(),
        ),
        Err(std::env::VarError::NotUnicode(_)) => Err("CODEX_THREAD_ID는 유효한 UTF-8이어야 합니다".into()),
    }
}

fn path_text<'a>(path: &'a Path, field: &str) -> EntryResult<&'a str> {
    path.to_str().ok_or_else(|| format!("{field} 경로가 UTF-8이 아닙니다").into())
}

fn next_operation_response(
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<CodexHookResponse> {
    let executable = std::fs::canonicalize(std::env::current_exe()?)?;
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    let contract = NextOperationService::project_snapshot(root.cycle_id, &snapshot)?;
    let contract = constrain_next_operation(contract, Path::new(root.bootstrap_root), database)?;
    let mut context = render_next_operation(
        &contract,
        RenderContext {
            executable: path_text(&executable, "현재 실행파일")?,
            database: path_text(database, "정식 데이터베이스")?,
            repository_root: Some(root.bootstrap_root),
        },
    )?;
    if contract.current_stage() == Some(CanonicalStage::UserRequest) {
        if let Some(input) = snapshot.records().iter().find(|record|
            record.source().kind() == CanonicalSourceKind::UserBoundary
                && record.source().stage() == CanonicalStage::UserRequest)
            .and_then(|record| CodexHookInput::parse(record.source().payload()).ok())
        {
            let mut rendered: serde_json::Value = serde_json::from_str(&context)?;
            rendered["project_documents"] = serde_json::json!({
                "context":project_documents::start_context(root, &input)?,
            });
            context = rendered.to_string();
        }
    }
    Ok(CodexHookResponse::AddUserPromptContext { context })
}

pub(crate) fn constrain_next_operation(
    contract: NextOperationContract,
    bootstrap_root: &Path,
    database: &Path,
) -> EntryResult<NextOperationContract> {
    constrain_next_operation_except(contract, bootstrap_root, database, None)
}

fn resolve_effect_control_suffix(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<ody_application::services::control_boundary_service::SettledControlSuffix<'_>> {
    let records = match records.iter().position(ody_application::services::operational_failure_service::is_record) {
        Some(position) => &records[..position], None => records,
    };
    if state.attempt().is_some_and(|attempt| attempt.stage().number() >= 4) {
        Ok(resolve_delegated_control_suffix(records)?)
    } else {
        Ok(resolve_settled_control_suffix(records)?)
    }
}

fn constrain_next_operation_except(
    contract: NextOperationContract,
    bootstrap_root: &Path,
    database: &Path,
    authenticated_pending_id: Option<&str>,
) -> EntryResult<NextOperationContract> {
    if contract.operation().is_none()
        && contract.runtime_recovery_operation().is_none()
        && contract.omission_report_operation().is_none()
        && !matches!(contract.current_state(),
            CycleStateView::Active(_) | CycleStateView::Waiting { .. }
                | CycleStateView::Blocked(_) | CycleStateView::ReportCloseOperations(_))
    {
        return Ok(contract);
    }
    // This is an independent execution-constraint read, not reuse of the rendered contract.
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, contract.cycle_id())?;
    constrain_next_operation_from_snapshot(contract, bootstrap_root, &snapshot, authenticated_pending_id)
}

pub(crate) fn constrain_next_operation_from_snapshot(
    contract: NextOperationContract,
    bootstrap_root: &Path,
    snapshot: &ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot,
    authenticated_pending_id: Option<&str>,
) -> EntryResult<NextOperationContract> {
    if contract.operation().is_none()
        && contract.runtime_recovery_operation().is_none()
        && contract.omission_report_operation().is_none()
        && !matches!(contract.current_state(),
            CycleStateView::Active(_) | CycleStateView::Waiting { .. }
                | CycleStateView::Blocked(_) | CycleStateView::ReportCloseOperations(_))
    {
        return Ok(contract);
    }
    if snapshot.records().last().is_none_or(|head| {
        head.order().get() != contract.snapshot_head_order()
            || head.source().envelope_hash() != contract.snapshot_head_hash()
    }) {
        return Err("미확정 효과를 확인하는 동안 다음 작업 스냅샷이 변경됐습니다".into());
    }
    let suffix = resolve_effect_control_suffix(snapshot.records(), snapshot.state())?;
    let heads = snapshot.records()[suffix.semantic_position()..]
        .iter()
        .map(|record| (record.order().get(), record.source().envelope_hash()))
        .collect::<Vec<_>>();
    let admissions = BashAdmissionStore::new(bootstrap_root, contract.cycle_id())?;
    let unresolved = admissions.unresolved_operations_at_heads_except(&heads, authenticated_pending_id)?;
    Ok(apply_admission_constraints(contract, &unresolved))
}

fn apply_admission_constraints(
    contract: NextOperationContract,
    unresolved: &[(String, ody_project_system::codex_hook::UnresolvedBashExecution)],
) -> NextOperationContract {
    use ody_project_system::codex_hook::UnresolvedBashExecution as Execution;
    // Pending/Executing are real work boundaries, never proof of a fatal finished execution.
    let constraint = |select: &dyn Fn(&str) -> bool| {
        let states = unresolved.iter().filter(|(operation, _)| select(operation))
            .map(|(_, state)| *state).collect::<Vec<_>>();
        if states.contains(&Execution::Executing) {
            Some(NextOperationExecutionConstraint::ProtectedOperationExecuting)
        } else if states.contains(&Execution::Pending) {
            Some(NextOperationExecutionConstraint::ProtectedOperationPending)
        } else if states.contains(&Execution::PartialOrUnknown) {
            Some(NextOperationExecutionConstraint::ProtectedOperationEffectUnknown)
        } else { None }
    };
    let canonical = constraint(&|operation| operation != "RecordDelegationOmission");
    // A generic root-review form with no current execution evidence cannot reconcile a
    // protected mutation. Keep recovery available only for an actual recoverable execution.
    let recoverable_execution = contract.runtime_recovery_context().is_some_and(|context| {
        context.injection_id.is_some()
            && (context.return_proof_id.is_some()
                || context.execution_end_proof_id.is_some()
                || context.interruption_record_id.is_some())
    });
    let recovery = match canonical {
        // A recovery's own uncertain result must never hide other work that is still
        // pending or running. Stop consumes this same precedence before deciding to close.
        Some(NextOperationExecutionConstraint::ProtectedOperationPending
            | NextOperationExecutionConstraint::ProtectedOperationExecuting) => canonical,
        _ => constraint(&|operation| operation == "RuntimeRecovery")
            .or(if recoverable_execution { None } else { canonical }),
    };
    let omission = constraint(&|operation| operation == "RecordDelegationOmission");
    let primary = match contract.operation() {
        Some(NextOperation::RuntimeRecovery) => recovery,
        Some(NextOperation::RecordDelegationOmission) => omission,
        // These commands share the canonical semantic boundary. A different command name
        // must not dispose of an unclassified effect or launch work through that boundary.
        _ => canonical,
    };
    let contract = contract.with_auxiliary_execution_constraints(recovery, omission);
    match primary {
        Some(constraint) => contract.with_execution_constraint(constraint),
        None => contract,
    }
}

fn stage_work_name(stage: CanonicalStage) -> &'static str {
    match stage {
        CanonicalStage::UserRequest => "사용자 요청 접수",
        CanonicalStage::OrchestraPlan => "전체 계획 수립",
        CanonicalStage::UserApproval => "사용자 승인·정정",
        CanonicalStage::ImplementationPlanning => "세부 구현 계획",
        CanonicalStage::Implementation => "구현 작업",
        CanonicalStage::Review => "구현 결과 검토",
        CanonicalStage::Correction => "지적 사항 수정",
        CanonicalStage::Verification => "테스트·검증",
        CanonicalStage::ReportClose => "결과 보고서 작성",
        CanonicalStage::FinalReport => "최종 전달·종료",
    }
}

fn delegated_status_notice(stage: CanonicalStage, started: bool) -> String {
    let status = if started { "담당 시작" } else { "담당 위임 실행 허용" };
    format!(
        "{} {status}. 상세 목적·지시: 위임 기록(cycle context --delegated-review).",
        stage_work_name(stage),
    )
}

fn route(
    input: &CodexHookInput,
    database: &Path,
    cycle_id: Option<&str>,
    root: Option<&RootContext<'_>>,
) -> EntryResult<CodexHookResponse> {
    if cycle_id.is_some()
        && root.is_none()
        && matches!(
            input.classify(),
            HookRoute::RootSessionBoundaryCandidate
                | HookRoute::RootUserBoundaryCandidate
                | HookRoute::DelegatedDispatchCandidate
                | HookRoute::DelegatedTechnicalResultCandidate
                | HookRoute::CapabilityLimited(_)
        )
    {
        return Err(
            "루트 구성에는 --cycle-id, --repo-root, --root-logical-id를 함께 지정해야 합니다"
                .into(),
        );
    }
    if matches!(input.classify(), HookRoute::RootUserBoundaryCandidate) {
        if let Some(root) = root {
            return route_user_prompt(input, database, root);
        }
    }
    if let Some(root) = root {
        match input.classify() {
            HookRoute::DelegatedDispatchCandidate => {
                return route_delegated_dispatch(input, database, root);
            }
            HookRoute::DelegatedTechnicalResultCandidate => {
                return route_delegated_post(input, database, root);
            }
            HookRoute::CapabilityLimited(_) if input.subagent_start().is_some() => {
                return route_subagent_start(input, database, root);
            }
            HookRoute::CapabilityLimited(_) if input.subagent_stop().is_some() => {
                return route_subagent_stop(input, database, root);
            }
            _ => {}
        }
    }
    if let Some(outcome) = route_uncomposed_boundary(input) {
        return Ok(outcome.provider_response().cloned().unwrap_or(CodexHookResponse::Continue));
    }

    match input.classify() {
        HookRoute::CanonicalNoOp(_) | HookRoute::PermissionBoundaryCandidate => {
            Ok(CodexHookResponse::Continue)
        }
        HookRoute::Compact(_) => route_compact_boundary(input, database, cycle_id, root),
        HookRoute::StopBoundaryCandidate => route_stop_boundary(input, database, cycle_id, root),
        HookRoute::CapabilityLimited(_)
        | HookRoute::RootSessionBoundaryCandidate
        | HookRoute::RootUserBoundaryCandidate
        | HookRoute::DelegatedDispatchCandidate
        | HookRoute::DelegatedTechnicalResultCandidate => {
            Err("훅 경로에 안전한 구성 결과가 없습니다".into())
        }
    }
}

fn route_delegated_dispatch(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<CodexHookResponse> {
    let observation = input
        .delegated_dispatch()
        .ok_or("위임 디스패치 경로에는 선택된 PreToolUse가 필요합니다")?;
    if input.tool_activity().is_some_and(|tool| {
        tool.kind == ody_project_system::codex_hook::activity::ToolActivityKind::TriggerTurn
    }) {
        return followup::pre(input, database, root);
    }
    let result = (|| -> EntryResult<Option<String>> {
        let evidence = open_evidence(database)?;
        let records = evidence.read_cycle(root.cycle_id)?;
        let state = evidence.replay_cycle(root.cycle_id)?;
        let authority = open_control(database)?.recovery_authority(root.cycle_id)?;
        validate_root_authority(root, &authority)?;
        let raw_hash = Sha256Digest::of_payload(input.raw());
        let record_id = format!("{}-codex-delegated-pre-{raw_hash}", root.cycle_id);
        if is_exact_delegated_replay(
            &records,
            &record_id,
            input,
            DelegatedDispatchPhase::PreToolUse,
        )? {
            return Ok(None);
        }
        ProjectCodexHookManager::new(Path::new(root.bootstrap_root))?
            .require_no_user_stop_request(root.cycle_id)?;
        let delegated = open_delegated(database)?;
        let view = delegated.project(root.cycle_id, state)?;
        let (injection, injection_record_id) = reserved_dispatch(&view)?;
        let dispatch_authority = ody_application::services::delegated_lifecycle_service::initial_review::dispatch_authority(&records, injection_record_id)?
            .ok_or("위임 실행 시작에는 현재 루트가 발행한 지시가 필요합니다")?;
        if observation.session_id() != injection.expected_runtime_session_id()
            || observation.turn_id() != injection.expected_runtime_turn_id()
            || authority.root_logical_agent_id() != injection.expected_logical_parent_id()
        {
            return Err(
                "런타임 세션, 턴 또는 부모가 영속 지시 주입과 일치하지 않습니다".into()
            );
        }
        let logical_task_name = if let Some(logical_task_name) = observation.logical_task_name() {
            if !is_codex_agent_name(logical_task_name) {
                return Err(
                    "delegated 작업 이름 must use only lowercase letters, digits, and underscores"
                        .into(),
                );
            }
            if logical_task_name != injection.logical_agent_id() {
                return Err(
                    "delegated 작업 이름 differs from the durable logical agent identity".into()
                );
            }
            logical_task_name
        } else {
            let exact_prompt = std::str::from_utf8(injection.exact_prompt())
                .map_err(|_| "영속 위임 프롬프트가 UTF-8이 아닙니다")?;
            if observation.exact_message() != Some(exact_prompt) {
                return Err(
                    "작업 이름 없는 위임 디스패치 메시지가 영속 저장된 정확한 프롬프트와 다릅니다"
                        .into(),
                );
            }
            injection.logical_agent_id()
        };
        let stored_payload = input.storage_bytes()?;
        let boundary = DelegatedDispatchBoundary::pre_tool_use(
            DelegatedDispatchCorrelation::new(
                injection.dispatch_id(),
                observation.session_id(),
                observation.turn_id(),
                observation.tool_name(),
                observation.tool_use_id(),
                logical_task_name,
                observation.opaque_tool_input_hash(),
            )?,
            Sha256Digest::of_payload(&stored_payload),
        );
        let mut related = vec![injection_record_id.to_owned()];
        if dispatch_authority.record_id() != injection_record_id {
            related.push(dispatch_authority.record_id().to_owned());
        }
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id,
                cycle_id: root.cycle_id.to_owned(),
                source_ref: format!("{}:codex-delegated-pre:{raw_hash}", root.cycle_id),
                stage: injection.attempt().stage(),
                role: CanonicalRole::Orchestra,
                kind: CanonicalSourceKind::RuntimeBoundary,
                captured_at: captured_at(),
                runtime: root_boundary_provenance(&authority, observation.turn_id())?,
                related_source_record_ids: related,
            },
            stored_payload,
        )?;
        delegated.observe_pre_tool_use(state, records.len() as u64, source, boundary)?;
        Ok(Some(delegated_status_notice(injection.attempt().stage(), false)))
    })();

    Ok(match result {
        Ok(Some(notice)) => CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Status, notice),
        Ok(None) => CodexHookResponse::Continue.without_notice(),
        Err(error) => CodexHookResponse::DenyPreTool {
            reason: format!("Ody 담당 위임 실행 거부: {error}"),
        },
    })
}

fn route_delegated_post(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<CodexHookResponse> {
    if input.tool_activity().is_some_and(|tool| {
        tool.kind == ody_project_system::codex_hook::activity::ToolActivityKind::TriggerTurn
    }) {
        if let Some(response) = delegation_cleanup::route(input, database, root)? {
            return Ok(response);
        }
        return followup::post(input, database, root);
    }
    reconcile_delegated_event(database, root, |records, state| {
        route_delegated_post_in_snapshot(input, database, root, records, state)
    })
}

fn route_delegated_post_in_snapshot(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<CodexHookResponse> {
    let observation = input
        .delegated_dispatch_result()
        .ok_or("위임 Post 경로에는 선택된 PostToolUse가 필요합니다")?;
    let authority = open_control(database)?.recovery_authority(root.cycle_id)?;
    validate_root_authority(root, &authority)?;
    let raw_hash = input.original_event_hash();
    let record_id = format!("{}-codex-delegated-post-{raw_hash}", root.cycle_id);
    if is_exact_delegated_replay(records, &record_id, input, DelegatedDispatchPhase::PostToolUse)? {
        complete_early_stop_return_after_post(database, root, &record_id)?;
        bind_retained_start_after_post(database, root)?;
        return Ok(CodexHookResponse::Continue);
    }
    let delegated = open_delegated(database)?;
    let view = DelegatedLifecycleService::project_snapshot(records, state)?;
    let (injection, pre_record_id) = match &view {
        DurableDelegatedLifecycleView::FollowupPending(p) => {
            (p.bound().reservation().injection(), p.bound().pending_dispatch().pre_record_id())
        }
        DurableDelegatedLifecycleView::DispatchPreObserved(pre) => {
            (pre.reservation().injection(), pre.pre_record_id())
        }
        DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(started) => (
            started.observed_dispatch().reservation().injection(),
            started.observed_dispatch().pre_record_id(),
        ),
        DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(stopped) => (
            stopped.observed_dispatch().reservation().injection(),
            stopped.observed_dispatch().pre_record_id(),
        ),
        DurableDelegatedLifecycleView::DispatchPostObserved(pending) => {
            (pending.reservation().injection(), pending.pre_record_id())
        }
        DurableDelegatedLifecycleView::RuntimeBound(bound) => {
            (bound.reservation().injection(), bound.pending_dispatch().pre_record_id())
        }
        DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) => (
            result.bound().reservation().injection(),
            result.bound().pending_dispatch().pre_record_id(),
        ),
        DurableDelegatedLifecycleView::AwaitingInjection(_)
        | DurableDelegatedLifecycleView::DispatchReserved(_) => {
            return Err("이 Post를 기다리는 영속 저장된 선택 Pre가 없습니다".into());
        }
    };
    let logical_task_name = post_logical_task_name(observation, injection)?;
    if let Some(logical_task_handle) = observation.logical_task_handle() {
        validate_logical_task_handle(&logical_task_name, logical_task_handle)?;
    }
    if observation.session_id() != injection.expected_runtime_session_id()
        || observation.turn_id() != injection.expected_runtime_turn_id()
        || authority.root_logical_agent_id() != injection.expected_logical_parent_id()
    {
        return Err("위임 Post가 영속 지시 주입 권한과 일치하지 않습니다".into());
    }
    let correlation = DelegatedDispatchCorrelation::new(
        injection.dispatch_id(),
        observation.session_id(),
        observation.turn_id(),
        observation.tool_name(),
        observation.tool_use_id(),
        &logical_task_name,
        observation.opaque_tool_input_hash(),
    )?;
    let stored_payload = input.storage_bytes()?;
    let boundary = post_dispatch_boundary(
        observation,
        correlation,
        Sha256Digest::of_payload(&stored_payload),
    )?;
    let dispatch_authority = dispatch_runtime_authority(root, &authority, injection)?;
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.clone(),
            cycle_id: root.cycle_id.to_owned(),
            source_ref: format!("{}:codex-delegated-post:{raw_hash}", root.cycle_id),
            stage: injection.attempt().stage(),
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: captured_at(),
            runtime: root_boundary_provenance(&dispatch_authority, observation.turn_id())?,
            related_source_record_ids: vec![pre_record_id.to_owned()],
        },
        stored_payload,
    )?;
    delegated.observe_post_tool_use(state, records.len() as u64, source, boundary)?;
    complete_early_stop_return_after_post(database, root, &record_id)?;
    bind_retained_start_after_post(database, root)?;
    let notice = if matches!(
        view,
        DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_)
            | DurableDelegatedLifecycleView::ResultReceivedUnjudged(_)
    ) {
        "담당 반환 연결 확인 — 오케스트라 검토 대기".to_owned()
    } else {
        format!("{} 담당 지시 접수 확인 — 결과 대기", stage_work_name(injection.attempt().stage()))
    };
    let worker = observation.logical_task_handle().or(observation.runtime_agent_candidate()).unwrap_or(&logical_task_name);
    Ok(CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::AgentCreated,
        format!("새 담당 생성 · {worker}\n{notice}")))
}

fn bind_retained_start_after_post(database: &Path, root: &RootContext<'_>) -> EntryResult<()> {
    let sessions = recover_returns::codex_sessions_root().ok();
    bind_retained_start_after_post_with_sessions(database, root, sessions.as_deref())
}

fn bind_retained_start_after_post_with_sessions(
    database: &Path,
    root: &RootContext<'_>,
    sessions: Option<&Path>,
) -> EntryResult<()> {
    let (records, state) = read_cycle_snapshot(database, root.cycle_id)?;
    let DurableDelegatedLifecycleView::DispatchPostObserved(pending) =
        DelegatedLifecycleService::project_snapshot(&records, state)?
    else {
        return Ok(());
    };
    let mut selected = None;
    for row in recover_returns::trace_rows(root)? {
        if row.kind_raw != "SubagentStart" || row.role_name.as_deref() != Some("Unconfirmed") {
            continue;
        }
        let start = CodexHookInput::parse(row.body.as_bytes())?;
        if start.subagent_start().is_some_and(|observation| {
            observation.session_id()
                == pending.reservation().injection().expected_runtime_session_id()
        }) && subagent_start_is_formal_in_snapshot_with_sessions(
            &start, &records, state, sessions,
        )? {
            if selected.is_some() {
                return Err("보관된 여러 Start가 선택된 생성 호출과 일치합니다".into());
            }
            selected = Some(start);
        }
    }
    if let Some(start) = selected {
        route_subagent_start(&start, database, root)?;
    }
    Ok(())
}

fn post_logical_task_name(
    observation: DelegatedDispatchResultObservation<'_>,
    injection: &CompleteDelegatedInjection,
) -> EntryResult<String> {
    if let Some(logical_task_name) = observation.logical_task_name() {
        if !is_codex_agent_name(logical_task_name) {
            return Err(
                "delegated Post 작업 이름 must use only lowercase letters, digits, and underscores"
                    .into(),
            );
        }
        if logical_task_name != injection.logical_agent_id() {
            return Err("delegated Post 작업 이름 differs from durable logical identity".into());
        }
        return Ok(logical_task_name.to_owned());
    }
    let exact_prompt = std::str::from_utf8(injection.exact_prompt())
        .map_err(|_| "영속 위임 프롬프트가 UTF-8이 아닙니다")?;
    if observation.exact_message() != Some(exact_prompt) {
        return Err(
            "작업 이름 없는 위임 Post 메시지가 영속 저장된 정확한 프롬프트와 다릅니다".into()
        );
    }
    Ok(injection.logical_agent_id().to_owned())
}

fn post_dispatch_boundary(
    observation: DelegatedDispatchResultObservation<'_>,
    correlation: DelegatedDispatchCorrelation,
    raw_hash: Sha256Digest,
) -> EntryResult<DelegatedDispatchBoundary> {
    if let Some(runtime_agent_candidate) = observation.runtime_agent_candidate() {
        return Ok(DelegatedDispatchBoundary::post_tool_use_with_runtime_agent_candidate(
            correlation,
            raw_hash,
            runtime_agent_candidate,
            observation.tool_response_hash(),
        )?);
    }
    let logical_task_handle = observation
        .logical_task_handle()
        .ok_or("위임 Post 응답에 논리 작업 핸들과 런타임 에이전트 ID가 모두 없습니다")?;
    Ok(DelegatedDispatchBoundary::post_tool_use(
        correlation,
        raw_hash,
        logical_task_handle,
        observation.tool_response_hash(),
    )?)
}

#[allow(clippy::too_many_lines)]
fn route_subagent_start(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<CodexHookResponse> {
    reconcile_delegated_event(database, root, |records, state| {
        route_subagent_start_in_snapshot(input, database, root, records, state)
    })
}

#[allow(clippy::too_many_lines)]
fn route_subagent_start_in_snapshot(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<CodexHookResponse> {
    let observation = input.subagent_start().ok_or("SubagentStart 경로에는 해당 이벤트가 필요합니다")?;
    let delegated = open_delegated(database)?;
    match DelegatedLifecycleService::project_snapshot(records, state)? {
        DurableDelegatedLifecycleView::FollowupPending(p) => {
            let bound = p.bound();
            if p.pre().is_none()
                || !bound.matches_runtime_agent_id(observation.agent_id())
                || bound.runtime_agent_type().is_some_and(|value| value != observation.agent_type())
            {
                return Err("후속 Start가 디스패치된 기존 담당자를 지정하지 않습니다".into());
            }
            return Ok(CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Status, "기존 담당의 후속 작업 시작"));
        }
        DurableDelegatedLifecycleView::DispatchPreObserved(observed) => {
            let injection = observed.reservation().injection();
            let authority =
                matching_subagent_start_authority(database, root, observation, injection)?;
            let raw_hash = Sha256Digest::of_payload(input.raw());
            let record_id = format!("{}-codex-subagent-start-{raw_hash}", root.cycle_id);
            let boundary = RuntimeStartBoundary::new(
                raw_hash,
                observation.session_id(),
                observation.turn_id(),
                observation.agent_id(),
                observation.agent_type(),
            )?;
            let source = CanonicalSourceEnvelope::new(
                CanonicalSourceInput {
                    record_id,
                    cycle_id: root.cycle_id.to_owned(),
                    source_ref: format!("{}:codex-subagent-start:{raw_hash}", root.cycle_id),
                    stage: injection.attempt().stage(),
                    role: injection.target_role(),
                    kind: CanonicalSourceKind::RuntimeBoundary,
                    captured_at: captured_at(),
                    runtime: delegated_runtime(
                        &authority,
                        observation.turn_id(),
                        injection.logical_agent_id(),
                        boundary.runtime_agent_id(),
                    )?,
                    related_source_record_ids: vec![
                        observed.reservation().injection_record_id().to_owned(),
                        observed.pre_record_id().to_owned(),
                    ],
                },
                input.raw().to_vec(),
            )?;
            if let Err(error) = delegated.observe_runtime_start(
                state, records.len() as u64, source.clone(), boundary,
            ) {
                confirm_concurrent_start(database, &source, error)?;
            }
            return Ok(CodexHookResponse::Continue.with_notice_kind(
                CodexHookNoticeKind::Status,
                delegated_status_notice(injection.attempt().stage(), true),
            ));
        }
        DurableDelegatedLifecycleView::DispatchPostObserved(pending) => {
            let injection = pending.reservation().injection();
            let authority =
                matching_subagent_start_authority(database, root, observation, injection)?;
            let raw_hash = Sha256Digest::of_payload(input.raw());
            let record_id = format!("{}-codex-subagent-start-binding-{raw_hash}", root.cycle_id);
            let active_stage = injection.attempt().stage();
            let role = injection.target_role();
            let logical_agent_id = injection.logical_agent_id().to_owned();
            let injection_record_id = pending.reservation().injection_record_id().to_owned();
            let post_record_id = pending.post_record_id().to_owned();
            let bound = pending.bind_runtime(
                &record_id,
                &RuntimeIdentityCandidate {
                    runtime_session_id: known("runtime_session_id", observation.session_id())?,
                    child_runtime_turn_id: known("child_runtime_turn_id", observation.turn_id())?,
                    runtime_agent_id: known("runtime_agent_id", observation.agent_id())?,
                    runtime_agent_type: known("runtime_agent_type", observation.agent_type())?,
                },
            )?;
            let source = CanonicalSourceEnvelope::new(
                CanonicalSourceInput {
                    record_id,
                    cycle_id: root.cycle_id.to_owned(),
                    source_ref: format!("{}:codex-subagent-start:{raw_hash}", root.cycle_id),
                    stage: active_stage,
                    role,
                    kind: CanonicalSourceKind::RuntimeIdentityBinding,
                    captured_at: captured_at(),
                    runtime: delegated_runtime(
                        &authority,
                        observation.turn_id(),
                        &logical_agent_id,
                        bound.runtime_agent_id(),
                    )?,
                    related_source_record_ids: vec![injection_record_id, post_record_id],
                },
                bound.encode(),
            )?;
            if let Err(error) = delegated.bind_runtime(state, records.len() as u64, source.clone()) {
                confirm_concurrent_start(database, &source, error)?;
            }
            return Ok(CodexHookResponse::Continue.with_notice_kind(
                CodexHookNoticeKind::Status,
                delegated_status_notice(active_stage, true),
            ));
        }
        DurableDelegatedLifecycleView::RuntimeBound(bound) => {
            if !bound_start_matches(&bound, observation) {
                return Err(
                    "SubagentStart 식별 정보가 영속 런타임 바인딩과 다릅니다".into()
                );
            }
        }
        DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(started) => {
            if started.boundary().raw_payload_hash() != Sha256Digest::of_payload(input.raw())
                || !start_boundary_matches(started.boundary(), observation)
            {
                return Err("SubagentStart 재현이 영속 런타임 시작과 다릅니다".into());
            }
        }
        DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(stopped) => {
            if !early_stop_boundary_matches(stopped.boundary(), observation) {
                return Err("SubagentStart 식별 정보가 영속 저장된 조기 Stop과 다릅니다".into());
            }
        }
        DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) => {
            if !bound_start_matches(result.bound(), observation) {
                return Err(
                    "SubagentStart 식별 정보가 영속 저장된 완료 런타임과 다릅니다".into()
                );
            }
        }
        DurableDelegatedLifecycleView::AwaitingInjection(_)
        | DurableDelegatedLifecycleView::DispatchReserved(_) => {}
    }
    Ok(CodexHookResponse::Continue)
}

// Post can bind a retained Start while that same native Start is being handled.
// Confirm the stored event; never repeat dispatch or weaken the store's immutable replay checks.
fn confirm_concurrent_start(
    database: &Path,
    candidate: &CanonicalSourceEnvelope,
    error: DelegatedLifecycleError,
) -> EntryResult<()> {
    if !matches!(&error, DelegatedLifecycleError::Evidence(CanonicalEvidenceServiceError::Store(store))
        if store.kind() == CanonicalStoreErrorKind::ConflictingReplay)
    {
        return Err(error.into());
    }
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, candidate.cycle_id())?.into_records();
    let Some(stored) = records.iter().find(|record| record.source().record_id() == candidate.record_id()) else {
        return Err(error.into());
    };
    let mut input = candidate.input().clone();
    input.captured_at = stored.source().captured_at().to_owned();
    let expected = CanonicalSourceEnvelope::new(input, candidate.payload().to_vec())?;
    if stored.source() != &expected {
        return Err(error.into());
    }
    Ok(())
}

fn matching_subagent_start_authority(
    database: &Path,
    root: &RootContext<'_>,
    observation: SubagentObservation<'_>,
    injection: &CompleteDelegatedInjection,
) -> EntryResult<RecoveryAuthority> {
    let authority = open_control(database)?.recovery_authority(root.cycle_id)?;
    validate_root_authority(root, &authority)?;
    if observation.session_id() != injection.expected_runtime_session_id() {
        return Err("SubagentStart 런타임 세션이 영속 디스패치와 다릅니다".into());
    }
    dispatch_runtime_authority(root, &authority, injection)
}

fn read_cycle_snapshot(
    database: &Path,
    cycle_id: &str,
) -> EntryResult<(Vec<StoredCanonicalSource>, CycleState)> {
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, cycle_id)?;
    let state = snapshot.state();
    Ok((snapshot.into_records(), state))
}

// Revalidate one received event only when a pre-commit conflict and a newer durable
// snapshot are both proven. This never executes a tool or retries protected commands.
fn reconcile_delegated_event<T>(
    database: &Path,
    root: &RootContext<'_>,
    mut apply: impl FnMut(&[StoredCanonicalSource], CycleState) -> EntryResult<T>,
) -> EntryResult<T> {
    let (mut records, mut state) = read_cycle_snapshot(database, root.cycle_id)?;
    loop {
        match apply(&records, state) {
            Err(error)
                if matches!(
                    error.downcast_ref::<DelegatedLifecycleError>(),
                    Some(DelegatedLifecycleError::StaleSnapshot)
                ) || matches!(
                    error.downcast_ref::<DelegatedLifecycleError>(),
                    Some(DelegatedLifecycleError::Evidence(CanonicalEvidenceServiceError::Store(store)))
                        if store.kind() == CanonicalStoreErrorKind::StaleHead
                            && store.commit_effect() == CanonicalCommitEffect::ConfirmedNoCommit
                ) =>
            {
                let (latest, latest_state) = read_cycle_snapshot(database, root.cycle_id)?;
                if latest.len() <= records.len() {
                    return Err(error);
                }
                records = latest;
                state = latest_state;
            }
            result => return result,
        }
    }
}

fn route_subagent_stop(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<CodexHookResponse> {
    let stop = input.subagent_stop().ok_or("SubagentStop 경로에는 해당 이벤트가 필요합니다")?;
    let receipt = match retained_returns::retain(input, database, root) {
        Ok(receipt) => receipt,
        Err(error) => {
            let reason = format!(
                "Ody 반환 원문 보관 실패; canonical 확정 여부를 주장할 수 없습니다: {error}"
            );
            return Ok(if stop.stop_hook_active() {
                CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error, reason)
            } else {
                CodexHookResponse::Block { reason }
            });
        }
    };
    let result = persist_subagent_stop(input, database, root, stop, &receipt.captured_at);
    Ok(match result {
        Ok(()) => {
            let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records();
            let received = records.iter().any(|r| {
                (r.source().kind() == CanonicalSourceKind::AgentReturn
                    || ody_application::services::delegated_lifecycle_service::followup::is_return(
                        r,
                    ))
                    && r.source().runtime().runtime_agent_id().value()
                        == Some(stop.observation().agent_id())
                    && r.source().runtime().runtime_turn_ref().value()
                        == Some(stop.observation().turn_id())
            });
            CodexHookResponse::FinalizeSubagentStop.with_notice(if received {
                "담당 결과 도착 — 오케스트라 검토 대기"
            } else {
                "담당 반환 보관 — 정식 연결 대기"
            })
        }
        Err(error) => {
            let failure = retained_returns::retain_failure(root, &receipt, &error.to_string());
            let extra = failure
                .err()
                .map_or_else(String::new, |e| format!("; 실패 관찰 추가 기록 실패: {e}"));
            CodexHookResponse::FinalizeSubagentStop.with_notice_kind(CodexHookNoticeKind::Error, format!(
                "담당 반환 보관 — 정식 연결 대기: {error}{extra}. 원래 실행의 완료를 확인한 뒤 후속 복구 경계에서 처리합니다."
            ))
        }
    })
}

fn persist_subagent_stop(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    stop: SubagentStopObservation<'_>,
    stop_captured_at: &str,
) -> EntryResult<()> {
    reconcile_delegated_event(database, root, |records, state| {
        persist_subagent_stop_in_snapshot(
            input,
            database,
            root,
            stop,
            stop_captured_at,
            records,
            state,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn persist_subagent_stop_in_snapshot(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    stop: SubagentStopObservation<'_>,
    stop_captured_at: &str,
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<()> {
    let observation = stop.observation();
    let authority = open_control(database)?.recovery_authority(root.cycle_id)?;
    validate_root_authority(root, &authority)?;
    let delegated = open_delegated(database)?;
    if let Some(stored) = records.iter().find(|row| {
        (row.source().kind() == CanonicalSourceKind::AgentReturn
            || ody_application::services::delegated_lifecycle_service::followup::is_return(row))
            && row.source().runtime().runtime_session_ref().value()
                == Some(observation.session_id())
            && row.source().runtime().runtime_turn_ref().value() == Some(observation.turn_id())
            && row.source().runtime().runtime_agent_id().value() == Some(observation.agent_id())
    }) {
        if stored.source().payload()
            != stop.last_assistant_message().ok_or("반환 재현에 최종 메시지가 없습니다")?.as_bytes()
        {
            return Err("반환 재현이 이미 수신된 턴의 최종 응답을 변경했습니다".into());
        }
        return Ok(());
    }
    if followup::stop(input, database, root, records, state)? {
        return Ok(());
    }
    match DelegatedLifecycleService::project_snapshot(records, state)? {
        DurableDelegatedLifecycleView::DispatchPreObserved(observed) => {
            let source = early_stop_runtime_source(
                root,
                input,
                stop,
                &observed,
                &authority,
                stop_captured_at,
            )?;
            delegated.observe_early_stop(
                state,
                records.len() as u64,
                source.source,
                source.boundary,
            )?;
        }
        DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(started) => {
            let source = early_stop_runtime_source(
                root,
                input,
                stop,
                started.observed_dispatch(),
                &authority,
                stop_captured_at,
            )?;
            delegated.observe_early_stop(
                state,
                records.len() as u64,
                source.source,
                source.boundary,
            )?;
        }
        DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(stopped) => {
            validate_early_stop_replay(root.cycle_id, records, input, stop, &stopped)?;
        }
        DurableDelegatedLifecycleView::DispatchPostObserved(pending) => {
            let sources = post_observed_stop_sources(
                root,
                input,
                stop,
                &pending,
                &authority,
                stop_captured_at,
            )?;
            delegated.bind_runtime(state, records.len() as u64, sources.binding_source)?;
            delegated.receive_return(state, records.len() as u64 + 1, sources.return_source)?;
        }
        DurableDelegatedLifecycleView::RuntimeBound(bound) => {
            let source = return_source_for_bound(
                root,
                input,
                stop,
                records,
                &bound,
                &authority,
                stop_captured_at,
            )?;
            delegated.receive_return(state, records.len() as u64, source)?;
        }
        DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) => {
            validate_stop_identity(result.bound(), observation)?;
            let exact_return = stop
                .last_assistant_message()
                .ok_or("SubagentStop 재현에 정확한 위임 최종 메시지가 없습니다")?;
            if result.exact_payload() != exact_return.as_bytes() {
                return Err("SubagentStop 재현이 영속 저장된 반환 원문과 다릅니다".into());
            }
        }
        DurableDelegatedLifecycleView::FollowupPending(pending)
            if pending.interruption_id().is_some() && pending.previous().is_none() =>
        {
            let source = return_source_for_bound(
                root,
                input,
                stop,
                records,
                pending.bound(),
                &authority,
                stop_captured_at,
            )?;
            delegated.receive_return(state, records.len() as u64, source)?;
        }
        DurableDelegatedLifecycleView::AwaitingInjection(_)
        | DurableDelegatedLifecycleView::DispatchReserved(_)
        | DurableDelegatedLifecycleView::FollowupPending(_) => {
            return Err("위임 런타임 바인딩이 영속 저장되지 않았습니다".into());
        }
    }
    Ok(())
}

fn return_source_for_bound(
    root: &RootContext<'_>,
    input: &CodexHookInput,
    stop: SubagentStopObservation<'_>,
    records: &[StoredCanonicalSource],
    bound: &RuntimeBoundDispatch,
    authority: &RecoveryAuthority,
    stop_captured_at: &str,
) -> EntryResult<CanonicalSourceEnvelope> {
    if is_post_observed_stop_binding(root.cycle_id, bound) {
        let stored_binding = records
            .iter()
            .find(|record| record.source().record_id() == bound.binding_record_id())
            .ok_or("영속 위임 Stop 바인딩 원본이 없습니다")?;
        validate_stop_identity(bound, stop.observation())?;
        return agent_return_source(
            root,
            input,
            stop,
            bound,
            authority,
            stored_binding.source().captured_at(),
        );
    }
    if is_early_stop_binding(root.cycle_id, bound) {
        let source = early_stop_return_source(root, records, bound, authority)?;
        validate_stop_identity(bound, stop.observation())?;
        if source.payload()
            != stop
                .last_assistant_message()
                .ok_or("SubagentStop에 정확한 위임 최종 메시지가 없습니다")?
                .as_bytes()
        {
            return Err("SubagentStop 재현이 영속 저장된 조기 Stop과 다릅니다".into());
        }
        return Ok(source);
    }
    agent_return_source(root, input, stop, bound, authority, stop_captured_at)
}

struct EarlyStopRuntimeSource {
    source: CanonicalSourceEnvelope,
    boundary: EarlyStopBoundary,
}

fn early_stop_runtime_source(
    root: &RootContext<'_>,
    input: &CodexHookInput,
    stop: SubagentStopObservation<'_>,
    observed: &ObservedDelegatedDispatch,
    authority: &RecoveryAuthority,
    stop_captured_at: &str,
) -> EntryResult<EarlyStopRuntimeSource> {
    validate_root_authority(root, authority)?;
    let observation = stop.observation();
    let injection = observed.reservation().injection();
    if observation.session_id() != injection.expected_runtime_session_id() {
        return Err("SubagentStop 런타임 세션이 영속 디스패치와 다릅니다".into());
    }
    let dispatch_authority = dispatch_runtime_authority(root, authority, injection)?;
    let exact_return = stop
        .last_assistant_message()
        .ok_or("SubagentStop에 정확한 위임 최종 메시지가 없습니다")?;
    if !injection.exact_return_matches_delegated_correlation(exact_return.as_bytes()) {
        return Err(
            "SubagentStop 최종 메시지에 정확한 위임 반환 상관관계 정보가 없습니다".into()
        );
    }

    let raw_hash = Sha256Digest::of_payload(input.raw());
    let record_id = subagent_stop_early_record_id(root.cycle_id, raw_hash);
    let boundary = EarlyStopBoundary::new(
        raw_hash,
        observation.session_id(),
        observation.turn_id(),
        observation.agent_id(),
        observation.agent_type(),
    )?;
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id,
            cycle_id: root.cycle_id.to_owned(),
            source_ref: format!("{}:codex-subagent-stop-early:{raw_hash}", root.cycle_id),
            stage: injection.attempt().stage(),
            role: injection.target_role(),
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: stop_captured_at.to_owned(),
            runtime: delegated_runtime(
                &dispatch_authority,
                observation.turn_id(),
                injection.logical_agent_id(),
                boundary.runtime_agent_id(),
            )?,
            related_source_record_ids: vec![
                observed.reservation().injection_record_id().to_owned(),
                observed.pre_record_id().to_owned(),
            ],
        },
        input.raw().to_vec(),
    )?;
    Ok(EarlyStopRuntimeSource { source, boundary })
}

fn validate_early_stop_replay(
    cycle_id: &str,
    records: &[StoredCanonicalSource],
    _input: &CodexHookInput,
    stop: SubagentStopObservation<'_>,
    stopped: &ObservedEarlyStop,
) -> EntryResult<()> {
    let stored = records
        .iter()
        .find(|record| record.source().record_id() == stopped.stop_record_id())
        .ok_or("영속 저장된 조기 위임 Stop 원본이 없습니다")?;
    let original = CodexHookInput::read_stored(stored.source().payload())?;
    if stored.source().cycle_id() != cycle_id
        || stored.source().kind() != CanonicalSourceKind::RuntimeBoundary
        || !matches!(stored.action(), Some(PersistedCycleAction::DelegatedEarlyStop(_)))
        || original.subagent_stop().and_then(|s| s.last_assistant_message())
            != stop.last_assistant_message()
        || !early_stop_boundary_matches(stopped.boundary(), stop.observation())
    {
        return Err("SubagentStop 재현이 영속 저장된 조기 Stop과 다릅니다".into());
    }
    Ok(())
}

fn complete_early_stop_return_after_post(
    database: &Path,
    root: &RootContext<'_>,
    triggering_post_record_id: &str,
) -> EntryResult<()> {
    let (records, state) = read_cycle_snapshot(database, root.cycle_id)?;
    let has_current_early_stop = records.iter().any(|record| {
        let Some(PersistedCycleAction::DelegatedEarlyStop(action)) = record.action() else {
            return false;
        };
        matches!(
            state.view(),
            CycleStateView::Active(attempt)
                if action.expected_stage() == attempt.stage()
                    && action.expected_attempt_sequence() == attempt.sequence()
        )
    });
    if !has_current_early_stop {
        return Ok(());
    }
    let delegated = open_delegated(database)?;
    let authority = open_control(database)?.recovery_authority(root.cycle_id)?;
    validate_root_authority(root, &authority)?;
    match DelegatedLifecycleService::project_snapshot(&records, state)? {
        DurableDelegatedLifecycleView::FollowupPending(_) => {}
        DurableDelegatedLifecycleView::DispatchPostObserved(pending) => {
            if pending.post_record_id() != triggering_post_record_id {
                return Ok(());
            }
            if early_stop_for_pending(&records, &pending)?.is_none() {
                return Ok(());
            }
            let sources = early_stop_completion_sources(root, &records, &pending, &authority)?;
            delegated.bind_runtime(state, records.len() as u64, sources.binding_source)?;
            delegated.receive_return(state, records.len() as u64 + 1, sources.return_source)?;
        }
        DurableDelegatedLifecycleView::RuntimeBound(bound)
            if bound.pending_dispatch().post_record_id() == triggering_post_record_id
                && early_stop_for_pending(&records, bound.pending_dispatch())?.is_some() =>
        {
            let source = early_stop_return_source(root, &records, &bound, &authority)?;
            delegated.receive_return(state, records.len() as u64, source)?;
        }
        DurableDelegatedLifecycleView::ResultReceivedUnjudged(_)
        | DurableDelegatedLifecycleView::AwaitingInjection(_)
        | DurableDelegatedLifecycleView::DispatchReserved(_)
        | DurableDelegatedLifecycleView::DispatchPreObserved(_)
        | DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(_)
        | DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_)
        | DurableDelegatedLifecycleView::RuntimeBound(_) => {}
    }
    Ok(())
}

fn early_stop_completion_sources(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    pending: &PendingDelegatedDispatch,
    authority: &RecoveryAuthority,
) -> EntryResult<PostObservedStopSources> {
    let Some((stopped, stored)) = early_stop_for_pending(records, pending)? else {
        return Err("영속 저장된 조기 위임 Stop 원본이 없습니다".into());
    };
    let stored_input = CodexHookInput::read_stored(stored.source().payload())?;
    let stop = stored_input
        .subagent_stop()
        .ok_or("영속 저장된 조기 위임 Stop 원본이 SubagentStop이 아닙니다")?;
    let raw_hash = stored_input.original_event_hash();
    let binding_record_id = subagent_stop_early_binding_record_id(root.cycle_id, raw_hash);
    let bound = stopped.bind_runtime(pending, &binding_record_id)?;
    validate_stop_identity(&bound, stop.observation())?;
    let dispatch_authority =
        dispatch_runtime_authority(root, authority, pending.reservation().injection())?;
    let binding_source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: binding_record_id,
            cycle_id: root.cycle_id.to_owned(),
            source_ref: format!("{}:codex-subagent-stop-early-binding:{raw_hash}", root.cycle_id),
            stage: pending.reservation().injection().attempt().stage(),
            role: pending.reservation().injection().target_role(),
            kind: CanonicalSourceKind::RuntimeIdentityBinding,
            captured_at: stored.source().captured_at().to_owned(),
            runtime: delegated_runtime(
                &dispatch_authority,
                stop.observation().turn_id(),
                pending.reservation().injection().logical_agent_id(),
                bound.runtime_agent_id(),
            )?,
            related_source_record_ids: vec![
                pending.reservation().injection_record_id().to_owned(),
                pending.post_record_id().to_owned(),
            ],
        },
        bound.encode(),
    )?;
    let return_source = agent_return_source(
        root,
        &stored_input,
        stop,
        &bound,
        authority,
        stored.source().captured_at(),
    )?;
    Ok(PostObservedStopSources { binding_source, return_source })
}

fn early_stop_return_source(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    bound: &RuntimeBoundDispatch,
    authority: &RecoveryAuthority,
) -> EntryResult<CanonicalSourceEnvelope> {
    validate_root_authority(root, authority)?;
    let Some((stopped, stored)) = early_stop_for_pending(records, bound.pending_dispatch())? else {
        return Err("영속 저장된 조기 위임 Stop 원본이 없습니다".into());
    };
    let input = CodexHookInput::read_stored(stored.source().payload())?;
    let stop =
        input.subagent_stop().ok_or("영속 저장된 조기 위임 Stop 원본이 SubagentStop이 아닙니다")?;
    let raw_hash = Sha256Digest::of_payload(input.raw());
    let expected_record_id = subagent_stop_early_record_id(root.cycle_id, raw_hash);
    let injection = bound.reservation().injection();
    let exact_return = stop
        .last_assistant_message()
        .ok_or("SubagentStop에 정확한 위임 최종 메시지가 없습니다")?;
    if stopped.stop_record_id() != expected_record_id
        || stored.source().kind() != CanonicalSourceKind::RuntimeBoundary
        || !matches!(stored.action(), Some(PersistedCycleAction::DelegatedEarlyStop(_)))
        || stored.source().payload() != input.raw()
        || !injection.exact_return_matches_delegated_correlation(exact_return.as_bytes())
    {
        return Err("SubagentStop 재현이 영속 저장된 조기 Stop과 다릅니다".into());
    }
    agent_return_source(root, &input, stop, bound, authority, stored.source().captured_at())
}

fn early_stop_for_pending<'a>(
    records: &'a [StoredCanonicalSource],
    pending: &PendingDelegatedDispatch,
) -> EntryResult<Option<(ObservedEarlyStop, &'a StoredCanonicalSource)>> {
    let Some(stored) = records.iter().find(|record| {
        matches!(record.action(), Some(PersistedCycleAction::DelegatedEarlyStop(_)))
            && record.source().related_source_record_ids()
                == [
                    pending.reservation().injection_record_id().to_owned(),
                    pending.pre_record_id().to_owned(),
                ]
    }) else {
        return Ok(None);
    };
    let Some(PersistedCycleAction::DelegatedEarlyStop(action)) = stored.action() else {
        unreachable!("early Stop lookup returned another action")
    };
    let observed = pending
        .reservation()
        .observe_pre_tool_use(pending.pre_record_id(), pending.pre_boundary().clone())?;
    let stopped =
        observed.observe_early_stop(stored.source().record_id(), action.boundary().clone())?;
    Ok(Some((stopped, stored)))
}

struct PostObservedStopSources {
    binding_source: CanonicalSourceEnvelope,
    return_source: CanonicalSourceEnvelope,
}

fn post_observed_stop_sources(
    root: &RootContext<'_>,
    input: &CodexHookInput,
    stop: SubagentStopObservation<'_>,
    pending: &PendingDelegatedDispatch,
    authority: &RecoveryAuthority,
    stop_captured_at: &str,
) -> EntryResult<PostObservedStopSources> {
    validate_root_authority(root, authority)?;
    let observation = stop.observation();
    let injection = pending.reservation().injection();
    if observation.session_id() != injection.expected_runtime_session_id() {
        return Err("SubagentStop 런타임 세션이 영속 디스패치와 다릅니다".into());
    }
    if authority.root_logical_agent_id() != injection.expected_logical_parent_id() {
        return Err("SubagentStop 부모가 영속 디스패치와 다릅니다".into());
    }
    let exact_return = stop
        .last_assistant_message()
        .ok_or("SubagentStop에 정확한 위임 최종 메시지가 없습니다")?;
    if pending.post_boundary().runtime_agent_candidate().is_none()
        && !injection.exact_return_matches_delegated_correlation(exact_return.as_bytes())
    {
        return Err(
            "SubagentStop 최종 메시지에 정확한 위임 반환 상관관계 정보가 없습니다".into()
        );
    }

    let raw_hash = Sha256Digest::of_payload(input.raw());
    let binding_record_id = subagent_stop_binding_record_id(root.cycle_id, raw_hash);
    let candidate = RuntimeIdentityCandidate {
        runtime_session_id: known("runtime_session_id", observation.session_id())?,
        child_runtime_turn_id: known("child_runtime_turn_id", observation.turn_id())?,
        runtime_agent_id: known("runtime_agent_id", observation.agent_id())?,
        runtime_agent_type: known("runtime_agent_type", observation.agent_type())?,
    };
    let bound = pending.bind_runtime(&binding_record_id, &candidate)?;
    validate_stop_identity(&bound, observation)?;
    let dispatch_authority = dispatch_runtime_authority(root, authority, injection)?;
    let binding_source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: binding_record_id,
            cycle_id: root.cycle_id.to_owned(),
            source_ref: format!("{}:codex-subagent-stop-binding:{raw_hash}", root.cycle_id),
            stage: injection.attempt().stage(),
            role: injection.target_role(),
            kind: CanonicalSourceKind::RuntimeIdentityBinding,
            captured_at: stop_captured_at.to_owned(),
            runtime: delegated_runtime(
                &dispatch_authority,
                observation.turn_id(),
                injection.logical_agent_id(),
                bound.runtime_agent_id(),
            )?,
            related_source_record_ids: vec![
                pending.reservation().injection_record_id().to_owned(),
                pending.post_record_id().to_owned(),
            ],
        },
        bound.encode(),
    )?;
    let return_source =
        agent_return_source(root, input, stop, &bound, authority, stop_captured_at)?;
    Ok(PostObservedStopSources { binding_source, return_source })
}

fn agent_return_source(
    root: &RootContext<'_>,
    input: &CodexHookInput,
    stop: SubagentStopObservation<'_>,
    bound: &RuntimeBoundDispatch,
    authority: &RecoveryAuthority,
    stop_captured_at: &str,
) -> EntryResult<CanonicalSourceEnvelope> {
    let observation = stop.observation();
    validate_stop_identity(bound, observation)?;
    let exact_return = stop
        .last_assistant_message()
        .ok_or("SubagentStop에 정확한 위임 최종 메시지가 없습니다")?;
    let raw_hash = Sha256Digest::of_payload(input.raw());
    let return_record_id = subagent_stop_return_record_id(root.cycle_id, raw_hash);
    let runtime_session_id = known("runtime_session_id", observation.session_id())?;
    let child_runtime_turn_id = known("child_runtime_turn_id", observation.turn_id())?;
    let runtime_agent_id = known("runtime_agent_id", observation.agent_id())?;
    let result = bound.receive_return(
        &return_record_id,
        &runtime_session_id,
        &child_runtime_turn_id,
        &runtime_agent_id,
        exact_return.as_bytes().to_vec(),
    )?;
    let injection = bound.reservation().injection();
    let dispatch_authority = dispatch_runtime_authority(root, authority, injection)?;
    Ok(CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: return_record_id,
            cycle_id: root.cycle_id.to_owned(),
            source_ref: format!("{}:codex-subagent-stop-return:{raw_hash}", root.cycle_id),
            stage: injection.attempt().stage(),
            role: injection.target_role(),
            kind: CanonicalSourceKind::AgentReturn,
            captured_at: stop_captured_at.to_owned(),
            runtime: delegated_runtime(
                &dispatch_authority,
                observation.turn_id(),
                injection.logical_agent_id(),
                bound.runtime_agent_id(),
            )?,
            related_source_record_ids: vec![
                bound.reservation().injection_record_id().to_owned(),
                bound.binding_record_id().to_owned(),
            ],
        },
        result.exact_payload().to_vec(),
    )?)
}

fn subagent_stop_binding_record_id(cycle_id: &str, raw_hash: Sha256Digest) -> String {
    format!("{cycle_id}-codex-subagent-stop-binding-{raw_hash}")
}

fn subagent_stop_early_record_id(cycle_id: &str, raw_hash: Sha256Digest) -> String {
    format!("{cycle_id}-codex-subagent-stop-early-{raw_hash}")
}

fn subagent_stop_early_binding_record_id(cycle_id: &str, raw_hash: Sha256Digest) -> String {
    format!("{cycle_id}-codex-subagent-stop-early-binding-{raw_hash}")
}

fn subagent_stop_return_record_id(cycle_id: &str, raw_hash: Sha256Digest) -> String {
    format!("{cycle_id}-codex-subagent-stop-return-{raw_hash}")
}

fn is_post_observed_stop_binding(cycle_id: &str, bound: &RuntimeBoundDispatch) -> bool {
    bound.binding_record_id().starts_with(&format!("{cycle_id}-codex-subagent-stop-binding-"))
}

fn is_early_stop_binding(cycle_id: &str, bound: &RuntimeBoundDispatch) -> bool {
    bound.binding_record_id().starts_with(&format!("{cycle_id}-codex-subagent-stop-early-binding-"))
}

fn validate_stop_identity(
    bound: &RuntimeBoundDispatch,
    observation: SubagentObservation<'_>,
) -> EntryResult<()> {
    if bound.runtime_session_id() != observation.session_id()
        || bound.child_runtime_turn_id() != observation.turn_id()
        || !bound.matches_runtime_agent_id(observation.agent_id())
        || bound.runtime_agent_type().is_some_and(|value| value != observation.agent_type())
    {
        return Err("위임 종료 식별 정보가 영속 런타임 바인딩과 다릅니다".into());
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UserPromptBoundary {
    FirstRequest,
    PlanDecision,
}

fn route_user_prompt(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<CodexHookResponse> {
    let prompt = input.user_prompt().ok_or("루트 사용자 경로에는 UserPromptSubmit이 필요합니다")?;
    let intent = user_prompt_intent(prompt.prompt());
    let evidence = open_evidence(database)?;
    let records = evidence.read_cycle(root.cycle_id)?;
    let raw_hash = Sha256Digest::of_payload(input.raw());
    let record_id = format!("{}-codex-user-prompt-{raw_hash}", root.cycle_id);
    if let Some(existing) = records.iter().find(|record| record.source().record_id() == record_id) {
        if existing.source().payload() != input.raw()
            || existing.source().role() != CanonicalRole::User
            || existing.source().kind() != CanonicalSourceKind::UserBoundary
            || !matches!(
                existing.source().stage(),
                CanonicalStage::UserRequest | CanonicalStage::UserApproval
            )
            || existing.source().runtime().runtime_session_ref().value()
                != Some(prompt.session_id())
            || existing.source().runtime().runtime_turn_ref().value() != Some(prompt.turn_id())
            || existing.source().runtime().logical_agent_id().value() != Some("xavi-user")
        {
            return Err("사용자 프롬프트 재현이 영속 저장된 정확한 경계와 다릅니다".into());
        }
        return next_operation_response(database, root).map(CodexHookResponse::without_notice);
    }

    let state = evidence.replay_cycle(root.cycle_id)?;
    let has_durable_admission =
        (0..records.len()).any(|position| stored_source_is_formal_turn(&records, position));
    if let Some(response) =
        mismatched_control_prompt(Some(intent), has_durable_admission && !state.is_terminal())
    {
        return Ok(response);
    }
    if matches!(state.view(), CycleStateView::Blocked(_)) {
        return Ok(CodexHookResponse::Block {
            reason: format!(
                "Ody 제어 입력 거부: 차단된 작업싸이클은 Stage 3 계획 판단을 받을 수 없습니다. 지원되는 새 정식 root 인계에는 첫 비어 있지 않은 줄이 정확한 표식 {FORMAL_CYCLE_RECOVERY_MARKER:?}로 시작하는 입력이 필요하며, 이 경계는 해당 인계로 허용되지 않았습니다."
            ),
        });
    }
    let (authority, target_stage, related, boundary) = if records.is_empty() {
        (
            RecoveryAuthority::new(root.project_root, prompt.session_id(), root.logical_id)?,
            CanonicalStage::UserRequest,
            Vec::new(),
            UserPromptBoundary::FirstRequest,
        )
    } else if records.len() == 1 && is_root_session_authority(&records[0]) {
        let authority = open_control(database)?.recovery_authority(root.cycle_id)?;
        validate_root_authority(root, &authority)?;
        (
            authority,
            CanonicalStage::UserRequest,
            vec![records[0].source().record_id().to_owned()],
            UserPromptBoundary::FirstRequest,
        )
    } else if intent == UserPromptIntent::PlanDecision
        && matches!(
            state.view(),
            CycleStateView::Waiting {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
                ..
            }
        )
    {
        let (wait, plan_id) = latest_stage3_plan_wait(&records)
            .ok_or("승인 프롬프트에 정확한 영속 대기와 복구 접미 기록이 없습니다")?;
        let authority = open_control(database)?.recovery_authority(root.cycle_id)?;
        validate_root_authority(root, &authority)?;
        if authority.runtime_session_id() != prompt.session_id() {
            return Ok(CodexHookResponse::Block {
                reason: format!(
                    "Ody 계획 판단 입력 거부: {FORMAL_CYCLE_PLAN_DECISION_MARKER:?}로 이 Stage 3 계획에 답하려면 같은 런타임 세션이어야 합니다. 새 정식 root 인계에는 첫 비어 있지 않은 줄이 정확한 표식 {FORMAL_CYCLE_RECOVERY_MARKER:?}로 시작하는 입력이 필요합니다."
                ),
            });
        }
        (
            authority,
            CanonicalStage::UserApproval,
            vec![wait.source().record_id().to_owned(), plan_id.to_owned()],
            UserPromptBoundary::PlanDecision,
        )
    } else {
        let reason = match intent {
            UserPromptIntent::PlanDecision => format!(
                "Ody 계획 결정 프롬프트 거부: {FORMAL_CYCLE_PLAN_DECISION_MARKER:?}는 Waiting(UserApproval, resume_at=UserApproval) 상태에서 동일 세션의 Stage 3 응답에만 해당합니다; 활성 상태, 차단 상태, 시간 초과, 명확화, 세션 간 전환 또는 일반적인 진행을 허가하지 않습니다."
            ),
            UserPromptIntent::Recovery => format!(
                "Ody 복구 프롬프트 거부: 정확한 복구 표식 {FORMAL_CYCLE_RECOVERY_MARKER:?}가 이 경계에서 지원되는 새 정식 루트 런타임 인계와 일치하지 않았습니다."
            ),
            _ => "Ody 제어 프롬프트 거부: 현재 작업 사이클 상태는 이 사용자 경계를 수락할 수 없습니다."
                .to_owned(),
        };
        return Ok(CodexHookResponse::Block { reason });
    };
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id,
            cycle_id: root.cycle_id.to_owned(),
            source_ref: format!("{}:codex-user-prompt:{raw_hash}", root.cycle_id),
            stage: target_stage,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: captured_at(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", prompt.session_id())?,
                ProvenanceRef::known("runtime_turn_ref", prompt.turn_id())?,
                ProvenanceRef::known("logical_agent_id", "xavi-user")?,
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: related,
        },
        input.raw().to_vec(),
    )?;
    match boundary {
        UserPromptBoundary::FirstRequest => {
            let receipt =
                open_control(database)?.append_request(root.cycle_id, &source, &authority)?;
            persist_first_admission(&FirstAdmissionCompositionInput {
                bootstrap_root: root.bootstrap_root,
                project_root: root.project_root,
                canonical_database: database,
                root_logical_agent_id: root.logical_id,
                logical_cycle_id: root.cycle_id,
                prompt: prompt.prompt(),
                source: &source,
                receipt,
            })?;
        }
        UserPromptBoundary::PlanDecision => {
            validate_root_authority(root, &authority)?;
            open_control(database)?.capture_plan_decision(root.cycle_id, &source)?;
        }
    }
    let response = next_operation_response(database, root)?;
    Ok(response.with_notice(match boundary {
            UserPromptBoundary::FirstRequest => "정식 요청 채택",
            UserPromptBoundary::PlanDecision => "Stage 3 사용자 계획 응답 기록",
        }))
}

fn latest_stage3_plan_wait(
    records: &[StoredCanonicalSource],
) -> Option<(&StoredCanonicalSource, &str)> {
    let wait = resolve_settled_control_suffix(records).ok()?.semantic_subject();
    let exact_wait = matches!(
        wait.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::PlanReadyForApproval
                && action.next()
                    == (ody_domain::canonical_cycle::NextDecision::Wait {
                        reason: WaitReason::UserApproval,
                        resume_at: CanonicalStage::UserApproval,
                    })
    );
    if !exact_wait {
        return None;
    }
    let [plan_id] = wait.source().related_source_record_ids() else {
        return None;
    };
    Some((wait, plan_id.as_str()))
}

fn is_root_session_authority(record: &StoredCanonicalSource) -> bool {
    record.source().stage() == CanonicalStage::UserRequest
        && record.source().role() == CanonicalRole::Orchestra
        && record.source().kind() == CanonicalSourceKind::RuntimeBoundary
        && matches!(
            record.action(),
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::CycleAuthority
        )
}

fn route_compact_boundary(
    input: &CodexHookInput,
    database: &Path,
    cycle_id: Option<&str>,
    root: Option<&RootContext<'_>>,
) -> EntryResult<CodexHookResponse> {
    if let (Some(cycle_id), HookRoute::Compact(phase)) = (cycle_id, input.classify()) {
        let phase_name = match phase {
            CompactPhase::Pre => "pre",
            CompactPhase::Post => "post",
        };
        let record_id = format!(
            "{cycle_id}-codex-{phase_name}-compact-{}",
            Sha256Digest::of_payload(input.raw())
        );
        if let Some(existing) = open_evidence(database)?
            .read_cycle(cycle_id)?
            .into_iter()
            .find(|record| record.source().record_id() == record_id)
        {
            if existing.source().kind() != CanonicalSourceKind::RuntimeBoundary
                || existing.source().payload() != input.raw()
            {
                return Err("압축 재현 기록이 정확한 훅 입력과 충돌합니다".into());
            }
            let notice = if phase == CompactPhase::Post {
                root.map(|root| recover_returns::run(database, root, false))
                    .transpose()?
                    .unwrap_or_default()
            } else {
                String::new()
            };
            return Ok(if notice.is_empty() {
                CodexHookResponse::Continue.without_notice()
            } else {
                CodexHookResponse::Continue.with_notice(notice)
            });
        }
    }
    let context = match cycle_id {
        Some(cycle_id) => active_cycle_context(database, cycle_id)?,
        None => None,
    };
    let control = open_control(database)?;
    route_compact(input, context.as_ref(), &captured_at(), &control)?;
    let notice = if matches!(input.classify(), HookRoute::Compact(CompactPhase::Post)) {
        root.map(|root| recover_returns::run(database, root, false))
            .transpose()?
            .unwrap_or_default()
    } else {
        String::new()
    };
    Ok(if notice.is_empty() {
        CodexHookResponse::Continue
    } else {
        CodexHookResponse::Continue.with_notice(notice)
    })
}

pub(crate) use recover_returns::PreparedRecoveryObservation;

pub(crate) fn prepare_runtime_return_observation(database:&Path,cycle:&str,bootstrap_root:&str,
    review_id:&str,input:&[u8],origin:&str,session:&str)->EntryResult<PreparedRecoveryObservation> {
    let roots=resolve_hook_project_roots(bootstrap_root)?;
    let authority=open_control_read_only(database)?.recovery_authority(cycle)?;
    let project_root=path_text(roots.project_root().as_path(),"ProjectRoot")?;
    if authority.repository_root()!=project_root{return Err("복구 루트가 canonical 권한과 다릅니다".into());}
    let observations=std::rc::Rc::new(host_observation::ObservationContext::default());
    observations.set_trigger(origin.into(),session.into())?;
    let root=RootContext{observations,cycle_id:cycle,bootstrap_root,project_root,logical_id:authority.root_logical_agent_id()};
    PreparedRecoveryObservation::prepare(database,&root,review_id,input,recover_returns::codex_sessions_root()?)
}

pub(crate) fn recover_runtime_returns(
    database: &Path,
    cycle: &str,
    bootstrap_root: &str,
    prepared:&PreparedRecoveryObservation,
) -> EntryResult<String> {
    let roots = resolve_hook_project_roots(bootstrap_root)?;
    let authority = open_control_read_only(database)?.recovery_authority(cycle)?;
    let project_root = path_text(roots.project_root().as_path(), "ProjectRoot")?;
    if authority.repository_root() != project_root {
        return Err("복구 루트가 canonical 권한과 다릅니다".into());
    }
    prepared.apply(
        database,
        &RootContext { observations: Default::default(),
            cycle_id: cycle,
            bootstrap_root,
            project_root,
            logical_id: authority.root_logical_agent_id(),
        },
    )
}

fn active_cycle_context(
    database: &Path,
    cycle_id: &str,
) -> EntryResult<Option<ActiveCycleContext>> {
    let evidence = open_evidence(database)?;
    let records = evidence.read_cycle(cycle_id)?;
    let Some(last) = records.last() else {
        return Ok(None);
    };
    let state = evidence.replay_cycle(cycle_id)?;
    let Some(attempt) = state.attempt() else {
        return Ok(None);
    };
    Ok(Some(ActiveCycleContext::new(cycle_id, attempt.stage(), last.source().record_id())?))
}

fn open_evidence(database: &Path) -> EntryResult<CanonicalEvidenceService> {
    Ok(CanonicalEvidenceService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?,
    ))
}

fn open_evidence_read_only(database: &Path) -> EntryResult<CanonicalEvidenceService> {
    Ok(CanonicalEvidenceService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(database)?,
    ))
}

fn open_control(database: &Path) -> EntryResult<ControlBoundaryService> {
    Ok(ControlBoundaryService::new(CanonicalEvidenceService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?,
    )))
}

fn open_control_read_only(database: &Path) -> EntryResult<ControlBoundaryService> {
    Ok(ControlBoundaryService::new(CanonicalEvidenceService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(database)?,
    )))
}

fn open_delegated(database: &Path) -> EntryResult<DelegatedLifecycleService> {
    Ok(DelegatedLifecycleService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(database)?,
    ))
}

fn open_delegated_read_only(database: &Path) -> EntryResult<DelegatedLifecycleService> {
    Ok(DelegatedLifecycleService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(database)?,
    ))
}

fn validate_root_authority(
    root: &RootContext<'_>,
    authority: &RecoveryAuthority,
) -> EntryResult<()> {
    if authority.repository_root() != root.project_root
        || authority.root_logical_agent_id() != root.logical_id
    {
        return Err("실행기 루트 문맥이 영속 복구 권한과 다릅니다".into());
    }
    Ok(())
}

fn dispatch_runtime_authority(
    root: &RootContext<'_>,
    current: &RecoveryAuthority,
    injection: &CompleteDelegatedInjection,
) -> EntryResult<RecoveryAuthority> {
    validate_root_authority(root, current)?;
    if current.root_logical_agent_id() != injection.expected_logical_parent_id() {
        return Err("위임 런타임 부모가 영속 디스패치와 다릅니다".into());
    }
    Ok(RecoveryAuthority::new(
        root.project_root,
        injection.expected_runtime_session_id(),
        root.logical_id,
    )?)
}

fn reserved_dispatch(
    view: &DurableDelegatedLifecycleView,
) -> EntryResult<(&CompleteDelegatedInjection, &str)> {
    Ok(match view {
        DurableDelegatedLifecycleView::FollowupPending(p) => {
            (p.bound().reservation().injection(), p.bound().reservation().injection_record_id())
        }
        DurableDelegatedLifecycleView::DispatchReserved(reservation) => {
            (reservation.injection(), reservation.injection_record_id())
        }
        DurableDelegatedLifecycleView::DispatchPreObserved(observed) => {
            (observed.reservation().injection(), observed.reservation().injection_record_id())
        }
        DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(started) => (
            started.observed_dispatch().reservation().injection(),
            started.observed_dispatch().reservation().injection_record_id(),
        ),
        DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(stopped) => (
            stopped.observed_dispatch().reservation().injection(),
            stopped.observed_dispatch().reservation().injection_record_id(),
        ),
        DurableDelegatedLifecycleView::DispatchPostObserved(pending) => {
            (pending.reservation().injection(), pending.reservation().injection_record_id())
        }
        DurableDelegatedLifecycleView::RuntimeBound(bound) => {
            (bound.reservation().injection(), bound.reservation().injection_record_id())
        }
        DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) => (
            result.bound().reservation().injection(),
            result.bound().reservation().injection_record_id(),
        ),
        DurableDelegatedLifecycleView::AwaitingInjection(_) => {
            return Err("이 도구 호출을 기다리는 영속 디스패치 예약이 없습니다".into());
        }
    })
}

fn is_exact_delegated_replay(
    records: &[StoredCanonicalSource],
    record_id: &str,
    input: &CodexHookInput,
    phase: DelegatedDispatchPhase,
) -> EntryResult<bool> {
    let Some(record) = records.iter().find(|record| record.source().record_id() == record_id)
    else {
        return Ok(false);
    };
    let Some(PersistedCycleAction::DelegatedDispatch(action)) = record.action() else {
        return Err("위임 경계 재현에 영속 저장된 타입 지정 동작이 없습니다".into());
    };
    if !input.matches_stored(record.source().payload())?
        || action.boundary().phase() != phase
        || action.boundary().raw_payload_hash() != record.source().payload_hash()
    {
        return Err("위임 경계 재현이 영속 저장된 정확한 원본/동작과 다릅니다".into());
    }
    if phase == DelegatedDispatchPhase::PostToolUse {
        if let Some(handle) = action.boundary().logical_task_handle() {
            validate_logical_task_handle(
                action.boundary().correlation().logical_task_name(),
                handle,
            )?;
        } else if action.boundary().runtime_agent_candidate().is_none() {
            return Err("영속 위임 Post에 제공자 디스패치 핸들이 없습니다".into());
        }
    }
    Ok(true)
}

fn validate_logical_task_handle(logical_task_name: &str, handle: &str) -> EntryResult<()> {
    let matches = if logical_task_name.starts_with("/root/") {
        handle == logical_task_name
    } else {
        !logical_task_name.contains('/') && handle.strip_prefix("/root/") == Some(logical_task_name)
    };
    if !matches {
        return Err("위임 Post의 논리 작업 핸들이 선택된 작업과 다릅니다".into());
    }
    Ok(())
}

fn delegated_runtime(
    authority: &RecoveryAuthority,
    turn_id: &str,
    logical_agent_id: &str,
    runtime_agent_id: &str,
) -> EntryResult<RuntimeProvenance> {
    Ok(RuntimeProvenance::new(
        known("runtime_session_ref", authority.runtime_session_id())?,
        known("runtime_turn_ref", turn_id)?,
        known("logical_agent_id", logical_agent_id)?,
        known("runtime_agent_id", runtime_agent_id)?,
        known("parent_logical_agent_id", authority.root_logical_agent_id())?,
    ))
}

fn root_boundary_provenance(
    authority: &RecoveryAuthority,
    turn_id: &str,
) -> EntryResult<RuntimeProvenance> {
    Ok(RuntimeProvenance::new(
        known("runtime_session_ref", authority.runtime_session_id())?,
        known("runtime_turn_ref", turn_id)?,
        known("logical_agent_id", authority.root_logical_agent_id())?,
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    ))
}

fn known(field: &'static str, value: &str) -> EntryResult<ProvenanceRef> {
    Ok(ProvenanceRef::known(field, value)?)
}

struct RootContext<'a> {
    observations: std::rc::Rc<host_observation::ObservationContext>,
    cycle_id: &'a str,
    bootstrap_root: &'a str,
    project_root: &'a str,
    logical_id: &'a str,
}

fn captured_at() -> String {
    let nanos =
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_nanos());
    format!("unix-nanos:{nanos}")
}
