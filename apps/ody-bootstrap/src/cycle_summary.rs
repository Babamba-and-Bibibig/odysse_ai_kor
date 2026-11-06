//! Read-only, user-facing summary of one canonical work cycle.

use std::error::Error;
use std::path::Path;

use ody_application::services::close_lifecycle_service::CloseLifecycleService;
use ody_domain::canonical_close::{FinalReportOutcome, NonSuccessTerminalOutcomeV1};
use ody_domain::canonical_cycle::{CycleStateView, JudgmentKind};
use ody_domain::canonical_evidence::{CanonicalRole, CanonicalSourceKind, PersistedCycleAction};
use ody_evidence_db::CanonicalEvidenceStoreFactory;
use ody_project_system::codex_hook::CodexHookInput;

use ody_domain::cycle_prompt::{Action, CURRENT, STORED_PROFILES};
use crate::json_string;

type SummaryResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

const MAX_TASK_CHARACTERS: usize = 160;

/// Facts read back from the canonical database for one user-facing cycle summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CycleSummary {
    cycle_id: String,
    row_count: usize,
    state: String,
    initial_task: String,
    terminal_outcome: Option<&'static str>,
    final_user_summary: Option<String>,
}

impl CycleSummary {
    pub(crate) fn final_user_summary(&self) -> Option<&str> {
        self.final_user_summary.as_deref()
    }

    pub(crate) fn to_json(&self) -> String {
        format!(
            "{{\"cycle_id\":{},\"row_count\":{},\"state\":{},\"initial_task\":{},\"terminal_outcome\":{},\"final_user_summary\":{}}}",
            json_string(&self.cycle_id),
            self.row_count,
            json_string(&self.state),
            json_string(&self.initial_task),
            json_optional(self.terminal_outcome),
            json_optional(self.final_user_summary.as_deref()),
        )
    }
}

pub(crate) fn read(database: &Path, cycle_id: &str) -> SummaryResult<CycleSummary> {
    let snapshot = CanonicalEvidenceStoreFactory::new().load_snapshot(database, cycle_id)?;
    let records = snapshot.records();
    let state = snapshot.state();
    let first_request = records
        .iter()
        .find(|record| {
            let source = record.source();
            source.role() == CanonicalRole::User
                && source.kind() == CanonicalSourceKind::UserBoundary
                && source.stage() == ody_domain::canonical_cycle::CanonicalStage::UserRequest
        })
        .ok_or("싸이클 요약에는 정식 최초 사용자 요청이 필요합니다")?;
    let initial_task = concise_initial_task(first_request.source().payload())?;
    let (terminal_outcome, final_user_summary) = match state.view() {
        CycleStateView::FinalClose => {
            let final_source = records
                .last()
                .ok_or("종료된 싸이클 요약에는 정식 FinalClose 원문이 필요합니다")?
                .source();
            if final_source.kind() != CanonicalSourceKind::FinalClose {
                return Err("종료된 싸이클 요약의 최신 기록이 FinalClose가 아닙니다".into());
            }
            let close = CloseLifecycleService::new(
                CanonicalEvidenceStoreFactory::new().open_read_only(database)?,
            );
            let user_terminated = matches!(
                records.last().and_then(|record| record.action()),
                Some(PersistedCycleAction::Judgment(action))
                    if action.kind() == JudgmentKind::UserTerminated
            );
            let failure_terminated = matches!(records.last().and_then(|record| record.action()),
                Some(PersistedCycleAction::Judgment(action)) if matches!(action.kind(), JudgmentKind::FailureTerminated | JudgmentKind::OperationalFailureTerminated));
            if failure_terminated {
                let verified = close.validate_exact_any_failure_termination_final_close(cycle_id)?;
                (Some("failed"), Some(verified.user_summary_input().to_owned()))
            } else if user_terminated {
                let verified = close.validate_exact_user_termination_final_close(cycle_id)?;
                (Some("user_terminated"), Some(verified.user_summary_input().to_owned()))
            } else {
                match final_source.stage() {
                    ody_domain::canonical_cycle::CanonicalStage::FinalReport => {
                        let verified = close.validate_exact_final_close(cycle_id)?;
                        (
                            Some(final_outcome_name(verified.outcome())),
                            Some(verified.user_summary_input().to_owned()),
                        )
                    }
                    ody_domain::canonical_cycle::CanonicalStage::ReportClose => {
                        let verified = close.validate_exact_non_success_final_close(cycle_id)?;
                        let outcome = match verified.outcome() {
                            NonSuccessTerminalOutcomeV1::UserAbandoned => "user_abandoned",
                        };
                        (Some(outcome), Some(verified.user_summary_input().to_owned()))
                    }
                    _ => {
                        return Err(
                            "종료된 싸이클 요약이 지원하지 않는 FinalClose 단계를 사용합니다".into()
                        );
                    }
                }
            }
        }
        _ => (None, None),
    };
    Ok(CycleSummary {
        cycle_id: cycle_id.to_owned(),
        row_count: records.len(),
        state: format!("{:?}", state.view()),
        initial_task,
        terminal_outcome,
        final_user_summary,
    })
}

pub(crate) fn print(database: &str, cycle_id: &str) -> SummaryResult<()> {
    println!("{}", read(Path::new(database), cycle_id)?.to_json());
    Ok(())
}

fn concise_initial_task(payload: &[u8]) -> SummaryResult<String> {
    let prompt = CodexHookInput::parse(payload)
        .ok()
        .and_then(|input| input.user_prompt().map(|prompt| prompt.prompt().to_owned()))
        .or_else(|| std::str::from_utf8(payload).ok().map(str::to_owned))
        .ok_or("싸이클 최초 사용자 요청을 UTF-8로 읽을 수 없습니다")?;
    // Keep stored prose intact when more than one published start spelling occurs.
    let mut identified = None;
    let mut ambiguous = false;
    for profile in [CURRENT].into_iter().chain(STORED_PROFILES) {
        let marker = profile.marker(Action::Start);
        if prompt.contains(marker) {
            if identified.is_some_and(|previous| previous != marker) {
                ambiguous = true;
            }
            identified = Some(marker);
        }
    }
    let task = match identified.filter(|_| !ambiguous) {
        Some(marker) => prompt.replacen(marker, "", 1),
        None => prompt,
    };
    let normalized = task.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return Ok("최초 시작 입력에 작업 설명 없음".into());
    }
    let mut characters = normalized.chars();
    let mut concise = characters.by_ref().take(MAX_TASK_CHARACTERS).collect::<String>();
    if characters.next().is_some() {
        concise.push('…');
    }
    Ok(concise)
}


const fn final_outcome_name(outcome: FinalReportOutcome) -> &'static str {
    match outcome {
        FinalReportOutcome::Complete => "complete",
        FinalReportOutcome::Failed => "failed",
        FinalReportOutcome::Blocked => "blocked",
        FinalReportOutcome::Incomplete => "incomplete",
    }
}

fn json_optional(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_owned(), json_string)
}
