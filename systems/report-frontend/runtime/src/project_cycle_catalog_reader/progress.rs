//! Publication-independent, read-only development progress for one History-selected cycle.

use super::*;
use serde_json::{Value, json};
use ody_domain::canonical_delegation::{Stage8CheckMatrixOutcome, Stage8CheckState};

impl ProjectCycleCatalogReader {
    /// Reads a single cycle after checking its connected-project authority.
    ///
    /// # Errors
    /// Returns an error when the selected canonical snapshot or project binding is invalid.
    pub fn read_cycle_progress(
        &self,
        project_root: &Path,
        project_id: &str,
        cycle_id: &str,
        sequence: NonZeroU64,
        published: bool,
    ) -> CycleCatalogReadResult<Vec<u8>> {
        let terminal=self.terminal_control(cycle_id)?;
        let draft=match self.require_project_root_authority(cycle_id,project_root)
            .and_then(|_|self.read_exact_draft(cycle_id)) {
            Ok(draft)=>draft,
            Err(error) if terminal.is_some()=> {
                let root=self.bootstrap_cycles_root.parent().and_then(Path::parent)
                    .ok_or_else(||integrity("종료 상태의 진행 정보 루트가 없습니다"))?;
                let expected=require_plain_directory(&root.join("project"),"종료 상태의 ProjectRoot",CycleCatalogReadErrorKind::Rejected)?;
                let supplied=require_plain_directory(project_root,"요청한 ProjectRoot",CycleCatalogReadErrorKind::Rejected)?;
                if expected!=supplied {return Err(integrity("종료 상태의 진행 정보 작업공간이 다릅니다"));}
                let (user,detail)=terminal.as_ref().unwrap();
                return serde_json::to_vec(&json!({"schema":"xavi-operational-cycle-progress-v1",
                    "project_id":project_id,"logical_cycle_id":cycle_id,"project_cycle_sequence":sequence.get(),
                    "canonical_cutoff":null,"development_status":"unavailable",
                    "report_status":if published {"published"} else {"not-published"},
                    "terminal_status":if *user {"user-terminated"} else {"ody-failure-terminated"},
                    "terminal_detail":detail,"canonical_unavailable":error.to_string(),"stages":[],"observed_timing":null}))
                    .map_err(|e|integrity(format!("종료 상태의 진행 정보 인코딩 실패: {e}")));
            }
            Err(error)=>return Err(error),
        };
        let snapshot = &draft.snapshot;
        let summary = project_cycle(sequence, &draft)?;
        let stages = (1..=8).map(|number| {
            let stage = summary.stages().iter().find(|stage| stage.stage().number() == number);
            let attempts: Vec<Value> = stage.into_iter().flat_map(StageTimeline::attempts)
                .map(|attempt| {
                    let selected = attempt.orchestra_decision();
                    let accepted = selected.is_some_and(|decision| {
                        matches!(decision.next(), NextDecision::Enter(next) if next.number() > number)
                    });
                    let returned = attempt.exchange().and_then(|exchange| exchange.agent_return().reference());
                    let changes = (number == 5).then(|| {
                        stage5_changed_files(snapshot.records(), attempt)
                    }).flatten();
                    json!({
                        "attempt_sequence": attempt.sequence().get(),
                        "return_status": if returned.is_some() { "observed" } else { "not-observed" },
                        "accepted": accepted,
                        "changed_file_count": changes.as_ref().map(Vec::len),
                        "changed_files": changes,
                        "stage8_matrix_result": attempt.stage8_check_matrix().map(|matrix| json!({
                            "outcome": match matrix.outcome() {
                                Stage8CheckMatrixOutcome::Pass => "pass",
                                Stage8CheckMatrixOutcome::RequiredSetSatisfied => "required-set-satisfied",
                                Stage8CheckMatrixOutcome::Fail => "fail",
                                Stage8CheckMatrixOutcome::Unrun => "unrun",
                            },
                            "rows": matrix.rows().iter().map(|row| json!({
                                "check_id": row.check_id(), "state": match row.state() {
                                    Stage8CheckState::Pass => "pass",
                                    Stage8CheckState::Fail => "fail",
                                    Stage8CheckState::Unrun => "unrun",
                                },
                            })).collect::<Vec<_>>(),
                        })),
                        "source_reference": selected.map(|decision| reference_json(decision.source_reference())),
                        "return_reference": returned.map(reference_json),
                        "unavailable_reason": if number == 5 && changes.is_none() {
                            Some("변경 파일의 정확한 반환 근거를 확인할 수 없습니다.")
                        } else { None },
                    })
                }).collect();
            json!({ "stage": number, "attempts": attempts })
        }).collect::<Vec<_>>();
        let head = snapshot.records().last().ok_or_else(|| integrity("진행 스냅샷이 비어 있습니다"))?;
        serde_json::to_vec(&json!({
            "schema": "xavi-operational-cycle-progress-v1",
            "project_id": project_id,
            "logical_cycle_id": cycle_id,
            "project_cycle_sequence": sequence.get(),
            "canonical_cutoff": reference_json(&report_reference(head)?),
            "development_status": development_status_code(summary.development_status()),
            "report_status": if published { "published" } else { "not-published" },
            "terminal_detail":terminal.as_ref().map(|(_,detail)|detail),
            "terminal_status": if let Some((user,_))=&terminal {if *user {"user-terminated"}else{"ody-failure-terminated"}} else {match snapshot.state().view() {
                CycleStateView::FinalClose => "final-close",
                CycleStateView::EarlyTerminated(_) => "early-terminated",
                CycleStateView::InterruptedHandoffComplete => "user-terminated",
                _ => "nonterminal",
            }},
            "stages": stages,
            "observed_timing": snapshot.observed_timing(),
        })).map_err(|error| integrity(format!("작업싸이클 진행 정보 인코딩 실패: {error}")))
    }
}

fn reference_json(reference: &ReportEvidenceReference) -> Value {
    json!({
        "record_order": reference.record_order().get(),
        "record_id": reference.record_id(),
        "source_ref": reference.source_ref(),
        "payload_sha256": reference.payload_hash().to_string(),
    })
}

fn development_status_code(status: Option<CycleDevelopmentStatus>) -> &'static str {
    match status {
        Some(CycleDevelopmentStatus::Complete) => "complete",
        Some(CycleDevelopmentStatus::Failed) => "failed",
        Some(CycleDevelopmentStatus::Interrupted) => "interrupted",
        Some(CycleDevelopmentStatus::Blocked) => "blocked",
        Some(CycleDevelopmentStatus::Incomplete) => "incomplete",
        Some(CycleDevelopmentStatus::Unavailable) | None => "unavailable",
    }
}

fn stage5_changed_files(records: &[StoredCanonicalSource], attempt: &AttemptTimeline) -> Option<Vec<String>> {
    let returned = attempt.exchange()?.agent_return().reference()?;
    let record = records.iter().find(|record| {
        ody_application::services::delegated_lifecycle_service::followup::is_return(record)
            && report_reference(record).ok().as_ref() == Some(returned)
    })?;
    let [injection_id, _binding_id] = record.source().related_source_record_ids() else { return None };
    let injection = records.iter().find(|record| record.source().record_id() == injection_id)?;
    let injection = CompleteDelegatedInjection::decode(injection.source().payload()).ok()?;
    if injection.attempt().stage() != CanonicalStage::Implementation
        || injection.attempt().sequence() != attempt.sequence()
        || !injection.declares_stage_code_change_set_contract()
    { return None; }
    let changes = ody_application::services::code_change_evidence::decode_return(
        &injection, &records.iter().collect::<Vec<_>>(), record.source().payload(), returned.clone()).ok()?;
    if changes.outcome() == ody_domain::project_report::StageCodeChangeOutcomeV1::Unavailable {
        return None;
    }
    Some(changes.files().iter().map(|file| file.path().as_str().to_owned()).collect())
}
