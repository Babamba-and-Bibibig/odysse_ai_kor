//! Evidence-gated reporting at root events. Time alone never creates another report.

use super::*;
use fs2::FileExt;
use std::rc::Rc;
use ody_application::services::raw_evidence_read_service::RawEvidenceReadService;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
use std::fs::{File, OpenOptions};

const INTERVAL_NS: u128 = 300_000_000_000;
const STAGE_REPORT_KIND: &str = "StageReportContextDelivered";
mod events;


struct ProgressReportLock(File);

impl Drop for ProgressReportLock {
    fn drop(&mut self) {
        // Closing only this descriptor can leave a fork/dup retaining the lock.
        let _ = FileExt::unlock(&self.0);
    }
}

pub(in crate::codex_hook_entrypoint) struct ProgressReport {
    // Held through output and receipt storage; concurrent hooks never both emit a slot.
    _guard: Rc<ProgressReportLock>,
    accompanying: Vec<RawEvidenceInput>,
    stage_notice: Option<String>,
    path: PathBuf,
    receipt: RawEvidenceInput,
    context: String,
}

impl ProgressReport {
    pub(in crate::codex_hook_entrypoint) fn decorate(
        &self,
        encoded: &[u8],
    ) -> EntryResult<Vec<u8>> {
        let mut value: Value = serde_json::from_slice(encoded)?;
        if let Some(notice) = &self.stage_notice {
            let previous = value["systemMessage"].as_str().unwrap_or_default();
            value["systemMessage"] = json!(if previous.is_empty() { format!("[Ody] {notice}") }
                else { format!("{previous}\n{notice}") });
        }
        if value.get("hookSpecificOutput").is_none() {
            value["hookSpecificOutput"] = json!({});
        }
        let hook = &mut value["hookSpecificOutput"];
        let metadata: Value = serde_json::from_str(&self.receipt.metadata_json)?;
        hook["hookEventName"] = metadata["event"].clone();
        let previous = hook["additionalContext"].as_str().unwrap_or_default();
        hook["additionalContext"] = json!(if previous.is_empty() {
            self.context.clone()
        } else {
            format!("{previous}\n\n{}", self.context)
        });
        Ok(serde_json::to_vec(&value)?)
    }


    /// This proves stdout delivery of reporting context, never a model/user report.
    pub(in crate::codex_hook_entrypoint) fn acknowledge(&self) -> EntryResult<()> {
        let result = SqliteRawEvidenceWriter::open(&self.path).and_then(|w| {
            RawEvidenceWriteService::new(w).record_together(&self.receipt, &self.accompanying)
        });
        pending::on_storage_error(&self.path, result, || {
            Ok(pending::Pending::Delivery {
                receipt: self.receipt.clone(),
                accompanying: self.accompanying.clone(),
            })
        })
        .map(|_| ())
    }
}

impl ActivityTrace {
    /// Stage changes take priority at the existing root event; no extra model turn is started.
    pub(in crate::codex_hook_entrypoint) fn prepare_report_in_phase(
        &self,
        input: &CodexHookInput,
        response: &CodexHookResponse,
        replayed: Option<bool>,
        now: u128,
        reads: &mut HookReadPhase,
    ) -> EntryResult<Option<ProgressReport>> {
        let mut report = self.prepare_blockage_report(input, response, replayed, now, reads)?;
        if report.is_none() && input.tool_activity().is_some_and(|tool| tool.failure_notice().is_some()) {
            report = self.prepare_event_report(input, response, replayed, now, reads)?;
        }
        if input.tool_activity().is_some_and(|tool| tool.is_idle_wait()) {
            return Ok(report);
        }
        let stage = self.prepare_stage_report(input, response, replayed, now, reads, report.as_ref());
        merge_report(&mut report, stage)?;
        // Attach recent evidence only to an actual event. A clock boundary cannot open a report.
        if report.is_some() {
            let evidence = self.prepare_progress_report_in_phase(input, response, replayed, now, reads, report.as_ref());
            merge_report(&mut report, evidence)?;
        }
        Ok(report)
    }

    /// A first actual denial is independent of the periodic reporting slot. Successful
    /// calls do not acquire a lock or read additional evidence for this explanation.
    fn prepare_blockage_report(
        &self, input: &CodexHookInput, response: &CodexHookResponse,
        replayed: Option<bool>, now: u128, reads: &mut HookReadPhase,
    ) -> EntryResult<Option<ProgressReport>> {
        let reason = match response.control_response() {
            CodexHookResponse::Block { reason } | CodexHookResponse::DenyPreTool { reason } => reason,
            CodexHookResponse::DenyPermission { message } => message,
            _ => return Ok(None),
        };
        if self.operationally_ended || self.scope_only || self.role != CanonicalRole::Orchestra
            || input.observed_runtime_agent_id().is_some() || replayed == Some(true)
            || !matches!(input.event_name(), "PreToolUse" | "PostToolUse" | "UserPromptSubmit" | "PermissionRequest") {
            return Ok(None);
        }
        let Some(guard) = report_lock(&self.path)? else { return Ok(None) };
        let snapshot = reads.snapshot(&self.database, &self.cycle)?;
        if snapshot.state().is_terminal()
            || root_formal_turn_status_in_records(input, snapshot.records()) != RootFormalTurnStatus::Current {
            return Ok(None);
        }
        let head = snapshot.records().last().ok_or("막힘 보고에 현재 헤드가 없습니다")?;
        let reason_hash = Sha256Digest::of_payload(reason.as_bytes()).to_string();
        let input_hash = Sha256Digest::of_payload(input.raw()).to_string();
        let head_hash = head.source().envelope_hash().to_string();
        let progress_basis = meaningful_head(snapshot.records());
        let event_id = format!("ody-blockage-report-v1-{}-{input_hash}-{head_hash}", Sha256Digest::of_payload(self.cycle.as_bytes()));
        let kind = "BlockageReportContextDelivered";
        if self.path.try_exists()? {
            let reader = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&self.path)?);
            if reader.show_cycle_event(&self.cycle, &event_id)?.is_some() { return Ok(None); }
            if let Some(previous) = reader.latest_cycle_kind(&self.cycle, kind, None)? {
                let metadata: Value = serde_json::from_str(&previous.metadata_json_raw)?;
                if metadata["progress_basis"] == progress_basis && metadata["reason_hash"] == reason_hash
                    && metadata["session"] == json!(input.runtime_session_id())
                    && metadata["turn"] == json!(input.runtime_turn_id()) {
                    // A later result of this same operation can end the reported
                    // blockage. An unrelated tool result must not reset it.
                    let recovered = reader.latest_cycle_kind_matching(&self.cycle,
                        events::REPORT_KIND, "operation_scope", &events::operation_scope(input)?)?;
                    let recovered = match recovered {
                        Some(row) if row.row_id > previous.row_id => {
                            let metadata: Value = serde_json::from_str(&row.metadata_json_raw)?;
                            // An approval request, running command or another error is
                            // not evidence that the previous denial was resolved.
                            metadata["report_event"] == "result"
                        }
                        _ => false,
                    };
                    if !recovered { return Ok(None); }
                }
            }
        }
        let stage = super::super::stage_notice::state_label(snapshot.state());
        let context = format!("첫 막힘 보고: 현재 {stage}. 원래 거절 사유와 마지막 실제 결과를 바탕으로 현재 작업·막힘·입력이 필요한 주체와 전달 경로·다음 행동을 지금 사용자에게 짧게 설명하세요. 원인 확정이나 주기 보고를 기다리지 마세요. 이 안내는 사용자에게 실제 보고했다는 증거가 아닙니다. 제공된 교정값으로 바로 교정하거나 원래 결과를 기다리고, 정상 FAIL/UNRUN은 보고로 연결하세요. Ody 장애로 진행할 수 없다면 현재 root가 제공된 failure-review 조회 인수를 사용하세요. 유효한 종료 판단을 제출하면 즉시 실행을 중단하고 결과를 알리세요. 같은 사실을 확인하는 조회·검사·위임은 반복하지 마세요.");
        Ok(Some(ProgressReport { accompanying: Vec::new(), stage_notice: None, _guard: guard, path: self.path.clone(),
            receipt: RawEvidenceInput { event_id, cycle_id:self.cycle.clone(),
                user_turn_id:input.runtime_turn_id().map(str::to_owned), kind:kind.into(),
                role_name:"Orchestra".into(), summary:"최초 막힘 보고 문맥 출력 · 실제 발언은 별도".into(),
                body:context.clone(), metadata_json:json!({"producer":"codex_hook",
                    "session":input.runtime_session_id(),"turn":input.runtime_turn_id(),
                    "event":input.event_name(),"input_hash":input_hash,"head_hash":head_hash,
                    "reason_hash":reason_hash,"progress_basis":progress_basis,"operation_scope":events::operation_scope(input)?})
                    .to_string(), received_at:format!("unix-nanos:{now}") }, context }))
    }

    fn can_report(
        &self,
        input: &CodexHookInput,
        response: &CodexHookResponse,
        replayed: Option<bool>,
    ) -> bool {
        !self.operationally_ended && self.role == CanonicalRole::Orchestra
            && !input.tool_activity().is_some_and(|tool| tool.is_idle_wait())
            && input.observed_runtime_agent_id().is_none()
            && replayed != Some(true)
            && matches!(input.event_name(), "PreToolUse" | "PostToolUse" | "UserPromptSubmit" | "PermissionRequest")
            && !matches!(response.control_response(),
                CodexHookResponse::Block { .. }
                    | CodexHookResponse::DenyPreTool { .. }
                    | CodexHookResponse::DenyPermission { .. })
    }

    fn prepare_stage_report(
        &self,
        input: &CodexHookInput,
        response: &CodexHookResponse,
        replayed: Option<bool>,
        now: u128,
        reads: &mut HookReadPhase,
        pending: Option<&ProgressReport>,
    ) -> EntryResult<Option<ProgressReport>> {
        if !self.can_report(input, response, replayed) || self.scope_only {
            return Ok(None);
        }
        let Some(guard) = shared_report_lock(&self.path, pending)? else { return Ok(None) };
        let snapshot = reads.snapshot(&self.database, &self.cycle)?;
        if snapshot.state().is_terminal() { return Ok(None); }
        let Some(stage) = snapshot.state().current_stage() else {
            return Ok(None);
        };
        if root_formal_turn_status_in_records(input, snapshot.records()) != RootFormalTurnStatus::Current {
            return Ok(None);
        }
        let bootstrap = self.path.parent().and_then(Path::parent)
            .ok_or("단계 보고 추적 기록에 BootstrapRoot가 없습니다")?;
        let head = snapshot.records().last().ok_or("단계 보고에는 정식 head가 필요합니다")?;
        let head_hash = head.source().envelope_hash().to_string();
        let event_id = format!("ody-stage-report-v1-{}-{head_hash}", Sha256Digest::of_payload(self.cycle.as_bytes()));
        let mut stages = Vec::new();
        let mut delivered_order = 0;
        if self.path.try_exists()? {
            let reader = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&self.path)?);
            if let Some(previous) = reader.latest_cycle_kind(&self.cycle, STAGE_REPORT_KIND, None)? {
                let metadata: Value = serde_json::from_str(&previous.metadata_json_raw)?;
                if let Some(previous) = CanonicalStage::ALL.into_iter()
                    .find(|s| Some(u64::from(s.number())) == metadata["stage"].as_u64()) {
                    stages.push(previous);
                    // Several commits can precede the next eligible root hook. Recover
                    // actual intervening transitions instead of inventing a direct jump.
                    let records = snapshot.records();
                    let previous_id = metadata["head"].as_str();
                    let matches_id = |row: &&StoredCanonicalSource| Some(row.source().record_id()) == previous_id;
                    let previous_row = metadata["head_order"].as_u64()
                        .and_then(|n| usize::try_from(n.checked_sub(1)?).ok())
                        .and_then(|i| records.get(i)).filter(matches_id)
                        .or_else(|| records.iter().rev().find(matches_id));
                    if let Some(row) = previous_row {
                        delivered_order = row.order().get();
                        stages.extend(snapshot.stage_changes_after(delivered_order));
                    }
                    if stages.len() == 1 && stages[0] == stage
                        && snapshot.report_decisions_after(delivered_order).len() == 0 {
                        return Ok(None);
                    }
                }
            }
            if reader.show_cycle_event(&self.cycle, &event_id)?.is_some() { return Ok(None); }
        }
        let project = bootstrap.join("project");
        let display = super::super::stage_notice::for_cycle(&RootContext { observations: Default::default(),
            bootstrap_root: path_text(bootstrap, "BootstrapRoot")?,
            project_root: path_text(&project, "ProjectRoot")?,
            cycle_id: &self.cycle, logical_id: &self.root_logical_id,
        }, snapshot.records(), snapshot.state())?;
        if display.closeout.as_ref().is_some_and(|owner| owner.kind != "normal" || !owner.owns(input)) {
            return Ok(None);
        }
        if crate::project_report_entrypoint::terminal_control(bootstrap, &self.cycle)?.is_some() {
            return Ok(None);
        }
        if stages.is_empty() {
            // A root hook can first arrive after multiple stages have already committed.
            if let Some(first) = snapshot.records().first() {
                stages.push(first.source().stage());
                stages.extend(snapshot.stage_changes_after(first.order().get()));
            }
        }
        let label = super::super::stage_notice::state_label(snapshot.state());
        if stages.last() == Some(&stage) { stages.pop(); }
        let mut labels: Vec<_> = stages.iter().map(|s|
            format!("Stage {} ({})", s.number(), stage_work_name(*s))).collect();
        labels.push(label.clone());
        let transition = labels.join(" → ");
        let mut decisions = snapshot.report_decisions_after(delivered_order);
        let count = decisions.len();
        let recent = decisions.next_back();
        let decision = recent.and_then(|row| {
            use ody_domain::canonical_evidence::{PersistedCycleAction, PersistedControlKind};
            let reason = match row.action()? {
                PersistedCycleAction::Judgment(action) => action.rationale(),
                PersistedCycleAction::WaitResume(action) => match action.reason() {
                    ody_domain::canonical_cycle::WaitReason::UserClarification => "사용자 답변으로 작업 재개",
                    _ => "사용자 결정을 확인해 대기를 해제했습니다.",
                },
                PersistedCycleAction::Control(action) => match action.kind() {
                    PersistedControlKind::VerificationInputReview => "새 검증 입력의 범위와 처리 방법을 검토했습니다.",
                    PersistedControlKind::PermissionDecision => "권한 변경 요청에 대한 결정을 기록했습니다.",
                    PersistedControlKind::DelegatedRestriction => "사용자 철회에 따라 담당의 실행 범위를 제한했습니다.",
                    PersistedControlKind::OperationalFailureReview => "작업을 계속할 수 있는지 장애 근거를 검토했습니다.",
                    _ => return None,
                },
                _ => return None,
            };
            let reason: String = reason.chars().filter_map(|c| {
                if c.is_whitespace() { Some(' ') } else if c.is_control() { None } else { Some(c) }
            }).take(200).collect();
            Some(format!("판단 {count}건 · 최근 근거: {reason}"))
        });
        let heading = if labels.len() > 1 { "단계 종료 → 시작" }
            else if decision.is_some() { "단계 중 판단" } else { "단계 시작" };
        let fact = decision.unwrap_or_else(|| "정식 작업 기록에서 단계 진입을 확인했습니다.".into());
        let action = stage_action(snapshot.state(), recent);
        let notice = format!("{heading} · {transition}\n{fact}\n다음 행동: {action}");
        let context = format!("단계 전환 보고: {notice}");
        Ok(Some(ProgressReport {
            stage_notice: Some(notice),
            accompanying: Vec::new(),
            _guard: guard,
            path: self.path.clone(),
            receipt: RawEvidenceInput {
                event_id, cycle_id: self.cycle.clone(),
                user_turn_id: input.runtime_turn_id().map(str::to_owned),
                kind: STAGE_REPORT_KIND.into(), role_name: "Orchestra".into(),
                summary: format!("{label} 보고 문맥 출력 · 실제 사용자 보고 여부는 별도"),
                body: context.clone(),
                metadata_json: json!({"producer":"codex_hook", "stage":stage.number(),
                    "slot":self.report_started_at.and_then(|start| now.checked_sub(start))
                        .map(|elapsed| (elapsed / INTERVAL_NS).to_string()),
                    "attempt_sequence":snapshot.state().attempt().map(|attempt| attempt.sequence()),
                    "session":input.runtime_session_id(), "turn":input.runtime_turn_id(),
                    "event":input.event_name(), "input_hash":Sha256Digest::of_payload(input.raw()).to_string(),
                    "head":head.source().record_id(), "head_order":head.order().get(), "head_hash":head_hash}).to_string(),
                received_at: format!("unix-nanos:{now}"),
            },
            context,
        }))
    }


    pub(in crate::codex_hook_entrypoint) fn prepare_progress_report_in_phase(
        &self,
        input: &CodexHookInput,
        response: &CodexHookResponse,
        replayed: Option<bool>,
        now: u128,
        reads: &mut HookReadPhase,
        pending: Option<&ProgressReport>,
    ) -> EntryResult<Option<ProgressReport>> {
        if !self.can_report(input, response, replayed)
            && !pending.is_some_and(|report| report.receipt.kind == "BlockageReportContextDelivered") {
            return Ok(None);
        }
        let Some(elapsed) = self.report_started_at.and_then(|start| now.checked_sub(start)) else {
            return Ok(None);
        };
        let slot = elapsed / INTERVAL_NS;
        if slot == 0 {
            return Ok(None);
        }
        let Some(guard) = shared_report_lock(&self.path, pending)? else { return Ok(None) };
        let cycle_hash = Sha256Digest::of_payload(self.cycle.as_bytes());
        let event_id = format!("ody-progress-v2-{cycle_hash}-{slot}");
        let reader = self.path.try_exists()?.then(|| {
            SqliteRawEvidenceReader::open_read_only(&self.path).map(RawEvidenceReadService::new)
        }).transpose()?;
        let mut previous = None;
        let mut candidates = Vec::new();
        if let Some(reader) = &reader {
            // v1 receipts remain immutable and still suppress their delivered slot.
            for id in [&event_id, &format!("ody-progress-v1-{cycle_hash}-{slot}")] {
                if reader.show_cycle_event(&self.cycle, id)?.is_some() { return Ok(None); }
            }
            previous = reader.latest_cycle_kind(&self.cycle, "ProgressReportContextDelivered", None)?;
            if !self.scope_only && let Some(event) = reader.latest_cycle_kind(&self.cycle, events::REPORT_KIND, None)?
                && previous.as_ref().is_none_or(|old| old.row_id < event.row_id) {
                previous = Some(event);
            }
            for kind in ["PostToolUse", "PermissionRequest"] {
                if let Some(candidate) = reader.latest_cycle_kind(&self.cycle, kind,
                    Some(("progress_evidence", "progress_scope", "progress_delivery")))? {
                    candidates.push(candidate);
                }
            }
        }
        // Routing may have advanced/closed the cycle since ActivityTrace was resolved.
        // A closeout owner can differ from the canonical execution turn. Validate its
        // reporting scope independently, without promoting scope-only observations.
        let snapshot = reads.snapshot(&self.database, &self.cycle)?;
        if snapshot.state().is_terminal() { return Ok(None); }
        let bootstrap = self.path.parent().and_then(Path::parent)
            .ok_or("진행 상황 추적 기록에 BootstrapRoot가 없습니다")?;
        if crate::project_report_entrypoint::terminal_control(bootstrap, &self.cycle)?.is_some() {
            return Ok(None);
        }
        let project = bootstrap.join("project");
        let display = super::super::stage_notice::for_cycle(&RootContext { observations: Default::default(),
            bootstrap_root: path_text(bootstrap, "BootstrapRoot")?,
            project_root: path_text(&project, "ProjectRoot")?,
            cycle_id: &self.cycle, logical_id: &self.root_logical_id,
        }, snapshot.records(), snapshot.state())?;
        let closeout = display.closeout.as_ref();
        if let Some(closeout) = closeout {
            if !closeout.owns(input) { return Ok(None); }
        } else if self.scope_only || root_formal_turn_status_in_records(input, snapshot.records())
            != RootFormalTurnStatus::Current {
            return Ok(None);
        }
        let mut evidence = None;
        for candidate in candidates {
            let metadata: Value = serde_json::from_str(&candidate.metadata_json_raw)?;
            let actual = CodexHookInput::parse(candidate.body.as_bytes())?;
            if actual.tool_activity().is_some_and(|tool| tool.is_idle_wait()) {
                continue; // Old stored classifications remain immutable, but are not new work.
            }
            if metadata["producer"] != "codex_hook"
                || actual.progress_evidence_identity().is_none() {
                return Err("진행 근거가 원래 관측과 일치하지 않습니다".into());
            }
            if metadata["actor_status"] == "scope_only"
                && !closeout.is_some_and(|owner| owner.observation_id(&actual)
                    .is_some_and(|id| metadata["project_closeout_id"] == id)) {
                // Keep old observations immutable; another owner cannot consume
                // them as new evidence of its own document work.
                continue;
            }
            if evidence.as_ref().is_none_or(|old: &ody_domain::raw_evidence::RawEvidenceRecord| old.row_id < candidate.row_id) {
                evidence = Some(candidate);
            }
        }
        if self.scope_only && evidence.is_none() { return Ok(None); }
        let head =
            snapshot.records().last().ok_or("진행 보고에는 정식 head가 필요합니다")?;
        let head_hash = head.source().envelope_hash().to_string();
        let progress_basis = meaningful_head(snapshot.records());
        let evidence_cursor = evidence.as_ref().map_or(0, |row| row.row_id);
        let mut changed = true;
        if let Some(previous) = &previous {
            let metadata: Value = serde_json::from_str(&previous.metadata_json_raw)?;
            let consumed = metadata["evidence_row_id"].as_i64().unwrap_or(previous.row_id);
            changed = (metadata["progress_basis"] != progress_basis &&
                (metadata.get("progress_basis").is_some() || metadata["head_hash"] != head_hash))
                || evidence_cursor > consumed;
        }
        if self.scope_only && !changed {
            return Ok(None);
        }
        let stage = &display.label;
        let evidence_label = if !changed { "마지막 보고 이후 새로 확인한 결과 없음".to_owned() }
            else { evidence.as_ref().map_or("정식 작업 상태".to_owned(), |row| row.summary.clone()) };
        let context = format!(
            "상황 보고 근거 · {stage}. {evidence_label}. 이번 사건과 함께 확인된 결과와 다음 행동을 3~4줄로 보고하세요.",
        );
        Ok(Some(ProgressReport {
            accompanying: Vec::new(), stage_notice: None, _guard: guard,
            path: self.path.clone(),
            receipt: RawEvidenceInput {
                event_id, cycle_id: self.cycle.clone(),
                user_turn_id: input.runtime_turn_id().map(str::to_owned),
                kind: "ProgressReportContextDelivered".into(),
                role_name: "Orchestra".into(),
                summary: "사건의 추가 근거 문맥 출력 · 실제 사용자 보고 여부는 별도".into(),
                body: context.clone(),
                metadata_json: json!({"producer":"codex_hook", "slot":slot.to_string(), "evidence_changed": changed,
                    "session":input.runtime_session_id(), "turn":input.runtime_turn_id(),
                    "event":input.event_name(), "input_hash":Sha256Digest::of_payload(input.raw()).to_string(),
                    "head":head.source().record_id(), "head_hash":head_hash,"progress_basis":progress_basis,
                    "project_closeout_id":closeout.and_then(|owner| owner.observation_id(input)),
                    "evidence_row_id":evidence_cursor,
                    "evidence_event_id":evidence.as_ref().map(|row| row.event_id.as_str()),
                    "started_at":self.report_started_at.map(|value| value.to_string())}).to_string(),
                received_at: format!("unix-nanos:{now}"),
            },
            context,
        }))
    }
}

// Input/plan/return/judgment and real state changes remain reportable. Pure runtime
// receipts cannot manufacture progress merely by extending the canonical prefix.
fn meaningful_head(records: &[StoredCanonicalSource]) -> Value {
    json!(records.iter().rev().find(|row| row.source().kind() != CanonicalSourceKind::RuntimeBoundary
        || row.before_state() != row.after_state()).map(|row| row.source().envelope_hash().to_string()))
}

fn stage_action(state: CycleState, recent: Option<&StoredCanonicalSource>) -> &'static str {
    use ody_domain::canonical_evidence::PersistedCycleAction;
    // The same displayed stage can cover both sides of a user boundary.
    // A free-form rationale cannot authorize or predict a file change.
    let stage = match state.view() {
        CycleStateView::Waiting { reason: WaitReason::UserApproval, .. } =>
            return "사용자의 계획 승인 또는 정정을 기다립니다.",
        CycleStateView::Waiting { .. } => return "확인 질문에 대한 사용자 답변을 기다립니다.",
        CycleStateView::Blocked(_) => return "차단 사유와 재개 조건을 확인합니다.",
        CycleStateView::InterruptHandoffPending(_) => return "중단 시점의 작업과 남은 조건을 인계합니다.",
        CycleStateView::ReportCloseOperations(_) => return "채택된 보고서를 바탕으로 마감 작업을 진행합니다.",
        CycleStateView::Active(attempt) => attempt.stage(),
        _ => return "현재 작업 상태를 확인합니다.",
    };
    match stage {
        CanonicalStage::UserRequest => "요청의 목적과 범위를 확인합니다.",
        CanonicalStage::OrchestraPlan => "작업 순서와 완료 기준을 정합니다.",
        CanonicalStage::UserApproval => match recent.filter(|row| matches!(row.action(),
            Some(PersistedCycleAction::WaitResume(action)) if action.reason() == WaitReason::UserApproval
        )).map(|row| row.source().kind()) {
            Some(CanonicalSourceKind::UserApproval) => "접수한 승인 범위를 확인하고 판단을 기록합니다.",
            Some(CanonicalSourceKind::UserBoundary) => "요청한 계획 변경을 확인하고 정정 사유와 함께 이번 싸이클을 종료합니다.",
            _ => "사용자의 결정에 따른 처리 절차를 확인합니다.",
        },
        CanonicalStage::ImplementationPlanning => "승인된 범위에서 구현 방법을 구체화합니다.",
        CanonicalStage::Implementation => "승인된 계획을 수행합니다. 무수정 계획이면 파일을 바꾸지 않고 근거를 기록합니다.",
        CanonicalStage::Review => "변경 내용과 남은 문제를 검토합니다.",
        CanonicalStage::Correction => "승인된 지적만 반영합니다. 수정 대상이 없으면 변경 없이 근거를 기록합니다.",
        CanonicalStage::Verification => "승인된 검사를 수행하고 결과를 확인합니다.",
        CanonicalStage::ReportClose => "실제 결과와 남은 조건을 보고서에 정리합니다.",
        CanonicalStage::FinalReport => "최종 결과를 전달하고 종료합니다.",
    }
}

fn merge_report(pending: &mut Option<ProgressReport>, next: EntryResult<Option<ProgressReport>>) -> EntryResult<()> {
    let Some(first) = pending.as_mut() else { *pending = next?; return Ok(()) };
    let next = match next {
        Ok(Some(next)) => next,
        Ok(None) => return Ok(()),
        Err(error) => {
            eprintln!("Ody 추가 보고 준비 실패: {error}");
            return Ok(());
        }
    };
    if next.stage_notice.is_some() {
        first.stage_notice = next.stage_notice;
    }
    first.context.push('\n');
    first.context.push_str(&next.context);
    first.accompanying.push(next.receipt);
    Ok(())
}

fn shared_report_lock(path: &Path, pending: Option<&ProgressReport>) -> EntryResult<Option<Rc<ProgressReportLock>>> {
    match pending {
        Some(report) => Ok(Some(Rc::clone(&report._guard))),
        None => report_lock(path),
    }
}

fn report_lock(path: &Path) -> EntryResult<Option<Rc<ProgressReportLock>>> {
    // Shared by stage and periodic delivery; no monitor or execution deadline.
    let file = OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .open(path.with_extension("progress-report.lock"))?;
    match file.try_lock_exclusive() {
        Ok(()) => Ok(Some(Rc::new(ProgressReportLock(file)))),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error.into()),
    }
}
