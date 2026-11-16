//! Evidence-gated reporting at root events. Time alone never creates another report.

use super::*;
use fs2::FileExt;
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
    _guard: ProgressReportLock,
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
        RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&self.path)?)
            .record(&self.receipt)?;
        Ok(())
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
        if let Some(report) = self.prepare_blockage_report(input, response, replayed, now, reads)? {
            return Ok(Some(report));
        }
        if let Some(report) = self.prepare_event_report(input, response, replayed, now, reads)? {
            return Ok(Some(report));
        }
        if input.tool_activity().is_some_and(|tool| tool.is_idle_wait()) {
            return Ok(None);
        }
        if let Some(report) = self.prepare_stage_report(input, response, replayed, now, reads)? {
            return Ok(Some(report));
        }
        self.prepare_progress_report_in_phase(input, response, replayed, now, reads)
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
        let context = format!("첫 막힘 보고: 현재 {stage}. 원래 거절 사유와 마지막 실제 결과를 바탕으로 현재 작업·막힘·입력이 필요한 주체와 전달 경로·다음 행동을 지금 사용자에게 짧게 설명하세요. 원인 확정이나 주기 보고를 기다리지 마세요. 이 안내는 사용자에게 실제 보고했다는 증거가 아닙니다. 제공된 교정값으로 바로 교정하거나 원래 결과를 기다리고, 정상 FAIL/UNRUN은 보고로 연결하세요. 현재 권한에서 해결 불가능한 실제 Ody 장애만 기존 failure-review와 실제 Stop으로 연결합니다. 같은 사실의 재조회·새 검사·재위임은 해결이 아닙니다.");
        Ok(Some(ProgressReport { _guard: guard, path: self.path.clone(),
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
            && matches!(input.event_name(), "PreToolUse" | "PostToolUse" | "UserPromptSubmit")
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
    ) -> EntryResult<Option<ProgressReport>> {
        if !self.can_report(input, response, replayed) || self.scope_only {
            return Ok(None);
        }
        let Some(guard) = report_lock(&self.path)? else { return Ok(None) };
        let snapshot = reads.snapshot(&self.database, &self.cycle)?;
        let Some(stage) = super::super::stage_notice::current_stage(snapshot.state()) else {
            return Ok(None);
        };
        if root_formal_turn_status_in_records(input, snapshot.records()) != RootFormalTurnStatus::Current {
            return Ok(None);
        }
        let bootstrap = self.path.parent().and_then(Path::parent)
            .ok_or("단계 보고 추적에 BootstrapRoot가 없습니다")?;
        let project = bootstrap.join("project");
        let display = super::super::stage_notice::for_cycle(&RootContext { observations: Default::default(),
            bootstrap_root: path_text(bootstrap, "BootstrapRoot")?,
            project_root: path_text(&project, "ProjectRoot")?,
            cycle_id: &self.cycle, logical_id: &self.root_logical_id,
        }, snapshot.records(), snapshot.state())?;
        if display.closeout.as_ref().is_some_and(|owner| owner.kind != "normal" || !owner.owns(input)) {
            return Ok(None);
        }
        let head = snapshot.records().last().ok_or("단계 보고에는 canonical head가 필요합니다")?;
        let head_hash = head.source().envelope_hash().to_string();
        let event_id = format!("ody-stage-report-v1-{}-{head_hash}", Sha256Digest::of_payload(self.cycle.as_bytes()));
        if self.path.try_exists()? {
            let reader = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&self.path)?);
            if let Some(previous) = reader.latest_cycle_kind(&self.cycle, STAGE_REPORT_KIND, None)? {
                let metadata: Value = serde_json::from_str(&previous.metadata_json_raw)?;
                // A retry/head change within one Stage is not a new Stage. Returning
                // through another Stage is new and retains its own canonical head.
                if metadata["stage"].as_u64() == Some(u64::from(stage.number())) {
                    return Ok(None);
                }
            }
            if reader.show_cycle_event(&self.cycle, &event_id)?.is_some() { return Ok(None); }
        }
        let label = super::super::stage_notice::state_label(snapshot.state());
        let context = format!(
            "단계 전환 보고: {label}. 지금 콘솔에서 사용자에게 단계 이름과 이번에 할 일을 한 문장으로 짧게 보고한 뒤 현재 지시를 계속하세요. 이미 받은 근거만 사용하며 추가 조회·도구 호출이나 완료 추정은 하지 마세요."
        );
        Ok(Some(ProgressReport {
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
                    "head":head.source().record_id(), "head_hash":head_hash}).to_string(),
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
    ) -> EntryResult<Option<ProgressReport>> {
        if !self.can_report(input, response, replayed) {
            return Ok(None);
        }
        let Some(elapsed) = self.report_started_at.and_then(|start| now.checked_sub(start)) else {
            return Ok(None);
        };
        let slot = elapsed / INTERVAL_NS;
        if slot == 0 {
            return Ok(None);
        }
        let Some(guard) = report_lock(&self.path)? else { return Ok(None) };
        let cycle_hash = Sha256Digest::of_payload(self.cycle.as_bytes());
        let event_id = format!("ody-progress-v2-{cycle_hash}-{slot}");
        let reader = self.path.try_exists()?.then(|| {
            SqliteRawEvidenceReader::open_read_only(&self.path).map(RawEvidenceReadService::new)
        }).transpose()?;
        let mut previous = None;
        let mut candidates = Vec::new();
        if let Some(reader) = &reader {
            // A stage report already uses this periodic slot. Another stage may
            // still report immediately; ordinary results remain pending for later.
            if let Some(stage_report) = reader.latest_cycle_kind(&self.cycle, STAGE_REPORT_KIND, None)? {
                let metadata: Value = serde_json::from_str(&stage_report.metadata_json_raw)?;
                if metadata["slot"].as_str() == Some(slot.to_string().as_str()) { return Ok(None); }
            }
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
            .ok_or("진척 보고 추적에 BootstrapRoot가 없습니다")?;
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
                return Err("진척 근거가 원래 관측과 일치하지 않습니다".into());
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
            snapshot.records().last().ok_or("진척 보고에는 canonical head가 필요합니다")?;
        let head_hash = head.source().envelope_hash().to_string();
        let progress_basis = meaningful_head(snapshot.records());
        let evidence_cursor = evidence.as_ref().map_or(0, |row| row.row_id);
        if let Some(previous) = &previous {
            let metadata: Value = serde_json::from_str(&previous.metadata_json_raw)?;
            // A v1 report described the then-observed state; never rewrite its receipt.
            let consumed = metadata["evidence_row_id"].as_i64().unwrap_or(previous.row_id);
            if (metadata["progress_basis"] == progress_basis
                || (metadata.get("progress_basis").is_none() && metadata["head_hash"] == head_hash))
                && evidence_cursor <= consumed {
                return Ok(None);
            }
        }
        let stage = &display.label;
        let evidence_label = evidence.as_ref().map_or("정식 작업 상태".to_owned(), |row| row.summary.clone());
        let context = format!(
            "5분주기 중간보고 — 미전달 근거가 있는 실제 이벤트입니다(싸이클 시작 후 {}분). 현재 {stage}. 보고 근거: {evidence_label}. 이미 수신한 근거에서 지난 보고 이후 바뀐 작업·결과·대기 사유·남은 일만 사용자에게2~4문장으로 보고하세요. 첫 대기 안내 이후 같은 상태이면 시간 경과·wait timeout·부모의 반복 문장을 새 진척으로 보고하지 마세요. 도구 반환·승인 요청만으로 PASS나 담당 완료를 추정하지 마세요. 원문/로그 재조회·재출력이나 담당 중단·재실행을 추가하지 마세요. 정상 승인 대기는 유지하며 원래 도구 결과·현재 권한·단계·반환 검토는 그대로 처리합니다. 활동 중에는 현재 root 차례에서1분 소통 기준에 따라 현재 작업·마지막 결과·막힘·입력 주체와 전달 경로·다음 행동을 짧게 설명하세요. 이5분 보조 안내를 기다리거나 별도 타이머·조회·모델 깨움을 만들지 마세요.",
            elapsed / 60_000_000_000,
        );
        Ok(Some(ProgressReport {
            _guard: guard,
            path: self.path.clone(),
            receipt: RawEvidenceInput {
                event_id, cycle_id: self.cycle.clone(),
                user_turn_id: input.runtime_turn_id().map(str::to_owned),
                kind: "ProgressReportContextDelivered".into(),
                role_name: "Orchestra".into(),
                summary: "5분주기 중간보고 문맥 출력 · 실제 사용자 보고 여부는 별도".into(),
                body: context.clone(),
                metadata_json: json!({"producer":"codex_hook", "slot":slot.to_string(),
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

fn report_lock(path: &Path) -> EntryResult<Option<ProgressReportLock>> {
    // Shared by stage and periodic delivery; no monitor or execution deadline.
    let file = OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .open(path.with_extension("progress-report.lock"))?;
    match file.try_lock_exclusive() {
        Ok(()) => Ok(Some(ProgressReportLock(file))),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error.into()),
    }
}
