//! Evidence-gated reporting at root events. Time alone never creates another report.

use super::*;
use fs2::FileExt;
use ody_application::services::raw_evidence_read_service::RawEvidenceReadService;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
use std::fs::{File, OpenOptions};

const INTERVAL_NS: u128 = 300_000_000_000;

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
    #[cfg(test)]
    pub(in crate::codex_hook_entrypoint) fn prepare_progress_report(
        &self,
        input: &CodexHookInput,
        response: &CodexHookResponse,
        replayed: Option<bool>,
        now: u128,
    ) -> EntryResult<Option<ProgressReport>> {
        self.prepare_progress_report_in_phase(input, response, replayed, now, &mut HookReadPhase::default())
    }

    pub(in crate::codex_hook_entrypoint) fn prepare_progress_report_in_phase(
        &self,
        input: &CodexHookInput,
        response: &CodexHookResponse,
        replayed: Option<bool>,
        now: u128,
        reads: &mut HookReadPhase,
    ) -> EntryResult<Option<ProgressReport>> {
        if self.role != CanonicalRole::Orchestra
            || input.observed_runtime_agent_id().is_some()
            || replayed == Some(true)
            || !matches!(input.event_name(), "PreToolUse" | "PostToolUse" | "UserPromptSubmit")
            || matches!(
                response.control_response(),
                CodexHookResponse::Block { .. }
                    | CodexHookResponse::DenyPreTool { .. }
                    | CodexHookResponse::DenyPermission { .. }
            )
        {
            return Ok(None);
        }
        let Some(elapsed) = self.report_started_at.and_then(|start| now.checked_sub(start)) else {
            return Ok(None);
        };
        let slot = elapsed / INTERVAL_NS;
        if slot == 0 {
            return Ok(None);
        }
        // This is a nonblocking output lock, not a monitor or an execution deadline.
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.path.with_extension("progress-report.lock"))?;
        match guard.try_lock_exclusive() {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let guard = ProgressReportLock(guard);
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
            .ok_or("진행 보고 추적에 BootstrapRoot가 없습니다")?;
        let project = bootstrap.join("project");
        let display = super::super::stage_notice::for_cycle(&RootContext {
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
            if metadata["producer"] != "codex_hook"
                || actual.progress_evidence_identity().is_none() {
                return Err("진행 보고 근거가 원래 관측과 일치하지 않습니다".into());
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
            snapshot.records().last().ok_or("진행 보고에는 정식 원장의 head가 필요합니다")?;
        let head_hash = head.source().envelope_hash().to_string();
        let evidence_cursor = evidence.as_ref().map_or(0, |row| row.row_id);
        if let Some(previous) = &previous {
            let metadata: Value = serde_json::from_str(&previous.metadata_json_raw)?;
            // A v1 report described the then-observed state; never rewrite its receipt.
            let consumed = metadata["evidence_row_id"].as_i64().unwrap_or(previous.row_id);
            if metadata["head"] == head.source().record_id()
                && metadata["head_hash"] == head_hash
                && evidence_cursor <= consumed {
                return Ok(None);
            }
        }
        let stage = &display.label;
        let evidence_label = evidence.as_ref().map_or("정식 작업 상태".to_owned(), |row| row.summary.clone());
        let context = format!(
            "5분주기 중간보고 — 미전달 근거가 있는 실제 이벤트입니다(싸이클 시작 후 {}분). 현재 {stage}. 보고 근거: {evidence_label}. 이미 수신한 근거에서 지난 보고 이후 바뀐 작업·결과·대기 사유·남은 일만 사용자에게2~4문장으로 보고하세요. 첫 대기 안내 이후 같은 상태이면 시간 경과·wait timeout·부모의 반복 문장을 새 진척으로 보고하지 마세요. 도구 반환·승인 요청만으로 PASS나 담당 완료를 추정하지 마세요. 원문/로그 재조회·재출력이나 담당 중단·재실행을 추가하지 마세요. 정상 승인 대기는 유지하며 원래 도구 결과·현재 권한·단계·반환 검토는 그대로 처리합니다.",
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
                    "head":head.source().record_id(), "head_hash":head_hash,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case21_progress_releases_lock_even_when_another_descriptor_remains_open() {
        let path = std::env::temp_dir()
            .join(format!("ody-progress-inherited-lock-{}", std::process::id()));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        file.try_lock_exclusive().unwrap();
        // A duplicated/inherited descriptor retains the same open file description.
        let inherited = file.try_clone().unwrap();
        let report = ProgressReport {
            _guard: ProgressReportLock(file),
            path: path.clone(),
            receipt: RawEvidenceInput {
                event_id: "test-event".into(),
                cycle_id: "test-cycle".into(),
                user_turn_id: None,
                kind: "ProgressReportContextDelivered".into(),
                role_name: "Orchestra".into(),
                summary: "test receipt".into(),
                body: "test context".into(),
                metadata_json: "{}".into(),
                received_at: "unix-nanos:1".into(),
            },
            context: "test context".into(),
        };
        drop(report);
        let next = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        next.try_lock_exclusive()
            .expect("a finished report must release its lock before inherited descriptors close");
        FileExt::unlock(&next).unwrap();
        drop((next, inherited));
        std::fs::remove_file(path).unwrap();
    }
}
