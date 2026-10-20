//! Five-minute reporting at actual root events. No timer, wakeup, or workflow authority.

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
    pub(in crate::codex_hook_entrypoint) fn prepare_progress_report(
        &self,
        input: &CodexHookInput,
        response: &CodexHookResponse,
        replayed: Option<bool>,
        now: u128,
    ) -> EntryResult<Option<ProgressReport>> {
        if self.scope_only
            || self.role != CanonicalRole::Orchestra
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
        let event_id =
            format!("ody-progress-v1-{}-{slot}", Sha256Digest::of_payload(self.cycle.as_bytes()));
        if self.path.try_exists()?
            && RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&self.path)?)
                .show_cycle_event(&self.cycle, &event_id)?
                .is_some()
        {
            return Ok(None);
        }
        // Routing may have advanced/closed the cycle since ActivityTrace was resolved.
        let snapshot = open_evidence_read_only(&self.database)?.read_cycle_snapshot(&self.cycle)?;
        if snapshot.state().is_terminal()
            || root_formal_turn_status_in_records(input, snapshot.records())
                != RootFormalTurnStatus::Current
        {
            return Ok(None);
        }
        let head =
            snapshot.records().last().ok_or("진행 보고에는 정식 원장의 head가 필요합니다")?;
        let stage = super::super::stage_notice::state_label(snapshot.state());
        let tool = input.tool_activity().map(|tool| tool.tool_name).unwrap_or("사용자 입력");
        let context = format!(
            "5분주기 중간보고 — 실제 이벤트 도착 시점입니다(싸이클 시작 후 {}분). 현재 {stage}. 이번에 수신한 사건: {} / {tool}. 이 사건과 이미 확인한 작업 결과를 근거로 현재 작업·지난 보고 이후 실제 결과·지연/대기 근거·남은 일을 사용자에게2~4문장으로 보고하세요. 도구 반환·승인 요청만으로 PASS나 담당 완료를 추정하지 말고, 지연 원인이 확인되지 않으면 미확정이라고 밝히세요. 같은 대기 상태이면 새 진척이 없다는 사실만 짧게 알리며 원문/로그 재조회·재출력이나 담당 중단·재실행을 추가하지 마세요. 긴 실행/승인 대기 중에는 정시 알림이 없고 다음 실제 이벤트에서 보고합니다. 원래 도구 결과·현재 권한·단계·반환 검토는 유지합니다.",
            elapsed / 60_000_000_000,
            input.event_name(),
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
                    "head":head.source().record_id(), "head_hash":head.source().envelope_hash().to_string(),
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
