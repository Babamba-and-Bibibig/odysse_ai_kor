//! Existing hook facts trigger explanations; receipts never prove a user saw them.
use super::*;
use ody_project_system::codex_hook::activity::DelegatedWaitOutcome;

pub(super) const REPORT_KIND: &str = "EventReportContextDelivered";

struct Event {
    kind: &'static str,
    label: &'static str,
    scope: String,
    operation: String,
    evidence: String,
    delivery: String,
}

fn digest(value: Value) -> String {
    Sha256Digest::of_payload(value.to_string().as_bytes()).to_string()
}

/// Same operation across Pre/Permission/Post, without equating different actors.
pub(super) fn operation_scope(input: &CodexHookInput) -> EntryResult<String> {
    let raw: Value = serde_json::from_slice(input.raw())?;
    Ok(digest(json!([
        input.runtime_session_id(),
        input.runtime_turn_id(),
        input.observed_runtime_agent_id(),
        raw["tool_name"],
        raw["tool_input"]
    ])))
}

fn event(input: &CodexHookInput) -> EntryResult<Option<Event>> {
    let tool = input.tool_activity();
    let wait = tool.and_then(|tool| tool.delegated_wait_outcome());
    let command = tool.is_some_and(|tool| command_tool(tool.tool_name));
    // Bash strings/null are output content, never host execution metadata. Reject
    // them before hashing/reading; native command JSON envelopes remain supported.
    if tool.is_some_and(|tool| tool.phase == "PostToolUse"
        && tool.tool_name.rsplit('.').next() == Some("Bash")
        && !tool.response.is_some_and(Value::is_object)) {
        return Ok(None);
    }
    if input.event_name() != "PermissionRequest" {
        let Some(tool) = tool else { return Ok(None) };
        if wait != Some(DelegatedWaitOutcome::Pending) && !tool.is_progress_evidence()
            || wait.is_none()
                && !command
                && !tool.response.is_some_and(|value| value["isError"].is_boolean())
        {
            // Ordinary content never adds hashing, body copies, locks or lookups.
            return Ok(None);
        }
    }
    let operation = operation_scope(input)?;
    let actor = json!([
        input.runtime_session_id(),
        input.runtime_turn_id(),
        input.observed_runtime_agent_id()
    ]);
    if input.event_name() == "PermissionRequest" {
        let Some(identity) = input.progress_evidence_identity() else { return Ok(None) };
        let raw: Value = serde_json::from_slice(input.raw())?;
        let native = raw["tool_name"]
            .as_str()
            .is_some_and(command_tool)
            .then(|| raw["tool_input"]["session_id"].as_i64())
            .flatten();
        let scope = native
            .map_or_else(|| operation.clone(), |id| digest(json!([actor, "command-session", id])));
        return Ok(Some(Event {
            kind: "permission",
            label: "호스트 승인 요청 수신 — 화면 표시·결정 미확인",
            scope,
            operation,
            evidence: identity.to_string(),
            delivery: identity.to_string(),
        }));
    }
    let Some(tool) = tool else { return Ok(None) };
    let scope = if wait.is_some() {
        // Changing a timeout window does not begin a different wait.
        digest(json!([
            actor,
            "delegated-wait",
            tool.input.get("target"),
            tool.input.get("targets")
        ]))
    } else {
        operation.clone()
    };
    if wait == Some(DelegatedWaitOutcome::Pending) {
        return Ok(Some(Event {
            kind: "delegate_wait",
            label: "담당 결과 대기 요청",
            evidence: digest(json!([scope, "waiting"])),
            delivery: digest(json!([actor, tool.tool_name, tool.call_id])),
            scope,
            operation,
        }));
    }
    if !tool.is_progress_evidence() {
        return Ok(None);
    }
    let mut response = match tool.response {
        Some(Value::String(text)) => serde_json::from_str::<Value>(text).ok(),
        Some(value) => Some(value.clone()),
        None => None,
    };
    let code = response.as_ref().and_then(|value| value["exit_code"].as_i64());
    let native = command
        .then(|| {
            response
                .as_ref()
                .and_then(|value| value["session_id"].as_i64())
                .or_else(|| tool.input["session_id"].as_i64())
        })
        .flatten();
    let scope = native.map_or(scope, |id| digest(json!([actor, "command-session", id])));
    let (kind, label) = if tool.failure_notice().is_some()
        || response.as_ref().is_some_and(|value| value["isError"] == true)
        || command && code.is_some_and(|code| code != 0)
    {
        ("failure", "실제 도구 오류 수신")
    } else if matches!(
        wait,
        Some(DelegatedWaitOutcome::Notification | DelegatedWaitOutcome::UserInput)
    ) {
        ("result", "대기 중 새 알림·입력 수신 — 실제 반환 내용 확인 필요")
    } else if native.is_some() && code.is_none() {
        ("command_wait", "명령 실행 중 — 같은 실행의 최종 결과 대기")
    } else {
        if wait.is_none()
            && !(command && code.is_some())
            && !response.as_ref().is_some_and(|value| value["isError"].is_boolean())
        {
            return Ok(None);
        }
        // Ordinary tool results report immediately only after a same-operation
        // failure/wait. Otherwise they retain the existing activity reporting path.
        ("activity", "같은 작업의 새 결과 수신 — 원래 문제의 회복 여부 확인 필요")
    };
    let evidence = if kind == "command_wait" {
        digest(json!([scope, "running"]))
    } else if command
        && response.as_ref().is_some_and(|value| value["output"].is_string())
        && (code.is_some() || native.is_some())
    {
        if let Some(fields) = response.as_mut().and_then(Value::as_object_mut) {
            for field in ["chunk_id", "wall_time_seconds", "original_token_count"] {
                fields.remove(field);
            }
        }
        digest(json!([scope, response]))
    } else {
        input.progress_evidence_identity().ok_or("event lacks meaningful evidence")?.to_string()
    };
    Ok(Some(Event {
        kind,
        label,
        scope,
        operation,
        evidence,
        delivery: input
            .progress_evidence_delivery()
            .ok_or("event lacks delivery identity")?
            .to_string(),
    }))
}

fn command_tool(name: &str) -> bool {
    matches!(
        name.rsplit('.').next().unwrap_or(name),
        "Bash" | "exec_command" | "shell_command" | "write_stdin"
    )
}

impl ActivityTrace {
    pub(super) fn prepare_event_report(
        &self,
        input: &CodexHookInput,
        response: &CodexHookResponse,
        replayed: Option<bool>,
        now: u128,
        reads: &mut HookReadPhase,
    ) -> EntryResult<Option<ProgressReport>> {
        if self.scope_only
            || self.operationally_ended
            || self.role != CanonicalRole::Orchestra
            || input.observed_runtime_agent_id().is_some()
            || replayed == Some(true)
            || !matches!(input.event_name(), "PreToolUse" | "PostToolUse" | "PermissionRequest")
            || matches!(
                response.control_response(),
                CodexHookResponse::Block { .. }
                    | CodexHookResponse::DenyPreTool { .. }
                    | CodexHookResponse::DenyPermission { .. }
            )
        {
            return Ok(None);
        }
        let Some(mut event) = event(input)? else { return Ok(None) };
        let Some(guard) = report_lock(&self.path)? else { return Ok(None) };
        let snapshot = reads.snapshot(&self.database, &self.cycle)?;
        if snapshot.state().is_terminal()
            || root_formal_turn_status_in_records(input, snapshot.records())
                != RootFormalTurnStatus::Current
        {
            return Ok(None);
        }
        let bootstrap =
            self.path.parent().and_then(Path::parent).ok_or("event trace lacks BootstrapRoot")?;
        let project = bootstrap.join("project");
        let display = super::super::super::stage_notice::for_cycle(
            &RootContext {
                observations: Default::default(),
                bootstrap_root: path_text(bootstrap, "BootstrapRoot")?,
                project_root: path_text(&project, "ProjectRoot")?,
                cycle_id: &self.cycle,
                logical_id: &self.root_logical_id,
            },
            snapshot.records(),
            snapshot.state(),
        )?;
        if display
            .closeout
            .as_ref()
            .is_some_and(|owner| owner.kind != "normal" || !owner.owns(input))
        {
            return Ok(None);
        }
        let head = snapshot.records().last().ok_or("event report lacks current head")?;
        let head_hash = head.source().envelope_hash().to_string();
        let mut previous = None;
        let mut blockage = None;
        let reader = self
            .path
            .try_exists()?
            .then(|| {
                SqliteRawEvidenceReader::open_read_only(&self.path).map(RawEvidenceReadService::new)
            })
            .transpose()?;
        if let Some(reader) = &reader {
            previous = reader.latest_cycle_kind_matching(
                &self.cycle,
                REPORT_KIND,
                "report_scope",
                &event.scope,
            )?;
            if event.kind == "activity" {
                blockage = reader.latest_cycle_kind_matching(
                    &self.cycle,
                    "BlockageReportContextDelivered",
                    "operation_scope",
                    &event.operation,
                )?;
            }
        }
        let previous_metadata: Value = previous
            .as_ref()
            .map(|row| serde_json::from_str(&row.metadata_json_raw))
            .transpose()?
            .unwrap_or(Value::Null);
        if event.kind == "activity" {
            let follows_blockage = blockage.as_ref().is_some_and(|row| {
                previous.as_ref().is_none_or(|previous| row.row_id > previous.row_id)
            });
            if !follows_blockage
                && !matches!(
                    previous_metadata["report_event"].as_str(),
                    Some("failure" | "command_wait" | "permission")
                )
            {
                return Ok(None);
            }
            event.kind = "result";
        }
        // An old provider delivery cannot become a fresh recurrence after recovery.
        let event_id = format!(
            "ody-event-report-v1-{}",
            digest(json!([self.cycle, event.scope, event.kind, event.delivery]))
        );
        if let Some(reader) = &reader {
            if reader.show_cycle_event(&self.cycle, &event_id)?.is_some() {
                return Ok(None);
            }
        }
        if previous_metadata["report_event"] == event.kind
            && previous_metadata["evidence_hash"] == event.evidence
        {
            return Ok(None);
        }
        if let (Some(reader), Some(previous)) = (&reader, &previous)
            && input.is_post_tool_use()
            && let Some(first) = reader.first_cycle_kind_matching(
                &self.cycle,
                "PostToolUse",
                "progress_delivery",
                &event.delivery,
            )?
        {
            let original = CodexHookInput::read_stored(first.body.as_bytes())?;
            if original.progress_evidence_delivery().map(|id| id.to_string()).as_deref()
                != Some(event.delivery.as_str())
            {
                return Err("event delivery differs from its first raw observation".into());
            }
            if first.row_id <= previous.row_id {
                return Ok(None);
            }
        }
        let label = event.label;
        let stage = display.label;
        let context = format!(
            "사건별 진행 보고: {label}. 현재 {stage}. 원인 확정을 기다리지 말고 이미 받은 근거로 현재 작업·마지막 실제 결과·막힘·입력이 필요한 주체와 전달 경로·다음 행동을 사용자에게 짧게 설명하세요. 정상 승인·담당·명령 대기는 실패가 아니며 같은 실행과 권한을 유지합니다. 새 알림은 담당 완료나 PASS의 증거가 아닙니다. 첫 대기 설명 뒤 같은 상태의 timeout을 재보고하거나 보고용 조회·검사·감시기·모델 깨움을 만들지 마세요. 활동 중1분 소통은 실제 root 차례에서 적용하며 호스트가 차례를 주지 않는 동안 정확한 발언 간격을 보장하지 않습니다. 이 출력 영수증과 실제 agentMessage, 사용자 화면 표시·읽음은 별개이며 미관측은 미확인입니다."
        );
        Ok(Some(ProgressReport { _guard: guard, path: self.path.clone(),
            receipt: RawEvidenceInput { event_id, cycle_id: self.cycle.clone(),
                user_turn_id: input.runtime_turn_id().map(str::to_owned), kind: REPORT_KIND.into(),
                role_name: "Orchestra".into(), summary: format!("{label} 문맥 출력 · 실제 발언은 별도"),
                body: context.clone(), metadata_json: json!({"producer":"codex_hook",
                    "session":input.runtime_session_id(),"turn":input.runtime_turn_id(),
                    "event":input.event_name(),"input_hash":Sha256Digest::of_payload(input.raw()).to_string(),
                    "head":head.source().record_id(),"head_hash":head_hash,
                    "report_scope":event.scope,"operation_scope":event.operation,
                    "report_event":event.kind,"evidence_hash":event.evidence,"delivery_hash":event.delivery
                }).to_string(), received_at: format!("unix-nanos:{now}") }, context }))
    }
}
