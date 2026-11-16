//! Read-only closeout projection shared by human notices and reporting context.
use super::*;

#[derive(Debug, Clone)]
pub(in crate::codex_hook_entrypoint) struct CloseoutNotice {
    pub label: String,
    pub kind: String,
    pub bootstrap: PathBuf,
    pub project: PathBuf,
    owner: CloseoutOwner,
    pub complete: bool,
}

#[derive(Debug, Clone)]
struct CloseoutOwner {
    id: String,
    kind: String,
    session: String,
    turn: String,
    superseded: bool,
    current_head: bool,
    head_change: Option<String>,
}

impl CloseoutOwner {
    fn owns(&self, input: &CodexHookInput) -> bool {
        !self.superseded
            && self.current_head
            && input.observed_runtime_agent_id().is_none()
            && input.runtime_session_id() == self.session
            && input.runtime_turn_id() == Some(self.turn.as_str())
    }
}

impl CloseoutNotice {
    pub(in crate::codex_hook_entrypoint) fn owns(&self, input: &CodexHookInput) -> bool {
        self.owner.owns(input)
    }

    pub(in crate::codex_hook_entrypoint) fn observation_id(
        &self,
        input: &CodexHookInput,
    ) -> Option<&str> {
        self.owns(input).then_some(self.owner.id.as_str())
    }

    pub(in crate::codex_hook_entrypoint) fn acceptance(&self) -> String {
        let next = if self.complete {
            "프로젝트 문서 마감이 완료됐으며 실제 Stop의 종료 확정을 기다립니다."
        } else {
            "현재 프로젝트 문서를 업데이트하고 있으며, 문서 마감이 끝나면 실제 Stop에서 종료됩니다."
        };
        format!("종료 요청을 수락했습니다. 제품 작업을 중단했습니다. {next}\n{}", self.label)
    }
}

fn closeout_owner(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<Option<CloseoutOwner>> {
    if state.is_terminal() || records.is_empty() {
        return Ok(None);
    }
    // Do not call read_pending: display must never transfer ownership or append a head.
    let Some(pending) = latest_pending(root, records)? else { return Ok(None) };
    let field = |name: &str| -> EntryResult<&str> {
        pending[name]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("마감 안내에 {name}이 없습니다").into())
    };
    let id = field("id")?;
    let kind = field("kind")?;
    if !matches!(kind, "user" | "failed" | "normal") {
        return Err("알 수 없는 프로젝트 마감 유형입니다".into());
    }
    let superseded = read_event(root, &format!("{id}-superseded"))?.is_some();
    let current_head = records
        .last()
        .is_some_and(|last| pending["head"] == last.source().envelope_hash().to_string());
    let head_change = records.last().filter(|_| !current_head).map(|last| format!(
        "검토 기준 head {} → 현재 기록 {} / head {}",
        pending["head"], last.source().record_id(), last.source().envelope_hash(),
    ));
    Ok(Some(CloseoutOwner {
        id: id.to_owned(),
        kind: kind.to_owned(),
        session: field("session")?.to_owned(),
        turn: field("turn")?.to_owned(),
        superseded,
        current_head,
        head_change,
    }))
}

/// Reporting scope only: never attach a canonical root or mutate a pending receipt.
pub(in crate::codex_hook_entrypoint) fn closeout_observation(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    state: CycleState,
    input: &CodexHookInput,
) -> EntryResult<Option<String>> {
    Ok(closeout_owner(root, records, state)?
        .filter(|owner| owner.owns(input))
        .map(|owner| owner.id))
}

pub(in crate::codex_hook_entrypoint) fn closeout_notice(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<Option<CloseoutNotice>> {
    let Some(owner) = closeout_owner(root, records, state)? else { return Ok(None) };
    let id = owner.id.as_str();
    let kind = owner.kind.as_str();
    let superseded = owner.superseded;
    let current_head = owner.current_head;
    let files = inventory(root);
    let mut unavailable = PROJECT_DOCUMENT_FILES
        .iter()
        .filter_map(|name| {
            files[*name]["unavailable"]
                .as_str()
                .map(|reason| format!("project/doc/{name}: {reason}"))
        })
        .collect::<Vec<_>>();
    if files["ender.md"]["bytes"].as_u64().is_some_and(|bytes| bytes > MAX_ENTRY_BYTES as u64) {
        unavailable
            .push("project/doc/ender.md: 현재 본문이 훅 전달 한도 64 KiB를 초과합니다".into());
    }
    let pending = read_event(root, id)?.ok_or("마감 알림의 대기 기록이 없습니다")?;
    let basis = review_basis::previous(root, &pending)?;
    let complete = !superseded
        && current_head
        && unavailable.is_empty()
        && review_basis::complete(root, &pending, &files, basis.as_ref())?;
    let detail = if superseded {
        "종료 문서 마감 인계 확인 필요".to_owned()
    } else if !unavailable.is_empty() {
        format!("종료 문서 마감 미완료 · {}", unavailable.join("; "))
    } else if !current_head {
        format!("현재 입력·종료 권위 확인 필요 · {}", owner.head_change.as_deref().unwrap_or("현재 canonical head 확인 필요"))
    } else if complete && kind == "normal" {
        "종료 문서 마감 완료 · 정식 FinalClose 실행 대기".to_owned()
    } else if complete {
        "종료 문서 마감 완료 · 실제 Stop의 종료 확정 대기".to_owned()
    } else if basis.as_ref().is_some_and(|b| b["documents"] == files) {
        "문서 검토 완료 · 새 사용자 입력의 판정 필요".to_owned()
    } else {
        "종료 문서 마감 중 · 현재 파일의 검토·완료 확인 필요".to_owned()
    };
    let label = format!("작업싸이클 미종료 / 제품 작업 중단됨 / {detail}");
    Ok(Some(CloseoutNotice {
        label,
        kind: kind.to_owned(),
        bootstrap: root.bootstrap_root.into(),
        project: root.project_root.into(),
        owner,
        complete,
    }))
}
