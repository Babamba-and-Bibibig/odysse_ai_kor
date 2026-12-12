//! Compose existing execution guards over one prefix. This never reserves or reads the host.
use super::*;
use crate::services::delegated_lifecycle_service::DelegatedLifecycleService;


/// Current canonical conditions; positive results are not host permission or a future lease.
pub fn view(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
) -> Result<Value> {
    let context = ValidationContext::new(records);
    let work = context.plan(injection)?.ok_or("관리형 지시가 없습니다")?;
    let wait = input_review::worker_wait_state(injection, records)?;
    let owner = context.cached_instruction_owner(injection).ok_or("지시 소유자가 없습니다")?;
    let actor = (|| -> Result<()> {
        require(injection.target_role() == CanonicalRole::Test, "현재 역할이 Test가 아닙니다")?;
        require(
            records.last().is_some_and(|head| head.after_state() == injection.state_fingerprint()),
            "할당이 현재 단계의 시도에 속하지 않습니다",
        )?;
        DelegatedLifecycleService::executing_code_binding(records, owner.source().record_id())
            .map_err(|error| error.to_string())?;
        Ok(())
    })();
    let open = (|| -> Result<()> {
        input_review::require_unchanged(injection, records)?;
        require(
            !matches!(wait, input_review::WorkerWaitState::Sealed),
            "결과가 이미 봉인되어 실행이 닫혔습니다",
        )?;
        crate::services::delegated_restriction_service::active(records, injection)?
            .deny_program_start()?;
        Ok(())
    })();
    let prerequisite_view = prerequisites::view(injection, records)?;
    // Definition3 already identifies at most the next ordered runnable candidate. Do not
    // repeat full selection validation for every terminal or blocked check in a large plan.
    let candidates: Vec<&str> = if let Some(view) = &prerequisite_view {
        view["checks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|c| c["runnable"] == true)
            .filter_map(|c| c["id"].as_str())
            .collect()
    } else {
        work.execution_order.iter().map(String::as_str).collect()
    };
    let mut starts = Vec::new();
    for id in candidates {
        let eligible = (|| -> Result<()> {
            open.clone()?;
            require(
                context.status(&execution::run_id(injection, id))?.is_none(),
                "검사에 이미 시작 선점 기록이 있습니다. 기존 상태를 확인하세요",
            )?;
            super::allow_start(injection, records, id)
        })();
        starts.push(json!({"id":id,"selection_conditions_satisfied":eligible.is_ok(),
            "can_reserve_under_current_evidence":eligible.is_ok() && actor.is_ok(),
            "reason":eligible.err().or_else(|| actor.clone().err())}));
    }
    let seal = (|| -> Result<()> {
        input_review::require_reviewed(injection, records)?;
        require(
            !matches!(
                wait,
                input_review::WorkerWaitState::Returned | input_review::WorkerWaitState::Sealed
            ),
            "할당이 이미 반환되었거나 봉인되었습니다. 원래 결과를 읽으세요",
        )?;
        for check in &work.checks {
            require(context.unresolved(&check.id)?.is_none(), "미해결 실행이 있으면 봉인할 수 없습니다")?;
        }
        prerequisites::allow_seal(&work, injection, &context)
    })();
    let can_start = starts.iter().any(|check| check["can_reserve_under_current_evidence"] == true);
    let start_reason = (!can_start).then(|| open.clone().err().or_else(|| actor.clone().err())
        .unwrap_or_else(|| "예약되지 않은 선택 검사 중 현재 실행 보호 조건을 충족하는 검사가 없습니다. 나열된 선행 조건이나 원래 실행 결과를 사용하세요".into()));
    Ok(
        json!({"query_grants_execution":false,"observed_through_order":records.last().map(|r| r.order().get()),
        "assignment_state":format!("{wait:?}"),"role":format!("{:?}",injection.target_role()),
        "current_actor":{"confirmed":actor.is_ok(),"reason":actor.clone().err()},
        "assignment_start_condition":{"satisfied":open.is_ok(),"reason":open.err()},
        "start":{"can_reserve_under_current_evidence":can_start,"reason":start_reason},
        "checks":starts,"prerequisites":prerequisite_view,
        "seal":{"selection_conditions_satisfied":seal.is_ok(),
            "can_seal_under_current_evidence":seal.is_ok() && actor.is_ok(),
            "reason":seal.err().or_else(|| actor.err())},
        "host_permission":"unknown","fresh_input_integrity":"rechecked-at-execution",
        "instruction":"이 조건은 저장된 근거만 반영합니다. 원래 담당은 자신의 원래 run/result 명령을 사용합니다. 실행 시 요청 주체, 명령 경로, 입력, 제한, 예약, 호스트 권한과 중단 보호 조건을 다시 확인합니다. 봉인되거나 반환된 배정은 재개할 수 없습니다."}),
    )
}
