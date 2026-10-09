use super::*;

pub(in crate::services::delegation_recovery_service) fn project(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> RecoveryResult<Option<DelegationRecoveryContract>> {
    project_with_historical_actions(records, state, true)
}

pub(in crate::services::delegation_recovery_service) fn project_status(
    records: &[StoredCanonicalSource], state: CycleState,
) -> RecoveryResult<Option<DelegationRecoveryContract>> {
    Ok(project_with_historical_actions(records, state, false)?
        .filter(|history| history.first_failure_id.is_some()).map(|mut history| {
            history.actions.clear();
            history
        }))
}

fn project_with_historical_actions(
    records: &[StoredCanonicalSource], state: CycleState, historical_actions: bool,
) -> RecoveryResult<Option<DelegationRecoveryContract>> {
    let Ok(_) = ody_domain::canonical_delegation::DelegatedAttempt::from_active(state)
    else {
        return Ok(None);
    };
    let selected = crate::services::delegated_lifecycle_service::initial_review::select_injection(
        &records.iter().filter(|r| r.before_state() == CycleStateFingerprint::of(state)).collect::<Vec<_>>(),
    ).map_err(|_| RecoveryError("복구 지시 계보가 올바르지 않습니다"))?;
    let Some(selected) = selected else { return Ok(None) };
    let injection_id = selected.source().record_id();
    let mut contract = DelegationRecoveryContract {
        first_failure_id: None,
        injection_id: injection_id.to_owned(),
        phase: "AwaitingActualFailure",
        actions: Vec::new(),
        cleanup: None,
        references: RecoveryReferences::default(),
        targets: Vec::new(),
    };
    let controls = controls(records)?;
    let failure = controls.iter().find(|(_, data)| {
        data.injection_id() == injection_id
            && matches!(data.event(), DelegationRecoveryEvent::Failure { .. })
    });
    let Some((failure_row, failure)) = failure else {
        contract.first_failure_id =
            inherited_failure(records, &injection(records, injection_id)?.1)?;
        if records.iter().any(|r| {
            r.source().related_source_record_ids().first().map(String::as_str) == Some(injection_id)
                && matches!(r.action(), Some(PersistedCycleAction::DelegatedDispatch(a))
                if a.boundary().phase() == DelegatedDispatchPhase::PreToolUse)
        }) && !has_success(records, injection_id)
            && owner_matches(
                &records[selected.order().get() as usize..],
                &injection(records, injection_id)?.1,
            )
        {
            contract.actions.push("observe-failure");
            return Ok(Some(contract));
        }
        return Ok(None);
    };
    contract.first_failure_id = Some(failure.first_failure_id().to_owned());
    let (_, injected) = injection(records, injection_id)?;
    let chain = controls
        .iter()
        .filter(|(_, data)| data.first_failure_id() == failure.first_failure_id())
        .collect::<Vec<_>>();
    let halted =
        chain.iter().any(|(_, d)| matches!(d.event(), DelegationRecoveryEvent::Halt { .. }))
            || failure_row.source().record_id() != failure.first_failure_id()
            || has_success(records, injection_id)
            || !owner_matches(&records[selected.order().get() as usize..], &injected);
    if halted {
        contract.phase = "RecoveryHalted";
        return Ok(Some(contract));
    }
    contract.actions.push("halt");
    let reservation =
        chain.iter().find(|(_, d)| matches!(d.event(), DelegationRecoveryEvent::Reserve { .. }));
    let Some((reservation_row, _)) = reservation else {
        contract.phase = "FailureObserved";
        if matches!(failure.event(), DelegationRecoveryEvent::Failure { cause, .. } if cause == "capacity")
        {
            contract.actions.insert(0, "reserve-cleanup");
        }
        return Ok(Some(contract));
    };
    let has = |name| chain.iter().any(|(_, d)| d.event().name() == name);
    if !has("pre") {
        contract.phase = "CleanupReserved";
        if historical_actions {
            contract.cleanup = Some(callbacks::launch(records, reservation_row)?);
        }
    } else if has("completion") {
        contract.phase = "RetryEligible";
        contract.actions.insert(0, "retry");
    } else if has("post") && has("stop") {
        contract.phase = "CleanupReceiptObserved";
        contract.actions.insert(0, "confirm-completion");
    } else if has("post") || has("stop") {
        contract.phase = "CleanupEvidencePartial";
    } else {
        contract.phase = "CleanupInFlight";
    }
    if records.iter().any(|r| {
        is_recovery_retry(r)
            && Submission::decode(r.source().payload())
                .is_ok_and(|s| s.first_failure_id == failure.first_failure_id())
    }) {
        contract.phase = "RetryCommitted";
        contract.actions.clear();
        contract.cleanup = None;
    }
    Ok(Some(contract))
}

fn controls(
    records: &[StoredCanonicalSource],
) -> RecoveryResult<Vec<(&StoredCanonicalSource, DelegationRecoveryEvidence)>> {
    let mut values = Vec::new();
    for row in records {
        if let Some(data) = decode(row)? {
            values.push((row, data));
        }
    }
    Ok(values)
}

pub(in crate::services::delegation_recovery_service) fn validate_event(
    records: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    data: &DelegationRecoveryEvidence,
) -> RecoveryResult<()> {
    let injected = validate_owner(records, source, data)?;
    if injected.attempt()
        != ody_domain::canonical_delegation::DelegatedAttempt::from_active(state)
            .map_err(|_| RecoveryError("활성 복구 시도가 없습니다"))?
    {
        return Err(RecoveryError("복구 이벤트가 다른 시도에 속합니다"));
    }
    let history = controls(records)?;
    if matches!(data.event(), DelegationRecoveryEvent::Failure { .. }) {
        validate_failure(records, state, source, data, &history)?;
        return Ok(());
    }
    let failure = record(records, data.first_failure_id())?;
    let failure_data =
        decode(failure)?.ok_or(RecoveryError("첫 실패가 복구 제어가 아닙니다"))?;
    if failure_data.first_failure_id() != failure.source().record_id()
        || failure_data.injection_id() != data.injection_id()
        || !matches!(failure_data.event(), DelegationRecoveryEvent::Failure { .. })
    {
        return Err(RecoveryError("복구가 원래 실패 계보를 잃었습니다"));
    }
    let contract = project(records, state)?.ok_or(RecoveryError("복구가 활성 상태가 아닙니다"))?;
    if contract.first_failure_id.as_deref() != Some(data.first_failure_id()) {
        return Err(RecoveryError("이 시도에서 다른 복구를 선택했습니다"));
    }
    let same_chain = history
        .iter()
        .filter(|(_, d)| d.first_failure_id() == data.first_failure_id())
        .collect::<Vec<_>>();
    if same_chain.iter().any(|(_, d)| d.event().name() == data.event().name()) {
        return Err(RecoveryError("복구 관측이 이미 있습니다. 정확한 재생만 허용합니다"));
    }
    match data.event() {
        DelegationRecoveryEvent::Reserve { return_id, judgment_id, correlation, .. } => {
            if !contract.actions.contains(&"reserve-cleanup") {
                return Err(RecoveryError("정리를 예약할 수 없습니다"));
            }
            callbacks::target(records, return_id, judgment_id, &injected)?;
            if history.iter().any(|(_, d)| matches!(d.event(), DelegationRecoveryEvent::Reserve { correlation: previous, .. } if previous == correlation)) {
                return Err(RecoveryError("정리 상관관계가 새 관계가 아닙니다"));
            }
        }
        DelegationRecoveryEvent::Pre { reservation_id, .. } => {
            if contract.cleanup.as_ref().map(|c| c.reservation_id.as_str()) != Some(reservation_id)
            {
                return Err(RecoveryError("정리 Pre가 사용됐거나 예약되지 않았습니다"));
            }
            callbacks::validate_callback(records, source, data)?;
        }
        DelegationRecoveryEvent::Post { .. } | DelegationRecoveryEvent::Stop { .. } => {
            if !matches!(
                contract.phase,
                "CleanupInFlight" | "CleanupEvidencePartial" | "RecoveryHalted"
            ) || !same_chain
                .iter()
                .any(|(_, d)| matches!(d.event(), DelegationRecoveryEvent::Pre { .. }))
            {
                return Err(RecoveryError("정리 콜백에 현재 사용된 예약이 없습니다"));
            }
            callbacks::validate_callback(records, source, data)?;
        }
        DelegationRecoveryEvent::Completion { reservation_id, post_id, stop_id, .. } => {
            if !contract.actions.contains(&"confirm-completion") {
                return Err(RecoveryError("두 정리 콜백 모두 필요합니다"));
            }
            for (id, name) in [(post_id, "post"), (stop_id, "stop")] {
                let selected = record(records, id)?;
                let selected = decode(selected)?
                    .ok_or(RecoveryError("완료가 정리 콜백이 아닌 콜백을 참조합니다"))?;
                if selected.first_failure_id() != data.first_failure_id()
                    || selected.event().name() != name
                    || callbacks::reservation_id(selected.event()) != Some(reservation_id)
                {
                    return Err(RecoveryError("네이티브 완료가 이 정리와 연결되지 않았습니다"));
                }
            }
        }
        DelegationRecoveryEvent::Halt { .. } => {
            if !contract.actions.contains(&"halt") {
                return Err(RecoveryError("복구가 이미 중지되거나 소진됐습니다"));
            }
        }
        DelegationRecoveryEvent::Failure { .. } => unreachable!(),
    }
    Ok(())
}

fn validate_failure(
    records: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    data: &DelegationRecoveryEvidence,
    history: &[(&StoredCanonicalSource, DelegationRecoveryEvidence)],
) -> RecoveryResult<()> {
    let DelegationRecoveryEvent::Failure { pre_id, call_id, tool, .. } = data.event() else {
        unreachable!()
    };
    if history.iter().any(|(_, d)| {
        d.injection_id() == data.injection_id()
            && matches!(d.event(), DelegationRecoveryEvent::Failure { .. })
    }) || has_success(records, data.injection_id())
    {
        return Err(RecoveryError(
            "생성에 이미 실패 또는 성공했을 수 있는 하위 담당 근거가 있습니다",
        ));
    }
    let pre = record(records, pre_id)?;
    let Some(PersistedCycleAction::DelegatedDispatch(action)) = pre.action() else {
        return Err(RecoveryError("생성 거부에는 실제 선택된 Pre가 필요합니다"));
    };
    if action.boundary().phase() != DelegatedDispatchPhase::PreToolUse
        || action.boundary().correlation().tool_use_id() != call_id
        || action.boundary().correlation().tool_name() != tool
        || pre.source().related_source_record_ids().first().map(String::as_str) != Some(data.injection_id())
        || pre.before_state() != CycleStateFingerprint::of(state)
    {
        return Err(RecoveryError("생성 오류가 선택된 호출 또는 시도와 다릅니다"));
    }
    if let Some(first_failure_id) =
        inherited_failure(records, &injection(records, data.injection_id())?.1)?
    {
        if data.first_failure_id() != first_failure_id {
            return Err(RecoveryError(
                "재생성 실패는 소진된 원래 복구를 보존해야 합니다",
            ));
        }
    } else if data.first_failure_id() != source.record_id() {
        return Err(RecoveryError("최초 생성 실패는 자신을 식별해야 합니다"));
    }
    Ok(())
}

fn inherited_failure(
    records: &[StoredCanonicalSource],
    injected: &CompleteDelegatedInjection,
) -> RecoveryResult<Option<String>> {
    let previous = record(records, injected.previous_judgment_record_id())?;
    if is_recovery_retry(previous) {
        return Ok(Some(Submission::decode(previous.source().payload())?.first_failure_id));
    }
    let Some(original) =
        crate::services::delegated_lifecycle_service::incomplete_injection_for_formal_retry(
            records, previous,
        )
        .map_err(|_| RecoveryError("대체된 복구 계보가 올바르지 않습니다"))?
    else {
        return Ok(None);
    };
    for row in records {
        if let Some(data) = decode(row)?
            && matches!(data.event(), DelegationRecoveryEvent::Failure { .. })
            && injection(records, data.injection_id())?.1 == original
        {
            return Ok(Some(data.first_failure_id().to_owned()));
        }
    }
    let position = records
        .iter()
        .position(|row| row.source().record_id() == previous.source().record_id())
        .ok_or(RecoveryError("대체 판단이 없습니다"))?;
    inherited_failure(&records[..position], &original)
}
