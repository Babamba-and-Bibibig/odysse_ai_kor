//! Manual JSON codec for immutable Stage 1 through Stage 8 token intervals.

use serde_json::{Map, Value};

use ody_application::ports::cycle_catalog_reader::CycleCatalogReadResult;
use ody_domain::canonical_cycle::{CanonicalStage, JudgmentKind};
use ody_domain::canonical_evidence::Sha256Digest;
use ody_domain::operational_token_usage::{
    OPERATIONAL_TOKEN_EXECUTION_INTERVALS_FORMAT_V1, OperationalThreadParent,
    OperationalTokenCheckpoint, OperationalTokenCheckpointBoundary,
    OperationalTokenCheckpointDelta, OperationalTokenExecutionInterval,
    OperationalTokenExecutionIntervals, OperationalTokenUsage,
    OperationalTokenUsageAttribution, OperationalTokenUsageTarget,
    OperationalTokenUsageUnavailableReason, OperationalTokenAggregationBasis,
};
use ody_domain::project_history::CanonicalAnchorV1;

use super::super::integrity;

pub(super) fn decode(value: &Value) -> CycleCatalogReadResult<OperationalTokenExecutionIntervals> {
    let object = require_object(value, "실행 구간")?;
    if require_string(object, "format_identifier")?
        != OPERATIONAL_TOKEN_EXECUTION_INTERVALS_FORMAT_V1
    {
        return Err(integrity("실행 구간 형식 식별자를 지원하지 않습니다"));
    }
    let logical_cycle_id = require_string(object, "logical_cycle_id")?;
    let encoded_clean_final = require_bool(object, "clean_final")?;
    let encoded_intervals = require_array(object, "intervals")?;
    let intervals = encoded_intervals
        .iter()
        .map(decode_interval)
        .collect::<CycleCatalogReadResult<Vec<_>>>()?;
    let decoded = OperationalTokenExecutionIntervals::new(logical_cycle_id, intervals)
        .map_err(domain_error)?;
    if decoded.clean_final() != encoded_clean_final {
        return Err(integrity(
            "실행 구간 clean_final이 검증된 도메인 값과 다릅니다",
        ));
    }
    Ok(decoded)
}

fn decode_interval(value: &Value) -> CycleCatalogReadResult<OperationalTokenExecutionInterval> {
    let object = require_object(value, "실행 구간")?;
    let sequence = require_u64(object, "sequence")?;
    let entry_stage = decode_stage(require_string(object, "entry_stage")?)?;
    let entry_anchor = decode_anchor(required(object, "entry_anchor")?)?;
    let cutoff_judgment = decode_judgment(require_string(object, "cutoff_judgment")?)?;
    let cutoff_anchor = decode_anchor(required(object, "cutoff_anchor")?)?;
    let availability = require_object(required(object, "availability")?, "availability")?;
    match require_string(availability, "status")? {
        "exact" => {
            let aggregate = decode_usage(required(availability, "aggregate")?)?;
            let failure_free = require_bool(availability, "failure_free")?;
            let attributions = require_array(availability, "attributions")?
                .iter()
                .map(decode_attribution)
                .collect::<CycleCatalogReadResult<Vec<_>>>()?;
            OperationalTokenExecutionInterval::exact(
                sequence,
                entry_stage,
                entry_anchor,
                cutoff_judgment,
                cutoff_anchor,
                aggregate,
                attributions,
                failure_free,
            )
            .map_err(domain_error)
        }
        "unavailable" => OperationalTokenExecutionInterval::unavailable(
            sequence,
            entry_stage,
            entry_anchor,
            cutoff_judgment,
            cutoff_anchor,
            decode_unavailable_reason(require_string(availability, "reason")?)?,
        )
        .map_err(domain_error),
        _ => Err(integrity("실행 구간 가용성 상태를 지원하지 않습니다")),
    }
}

fn decode_attribution(value: &Value) -> CycleCatalogReadResult<OperationalTokenUsageAttribution> {
    let object = require_object(value, "토큰 귀속")?;
    let target = decode_target(required(object, "target")?)?;
    let previous = match required(object, "previous_checkpoint")? {
        Value::Null => None,
        value => Some(decode_checkpoint(value)?),
    };
    let next = decode_checkpoint(required(object, "next_checkpoint")?)?;
    let encoded_usage = decode_usage(required(object, "usage")?)?;
    let delta = OperationalTokenCheckpointDelta::new(previous, next).map_err(domain_error)?;
    let attribution = OperationalTokenUsageAttribution::new(target, delta).map_err(domain_error)?;
    if attribution.usage() != encoded_usage {
        return Err(integrity(
            "토큰 귀속 사용량이 검증된 확인점 차이와 다릅니다",
        ));
    }
    Ok(attribution)
}

fn decode_target(value: &Value) -> CycleCatalogReadResult<OperationalTokenUsageTarget> {
    let object = require_object(value, "토큰 귀속 대상")?;
    match require_string(object, "kind")? {
        "root" => OperationalTokenUsageTarget::root(
            require_string(object, "runtime_session_id")?,
            require_string(object, "runtime_turn_id")?,
        )
        .map_err(domain_error),
        "child" => OperationalTokenUsageTarget::child(
            require_string(object, "root_runtime_session_id")?,
            require_string(object, "runtime_agent_id")?,
            require_string(object, "child_runtime_turn_id")?,
            require_string(object, "logical_task_name")?,
        )
        .map_err(domain_error),
        _ => Err(integrity("지원하지 않는 토큰 귀속 대상 종류입니다")),
    }
}

fn decode_checkpoint(value: &Value) -> CycleCatalogReadResult<OperationalTokenCheckpoint> {
    let object = require_object(value, "토큰 확인점")?;
    let parent = match required(object, "parent")? {
        Value::Null => None,
        value => {
            let parent = require_object(value, "토큰 확인점 상위 항목")?;
            Some(
                OperationalThreadParent::new(
                    require_string(parent, "thread_id")?,
                    require_string(parent, "task_name")?,
                )
                .map_err(domain_error)?,
            )
        }
    };
    let (basis, ordinal) = match object.get("aggregation_basis") {
        None if !object.contains_key("usage_record_ordinal") =>
            (OperationalTokenAggregationBasis::LegacyTokenCount, require_u64(object, "token_count_ordinal")?),
        Some(value) if !object.contains_key("token_count_ordinal") => {
            let basis = match value.as_str() {
                Some("legacy-token-count") => OperationalTokenAggregationBasis::LegacyTokenCount,
                Some("response-usage-including-compaction") => OperationalTokenAggregationBasis::ResponseUsageIncludingCompaction,
                _ => return Err(integrity("지원하지 않는 토큰 확인점 집계 기준입니다")),
            };
            (basis, require_u64(object, "usage_record_ordinal")?)
        }
        _ => return Err(integrity("토큰 확인점 순번이 집계 기준과 다릅니다")),
    };
    let boundary = OperationalTokenCheckpointBoundary::with_basis(
        require_string(object, "thread_id")?,
        parent,
        require_string(object, "runtime_turn_id")?,
        ordinal,
        basis,
    )
    .map_err(domain_error)?;
    OperationalTokenCheckpoint::new(
        boundary,
        require_u64(object, "record_end_byte_offset")?,
        decode_digest(require_string(object, "prefix_sha256")?)?,
        decode_usage(required(object, "cumulative_usage")?)?,
    )
    .map_err(domain_error)
}

fn decode_usage(value: &Value) -> CycleCatalogReadResult<OperationalTokenUsage> {
    let object = require_object(value, "토큰 사용량")?;
    OperationalTokenUsage::new(
        require_u64(object, "input")?,
        require_u64(object, "cached_input")?,
        require_u64(object, "cache_write_input")?,
        require_u64(object, "output")?,
        require_u64(object, "reasoning_output")?,
        require_u64(object, "total")?,
    )
    .map_err(domain_error)
}

pub(super) fn decode_anchor(value: &Value) -> CycleCatalogReadResult<CanonicalAnchorV1> {
    let object = require_object(value, "정식 기준점")?;
    let prefix_digest_version = u16::try_from(require_u64(object, "prefix_digest_version")?)
        .map_err(|_| integrity("정식 기준점의 이전 기록 해시 버전이 u16 범위를 초과합니다"))?;
    CanonicalAnchorV1::new(
        require_string(object, "record_id")?,
        require_u64(object, "cycle_order")?,
        decode_digest(require_string(object, "envelope_hash")?)?,
        decode_digest(require_string(object, "after_state_hash")?)?,
        prefix_digest_version,
        decode_digest(require_string(object, "prefix_digest")?)?,
    )
    .map_err(|error| integrity(format!("정식 기준점이 올바르지 않습니다: {error}")))
}

fn decode_stage(value: &str) -> CycleCatalogReadResult<CanonicalStage> {
    match value {
        "user-request" => Ok(CanonicalStage::UserRequest),
        "orchestra-plan" => Ok(CanonicalStage::OrchestraPlan),
        "user-approval" => Ok(CanonicalStage::UserApproval),
        "implementation-planning" => Ok(CanonicalStage::ImplementationPlanning),
        "implementation" => Ok(CanonicalStage::Implementation),
        "review" => Ok(CanonicalStage::Review),
        "correction" => Ok(CanonicalStage::Correction),
        "verification" => Ok(CanonicalStage::Verification),
        "report-close" => Ok(CanonicalStage::ReportClose),
        "final-report" => Ok(CanonicalStage::FinalReport),
        _ => Err(integrity("정식 단계 전송 값을 지원하지 않습니다")),
    }
}


fn decode_judgment(value: &str) -> CycleCatalogReadResult<JudgmentKind> {
    match value {
        "request-accepted" => Ok(JudgmentKind::RequestAccepted),
        "clarification-required" => Ok(JudgmentKind::ClarificationRequired),
        "interrupt-received" => Ok(JudgmentKind::InterruptReceived),
        "plan-ready-for-approval" => Ok(JudgmentKind::PlanReadyForApproval),
        "plan-revision-required" => Ok(JudgmentKind::PlanRevisionRequired),
        "approved" => Ok(JudgmentKind::Approved),
        "correction-requires-stage2" => Ok(JudgmentKind::CorrectionRequiresStage2),
        "accepted-for-codegen" => Ok(JudgmentKind::AcceptedForCodegen),
        "retry-planning" => Ok(JudgmentKind::RetryPlanning),
        "accepted-for-review" => Ok(JudgmentKind::AcceptedForReview),
        "retry-codegen" => Ok(JudgmentKind::RetryCodegen),
        "accepted-fix-list" => Ok(JudgmentKind::AcceptedFixList),
        "retry-review" => Ok(JudgmentKind::RetryReview),
        "accepted-for-test" => Ok(JudgmentKind::AcceptedForTest),
        "retry-correction" => Ok(JudgmentKind::RetryCorrection),
        "accepted-for-report" => Ok(JudgmentKind::AcceptedForReport),
        "retry-test" => Ok(JudgmentKind::RetryTest),
        "accepted-for-close-operations" => Ok(JudgmentKind::AcceptedForCloseOperations),
        "retry-report" => Ok(JudgmentKind::RetryReport),
        "rejected" => Ok(JudgmentKind::Rejected),
        "stage9-complete" => Ok(JudgmentKind::Stage9Complete),
        "stage9-incomplete" => Ok(JudgmentKind::Stage9Incomplete),
        "blocked" => Ok(JudgmentKind::Blocked),
        "failed" => Ok(JudgmentKind::Failed),
        "incomplete" => Ok(JudgmentKind::Incomplete),
        "interrupted-handoff-ready" => Ok(JudgmentKind::InterruptedHandoffReady),
        "final-close-ready" => Ok(JudgmentKind::FinalCloseReady),
        "user-terminated" => Ok(JudgmentKind::UserTerminated),
        "failure-terminated" => Ok(JudgmentKind::FailureTerminated),
        "verification-correction-required" => Ok(JudgmentKind::VerificationCorrectionRequired),
        "verification-plan-revision-required" => Ok(JudgmentKind::VerificationPlanRevisionRequired),
        "stage-transition-reviewed" => Ok(JudgmentKind::StageTransitionReviewed),
        _ => Err(integrity("정식 판단의 전송 형식 값을 지원하지 않습니다")),
    }
}


fn decode_unavailable_reason(
    value: &str,
) -> CycleCatalogReadResult<OperationalTokenUsageUnavailableReason> {
    match value {
        "source-unavailable" => Ok(OperationalTokenUsageUnavailableReason::SourceUnavailable),
        "exact-checkpoint-unavailable" => {
            Ok(OperationalTokenUsageUnavailableReason::ExactCheckpointUnavailable)
        }
        "indistinct-checkpoint-boundary" => {
            Ok(OperationalTokenUsageUnavailableReason::IndistinctCheckpointBoundary)
        }
        _ => Err(integrity("토큰 사용량 미제공 사유를 지원하지 않습니다")),
    }
}

fn decode_digest(value: &str) -> CycleCatalogReadResult<Sha256Digest> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(integrity("SHA-256 해시가 정확한 소문자 16진수가 아닙니다"));
    }
    if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(integrity("SHA-256 해시가 정확한 소문자 16진수가 아닙니다"));
    }
    let mut bytes = [0_u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = hex_digit(pair[0])?;
        let low = hex_digit(pair[1])?;
        bytes[index] = (high << 4) | low;
    }
    Sha256Digest::try_from_slice(&bytes)
        .map_err(|error| integrity(format!("SHA-256 해시가 올바르지 않습니다: {error}")))
}

fn hex_digit(value: u8) -> CycleCatalogReadResult<u8> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err(integrity("SHA-256 해시에 16진수가 아닌 바이트가 있습니다")),
    }
}

fn required<'a>(object: &'a Map<String, Value>, field: &str) -> CycleCatalogReadResult<&'a Value> {
    object
        .get(field)
        .ok_or_else(|| integrity(format!("실행 구간 JSON에 {field}가 없습니다")))
}

fn require_object<'a>(value: &'a Value, field: &str) -> CycleCatalogReadResult<&'a Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| integrity(format!("{field}가 JSON 객체가 아닙니다")))
}

fn require_array<'a>(object: &'a Map<String, Value>, field: &str) -> CycleCatalogReadResult<&'a Vec<Value>> {
    required(object, field)?
        .as_array()
        .ok_or_else(|| integrity(format!("{field}가 JSON 배열이 아닙니다")))
}

fn require_string<'a>(object: &'a Map<String, Value>, field: &str) -> CycleCatalogReadResult<&'a str> {
    required(object, field)?
        .as_str()
        .ok_or_else(|| integrity(format!("{field}가 JSON 문자열이 아닙니다")))
}

fn require_u64(object: &Map<String, Value>, field: &str) -> CycleCatalogReadResult<u64> {
    required(object, field)?
        .as_u64()
        .ok_or_else(|| integrity(format!("{field}가 JSON u64가 아닙니다")))
}

fn require_bool(object: &Map<String, Value>, field: &str) -> CycleCatalogReadResult<bool> {
    required(object, field)?
        .as_bool()
        .ok_or_else(|| integrity(format!("{field}가 JSON 불리언이 아닙니다")))
}

fn domain_error(error: impl std::fmt::Display) -> ody_application::ports::cycle_catalog_reader::CycleCatalogReadError {
    integrity(format!("실행 구간 도메인 검증 실패: {error}"))
}
