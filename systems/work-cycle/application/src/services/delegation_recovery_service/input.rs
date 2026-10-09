use serde::Deserialize;
use ody_domain::canonical_evidence::Sha256Digest;
use ody_domain::canonical_recovery::delegation::{
    DelegationRecoveryEvent, DelegationRecoveryEvidence,
};

use super::{RecoveryError, RecoveryResult};

pub(super) const SCHEMA: &str = "xavi-delegation-recovery-v1";

#[derive(Debug, Deserialize)]
pub(super) struct Submission {
    pub schema: String,
    pub first_failure_id: String,
    pub injection_id: String,
    #[serde(flatten)]
    pub action: Action,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub(super) enum Action {
    ObserveFailure {
        pre_id: String,
        call_id: String,
        tool: String,
        error: String,
        error_sha256: String,
        error_byte_length: u64,
        cause: String,
        rationale: String,
        observation: String,
    },
    ReserveCleanup {
        return_id: String,
        judgment_id: String,
        correlation: String,
        observation: String,
    },
    ConfirmCompletion {
        reservation_id: String,
        post_id: String,
        stop_id: String,
        observation: String,
    },
    Halt {
        rationale: String,
    },
    Retry {
        completion_id: String,
        rationale: String,
    },
}

impl Submission {
    pub(super) fn decode(raw: &[u8]) -> RecoveryResult<Self> {
        let value: Self = serde_json::from_slice(raw)
            .map_err(|_| RecoveryError("위임 복구 제출이 올바르지 않습니다"))?;
        if value.schema != SCHEMA
            || value.first_failure_id.trim().is_empty()
            || value.injection_id.trim().is_empty()
        {
            return Err(RecoveryError("위임 복구 스키마 또는 식별 정보가 올바르지 않습니다"));
        }
        Ok(value)
    }

    pub(super) fn projection(&self, raw: &[u8]) -> RecoveryResult<DelegationRecoveryEvidence> {
        let event = match &self.action {
            Action::ObserveFailure {
                pre_id,
                call_id,
                tool,
                error,
                error_sha256,
                error_byte_length,
                cause,
                rationale,
                observation,
            } => {
                if error.len() as u64 != *error_byte_length
                    || Sha256Digest::of_payload(error.as_bytes()).to_string() != *error_sha256
                {
                    return Err(RecoveryError(
                        "생성 오류 바이트가 선언된 해시 또는 길이와 다릅니다",
                    ));
                }
                DelegationRecoveryEvent::Failure {
                    pre_id: pre_id.clone(),
                    call_id: call_id.clone(),
                    tool: tool.clone(),
                    error: error.clone(),
                    cause: cause.clone(),
                    rationale: rationale.clone(),
                    observation: observation.clone(),
                }
            }
            Action::ReserveCleanup { return_id, judgment_id, correlation, observation } => {
                DelegationRecoveryEvent::Reserve {
                    return_id: return_id.clone(),
                    judgment_id: judgment_id.clone(),
                    correlation: correlation.clone(),
                    observation: observation.clone(),
                }
            }
            Action::ConfirmCompletion { reservation_id, post_id, stop_id, observation } => {
                DelegationRecoveryEvent::Completion {
                    reservation_id: reservation_id.clone(),
                    post_id: post_id.clone(),
                    stop_id: stop_id.clone(),
                    observation: observation.clone(),
                }
            }
            Action::Halt { rationale } => {
                DelegationRecoveryEvent::Halt { rationale: rationale.clone() }
            }
            Action::Retry { .. } => {
                return Err(RecoveryError("재시도에는 전용 판단 조건이 필요합니다"));
            }
        };
        DelegationRecoveryEvidence::new(
            self.first_failure_id.clone(),
            self.injection_id.clone(),
            Sha256Digest::of_payload(raw),
            event,
        )
        .map_err(|_| RecoveryError("위임 복구 조회 상태가 올바르지 않습니다"))
    }
}

pub(super) fn is_retry(raw: &[u8]) -> bool {
    Submission::decode(raw).is_ok_and(|value| matches!(value.action, Action::Retry { .. }))
}
