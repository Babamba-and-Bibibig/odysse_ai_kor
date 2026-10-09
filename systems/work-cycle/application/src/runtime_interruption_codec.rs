//! Exact v1 binary compatibility for historical runtime interruption checkpoints.

use ody_domain::canonical_cycle::CanonicalStage;
use ody_domain::canonical_evidence::Sha256Digest;

use crate::runtime_interruption_checkpoint::{
    DelegatedStageRuntimeRecoveryPhase, RuntimeInterruptionCheckpoint,
    RuntimeInterruptionCheckpointError, RuntimeInterruptionCheckpointInput,
    RuntimeInterruptionClass, RuntimeParentContext,
};

const MAGIC: &[u8; 4] = b"XRI1";

pub(crate) fn encode(checkpoint: &RuntimeInterruptionCheckpoint) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(MAGIC);
    encode_bytes(&mut output, checkpoint.cycle_id.as_bytes());
    encode_bytes(&mut output, checkpoint.repository_root.as_bytes());
    encode_bytes(&mut output, checkpoint.dispatch_id.as_bytes());
    encode_bytes(&mut output, checkpoint.injection_record_id.as_bytes());
    output.push(checkpoint.stage.number());
    output.push(phase_code(checkpoint.recovery_phase));
    output.push(class_code(checkpoint.interruption_class));
    output.extend_from_slice(&checkpoint.deadline_unix_millis.to_be_bytes());
    output.extend_from_slice(&checkpoint.retry_count.to_be_bytes());
    encode_bytes(&mut output, checkpoint.last_error.as_bytes());
    encode_bytes(&mut output, &checkpoint.exact_checkpoint);
    output.extend_from_slice(checkpoint.exact_checkpoint_digest.as_bytes());
    encode_bytes(&mut output, checkpoint.context.runtime_session_id.as_bytes());
    encode_bytes(&mut output, checkpoint.context.parent_runtime_turn_id.as_bytes());
    encode_bytes(&mut output, checkpoint.context.captured_at.as_bytes());
    output
}

pub(crate) fn decode(
    bytes: &[u8],
) -> Result<RuntimeInterruptionCheckpoint, RuntimeInterruptionCheckpointError> {
    let mut reader = Reader::new(bytes);
    if reader.read_exact(4)? != MAGIC {
        return Err(RuntimeInterruptionCheckpointError::InvalidEncoding);
    }
    let cycle_id = reader.read_string()?;
    let repository_root = reader.read_string()?;
    let dispatch_id = reader.read_string()?;
    let injection_record_id = reader.read_string()?;
    let stage = stage_from_code(reader.read_u8()?)?;
    let recovery_phase = phase_from_code(reader.read_u8()?)?;
    let interruption_class = class_from_code(reader.read_u8()?)?;
    let deadline_unix_millis = reader.read_u64()?;
    let retry_count = reader.read_u32()?;
    let last_error = reader.read_string()?;
    let exact_checkpoint = reader.read_bytes()?;
    let exact_checkpoint_digest = Sha256Digest::try_from_slice(reader.read_exact(32)?)
        .map_err(|_| RuntimeInterruptionCheckpointError::InvalidEncoding)?;
    let context = RuntimeParentContext {
        runtime_session_id: reader.read_string()?,
        parent_runtime_turn_id: reader.read_string()?,
        captured_at: reader.read_string()?,
    };
    if !reader.is_finished() {
        return Err(RuntimeInterruptionCheckpointError::InvalidEncoding);
    }
    RuntimeInterruptionCheckpoint::new(RuntimeInterruptionCheckpointInput {
        cycle_id,
        repository_root,
        dispatch_id,
        injection_record_id,
        stage,
        recovery_phase,
        interruption_class,
        deadline_unix_millis,
        retry_count,
        last_error,
        exact_checkpoint,
        exact_checkpoint_digest,
        context,
    })
}

const fn phase_code(phase: DelegatedStageRuntimeRecoveryPhase) -> u8 {
    match phase {
        DelegatedStageRuntimeRecoveryPhase::DispatchReserved => 1,
        DelegatedStageRuntimeRecoveryPhase::DispatchPreObserved => 2,
        DelegatedStageRuntimeRecoveryPhase::RuntimeStartedAwaitingPost => 3,
        DelegatedStageRuntimeRecoveryPhase::DispatchPostObserved => 4,
        DelegatedStageRuntimeRecoveryPhase::RuntimeBound => 5,
        DelegatedStageRuntimeRecoveryPhase::EarlyStopReceivedAwaitingPost => 6,
        DelegatedStageRuntimeRecoveryPhase::FollowupPending => 7,
    }
}

fn phase_from_code(
    code: u8,
) -> Result<DelegatedStageRuntimeRecoveryPhase, RuntimeInterruptionCheckpointError> {
    match code {
        1 => Ok(DelegatedStageRuntimeRecoveryPhase::DispatchReserved),
        2 => Ok(DelegatedStageRuntimeRecoveryPhase::DispatchPreObserved),
        3 => Ok(DelegatedStageRuntimeRecoveryPhase::RuntimeStartedAwaitingPost),
        4 => Ok(DelegatedStageRuntimeRecoveryPhase::DispatchPostObserved),
        5 => Ok(DelegatedStageRuntimeRecoveryPhase::RuntimeBound),
        6 => Ok(DelegatedStageRuntimeRecoveryPhase::EarlyStopReceivedAwaitingPost),
        7 => Ok(DelegatedStageRuntimeRecoveryPhase::FollowupPending),
        _ => Err(RuntimeInterruptionCheckpointError::InvalidEncoding),
    }
}

const fn class_code(class: RuntimeInterruptionClass) -> u8 {
    match class {
        RuntimeInterruptionClass::DeadlineExceeded => 1,
        RuntimeInterruptionClass::RootProcessExited => 2,
        RuntimeInterruptionClass::ChildProcessExited => 3,
    }
}

fn class_from_code(
    code: u8,
) -> Result<RuntimeInterruptionClass, RuntimeInterruptionCheckpointError> {
    match code {
        1 => Ok(RuntimeInterruptionClass::DeadlineExceeded),
        2 => Ok(RuntimeInterruptionClass::RootProcessExited),
        3 => Ok(RuntimeInterruptionClass::ChildProcessExited),
        _ => Err(RuntimeInterruptionCheckpointError::InvalidEncoding),
    }
}

fn stage_from_code(code: u8) -> Result<CanonicalStage, RuntimeInterruptionCheckpointError> {
    match code {
        4 => Ok(CanonicalStage::ImplementationPlanning),
        5 => Ok(CanonicalStage::Implementation),
        6 => Ok(CanonicalStage::Review),
        7 => Ok(CanonicalStage::Correction),
        8 => Ok(CanonicalStage::Verification),
        9 => Ok(CanonicalStage::ReportClose),
        _ => Err(RuntimeInterruptionCheckpointError::InvalidEncoding),
    }
}

fn encode_bytes(output: &mut Vec<u8>, value: &[u8]) {
    let length = u64::try_from(value.len()).expect("확인점 필드 길이가 u64 범위에 들어갑니다");
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
}

struct Reader<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }

    fn read_exact(
        &mut self,
        length: usize,
    ) -> Result<&'a [u8], RuntimeInterruptionCheckpointError> {
        let end = self
            .cursor
            .checked_add(length)
            .ok_or(RuntimeInterruptionCheckpointError::InvalidEncoding)?;
        let value = self
            .bytes
            .get(self.cursor..end)
            .ok_or(RuntimeInterruptionCheckpointError::InvalidEncoding)?;
        self.cursor = end;
        Ok(value)
    }

    fn read_u8(&mut self) -> Result<u8, RuntimeInterruptionCheckpointError> {
        self.read_exact(1)?
            .first()
            .copied()
            .ok_or(RuntimeInterruptionCheckpointError::InvalidEncoding)
    }

    fn read_u32(&mut self) -> Result<u32, RuntimeInterruptionCheckpointError> {
        let bytes = self
            .read_exact(4)?
            .try_into()
            .map_err(|_| RuntimeInterruptionCheckpointError::InvalidEncoding)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn read_u64(&mut self) -> Result<u64, RuntimeInterruptionCheckpointError> {
        let bytes = self
            .read_exact(8)?
            .try_into()
            .map_err(|_| RuntimeInterruptionCheckpointError::InvalidEncoding)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>, RuntimeInterruptionCheckpointError> {
        let length = usize::try_from(self.read_u64()?)
            .map_err(|_| RuntimeInterruptionCheckpointError::InvalidEncoding)?;
        Ok(self.read_exact(length)?.to_vec())
    }

    fn read_string(&mut self) -> Result<String, RuntimeInterruptionCheckpointError> {
        String::from_utf8(self.read_bytes()?)
            .map_err(|_| RuntimeInterruptionCheckpointError::InvalidEncoding)
    }

    const fn is_finished(&self) -> bool {
        self.cursor == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_checkpoint_round_trips_and_rejects_trailing_bytes() {
        let exact_checkpoint = b"exact provider checkpoint".to_vec();
        let checkpoint = RuntimeInterruptionCheckpoint::new(RuntimeInterruptionCheckpointInput {
            cycle_id: "cycle-one".to_owned(),
            repository_root: "/canonical/repository".to_owned(),
            dispatch_id: "dispatch-one".to_owned(),
            injection_record_id: "injection-one".to_owned(),
            stage: CanonicalStage::Implementation,
            recovery_phase: DelegatedStageRuntimeRecoveryPhase::RuntimeBound,
            interruption_class: RuntimeInterruptionClass::DeadlineExceeded,
            deadline_unix_millis: 42,
            retry_count: 1,
            last_error: "recorded timeout".to_owned(),
            exact_checkpoint_digest: Sha256Digest::of_payload(&exact_checkpoint),
            exact_checkpoint,
            context: RuntimeParentContext {
                runtime_session_id: "session-one".to_owned(),
                parent_runtime_turn_id: "turn-one".to_owned(),
                captured_at: "captured-one".to_owned(),
            },
        })
        .unwrap();
        let encoded = checkpoint.encode();
        assert_eq!(RuntimeInterruptionCheckpoint::decode(&encoded).unwrap(), checkpoint);
        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(
            RuntimeInterruptionCheckpoint::decode(&trailing),
            Err(RuntimeInterruptionCheckpointError::InvalidEncoding)
        );
    }
}
