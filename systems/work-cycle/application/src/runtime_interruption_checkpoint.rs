//! Provider-neutral historical checkpoint retained without a runtime execution port.

use std::fmt;

use ody_domain::canonical_cycle::CanonicalStage;
use ody_domain::canonical_evidence::Sha256Digest;

use crate::runtime_interruption_codec;

/// Root runtime correlation decoded from a historical interruption boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuntimeParentContext {
    /// Durable provider session identity.
    pub(crate) runtime_session_id: String,
    /// Durable parent turn identity.
    pub(crate) parent_runtime_turn_id: String,
    /// Exact capture timestamp.
    pub(crate) captured_at: String,
}

/// Provider-neutral class decoded from one historical interruption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimeInterruptionClass {
    /// The recorded deadline expired.
    DeadlineExceeded,
    /// The root provider process was recorded exited.
    RootProcessExited,
    /// The delegated child process was recorded exited.
    ChildProcessExited,
}

/// Durable delegated phase decoded from a historical interruption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DelegatedStageRuntimeRecoveryPhase {
    /// Injection was durable before dispatch observation.
    DispatchReserved,
    /// Selected Pre was durable.
    DispatchPreObserved,
    /// Child Start was durable while Post remained pending.
    RuntimeStartedAwaitingPost,
    /// Child Stop was durable while Post remained pending.
    EarlyStopReceivedAwaitingPost,
    /// Selected Pre/Post were durable while Start remained pending.
    DispatchPostObserved,
    /// Runtime identity was bound while return remained pending.
    RuntimeBound,
    /// A reviewed followup has not produced its next final return.
    FollowupPending,
}

/// Internal decode input for one exact historical interruption checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuntimeInterruptionCheckpointInput {
    /// Cycle identity.
    pub(crate) cycle_id: String,
    /// Canonical repository root.
    pub(crate) repository_root: String,
    /// Dispatch identity.
    pub(crate) dispatch_id: String,
    /// Injection source identity.
    pub(crate) injection_record_id: String,
    /// Interrupted canonical stage.
    pub(crate) stage: CanonicalStage,
    /// Recorded durable phase.
    pub(crate) recovery_phase: DelegatedStageRuntimeRecoveryPhase,
    /// Recorded interruption class.
    pub(crate) interruption_class: RuntimeInterruptionClass,
    /// Recorded deadline in Unix milliseconds.
    pub(crate) deadline_unix_millis: u64,
    /// One-based retry count.
    pub(crate) retry_count: u32,
    /// Exact retained error text.
    pub(crate) last_error: String,
    /// Exact provider checkpoint bytes.
    pub(crate) exact_checkpoint: Vec<u8>,
    /// Digest of `exact_checkpoint`.
    pub(crate) exact_checkpoint_digest: Sha256Digest,
    /// Root correlation at interruption.
    pub(crate) context: RuntimeParentContext,
}

/// Validated read-only historical interruption checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuntimeInterruptionCheckpoint {
    pub(crate) cycle_id: String,
    pub(crate) repository_root: String,
    pub(crate) dispatch_id: String,
    pub(crate) injection_record_id: String,
    pub(crate) stage: CanonicalStage,
    pub(crate) recovery_phase: DelegatedStageRuntimeRecoveryPhase,
    pub(crate) interruption_class: RuntimeInterruptionClass,
    pub(crate) deadline_unix_millis: u64,
    pub(crate) retry_count: u32,
    pub(crate) last_error: String,
    pub(crate) exact_checkpoint: Vec<u8>,
    pub(crate) exact_checkpoint_digest: Sha256Digest,
    pub(crate) context: RuntimeParentContext,
}

impl RuntimeInterruptionCheckpoint {
    /// Validates and seals one exact checkpoint.
    ///
    /// # Errors
    ///
    /// Returns an error when a required field or checkpoint digest is invalid.
    pub(crate) fn new(
        input: RuntimeInterruptionCheckpointInput,
    ) -> Result<Self, RuntimeInterruptionCheckpointError> {
        for (field, value) in [
            ("cycle_id", input.cycle_id.as_str()),
            ("repository_root", input.repository_root.as_str()),
            ("dispatch_id", input.dispatch_id.as_str()),
            ("injection_record_id", input.injection_record_id.as_str()),
            ("last_error", input.last_error.as_str()),
            ("runtime_session_id", input.context.runtime_session_id.as_str()),
            ("parent_runtime_turn_id", input.context.parent_runtime_turn_id.as_str()),
            ("captured_at", input.context.captured_at.as_str()),
        ] {
            validate_text(field, value)?;
        }
        if !matches!(
            input.stage,
            CanonicalStage::ImplementationPlanning
                | CanonicalStage::Implementation
                | CanonicalStage::Review
                | CanonicalStage::Correction
                | CanonicalStage::Verification
                | CanonicalStage::ReportClose
        ) {
            return Err(RuntimeInterruptionCheckpointError::InvalidField("stage"));
        }
        if input.deadline_unix_millis == 0 {
            return Err(RuntimeInterruptionCheckpointError::InvalidField("deadline_unix_millis"));
        }
        if input.retry_count == 0 {
            return Err(RuntimeInterruptionCheckpointError::InvalidField("retry_count"));
        }
        if input.exact_checkpoint.is_empty() {
            return Err(RuntimeInterruptionCheckpointError::InvalidField("exact_checkpoint"));
        }
        if Sha256Digest::of_payload(&input.exact_checkpoint) != input.exact_checkpoint_digest {
            return Err(RuntimeInterruptionCheckpointError::DigestMismatch);
        }
        Ok(Self {
            cycle_id: input.cycle_id,
            repository_root: input.repository_root,
            dispatch_id: input.dispatch_id,
            injection_record_id: input.injection_record_id,
            stage: input.stage,
            recovery_phase: input.recovery_phase,
            interruption_class: input.interruption_class,
            deadline_unix_millis: input.deadline_unix_millis,
            retry_count: input.retry_count,
            last_error: input.last_error,
            exact_checkpoint: input.exact_checkpoint,
            exact_checkpoint_digest: input.exact_checkpoint_digest,
            context: input.context,
        })
    }

    /// Returns the cycle identity.
    #[must_use]
    pub(crate) fn cycle_id(&self) -> &str {
        &self.cycle_id
    }

    /// Returns the dispatch identity.
    #[must_use]
    pub(crate) fn dispatch_id(&self) -> &str {
        &self.dispatch_id
    }

    /// Returns the injection source identity.
    #[must_use]
    pub(crate) fn injection_record_id(&self) -> &str {
        &self.injection_record_id
    }

    /// Returns the canonical stage.
    #[must_use]
    pub(crate) const fn stage(&self) -> CanonicalStage {
        self.stage
    }

    /// Returns the recorded durable phase.
    #[must_use]
    pub(crate) const fn recovery_phase(&self) -> DelegatedStageRuntimeRecoveryPhase {
        self.recovery_phase
    }

    /// Returns the recorded interruption class.
    #[must_use]
    pub(crate) const fn interruption_class(&self) -> RuntimeInterruptionClass {
        self.interruption_class
    }

    /// Returns the recorded deadline.
    #[must_use]
    pub(crate) const fn deadline_unix_millis(&self) -> u64 {
        self.deadline_unix_millis
    }

    /// Returns the one-based retry count.
    #[must_use]
    pub(crate) const fn retry_count(&self) -> u32 {
        self.retry_count
    }

    /// Returns the retained error text.
    #[must_use]
    pub(crate) fn last_error(&self) -> &str {
        &self.last_error
    }

    /// Returns the verified checkpoint digest.
    #[must_use]
    pub(crate) const fn exact_checkpoint_digest(&self) -> Sha256Digest {
        self.exact_checkpoint_digest
    }

    /// Returns the root runtime correlation.
    #[must_use]
    pub(crate) const fn context(&self) -> &RuntimeParentContext {
        &self.context
    }

    /// Encodes the exact historical v1 representation.
    #[must_use]
    pub(crate) fn encode(&self) -> Vec<u8> {
        runtime_interruption_codec::encode(self)
    }

    /// Decodes and revalidates the exact historical v1 representation.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed bytes or a failed checkpoint invariant.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, RuntimeInterruptionCheckpointError> {
        runtime_interruption_codec::decode(bytes)
    }
}

/// Failure to construct or decode a historical checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RuntimeInterruptionCheckpointError {
    /// A required field is invalid.
    InvalidField(&'static str),
    /// Exact checkpoint bytes differ from their digest.
    DigestMismatch,
    /// Bytes do not conform to the v1 codec.
    InvalidEncoding,
}

impl fmt::Display for RuntimeInterruptionCheckpointError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField(field) => write!(formatter, "invalid checkpoint field: {field}"),
            Self::DigestMismatch => formatter.write_str("checkpoint digest mismatch"),
            Self::InvalidEncoding => formatter.write_str("invalid checkpoint v1 encoding"),
        }
    }
}

impl std::error::Error for RuntimeInterruptionCheckpointError {}

fn validate_text(
    field: &'static str,
    value: &str,
) -> Result<(), RuntimeInterruptionCheckpointError> {
    if value.trim().is_empty() || value.contains('\0') {
        Err(RuntimeInterruptionCheckpointError::InvalidField(field))
    } else {
        Ok(())
    }
}
