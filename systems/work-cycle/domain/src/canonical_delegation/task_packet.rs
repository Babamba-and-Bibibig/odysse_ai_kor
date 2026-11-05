use std::fmt;

use crate::canonical_cycle::{CanonicalStage, NextDecision};
use crate::canonical_evidence::CanonicalRole;

/// Maximum UTF-8 byte length of one current V1 string field.
pub const DELEGATED_TASK_PACKET_V1_MAX_FIELD_BYTES: usize = 16_384;

/// Maximum aggregate UTF-8 byte length of the current 24 V1 string fields.
pub const DELEGATED_TASK_PACKET_V1_MAX_PACKET_BYTES: usize = 131_072;

/// Caller-declared status of one delegated task string candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegatedTaskContentCandidateV1 {
    /// Actual task content materialized in the packet.
    Materialized(String),
    /// An external source reference without materialized task content.
    SourceReferenceOnly(String),
}

impl DelegatedTaskContentCandidateV1 {
    /// Returns the exact candidate text without normalization.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Materialized(content) | Self::SourceReferenceOnly(content) => content,
        }
    }
}

/// One of the four required delegated task-contract sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DelegatedTaskContractKind {
    /// Active-stage role identity and its exact execution boundary.
    Role,
    /// Purpose, concrete stage work, output, and success criteria.
    PurposeWork,
    /// Context and existing canonical source identities required by the work.
    RequiredContext,
    /// Architecture, structure, caution, and stop prohibitions.
    Prohibition,
}

impl DelegatedTaskContractKind {
    /// Returns the exact top-level packet field path for this contract.
    #[must_use]
    pub const fn field_path(self) -> &'static str {
        match self {
            Self::Role => "role",
            Self::PurposeWork => "purpose_work",
            Self::RequiredContext => "required_context",
            Self::Prohibition => "prohibition",
        }
    }
}

impl fmt::Display for DelegatedTaskContractKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Role => "role",
            Self::PurposeWork => "purpose/work",
            Self::RequiredContext => "required context",
            Self::Prohibition => "prohibition",
        })
    }
}

/// Typed validation failure for a delegated task packet.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DelegatedTaskPacketValidationError {
    /// One of the four required contracts was not supplied.
    MissingContract {
        /// Exact contract or leaf field path identified by this validation error.
        field_path: &'static str,
    },
    /// One exact field's actual content was blank.
    BlankField {
        /// Exact contract or leaf field path identified by this validation error.
        field_path: &'static str,
    },
    /// One exact field's actual content contained a NUL byte.
    NulByte {
        /// Exact contract or leaf field path identified by this validation error.
        field_path: &'static str,
    },
    /// One exact field was declared as an external source reference only.
    SourceReferenceOnly {
        /// Exact contract or leaf field path identified by this validation error.
        field_path: &'static str,
    },
    /// One exact execution-policy field did not match its required fixed value.
    FixedValueMismatch {
        /// Exact contract or leaf field path identified by this validation error.
        field_path: &'static str,
    },
    /// One exact field exceeded its allowed UTF-8 byte length.
    FieldTooLarge {
        /// Exact contract or leaf field path identified by this validation error.
        field_path: &'static str,
        /// Actual UTF-8 byte count of the single field.
        actual_bytes: usize,
    },
    /// The current string payload first exceeded its aggregate limit at one exact field.
    PacketTooLarge {
        /// Exact contract or leaf field path identified by this validation error.
        field_path: &'static str,
        /// Cumulative packet UTF-8 byte count including this field.
        actual_bytes: usize,
    },
}

impl DelegatedTaskPacketValidationError {
    /// Returns the exact top-level or leaf field path that failed validation.
    #[must_use]
    pub const fn field_path(&self) -> &'static str {
        match self {
            Self::MissingContract { field_path }
            | Self::BlankField { field_path }
            | Self::NulByte { field_path }
            | Self::SourceReferenceOnly { field_path }
            | Self::FixedValueMismatch { field_path }
            | Self::FieldTooLarge { field_path, .. }
            | Self::PacketTooLarge { field_path, .. } => field_path,
        }
    }
}

impl fmt::Display for DelegatedTaskPacketValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingContract { field_path } => {
                write!(formatter, "delegated task field {field_path} is missing")
            }
            Self::BlankField { field_path } => {
                write!(formatter, "delegated task field {field_path} is blank")
            }
            Self::NulByte { field_path } => {
                write!(formatter, "delegated task field {field_path} contains NUL")
            }
            Self::SourceReferenceOnly { field_path } => write!(
                formatter,
                "delegated task field {field_path} contains only a source reference"
            ),
            Self::FixedValueMismatch { field_path } => write!(
                formatter,
                "delegated task field {field_path} does not match its required fixed value"
            ),
            Self::FieldTooLarge { field_path, actual_bytes } => write!(
                formatter,
                "delegated task field {field_path} is {actual_bytes} UTF-8 bytes; maximum is {DELEGATED_TASK_PACKET_V1_MAX_FIELD_BYTES}"
            ),
            Self::PacketTooLarge { field_path, actual_bytes } => write!(
                formatter,
                "delegated task payload first exceeds {DELEGATED_TASK_PACKET_V1_MAX_PACKET_BYTES} UTF-8 bytes at {field_path} ({actual_bytes} bytes)"
            ),
        }
    }
}

impl std::error::Error for DelegatedTaskPacketValidationError {}

/// Active delegated role and exact current-stage boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedRoleContractV1 {
    /// Active delegated stage.
    pub active_stage: CanonicalStage,
    /// Exact role selected for the active stage.
    pub target_role: CanonicalRole,
    /// Registered role-starter path.
    pub role_starter_path: DelegatedTaskContentCandidateV1,
    /// SHA-256 over the exact registered role-starter content bytes.
    pub role_starter_content_digest: crate::canonical_evidence::Sha256Digest,
    /// Exact instruction that requires reading the registered role starter.
    pub role_starter_read_instruction: DelegatedTaskContentCandidateV1,
    /// Exact delegated model execution policy.
    pub model: DelegatedTaskContentCandidateV1,
    /// Exact delegated reasoning-effort execution policy.
    pub reasoning_effort: DelegatedTaskContentCandidateV1,
    /// Exact delegated context-fork execution policy.
    pub fork_turns: DelegatedTaskContentCandidateV1,
    /// Harness-owned logical delegated-agent identity.
    pub logical_agent_id: DelegatedTaskContentCandidateV1,
    /// Exact current-stage-only execution boundary.
    pub current_stage_boundary: DelegatedTaskContentCandidateV1,
}

/// Exact delegated purpose, work, output, and success criteria.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedPurposeWorkContractV1 {
    /// Exact delegated purpose.
    pub purpose: DelegatedTaskContentCandidateV1,
    /// Concrete current-stage work input.
    pub stage_work_input: DelegatedTaskContentCandidateV1,
    /// Exact expected output before correlation rendering.
    pub expected_output: DelegatedTaskContentCandidateV1,
    /// Exact success criteria.
    pub success_criteria: DelegatedTaskContentCandidateV1,
}

/// Exact context and canonical source identities required by the delegated work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedRequiredContextContractV1 {
    /// Exact selected relevant context.
    pub relevant_context: DelegatedTaskContentCandidateV1,
    /// Exact concrete work information.
    pub work_information: DelegatedTaskContentCandidateV1,
    /// Exact approved orchestra plan.
    pub orchestra_plan: DelegatedTaskContentCandidateV1,
    /// Exact orchestra-plan revision.
    pub orchestra_plan_revision: DelegatedTaskContentCandidateV1,
    /// Exact user-approved scope.
    pub approved_scope: DelegatedTaskContentCandidateV1,
    /// Exact attempt-specific key information.
    pub key_information: DelegatedTaskContentCandidateV1,
    /// Approval evidence record identity.
    pub approval_evidence_record_id: DelegatedTaskContentCandidateV1,
    /// Orchestra-plan record identity.
    pub orchestra_plan_record_id: DelegatedTaskContentCandidateV1,
    /// Previous judgment record identity.
    pub previous_judgment_record_id: DelegatedTaskContentCandidateV1,
    /// Exact next decision carried by the previous judgment.
    pub previous_next_decision: NextDecision,
}

/// Exact constraints, cautions, and stop criteria that prohibit out-of-scope work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedProhibitionContractV1 {
    /// Exact inward-dependency constraint.
    pub architecture_constraints: DelegatedTaskContentCandidateV1,
    /// Exact existing-structure preservation constraint.
    pub existing_structure_constraints: DelegatedTaskContentCandidateV1,
    /// Exact attempt-specific cautions.
    pub cautions: DelegatedTaskContentCandidateV1,
    /// Exact stop or failure criteria.
    pub stop_criteria: DelegatedTaskContentCandidateV1,
}

/// Complete V1 delegated task packet with all four validated contracts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedTaskPacketV1 {
    role: DelegatedRoleContractV1,
    purpose_work: DelegatedPurposeWorkContractV1,
    required_context: DelegatedRequiredContextContractV1,
    prohibition: DelegatedProhibitionContractV1,
}

impl DelegatedTaskPacketV1 {
    /// Creates and validates a packet from all four required contracts.
    ///
    /// # Errors
    ///
    /// Returns a typed error when a contract is missing, a candidate is blank, contains NUL, is
    /// declared source-reference-only, violates a fixed execution value, or exceeds the per-field
    /// or aggregate UTF-8 byte limit.
    pub fn new(
        role: Option<DelegatedRoleContractV1>,
        purpose_work: Option<DelegatedPurposeWorkContractV1>,
        required_context: Option<DelegatedRequiredContextContractV1>,
        prohibition: Option<DelegatedProhibitionContractV1>,
    ) -> Result<Self, DelegatedTaskPacketValidationError> {
        let role = role.ok_or(DelegatedTaskPacketValidationError::MissingContract {
            field_path: DelegatedTaskContractKind::Role.field_path(),
        })?;
        let purpose_work =
            purpose_work.ok_or(DelegatedTaskPacketValidationError::MissingContract {
                field_path: DelegatedTaskContractKind::PurposeWork.field_path(),
            })?;
        let required_context =
            required_context.ok_or(DelegatedTaskPacketValidationError::MissingContract {
                field_path: DelegatedTaskContractKind::RequiredContext.field_path(),
            })?;
        let prohibition =
            prohibition.ok_or(DelegatedTaskPacketValidationError::MissingContract {
                field_path: DelegatedTaskContractKind::Prohibition.field_path(),
            })?;

        let mut packet_bytes = 0;
        for (field_path, candidate) in [
            ("role.role_starter_path", &role.role_starter_path),
            ("role.role_starter_read_instruction", &role.role_starter_read_instruction),
            ("role.model", &role.model),
            ("role.reasoning_effort", &role.reasoning_effort),
            ("role.fork_turns", &role.fork_turns),
            ("role.logical_agent_id", &role.logical_agent_id),
            ("role.current_stage_boundary", &role.current_stage_boundary),
            ("purpose_work.purpose", &purpose_work.purpose),
            ("purpose_work.stage_work_input", &purpose_work.stage_work_input),
            ("purpose_work.expected_output", &purpose_work.expected_output),
            ("purpose_work.success_criteria", &purpose_work.success_criteria),
            ("required_context.relevant_context", &required_context.relevant_context),
            ("required_context.work_information", &required_context.work_information),
            ("required_context.orchestra_plan", &required_context.orchestra_plan),
            ("required_context.orchestra_plan_revision", &required_context.orchestra_plan_revision),
            ("required_context.approved_scope", &required_context.approved_scope),
            ("required_context.key_information", &required_context.key_information),
            (
                "required_context.approval_evidence_record_id",
                &required_context.approval_evidence_record_id,
            ),
            (
                "required_context.orchestra_plan_record_id",
                &required_context.orchestra_plan_record_id,
            ),
            (
                "required_context.previous_judgment_record_id",
                &required_context.previous_judgment_record_id,
            ),
            ("prohibition.architecture_constraints", &prohibition.architecture_constraints),
            (
                "prohibition.existing_structure_constraints",
                &prohibition.existing_structure_constraints,
            ),
            ("prohibition.cautions", &prohibition.cautions),
            ("prohibition.stop_criteria", &prohibition.stop_criteria),
        ] {
            validate_candidate(field_path, candidate, &mut packet_bytes)?;
        }

        for (field_path, candidate, required_value) in [
            ("role.model", &role.model, "gpt-5.6-sol"),
            ("role.reasoning_effort", &role.reasoning_effort, "max"),
            ("role.fork_turns", &role.fork_turns, "none"),
        ] {
            if candidate.as_str().as_bytes() != required_value.as_bytes() {
                return Err(DelegatedTaskPacketValidationError::FixedValueMismatch { field_path });
            }
        }
        Ok(Self { role, purpose_work, required_context, prohibition })
    }

    /// Returns the exact role contract.
    #[must_use]
    pub const fn role(&self) -> &DelegatedRoleContractV1 {
        &self.role
    }

    /// Returns the exact purpose/work contract.
    #[must_use]
    pub const fn purpose_work(&self) -> &DelegatedPurposeWorkContractV1 {
        &self.purpose_work
    }

    /// Returns the exact required-context contract.
    #[must_use]
    pub const fn required_context(&self) -> &DelegatedRequiredContextContractV1 {
        &self.required_context
    }

    /// Returns the exact prohibition contract.
    #[must_use]
    pub const fn prohibition(&self) -> &DelegatedProhibitionContractV1 {
        &self.prohibition
    }
}

fn validate_candidate(
    field_path: &'static str,
    candidate: &DelegatedTaskContentCandidateV1,
    packet_bytes: &mut usize,
) -> Result<(), DelegatedTaskPacketValidationError> {
    let content = candidate.as_str();
    if content.trim().is_empty() {
        return Err(DelegatedTaskPacketValidationError::BlankField { field_path });
    }
    if content.contains('\0') {
        return Err(DelegatedTaskPacketValidationError::NulByte { field_path });
    }
    if matches!(candidate, DelegatedTaskContentCandidateV1::SourceReferenceOnly(_)) {
        return Err(DelegatedTaskPacketValidationError::SourceReferenceOnly { field_path });
    }
    let field_bytes = content.len();
    if field_bytes > DELEGATED_TASK_PACKET_V1_MAX_FIELD_BYTES {
        return Err(DelegatedTaskPacketValidationError::FieldTooLarge {
            field_path,
            actual_bytes: field_bytes,
        });
    }
    let actual_bytes = *packet_bytes + field_bytes;
    if actual_bytes > DELEGATED_TASK_PACKET_V1_MAX_PACKET_BYTES {
        return Err(DelegatedTaskPacketValidationError::PacketTooLarge {
            field_path,
            actual_bytes,
        });
    }
    *packet_bytes = actual_bytes;
    Ok(())
}
