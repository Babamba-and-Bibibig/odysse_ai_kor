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
            Self::RequiredContext => "필수 문맥",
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
                write!(formatter, "위임 작업 필드 {field_path}가 없습니다")
            }
            Self::BlankField { field_path } => {
                write!(formatter, "위임 작업 필드 {field_path}가 비어 있습니다")
            }
            Self::NulByte { field_path } => {
                write!(formatter, "위임 작업 필드 {field_path}에 NUL이 있습니다")
            }
            Self::SourceReferenceOnly { field_path } => write!(
                formatter,
                "위임 작업 필드 {field_path}에 원문 참조만 있습니다"
            ),
            Self::FixedValueMismatch { field_path } => write!(
                formatter,
                "위임 작업 필드 {field_path}가 필수 고정 값과 다릅니다"
            ),
            Self::FieldTooLarge { field_path, actual_bytes } => write!(
                formatter,
                "위임 작업 필드 {field_path}가 UTF-8 {actual_bytes}바이트입니다; 최대 {DELEGATED_TASK_PACKET_V1_MAX_FIELD_BYTES}바이트"
            ),
            Self::PacketTooLarge { field_path, actual_bytes } => write!(
                formatter,
                "위임 작업 본문이 {field_path}에서 처음으로 UTF-8 {DELEGATED_TASK_PACKET_V1_MAX_PACKET_BYTES}바이트를 초과합니다({actual_bytes}바이트)"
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

#[cfg(test)]
mod tests {
    use super::*;

    const ROLE_STARTER_CONTENT_BYTES: &[u8] = b"role-starter-content-bytes";
    const ROLE_STARTER_READ_INSTRUCTION: &str = "role-starter-read-instruction-content";

    fn materialized(content: impl Into<String>) -> DelegatedTaskContentCandidateV1 {
        DelegatedTaskContentCandidateV1::Materialized(content.into())
    }

    fn valid_contracts() -> (
        DelegatedRoleContractV1,
        DelegatedPurposeWorkContractV1,
        DelegatedRequiredContextContractV1,
        DelegatedProhibitionContractV1,
    ) {
        (
            DelegatedRoleContractV1 {
                active_stage: CanonicalStage::ImplementationPlanning,
                target_role: CanonicalRole::Planning,
                role_starter_path: materialized("ody_doc/sub_agent/planning/starter.md"),
                role_starter_content_digest: crate::canonical_evidence::Sha256Digest::of_payload(
                    ROLE_STARTER_CONTENT_BYTES,
                ),
                role_starter_read_instruction: materialized(ROLE_STARTER_READ_INSTRUCTION),
                model: materialized("gpt-5.6-sol"),
                reasoning_effort: materialized("max"),
                fork_turns: materialized("none"),
                logical_agent_id: materialized("planning-1"),
                current_stage_boundary: materialized("perform only Stage 4 planning"),
            },
            DelegatedPurposeWorkContractV1 {
                purpose: materialized("prepare the exact implementation plan"),
                stage_work_input: materialized("inspect the approved domain boundary"),
                expected_output: materialized("return one concrete plan"),
                success_criteria: materialized("cover every approved field"),
            },
            DelegatedRequiredContextContractV1 {
                relevant_context: materialized("approved target and source"),
                work_information: materialized("the packet contains four contracts"),
                orchestra_plan: materialized("implement only the approved packet boundary"),
                orchestra_plan_revision: materialized("plan-r1"),
                approved_scope: materialized("domain packet only"),
                key_information: materialized("the injection codec stays separate"),
                approval_evidence_record_id: materialized("approval-1"),
                orchestra_plan_record_id: materialized("plan-1"),
                previous_judgment_record_id: materialized("judgment-1"),
                previous_next_decision: NextDecision::Enter(CanonicalStage::ImplementationPlanning),
            },
            DelegatedProhibitionContractV1 {
                architecture_constraints: materialized("dependencies point inward"),
                existing_structure_constraints: materialized("preserve existing codecs"),
                cautions: materialized("do not activate hooks"),
                stop_criteria: materialized("stop before caller changes"),
            },
        )
    }

    #[test]
    fn delegated_task_packet_v1_requires_complete_role_contract() {
        let (role, purpose_work, required_context, prohibition) = valid_contracts();
        let expected_digest =
            crate::canonical_evidence::Sha256Digest::of_payload(ROLE_STARTER_CONTENT_BYTES);
        let packet = DelegatedTaskPacketV1::new(
            Some(role.clone()),
            Some(purpose_work.clone()),
            Some(required_context.clone()),
            Some(prohibition.clone()),
        )
        .expect("the complete role contract should validate");
        assert_eq!(packet.role().role_starter_content_digest, expected_digest);
        assert_eq!(
            packet.role().role_starter_read_instruction.as_str(),
            ROLE_STARTER_READ_INSTRUCTION
        );
        assert_eq!(packet.role().model.as_str(), "gpt-5.6-sol");
        assert_eq!(packet.role().reasoning_effort.as_str(), "max");
        assert_eq!(packet.role().fork_turns.as_str(), "none");

        let mut referenced_instruction = role.clone();
        referenced_instruction.role_starter_read_instruction =
            DelegatedTaskContentCandidateV1::SourceReferenceOnly(
                "role-starter-read-instruction-source".to_owned(),
            );
        let reference_error = DelegatedTaskPacketV1::new(
            Some(referenced_instruction),
            Some(purpose_work.clone()),
            Some(required_context.clone()),
            Some(prohibition.clone()),
        )
        .expect_err("a reference-only starter instruction should fail");
        assert_eq!(
            reference_error,
            DelegatedTaskPacketValidationError::SourceReferenceOnly {
                field_path: "role.role_starter_read_instruction",
            }
        );
        assert_eq!(reference_error.field_path(), "role.role_starter_read_instruction");

        let mut wrong_model = role.clone();
        wrong_model.model = materialized("gpt-5.6-terra");
        let mut wrong_reasoning_effort = role.clone();
        wrong_reasoning_effort.reasoning_effort = materialized("high");
        let mut wrong_fork_turns = role;
        wrong_fork_turns.fork_turns = materialized("all");
        for (field_path, invalid_role) in [
            ("role.model", wrong_model),
            ("role.reasoning_effort", wrong_reasoning_effort),
            ("role.fork_turns", wrong_fork_turns),
        ] {
            let error = DelegatedTaskPacketV1::new(
                Some(invalid_role),
                Some(purpose_work.clone()),
                Some(required_context.clone()),
                Some(prohibition.clone()),
            )
            .expect_err("a non-fixed execution-policy value should fail");
            assert_eq!(
                error,
                DelegatedTaskPacketValidationError::FixedValueMismatch { field_path }
            );
            assert_eq!(error.field_path(), field_path);
        }
    }

    #[test]
    fn delegated_task_packet_v1_distinguishes_materialized_content_by_exact_field() {
        let (role, purpose_work, required_context, prohibition) = valid_contracts();
        let valid = DelegatedTaskPacketV1::new(
            Some(role.clone()),
            Some(purpose_work.clone()),
            Some(required_context.clone()),
            Some(prohibition.clone()),
        )
        .expect("all four materialized contracts should validate");
        assert_eq!(valid.role(), &role);
        assert_eq!(valid.purpose_work(), &purpose_work);
        assert_eq!(valid.required_context(), &required_context);
        assert_eq!(valid.prohibition(), &prohibition);

        for (field_path, result) in [
            (
                "role",
                DelegatedTaskPacketV1::new(
                    None,
                    Some(purpose_work.clone()),
                    Some(required_context.clone()),
                    Some(prohibition.clone()),
                ),
            ),
            (
                "purpose_work",
                DelegatedTaskPacketV1::new(
                    Some(role.clone()),
                    None,
                    Some(required_context.clone()),
                    Some(prohibition.clone()),
                ),
            ),
            (
                "required_context",
                DelegatedTaskPacketV1::new(
                    Some(role.clone()),
                    Some(purpose_work.clone()),
                    None,
                    Some(prohibition.clone()),
                ),
            ),
            (
                "prohibition",
                DelegatedTaskPacketV1::new(
                    Some(role.clone()),
                    Some(purpose_work.clone()),
                    Some(required_context.clone()),
                    None,
                ),
            ),
        ] {
            let error = result.expect_err("each missing contract should identify its path");
            assert_eq!(error, DelegatedTaskPacketValidationError::MissingContract { field_path });
            assert_eq!(error.field_path(), field_path);
        }

        let mut blank_purpose_work = purpose_work.clone();
        blank_purpose_work.stage_work_input = materialized(" \t");
        let blank_error = DelegatedTaskPacketV1::new(
            Some(role.clone()),
            Some(blank_purpose_work),
            Some(required_context.clone()),
            Some(prohibition.clone()),
        )
        .expect_err("a blank leaf should fail");
        assert_eq!(
            blank_error,
            DelegatedTaskPacketValidationError::BlankField {
                field_path: "purpose_work.stage_work_input",
            }
        );
        assert_eq!(blank_error.field_path(), "purpose_work.stage_work_input");

        let mut nul_prohibition = prohibition.clone();
        nul_prohibition.cautions = materialized("caution\0body");
        let nul_error = DelegatedTaskPacketV1::new(
            Some(role.clone()),
            Some(purpose_work.clone()),
            Some(required_context.clone()),
            Some(nul_prohibition),
        )
        .expect_err("a NUL-containing leaf should fail");
        assert_eq!(
            nul_error,
            DelegatedTaskPacketValidationError::NulByte { field_path: "prohibition.cautions" }
        );
        assert_eq!(nul_error.field_path(), "prohibition.cautions");

        let reference_looking_content = "ref:stage2-plan-v1";
        let mut referenced_purpose_work = purpose_work.clone();
        referenced_purpose_work.stage_work_input =
            DelegatedTaskContentCandidateV1::SourceReferenceOnly(
                reference_looking_content.to_owned(),
            );
        let reference_error = DelegatedTaskPacketV1::new(
            Some(role.clone()),
            Some(referenced_purpose_work),
            Some(required_context.clone()),
            Some(prohibition.clone()),
        )
        .expect_err("an explicitly reference-only leaf should fail");
        assert_eq!(
            reference_error,
            DelegatedTaskPacketValidationError::SourceReferenceOnly {
                field_path: "purpose_work.stage_work_input",
            }
        );
        assert_eq!(reference_error.field_path(), "purpose_work.stage_work_input");

        let mut materialized_purpose_work = purpose_work.clone();
        materialized_purpose_work.stage_work_input = materialized(reference_looking_content);
        DelegatedTaskPacketV1::new(
            Some(role.clone()),
            Some(materialized_purpose_work),
            Some(required_context.clone()),
            Some(prohibition.clone()),
        )
        .expect("reference-looking materialized content should remain actual content");

        let mut field_limit_plus_one =
            "한".repeat(DELEGATED_TASK_PACKET_V1_MAX_FIELD_BYTES / "한".len());
        field_limit_plus_one.push_str("ab");
        assert_eq!(field_limit_plus_one.len(), DELEGATED_TASK_PACKET_V1_MAX_FIELD_BYTES + 1);
        let mut oversized_context = required_context.clone();
        oversized_context.approved_scope = materialized(field_limit_plus_one);
        let field_error = DelegatedTaskPacketV1::new(
            Some(role.clone()),
            Some(purpose_work.clone()),
            Some(oversized_context),
            Some(prohibition.clone()),
        )
        .expect_err("a field over its UTF-8 byte limit should fail");
        assert_eq!(
            field_error,
            DelegatedTaskPacketValidationError::FieldTooLarge {
                field_path: "required_context.approved_scope",
                actual_bytes: DELEGATED_TASK_PACKET_V1_MAX_FIELD_BYTES + 1,
            }
        );
        assert_eq!(field_error.field_path(), "required_context.approved_scope");

        let max_field = "x".repeat(DELEGATED_TASK_PACKET_V1_MAX_FIELD_BYTES);
        let (mut total_role, mut total_purpose_work, mut total_context, total_prohibition) =
            valid_contracts();
        total_role.role_starter_path = materialized(max_field.clone());
        total_role.logical_agent_id = materialized(max_field.clone());
        total_role.current_stage_boundary = materialized(max_field.clone());
        total_purpose_work.purpose = materialized(max_field.clone());
        total_purpose_work.stage_work_input = materialized(max_field.clone());
        total_purpose_work.expected_output = materialized(max_field.clone());
        total_purpose_work.success_criteria = materialized(max_field.clone());
        let execution_string_bytes = total_role.role_starter_read_instruction.as_str().len()
            + total_role.model.as_str().len()
            + total_role.reasoning_effort.as_str().len()
            + total_role.fork_turns.as_str().len();
        total_context.relevant_context = materialized(
            "x".repeat(DELEGATED_TASK_PACKET_V1_MAX_FIELD_BYTES - execution_string_bytes),
        );
        total_context.work_information = materialized("x");
        let packet_error = DelegatedTaskPacketV1::new(
            Some(total_role),
            Some(total_purpose_work),
            Some(total_context),
            Some(total_prohibition),
        )
        .expect_err("the first leaf beyond the aggregate byte limit should fail");
        assert_eq!(
            packet_error,
            DelegatedTaskPacketValidationError::PacketTooLarge {
                field_path: "required_context.work_information",
                actual_bytes: DELEGATED_TASK_PACKET_V1_MAX_PACKET_BYTES + 1,
            }
        );
        assert_eq!(packet_error.field_path(), "required_context.work_information");
    }
}
