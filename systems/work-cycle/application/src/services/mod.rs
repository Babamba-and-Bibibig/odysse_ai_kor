//! Use case implementations.

pub mod canonical_evidence_service;
pub mod stage_transition;
pub mod close_lifecycle_service;
mod close_stream_validation;
pub mod control_boundary_service;
pub mod delegated_lifecycle_service;
pub mod delegated_restriction_service;
pub mod delegation_recovery_service;
pub mod runtime_recovery_service;
pub mod first_admission_service;
pub mod next_operation_service;
pub mod operational_token_usage_service;
pub mod project_history_publication_service;
mod project_history_reconciliation_replay;
pub mod project_history_reconciliation_service;
pub mod project_history_terminal_service;
pub mod project_report_catalog_service;
pub mod raw_evidence_read_service;
pub mod raw_evidence_write_service;
pub mod stage_report_evidence_decoder;
pub mod selective_verification;

/// Machine-owned code snapshots, diffs and reference resolution.
pub mod code_change_evidence;

/// Explicit root review of adapter-observed Ody operational failures.
pub mod operational_failure_service;

/// Evidence-bound entry into report-only partial work.
pub mod partial_report;
/// Stage 3 plan correction termination.
pub mod stage3_early_termination;
