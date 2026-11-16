//! Provider-neutral contracts for the delegated Stage 4 through Stage 9 lifecycle.
//!
//! The values in this module are independent from Codex hook payloads and persistence adapters.
//! They validate the complete injection, dispatch identity, actual runtime binding, and exact raw
//! return before an orchestra judgment may advance the sealed canonical cycle state.

use std::fmt;
use std::num::NonZeroU64;

use uuid::Uuid;

use crate::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision, StateTransition,
    TransitionError,
};
use crate::canonical_evidence::{
    CanonicalRole, CycleStateFingerprint, EvidenceValidationError, ProvenanceRef, Sha256Digest,
};
use crate::project_report::{Stage9StructuredPresentationSequenceV4, Stage9CompactPresentationSequenceV3, Stage9DeveloperPresentationReturn, Stage9DeveloperPresentationSequenceV1};

mod task_packet;
mod stored_prompt_profiles;
mod stored_output_contracts;
pub mod followup;
pub mod initial_review;
pub mod restriction;
/// Separate managed-v3 coverage wire format and strict decoder.
pub mod revised_matrix;

pub use task_packet::{
    DELEGATED_TASK_PACKET_V1_MAX_FIELD_BYTES, DELEGATED_TASK_PACKET_V1_MAX_PACKET_BYTES,
    DelegatedProhibitionContractV1, DelegatedPurposeWorkContractV1,
    DelegatedRequiredContextContractV1, DelegatedRoleContractV1, DelegatedTaskContentCandidateV1,
    DelegatedTaskContractKind, DelegatedTaskPacketV1, DelegatedTaskPacketValidationError,
};

const INJECTION_MAGIC: &[u8; 4] = b"XDI1";
const DISPATCH_BOUNDARY_MAGIC: &[u8; 4] = b"XDP1";
const RUNTIME_START_MAGIC: &[u8; 4] = b"XRS1";
const EARLY_STOP_MAGIC: &[u8; 4] = b"XES1";
const BINDING_MAGIC: &[u8; 4] = b"XDB2";
const APPROVAL_AUTHORITY_MAGIC: &[u8; 4] = b"XAA1";
const PLAN_AUTHORITY_MAGIC: &[u8; 4] = b"XPA1";
const AUTHORITY_CHECKSUM_LENGTH: usize = 32;
const DELEGATED_RETURN_CORRELATION_DOMAIN: &[u8] = b"xavi:delegated-return-correlation:sha256:v1";
const DELEGATED_RETURN_CORRELATION_PREFIX: &str = "XAVI_DELEGATED_RETURN_V1:";
const DELEGATED_RETURN_CORRELATION_DIRECTIVE: &str =
    "The final delegated response must begin with the exact ASCII line above, unchanged.";
const DELEGATED_PROMPT_V1_PREFIX: &str = "XAVI_DELEGATED_PROMPT_V1\n";
const DELEGATED_PROMPT_V2_PREFIX: &str = "XAVI_DELEGATED_PROMPT_V2\n";
const DELEGATED_PROMPT_V3_PREFIX: &str = "XAVI_DELEGATED_PROMPT_V3\n";
const DELEGATED_PROMPT_V4_PREFIX: &str = "ODY_DELEGATED_PROMPT_V4\n";
const STAGE7_TWO_SOURCE_CORRECTION_BOUNDARY: &str =
    "Perform only Stage 7 correction from exactly one root-approved source: either the Stage 6 finding list or the exact Stage 8 verification return selected for correction. Preserve the existing Stage 5 implementation, inherited changes, and the allowed-file boundary. Do not roll back, reimplement the full approved scope, perform unapproved cleanup, or perform later stages. Return the correction result and stop.";
const STAGE8_CHECK_MATRIX_MAGIC: &str = "XAVI_STAGE8_CHECK_MATRIX_V1";
const STAGE8_CHECK_MATRIX_END: &str = "XAVI_STAGE8_CHECK_MATRIX_END_V1";

/// Exact output contract declared by every new production Stage 8 injection.
///
/// The injection-specific correlation line is prepended separately. This constant owns the
/// remaining wire format so composition code does not duplicate or drift from the decoder.
const LEGACY_STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT: &str = "XAVI_STAGE8_CHECK_MATRIX_CONTRACT_V1
After the required first correlation line, emit these exact LF-delimited records:
XAVI_STAGE8_CHECK_MATRIX_V1
CHECK\t<unique nonblank check-id>\t<PASS|FAIL|UNRUN>
XAVI_STAGE8_CHECK_MATRIX_END_V1
Emit one or more CHECK rows. A check-id must have no tab, control character, or leading/trailing whitespace. Emit no prose before the end marker. Optional detailed raw UTF-8 evidence may follow the end marker on the next line unchanged.";

/// New production instructions bind readable check results and retained files to the return.
/// The strict matrix remains the result authority; historical V1 declarations remain readable.
pub const STORED_STAGE8_RESULT_DIRECTIVE: &str = "ODY_STORED_STAGE8_RESULT_V1: verification result publishes immutable full evidence and returns only its exact correlated ODY_STAGE8_RESULT_REFERENCE_V1 reference. The matrix contract below describes the stored payload, not text to repeat in the agent return. Never rerun checks to read or resend the stored result.";

/// Strict original matrix bytes retained inside the result object.
pub const STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT: &str = "XAVI_STAGE8_CHECK_MATRIX_CONTRACT_V2
After the required first correlation line, emit these exact LF-delimited records:
XAVI_STAGE8_CHECK_MATRIX_V1
CHECK\t<unique nonblank check-id>\t<PASS|FAIL|UNRUN>
XAVI_STAGE8_CHECK_MATRIX_END_V1
Emit one or more CHECK rows, preserving the instructed check identities. A check-id must have no tab, control character, or leading/trailing whitespace. Emit no prose before the end marker.
On the next line emit one JSON object, without Markdown fences:
{\"schema\":\"xavi.stage8-report-evidence.v1\",\"scope\":\"actual coverage, targets and counts with distinct denominators\",\"limitations\":\"excluded, unrun and unverified scope\",\"checks\":[{\"id\":\"exact matrix check-id\",\"name\":\"task-specific check name from the plan\",\"method\":\"actual method and target, or why it did not run\",\"actual_result\":\"observed result and comparison with the expected result\"}],\"artifacts\":[{\"path\":\"exact declared BootstrapRoot-relative evidence file path\",\"sha256\":\"SHA-256 of the retained file bytes\"}]}
Include exactly one checks entry per matrix row. The matrix alone owns PASS/FAIL/UNRUN. Record only observed facts and explain missing information; do not infer whole-product coverage from check counts. Bind each actually retained declared evidence file to its own path and digest, computed together by the tool. Artifacts may be empty when no evidence files were produced. Preserve original command/output bytes in those files; do not copy entire logs into the return.";

/// Optional per-check adoption contract; historical V1/V2 bytes remain unchanged.
pub const STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT: &str = "ODY_STAGE8_SELECTIVE_CHECK_MATRIX_CONTRACT_V1
After the required correlation line, emit XAVI_STAGE8_CHECK_MATRIX_V1, one CHECK<TAB>id<TAB>PASS|FAIL|UNRUN row for EVERY required check, and XAVI_STAGE8_CHECK_MATRIX_END_V1, each separated by LF.
Then emit one xavi.stage8-report-evidence.v1 JSON object with scope, limitations, checks and artifacts as in the existing report contract. Each check has id, name, method, actual_result and basis. For an adopted PASS, basis is {\"kind\":\"adopted\",\"source\":<the exact direct original source reference in the plan>}; for a newly executed check {\"kind\":\"executed\"}; otherwise {\"kind\":\"unrun\"}.
Add verification:{\"schema\":\"ody.stage8-execution.v1\",\"frozen_before\":<actual whole-attempt input identities>,\"frozen_after\":<actual whole-attempt input identities>,\"executed\":[<check IDs in actual execution order>]}.
Read the bound current work plan. Verify the entire frozen source/envelope/binary before and after execution; never weaken the whole-input guard. Validate adoptions before new execution and preserve their separate source. Run only execution_order, stopping new execution at the first required FAIL; all remaining new checks stay UNRUN. An available existing binary is not a new release build. Preparation does not run format/regression/release. Do not copy old status files or claim an adopted result ran in this attempt. Preserve original FAILs in their original returns. Record each retained artifact's declared path and actual SHA-256; empty artifacts are allowed.";

/// Explicit success prerequisites; historical declarations above remain byte-identical.
pub const STAGE8_INDEPENDENT_CHECK_MATRIX_OUTPUT_CONTRACT: &str = "ODY_STAGE8_INDEPENDENT_CHECK_MATRIX_CONTRACT_V1
After the required correlation line, emit XAVI_STAGE8_CHECK_MATRIX_V1, one CHECK<TAB>id<TAB>PASS|FAIL|UNRUN row for EVERY required check, and XAVI_STAGE8_CHECK_MATRIX_END_V1, each separated by LF.
Then emit one xavi.stage8-report-evidence.v1 JSON object with scope, limitations, checks and artifacts as in the existing report contract. Each check has id, name, method, actual_result and basis. For an adopted PASS, basis is {\"kind\":\"adopted\",\"source\":<the exact direct original source reference in the plan>}; for a newly executed check {\"kind\":\"executed\"}; otherwise {\"kind\":\"unrun\"}.
Add verification:{\"schema\":\"ody.stage8-execution.v1\",\"frozen_before\":<actual whole-attempt input identities>,\"frozen_after\":<actual whole-attempt input identities>,\"executed\":[<check IDs in actual execution order>]}.
Read the bound current work plan. Verify the entire frozen source/envelope/binary before and after execution; never weaken the whole-input guard. Validate adoptions before new execution and preserve their separate source. Definition version 3 separates execution_order from requires_success. Use the official runner in declared order: after a confirmed failure with unchanged whole/check inputs continue independent selected checks; only unmet successful predecessors, excluded/undetermined inputs or adapter-observed unavailability make their dependents UNRUN. A historical PASS becomes adopted PASS only when current prerequisites succeed; otherwise retain its original source and report current UNRUN. Never skip a runnable selected check or seal merely to inspect progress. Unresolved execution or changed common inputs still stops new execution; actual withdrawal or reviewed changed input may end work without forcing remaining checks. Preserve each original FAIL and all observation errors. An available existing binary is not a new release build. Preparation does not run format/regression/release. Do not copy old status files or claim an adopted result ran in this attempt. Preserve original FAILs in their original returns. Record each retained artifact's declared path and actual SHA-256; empty artifacts are allowed.";

/// Exact future Stage 5/7 JSON output contract for typed code-change metadata.
pub const LEGACY_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT: &str = "XAVI_STAGE_CODE_CHANGE_SET_CONTRACT_V1
LINE_ENDING\tLF
TRAILING_BYTES\tFORBIDDEN
HEADER\tXAVI_STAGE_CODE_CHANGE_SET_V1
SCHEMA\txavi.stage-code-change-set.v1
WIRE_FORMAT\tHEADER_LF_THEN_ONE_JSON_OBJECT
ALL_OBJECT_KEYS\tREQUIRED
ROOT_KEYS\tschema,outcome,unavailable_reason,correction_bases,files
OUTCOME\tchanged|no-change|unavailable
UNAVAILABLE_REASON\tnull|{code:binary-change|unrepresentable-lines|exceeds-return-bound,detail:string}
CORRECTION_BASIS\tstage6-finding(review_attempt_sequence,review_return_record_id,finding_id)|stage6-no-findings(review_attempt_sequence,review_return_record_id)|stage8-verification(verification_attempt_sequence,verification_return_record_id)
FILE_KEYS\tpath,change_kind,language,reason,before_sha256,after_sha256,hunks
FILE_CHANGE_KIND\tadded|modified|deleted
HUNK_KEYS\told_start,old_count,new_start,new_count,lines
LINE_KEYS\tkind,old_line,new_line,text
LINE_KIND\tcontext|addition|deletion
SHA256\tnull|64_LOWERCASE_HEX
Emit no prose and do not omit nullable keys.";

/// File identities survive binary or otherwise unavailable line diffs in new instructions.
pub const STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT: &str = "XAVI_STAGE_CODE_CHANGE_SET_CONTRACT_V2
LINE_ENDING\tLF
TRAILING_BYTES\tFORBIDDEN
HEADER\tXAVI_STAGE_CODE_CHANGE_SET_V2
SCHEMA\txavi.stage-code-change-set.v2
WIRE_FORMAT\tHEADER_LF_THEN_ONE_JSON_OBJECT
ALL_OBJECT_KEYS\tREQUIRED
ROOT_KEYS\tschema,outcome,unavailable_reason,correction_bases,files
OUTCOME\tchanged|no-change|unavailable
UNAVAILABLE_REASON\tnull|{code:unrepresentable-lines|exceeds-return-bound,detail:string}
CORRECTION_BASIS\tstage6-finding(review_attempt_sequence,review_return_record_id,finding_id)|stage6-no-findings(review_attempt_sequence,review_return_record_id)|stage8-verification(verification_attempt_sequence,verification_return_record_id)
FILE_KEYS\tpath,change_kind,language,reason,before_sha256,after_sha256,hunks,diff_unavailable_reason
FILE_CHANGE_KIND\tadded|modified|deleted
DIFF_UNAVAILABLE_REASON\tnull|{code:binary-change|unrepresentable-lines|exceeds-return-bound,detail:string}
FILE_DIFF\texactly one of nonempty hunks with null diff_unavailable_reason, or empty hunks with a nonnull diff_unavailable_reason
FILE_INVENTORY\tPreserve every known changed file, its reason and exact hashes. A binary file or unavailable line diff affects only that file, never the other files or the entire inventory. Put file-specific limitations in diff_unavailable_reason, not prose in place of files.
SET_UNAVAILABLE\tOnly when the file inventory itself cannot be represented. A binary file is never a set-level unavailable reason.
HUNK_KEYS\told_start,old_count,new_start,new_count,lines
LINE_KEYS\tkind,old_line,new_line,text
LINE_KIND\tcontext|addition|deletion
SHA256\tnull|64_LOWERCASE_HEX
Emit no prose and do not omit nullable keys.";

/// A short reference to program-generated canonical evidence, never an inline diff.
pub const STORED_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT: &str = "XAVI_STAGE_CODE_CHANGE_SET_CONTRACT_V3
LINE_ENDING\tLF
TRAILING_BYTES\tFORBIDDEN
HEADER\tXAVI_STAGE_CODE_CHANGE_REFERENCE_V1
SCHEMA\txavi.stage-code-change-reference.v1
WIRE_FORMAT\tHEADER_LF_THEN_ONE_JSON_OBJECT
ROOT_KEYS\tschema,evidence_record_id,evidence_sha256
Before editing, use the installed Ody code-evidence capture command for every intended ProjectRoot-relative file (including absent new files). Ody retains the first before in this attempt; repeated capture never replaces it. After edits, use code-evidence seal with each changed file's reason and language. The program reads actual after files, computes hashes and full line diffs, stores them in canonical evidence, and prints the exact short final return. Return that text unchanged. Do not embed Base64, file bodies or hunk JSON in tool commands or the final answer. A large text diff is not an unavailable result. Keep the same attempt's earlier changes in followup results. Missing before evidence is an error; do not reconstruct it from HEAD or a different attempt. Root and independent review must read the stored evidence as needed before judging.";

/// A short reference to program-generated canonical evidence, never an inline diff.
pub const STORED_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT_V4: &str = "XAVI_STAGE_CODE_CHANGE_SET_CONTRACT_V4
LINE_ENDING\tLF
TRAILING_BYTES\tFORBIDDEN
HEADER\tXAVI_STAGE_CODE_CHANGE_REFERENCE_V2
SCHEMA\txavi.stage-code-change-reference.v2
WIRE_FORMAT\tHEADER_LF_THEN_ONE_JSON_OBJECT
ROOT_KEYS\tschema,evidence_record_id,evidence_sha256
Before editing, use the installed Ody code-evidence capture command for every intended ProjectRoot-relative file (including absent new files). Ody retains the first before in this attempt; repeated capture never replaces it. After edits, use code-evidence seal with each changed file's reason and language. The program reads actual after files, computes hashes and full line diffs, stores them in canonical evidence, and prints the exact short final return. Return that text unchanged. Do not embed Base64, file bodies or hunk JSON in tool commands or the final answer. A large text diff is not an unavailable result. Keep the same attempt's earlier changes in followup results. Missing before evidence is an error; do not reconstruct it from HEAD or a different attempt. Root and independent review must read the stored evidence as needed before judging.";

/// Exact future Stage 6 JSON output contract for typed review findings.
pub const STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT: &str =
    "XAVI_STAGE_REVIEW_FINDING_SET_CONTRACT_V1
LINE_ENDING\tLF
TRAILING_BYTES\tFORBIDDEN
HEADER\tXAVI_STAGE_REVIEW_FINDING_SET_V1
SCHEMA\txavi.stage-review-finding-set.v1
WIRE_FORMAT\tHEADER_LF_THEN_ONE_JSON_OBJECT
ALL_OBJECT_KEYS\tREQUIRED
ROOT_KEYS\tschema,outcome,findings
OUTCOME\tno-findings|findings
FINDING_KEYS\tfinding_id,severity,locations,problem,impact,minimum_fix
SEVERITY\tblocker|high|medium|low
LOCATION_KEYS\tpath,line_start,line_end
LINE_RANGE\tnull,null|NONZERO_U64,NONZERO_U64
Emit no prose and do not omit nullable keys.";

/// Exact Stage 7 work-input header for the future two-source correction envelope.
pub const STAGE7_WORK_INPUT_V1: &str = "XAVI_STAGE7_WORK_INPUT_V1";

/// Stable schema identifier carried by the future Stage 7 work-input envelope.
pub const STAGE7_WORK_INPUT_SCHEMA_V1: &str = "xavi.stage7-work-input.v1";

/// Exact data-only output template declared by every Stage 9 developer-presentation injection.
pub const STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT: &str =
    "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V1
LINE_ENDING\tLF
TRAILING_NEWLINE\tFORBIDDEN
TRAILING_BYTES\tFORBIDDEN
PRESENTATION_BLOCK_COUNT\t1..N
SOURCE_RECORD_ID_COUNT\t1..N
NULL\t-
INPUT_FORMAT_IDENTIFIER\txavi.stage9-reporter-evidence.v1
INPUT_ATTEMPT_CARDINALITY\tEXACTLY_ONE_PRESENTATION_PER_ATTEMPT
INPUT_KEY_FIELDS\tCOPY_EXACTLY_IN_ORDER
INPUT_SOURCE_RECORD_IDS\tCOPY_EXACTLY_IN_ORDER
INPUT_FACT_FIELDS\tSOURCE_EVIDENCE_DELEGATED_INSTRUCTION_EXACT_PROMPT_ORCHESTRATION_EXCHANGE_ONLY
VALUE\tUTF8_ONE_LINE_NO_TAB_NO_CONTROL_NO_NUL
NON_NULL_VALUE\tNONBLANK_AND_NOT_-
AVAILABLE\tSECTIONS=NON_NULL_VALUE\tUNAVAILABLE_REASON=-
UNAVAILABLE\tSECTIONS=-\tUNAVAILABLE_REASON=NON_NULL_VALUE
TEMPLATE_BEGIN
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V1
FORMAT_IDENTIFIER\txavi.developer-presentation.v1
LOCALE\tko-KR
PRESENTATION
LOGICAL_CYCLE_ID\t<logical-cycle-id>
REPORT_INPUT_KEY\t<report-input-key>
STAGE\t<1..8>
ATTEMPT_SEQUENCE\t<nonzero-u64>
SOURCE_RECORD_ID\t<source-record-id>
TRANSFORMATION_STATUS\t<AVAILABLE|UNAVAILABLE>
ONE_LINE_SUMMARY_KO\t<value|->
WORK_PERFORMED_KO\t<value|->
RATIONALE_KO\t<value|->
RESULT_AND_IMPACT_KO\t<value|->
VERIFICATION_KO\t<value|->
REMAINING_AND_NEXT_KO\t<value|->
UNAVAILABLE_REASON\t<value|->
END_PRESENTATION
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V1
TEMPLATE_END";

/// Exact future authority-aware Stage 9 declaration; its presentation body remains V1.
pub const STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V2: &str =
    "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V2
LINE_ENDING\tLF
TRAILING_NEWLINE\tFORBIDDEN
TRAILING_BYTES\tFORBIDDEN
PRESENTATION_BLOCK_COUNT\t1..N
SOURCE_RECORD_ID_COUNT\t1..N
NULL\t-
INPUT_FORMAT_IDENTIFIER\txavi.stage9-reporter-evidence.v2
INPUT_ATTEMPT_CARDINALITY\tEXACTLY_ONE_PRESENTATION_PER_LOGICAL_ATTEMPT_AUTHORITY_OWNER
INPUT_KEY_FIELDS\tCOPY_EXACTLY_IN_ORDER
INPUT_SOURCE_RECORD_IDS\tCOPY_EXACTLY_IN_ORDER
INPUT_FACT_FIELDS\tDELEGATED_INSTRUCTION_CODE_CHANGE_METADATA_REVIEW_FINDING_METADATA_ORCHESTRATION_EXCHANGE_SUMMARY_ONLY
VALUE\tUTF8_ONE_LINE_NO_TAB_NO_CONTROL_NO_NUL
NON_NULL_VALUE\tNONBLANK_AND_NOT_-
AVAILABLE\tSECTIONS=NON_NULL_VALUE\tUNAVAILABLE_REASON=-
UNAVAILABLE\tSECTIONS=-\tUNAVAILABLE_REASON=NON_NULL_VALUE
TEMPLATE_BEGIN
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V1
FORMAT_IDENTIFIER\txavi.developer-presentation.v1
LOCALE\tko-KR
PRESENTATION
LOGICAL_CYCLE_ID\t<logical-cycle-id>
REPORT_INPUT_KEY\t<report-input-key>
STAGE\t<1..8>
ATTEMPT_SEQUENCE\t<nonzero-u64>
SOURCE_RECORD_ID\t<source-record-id>
TRANSFORMATION_STATUS\t<AVAILABLE|UNAVAILABLE>
ONE_LINE_SUMMARY_KO\t<value|->
WORK_PERFORMED_KO\t<value|->
RATIONALE_KO\t<value|->
RESULT_AND_IMPACT_KO\t<value|->
VERIFICATION_KO\t<value|->
REMAINING_AND_NEXT_KO\t<value|->
UNAVAILABLE_REASON\t<value|->
END_PRESENTATION
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V1
TEMPLATE_END";

/// Compact future output; source identities are supplied by the verified frozen input.
pub const STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V3: &str =
    "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V3
LINE_ENDING\tLF
TRAILING_NEWLINE\tFORBIDDEN
TRAILING_BYTES\tFORBIDDEN
PRESENTATION_BLOCK_COUNT\t1..N
NULL\t-
INPUT_FORMAT_IDENTIFIER\txavi.stage9-reporter-evidence.v3
INPUT_ATTEMPT_CARDINALITY\tEXACTLY_ONE_PRESENTATION_PER_LOGICAL_ATTEMPT_AUTHORITY_OWNER
INPUT_ENTRY_NUMBERS\tEXACTLY_1_THROUGH_N_IN_ORDER
INPUT_FACT_FIELDS\tDELEGATED_INSTRUCTION_CODE_CHANGE_METADATA_REVIEW_FINDING_METADATA_ORCHESTRATION_EXCHANGE_SUMMARY_ONLY
VALUE\tUTF8_ONE_LINE_NO_TAB_NO_CONTROL_NO_NUL
NON_NULL_VALUE\tNONBLANK_AND_NOT_-
AVAILABLE\tSECTIONS=NON_NULL_VALUE\tUNAVAILABLE_REASON=-
UNAVAILABLE\tSECTIONS=-\tUNAVAILABLE_REASON=NON_NULL_VALUE
TEMPLATE_BEGIN
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V3
FORMAT_IDENTIFIER\txavi.developer-presentation.v3
LOCALE\tko-KR
PRESENTATION
ENTRY\t<1..N>
TRANSFORMATION_STATUS\t<AVAILABLE|UNAVAILABLE>
ONE_LINE_SUMMARY_KO\t<value|->
WORK_PERFORMED_KO\t<value|->
RATIONALE_KO\t<value|->
RESULT_AND_IMPACT_KO\t<value|->
VERIFICATION_KO\t<value|->
REMAINING_AND_NEXT_KO\t<value|->
UNAVAILABLE_REASON\t<value|->
END_PRESENTATION
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V3
TEMPLATE_END";

/// Narrative-only evidence with the established V3 numbered presentation return body.
pub const STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V4: &str =
    "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V4
LINE_ENDING\tLF
TRAILING_NEWLINE\tFORBIDDEN
TRAILING_BYTES\tFORBIDDEN
PRESENTATION_BLOCK_COUNT\t1..N
NULL\t-
INPUT_FORMAT_IDENTIFIER\txavi.stage9-reporter-evidence.v4
INPUT_ATTEMPT_CARDINALITY\tEXACTLY_ONE_PRESENTATION_PER_LOGICAL_ATTEMPT_AUTHORITY_OWNER
INPUT_ENTRY_NUMBERS\tEXACTLY_1_THROUGH_N_IN_ORDER
INPUT_FACT_FIELDS\tPURPOSE_SCOPE_CHANGE_REASONS_FINDINGS_CHECK_RESULTS_RETURN_AND_DECISIONS
INPUT_DETAIL_BOUNDARY\tEXECUTION_INSTRUCTIONS_AND_PATCH_TEXT_REMAIN_IN_CANONICAL_REPORT_EVIDENCE
VALUE\tUTF8_ONE_LINE_NO_TAB_NO_CONTROL_NO_NUL
NON_NULL_VALUE\tNONBLANK_AND_NOT_-
AVAILABLE\tSECTIONS=NON_NULL_VALUE\tUNAVAILABLE_REASON=-
UNAVAILABLE\tSECTIONS=-\tUNAVAILABLE_REASON=NON_NULL_VALUE
TEMPLATE_BEGIN
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V3
FORMAT_IDENTIFIER\txavi.developer-presentation.v3
LOCALE\tko-KR
PRESENTATION
ENTRY\t<1..N>
TRANSFORMATION_STATUS\t<AVAILABLE|UNAVAILABLE>
ONE_LINE_SUMMARY_KO\t<value|->
WORK_PERFORMED_KO\t<value|->
RATIONALE_KO\t<value|->
RESULT_AND_IMPACT_KO\t<value|->
VERIFICATION_KO\t<value|->
REMAINING_AND_NEXT_KO\t<value|->
UNAVAILABLE_REASON\t<value|->
END_PRESENTATION
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V3
TEMPLATE_END";

/// Narrative-only evidence with the established V3 numbered presentation return body.
pub const STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V5: &str =
    "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V5
LINE_ENDING\tLF
TRAILING_NEWLINE\tFORBIDDEN
TRAILING_BYTES\tFORBIDDEN
PRESENTATION_BLOCK_COUNT\t1..N
NULL\t-
INPUT_FORMAT_IDENTIFIER\txavi.stage9-reporter-evidence.v5
INPUT_ATTEMPT_CARDINALITY\tEXACTLY_ONE_PRESENTATION_PER_LOGICAL_ATTEMPT_AUTHORITY_OWNER
INPUT_ENTRY_NUMBERS\tEXACTLY_1_THROUGH_N_IN_ORDER
INPUT_FACT_FIELDS\tPURPOSE_SCOPE_CHANGE_REASONS_FINDINGS_CHECK_RESULTS_RETURN_AND_DECISIONS
INPUT_DETAIL_BOUNDARY\tEXECUTION_INSTRUCTIONS_AND_PATCH_TEXT_REMAIN_IN_CANONICAL_REPORT_EVIDENCE
VALUE\tUTF8_ONE_LINE_NO_TAB_NO_CONTROL_NO_NUL
NON_NULL_VALUE\tNONBLANK_AND_NOT_-
AVAILABLE\tSECTIONS=NON_NULL_VALUE\tUNAVAILABLE_REASON=-
UNAVAILABLE\tSECTIONS=-\tUNAVAILABLE_REASON=NON_NULL_VALUE
TEMPLATE_BEGIN
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V3
FORMAT_IDENTIFIER\txavi.developer-presentation.v3
LOCALE\tko-KR
PRESENTATION
ENTRY\t<1..N>
TRANSFORMATION_STATUS\t<AVAILABLE|UNAVAILABLE>
ONE_LINE_SUMMARY_KO\t<value|->
WORK_PERFORMED_KO\t<value|->
RATIONALE_KO\t<value|->
RESULT_AND_IMPACT_KO\t<value|->
VERIFICATION_KO\t<value|->
REMAINING_AND_NEXT_KO\t<value|->
UNAVAILABLE_REASON\t<value|->
END_PRESENTATION
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V3
TEMPLATE_END";

/// Truthful FAIL/UNRUN reporting with an exact Stage 8 reporting acceptance.
pub const STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V6: &str =
    "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V6
LINE_ENDING\tLF
TRAILING_NEWLINE\tFORBIDDEN
TRAILING_BYTES\tFORBIDDEN
PRESENTATION_BLOCK_COUNT\t1..N
NULL\t-
INPUT_FORMAT_IDENTIFIER\txavi.stage9-reporter-evidence.v6
INPUT_ATTEMPT_CARDINALITY\tEXACTLY_ONE_PRESENTATION_PER_LOGICAL_ATTEMPT_AUTHORITY_OWNER
INPUT_ENTRY_NUMBERS\tEXACTLY_1_THROUGH_N_IN_ORDER
INPUT_FACT_FIELDS\tPURPOSE_SCOPE_CHANGE_REASONS_FINDINGS_CHECK_RESULTS_RETURN_AND_DECISIONS
INPUT_DETAIL_BOUNDARY\tEXECUTION_INSTRUCTIONS_AND_PATCH_TEXT_REMAIN_IN_CANONICAL_REPORT_EVIDENCE
VALUE\tUTF8_ONE_LINE_NO_TAB_NO_CONTROL_NO_NUL
NON_NULL_VALUE\tNONBLANK_AND_NOT_-
AVAILABLE\tSECTIONS=NON_NULL_VALUE\tUNAVAILABLE_REASON=-
UNAVAILABLE\tSECTIONS=-\tUNAVAILABLE_REASON=NON_NULL_VALUE
TEMPLATE_BEGIN
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V3
FORMAT_IDENTIFIER\txavi.developer-presentation.v3
LOCALE\tko-KR
PRESENTATION
ENTRY\t<1..N>
TRANSFORMATION_STATUS\t<AVAILABLE|UNAVAILABLE>
ONE_LINE_SUMMARY_KO\t<value|->
WORK_PERFORMED_KO\t<value|->
RATIONALE_KO\t<value|->
RESULT_AND_IMPACT_KO\t<value|->
VERIFICATION_KO\t<value|->
REMAINING_AND_NEXT_KO\t<value|->
UNAVAILABLE_REASON\t<value|->
END_PRESENTATION
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V3
TEMPLATE_END";

/// Partial work reporting with an exact dedicated reporting entry.
pub const STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V7: &str =
    "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V7
LINE_ENDING\tLF
TRAILING_NEWLINE\tFORBIDDEN
TRAILING_BYTES\tFORBIDDEN
PRESENTATION_BLOCK_COUNT\t1..N
NULL\t-
INPUT_FORMAT_IDENTIFIER\txavi.stage9-reporter-evidence.v7
INPUT_ATTEMPT_CARDINALITY\tEXACTLY_ONE_PRESENTATION_PER_LOGICAL_ATTEMPT_AUTHORITY_OWNER
INPUT_ENTRY_NUMBERS\tEXACTLY_1_THROUGH_N_IN_ORDER
INPUT_FACT_FIELDS\tPURPOSE_SCOPE_CHANGE_REASONS_FINDINGS_CHECK_RESULTS_RETURN_AND_DECISIONS
INPUT_DETAIL_BOUNDARY\tEXECUTION_INSTRUCTIONS_AND_PATCH_TEXT_REMAIN_IN_CANONICAL_REPORT_EVIDENCE
VALUE\tUTF8_ONE_LINE_NO_TAB_NO_CONTROL_NO_NUL
NON_NULL_VALUE\tNONBLANK_AND_NOT_-
AVAILABLE\tSECTIONS=NON_NULL_VALUE\tUNAVAILABLE_REASON=-
UNAVAILABLE\tSECTIONS=-\tUNAVAILABLE_REASON=NON_NULL_VALUE
TEMPLATE_BEGIN
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V3
FORMAT_IDENTIFIER\txavi.developer-presentation.v3
LOCALE\tko-KR
PRESENTATION
ENTRY\t<1..N>
TRANSFORMATION_STATUS\t<AVAILABLE|UNAVAILABLE>
ONE_LINE_SUMMARY_KO\t<value|->
WORK_PERFORMED_KO\t<value|->
RATIONALE_KO\t<value|->
RESULT_AND_IMPACT_KO\t<value|->
VERIFICATION_KO\t<value|->
REMAINING_AND_NEXT_KO\t<value|->
UNAVAILABLE_REASON\t<value|->
END_PRESENTATION
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V3
TEMPLATE_END";

mod structured_presentation_contract;
pub use structured_presentation_contract::*;

/// Exact Stage 9 reporter declaration selected by one future reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage9ReporterContractVersion {
    /// Historical reporter-evidence V1 declaration.
    V1,
    /// Authority-aware reporter-evidence V2 declaration with the common V1 presentation body.
    V2,
    /// Compact evidence and explanation return with the V2 authority semantics.
    V3,
    /// Narrative evidence without execution-only detail, using the V3 entry return body.
    V4,
    /// Report reentry with an exact transition and selected artifact/verification basis.
    V5,
    /// Explicit failed or unrun Stage 8 reporting; the compact return body is unchanged.
    V6,
    /// Explicit evidence-bound partial-work report without a Stage8 matrix.
    V7,
    /// Structured lists with normal V4 evidence.
    V8,
    /// Structured lists with V5 report reentry evidence.
    V9,
    /// Structured lists with V6 failed/unrun Stage8 evidence.
    V10,
    /// Structured lists with V7 report-only authority and no Stage8 matrix.
    V11,
}

impl Stage9ReporterContractVersion {
    /// The unchanged evidence/authority semantics, independent of presentation syntax.
    #[must_use]
    pub const fn evidence_version(self) -> Self {
        match self {
            Self::V8 => Self::V4, Self::V9 => Self::V5,
            Self::V10 => Self::V6, Self::V11 => Self::V7,
            old => old,
        }
    }
    /// Whether the exact declaration requires structured presentation V4.
    #[must_use]
    pub const fn uses_structured_presentation(self) -> bool {
        matches!(self, Self::V8 | Self::V9 | Self::V10 | Self::V11)
    }

    /// Version-bound file cutoff key; historical handoffs keep their exact field name.
    #[must_use]
    pub const fn cutoff_field(self) -> &'static str {
        match self.evidence_version() {
            Self::V6 => "REPORT_STAGE8_CUTOFF_PREFIX_SHA256",
            Self::V7 => "PARTIAL_REPORT_CUTOFF_PREFIX_SHA256",
            _ => "ACCEPTED_STAGE8_CUTOFF_PREFIX_SHA256",
        }
    }

    /// Whether this version preserves exact logical-attempt authority ownership.
    #[must_use]
    pub const fn uses_authority_owner(self) -> bool {
        matches!(self.evidence_version(), Self::V2 | Self::V3 | Self::V4 | Self::V5 | Self::V6 | Self::V7)
    }

    /// Whether the return binds numbered entries to identities in its immutable input.
    #[must_use]
    pub const fn uses_compact_entries(self) -> bool {
        matches!(self.evidence_version(), Self::V3 | Self::V4 | Self::V5 | Self::V6 | Self::V7)
    }
}

/// Exact state of one Stage 8 verification check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage8CheckState {
    /// A successful result satisfies the contract; explicit adoption distinguishes its original execution.
    Pass,
    /// The check ran and failed its declared result contract.
    Fail,
    /// The check did not run.
    Unrun,
}

/// One decoded row from the strict Stage 8 check matrix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage8CheckRow {
    check_id: String,
    state: Stage8CheckState,
}

impl Stage8CheckRow {
    /// Returns the exact check identity without normalization.
    #[must_use]
    pub fn check_id(&self) -> &str {
        &self.check_id
    }

    /// Returns the exact declared state.
    #[must_use]
    pub const fn state(&self) -> Stage8CheckState {
        self.state
    }
}

/// Derived overall result of one strict Stage 8 check matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage8CheckMatrixOutcome {
    /// Every row is `PASS`.
    Pass,
    /// Every active requirement passed; explicit user exclusions remain unverified.
    RequiredSetSatisfied,
    /// At least one row is `FAIL`, regardless of any other row.
    Fail,
    /// No row is `FAIL` and at least one row is `UNRUN`.
    Unrun,
}

impl Stage8CheckMatrixOutcome {
    /// Binds product results to their explicit reporting decision without weakening legacy PASS.
    #[must_use]
    pub const fn accepts_report_judgment(self, kind: JudgmentKind, next: NextDecision) -> bool {
        matches!((self, kind, next),
            (Self::Pass | Self::RequiredSetSatisfied, JudgmentKind::AcceptedForReport,
                NextDecision::Enter(CanonicalStage::ReportClose))
            | (Self::Fail | Self::Unrun, JudgmentKind::AcceptedIncompleteForReport,
                NextDecision::Enter(CanonicalStage::ReportClose)))
    }

    /// Whether all active requirements are satisfied; reporting also permits explicit FAIL/UNRUN acceptance.
    pub const fn requirements_satisfied(self) -> bool {
        matches!(self, Self::Pass | Self::RequiredSetSatisfied)
    }
}

/// Strictly decoded Stage 8 check matrix and optional exact detailed evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage8CheckMatrix {
    rows: Vec<Stage8CheckRow>,
    outcome: Stage8CheckMatrixOutcome,
    detailed_raw_evidence: Vec<u8>,
    execution_summary: Option<Stage8ExecutionSummary>,
}

/// Verified counts with separate denominators for this attempt and prior successful execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stage8ExecutionSummary {
    /// Checks actually executed in this attempt, including its first failure.
    pub executed: usize,
    /// Prior PASS results adopted with direct source and impact evidence.
    pub adopted: usize,
    /// Required checks not executed or still undetermined.
    pub unrun: usize,
}

impl Stage8CheckMatrix {
    /// Attaches the application-validated provenance counts without changing the raw return.
    #[must_use]
    pub fn with_execution_summary(mut self, summary: Stage8ExecutionSummary) -> Result<Self, DelegationError> {
        let passes = self.rows.iter().filter(|row| row.state == Stage8CheckState::Pass).count();
        let unrun = self.rows.iter().filter(|row| row.state == Stage8CheckState::Unrun).count();
        if summary.adopted > passes || summary.unrun != unrun
            || summary.executed.checked_add(summary.adopted).and_then(|n| n.checked_add(summary.unrun)) != Some(self.rows.len()) {
            return Err(DelegationError::InvalidStage8CheckMatrix);
        }
        self.execution_summary = Some(summary);
        Ok(self)
    }

    /// Historical returns have no provenance counts; absence is not zero execution.
    #[must_use]
    pub const fn execution_summary(&self) -> Option<Stage8ExecutionSummary> {
        self.execution_summary
    }
    /// Returns the one-or-more exact matrix rows.
    #[must_use]
    pub fn rows(&self) -> &[Stage8CheckRow] {
        &self.rows
    }

    /// Returns the fail-first, then-unrun, otherwise-pass derived result.
    #[must_use]
    pub const fn outcome(&self) -> Stage8CheckMatrixOutcome {
        self.outcome
    }

    /// Returns optional raw UTF-8 evidence following the end marker, without normalization.
    #[must_use]
    pub fn detailed_raw_evidence(&self) -> &[u8] {
        &self.detailed_raw_evidence
    }
}

#[derive(Clone, Copy)]
enum DelegatedPromptVersion {
    FullEvidenceV1,
    RoleScopedV2,
    RoleScopedV3,
    RoleScopedV4,
}

/// One active delegated-stage attempt that may be dispatched exactly once semantically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DelegatedAttempt {
    stage: CanonicalStage,
    sequence: NonZeroU64,
}

impl DelegatedAttempt {
    /// Derives a delegated attempt from an active Stage 4 through Stage 9 state.
    ///
    /// Stage 9 report-close operations are deliberately rejected even though they retain a Stage
    /// 9 attempt: only the active reporter phase is delegated.
    ///
    /// # Errors
    ///
    /// Returns an error unless `state` is an active Stage 4 through Stage 9 reporter/worker phase.
    pub fn from_active(state: CycleState) -> Result<Self, DelegationError> {
        let CycleStateView::Active(attempt) = state.view() else {
            return Err(DelegationError::DelegatedStageNotActive);
        };
        expected_role(attempt.stage()).ok_or(DelegationError::UnsupportedDelegatedStage)?;
        Ok(Self { stage: attempt.stage(), sequence: attempt.sequence() })
    }

    /// Returns the canonical stage.
    #[must_use]
    pub const fn stage(self) -> CanonicalStage {
        self.stage
    }

    /// Returns the cycle-local attempt sequence.
    #[must_use]
    pub const fn sequence(self) -> NonZeroU64 {
        self.sequence
    }

    /// Returns the only delegated role allowed for this stage.
    ///
    /// # Panics
    ///
    /// This value can only panic if the private `DelegatedAttempt` invariant is broken internally.
    #[must_use]
    pub fn expected_role(self) -> CanonicalRole {
        expected_role(self.stage).expect("DelegatedAttempt always has a delegated stage")
    }

    /// Returns whether this attempt is the active attempt retained by `state`.
    #[must_use]
    pub fn matches_state(self, state: CycleState) -> bool {
        matches!(
            state.view(),
            CycleStateView::Active(attempt)
                if attempt.stage() == self.stage && attempt.sequence() == self.sequence
        )
    }
}

/// Caller-supplied fields required for one complete delegated-stage injection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteDelegatedInjectionInput {
    /// Harness-internal cycle identity.
    pub cycle_id: String,
    /// Stable semantic dispatch identity for idempotent retries.
    pub dispatch_id: String,
    /// Target delegated responsibility.
    pub target_role: CanonicalRole,
    /// Harness logical identity assigned to the delegated agent.
    pub logical_agent_id: String,
    /// Expected logical parent identity.
    pub expected_logical_parent_id: String,
    /// Expected actual runtime session identity.
    pub expected_runtime_session_id: String,
    /// Expected actual runtime turn identity.
    pub expected_runtime_turn_id: String,
    /// Exact purpose of this delegated attempt.
    pub purpose: String,
    /// Relevant context selected for the attempt.
    pub relevant_context: String,
    /// Concrete work information supplied to the role.
    pub work_information: String,
    /// Required output contract.
    pub expected_output: String,
    /// Exact user-approved scope.
    pub approved_scope: String,
    /// Canonical record ID of the approval evidence.
    pub approval_evidence_record_id: String,
    /// Current orchestra overall plan text.
    pub orchestra_plan: String,
    /// Current orchestra plan revision identity.
    pub orchestra_plan_revision: String,
    /// Canonical record ID of the overall plan source.
    pub orchestra_plan_record_id: String,
    /// Stage-specific concrete plan, fix list, corrected input, test input, or report input.
    pub stage_work_input: String,
    /// Clean-architecture constraints.
    pub architecture_constraints: String,
    /// Existing-structure preservation constraints.
    pub existing_structure_constraints: String,
    /// Attempt-specific cautions.
    pub cautions: String,
    /// Attempt-specific key information.
    pub key_information: String,
    /// Canonical record ID of the judgment that authorizes this dispatch.
    pub previous_judgment_record_id: String,
    /// Exact next decision made by that previous judgment.
    pub previous_next_decision: NextDecision,
    /// Stage 9 report-specific source and close-operation contract.
    pub report_contract: ReportInjectionContract,
    /// Exact success criteria for the delegated role.
    pub success_criteria: String,
    /// Exact stop/failure criteria for the delegated role.
    pub stop_criteria: String,
}

/// Exact approved product authority, retained byte for byte in historical XDI1 payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedDelegationAuthority {
    /// Original approved authority field.
    pub approved_scope: String,
    /// Original approved authority field.
    pub approval_evidence_record_id: String,
    /// Original approved authority field.
    pub orchestra_plan: String,
    /// Original approved authority field.
    pub orchestra_plan_revision: String,
    /// Original approved authority field.
    pub orchestra_plan_record_id: String,
}

/// Reporting authority cannot authorize product work, even when earlier approval exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegatedInjectionAuthority {
    /// Existing product authority.
    Approved(ApprovedDelegationAuthority),
    /// Exact partial-report entry and original intake; optional approval is historical evidence.
    ReportOnly {
        /// Dedicated evidence-bound reporting judgment.
        report_entry_record_id: String,
        /// Actual admitted user request.
        intake_record_id: String,
        /// Real prior approval, when one exists.
        approved: Option<ApprovedDelegationAuthority>,
    },
}
impl DelegatedInjectionAuthority {
    /// Returns real approved data only when it exists; this does not confer product rights.
    #[must_use]
    pub fn approved(&self) -> Option<&ApprovedDelegationAuthority> {
        match self { Self::Approved(value) => Some(value), Self::ReportOnly { approved, .. } => approved.as_ref() }
    }
}

/// Common instruction fields with an explicit authority kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedInjectionData {
    /// Harness-internal cycle identity.
    pub cycle_id: String,
    /// Stable semantic dispatch identity for idempotent retries.
    pub dispatch_id: String,
    /// Target delegated responsibility.
    pub target_role: CanonicalRole,
    /// Harness logical identity assigned to the delegated agent.
    pub logical_agent_id: String,
    /// Expected logical parent identity.
    pub expected_logical_parent_id: String,
    /// Expected actual runtime session identity.
    pub expected_runtime_session_id: String,
    /// Expected actual runtime turn identity.
    pub expected_runtime_turn_id: String,
    /// Exact purpose of this delegated attempt.
    pub purpose: String,
    /// Relevant context selected for the attempt.
    pub relevant_context: String,
    /// Concrete work information supplied to the role.
    pub work_information: String,
    /// Required output contract.
    pub expected_output: String,
    /// Explicit product approval or report-only authority.
    pub authority: DelegatedInjectionAuthority,
    /// Stage-specific concrete plan, fix list, corrected input, test input, or report input.
    pub stage_work_input: String,
    /// Clean-architecture constraints.
    pub architecture_constraints: String,
    /// Existing-structure preservation constraints.
    pub existing_structure_constraints: String,
    /// Attempt-specific cautions.
    pub cautions: String,
    /// Attempt-specific key information.
    pub key_information: String,
    /// Canonical record ID of the judgment that authorizes this dispatch.
    pub previous_judgment_record_id: String,
    /// Exact next decision made by that previous judgment.
    pub previous_next_decision: NextDecision,
    /// Stage 9 report-specific source and close-operation contract.
    pub report_contract: ReportInjectionContract,
    /// Exact success criteria for the delegated role.
    pub success_criteria: String,
    /// Exact stop/failure criteria for the delegated role.
    pub stop_criteria: String,
}

impl From<CompleteDelegatedInjectionInput> for DelegatedInjectionData {
    fn from(input: CompleteDelegatedInjectionInput) -> Self {
        Self {
            cycle_id: input.cycle_id,
            dispatch_id: input.dispatch_id,
            target_role: input.target_role,
            logical_agent_id: input.logical_agent_id,
            expected_logical_parent_id: input.expected_logical_parent_id,
            expected_runtime_session_id: input.expected_runtime_session_id,
            expected_runtime_turn_id: input.expected_runtime_turn_id,
            purpose: input.purpose,
            relevant_context: input.relevant_context,
            work_information: input.work_information,
            expected_output: input.expected_output,
            stage_work_input: input.stage_work_input,
            architecture_constraints: input.architecture_constraints,
            existing_structure_constraints: input.existing_structure_constraints,
            cautions: input.cautions,
            key_information: input.key_information,
            previous_judgment_record_id: input.previous_judgment_record_id,
            previous_next_decision: input.previous_next_decision,
            report_contract: input.report_contract,
            success_criteria: input.success_criteria,
            stop_criteria: input.stop_criteria,
            authority: DelegatedInjectionAuthority::Approved(ApprovedDelegationAuthority {
                approved_scope: input.approved_scope,
                approval_evidence_record_id: input.approval_evidence_record_id,
                orchestra_plan: input.orchestra_plan,
                orchestra_plan_revision: input.orchestra_plan_revision,
                orchestra_plan_record_id: input.orchestra_plan_record_id,
            }),
        }
    }
}


/// Stage 9-only report injection requirements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportInjectionContract {
    /// The delegated attempt is Stage 4 through Stage 8.
    NotApplicable,
    /// Stage 9 reporter trust, evidence, artifact, and live-check requirements.
    Required {
        /// Exact trusted-source cutoff for report input.
        source_trust_cutoff: String,
        /// Required code-change evidence rule.
        code_change_requirement: String,
        /// Missing-evidence manifest requirement.
        missing_evidence_manifest: String,
        /// Artifact, publish, readback, and readiness contract.
        artifact_publish_readiness_contract: String,
        /// Matching server/port and exact-cycle browser contract.
        server_browser_contract: String,
    },
}

impl ReportInjectionContract {
    /// Creates the exact Stage 9 report injection contract.
    #[must_use]
    pub fn required(
        source_trust_cutoff: impl Into<String>,
        code_change_requirement: impl Into<String>,
        missing_evidence_manifest: impl Into<String>,
        artifact_publish_readiness_contract: impl Into<String>,
        server_browser_contract: impl Into<String>,
    ) -> Self {
        Self::Required {
            source_trust_cutoff: source_trust_cutoff.into(),
            code_change_requirement: code_change_requirement.into(),
            missing_evidence_manifest: missing_evidence_manifest.into(),
            artifact_publish_readiness_contract: artifact_publish_readiness_contract.into(),
            server_browser_contract: server_browser_contract.into(),
        }
    }
}

/// Exact user-approved scope carried by a delegated approval-authority source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedApprovalAuthority {
    approved_scope: String,
}

impl DelegatedApprovalAuthority {
    /// Creates exact approval authority without trimming or normalizing its scope text.
    ///
    /// # Errors
    ///
    /// Returns an error when `approved_scope` is blank or contains a NUL byte.
    pub fn new(approved_scope: impl Into<String>) -> Result<Self, DelegationError> {
        let approved_scope = approved_scope.into();
        validate_text("approved_scope", &approved_scope)?;
        Ok(Self { approved_scope })
    }

    /// Restores and validates one canonical `XAA1` approval-authority payload.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, truncated, noncanonical, trailing, checksum-mismatched,
    /// blank, or NUL-containing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DelegationError> {
        let mut reader = Reader::new(bytes, CodecKind::ApprovalAuthority);
        if reader.take(APPROVAL_AUTHORITY_MAGIC.len())? != APPROVAL_AUTHORITY_MAGIC {
            return Err(DelegationError::InvalidApprovalAuthorityEncoding);
        }
        let authority = Self::new(reader.string()?)?;
        reader.take(AUTHORITY_CHECKSUM_LENGTH)?;
        if !reader.is_empty() || authority.encode() != bytes {
            return Err(DelegationError::InvalidApprovalAuthorityEncoding);
        }
        Ok(authority)
    }

    /// Encodes the exact scope using the canonical `XAA1` length-framed UTF-8 codec.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(APPROVAL_AUTHORITY_MAGIC);
        put_string(&mut output, &self.approved_scope);
        append_payload_checksum(&mut output);
        output
    }

    /// Returns the exact approved scope without normalization.
    #[must_use]
    pub fn approved_scope(&self) -> &str {
        &self.approved_scope
    }
}

/// Exact orchestra plan and revision carried by a delegated plan-authority source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedPlanAuthority {
    orchestra_plan: String,
    orchestra_plan_revision: String,
}

impl DelegatedPlanAuthority {
    /// Creates exact plan authority without trimming or normalizing either field.
    ///
    /// # Errors
    ///
    /// Returns an error when either field is blank or contains a NUL byte.
    pub fn new(
        orchestra_plan: impl Into<String>,
        orchestra_plan_revision: impl Into<String>,
    ) -> Result<Self, DelegationError> {
        let orchestra_plan = orchestra_plan.into();
        let orchestra_plan_revision = orchestra_plan_revision.into();
        validate_text("orchestra_plan", &orchestra_plan)?;
        validate_text("orchestra_plan_revision", &orchestra_plan_revision)?;
        Ok(Self { orchestra_plan, orchestra_plan_revision })
    }

    /// Restores and validates one canonical `XPA1` plan-authority payload.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, truncated, noncanonical, trailing, checksum-mismatched,
    /// blank, or NUL-containing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DelegationError> {
        let mut reader = Reader::new(bytes, CodecKind::PlanAuthority);
        if reader.take(PLAN_AUTHORITY_MAGIC.len())? != PLAN_AUTHORITY_MAGIC {
            return Err(DelegationError::InvalidPlanAuthorityEncoding);
        }
        let authority = Self::new(reader.string()?, reader.string()?)?;
        reader.take(AUTHORITY_CHECKSUM_LENGTH)?;
        if !reader.is_empty() || authority.encode() != bytes {
            return Err(DelegationError::InvalidPlanAuthorityEncoding);
        }
        Ok(authority)
    }

    /// Encodes the exact plan and revision using the canonical `XPA1` length-framed UTF-8 codec.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(PLAN_AUTHORITY_MAGIC);
        put_string(&mut output, &self.orchestra_plan);
        put_string(&mut output, &self.orchestra_plan_revision);
        append_payload_checksum(&mut output);
        output
    }

    /// Returns the exact orchestra plan without normalization.
    #[must_use]
    pub fn orchestra_plan(&self) -> &str {
        &self.orchestra_plan
    }

    /// Returns the exact orchestra-plan revision without normalization.
    #[must_use]
    pub fn orchestra_plan_revision(&self) -> &str {
        &self.orchestra_plan_revision
    }
}

/// Validated complete injection for one delegated attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteDelegatedInjection {
    attempt: DelegatedAttempt,
    state_fingerprint: CycleStateFingerprint,
    input: DelegatedInjectionData,
    exact_prompt: Vec<u8>,
}

impl CompleteDelegatedInjection {
    /// Validates every required injection field against the current active attempt.
    ///
    /// # Errors
    ///
    /// Returns an error for an inactive/unsupported stage, mismatched role or gate, blank/NUL
    /// field, or empty exact prompt.
    pub fn new(
        state: CycleState,
        input: CompleteDelegatedInjectionInput,
    ) -> Result<Self, DelegationError> {
        Self::new_with_prompt_version(state, input.into(), DelegatedPromptVersion::FullEvidenceV1)
    }

    fn new_with_prompt_version(
        state: CycleState,
        input: DelegatedInjectionData,
        prompt_version: DelegatedPromptVersion,
    ) -> Result<Self, DelegationError> {
        let attempt = DelegatedAttempt::from_active(state)?;
        validate_injection(attempt, &input)?;
        let state_fingerprint = CycleStateFingerprint::of(state);
        let exact_prompt = build_exact_prompt(prompt_version, attempt, state_fingerprint, &input);
        Ok(Self { attempt, state_fingerprint, input, exact_prompt })
    }

    /// Creates a role-scoped production injection that declares its exact delegated-return
    /// correlation line at the start of `expected_output`.
    ///
    /// The correlation digest excludes `expected_output` and the rendered prompt, so adding the
    /// declaration cannot make the identity circular. [`Self::new`] remains available for exact
    /// readback of older injections that did not declare this contract.
    ///
    /// # Errors
    ///
    /// Returns the same validation failures as [`Self::new`].
    pub fn new_with_return_correlation(
        state: CycleState,
        input: CompleteDelegatedInjectionInput,
    ) -> Result<Self, DelegationError> {
        Self::new_with_return_correlation_version(
            state,
            input.into(),
            DelegatedPromptVersion::RoleScopedV4,
        )
    }

    /// Constructs an explicitly typed instruction, including report-only XDI2 authority.
    /// # Errors
    /// Rejects invalid authority, stage, identity, contract or blank required fields.
    pub fn new_with_authority(state: CycleState, input: DelegatedInjectionData) -> Result<Self, DelegationError> {
        Self::new_with_return_correlation_version(state, input, DelegatedPromptVersion::RoleScopedV4)
    }

    fn new_with_return_correlation_version(
        state: CycleState,
        input: DelegatedInjectionData,
        prompt_version: DelegatedPromptVersion,
    ) -> Result<Self, DelegationError> {
        Self::new_with_return_directive(state, input, prompt_version, DELEGATED_RETURN_CORRELATION_DIRECTIVE)
    }

    fn new_with_return_directive(
        state: CycleState,
        mut input: DelegatedInjectionData,
        prompt_version: DelegatedPromptVersion,
        directive: &str,
    ) -> Result<Self, DelegationError> {
        let attempt = DelegatedAttempt::from_active(state)?;
        validate_injection(attempt, &input)?;
        let state_fingerprint = CycleStateFingerprint::of(state);
        let correlation_line =
            delegated_return_correlation_line(attempt, state_fingerprint, &input);
        input.expected_output = format!(
            "{correlation_line}\n{directive}\n{}",
            input.expected_output
        );
        Self::new_with_prompt_version(state, input, prompt_version)
    }

    /// Rebuilds a correlated injection with the exact prompt version already stored durably.
    ///
    /// # Errors
    ///
    /// Returns an error when the durable injection lacks the correlation declaration, uses an
    /// unknown prompt version, differs in input/attempt/fingerprint, or is neither the current
    /// prompt nor an exact supported stored prompt profile.
    pub fn replay_with_return_correlation(
        state: CycleState,
        input: CompleteDelegatedInjectionInput,
        durable: &Self,
    ) -> Result<Self, DelegationError> {
        let (directive, _) = durable.stored_correlated_body()
            .ok_or(DelegationError::InvalidInjectionEncoding)?;
        let prompt_version = delegated_prompt_version(durable.exact_prompt())?;
        let mut rebuilt =
            Self::new_with_return_directive(state, input.into(), prompt_version, directive)?;
        if durable.attempt != rebuilt.attempt
            || durable.state_fingerprint != rebuilt.state_fingerprint
            || durable.input != rebuilt.input
        {
            return Err(DelegationError::InvalidInjectionEncoding);
        }
        if !matches_stored_prompt(
            prompt_version,
            rebuilt.attempt,
            rebuilt.state_fingerprint,
            &rebuilt.input,
            &durable.exact_prompt,
        ) {
            return Err(DelegationError::InvalidInjectionEncoding);
        }
        rebuilt.exact_prompt = durable.exact_prompt.clone();
        Ok(rebuilt)
    }

    /// Restores an exact approved `XDI1` or report-only `XDI2` injection payload.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, truncated, noncanonical, or semantically invalid bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DelegationError> {
        let mut reader = Reader::new(bytes, CodecKind::Injection);
        let magic = reader.take(INJECTION_MAGIC.len())?;
        if magic != INJECTION_MAGIC && magic != b"XDI2" {
            return Err(DelegationError::InvalidInjectionEncoding);
        }
        let report_only = magic == b"XDI2";
        let cycle_id = reader.string()?;
        let dispatch_id = reader.string()?;
        let stage = decode_stage(reader.u8()?)?;
        let sequence =
            NonZeroU64::new(reader.u64()?).ok_or(DelegationError::InvalidInjectionEncoding)?;
        let state_fingerprint = CycleStateFingerprint::try_from_slice(reader.take(32)?)?;
        let target_role = decode_role(reader.u8()?)?;
        let logical_agent_id = reader.string()?;
        let expected_logical_parent_id = reader.string()?;
        let expected_runtime_session_id = reader.string()?;
        let expected_runtime_turn_id = reader.string()?;
        let purpose = reader.string()?;
        let relevant_context = reader.string()?;
        let work_information = reader.string()?;
        let expected_output = reader.string()?;
        let authority = if report_only {
            let report_entry_record_id = reader.string()?;
            let intake_record_id = reader.string()?;
            let approved = match reader.u8()? {
                0 => None,
                1 => Some(read_approved_authority(&mut reader)?),
                _ => return Err(DelegationError::InvalidInjectionEncoding),
            };
            DelegatedInjectionAuthority::ReportOnly { report_entry_record_id, intake_record_id, approved }
        } else { DelegatedInjectionAuthority::Approved(read_approved_authority(&mut reader)?) };
        let stage_work_input = reader.string()?;
        let architecture_constraints = reader.string()?;
        let existing_structure_constraints = reader.string()?;
        let cautions = reader.string()?;
        let key_information = reader.string()?;
        let previous_judgment_record_id = reader.string()?;
        let previous_next_decision = decode_dispatch_decision(&mut reader)?;
        let report_contract = decode_report_contract(&mut reader)?;
        let success_criteria = reader.string()?;
        let stop_criteria = reader.string()?;
        let exact_prompt = reader.bytes()?.to_vec();
        if !reader.is_empty() {
            return Err(DelegationError::InvalidInjectionEncoding);
        }

        let attempt = DelegatedAttempt { stage, sequence };
        let input = DelegatedInjectionData {
            cycle_id,
            dispatch_id,
            target_role,
            logical_agent_id,
            expected_logical_parent_id,
            expected_runtime_session_id,
            expected_runtime_turn_id,
            purpose,
            relevant_context,
            work_information,
            expected_output,
            authority,
            stage_work_input,
            architecture_constraints,
            existing_structure_constraints,
            cautions,
            key_information,
            previous_judgment_record_id,
            previous_next_decision,
            report_contract,
            success_criteria,
            stop_criteria,
        };
        validate_injection(attempt, &input)?;
        let prompt_version = delegated_prompt_version(&exact_prompt)?;
        if !matches_stored_prompt(prompt_version, attempt, state_fingerprint, &input, &exact_prompt) {
            return Err(DelegationError::InvalidInjectionEncoding);
        }
        Ok(Self { attempt, state_fingerprint, input, exact_prompt })
    }

    /// Encodes approved authority as `XDI1` and report-only authority as `XDI2`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(match &self.input.authority {
            DelegatedInjectionAuthority::Approved(_) => INJECTION_MAGIC,
            DelegatedInjectionAuthority::ReportOnly { .. } => b"XDI2",
        });
        put_string(&mut output, &self.input.cycle_id);
        put_string(&mut output, &self.input.dispatch_id);
        output.push(self.attempt.stage.number());
        output.extend_from_slice(&self.attempt.sequence.get().to_be_bytes());
        output.extend_from_slice(self.state_fingerprint.digest().as_bytes());
        output.push(role_code(self.input.target_role));
        for value in [
            &self.input.logical_agent_id,
            &self.input.expected_logical_parent_id,
            &self.input.expected_runtime_session_id,
            &self.input.expected_runtime_turn_id,
            &self.input.purpose,
            &self.input.relevant_context,
            &self.input.work_information,
            &self.input.expected_output,
        ] { put_string(&mut output, value); }
        match &self.input.authority {
            DelegatedInjectionAuthority::Approved(value) => write_approved_authority(&mut output, value),
            DelegatedInjectionAuthority::ReportOnly { report_entry_record_id, intake_record_id, approved } => {
                put_string(&mut output, report_entry_record_id);
                put_string(&mut output, intake_record_id);
                output.push(u8::from(approved.is_some()));
                if let Some(value) = approved { write_approved_authority(&mut output, value); }
            }
        }
        for value in [
            &self.input.stage_work_input,
            &self.input.architecture_constraints,
            &self.input.existing_structure_constraints,
            &self.input.cautions,
            &self.input.key_information,
            &self.input.previous_judgment_record_id,
        ] {
            put_string(&mut output, value);
        }
        encode_dispatch_decision(&mut output, self.input.previous_next_decision);
        encode_report_contract(&mut output, &self.input.report_contract);
        put_string(&mut output, &self.input.success_criteria);
        put_string(&mut output, &self.input.stop_criteria);
        put_bytes(&mut output, &self.exact_prompt);
        output
    }

    /// Returns the delegated attempt.
    #[must_use]
    pub const fn attempt(&self) -> DelegatedAttempt {
        self.attempt
    }

    /// Returns the state fingerprint captured before dispatch.
    #[must_use]
    pub const fn state_fingerprint(&self) -> CycleStateFingerprint {
        self.state_fingerprint
    }

    /// Returns the cycle identity.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.input.cycle_id
    }

    /// Returns the stable semantic dispatch identity.
    #[must_use]
    pub fn dispatch_id(&self) -> &str {
        &self.input.dispatch_id
    }

    /// Returns the target role.
    #[must_use]
    pub const fn target_role(&self) -> CanonicalRole {
        self.input.target_role
    }

    /// Returns the logical delegated-agent identity.
    #[must_use]
    pub fn logical_agent_id(&self) -> &str {
        &self.input.logical_agent_id
    }

    /// Returns the expected logical parent identity.
    #[must_use]
    pub fn expected_logical_parent_id(&self) -> &str {
        &self.input.expected_logical_parent_id
    }

    /// Returns the expected runtime session identity.
    #[must_use]
    pub fn expected_runtime_session_id(&self) -> &str {
        &self.input.expected_runtime_session_id
    }

    /// Returns the expected runtime turn identity.
    #[must_use]
    pub fn expected_runtime_turn_id(&self) -> &str {
        &self.input.expected_runtime_turn_id
    }

    /// Returns the explicit authority kind; report-only is never a product approval.
    #[must_use]
    pub fn authority(&self) -> &DelegatedInjectionAuthority { &self.input.authority }

    /// Returns the exact user-approved scope carried by this injection.
    #[must_use]
    pub fn approved_scope(&self) -> Option<&str> {
        self.input.authority.approved().map(|value| value.approved_scope.as_str())
    }

    /// Returns the exact orchestra plan carried by this injection.
    #[must_use]
    pub fn orchestra_plan(&self) -> Option<&str> {
        self.input.authority.approved().map(|value| value.orchestra_plan.as_str())
    }

    /// Returns the exact orchestra-plan revision carried by this injection.
    #[must_use]
    pub fn orchestra_plan_revision(&self) -> Option<&str> {
        self.input.authority.approved().map(|value| value.orchestra_plan_revision.as_str())
    }

    /// Returns the approval evidence record ID.
    #[must_use]
    pub fn approval_evidence_record_id(&self) -> Option<&str> {
        self.input.authority.approved().map(|value| value.approval_evidence_record_id.as_str())
    }

    /// Returns the orchestra-plan record ID.
    #[must_use]
    pub fn orchestra_plan_record_id(&self) -> Option<&str> {
        self.input.authority.approved().map(|value| value.orchestra_plan_record_id.as_str())
    }

    /// Returns the previous judgment record ID.
    #[must_use]
    pub fn previous_judgment_record_id(&self) -> &str {
        &self.input.previous_judgment_record_id
    }

    /// Returns the exact delegated purpose without the rendered prompt envelope.
    #[must_use]
    pub fn purpose(&self) -> &str {
        &self.input.purpose
    }

    /// Returns the exact role constraints and retained transition context.
    pub fn cautions(&self) -> &str {
        &self.input.cautions
    }

    /// Returns exact delegated work information without the rendered prompt envelope.
    #[must_use]
    pub fn work_information(&self) -> &str {
        &self.input.work_information
    }

    /// Returns exact stage-specific work input without the rendered prompt envelope.
    #[must_use]
    pub fn stage_work_input(&self) -> &str {
        &self.input.stage_work_input
    }

    /// Returns the exact declared output contract without the rendered prompt envelope.
    #[must_use]
    pub fn expected_output(&self) -> &str {
        &self.input.expected_output
    }

    /// Returns the exact success criteria without the rendered prompt envelope.
    #[must_use]
    pub fn success_criteria(&self) -> &str {
        &self.input.success_criteria
    }

    /// Returns the exact stop criteria without the rendered prompt envelope.
    #[must_use]
    pub fn stop_criteria(&self) -> &str {
        &self.input.stop_criteria
    }

    /// Returns the previous judgment's exact next decision.
    #[must_use]
    pub const fn previous_next_decision(&self) -> NextDecision {
        self.input.previous_next_decision
    }

    /// Returns the Stage 9-specific report injection contract.
    #[must_use]
    pub const fn report_contract(&self) -> &ReportInjectionContract {
        &self.input.report_contract
    }

    /// Returns the exact prompt bytes.
    #[must_use]
    pub fn exact_prompt(&self) -> &[u8] {
        &self.exact_prompt
    }

    /// Returns the exact prompt hash expected at runtime start.
    #[must_use]
    pub fn prompt_hash(&self) -> Sha256Digest {
        Sha256Digest::of_payload(&self.exact_prompt)
    }

    /// Returns the deterministic exact ASCII line for this injection's delegated return.
    #[must_use]
    pub fn delegated_return_correlation_line(&self) -> String {
        delegated_return_correlation_line(self.attempt, self.state_fingerprint, &self.input)
    }

    /// Returns whether this stored injection explicitly declares the V1 return-correlation
    /// contract at the start of `expected_output`.
    #[must_use]
    pub fn declares_delegated_return_correlation(&self) -> bool {
        self.stored_correlated_body().is_some()
    }

    /// Returns whether this exact Stage 8 injection declares the strict check-matrix contract.
    #[must_use]
    pub fn declares_stage8_check_matrix_contract(&self) -> bool {
        if self.attempt.stage() != CanonicalStage::Verification {
            return false;
        }
        self.declares_exact_correlated_output(STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT)
            || self.declares_exact_correlated_output(LEGACY_STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT)
            || self.declares_selective_verification_contract()
    }

    /// Only explicitly selected new verification instructions use per-check adoption semantics.
    #[must_use]
    pub fn declares_selective_verification_contract(&self) -> bool {
        self.attempt.stage() == CanonicalStage::Verification
            && (self.declares_exact_correlated_output(STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT)
                || self.declares_exact_correlated_output(STAGE8_INDEPENDENT_CHECK_MATRIX_OUTPUT_CONTRACT)
                || self.declares_revised_verification_contract())
    }

    /// Selects the new decoder from the immutable instruction, never from returned bytes.
    pub fn declares_revised_verification_contract(&self) -> bool {
        self.attempt.stage() == CanonicalStage::Verification
            && (self.declares_exact_correlated_output(revised_matrix::OUTPUT_CONTRACT)
                || self.declares_exact_correlated_output(revised_matrix::INDEPENDENT_OUTPUT_CONTRACT))
    }

    /// Selects success-prerequisite policy from saved instructions, never returned JSON.
    pub fn declares_independent_verification_contract(&self) -> bool {
        self.attempt.stage() == CanonicalStage::Verification
            && (self.declares_exact_correlated_output(STAGE8_INDEPENDENT_CHECK_MATRIX_OUTPUT_CONTRACT)
                || self.declares_exact_correlated_output(revised_matrix::INDEPENDENT_OUTPUT_CONTRACT))
    }

    /// Returns whether this Stage 5/7 injection declares the exact code-change-set contract.
    #[must_use]
    pub fn declares_stage_code_change_set_contract(&self) -> bool {
        self.stage_code_change_contract_version().is_some()
    }

    /// Uses the durable instruction, never the returned payload, to select its decoder.
    #[must_use]
    pub fn stage_code_change_contract_version(&self) -> Option<crate::project_report::StageCodeChangeVersion> {
        use crate::project_report::StageCodeChangeVersion;
        if !matches!(
            self.attempt.stage(),
            CanonicalStage::Implementation | CanonicalStage::Correction
        ) { return None; }
        if self.declares_exact_correlated_output(STORED_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT_V4) {
            Some(StageCodeChangeVersion::V4)
        } else if self.declares_exact_correlated_output(STORED_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT) {
            Some(StageCodeChangeVersion::V3)
        } else if self.declares_exact_correlated_output(STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT) {
            Some(StageCodeChangeVersion::V2)
        } else if self.declares_exact_correlated_output(LEGACY_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT) {
            Some(StageCodeChangeVersion::V1)
        } else { None }
    }

    /// Returns whether this Stage 6 injection declares the exact review-finding-set contract.
    #[must_use]
    pub fn declares_stage_review_finding_set_contract(&self) -> bool {
        self.attempt.stage() == CanonicalStage::Review
            && self.declares_exact_correlated_output(STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT)
    }

    /// Returns whether this Stage 7 injection carries the exact future work-input header/schema.
    #[must_use]
    pub fn declares_stage7_work_input_v1(&self) -> bool {
        if self.attempt.stage() != CanonicalStage::Correction {
            return false;
        }
        self.input.stage_work_input.starts_with(&format!(
            "{STAGE7_WORK_INPUT_V1}\n{{\"schema\":\"{STAGE7_WORK_INPUT_SCHEMA_V1}\","
        ))
    }

    /// Returns whether this exact Stage 9 injection declares the strict developer-presentation
    /// sequence contract.
    #[must_use]
    pub fn declares_stage9_developer_presentation_contract(&self) -> bool {
        self.stage9_reporter_contract_version().is_some()
    }

    /// Returns whether this Stage 9 injection declares the exact historical V1 contract.
    #[must_use]
    pub fn declares_stage9_developer_presentation_contract_v1(&self) -> bool {
        self.stage9_reporter_contract_version() == Some(Stage9ReporterContractVersion::V1)
    }

    /// Returns whether this Stage 9 injection declares the exact authority-aware V2 contract.
    #[must_use]
    pub fn declares_stage9_developer_presentation_contract_v2(&self) -> bool {
        self.stage9_reporter_contract_version() == Some(Stage9ReporterContractVersion::V2)
    }

    /// Returns the exact Stage 9 declaration version without inferring a historical default.
    #[must_use]
    pub fn stage9_reporter_contract_version(&self) -> Option<Stage9ReporterContractVersion> {
        if self.attempt.stage() != CanonicalStage::ReportClose {
            return None;
        }
        if self.declares_exact_correlated_output(
            STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT,
        ) {
            return Some(Stage9ReporterContractVersion::V1);
        }
        if self.declares_exact_correlated_output(
            STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V2,
        ) {
            return Some(Stage9ReporterContractVersion::V2);
        }
        if self.declares_exact_correlated_output(STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V8) {
            return Some(Stage9ReporterContractVersion::V8);
        }
        if self.declares_exact_correlated_output(STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V9) {
            return Some(Stage9ReporterContractVersion::V9);
        }
        if self.declares_exact_correlated_output(STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V10) {
            return Some(Stage9ReporterContractVersion::V10);
        }
        if self.declares_exact_correlated_output(STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V11) {
            return Some(Stage9ReporterContractVersion::V11);
        }
        if self.declares_exact_correlated_output(STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V3) {
            return Some(Stage9ReporterContractVersion::V3);
        }
        if self.declares_exact_correlated_output(STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V7) {
            return Some(Stage9ReporterContractVersion::V7);
        }
        if self.declares_exact_correlated_output(STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V6) {
            return Some(Stage9ReporterContractVersion::V6);
        }
        if self.declares_exact_correlated_output(STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V5) {
            return Some(Stage9ReporterContractVersion::V5);
        }
        if self.declares_exact_correlated_output(STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V4) {
            return Some(Stage9ReporterContractVersion::V4);
        }
        None
    }

    fn stored_correlated_body(&self) -> Option<(&'static str, &str)> {
        stored_output_contracts::correlated_body(
            delegated_prompt_version(self.exact_prompt()).ok()?,
            &self.delegated_return_correlation_line(),
            &self.input.expected_output,
        )
    }

    fn declares_exact_correlated_output(&self, contract: &str) -> bool {
        self.stored_correlated_body().is_some_and(|(directive, body)| {
            stored_output_contracts::matches_contract(
                directive, body, contract, self.attempt.stage() == CanonicalStage::Verification,
            )
        })
    }

    /// Decodes one exact Stage 8 return under this injection's declared matrix contract.
    ///
    /// This read-only surface lets report projection reuse the same strict decoder as the live
    /// delegated lifecycle. It does not accept prose fallback or infer check results.
    ///
    /// # Errors
    ///
    /// Returns an error unless this is a Stage 8 injection with the exact matrix contract and the
    /// supplied bytes are its canonical correlated return.
    pub fn decode_stage8_check_matrix_return(
        &self,
        exact_payload: &[u8],
    ) -> Result<Stage8CheckMatrix, DelegationError> {
        if !self.declares_stage8_check_matrix_contract() {
            return Err(DelegationError::Stage8CheckMatrixContractNotDeclared);
        }
        decode_stage8_check_matrix(self, exact_payload)
    }

    /// Decodes the common V1 developer-presentation body under an exact V1 or V2 declaration.
    ///
    /// # Errors
    ///
    /// Returns an error for an absent, mixed, or near-match declaration or a malformed correlated
    /// return.
    pub fn decode_stage9_developer_presentations_return(
        &self,
        exact_payload: &[u8],
    ) -> Result<Stage9DeveloperPresentationSequenceV1, DelegationError> {
        if !matches!(self.stage9_reporter_contract_version(), Some(Stage9ReporterContractVersion::V1 | Stage9ReporterContractVersion::V2)) {
            return Err(DelegationError::Stage9DeveloperPresentationContractNotDeclared);
        }
        decode_stage9_developer_presentations(self, exact_payload)
    }

    /// Decodes the exact declared reporter return without binding external source identities.
    ///
    /// # Errors
    /// Rejects wrong versions, malformed bodies and returns from another injection.
    pub fn decode_stage9_presentation_return(
        &self,
        exact_payload: &[u8],
    ) -> Result<Stage9DeveloperPresentationReturn, DelegationError> {
        if !self.stage9_reporter_contract_version().is_some_and(Stage9ReporterContractVersion::uses_compact_entries) {
            return self.decode_stage9_developer_presentations_return(exact_payload)
                .map(Stage9DeveloperPresentationReturn::Full);
        }
        let payload = std::str::from_utf8(exact_payload)
            .map_err(|_| DelegationError::InvalidStage9DeveloperPresentationSequence)?;
        let (correlation, body) = payload.split_once('\n')
            .ok_or(DelegationError::InvalidStage9DeveloperPresentationSequence)?;
        if correlation != self.delegated_return_correlation_line() {
            return Err(DelegationError::Stage9ReturnCorrelationMismatch);
        }
        if self.stage9_reporter_contract_version().is_some_and(Stage9ReporterContractVersion::uses_structured_presentation) {
            return Stage9StructuredPresentationSequenceV4::decode(body.as_bytes())
                .map(Stage9DeveloperPresentationReturn::Structured)
                .map_err(|_| DelegationError::InvalidStage9DeveloperPresentationSequence);
        }
        Stage9CompactPresentationSequenceV3::decode(body.as_bytes())
            .map(Stage9DeveloperPresentationReturn::Compact)
            .map_err(|_| DelegationError::InvalidStage9DeveloperPresentationSequence)
    }

    /// Returns whether exact raw final-message bytes begin with this injection's declared line.
    ///
    /// No text normalization is performed. Leading whitespace, a second-line token, uppercase
    /// hexadecimal, or CRLF after the line therefore fails closed.
    #[must_use]
    pub fn exact_return_matches_delegated_correlation(&self, exact_message: &[u8]) -> bool {
        if !self.declares_delegated_return_correlation() {
            return false;
        }
        let first_line = exact_message.split(|byte| *byte == b'\n').next().unwrap_or_default();
        first_line == self.delegated_return_correlation_line().as_bytes()
    }

    /// Returns the required direct source lineage in canonical order.
    #[must_use]
    pub fn required_source_record_ids(&self) -> Vec<&str> {
        let mut ids = Vec::new();
        match self.authority() {
            DelegatedInjectionAuthority::Approved(value) => {
                ids.push(value.approval_evidence_record_id.as_str());
                ids.push(value.orchestra_plan_record_id.as_str());
            }
            DelegatedInjectionAuthority::ReportOnly { report_entry_record_id, intake_record_id, approved } => {
                ids.extend([report_entry_record_id.as_str(), intake_record_id.as_str()]);
                if let Some(value) = approved {
                    ids.extend([value.approval_evidence_record_id.as_str(), value.orchestra_plan_record_id.as_str()]);
                }
            }
        }
        if !ids.contains(&self.previous_judgment_record_id()) { ids.push(self.previous_judgment_record_id()); }
        ids
    }
}

/// Selected delegated tool boundary retained beside its exact provider raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DelegatedDispatchPhase {
    /// Selected delegated `PreToolUse` reservation.
    PreToolUse,
    /// Exactly correlated delegated `PostToolUse` result.
    PostToolUse,
}

/// Provider-neutral fields that must remain identical across selected Pre/Post events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedDispatchCorrelation {
    dispatch_id: String,
    runtime_session_id: String,
    parent_runtime_turn_id: String,
    tool_name: String,
    tool_use_id: String,
    logical_task_name: String,
    opaque_tool_input_hash: Sha256Digest,
}

impl DelegatedDispatchCorrelation {
    /// Creates one exact selected-tool correlation projection.
    ///
    /// # Errors
    ///
    /// Returns an error when any required text field is blank or contains a NUL byte.
    pub fn new(
        dispatch_id: impl Into<String>,
        runtime_session_id: impl Into<String>,
        parent_runtime_turn_id: impl Into<String>,
        tool_name: impl Into<String>,
        tool_use_id: impl Into<String>,
        logical_task_name: impl Into<String>,
        opaque_tool_input_hash: Sha256Digest,
    ) -> Result<Self, DelegationError> {
        let value = Self {
            dispatch_id: dispatch_id.into(),
            runtime_session_id: runtime_session_id.into(),
            parent_runtime_turn_id: parent_runtime_turn_id.into(),
            tool_name: tool_name.into(),
            tool_use_id: tool_use_id.into(),
            logical_task_name: logical_task_name.into(),
            opaque_tool_input_hash,
        };
        for (field, text) in [
            ("dispatch_id", value.dispatch_id.as_str()),
            ("runtime_session_id", value.runtime_session_id.as_str()),
            ("parent_runtime_turn_id", value.parent_runtime_turn_id.as_str()),
            ("tool_name", value.tool_name.as_str()),
            ("tool_use_id", value.tool_use_id.as_str()),
            ("logical_task_name", value.logical_task_name.as_str()),
        ] {
            validate_text(field, text)?;
        }
        Ok(value)
    }

    /// Returns the semantic dispatch identity.
    #[must_use]
    pub fn dispatch_id(&self) -> &str {
        &self.dispatch_id
    }

    /// Returns the actual parent runtime session identity observed by the tool boundary.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.runtime_session_id
    }

    /// Returns the parent/root turn in which the selected tool ran.
    #[must_use]
    pub fn parent_runtime_turn_id(&self) -> &str {
        &self.parent_runtime_turn_id
    }

    /// Returns the selected provider tool name.
    #[must_use]
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    /// Returns the exact provider tool-use correlation identity.
    #[must_use]
    pub fn tool_use_id(&self) -> &str {
        &self.tool_use_id
    }

    /// Returns the visible logical task name or canonical follow-up target.
    #[must_use]
    pub fn logical_task_name(&self) -> &str {
        &self.logical_task_name
    }

    /// Returns the hash of the parsed opaque provider tool input used for correlation.
    #[must_use]
    pub const fn opaque_tool_input_hash(&self) -> Sha256Digest {
        self.opaque_tool_input_hash
    }
}

/// Typed selected-tool projection stored atomically with the exact provider raw source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedDispatchBoundary {
    phase: DelegatedDispatchPhase,
    correlation: DelegatedDispatchCorrelation,
    raw_payload_hash: Sha256Digest,
    provider_dispatch_handle: Option<String>,
    tool_response_hash: Option<Sha256Digest>,
}

impl DelegatedDispatchBoundary {
    /// Creates a selected delegated Pre boundary.
    #[must_use]
    pub const fn pre_tool_use(
        correlation: DelegatedDispatchCorrelation,
        raw_payload_hash: Sha256Digest,
    ) -> Self {
        Self {
            phase: DelegatedDispatchPhase::PreToolUse,
            correlation,
            raw_payload_hash,
            provider_dispatch_handle: None,
            tool_response_hash: None,
        }
    }

    /// Creates a correlated delegated Post boundary.
    ///
    /// # Errors
    ///
    /// Returns an error when the logical task handle is blank or contains a NUL byte.
    pub fn post_tool_use(
        correlation: DelegatedDispatchCorrelation,
        raw_payload_hash: Sha256Digest,
        logical_task_handle: impl Into<String>,
        tool_response_hash: Sha256Digest,
    ) -> Result<Self, DelegationError> {
        let logical_task_handle = logical_task_handle.into();
        validate_text("logical_task_handle", &logical_task_handle)?;
        Ok(Self {
            phase: DelegatedDispatchPhase::PostToolUse,
            correlation,
            raw_payload_hash,
            provider_dispatch_handle: Some(logical_task_handle),
            tool_response_hash: Some(tool_response_hash),
        })
    }

    /// Creates a correlated delegated Post boundary whose actual provider result exposes the
    /// spawned runtime agent UUID instead of a repeated logical task handle.
    ///
    /// The UUID remains only a Post-time candidate. `SubagentStart` must independently provide
    /// the same UUID before the runtime binding becomes authoritative.
    ///
    /// # Errors
    ///
    /// Returns an error when the provider result is not a valid UUID.
    pub fn post_tool_use_with_runtime_agent_candidate(
        correlation: DelegatedDispatchCorrelation,
        raw_payload_hash: Sha256Digest,
        runtime_agent_id: impl Into<String>,
        tool_response_hash: Sha256Digest,
    ) -> Result<Self, DelegationError> {
        let runtime_agent_id = Uuid::parse_str(&runtime_agent_id.into())
            .map_err(|_| DelegationError::RuntimeAgentIdentityInvalid)?
            .hyphenated()
            .to_string();
        Ok(Self {
            phase: DelegatedDispatchPhase::PostToolUse,
            correlation,
            raw_payload_hash,
            provider_dispatch_handle: Some(runtime_agent_id),
            tool_response_hash: Some(tool_response_hash),
        })
    }

    /// Restores one exact `XDP1` boundary projection.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, incomplete, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DelegationError> {
        let mut reader = Reader::new(bytes, CodecKind::DispatchBoundary);
        if reader.take(DISPATCH_BOUNDARY_MAGIC.len())? != DISPATCH_BOUNDARY_MAGIC {
            return Err(DelegationError::InvalidDispatchBoundaryEncoding);
        }
        let phase = match reader.take(1)?[0] {
            1 => DelegatedDispatchPhase::PreToolUse,
            2 => DelegatedDispatchPhase::PostToolUse,
            _ => return Err(DelegationError::InvalidDispatchBoundaryEncoding),
        };
        let correlation = DelegatedDispatchCorrelation::new(
            reader.string()?,
            reader.string()?,
            reader.string()?,
            reader.string()?,
            reader.string()?,
            reader.string()?,
            Sha256Digest::try_from_slice(reader.take(32)?)?,
        )?;
        let raw_payload_hash = Sha256Digest::try_from_slice(reader.take(32)?)?;
        let boundary = match phase {
            DelegatedDispatchPhase::PreToolUse => Self::pre_tool_use(correlation, raw_payload_hash),
            DelegatedDispatchPhase::PostToolUse => {
                let provider_dispatch_handle = reader.string()?;
                let tool_response_hash = Sha256Digest::try_from_slice(reader.take(32)?)?;
                if Uuid::parse_str(&provider_dispatch_handle).is_ok() {
                    Self::post_tool_use_with_runtime_agent_candidate(
                        correlation,
                        raw_payload_hash,
                        provider_dispatch_handle,
                        tool_response_hash,
                    )?
                } else {
                    Self::post_tool_use(
                        correlation,
                        raw_payload_hash,
                        provider_dispatch_handle,
                        tool_response_hash,
                    )?
                }
            }
        };
        if !reader.is_empty() {
            return Err(DelegationError::InvalidDispatchBoundaryEncoding);
        }
        Ok(boundary)
    }

    /// Encodes this projection with the explicit `XDP1` codec.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(DISPATCH_BOUNDARY_MAGIC);
        output.push(match self.phase {
            DelegatedDispatchPhase::PreToolUse => 1,
            DelegatedDispatchPhase::PostToolUse => 2,
        });
        for value in [
            self.correlation.dispatch_id(),
            self.correlation.runtime_session_id(),
            self.correlation.parent_runtime_turn_id(),
            self.correlation.tool_name(),
            self.correlation.tool_use_id(),
            self.correlation.logical_task_name(),
        ] {
            put_string(&mut output, value);
        }
        output.extend_from_slice(self.correlation.opaque_tool_input_hash().as_bytes());
        output.extend_from_slice(self.raw_payload_hash.as_bytes());
        if let (Some(provider_dispatch_handle), Some(tool_response_hash)) =
            (&self.provider_dispatch_handle, self.tool_response_hash)
        {
            put_string(&mut output, provider_dispatch_handle);
            output.extend_from_slice(tool_response_hash.as_bytes());
        }
        output
    }

    /// Returns the selected boundary phase.
    #[must_use]
    pub const fn phase(&self) -> DelegatedDispatchPhase {
        self.phase
    }

    /// Returns the exact Pre/Post correlation fields.
    #[must_use]
    pub const fn correlation(&self) -> &DelegatedDispatchCorrelation {
        &self.correlation
    }

    /// Returns the hash of the exact provider raw source stored beside this projection.
    #[must_use]
    pub const fn raw_payload_hash(&self) -> Sha256Digest {
        self.raw_payload_hash
    }

    /// Returns the provider logical task handle emitted by Post, when that provider repeats it.
    #[must_use]
    pub fn logical_task_handle(&self) -> Option<&str> {
        self.provider_dispatch_handle.as_deref().filter(|handle| Uuid::parse_str(handle).is_err())
    }

    /// Returns the runtime-agent UUID candidate emitted by Post, when that is the provider's
    /// spawn-result shape. This is not authoritative until an exact `SubagentStart` match.
    #[must_use]
    pub fn runtime_agent_candidate(&self) -> Option<&str> {
        self.provider_dispatch_handle.as_deref().filter(|handle| Uuid::parse_str(handle).is_ok())
    }

    /// Returns whether the Post-time UUID candidate names the supplied runtime agent.
    #[must_use]
    pub fn matches_runtime_agent_candidate(&self, candidate: &str) -> bool {
        self.runtime_agent_candidate().is_some_and(|expected| {
            Uuid::parse_str(candidate)
                .is_ok_and(|parsed| parsed.hyphenated().to_string() == expected)
        })
    }

    /// Returns the hash of the exact parsed Post response projection.
    #[must_use]
    pub const fn tool_response_hash(&self) -> Option<Sha256Digest> {
        self.tool_response_hash
    }
}

/// Runtime values actually supplied by the delegated-agent start boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeIdentityCandidate {
    /// Actual runtime session identity, including explicit unavailable status.
    pub runtime_session_id: ProvenanceRef,
    /// Actual delegated child turn identity, including explicit unavailable status.
    pub child_runtime_turn_id: ProvenanceRef,
    /// Actual runtime agent UUID, including explicit unavailable status.
    pub runtime_agent_id: ProvenanceRef,
    /// Actual runtime agent type, including explicit unavailable status.
    pub runtime_agent_type: ProvenanceRef,
}

/// Provider-neutral projection of one exact delegated-runtime start boundary.
///
/// Exact provider bytes remain in the canonical source envelope. This value carries only the
/// runtime identity fields required to correlate an early Start with the later selected Post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeStartBoundary {
    raw_payload_hash: Sha256Digest,
    runtime_session_id: String,
    child_runtime_turn_id: String,
    runtime_agent_id: String,
    runtime_agent_type: String,
}

impl RuntimeStartBoundary {
    /// Creates one typed runtime-start projection.
    ///
    /// # Errors
    ///
    /// Returns an error for blank identity fields, NUL bytes, or a non-UUID runtime agent ID.
    pub fn new(
        raw_payload_hash: Sha256Digest,
        runtime_session_id: impl Into<String>,
        child_runtime_turn_id: impl Into<String>,
        runtime_agent_id: impl Into<String>,
        runtime_agent_type: impl Into<String>,
    ) -> Result<Self, DelegationError> {
        let runtime_session_id = runtime_session_id.into();
        let child_runtime_turn_id = child_runtime_turn_id.into();
        let runtime_agent_id = runtime_agent_id.into();
        let runtime_agent_type = runtime_agent_type.into();
        for (field, value) in [
            ("runtime_session_id", runtime_session_id.as_str()),
            ("child_runtime_turn_id", child_runtime_turn_id.as_str()),
            ("runtime_agent_type", runtime_agent_type.as_str()),
        ] {
            validate_text(field, value)?;
        }
        let runtime_agent_id = Uuid::parse_str(&runtime_agent_id)
            .map_err(|_| DelegationError::RuntimeAgentIdentityInvalid)?
            .hyphenated()
            .to_string();
        Ok(Self {
            raw_payload_hash,
            runtime_session_id,
            child_runtime_turn_id,
            runtime_agent_id,
            runtime_agent_type,
        })
    }

    /// Restores one exact `XRS1` runtime-start projection.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, incomplete, invalid, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DelegationError> {
        let mut reader = Reader::new(bytes, CodecKind::RuntimeStart);
        if reader.take(RUNTIME_START_MAGIC.len())? != RUNTIME_START_MAGIC {
            return Err(DelegationError::InvalidRuntimeStartEncoding);
        }
        let raw_payload_hash = Sha256Digest::try_from_slice(reader.take(32)?)?;
        let boundary = Self::new(
            raw_payload_hash,
            reader.string()?,
            reader.string()?,
            reader.string()?,
            reader.string()?,
        )?;
        if !reader.is_empty() {
            return Err(DelegationError::InvalidRuntimeStartEncoding);
        }
        Ok(boundary)
    }

    /// Encodes this projection with the explicit `XRS1` codec.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(RUNTIME_START_MAGIC);
        output.extend_from_slice(self.raw_payload_hash.as_bytes());
        for value in [
            self.runtime_session_id(),
            self.child_runtime_turn_id(),
            self.runtime_agent_id(),
            self.runtime_agent_type(),
        ] {
            put_string(&mut output, value);
        }
        output
    }

    /// Returns the hash of the exact provider raw source stored beside this projection.
    #[must_use]
    pub const fn raw_payload_hash(&self) -> Sha256Digest {
        self.raw_payload_hash
    }

    /// Returns the actual runtime session identity.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.runtime_session_id
    }

    /// Returns the actual delegated child turn identity.
    #[must_use]
    pub fn child_runtime_turn_id(&self) -> &str {
        &self.child_runtime_turn_id
    }

    /// Returns the canonical runtime agent UUID.
    #[must_use]
    pub fn runtime_agent_id(&self) -> &str {
        &self.runtime_agent_id
    }

    /// Returns whether another textual UUID representation names this runtime start.
    #[must_use]
    pub fn matches_runtime_agent_id(&self, candidate: &str) -> bool {
        Uuid::parse_str(candidate)
            .is_ok_and(|parsed| parsed.hyphenated().to_string() == self.runtime_agent_id)
    }

    /// Returns the provider runtime agent type.
    #[must_use]
    pub fn runtime_agent_type(&self) -> &str {
        &self.runtime_agent_type
    }

    fn candidate(&self) -> Result<RuntimeIdentityCandidate, DelegationError> {
        Ok(RuntimeIdentityCandidate {
            runtime_session_id: ProvenanceRef::known(
                "runtime_session_id",
                self.runtime_session_id.clone(),
            )?,
            child_runtime_turn_id: ProvenanceRef::known(
                "child_runtime_turn_id",
                self.child_runtime_turn_id.clone(),
            )?,
            runtime_agent_id: ProvenanceRef::known(
                "runtime_agent_id",
                self.runtime_agent_id.clone(),
            )?,
            runtime_agent_type: ProvenanceRef::known(
                "runtime_agent_type",
                self.runtime_agent_type.clone(),
            )?,
        })
    }
}

/// Provider-neutral projection of one exact delegated-runtime Stop received before Post.
///
/// Exact provider bytes remain in the canonical source envelope. This value records that the
/// runtime has already produced a final boundary; it is deliberately distinct from an observed
/// runtime Start even though both boundaries carry the same identity fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlyStopBoundary {
    raw_payload_hash: Sha256Digest,
    runtime_session_id: String,
    child_runtime_turn_id: String,
    runtime_agent_id: String,
    runtime_agent_type: String,
}

impl EarlyStopBoundary {
    /// Creates one typed early-Stop projection.
    ///
    /// # Errors
    ///
    /// Returns an error for blank identity fields, NUL bytes, or a non-UUID runtime agent ID.
    pub fn new(
        raw_payload_hash: Sha256Digest,
        runtime_session_id: impl Into<String>,
        child_runtime_turn_id: impl Into<String>,
        runtime_agent_id: impl Into<String>,
        runtime_agent_type: impl Into<String>,
    ) -> Result<Self, DelegationError> {
        let runtime_session_id = runtime_session_id.into();
        let child_runtime_turn_id = child_runtime_turn_id.into();
        let runtime_agent_id = runtime_agent_id.into();
        let runtime_agent_type = runtime_agent_type.into();
        for (field, value) in [
            ("runtime_session_id", runtime_session_id.as_str()),
            ("child_runtime_turn_id", child_runtime_turn_id.as_str()),
            ("runtime_agent_type", runtime_agent_type.as_str()),
        ] {
            validate_text(field, value)?;
        }
        let runtime_agent_id = Uuid::parse_str(&runtime_agent_id)
            .map_err(|_| DelegationError::RuntimeAgentIdentityInvalid)?
            .hyphenated()
            .to_string();
        Ok(Self {
            raw_payload_hash,
            runtime_session_id,
            child_runtime_turn_id,
            runtime_agent_id,
            runtime_agent_type,
        })
    }

    /// Restores one exact `XES1` early-Stop projection.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, incomplete, invalid, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DelegationError> {
        let mut reader = Reader::new(bytes, CodecKind::EarlyStop);
        if reader.take(EARLY_STOP_MAGIC.len())? != EARLY_STOP_MAGIC {
            return Err(DelegationError::InvalidEarlyStopEncoding);
        }
        let raw_payload_hash = Sha256Digest::try_from_slice(reader.take(32)?)?;
        let boundary = Self::new(
            raw_payload_hash,
            reader.string()?,
            reader.string()?,
            reader.string()?,
            reader.string()?,
        )?;
        if !reader.is_empty() {
            return Err(DelegationError::InvalidEarlyStopEncoding);
        }
        Ok(boundary)
    }

    /// Encodes this projection with the explicit `XES1` codec.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(EARLY_STOP_MAGIC);
        output.extend_from_slice(self.raw_payload_hash.as_bytes());
        for value in [
            self.runtime_session_id(),
            self.child_runtime_turn_id(),
            self.runtime_agent_id(),
            self.runtime_agent_type(),
        ] {
            put_string(&mut output, value);
        }
        output
    }

    /// Returns the hash of the exact provider raw source stored beside this projection.
    #[must_use]
    pub const fn raw_payload_hash(&self) -> Sha256Digest {
        self.raw_payload_hash
    }

    /// Returns the actual runtime session identity.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.runtime_session_id
    }

    /// Returns the actual delegated child turn identity.
    #[must_use]
    pub fn child_runtime_turn_id(&self) -> &str {
        &self.child_runtime_turn_id
    }

    /// Returns the canonical runtime agent UUID.
    #[must_use]
    pub fn runtime_agent_id(&self) -> &str {
        &self.runtime_agent_id
    }

    /// Returns whether another textual UUID representation names this early Stop.
    #[must_use]
    pub fn matches_runtime_agent_id(&self, candidate: &str) -> bool {
        Uuid::parse_str(candidate)
            .is_ok_and(|parsed| parsed.hyphenated().to_string() == self.runtime_agent_id)
    }

    /// Returns the provider runtime agent type.
    #[must_use]
    pub fn runtime_agent_type(&self) -> &str {
        &self.runtime_agent_type
    }

    fn candidate(&self) -> Result<RuntimeIdentityCandidate, DelegationError> {
        Ok(RuntimeIdentityCandidate {
            runtime_session_id: ProvenanceRef::known(
                "runtime_session_id",
                self.runtime_session_id.clone(),
            )?,
            child_runtime_turn_id: ProvenanceRef::known(
                "child_runtime_turn_id",
                self.child_runtime_turn_id.clone(),
            )?,
            runtime_agent_id: ProvenanceRef::known(
                "runtime_agent_id",
                self.runtime_agent_id.clone(),
            )?,
            runtime_agent_type: ProvenanceRef::known(
                "runtime_agent_type",
                self.runtime_agent_type.clone(),
            )?,
        })
    }
}

/// Provider-neutral dispatch contract bound to one injection source identity.
///
/// This domain value validates semantic identity and hashes but does not itself prove persistence.
/// The application layer issues its separate durable dispatch capability only after commit and
/// exact readback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchReservation {
    injection: CompleteDelegatedInjection,
    injection_record_id: String,
    injection_hash: Sha256Digest,
}

impl DispatchReservation {
    /// Binds a validated injection to its canonical source identity.
    ///
    /// # Errors
    ///
    /// Returns an error when the injection record identity is blank or contains a NUL byte.
    pub fn new(
        injection: CompleteDelegatedInjection,
        injection_record_id: impl Into<String>,
    ) -> Result<Self, DelegationError> {
        let injection_record_id = injection_record_id.into();
        validate_text("injection_record_id", &injection_record_id)?;
        let injection_hash = Sha256Digest::of_payload(&injection.encode());
        Ok(Self { injection, injection_record_id, injection_hash })
    }

    /// Validates one selected Pre boundary against this semantic reservation.
    ///
    /// # Errors
    ///
    /// Returns an error for a blank source identity or a boundary that does not match the durable
    /// dispatch, runtime session/parent turn, or logical task contract.
    pub fn observe_pre_tool_use(
        &self,
        pre_record_id: impl Into<String>,
        boundary: DelegatedDispatchBoundary,
    ) -> Result<ObservedDelegatedDispatch, DelegationError> {
        let pre_record_id = pre_record_id.into();
        validate_text("pre_record_id", &pre_record_id)?;
        if boundary.phase() != DelegatedDispatchPhase::PreToolUse
            || boundary.correlation().dispatch_id() != self.injection.dispatch_id()
            || boundary.correlation().runtime_session_id()
                != self.injection.expected_runtime_session_id()
            || boundary.correlation().parent_runtime_turn_id()
                != self.injection.expected_runtime_turn_id()
            || boundary.correlation().logical_task_name() != self.injection.logical_agent_id()
        {
            return Err(DelegationError::DispatchCorrelationMismatch);
        }
        Ok(ObservedDelegatedDispatch { reservation: self.clone(), pre_record_id, boundary })
    }

    /// Returns the complete injection.
    #[must_use]
    pub const fn injection(&self) -> &CompleteDelegatedInjection {
        &self.injection
    }

    /// Returns the injection source record ID.
    #[must_use]
    pub fn injection_record_id(&self) -> &str {
        &self.injection_record_id
    }

    /// Returns the exact complete-injection payload hash.
    #[must_use]
    pub const fn injection_hash(&self) -> Sha256Digest {
        self.injection_hash
    }
}

/// Durable selected Pre boundary waiting for its exact Post correlation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedDelegatedDispatch {
    reservation: DispatchReservation,
    pre_record_id: String,
    boundary: DelegatedDispatchBoundary,
}

impl ObservedDelegatedDispatch {
    /// Correlates an actual runtime Start that arrived before the selected Post.
    ///
    /// # Errors
    ///
    /// Returns an error for a blank/reused source identity or a runtime session that does not
    /// match the durable selected Pre.
    pub fn observe_runtime_start(
        &self,
        start_record_id: impl Into<String>,
        boundary: RuntimeStartBoundary,
    ) -> Result<ObservedRuntimeStart, DelegationError> {
        let start_record_id = start_record_id.into();
        validate_text("start_record_id", &start_record_id)?;
        if start_record_id == self.pre_record_id
            || boundary.runtime_session_id() != self.boundary.correlation().runtime_session_id()
        {
            return Err(DelegationError::DispatchCorrelationMismatch);
        }
        Ok(ObservedRuntimeStart { observed: self.clone(), start_record_id, boundary })
    }

    /// Correlates an actual runtime Stop that arrived before the selected Post.
    ///
    /// # Errors
    ///
    /// Returns an error for a blank/reused source identity or a runtime session that does not
    /// match the durable selected Pre.
    pub fn observe_early_stop(
        &self,
        stop_record_id: impl Into<String>,
        boundary: EarlyStopBoundary,
    ) -> Result<ObservedEarlyStop, DelegationError> {
        let stop_record_id = stop_record_id.into();
        validate_text("stop_record_id", &stop_record_id)?;
        if stop_record_id == self.pre_record_id
            || boundary.runtime_session_id() != self.boundary.correlation().runtime_session_id()
        {
            return Err(DelegationError::DispatchCorrelationMismatch);
        }
        Ok(ObservedEarlyStop { observed: self.clone(), stop_record_id, boundary })
    }

    /// Correlates one selected Post with this exact Pre.
    ///
    /// # Errors
    ///
    /// Returns an error for a blank source identity, wrong phase, or any technical mismatch.
    pub fn correlate_post_tool_use(
        &self,
        post_record_id: impl Into<String>,
        boundary: DelegatedDispatchBoundary,
    ) -> Result<PendingDelegatedDispatch, DelegationError> {
        let post_record_id = post_record_id.into();
        validate_text("post_record_id", &post_record_id)?;
        if post_record_id == self.pre_record_id
            || boundary.phase() != DelegatedDispatchPhase::PostToolUse
            || boundary.correlation() != self.boundary.correlation()
        {
            return Err(DelegationError::DispatchCorrelationMismatch);
        }
        Ok(PendingDelegatedDispatch {
            reservation: self.reservation.clone(),
            pre_record_id: self.pre_record_id.clone(),
            post_record_id,
            pre_boundary: self.boundary.clone(),
            post_boundary: boundary,
        })
    }

    /// Returns the durable injection reservation.
    #[must_use]
    pub const fn reservation(&self) -> &DispatchReservation {
        &self.reservation
    }

    /// Returns the exact selected Pre source record identity.
    #[must_use]
    pub fn pre_record_id(&self) -> &str {
        &self.pre_record_id
    }

    /// Returns the selected Pre projection.
    #[must_use]
    pub const fn boundary(&self) -> &DelegatedDispatchBoundary {
        &self.boundary
    }
}

/// Durable runtime Start that arrived after selected Pre but before its selected Post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedRuntimeStart {
    observed: ObservedDelegatedDispatch,
    start_record_id: String,
    boundary: RuntimeStartBoundary,
}

impl ObservedRuntimeStart {
    /// Receives an early Stop only from the exact runtime observed at this Start.
    /// # Errors
    /// Rejects a different runtime identity or a Stop unrelated to the selected Pre.
    pub fn observe_early_stop(&self, record_id: impl Into<String>, boundary: EarlyStopBoundary) -> Result<ObservedEarlyStop, DelegationError> {
        if self.boundary.runtime_session_id() != boundary.runtime_session_id()
            || self.boundary.child_runtime_turn_id() != boundary.child_runtime_turn_id()
            || !self.boundary.matches_runtime_agent_id(boundary.runtime_agent_id())
            || self.boundary.runtime_agent_type() != boundary.runtime_agent_type() {
            return Err(DelegationError::RuntimeAgentMismatch);
        }
        self.observed.observe_early_stop(record_id, boundary)
    }

    /// Correlates the later selected Post and produces the same authoritative runtime binding as
    /// the legacy Post-then-Start order.
    ///
    /// # Errors
    ///
    /// Returns an error for a mismatched Post or when its runtime-agent candidate differs from the
    /// independently observed Start UUID.
    pub fn correlate_post_tool_use(
        &self,
        post_record_id: impl Into<String>,
        boundary: DelegatedDispatchBoundary,
    ) -> Result<RuntimeBoundDispatch, DelegationError> {
        let pending = self.observed.correlate_post_tool_use(post_record_id, boundary)?;
        pending.bind_runtime(&self.start_record_id, &self.boundary.candidate()?)
    }

    /// Returns the durable selected Pre observation.
    #[must_use]
    pub const fn observed_dispatch(&self) -> &ObservedDelegatedDispatch {
        &self.observed
    }

    /// Returns the exact runtime-start source record identity.
    #[must_use]
    pub fn start_record_id(&self) -> &str {
        &self.start_record_id
    }

    /// Returns the typed runtime-start projection.
    #[must_use]
    pub const fn boundary(&self) -> &RuntimeStartBoundary {
        &self.boundary
    }
}

/// Durable runtime Stop received after selected Pre but before its selected Post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedEarlyStop {
    observed: ObservedDelegatedDispatch,
    stop_record_id: String,
    boundary: EarlyStopBoundary,
}

impl ObservedEarlyStop {
    /// Correlates the later selected Post without pretending the Stop was a runtime Start.
    ///
    /// The returned dispatch still awaits a separately persisted runtime-identity binding. When
    /// Post carries an explicit runtime candidate, it must equal the independently observed Stop
    /// UUID; a candidate-less Post is also allowed because the Stop supplies the identity.
    ///
    /// # Errors
    ///
    /// Returns an error for a mismatched Post or a conflicting explicit runtime-agent candidate.
    pub fn correlate_post_tool_use(
        &self,
        post_record_id: impl Into<String>,
        boundary: DelegatedDispatchBoundary,
    ) -> Result<PendingDelegatedDispatch, DelegationError> {
        let pending = self.observed.correlate_post_tool_use(post_record_id, boundary)?;
        pending.bind_runtime(&self.stop_record_id, &self.boundary.candidate()?)?;
        Ok(pending)
    }

    /// Produces the normal runtime binding only after the exact selected Post is durable.
    ///
    /// # Errors
    ///
    /// Returns an error unless `pending` is the Post correlation descended from this early Stop's
    /// selected Pre, or when its explicit candidate differs from the Stop identity.
    pub fn bind_runtime(
        &self,
        pending: &PendingDelegatedDispatch,
        binding_record_id: impl Into<String>,
    ) -> Result<RuntimeBoundDispatch, DelegationError> {
        let expected = self
            .correlate_post_tool_use(pending.post_record_id(), pending.post_boundary().clone())?;
        if &expected != pending {
            return Err(DelegationError::DispatchCorrelationMismatch);
        }
        pending.bind_runtime(binding_record_id, &self.boundary.candidate()?)
    }

    /// Returns the durable selected Pre observation.
    #[must_use]
    pub const fn observed_dispatch(&self) -> &ObservedDelegatedDispatch {
        &self.observed
    }

    /// Returns the exact early-Stop source record identity.
    #[must_use]
    pub fn stop_record_id(&self) -> &str {
        &self.stop_record_id
    }

    /// Returns the typed early-Stop projection.
    #[must_use]
    pub const fn boundary(&self) -> &EarlyStopBoundary {
        &self.boundary
    }
}

/// Exactly correlated Pre/Post dispatch waiting for one actual runtime Start UUID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDelegatedDispatch {
    reservation: DispatchReservation,
    pre_record_id: String,
    post_record_id: String,
    pre_boundary: DelegatedDispatchBoundary,
    post_boundary: DelegatedDispatchBoundary,
}

impl PendingDelegatedDispatch {
    /// Binds the actual delegated Start values to this unique correlated Post.
    ///
    /// # Errors
    ///
    /// Returns an error for unavailable or mismatched actual runtime values.
    pub fn bind_runtime(
        &self,
        binding_record_id: impl Into<String>,
        candidate: &RuntimeIdentityCandidate,
    ) -> Result<RuntimeBoundDispatch, DelegationError> {
        if known(&candidate.runtime_agent_type).is_none() {
            return Err(DelegationError::RuntimeAgentTypeUnavailable);
        }
        self.bind_identity(binding_record_id.into(), candidate, None)
    }

    /// Binds an original identity recovered from a typed, durable runtime return proof.
    /// # Errors
    /// Rejects missing identity, a conflicting Post, or absent recovery evidence identity.
    pub fn bind_recovered_runtime(
        &self,
        binding_record_id: impl Into<String>,
        candidate: &RuntimeIdentityCandidate,
        recovery_proof_id: impl Into<String>,
    ) -> Result<RuntimeBoundDispatch, DelegationError> {
        let proof = recovery_proof_id.into();
        validate_text("runtime recovery proof", &proof)?;
        if !matches!(candidate.runtime_agent_type, ProvenanceRef::Known(_) | ProvenanceRef::Unavailable) {
            return Err(DelegationError::RuntimeAgentTypeUnavailable);
        }
        self.bind_identity(binding_record_id.into(), candidate, Some(proof))
    }

    fn bind_identity(
        &self,
        binding_record_id: String,
        candidate: &RuntimeIdentityCandidate,
        recovery_proof_id: Option<String>,
    ) -> Result<RuntimeBoundDispatch, DelegationError> {
        validate_text("binding_record_id", &binding_record_id)?;
        let runtime_session_id = known(&candidate.runtime_session_id)
            .ok_or(DelegationError::RuntimeSessionIdentityUnavailable)?;
        let child_runtime_turn_id = known(&candidate.child_runtime_turn_id)
            .ok_or(DelegationError::RuntimeTurnIdentityUnavailable)?;
        let runtime_agent_id = known(&candidate.runtime_agent_id)
            .ok_or(DelegationError::RuntimeAgentIdentityUnavailable)?;
        let runtime_agent_id = Uuid::parse_str(runtime_agent_id)
            .map_err(|_| DelegationError::RuntimeAgentIdentityInvalid)?
            .hyphenated()
            .to_string();
        if runtime_session_id != self.pre_boundary.correlation().runtime_session_id() {
            return Err(DelegationError::RuntimeSessionMismatch);
        }
        if self
            .post_boundary
            .runtime_agent_candidate()
            .is_some_and(|candidate| candidate != runtime_agent_id)
        {
            return Err(DelegationError::RuntimeAgentMismatch);
        }
        Ok(RuntimeBoundDispatch {
            pending: self.clone(),
            binding_record_id,
            runtime_session_id: runtime_session_id.to_owned(),
            child_runtime_turn_id: child_runtime_turn_id.to_owned(),
            runtime_agent_id,
            runtime_agent_type: candidate.runtime_agent_type.clone(),
            recovery_proof_id,
        })
    }

    /// Returns the durable injection reservation.
    #[must_use]
    pub const fn reservation(&self) -> &DispatchReservation {
        &self.reservation
    }

    /// Returns the selected Pre source record identity.
    #[must_use]
    pub fn pre_record_id(&self) -> &str {
        &self.pre_record_id
    }

    /// Returns the correlated Post source record identity.
    #[must_use]
    pub fn post_record_id(&self) -> &str {
        &self.post_record_id
    }

    /// Returns the selected Pre projection.
    #[must_use]
    pub const fn pre_boundary(&self) -> &DelegatedDispatchBoundary {
        &self.pre_boundary
    }

    /// Returns the correlated Post projection.
    #[must_use]
    pub const fn post_boundary(&self) -> &DelegatedDispatchBoundary {
        &self.post_boundary
    }
}

/// Dispatch whose actual runtime UUID is bound to one exact correlated Post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeBoundDispatch {
    pending: PendingDelegatedDispatch,
    binding_record_id: String,
    runtime_session_id: String,
    child_runtime_turn_id: String,
    runtime_agent_id: String,
    runtime_agent_type: ProvenanceRef,
    recovery_proof_id: Option<String>,
}

impl RuntimeBoundDispatch {
    /// Receives a new turn after an application-validated continuation of this binding.
    /// A previous final is not required when the original turn was interrupted.
    ///
    /// # Errors
    /// Rejects a reused original turn or another worker/session.
    pub fn receive_followup(
        &self,
        return_record_id: impl Into<String>,
        runtime_session_id: &str,
        child_runtime_turn_id: &str,
        runtime_agent_id: &str,
        exact_payload: Vec<u8>,
    ) -> Result<ResultReceivedUnjudged, DelegationError> {
        let return_record_id = return_record_id.into();
        validate_text("return_record_id", &return_record_id)?;
        validate_text("child_runtime_turn_id", child_runtime_turn_id)?;
        if runtime_session_id != self.runtime_session_id() {
            return Err(DelegationError::RuntimeSessionMismatch);
        }
        if !self.matches_runtime_agent_id(runtime_agent_id) {
            return Err(DelegationError::RuntimeAgentMismatch);
        }
        if child_runtime_turn_id == self.child_runtime_turn_id() {
            return Err(DelegationError::RuntimeTurnMismatch);
        }
        Ok(ResultReceivedUnjudged {
            bound: self.clone(),
            actual_child_runtime_turn_id: child_runtime_turn_id.to_owned(),
            return_record_id,
            exact_payload,
        })
    }

    /// Restores and validates one exact `XDB2` binding payload against a correlated Post.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed bytes or any pending-dispatch or runtime identity mismatch.
    pub fn decode(
        pending: &PendingDelegatedDispatch,
        bytes: &[u8],
    ) -> Result<Self, DelegationError> {
        let mut reader = Reader::new(bytes, CodecKind::Binding);
        let magic = reader.take(BINDING_MAGIC.len())?;
        let recovered = magic == b"XDB3";
        if magic != BINDING_MAGIC && !recovered {
            return Err(DelegationError::InvalidBindingEncoding);
        }
        let dispatch_id = reader.string()?;
        let injection_record_id = reader.string()?;
        let pre_record_id = reader.string()?;
        let post_record_id = reader.string()?;
        let binding_record_id = reader.string()?;
        let runtime_session_id = reader.string()?;
        let child_runtime_turn_id = reader.string()?;
        let runtime_agent_id = reader.string()?;
        let runtime_agent_type = if recovered {
            match reader.u8()? {
                0 => ProvenanceRef::Unavailable,
                1 => ProvenanceRef::known("runtime_agent_type", reader.string()?)?,
                _ => return Err(DelegationError::InvalidBindingEncoding),
            }
        } else {
            ProvenanceRef::known("runtime_agent_type", reader.string()?)?
        };
        let recovery_proof_id = if recovered { Some(reader.string()?) } else { None };
        if !reader.is_empty()
            || dispatch_id != pending.reservation.injection.dispatch_id()
            || injection_record_id != pending.reservation.injection_record_id
            || pre_record_id != pending.pre_record_id
            || post_record_id != pending.post_record_id
        {
            return Err(DelegationError::InvalidBindingEncoding);
        }
        let candidate = RuntimeIdentityCandidate {
            runtime_session_id: ProvenanceRef::known("runtime_session_id", runtime_session_id)?,
            child_runtime_turn_id: ProvenanceRef::known(
                "child_runtime_turn_id",
                child_runtime_turn_id,
            )?,
            runtime_agent_id: ProvenanceRef::known("runtime_agent_id", runtime_agent_id)?,
            runtime_agent_type,
        };
        match recovery_proof_id {
            Some(proof) => pending.bind_recovered_runtime(binding_record_id, &candidate, proof),
            None => pending.bind_runtime(binding_record_id, &candidate),
        }
    }

    /// Preserves historical `XDB2` bytes; recovered bindings use the independent `XDB3` codec.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(if self.recovery_proof_id.is_some() { b"XDB3" } else { BINDING_MAGIC });
        put_string(&mut output, self.pending.reservation.injection.dispatch_id());
        put_string(&mut output, self.pending.reservation.injection_record_id());
        put_string(&mut output, &self.pending.pre_record_id);
        put_string(&mut output, &self.pending.post_record_id);
        put_string(&mut output, &self.binding_record_id);
        put_string(&mut output, &self.runtime_session_id);
        put_string(&mut output, &self.child_runtime_turn_id);
        put_string(&mut output, &self.runtime_agent_id);
        if self.recovery_proof_id.is_some() {
            output.push(u8::from(self.runtime_agent_type.value().is_some()));
        }
        if let Some(value) = self.runtime_agent_type.value() { put_string(&mut output, value); }
        if let Some(proof) = &self.recovery_proof_id { put_string(&mut output, proof); }
        output
    }

    /// Validates an exact raw return against the bound runtime identity.
    ///
    /// # Errors
    ///
    /// Returns an error for a blank return record identity or mismatched/unavailable child runtime
    /// identity.
    pub fn receive_return(
        &self,
        return_record_id: impl Into<String>,
        runtime_session_id: &ProvenanceRef,
        child_runtime_turn_id: &ProvenanceRef,
        runtime_agent_id: &ProvenanceRef,
        exact_payload: impl Into<Vec<u8>>,
    ) -> Result<ResultReceivedUnjudged, DelegationError> {
        let return_record_id = return_record_id.into();
        validate_text("return_record_id", &return_record_id)?;
        if known(runtime_session_id) != Some(self.runtime_session_id.as_str()) {
            return Err(DelegationError::RuntimeSessionMismatch);
        }
        if known(child_runtime_turn_id) != Some(self.child_runtime_turn_id.as_str()) {
            return Err(DelegationError::RuntimeTurnMismatch);
        }
        if !known(runtime_agent_id).is_some_and(|candidate| {
            Uuid::parse_str(candidate)
                .is_ok_and(|parsed| parsed.hyphenated().to_string() == self.runtime_agent_id)
        }) {
            return Err(DelegationError::RuntimeAgentMismatch);
        }
        Ok(ResultReceivedUnjudged {
            bound: self.clone(),
            actual_child_runtime_turn_id: self.child_runtime_turn_id.clone(),
            return_record_id,
            exact_payload: exact_payload.into(),
        })
    }

    /// Returns the provider-neutral reservation contract.
    #[must_use]
    pub const fn reservation(&self) -> &DispatchReservation {
        self.pending.reservation()
    }

    /// Returns the exact correlated dispatch used for this binding.
    #[must_use]
    pub const fn pending_dispatch(&self) -> &PendingDelegatedDispatch {
        &self.pending
    }

    /// Returns the runtime-binding source record ID.
    #[must_use]
    pub fn binding_record_id(&self) -> &str {
        &self.binding_record_id
    }

    /// Returns the actual runtime session identity.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.runtime_session_id
    }

    /// Returns the parent/root turn in which the selected tool ran.
    #[must_use]
    pub fn parent_runtime_turn_id(&self) -> &str {
        self.pending.pre_boundary.correlation().parent_runtime_turn_id()
    }

    /// Returns the actual delegated child turn identity.
    #[must_use]
    pub fn child_runtime_turn_id(&self) -> &str {
        &self.child_runtime_turn_id
    }

    /// Returns the actual runtime agent identity.
    #[must_use]
    pub fn runtime_agent_id(&self) -> &str {
        &self.runtime_agent_id
    }

    /// Returns whether another textual UUID representation names this exact runtime agent.
    #[must_use]
    pub fn matches_runtime_agent_id(&self, candidate: &str) -> bool {
        Uuid::parse_str(candidate)
            .is_ok_and(|parsed| parsed.hyphenated().to_string() == self.runtime_agent_id)
    }

    /// Returns the observed runtime agent type, absent when original evidence did not supply it.
    #[must_use]
    pub fn runtime_agent_type(&self) -> Option<&str> {
        self.runtime_agent_type.value()
    }

    /// Returns the durable recovery proof for a recovered binding.
    #[must_use]
    pub fn recovery_proof_id(&self) -> Option<&str> {
        self.recovery_proof_id.as_deref()
    }
}

/// Exact delegated-agent return that has not yet been judged by the orchestra.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultReceivedUnjudged {
    bound: RuntimeBoundDispatch,
    actual_child_runtime_turn_id: String,
    return_record_id: String,
    exact_payload: Vec<u8>,
}

impl ResultReceivedUnjudged {
    /// Receives a subsequent final answer without rewriting the original runtime binding.
    /// The application gate separately proves its reviewed predecessor and single dispatch.
    ///
    /// # Errors
    /// Rejects another worker/session, a reused child turn or a blank return identity.
    pub fn receive_followup(
        &self,
        return_record_id: impl Into<String>,
        runtime_session_id: &str,
        child_runtime_turn_id: &str,
        runtime_agent_id: &str,
        exact_payload: Vec<u8>,
    ) -> Result<Self, DelegationError> {
        if child_runtime_turn_id == self.actual_child_runtime_turn_id {
            return Err(DelegationError::RuntimeTurnMismatch);
        }
        self.bound.receive_followup(
            return_record_id,
            runtime_session_id,
            child_runtime_turn_id,
            runtime_agent_id,
            exact_payload,
        )
    }

    /// Actual child turn that produced this result; the original binding remains immutable.
    #[must_use]
    pub fn child_runtime_turn_id(&self) -> &str { &self.actual_child_runtime_turn_id }

    /// Returns the exact declared Stage 9 reporter contract version, if any.
    ///
    /// Historical returns without an exact declaration remain `None`; no default is inferred.
    #[must_use]
    pub fn stage9_reporter_contract_version(&self) -> Option<Stage9ReporterContractVersion> {
        self.bound.reservation().injection().stage9_reporter_contract_version()
    }

    /// Applies a judgment only while the same delegated attempt remains active.
    ///
    /// # Errors
    ///
    /// Returns an error when `state` is another attempt or when the sealed cycle state rejects the
    /// judgment/next-decision pair.
    pub fn judge(
        &self,
        state: CycleState,
        kind: JudgmentKind,
        rationale: impl Into<String>,
        next: NextDecision,
    ) -> Result<StateTransition, DelegationError> {
        if !self.bound.reservation().injection.attempt.matches_state(state) {
            return Err(DelegationError::AttemptMismatch);
        }
        Ok(state.apply_judgment(kind, rationale, next)?)
    }

    /// Decodes this exact Stage 8 return under its bound injection's declared matrix contract.
    ///
    /// The first line must equal the bound injection's exact correlation line. No prose or
    /// inference fallback is accepted before the end marker.
    ///
    /// # Errors
    ///
    /// Returns an error unless the bound attempt is Stage 8, the injection explicitly declared
    /// the typed contract, and the raw UTF-8 return is its exact canonical matrix form.
    pub fn stage8_check_matrix(&self) -> Result<Stage8CheckMatrix, DelegationError> {
        let injection = self.bound.reservation().injection();
        injection.decode_stage8_check_matrix_return(&self.exact_payload)
    }

    /// Decodes this exact Stage 9 return under its bound developer-presentation contract.
    ///
    /// # Errors
    ///
    /// Returns an error unless the bound attempt is Stage 9, the injection declares the exact
    /// contract, the first line is its correlation line, and the remaining bytes are one strict
    /// developer-presentation sequence.
    pub fn stage9_developer_presentations(
        &self,
    ) -> Result<Stage9DeveloperPresentationSequenceV1, DelegationError> {
        let injection = self.bound.reservation().injection();
        injection.decode_stage9_developer_presentations_return(&self.exact_payload)
    }

    /// Decodes a full historical or compact V3 return while retaining its actual raw bytes.
    ///
    /// # Errors
    /// Returns the exact declared output's validation error.
    pub fn stage9_presentation_return(&self) -> Result<Stage9DeveloperPresentationReturn, DelegationError> {
        self.bound.reservation().injection().decode_stage9_presentation_return(&self.exact_payload)
    }

    /// Returns the runtime-bound dispatch.
    #[must_use]
    pub const fn bound(&self) -> &RuntimeBoundDispatch {
        &self.bound
    }

    /// Returns the exact return source record ID.
    #[must_use]
    pub fn return_record_id(&self) -> &str {
        &self.return_record_id
    }

    /// Returns the exact raw return bytes, including an intentionally empty return.
    #[must_use]
    pub fn exact_payload(&self) -> &[u8] {
        &self.exact_payload
    }

    /// Returns the exact raw return payload hash.
    #[must_use]
    pub fn payload_hash(&self) -> Sha256Digest {
        Sha256Digest::of_payload(&self.exact_payload)
    }
}

fn decode_stage8_check_matrix(
    injection: &CompleteDelegatedInjection,
    exact_payload: &[u8],
) -> Result<Stage8CheckMatrix, DelegationError> {
    let payload = std::str::from_utf8(exact_payload)
        .map_err(|_| DelegationError::InvalidStage8CheckMatrix)?;
    let (correlation_line, after_correlation) =
        payload.split_once('\n').ok_or(DelegationError::InvalidStage8CheckMatrix)?;
    if correlation_line != injection.delegated_return_correlation_line() {
        return Err(DelegationError::InvalidStage8CheckMatrix);
    }
    if injection.declares_revised_verification_contract() {
        return revised_matrix::decode(after_correlation);
    }
    let mut remaining = after_correlation
        .strip_prefix(STAGE8_CHECK_MATRIX_MAGIC)
        .and_then(|remaining| remaining.strip_prefix('\n'))
        .ok_or(DelegationError::InvalidStage8CheckMatrix)?;
    let mut rows = Vec::<Stage8CheckRow>::new();
    let detailed_raw_evidence = loop {
        if remaining == STAGE8_CHECK_MATRIX_END {
            break Vec::new();
        }
        let (line, tail) =
            remaining.split_once('\n').ok_or(DelegationError::InvalidStage8CheckMatrix)?;
        if line == STAGE8_CHECK_MATRIX_END {
            break tail.as_bytes().to_vec();
        }
        let mut fields = line.split('\t');
        let row_magic = fields.next();
        let check_id = fields.next();
        let state = fields.next();
        if row_magic != Some("CHECK") || fields.next().is_some() {
            return Err(DelegationError::InvalidStage8CheckMatrix);
        }
        let check_id = check_id.ok_or(DelegationError::InvalidStage8CheckMatrix)?;
        if check_id.is_empty()
            || check_id.trim() != check_id
            || check_id.chars().any(char::is_control)
            || rows.iter().any(|row| row.check_id == check_id)
        {
            return Err(DelegationError::InvalidStage8CheckMatrix);
        }
        let state = match state {
            Some("PASS") => Stage8CheckState::Pass,
            Some("FAIL") => Stage8CheckState::Fail,
            Some("UNRUN") => Stage8CheckState::Unrun,
            _ => return Err(DelegationError::InvalidStage8CheckMatrix),
        };
        rows.push(Stage8CheckRow { check_id: check_id.to_owned(), state });
        remaining = tail;
    };
    if rows.is_empty() {
        return Err(DelegationError::InvalidStage8CheckMatrix);
    }
    let outcome = if rows.iter().any(|row| row.state == Stage8CheckState::Fail) {
        Stage8CheckMatrixOutcome::Fail
    } else if rows.iter().any(|row| row.state == Stage8CheckState::Unrun) {
        Stage8CheckMatrixOutcome::Unrun
    } else {
        Stage8CheckMatrixOutcome::Pass
    };
    Ok(Stage8CheckMatrix { rows, outcome, detailed_raw_evidence, execution_summary: None })
}

fn decode_stage9_developer_presentations(
    injection: &CompleteDelegatedInjection,
    exact_payload: &[u8],
) -> Result<Stage9DeveloperPresentationSequenceV1, DelegationError> {
    let payload = std::str::from_utf8(exact_payload)
        .map_err(|_| DelegationError::InvalidStage9DeveloperPresentationSequence)?;
    let (correlation_line, body) = payload
        .split_once('\n')
        .ok_or(DelegationError::InvalidStage9DeveloperPresentationSequence)?;
    if correlation_line != injection.delegated_return_correlation_line() {
        return Err(DelegationError::Stage9ReturnCorrelationMismatch);
    }
    Stage9DeveloperPresentationSequenceV1::decode(body.as_bytes())
        .map_err(|_| DelegationError::InvalidStage9DeveloperPresentationSequence)
}

/// Durable phase reconstructed for the currently active delegated attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegatedLifecycleView {
    /// No injection has been committed for this attempt.
    AwaitingInjection(DelegatedAttempt),
    /// Complete injection is durable and external dispatch may occur.
    DispatchReserved(DispatchReservation),
    /// Selected Pre is durable and waiting for its exactly correlated Post.
    DispatchPreObserved(ObservedDelegatedDispatch),
    /// Exact runtime Stop is durable while the selected Post is still pending.
    EarlyStopReceivedAwaitingPost(ObservedEarlyStop),
    /// Selected Pre/Post are correlated and waiting for one actual Start UUID.
    DispatchPostObserved(PendingDelegatedDispatch),
    /// Actual runtime UUID/session/child-turn identity is bound.
    RuntimeBound(RuntimeBoundDispatch),
    /// Exact raw return is durable but no orchestra judgment has consumed it.
    ResultReceivedUnjudged(ResultReceivedUnjudged),
}

/// Provider-neutral delegated lifecycle validation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DelegationError {
    /// The current state is not an active delegated reporter/worker stage.
    DelegatedStageNotActive,
    /// The stage is outside Stage 4 through active Stage 9.
    UnsupportedDelegatedStage,
    /// The target role does not match the exact stage responsibility.
    TargetRoleMismatch,
    /// A required text field is blank.
    BlankField(&'static str),
    /// A required text field contains a NUL byte.
    NulByte(&'static str),
    /// The previous next decision cannot authorize this attempt.
    InvalidPreviousNextDecision,
    /// Stage 9 report fields were missing or supplied to a non-report stage.
    ReportContractMismatch,
    /// Approval-authority bytes do not conform to canonical `XAA1`.
    InvalidApprovalAuthorityEncoding,
    /// Plan-authority bytes do not conform to canonical `XPA1`.
    InvalidPlanAuthorityEncoding,
    /// The complete-injection bytes do not conform to the declared codec.
    InvalidInjectionEncoding,
    /// A selected-tool projection does not conform to `XDP1`.
    InvalidDispatchBoundaryEncoding,
    /// A runtime-start projection does not conform to `XRS1`.
    InvalidRuntimeStartEncoding,
    /// An early-Stop projection does not conform to `XES1`.
    InvalidEarlyStopEncoding,
    /// The runtime-binding bytes do not conform to `XDB2`.
    InvalidBindingEncoding,
    /// The same-assignment followup projection does not conform to `XDF1`.
    InvalidFollowupEncoding,
    /// The initial instruction review does not conform to `XIR1`.
    InvalidInitialReviewEncoding,
    /// Selected Pre/Post fields or durable injection linkage do not correlate exactly.
    DispatchCorrelationMismatch,
    /// The actual runtime session identity is unavailable.
    RuntimeSessionIdentityUnavailable,
    /// The actual runtime turn identity is unavailable.
    RuntimeTurnIdentityUnavailable,
    /// The actual runtime agent identity is unavailable.
    RuntimeAgentIdentityUnavailable,
    /// The actual runtime agent identity is not a UUID.
    RuntimeAgentIdentityInvalid,
    /// The actual runtime agent type is unavailable.
    RuntimeAgentTypeUnavailable,
    /// The actual runtime session differs from the injected expectation.
    RuntimeSessionMismatch,
    /// The actual runtime turn differs from the injected expectation.
    RuntimeTurnMismatch,
    /// The actual runtime agent differs from the bound identity.
    RuntimeAgentMismatch,
    /// A result or judgment was applied to another attempt.
    AttemptMismatch,
    /// The bound Stage 8 injection did not declare the strict check-matrix contract.
    Stage8CheckMatrixContractNotDeclared,
    /// The raw Stage 8 return did not match the declared strict check-matrix format.
    InvalidStage8CheckMatrix,
    /// The bound Stage 9 injection did not declare the developer-presentation contract.
    Stage9DeveloperPresentationContractNotDeclared,
    /// The raw Stage 9 return did not match the strict developer-presentation sequence.
    InvalidStage9DeveloperPresentationSequence,
    /// The Stage 9 return's first line differs from its exact injected correlation line.
    Stage9ReturnCorrelationMismatch,
    /// A reused canonical evidence primitive was invalid.
    Evidence(EvidenceValidationError),
    /// The sealed cycle state rejected the supplied judgment.
    Transition(TransitionError),
}

impl From<EvidenceValidationError> for DelegationError {
    fn from(error: EvidenceValidationError) -> Self {
        Self::Evidence(error)
    }
}

impl From<TransitionError> for DelegationError {
    fn from(error: TransitionError) -> Self {
        Self::Transition(error)
    }
}

impl fmt::Display for DelegationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DelegatedStageNotActive => {
                formatter.write_str("a delegated stage must be the active cycle state")
            }
            Self::UnsupportedDelegatedStage => {
                formatter.write_str("only active Stages 4 through 9 are delegated")
            }
            Self::TargetRoleMismatch => {
                formatter.write_str("delegated target role does not match the stage")
            }
            Self::BlankField(field) => write!(formatter, "{field} must not be blank"),
            Self::NulByte(field) => write!(formatter, "{field} must not contain a NUL byte"),
            Self::InvalidPreviousNextDecision => {
                formatter.write_str("previous next decision does not authorize this attempt")
            }
            Self::ReportContractMismatch => formatter
                .write_str("report injection contract must be complete only for active Stage 9"),
            Self::InvalidApprovalAuthorityEncoding => {
                formatter.write_str("invalid XAA1 delegated approval-authority encoding")
            }
            Self::InvalidPlanAuthorityEncoding => {
                formatter.write_str("invalid XPA1 delegated plan-authority encoding")
            }
            Self::InvalidInjectionEncoding => {
                formatter.write_str("invalid delegated injection encoding")
            }
            Self::InvalidDispatchBoundaryEncoding => {
                formatter.write_str("invalid XDP1 delegated tool-boundary encoding")
            }
            Self::InvalidRuntimeStartEncoding => {
                formatter.write_str("invalid XRS1 delegated runtime-start encoding")
            }
            Self::InvalidEarlyStopEncoding => {
                formatter.write_str("invalid XES1 delegated early-stop encoding")
            }
            Self::InvalidBindingEncoding => {
                formatter.write_str("invalid XDB2 runtime binding encoding")
            }
            Self::InvalidFollowupEncoding => {
                formatter.write_str("invalid XDF1 delegated followup encoding")
            }
            Self::InvalidInitialReviewEncoding => {
                formatter.write_str("invalid XIR1 initial instruction review encoding")
            }
            Self::DispatchCorrelationMismatch => {
                formatter.write_str("delegated Pre/Post dispatch correlation mismatch")
            }
            Self::RuntimeSessionIdentityUnavailable => {
                formatter.write_str("actual runtime session identity is unavailable")
            }
            Self::RuntimeTurnIdentityUnavailable => {
                formatter.write_str("actual runtime turn identity is unavailable")
            }
            Self::RuntimeAgentIdentityUnavailable => {
                formatter.write_str("actual runtime agent identity is unavailable")
            }
            Self::RuntimeAgentIdentityInvalid => {
                formatter.write_str("actual runtime agent identity is not a valid UUID")
            }
            Self::RuntimeAgentTypeUnavailable => {
                formatter.write_str("actual runtime agent type is unavailable")
            }
            Self::RuntimeSessionMismatch => {
                formatter.write_str("runtime session identity mismatch")
            }
            Self::RuntimeTurnMismatch => formatter.write_str("runtime turn identity mismatch"),
            Self::RuntimeAgentMismatch => formatter.write_str("runtime agent identity mismatch"),
            Self::AttemptMismatch => formatter.write_str("delegated attempt mismatch"),
            Self::Stage8CheckMatrixContractNotDeclared => {
                formatter.write_str("Stage 8 injection did not declare the check-matrix contract")
            }
            Self::InvalidStage8CheckMatrix => {
                formatter.write_str("invalid strict Stage 8 check matrix")
            }
            Self::Stage9DeveloperPresentationContractNotDeclared => formatter
                .write_str("Stage 9 injection did not declare the developer-presentation contract"),
            Self::InvalidStage9DeveloperPresentationSequence => {
                formatter.write_str("invalid strict Stage 9 developer-presentation sequence")
            }
            Self::Stage9ReturnCorrelationMismatch => formatter.write_str(
                "Stage 9 return correlation first line differs from the exact injected line; preserve the original return and use the declared line unchanged for a reviewed follow-up",
            ),
            Self::Evidence(error) => write!(formatter, "delegated evidence is invalid: {error}"),
            Self::Transition(error) => write!(formatter, "delegated judgment failed: {error}"),
        }
    }
}

impl std::error::Error for DelegationError {}

fn expected_role(stage: CanonicalStage) -> Option<CanonicalRole> {
    match stage {
        CanonicalStage::ImplementationPlanning => Some(CanonicalRole::Planning),
        CanonicalStage::Implementation | CanonicalStage::Correction => Some(CanonicalRole::Codegen),
        CanonicalStage::Review => Some(CanonicalRole::Review),
        CanonicalStage::Verification => Some(CanonicalRole::Test),
        CanonicalStage::ReportClose => Some(CanonicalRole::CycleReport),
        CanonicalStage::UserRequest
        | CanonicalStage::OrchestraPlan
        | CanonicalStage::UserApproval
        | CanonicalStage::FinalReport => None,
    }
}

fn read_approved_authority(reader: &mut Reader<'_>) -> Result<ApprovedDelegationAuthority, DelegationError> {
    Ok(ApprovedDelegationAuthority {
        approved_scope: reader.string()?,
        approval_evidence_record_id: reader.string()?,
        orchestra_plan: reader.string()?,
        orchestra_plan_revision: reader.string()?,
        orchestra_plan_record_id: reader.string()?,
    })
}
fn write_approved_authority(output: &mut Vec<u8>, value: &ApprovedDelegationAuthority) {
    for field in [
        value.approved_scope.as_str(),
        value.approval_evidence_record_id.as_str(),
        value.orchestra_plan.as_str(),
        value.orchestra_plan_revision.as_str(),
        value.orchestra_plan_record_id.as_str(),
    ] { put_string(output, field); }
}
const REPORT_ONLY_ALLOWED_WORK: &str = "Read the frozen evidence, explain actual partial work, and return the report. No product edit, test, build, execution or Stage4-8 delegation.";

fn authority_prompt_with_allowed_work(prompt: &mut String, authority: &DelegatedInjectionAuthority, full: bool, allowed_work: &str) {
    if let DelegatedInjectionAuthority::ReportOnly { report_entry_record_id, intake_record_id, .. } = authority {
        prompt_field(prompt, "authority.kind", "report_only");
        prompt_field(prompt, "authority.report_entry_record_id", report_entry_record_id);
        prompt_field(prompt, "authority.intake_record_id", intake_record_id);
        prompt_field(prompt, "authority.allowed_work", allowed_work);
    }
    if let Some(value) = authority.approved() {
        prompt_field(prompt, "approved_scope", &value.approved_scope);
        if full {
            prompt_field(prompt, "approval_evidence_record_id", &value.approval_evidence_record_id);
            prompt_field(prompt, "orchestra_plan", &value.orchestra_plan);
            prompt_field(prompt, "orchestra_plan_revision", &value.orchestra_plan_revision);
            prompt_field(prompt, "orchestra_plan_record_id", &value.orchestra_plan_record_id);
        }
    }
}

fn validate_injection(
    attempt: DelegatedAttempt,
    input: &DelegatedInjectionData,
) -> Result<(), DelegationError> {
    if input.target_role != attempt.expected_role() {
        return Err(DelegationError::TargetRoleMismatch);
    }
    for (field, value) in [
        ("cycle_id", input.cycle_id.as_str()),
        ("dispatch_id", input.dispatch_id.as_str()),
        ("logical_agent_id", input.logical_agent_id.as_str()),
        ("expected_logical_parent_id", input.expected_logical_parent_id.as_str()),
        ("expected_runtime_session_id", input.expected_runtime_session_id.as_str()),
        ("expected_runtime_turn_id", input.expected_runtime_turn_id.as_str()),
        ("purpose", input.purpose.as_str()),
        ("relevant_context", input.relevant_context.as_str()),
        ("work_information", input.work_information.as_str()),
        ("expected_output", input.expected_output.as_str()),
        ("stage_work_input", input.stage_work_input.as_str()),
        ("architecture_constraints", input.architecture_constraints.as_str()),
        ("existing_structure_constraints", input.existing_structure_constraints.as_str()),
        ("cautions", input.cautions.as_str()),
        ("key_information", input.key_information.as_str()),
        ("previous_judgment_record_id", input.previous_judgment_record_id.as_str()),
        ("success_criteria", input.success_criteria.as_str()),
        ("stop_criteria", input.stop_criteria.as_str()),
    ] {
        validate_text(field, value)?;
    }
    if let Some(approved) = input.authority.approved() {
        for (field, value) in [
            ("approved_scope", approved.approved_scope.as_str()),
            ("approval_evidence_record_id", approved.approval_evidence_record_id.as_str()),
            ("orchestra_plan", approved.orchestra_plan.as_str()),
            ("orchestra_plan_revision", approved.orchestra_plan_revision.as_str()),
            ("orchestra_plan_record_id", approved.orchestra_plan_record_id.as_str()),
        ] { validate_text(field, value)?; }
    }
    if let DelegatedInjectionAuthority::ReportOnly { report_entry_record_id, intake_record_id, .. } = &input.authority {
        validate_text("report_entry_record_id", report_entry_record_id)?;
        validate_text("intake_record_id", intake_record_id)?;
        if attempt.stage != CanonicalStage::ReportClose {
            return Err(DelegationError::ReportContractMismatch);
        }
    }
    if matches!(input.authority, DelegatedInjectionAuthority::ReportOnly { .. })
        != stored_output_contracts::has_report_only_contract(&input.expected_output) {
        return Err(DelegationError::ReportContractMismatch);
    }
    match input.previous_next_decision {
        NextDecision::Enter(stage) if stage == attempt.stage => {}
        NextDecision::RetryCurrent => {}
        _ => return Err(DelegationError::InvalidPreviousNextDecision),
    }
    match (attempt.stage, &input.report_contract) {
        (
            CanonicalStage::ReportClose,
            ReportInjectionContract::Required {
                source_trust_cutoff,
                code_change_requirement,
                missing_evidence_manifest,
                artifact_publish_readiness_contract,
                server_browser_contract,
            },
        ) => {
            for (field, value) in [
                ("source_trust_cutoff", source_trust_cutoff.as_str()),
                ("code_change_requirement", code_change_requirement.as_str()),
                ("missing_evidence_manifest", missing_evidence_manifest.as_str()),
                (
                    "artifact_publish_readiness_contract",
                    artifact_publish_readiness_contract.as_str(),
                ),
                ("server_browser_contract", server_browser_contract.as_str()),
            ] {
                validate_text(field, value)?;
            }
        }
        (CanonicalStage::ReportClose, ReportInjectionContract::NotApplicable)
        | (
            CanonicalStage::ImplementationPlanning
            | CanonicalStage::Implementation
            | CanonicalStage::Review
            | CanonicalStage::Correction
            | CanonicalStage::Verification,
            ReportInjectionContract::Required { .. },
        ) => return Err(DelegationError::ReportContractMismatch),
        (_, ReportInjectionContract::NotApplicable) => {}
        _ => return Err(DelegationError::UnsupportedDelegatedStage),
    }
    Ok(())
}

fn delegated_return_correlation_line(
    attempt: DelegatedAttempt,
    state_fingerprint: CycleStateFingerprint,
    input: &DelegatedInjectionData,
) -> String {
    let mut identity = Vec::new();
    for field in [
        DELEGATED_RETURN_CORRELATION_DOMAIN,
        input.cycle_id.as_bytes(),
        input.dispatch_id.as_bytes(),
        input.logical_agent_id.as_bytes(),
    ] {
        put_bytes(&mut identity, field);
    }
    put_bytes(&mut identity, &[attempt.stage.number()]);
    put_bytes(&mut identity, &attempt.sequence.get().to_be_bytes());
    put_bytes(&mut identity, state_fingerprint.digest().as_bytes());
    let digest = Sha256Digest::of_payload(&identity);
    format!("{DELEGATED_RETURN_CORRELATION_PREFIX}{digest}")
}

fn delegated_prompt_version(
    exact_prompt: &[u8],
) -> Result<DelegatedPromptVersion, DelegationError> {
    if exact_prompt.starts_with(DELEGATED_PROMPT_V1_PREFIX.as_bytes()) {
        return Ok(DelegatedPromptVersion::FullEvidenceV1);
    }
    if exact_prompt.starts_with(DELEGATED_PROMPT_V2_PREFIX.as_bytes()) {
        return Ok(DelegatedPromptVersion::RoleScopedV2);
    }
    if exact_prompt.starts_with(DELEGATED_PROMPT_V3_PREFIX.as_bytes()) {
        return Ok(DelegatedPromptVersion::RoleScopedV3);
    }
    if exact_prompt.starts_with(DELEGATED_PROMPT_V4_PREFIX.as_bytes()) {
        return Ok(DelegatedPromptVersion::RoleScopedV4);
    }
    Err(DelegationError::InvalidInjectionEncoding)
}

/// Reads the fields of an exact stored prompt without rewriting or interpreting their contents.
/// The caller must first validate the prompt's canonical identity and digest.
///
/// # Errors
/// Rejects unsupported versions, invalid UTF-8, duplicate keys and broken byte framing.
pub fn read_delegated_prompt_fields(
    exact_prompt: &[u8],
) -> Result<Vec<(&str, &str)>, DelegationError> {
    delegated_prompt_version(exact_prompt)?;
    let invalid = || DelegationError::InvalidInjectionEncoding;
    let header_end = exact_prompt.iter().position(|byte| *byte == b'\n').ok_or_else(invalid)?;
    let mut remaining = &exact_prompt[header_end + 1..];
    let mut fields = Vec::new();
    while !remaining.is_empty() {
        let end = remaining.iter().position(|byte| *byte == b'\n').ok_or_else(invalid)?;
        let header = std::str::from_utf8(&remaining[..end]).map_err(|_| invalid())?;
        let (name, length) = header.split_once(':').ok_or_else(invalid)?;
        if name.is_empty() || fields.iter().any(|(key, _)| *key == name) {
            return Err(invalid());
        }
        let length = length.parse::<usize>().map_err(|_| invalid())?;
        remaining = &remaining[end + 1..];
        if remaining.get(length) != Some(&b'\n') {
            return Err(invalid());
        }
        let value = std::str::from_utf8(&remaining[..length]).map_err(|_| invalid())?;
        fields.push((name, value));
        remaining = &remaining[length + 1..];
    }
    if fields.is_empty() {
        return Err(invalid());
    }
    Ok(fields)
}

fn build_exact_prompt(
    version: DelegatedPromptVersion,
    attempt: DelegatedAttempt,
    state_fingerprint: CycleStateFingerprint,
    input: &DelegatedInjectionData,
) -> Vec<u8> {
    match version {
        DelegatedPromptVersion::FullEvidenceV1 => build_full_evidence_prompt_v1(
            attempt,
            state_fingerprint,
            input,
            stage_execution_boundary(attempt.stage),
        ),
        DelegatedPromptVersion::RoleScopedV2
        | DelegatedPromptVersion::RoleScopedV3
        | DelegatedPromptVersion::RoleScopedV4 => {
            build_role_scoped_prompt(
                version,
                attempt,
                input,
                role_scoped_stage_execution_boundary(attempt.stage),
            )
        }
    }
}

// Reading a stored format must not inherit later edits to current output prose.
fn matches_stored_prompt(
    version: DelegatedPromptVersion,
    attempt: DelegatedAttempt,
    state_fingerprint: CycleStateFingerprint,
    input: &DelegatedInjectionData,
    exact_prompt: &[u8],
) -> bool {
    stored_prompt_profiles::matches(version, attempt, state_fingerprint, input, exact_prompt)
}


fn build_full_evidence_prompt_v1(
    attempt: DelegatedAttempt,
    state_fingerprint: CycleStateFingerprint,
    input: &DelegatedInjectionData,
    execution_boundary: &str,
) -> Vec<u8> {
    build_full_evidence_prompt_v1_with_authority(attempt, state_fingerprint, input,
        execution_boundary, REPORT_ONLY_ALLOWED_WORK)
}

fn build_full_evidence_prompt_v1_with_authority(
    attempt: DelegatedAttempt,
    state_fingerprint: CycleStateFingerprint,
    input: &DelegatedInjectionData,
    execution_boundary: &str,
    allowed_work: &str,
) -> Vec<u8> {
    let mut prompt = String::from(DELEGATED_PROMPT_V1_PREFIX);
    prompt_field(&mut prompt, "attempt.stage", &attempt.stage.number().to_string());
    prompt_field(&mut prompt, "attempt.sequence", &attempt.sequence.get().to_string());
    prompt_field(
        &mut prompt,
        "execution_boundary.current_stage_only",
        execution_boundary,
    );
    prompt_field(&mut prompt, "state_fingerprint.sha256", &state_fingerprint.digest().to_string());
    prompt_field(&mut prompt, "cycle_id", &input.cycle_id);
    prompt_field(&mut prompt, "dispatch_id", &input.dispatch_id);
    prompt_field(&mut prompt, "target_role", &role_code(input.target_role).to_string());
    prompt_field(&mut prompt, "logical_agent_id", &input.logical_agent_id);
    prompt_field(&mut prompt, "expected_logical_parent_id", &input.expected_logical_parent_id);
    prompt_field(&mut prompt, "expected_runtime_session_id", &input.expected_runtime_session_id);
    prompt_field(&mut prompt, "expected_runtime_turn_id", &input.expected_runtime_turn_id);
    prompt_field(&mut prompt, "purpose", &input.purpose);
    prompt_field(&mut prompt, "relevant_context", &input.relevant_context);
    prompt_field(&mut prompt, "work_information", &input.work_information);
    prompt_field(&mut prompt, "expected_output", &input.expected_output);
    authority_prompt_with_allowed_work(&mut prompt, &input.authority, true, allowed_work);
    prompt_field(&mut prompt, "stage_work_input", &input.stage_work_input);
    prompt_field(&mut prompt, "architecture_constraints", &input.architecture_constraints);
    prompt_field(
        &mut prompt,
        "existing_structure_constraints",
        &input.existing_structure_constraints,
    );
    prompt_field(&mut prompt, "cautions", &input.cautions);
    prompt_field(&mut prompt, "key_information", &input.key_information);
    prompt_field(&mut prompt, "previous_judgment_record_id", &input.previous_judgment_record_id);
    match input.previous_next_decision {
        NextDecision::Enter(stage) => {
            prompt_field(&mut prompt, "previous_next_decision.kind", "enter");
            prompt_field(&mut prompt, "previous_next_decision.stage", &stage.number().to_string());
        }
        NextDecision::RetryCurrent => {
            prompt_field(&mut prompt, "previous_next_decision.kind", "retry_current");
        }
        _ => unreachable!("validated injection has a dispatch-authorizing next decision"),
    }
    match &input.report_contract {
        ReportInjectionContract::NotApplicable => {
            prompt_field(&mut prompt, "report_contract.kind", "not_applicable");
        }
        ReportInjectionContract::Required {
            source_trust_cutoff,
            code_change_requirement,
            missing_evidence_manifest,
            artifact_publish_readiness_contract,
            server_browser_contract,
        } => {
            prompt_field(&mut prompt, "report_contract.kind", "required");
            prompt_field(&mut prompt, "report_contract.source_trust_cutoff", source_trust_cutoff);
            prompt_field(
                &mut prompt,
                "report_contract.code_change_requirement",
                code_change_requirement,
            );
            prompt_field(
                &mut prompt,
                "report_contract.missing_evidence_manifest",
                missing_evidence_manifest,
            );
            prompt_field(
                &mut prompt,
                "report_contract.artifact_publish_readiness_contract",
                artifact_publish_readiness_contract,
            );
            prompt_field(
                &mut prompt,
                "report_contract.server_browser_contract",
                server_browser_contract,
            );
        }
    }
    prompt_field(&mut prompt, "success_criteria", &input.success_criteria);
    prompt_field(&mut prompt, "stop_criteria", &input.stop_criteria);
    prompt.into_bytes()
}

fn build_role_scoped_prompt(
    version: DelegatedPromptVersion,
    attempt: DelegatedAttempt,
    input: &DelegatedInjectionData,
    execution_boundary: &str,
) -> Vec<u8> {
    build_role_scoped_prompt_with_authority(version, attempt, input, execution_boundary, REPORT_ONLY_ALLOWED_WORK)
}

fn build_role_scoped_prompt_with_authority(
    version: DelegatedPromptVersion,
    attempt: DelegatedAttempt,
    input: &DelegatedInjectionData,
    execution_boundary: &str,
    allowed_work: &str,
) -> Vec<u8> {
    let (prefix, starter_root) = match version {
        // Stored V2 instructions must reproduce the original paths byte for byte.
        DelegatedPromptVersion::RoleScopedV2 => (DELEGATED_PROMPT_V2_PREFIX, "docs/agent/roles"),
        DelegatedPromptVersion::RoleScopedV3 => (DELEGATED_PROMPT_V3_PREFIX, "xavi_doc/sub_agent"),
        DelegatedPromptVersion::RoleScopedV4 => (DELEGATED_PROMPT_V4_PREFIX, "ody_doc/sub_agent"),
        DelegatedPromptVersion::FullEvidenceV1 => unreachable!("V1 uses the full-evidence builder"),
    };
    let mut prompt = String::from(prefix);
    prompt_field(&mut prompt, "attempt.stage", &attempt.stage.number().to_string());
    prompt_field(&mut prompt, "attempt.sequence", &attempt.sequence.get().to_string());
    prompt_field(&mut prompt, "role_starter_path", &role_starter_path(attempt.stage, starter_root));
    prompt_field(
        &mut prompt,
        "execution_boundary.current_stage_only",
        execution_boundary,
    );
    prompt_field(&mut prompt, "purpose", &input.purpose);
    prompt_field(&mut prompt, "stage_work_input", &input.stage_work_input);
    prompt_field(&mut prompt, "expected_output", &input.expected_output);
    authority_prompt_with_allowed_work(&mut prompt, &input.authority, false, allowed_work);
    prompt_field(&mut prompt, "architecture_constraints", &input.architecture_constraints);
    prompt_field(&mut prompt, "cautions", &input.cautions);
    if let ReportInjectionContract::Required {
        source_trust_cutoff,
        code_change_requirement,
        missing_evidence_manifest,
        artifact_publish_readiness_contract,
        server_browser_contract,
    } = &input.report_contract
    {
        prompt_field(&mut prompt, "report_contract.kind", "required");
        prompt_field(&mut prompt, "report_contract.source_trust_cutoff", source_trust_cutoff);
        prompt_field(
            &mut prompt,
            "report_contract.code_change_requirement",
            code_change_requirement,
        );
        prompt_field(
            &mut prompt,
            "report_contract.missing_evidence_manifest",
            missing_evidence_manifest,
        );
        prompt_field(
            &mut prompt,
            "report_contract.artifact_publish_readiness_contract",
            artifact_publish_readiness_contract,
        );
        prompt_field(
            &mut prompt,
            "report_contract.server_browser_contract",
            server_browser_contract,
        );
    }
    prompt_field(&mut prompt, "success_criteria", &input.success_criteria);
    prompt_field(&mut prompt, "stop_criteria", &input.stop_criteria);
    prompt.into_bytes()
}

fn role_starter_path(stage: CanonicalStage, starter_root: &str) -> String {
    let role = match stage {
        CanonicalStage::ImplementationPlanning => "planning",
        CanonicalStage::Implementation => "code",
        CanonicalStage::Review => "review",
        CanonicalStage::Correction => "correction",
        CanonicalStage::Verification => "test",
        CanonicalStage::ReportClose => "report",
        _ => unreachable!("validated delegated attempt always uses Stage 4 through Stage 9"),
    };
    format!("{starter_root}/{role}/starter.md")
}

fn role_scoped_stage_execution_boundary(stage: CanonicalStage) -> &'static str {
    match stage {
        CanonicalStage::ImplementationPlanning => {
            "Perform only Stage 4 planning. Do not modify product files or perform later stages. Return the requested plan and stop."
        }
        CanonicalStage::Implementation => {
            "Perform only Stage 5 implementation within the approved scope. Do not perform later stages. Return the implementation result and stop."
        }
        CanonicalStage::Review => {
            "Perform only Stage 6 independent review. Do not modify product files or perform later stages. Return the exact finding list and stop."
        }
        CanonicalStage::Correction => STAGE7_TWO_SOURCE_CORRECTION_BOUNDARY,
        CanonicalStage::Verification => {
            "Perform only Stage 8 focused verification. Do not modify product files or perform later stages. Return exact verification results and stop."
        }
        CanonicalStage::ReportClose => {
            "Perform only the Stage 9 reporter task. Do not publish, close, perform Stage 10, or repeat a one-shot reporter command. Return the required receipt and stop."
        }
        _ => unreachable!("validated delegated attempt always uses Stage 4 through Stage 9"),
    }
}

fn stage_execution_boundary(stage: CanonicalStage) -> &'static str {
    match stage {
        CanonicalStage::ImplementationPlanning => {
            "Perform only Stage 4 planning. Do not write product files or perform any Stage 5 through Stage 10 work. References to later stages in the orchestra plan are context only. Stop after returning the required Stage 4 plan."
        }
        CanonicalStage::Implementation => {
            "Perform only Stage 5 implementation. Do not perform or claim Stage 6 review, Stage 7 correction, Stage 8 verification, Stage 9 report build, or Stage 10 close. References to later stages in the orchestra plan are context only. Stop after returning the Stage 5 implementation result."
        }
        CanonicalStage::Review => {
            "Perform only Stage 6 independent review and return the exact fix list. Do not modify product files or perform any Stage 7 through Stage 10 work. References to later stages in the orchestra plan are context only."
        }
        CanonicalStage::Correction => STAGE7_TWO_SOURCE_CORRECTION_BOUNDARY,
        CanonicalStage::Verification => {
            "Perform only Stage 8 verification. Do not modify product files, run the Stage 9 report build, or perform Stage 10 close. References to later stages in the orchestra plan are context only. Stop after returning exact verification results."
        }
        CanonicalStage::ReportClose => {
            "Perform only the Stage 9 reporter task and return its required exact receipt. Do not perform outer publish or close operations, do not perform Stage 10, and do not repeat a one-shot reporter command. References to Stage 10 in the orchestra plan are context only."
        }
        _ => unreachable!("validated delegated attempt always uses Stage 4 through Stage 9"),
    }
}

fn prompt_field(output: &mut String, name: &str, value: &str) {
    output.push_str(name);
    output.push(':');
    output.push_str(&value.len().to_string());
    output.push('\n');
    output.push_str(value);
    output.push('\n');
}

fn validate_text(field: &'static str, value: &str) -> Result<(), DelegationError> {
    if value.trim().is_empty() {
        return Err(DelegationError::BlankField(field));
    }
    if value.contains('\0') {
        return Err(DelegationError::NulByte(field));
    }
    Ok(())
}

fn known(reference: &ProvenanceRef) -> Option<&str> {
    match reference {
        ProvenanceRef::Known(value) => Some(value),
        ProvenanceRef::Unavailable | ProvenanceRef::NotApplicable => None,
    }
}

fn role_code(role: CanonicalRole) -> u8 {
    match role {
        CanonicalRole::User => 1,
        CanonicalRole::Orchestra => 2,
        CanonicalRole::Planning => 3,
        CanonicalRole::Codegen => 4,
        CanonicalRole::Review => 5,
        CanonicalRole::Test => 6,
        CanonicalRole::CycleReport => 7,
    }
}

fn decode_role(code: u8) -> Result<CanonicalRole, DelegationError> {
    match code {
        1 => Ok(CanonicalRole::User),
        2 => Ok(CanonicalRole::Orchestra),
        3 => Ok(CanonicalRole::Planning),
        4 => Ok(CanonicalRole::Codegen),
        5 => Ok(CanonicalRole::Review),
        6 => Ok(CanonicalRole::Test),
        7 => Ok(CanonicalRole::CycleReport),
        _ => Err(DelegationError::InvalidInjectionEncoding),
    }
}

fn decode_stage(code: u8) -> Result<CanonicalStage, DelegationError> {
    match code {
        1 => Ok(CanonicalStage::UserRequest),
        2 => Ok(CanonicalStage::OrchestraPlan),
        3 => Ok(CanonicalStage::UserApproval),
        4 => Ok(CanonicalStage::ImplementationPlanning),
        5 => Ok(CanonicalStage::Implementation),
        6 => Ok(CanonicalStage::Review),
        7 => Ok(CanonicalStage::Correction),
        8 => Ok(CanonicalStage::Verification),
        9 => Ok(CanonicalStage::ReportClose),
        10 => Ok(CanonicalStage::FinalReport),
        _ => Err(DelegationError::InvalidInjectionEncoding),
    }
}

fn encode_dispatch_decision(output: &mut Vec<u8>, decision: NextDecision) {
    match decision {
        NextDecision::Enter(stage) => output.extend_from_slice(&[1, stage.number()]),
        NextDecision::RetryCurrent => output.push(2),
        _ => unreachable!("validated injection contains only a dispatch decision"),
    }
}

fn decode_dispatch_decision(reader: &mut Reader<'_>) -> Result<NextDecision, DelegationError> {
    match reader.u8()? {
        1 => Ok(NextDecision::Enter(decode_stage(reader.u8()?)?)),
        2 => Ok(NextDecision::RetryCurrent),
        _ => Err(DelegationError::InvalidInjectionEncoding),
    }
}

fn encode_report_contract(output: &mut Vec<u8>, contract: &ReportInjectionContract) {
    match contract {
        ReportInjectionContract::NotApplicable => output.push(0),
        ReportInjectionContract::Required {
            source_trust_cutoff,
            code_change_requirement,
            missing_evidence_manifest,
            artifact_publish_readiness_contract,
            server_browser_contract,
        } => {
            output.push(1);
            for value in [
                source_trust_cutoff,
                code_change_requirement,
                missing_evidence_manifest,
                artifact_publish_readiness_contract,
                server_browser_contract,
            ] {
                put_string(output, value);
            }
        }
    }
}

fn decode_report_contract(
    reader: &mut Reader<'_>,
) -> Result<ReportInjectionContract, DelegationError> {
    match reader.u8()? {
        0 => Ok(ReportInjectionContract::NotApplicable),
        1 => Ok(ReportInjectionContract::required(
            reader.string()?,
            reader.string()?,
            reader.string()?,
            reader.string()?,
            reader.string()?,
        )),
        _ => Err(DelegationError::InvalidInjectionEncoding),
    }
}

fn put_string(output: &mut Vec<u8>, value: &str) {
    put_bytes(output, value.as_bytes());
}

fn put_bytes(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(
        &u64::try_from(value.len()).expect("usize always fits in u64").to_be_bytes(),
    );
    output.extend_from_slice(value);
}

fn append_payload_checksum(output: &mut Vec<u8>) {
    let checksum = Sha256Digest::of_payload(output);
    output.extend_from_slice(checksum.as_bytes());
}

struct Reader<'a> {
    remaining: &'a [u8],
    kind: CodecKind,
}

#[derive(Clone, Copy)]
enum CodecKind {
    Followup,
    InitialReview,
    Injection,
    DispatchBoundary,
    RuntimeStart,
    EarlyStop,
    Binding,
    ApprovalAuthority,
    PlanAuthority,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8], kind: CodecKind) -> Self {
        Self { remaining: bytes, kind }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], DelegationError> {
        if self.remaining.len() < length {
            return Err(self.invalid_encoding());
        }
        let (value, remaining) = self.remaining.split_at(length);
        self.remaining = remaining;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, DelegationError> {
        Ok(self.take(1)?[0])
    }

    fn u64(&mut self) -> Result<u64, DelegationError> {
        let bytes: [u8; 8] = self.take(8)?.try_into().map_err(|_| self.invalid_encoding())?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn bytes(&mut self) -> Result<&'a [u8], DelegationError> {
        let length = usize::try_from(self.u64()?).map_err(|_| self.invalid_encoding())?;
        self.take(length)
    }

    fn string(&mut self) -> Result<String, DelegationError> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| self.invalid_encoding())
    }

    const fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }

    const fn invalid_encoding(&self) -> DelegationError {
        match self.kind {
            CodecKind::Followup => DelegationError::InvalidFollowupEncoding,
            CodecKind::InitialReview => DelegationError::InvalidInitialReviewEncoding,
            CodecKind::Injection => DelegationError::InvalidInjectionEncoding,
            CodecKind::DispatchBoundary => DelegationError::InvalidDispatchBoundaryEncoding,
            CodecKind::RuntimeStart => DelegationError::InvalidRuntimeStartEncoding,
            CodecKind::EarlyStop => DelegationError::InvalidEarlyStopEncoding,
            CodecKind::Binding => DelegationError::InvalidBindingEncoding,
            CodecKind::ApprovalAuthority => DelegationError::InvalidApprovalAuthorityEncoding,
            CodecKind::PlanAuthority => DelegationError::InvalidPlanAuthorityEncoding,
        }
    }
}
