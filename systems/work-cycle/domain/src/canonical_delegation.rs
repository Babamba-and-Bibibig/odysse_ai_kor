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
use crate::project_report::{Stage9CompactPresentationSequenceV3, Stage9DeveloperPresentationReturn, Stage9DeveloperPresentationSequenceV1};

mod task_packet;
pub mod followup;
pub mod initial_review;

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
    "최종 위임 응답은 위의 정확한 ASCII 줄로 변경 없이 시작해야 합니다.";
const DELEGATED_PROMPT_V1_PREFIX: &str = "XAVI_DELEGATED_PROMPT_V1\n";
const DELEGATED_PROMPT_V2_PREFIX: &str = "XAVI_DELEGATED_PROMPT_V2\n";
const DELEGATED_PROMPT_V3_PREFIX: &str = "XAVI_DELEGATED_PROMPT_V3\n";
const DELEGATED_PROMPT_V4_PREFIX: &str = "ODY_DELEGATED_PROMPT_V4\n";
const STAGE7_TWO_SOURCE_CORRECTION_BOUNDARY: &str =
    "정확히 하나의 루트 승인 원문에서 Stage 7 정정만 수행하세요. 원문은 Stage 6 지적 목록 또는 정정 대상으로 선택된 정확한 Stage 8 검증 반환입니다. 기존 Stage 5 구현·인계받은 변경·허용 파일 경계를 보존하세요. 롤백·전체 승인 범위 재구현·승인되지 않은 정리·이후 단계 수행을 하지 마세요. 정정 결과를 반환하고 중단하세요.";
const LEGACY_STAGE7_FULL_EVIDENCE_BOUNDARY: &str =
    "채택된 수정 목록에 대해 Stage 7 정정만 수행하세요. Stage 8 검증·Stage 9 보고서 생성·Stage 10 마감을 수행하거나 수행했다고 주장하지 마세요. 오케스트라 계획의 이후 단계 참조는 배경 정보일 뿐입니다.";
const LEGACY_STAGE7_ROLE_SCOPED_BOUNDARY: &str =
    "채택된 지적 사항에 대해 Stage 7 정정만 수행하세요. 이후 단계를 수행하지 마세요. 정정 결과를 반환하고 중단하세요.";
const STAGE8_CHECK_MATRIX_MAGIC: &str = "XAVI_STAGE8_CHECK_MATRIX_V1";
const STAGE8_CHECK_MATRIX_END: &str = "XAVI_STAGE8_CHECK_MATRIX_END_V1";

/// Exact output contract declared by every new production Stage 8 injection.
///
/// The injection-specific correlation line is prepended separately. This constant owns the
/// remaining wire format so composition code does not duplicate or drift from the decoder.
const LEGACY_STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT: &str = "XAVI_STAGE8_CHECK_MATRIX_CONTRACT_V1
필수 첫 상관관계 줄 다음에 아래 기록을 LF로 구분하여 정확히 출력하세요:
XAVI_STAGE8_CHECK_MATRIX_V1
CHECK\t<고유하고 비어 있지 않은 check-id>\t<PASS|FAIL|UNRUN>
XAVI_STAGE8_CHECK_MATRIX_END_V1
CHECK 행을 하나 이상 출력하세요. check-id에 탭·제어 문자·앞뒤 공백이 없어야 합니다. 끝 표식 앞에 설명문을 출력하지 마세요. 선택적으로 상세 원본 UTF-8 근거를 끝 표식 다음 줄에 변경 없이 덧붙일 수 있습니다.";

/// New production instructions bind readable check results and retained files to the return.
/// The strict matrix remains the result authority; historical V1 declarations remain readable.
pub const STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT: &str = "XAVI_STAGE8_CHECK_MATRIX_CONTRACT_V2
필수 첫 상관관계 줄 다음에 아래 기록을 LF로 구분하여 정확히 출력하세요:
XAVI_STAGE8_CHECK_MATRIX_V1
CHECK\t<고유하고 비어 있지 않은 check-id>\t<PASS|FAIL|UNRUN>
XAVI_STAGE8_CHECK_MATRIX_END_V1
지시된 검사 식별자를 보존하며 CHECK 행을 하나 이상 출력하세요. check-id에 탭·제어 문자·앞뒤 공백이 없어야 합니다. 끝 표식 앞에 설명문을 출력하지 마세요.
다음 줄에 Markdown 코드 울타리 없이 JSON 객체 하나를 출력하세요:
{\"schema\":\"xavi.stage8-report-evidence.v1\",\"scope\":\"실제 검사 범위·대상·서로 구분된 분모를 가진 개수\",\"limitations\":\"제외·미실행·미검증 범위\",\"checks\":[{\"id\":\"정확한 검사표 check-id\",\"name\":\"계획의 작업별 검사 이름\",\"method\":\"실제 방법과 대상 또는 실행하지 못한 이유\",\"actual_result\":\"관측 결과와 예상 결과의 비교\"}],\"artifacts\":[{\"path\":\"정확히 선언된 BootstrapRoot 기준 상대 근거 파일 경로\",\"sha256\":\"보존된 파일 바이트의 SHA-256\"}]}
검사표 행마다 checks 항목을 정확히 하나 포함하세요. PASS/FAIL/UNRUN은 검사표만 결정합니다. 관측한 사실만 기록하고 누락된 정보를 설명하세요. 검사 개수에서 제품 전체 검증 범위를 추론하지 마세요. 실제 보존된 각 선언 근거 파일을 도구가 함께 계산한 경로와 해시에 연결하세요. 근거 파일을 생성하지 않았다면 artifacts는 비어 있을 수 있습니다. 원래 명령·출력 바이트는 해당 파일에 보존하고 전체 로그를 반환에 복사하지 마세요.";

/// Optional per-check adoption contract; historical V1/V2 bytes remain unchanged.
pub const STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT: &str = "ODY_STAGE8_SELECTIVE_CHECK_MATRIX_CONTRACT_V1
필수 상관관계 줄 뒤에 XAVI_STAGE8_CHECK_MATRIX_V1, 모든 필수 검사에 대한 CHECK<TAB>id<TAB>PASS|FAIL|UNRUN 행, XAVI_STAGE8_CHECK_MATRIX_END_V1을 각각 LF로 구분하여 출력하세요.
그다음 기존 보고 계약과 같이 scope, limitations, checks, artifacts를 포함한 xavi.stage8-report-evidence.v1 JSON 객체 하나를 출력하세요. 각 검사에는 id, name, method, actual_result, basis가 있습니다. 채택한 PASS의 basis는 {\"kind\":\"adopted\",\"source\":<the exact direct original source reference in the plan>}, 신규 실행한 검사는 {\"kind\":\"executed\"}, 나머지는 {\"kind\":\"unrun\"}입니다.
verification:{\"schema\":\"ody.stage8-execution.v1\",\"frozen_before\":<actual whole-attempt input identities>,\"frozen_after\":<actual whole-attempt input identities>,\"executed\":[<check IDs in actual execution order>]}를 추가하세요.
결속된 현재 작업 계획을 읽으세요. 실행 전후에 고정된 source/envelope/binary 전체를 검증하고 전체 입력 보호를 약화하지 마세요. 신규 실행 전에 채택을 검증하고 별도 출처를 보존하세요. execution_order만 실행하고 첫 필수 FAIL에서 신규 실행을 중단하세요. 남은 모든 신규 검사는 UNRUN으로 유지하세요. 사용 가능한 기존 실행파일은 신규 release 빌드가 아닙니다. 준비 단계는 format/regression/release를 실행하지 않습니다. 이전 상태 파일을 복사하거나 채택한 결과를 이번 시도에서 실행했다고 주장하지 마세요. 원래 FAIL은 원래 반환에 보존하세요. 보존하는 각 산출물의 선언된 경로와 실제 SHA-256을 기록하세요. artifacts는 비어 있어도 됩니다.";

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
설명문을 출력하지 말고 null 허용 키를 생략하지 마세요.";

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
FILE_DIFF\t비어 있지 않은 hunks와 null인 diff_unavailable_reason, 또는 빈 hunks와 null이 아닌 diff_unavailable_reason 중 정확히 하나
FILE_INVENTORY\t알고 있는 모든 변경 파일과 사유·정확한 해시를 보존하세요. 바이너리 파일이나 제공할 수 없는 줄 비교는 해당 파일에만 영향을 주며 다른 파일이나 전체 목록에 영향을 주지 않습니다. 파일별 한계는 files를 설명문으로 대체하지 말고 diff_unavailable_reason에 기록하세요.
SET_UNAVAILABLE\t파일 목록 자체를 표현할 수 없을 때만 사용하세요. 바이너리 파일은 집합 전체의 미제공 사유가 될 수 없습니다.
HUNK_KEYS\told_start,old_count,new_start,new_count,lines
LINE_KEYS\tkind,old_line,new_line,text
LINE_KIND\tcontext|addition|deletion
SHA256\tnull|64_LOWERCASE_HEX
설명문을 출력하지 말고 null 허용 키를 생략하지 마세요.";

/// A short reference to program-generated canonical evidence, never an inline diff.
pub const STORED_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT: &str = "XAVI_STAGE_CODE_CHANGE_SET_CONTRACT_V3
LINE_ENDING\tLF
TRAILING_BYTES\tFORBIDDEN
HEADER\tXAVI_STAGE_CODE_CHANGE_REFERENCE_V1
SCHEMA\txavi.stage-code-change-reference.v1
WIRE_FORMAT\tHEADER_LF_THEN_ONE_JSON_OBJECT
ROOT_KEYS\tschema,evidence_record_id,evidence_sha256
수정 전에 설치된 Ody의 code-evidence capture 명령을 모든 수정 예정 ProjectRoot 상대 파일에 사용한다(아직 없는 새 파일 포함). Ody는 이번 시도의 최초 before를 보존하며 반복 capture로 교체하지 않는다. 수정 후 변경 파일별 이유와 언어를 제공해 code-evidence seal을 사용한다. 프로그램은 실제 변경 후 파일을 읽고 해시와 전체 줄 단위 diff를 계산하여 정식 근거에 저장한 뒤 정확한 짧은 최종 반환을 출력한다. 그 텍스트를 변경 없이 반환한다. 도구 명령이나 최종 답변에 Base64, 파일 본문 또는 hunk JSON을 넣지 않는다. 큰 텍스트 diff는 unavailable 결과가 아니다. 같은 시도의 앞선 변경을 후속 결과에도 유지한다. before 근거 누락은 오류이며 HEAD나 다른 시도로 복원하지 않는다. 루트와 독립 검수는 판정 전에 필요한 저장 근거를 읽어야 한다.";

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
설명문을 출력하지 말고 null 허용 키를 생략하지 마세요.";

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
}

impl Stage9ReporterContractVersion {
    /// Whether this version preserves exact logical-attempt authority ownership.
    #[must_use]
    pub const fn uses_authority_owner(self) -> bool {
        matches!(self, Self::V2 | Self::V3 | Self::V4)
    }

    /// Whether the return binds numbered entries to identities in its immutable input.
    #[must_use]
    pub const fn uses_compact_entries(self) -> bool {
        matches!(self, Self::V3 | Self::V4)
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
    /// At least one row is `FAIL`, regardless of any other row.
    Fail,
    /// No row is `FAIL` and at least one row is `UNRUN`.
    Unrun,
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
        expected_role(self.stage).expect("DelegatedAttempt에는 항상 위임 단계가 있습니다")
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
    input: CompleteDelegatedInjectionInput,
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
        Self::new_with_prompt_version(state, input, DelegatedPromptVersion::FullEvidenceV1)
    }

    fn new_with_prompt_version(
        state: CycleState,
        input: CompleteDelegatedInjectionInput,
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
            input,
            DelegatedPromptVersion::RoleScopedV4,
        )
    }

    fn new_with_return_correlation_version(
        state: CycleState,
        mut input: CompleteDelegatedInjectionInput,
        prompt_version: DelegatedPromptVersion,
    ) -> Result<Self, DelegationError> {
        let attempt = DelegatedAttempt::from_active(state)?;
        validate_injection(attempt, &input)?;
        let state_fingerprint = CycleStateFingerprint::of(state);
        let correlation_line =
            delegated_return_correlation_line(attempt, state_fingerprint, &input);
        input.expected_output = format!(
            "{correlation_line}\n{DELEGATED_RETURN_CORRELATION_DIRECTIVE}\n{}",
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
    /// prompt nor one exact historical Stage 7 V1/V2 boundary.
    pub fn replay_with_return_correlation(
        state: CycleState,
        input: CompleteDelegatedInjectionInput,
        durable: &Self,
    ) -> Result<Self, DelegationError> {
        if !durable.declares_delegated_return_correlation() {
            return Err(DelegationError::InvalidInjectionEncoding);
        }
        let prompt_version = delegated_prompt_version(durable.exact_prompt())?;
        let mut rebuilt =
            Self::new_with_return_correlation_version(state, input, prompt_version)?;
        if durable.attempt != rebuilt.attempt
            || durable.state_fingerprint != rebuilt.state_fingerprint
            || durable.input != rebuilt.input
        {
            return Err(DelegationError::InvalidInjectionEncoding);
        }
        if durable.exact_prompt == rebuilt.exact_prompt {
            return Ok(rebuilt);
        }
        let Some(legacy_prompt) = build_legacy_stage7_exact_prompt(
            prompt_version,
            rebuilt.attempt,
            rebuilt.state_fingerprint,
            &rebuilt.input,
        ) else {
            return Err(DelegationError::InvalidInjectionEncoding);
        };
        if durable.exact_prompt != legacy_prompt {
            return Err(DelegationError::InvalidInjectionEncoding);
        }
        rebuilt.exact_prompt = legacy_prompt;
        Ok(rebuilt)
    }

    /// Restores an exact `XDI1` injection payload.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, truncated, noncanonical, or semantically invalid bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DelegationError> {
        let mut reader = Reader::new(bytes, CodecKind::Injection);
        if reader.take(INJECTION_MAGIC.len())? != INJECTION_MAGIC {
            return Err(DelegationError::InvalidInjectionEncoding);
        }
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
        let approved_scope = reader.string()?;
        let approval_evidence_record_id = reader.string()?;
        let orchestra_plan = reader.string()?;
        let orchestra_plan_revision = reader.string()?;
        let orchestra_plan_record_id = reader.string()?;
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
        let input = CompleteDelegatedInjectionInput {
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
            approved_scope,
            approval_evidence_record_id,
            orchestra_plan,
            orchestra_plan_revision,
            orchestra_plan_record_id,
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
        let expected_prompt =
            build_exact_prompt(prompt_version, attempt, state_fingerprint, &input);
        let legacy_stage7_prompt = build_legacy_stage7_exact_prompt(
            prompt_version,
            attempt,
            state_fingerprint,
            &input,
        );
        if exact_prompt != expected_prompt
            && legacy_stage7_prompt.as_deref() != Some(exact_prompt.as_slice())
        {
            return Err(DelegationError::InvalidInjectionEncoding);
        }
        Ok(Self { attempt, state_fingerprint, input, exact_prompt })
    }

    /// Encodes the complete injection with the explicit `XDI1` codec.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(INJECTION_MAGIC);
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
            &self.input.approved_scope,
            &self.input.approval_evidence_record_id,
            &self.input.orchestra_plan,
            &self.input.orchestra_plan_revision,
            &self.input.orchestra_plan_record_id,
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

    /// Returns the exact user-approved scope carried by this injection.
    #[must_use]
    pub fn approved_scope(&self) -> &str {
        &self.input.approved_scope
    }

    /// Returns the exact orchestra plan carried by this injection.
    #[must_use]
    pub fn orchestra_plan(&self) -> &str {
        &self.input.orchestra_plan
    }

    /// Returns the exact orchestra-plan revision carried by this injection.
    #[must_use]
    pub fn orchestra_plan_revision(&self) -> &str {
        &self.input.orchestra_plan_revision
    }

    /// Returns the approval evidence record ID.
    #[must_use]
    pub fn approval_evidence_record_id(&self) -> &str {
        &self.input.approval_evidence_record_id
    }

    /// Returns the orchestra-plan record ID.
    #[must_use]
    pub fn orchestra_plan_record_id(&self) -> &str {
        &self.input.orchestra_plan_record_id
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
        let line = self.delegated_return_correlation_line();
        self.input
            .expected_output
            .starts_with(&format!("{line}\n{DELEGATED_RETURN_CORRELATION_DIRECTIVE}\n"))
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
            && self.declares_exact_correlated_output(STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT)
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
        if self.declares_exact_correlated_output(STORED_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT) {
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
        if self.declares_exact_correlated_output(STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V3) {
            return Some(Stage9ReporterContractVersion::V3);
        }
        if self.declares_exact_correlated_output(STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V4) {
            return Some(Stage9ReporterContractVersion::V4);
        }
        None
    }

    fn declares_exact_correlated_output(&self, contract: &str) -> bool {
        let line = self.delegated_return_correlation_line();
        self.input.expected_output
            == format!("{line}\n{DELEGATED_RETURN_CORRELATION_DIRECTIVE}\n{contract}")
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
    pub fn required_source_record_ids(&self) -> [&str; 3] {
        [
            self.approval_evidence_record_id(),
            self.orchestra_plan_record_id(),
            self.previous_judgment_record_id(),
        ]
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
        validate_text("실행 복구 증명", &proof)?;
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
    /// The complete-injection bytes do not conform to `XDI1`.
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
                formatter.write_str("위임 단계가 활성 싸이클 상태여야 합니다")
            }
            Self::UnsupportedDelegatedStage => {
                formatter.write_str("활성 Stage 4부터 9까지만 위임됩니다")
            }
            Self::TargetRoleMismatch => {
                formatter.write_str("위임 대상 역할이 단계와 다릅니다")
            }
            Self::BlankField(field) => write!(formatter, "{field}는 비어 있을 수 없습니다"),
            Self::NulByte(field) => write!(formatter, "{field}에 NUL 바이트가 포함될 수 없습니다"),
            Self::InvalidPreviousNextDecision => {
                formatter.write_str("이전 다음 결정이 이 시도를 승인하지 않습니다")
            }
            Self::ReportContractMismatch => formatter
                .write_str("보고 주입 계약은 활성 Stage 9에서만 완전해야 합니다"),
            Self::InvalidApprovalAuthorityEncoding => {
                formatter.write_str("XAA1 위임 승인 권한 인코딩이 올바르지 않습니다")
            }
            Self::InvalidPlanAuthorityEncoding => {
                formatter.write_str("XPA1 위임 계획 권한 인코딩이 올바르지 않습니다")
            }
            Self::InvalidInjectionEncoding => {
                formatter.write_str("XDI1 위임 주입 인코딩이 올바르지 않습니다")
            }
            Self::InvalidDispatchBoundaryEncoding => {
                formatter.write_str("XDP1 위임 도구 경계 인코딩이 올바르지 않습니다")
            }
            Self::InvalidRuntimeStartEncoding => {
                formatter.write_str("XRS1 위임 실행 시작 인코딩이 올바르지 않습니다")
            }
            Self::InvalidEarlyStopEncoding => {
                formatter.write_str("XES1 위임 조기 중단 인코딩이 올바르지 않습니다")
            }
            Self::InvalidBindingEncoding => {
                formatter.write_str("XDB2 실행 연결 인코딩이 올바르지 않습니다")
            }
            Self::InvalidFollowupEncoding => {
                formatter.write_str("XDF1 위임 후속 인코딩이 올바르지 않습니다")
            }
            Self::InvalidInitialReviewEncoding => {
                formatter.write_str("XIR1 최초 지시 검토 인코딩이 올바르지 않습니다")
            }
            Self::DispatchCorrelationMismatch => {
                formatter.write_str("위임 Pre/Post 전달 상관관계 불일치")
            }
            Self::RuntimeSessionIdentityUnavailable => {
                formatter.write_str("실제 실행 세션 식별 정보를 사용할 수 없습니다")
            }
            Self::RuntimeTurnIdentityUnavailable => {
                formatter.write_str("실제 실행 턴 식별 정보를 사용할 수 없습니다")
            }
            Self::RuntimeAgentIdentityUnavailable => {
                formatter.write_str("실제 실행 에이전트 식별 정보를 사용할 수 없습니다")
            }
            Self::RuntimeAgentIdentityInvalid => {
                formatter.write_str("실제 실행 에이전트 식별 정보가 올바른 UUID가 아닙니다")
            }
            Self::RuntimeAgentTypeUnavailable => {
                formatter.write_str("실제 실행 에이전트 유형을 사용할 수 없습니다")
            }
            Self::RuntimeSessionMismatch => {
                formatter.write_str("실행 세션 식별 정보 불일치")
            }
            Self::RuntimeTurnMismatch => formatter.write_str("실행 턴 식별 정보 불일치"),
            Self::RuntimeAgentMismatch => formatter.write_str("실행 에이전트 식별 정보 불일치"),
            Self::AttemptMismatch => formatter.write_str("위임 시도 불일치"),
            Self::Stage8CheckMatrixContractNotDeclared => {
                formatter.write_str("Stage 8 주입이 검사표 계약을 선언하지 않았습니다")
            }
            Self::InvalidStage8CheckMatrix => {
                formatter.write_str("엄격한 Stage 8 검사표가 올바르지 않습니다")
            }
            Self::Stage9DeveloperPresentationContractNotDeclared => formatter
                .write_str("Stage 9 주입이 개발자 설명 계약을 선언하지 않았습니다"),
            Self::InvalidStage9DeveloperPresentationSequence => {
                formatter.write_str("엄격한 Stage 9 개발자 설명 순서가 올바르지 않습니다")
            }
            Self::Stage9ReturnCorrelationMismatch => formatter.write_str(
                "Stage 9 반환 상관관계 첫 줄이 정확한 주입 줄과 다릅니다. 원래 반환을 보존하고 검토된 후속 작업에서는 선언된 줄을 변경 없이 사용하세요",
            ),
            Self::Evidence(error) => write!(formatter, "위임 근거가 올바르지 않습니다: {error}"),
            Self::Transition(error) => write!(formatter, "위임 판단 실패: {error}"),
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

fn validate_injection(
    attempt: DelegatedAttempt,
    input: &CompleteDelegatedInjectionInput,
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
        ("approved_scope", input.approved_scope.as_str()),
        ("approval_evidence_record_id", input.approval_evidence_record_id.as_str()),
        ("orchestra_plan", input.orchestra_plan.as_str()),
        ("orchestra_plan_revision", input.orchestra_plan_revision.as_str()),
        ("orchestra_plan_record_id", input.orchestra_plan_record_id.as_str()),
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
    input: &CompleteDelegatedInjectionInput,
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
    input: &CompleteDelegatedInjectionInput,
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

fn build_legacy_stage7_exact_prompt(
    version: DelegatedPromptVersion,
    attempt: DelegatedAttempt,
    state_fingerprint: CycleStateFingerprint,
    input: &CompleteDelegatedInjectionInput,
) -> Option<Vec<u8>> {
    if attempt.stage != CanonicalStage::Correction {
        return None;
    }
    Some(match version {
        DelegatedPromptVersion::FullEvidenceV1 => build_full_evidence_prompt_v1(
            attempt,
            state_fingerprint,
            input,
            LEGACY_STAGE7_FULL_EVIDENCE_BOUNDARY,
        ),
        DelegatedPromptVersion::RoleScopedV2 => build_role_scoped_prompt(
            version,
            attempt,
            input,
            LEGACY_STAGE7_ROLE_SCOPED_BOUNDARY,
        ),
        DelegatedPromptVersion::RoleScopedV3 | DelegatedPromptVersion::RoleScopedV4 => return None,
    })
}

fn build_full_evidence_prompt_v1(
    attempt: DelegatedAttempt,
    state_fingerprint: CycleStateFingerprint,
    input: &CompleteDelegatedInjectionInput,
    execution_boundary: &str,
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
    prompt_field(&mut prompt, "approved_scope", &input.approved_scope);
    prompt_field(&mut prompt, "approval_evidence_record_id", &input.approval_evidence_record_id);
    prompt_field(&mut prompt, "orchestra_plan", &input.orchestra_plan);
    prompt_field(&mut prompt, "orchestra_plan_revision", &input.orchestra_plan_revision);
    prompt_field(&mut prompt, "orchestra_plan_record_id", &input.orchestra_plan_record_id);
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
        _ => unreachable!("검증된 주입에 전달을 승인하는 다음 결정이 있습니다"),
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
    input: &CompleteDelegatedInjectionInput,
    execution_boundary: &str,
) -> Vec<u8> {
    let (prefix, starter_root) = match version {
        // Stored V2 instructions must reproduce the original paths byte for byte.
        DelegatedPromptVersion::RoleScopedV2 => (DELEGATED_PROMPT_V2_PREFIX, "docs/agent/roles"),
        DelegatedPromptVersion::RoleScopedV3 => (DELEGATED_PROMPT_V3_PREFIX, "xavi_doc/sub_agent"),
        DelegatedPromptVersion::RoleScopedV4 => (DELEGATED_PROMPT_V4_PREFIX, "ody_doc/sub_agent"),
        DelegatedPromptVersion::FullEvidenceV1 => unreachable!("V1은 전체 근거 생성기를 사용합니다"),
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
    prompt_field(&mut prompt, "approved_scope", &input.approved_scope);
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
        _ => unreachable!("검증된 위임 시도는 항상 Stage 4부터 Stage 9까지를 사용합니다"),
    };
    format!("{starter_root}/{role}/starter.md")
}

fn role_scoped_stage_execution_boundary(stage: CanonicalStage) -> &'static str {
    match stage {
        CanonicalStage::ImplementationPlanning => {
            "Stage 4 계획만 수행하세요. 제품 파일을 수정하거나 이후 단계를 수행하지 마세요. 요청된 계획을 반환하고 중단하세요."
        }
        CanonicalStage::Implementation => {
            "승인된 범위에서 Stage 5 구현만 수행하세요. 이후 단계를 수행하지 마세요. 구현 결과를 반환하고 중단하세요."
        }
        CanonicalStage::Review => {
            "Stage 6 독립 검토만 수행하세요. 제품 파일을 수정하거나 이후 단계를 수행하지 마세요. 정확한 지적 목록을 반환하고 중단하세요."
        }
        CanonicalStage::Correction => STAGE7_TWO_SOURCE_CORRECTION_BOUNDARY,
        CanonicalStage::Verification => {
            "Stage 8 집중 검증만 수행하세요. 제품 파일을 수정하거나 이후 단계를 수행하지 마세요. 정확한 검증 결과를 반환하고 중단하세요."
        }
        CanonicalStage::ReportClose => {
            "Stage 9 보고 담당 작업만 수행하세요. 게시·마감·Stage 10을 수행하거나 일회성 보고 담당 명령을 반복하지 마세요. 필요한 수신 확인서를 반환하고 중단하세요."
        }
        _ => unreachable!("검증된 위임 시도는 항상 Stage 4부터 Stage 9까지를 사용합니다"),
    }
}

fn stage_execution_boundary(stage: CanonicalStage) -> &'static str {
    match stage {
        CanonicalStage::ImplementationPlanning => {
            "Stage 4 계획만 수행하세요. 제품 파일을 쓰거나 Stage 5부터 Stage 10까지의 어떤 작업도 수행하지 마세요. 오케스트라 계획의 이후 단계 참조는 배경 정보일 뿐입니다. 필요한 Stage 4 계획을 반환한 뒤 중단하세요."
        }
        CanonicalStage::Implementation => {
            "Stage 5 구현만 수행하세요. Stage 6 검토·Stage 7 정정·Stage 8 검증·Stage 9 보고서 생성·Stage 10 마감을 수행하거나 수행했다고 주장하지 마세요. 오케스트라 계획의 이후 단계 참조는 배경 정보일 뿐입니다. Stage 5 구현 결과를 반환한 뒤 중단하세요."
        }
        CanonicalStage::Review => {
            "Stage 6 독립 검토만 수행하고 정확한 수정 목록을 반환하세요. 제품 파일을 수정하거나 Stage 7부터 Stage 10까지의 어떤 작업도 수행하지 마세요. 오케스트라 계획의 이후 단계 참조는 배경 정보일 뿐입니다."
        }
        CanonicalStage::Correction => STAGE7_TWO_SOURCE_CORRECTION_BOUNDARY,
        CanonicalStage::Verification => {
            "Stage 8 검증만 수행하세요. 제품 파일 수정·Stage 9 보고서 생성·Stage 10 마감을 수행하지 마세요. 오케스트라 계획의 이후 단계 참조는 배경 정보일 뿐입니다. 정확한 검증 결과를 반환한 뒤 중단하세요."
        }
        CanonicalStage::ReportClose => {
            "Stage 9 보고 담당 작업만 수행하고 필요한 정확한 수신 확인서를 반환하세요. 외부 게시·마감 작업이나 Stage 10을 수행하지 말고 일회성 보고 담당 명령을 반복하지 마세요. 오케스트라 계획의 Stage 10 참조는 배경 정보일 뿐입니다."
        }
        _ => unreachable!("검증된 위임 시도는 항상 Stage 4부터 Stage 9까지를 사용합니다"),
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
        _ => unreachable!("검증된 주입에는 전달 결정만 있습니다"),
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
        &u64::try_from(value.len()).expect("usize는 항상 u64 범위에 들어갑니다").to_be_bytes(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical_cycle::WaitReason;
    use crate::canonical_evidence::PersistedCycleAction;

    fn stage_four() -> CycleState {
        let stage_two = CycleState::start()
            .apply_judgment(
                JudgmentKind::RequestAccepted,
                "request accepted",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .expect("Stage 1 should enter Stage 2")
            .next_state();
        let waiting = stage_two
            .apply_judgment(
                JudgmentKind::PlanReadyForApproval,
                "plan ready",
                NextDecision::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                },
            )
            .expect("Stage 2 should wait")
            .next_state();
        let stage_three =
            waiting.resume_wait(WaitReason::UserApproval).expect("approval wait should resume");
        stage_three
            .apply_judgment(
                JudgmentKind::Approved,
                "scope approved",
                NextDecision::Enter(CanonicalStage::ImplementationPlanning),
            )
            .expect("Stage 3 should enter Stage 4")
            .next_state()
    }

    fn assert_alternate_uuid_canonicalizes(
        pending: &PendingDelegatedDispatch,
        candidate: &RuntimeIdentityCandidate,
    ) {
        let mut alternate_uuid = candidate.clone();
        alternate_uuid.runtime_agent_id =
            ProvenanceRef::known("runtime_agent_id", "019F7062FCCE7270AA8B97B61C8ABA14")
                .expect("known alternate UUID representation");
        assert_eq!(
            pending
                .bind_runtime("binding-alternate", &alternate_uuid)
                .expect("alternate UUID text should canonicalize")
                .runtime_agent_id(),
            "019f7062-fcce-7270-aa8b-97b61c8aba14"
        );
    }

    fn accepted(state: CycleState) -> CycleState {
        let current_stage = state.attempt().expect("test state should retain an attempt").stage();
        let (kind, next) = match current_stage {
            CanonicalStage::ImplementationPlanning => (
                JudgmentKind::AcceptedForCodegen,
                NextDecision::Enter(CanonicalStage::Implementation),
            ),
            CanonicalStage::Implementation => {
                (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review))
            }
            CanonicalStage::Review => {
                (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction))
            }
            CanonicalStage::Correction => {
                (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification))
            }
            CanonicalStage::Verification => {
                (JudgmentKind::AcceptedForReport, NextDecision::Enter(CanonicalStage::ReportClose))
            }
            _ => panic!("unexpected test stage"),
        };
        state
            .apply_judgment(kind, "accepted", next)
            .expect("delegated acceptance should advance")
            .next_state()
    }

    fn input(role: CanonicalRole, next: NextDecision) -> CompleteDelegatedInjectionInput {
        CompleteDelegatedInjectionInput {
            cycle_id: "cycle-1".to_owned(),
            dispatch_id: "dispatch-4-1".to_owned(),
            target_role: role,
            logical_agent_id: "planning-1".to_owned(),
            expected_logical_parent_id: "orchestra-1".to_owned(),
            expected_runtime_session_id: "runtime-session-1".to_owned(),
            expected_runtime_turn_id: "runtime-turn-1".to_owned(),
            purpose: "prepare a concrete implementation plan".to_owned(),
            relevant_context: "approved target and current source".to_owned(),
            work_information: "file and interface boundaries".to_owned(),
            expected_output: "concrete plan".to_owned(),
            approved_scope: "Fresh Slice 3".to_owned(),
            approval_evidence_record_id: "approval-1".to_owned(),
            orchestra_plan: "implement delegated lifecycle".to_owned(),
            orchestra_plan_revision: "plan-r1".to_owned(),
            orchestra_plan_record_id: "plan-1".to_owned(),
            stage_work_input: "produce the Stage 4 plan".to_owned(),
            architecture_constraints: "apps to infrastructure to application to domain".to_owned(),
            existing_structure_constraints: "reuse exact evidence store".to_owned(),
            cautions: "do not activate hooks".to_owned(),
            key_information: "result remains unjudged".to_owned(),
            previous_judgment_record_id: "approved-1".to_owned(),
            previous_next_decision: next,
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "complete typed plan".to_owned(),
            stop_criteria: "stop on missing evidence".to_owned(),
        }
    }

    fn injection() -> CompleteDelegatedInjection {
        CompleteDelegatedInjection::new(
            stage_four(),
            input(
                CanonicalRole::Planning,
                NextDecision::Enter(CanonicalStage::ImplementationPlanning),
            ),
        )
        .expect("test injection should be complete")
    }

    #[test]
    fn delegated_task_packet_v1_requires_all_four_contracts() {
        fn materialized(content: &str) -> DelegatedTaskContentCandidateV1 {
            DelegatedTaskContentCandidateV1::Materialized(content.to_owned())
        }

        let role = DelegatedRoleContractV1 {
            active_stage: CanonicalStage::ImplementationPlanning,
            target_role: CanonicalRole::Planning,
            role_starter_path: materialized("ody_doc/sub_agent/planning/starter.md"),
            role_starter_content_digest: Sha256Digest::of_payload(b"role-starter-content-bytes"),
            role_starter_read_instruction: materialized("role-starter-read-instruction-content"),
            model: materialized("gpt-5.6-sol"),
            reasoning_effort: materialized("max"),
            fork_turns: materialized("none"),
            logical_agent_id: materialized("planning-1"),
            current_stage_boundary: materialized("perform only Stage 4 planning"),
        };
        let purpose_work = DelegatedPurposeWorkContractV1 {
            purpose: materialized("prepare the concrete Stage 4 implementation plan"),
            stage_work_input: materialized(
                "inspect the named module and return the exact edit plan",
            ),
            expected_output: materialized("return one concrete plan"),
            success_criteria: materialized("the plan covers every approved file"),
        };
        let required_context = DelegatedRequiredContextContractV1 {
            relevant_context: materialized("approved target and current source"),
            work_information: materialized("the target function receives an owned UTF-8 request"),
            orchestra_plan: materialized("implement only the approved packet contract"),
            orchestra_plan_revision: materialized("plan-r1"),
            approved_scope: materialized("domain packet contract only"),
            key_information: materialized("the existing injection codec remains unchanged"),
            approval_evidence_record_id: materialized("approval-1"),
            orchestra_plan_record_id: materialized("plan-1"),
            previous_judgment_record_id: materialized("judgment-1"),
            previous_next_decision: NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        };
        let prohibition = DelegatedProhibitionContractV1 {
            architecture_constraints: materialized("dependencies point inward"),
            existing_structure_constraints: materialized("preserve the XDI1 codec"),
            cautions: materialized("do not activate hooks"),
            stop_criteria: materialized("stop before changing the app caller"),
        };
        let valid = DelegatedTaskPacketV1::new(
            Some(role.clone()),
            Some(purpose_work.clone()),
            Some(required_context.clone()),
            Some(prohibition.clone()),
        )
        .expect("all four actual-content contracts should validate");
        assert_eq!(valid.role(), &role);
        assert_eq!(valid.purpose_work(), &purpose_work);
        assert_eq!(valid.required_context(), &required_context);
        assert_eq!(valid.prohibition(), &prohibition);

        for (field_path, packet) in [
            (
                DelegatedTaskContractKind::Role.field_path(),
                DelegatedTaskPacketV1::new(
                    None,
                    Some(purpose_work.clone()),
                    Some(required_context.clone()),
                    Some(prohibition.clone()),
                ),
            ),
            (
                DelegatedTaskContractKind::PurposeWork.field_path(),
                DelegatedTaskPacketV1::new(
                    Some(role.clone()),
                    None,
                    Some(required_context.clone()),
                    Some(prohibition.clone()),
                ),
            ),
            (
                DelegatedTaskContractKind::RequiredContext.field_path(),
                DelegatedTaskPacketV1::new(
                    Some(role.clone()),
                    Some(purpose_work.clone()),
                    None,
                    Some(prohibition.clone()),
                ),
            ),
            (
                DelegatedTaskContractKind::Prohibition.field_path(),
                DelegatedTaskPacketV1::new(
                    Some(role.clone()),
                    Some(purpose_work.clone()),
                    Some(required_context.clone()),
                    None,
                ),
            ),
        ] {
            assert_eq!(
                packet,
                Err(DelegatedTaskPacketValidationError::MissingContract { field_path })
            );
        }

        let mut blank_role = role.clone();
        blank_role.role_starter_path = materialized(" ");
        assert_eq!(
            DelegatedTaskPacketV1::new(
                Some(blank_role),
                Some(purpose_work.clone()),
                Some(required_context.clone()),
                Some(prohibition.clone()),
            ),
            Err(DelegatedTaskPacketValidationError::BlankField {
                field_path: "role.role_starter_path",
            })
        );
        let mut nul_purpose_work = purpose_work.clone();
        nul_purpose_work.stage_work_input = materialized("work\0body");
        assert_eq!(
            DelegatedTaskPacketV1::new(
                Some(role.clone()),
                Some(nul_purpose_work),
                Some(required_context.clone()),
                Some(prohibition.clone()),
            ),
            Err(DelegatedTaskPacketValidationError::NulByte {
                field_path: "purpose_work.stage_work_input",
            })
        );
        for reference_only in [
            "stage2-plan-v1을 참고하라\n",
            "see stage2-plan-v1",
            "refer to stage2-plan-v1",
            "ref:stage2-plan-v1",
        ] {
            let mut referenced_purpose_work = purpose_work.clone();
            referenced_purpose_work.stage_work_input =
                DelegatedTaskContentCandidateV1::SourceReferenceOnly(reference_only.to_owned());
            assert_eq!(
                DelegatedTaskPacketV1::new(
                    Some(role.clone()),
                    Some(referenced_purpose_work),
                    Some(required_context.clone()),
                    Some(prohibition.clone()),
                ),
                Err(DelegatedTaskPacketValidationError::SourceReferenceOnly {
                    field_path: "purpose_work.stage_work_input",
                })
            );
        }
        let mut actual_sentence = purpose_work.clone();
        actual_sentence.purpose = materialized("See that the parser emits one typed result");
        assert!(
            DelegatedTaskPacketV1::new(
                Some(role.clone()),
                Some(actual_sentence),
                Some(required_context.clone()),
                Some(prohibition.clone()),
            )
            .is_ok()
        );
    }

    #[test]
    fn approval_authority_codec_is_exact_canonical_and_tamper_evident() {
        let scope = "only crates/ody-domain\n한글 scope";
        let authority =
            DelegatedApprovalAuthority::new(scope).expect("exact approved scope should validate");
        assert_eq!(authority.approved_scope(), scope);
        let encoded = authority.encode();
        assert_eq!(&encoded[..APPROVAL_AUTHORITY_MAGIC.len()], APPROVAL_AUTHORITY_MAGIC);
        let framed_length = u64::from_be_bytes(
            encoded[APPROVAL_AUTHORITY_MAGIC.len()..APPROVAL_AUTHORITY_MAGIC.len() + 8]
                .try_into()
                .expect("length frame should be eight bytes"),
        );
        assert_eq!(framed_length, u64::try_from(scope.len()).expect("scope length fits u64"));
        assert_eq!(DelegatedApprovalAuthority::decode(&encoded), Ok(authority));

        let mut tampered = encoded.clone();
        tampered[APPROVAL_AUTHORITY_MAGIC.len() + 8] ^= 1;
        assert_eq!(
            DelegatedApprovalAuthority::decode(&tampered),
            Err(DelegationError::InvalidApprovalAuthorityEncoding)
        );
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            DelegatedApprovalAuthority::decode(&trailing),
            Err(DelegationError::InvalidApprovalAuthorityEncoding)
        );
        let mut truncated = encoded;
        truncated.pop();
        assert_eq!(
            DelegatedApprovalAuthority::decode(&truncated),
            Err(DelegationError::InvalidApprovalAuthorityEncoding)
        );

        assert_eq!(
            DelegatedApprovalAuthority::new(" \t"),
            Err(DelegationError::BlankField("approved_scope"))
        );
        assert_eq!(
            DelegatedApprovalAuthority::new("bad\0scope"),
            Err(DelegationError::NulByte("approved_scope"))
        );
        let mut blank = Vec::from(APPROVAL_AUTHORITY_MAGIC);
        put_string(&mut blank, " ");
        append_payload_checksum(&mut blank);
        assert_eq!(
            DelegatedApprovalAuthority::decode(&blank),
            Err(DelegationError::BlankField("approved_scope"))
        );
    }

    #[test]
    fn prompt_field_reader_preserves_producer_versions_and_exact_utf8_values() {
        let state = stage_four();
        let mut work = input(
            CanonicalRole::Planning,
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        );
        work.stage_work_input = "검토: 첫 줄\n{\"value\":\"다음: 줄\"}\n".into();
        for version in [
            DelegatedPromptVersion::FullEvidenceV1,
            DelegatedPromptVersion::RoleScopedV2,
            DelegatedPromptVersion::RoleScopedV3,
            DelegatedPromptVersion::RoleScopedV4,
        ] {
            let injection = CompleteDelegatedInjection::new_with_return_correlation_version(
                state,
                work.clone(),
                version,
            )
            .unwrap();
            let fields = read_delegated_prompt_fields(injection.exact_prompt()).unwrap();
            assert_eq!(
                fields.iter().find(|(name, _)| *name == "stage_work_input").unwrap().1,
                work.stage_work_input
            );
            assert_eq!(
                fields.iter().find(|(name, _)| *name == "expected_output").unwrap().1,
                injection.expected_output()
            );
            let mut rebuilt = std::str::from_utf8(injection.exact_prompt())
                .unwrap()
                .split_once('\n')
                .unwrap()
                .0
                .to_owned();
            rebuilt.push('\n');
            for (name, value) in fields {
                prompt_field(&mut rebuilt, name, value);
            }
            assert_eq!(rebuilt.as_bytes(), injection.exact_prompt());
        }
        for body in [
            "value:1\n한\n",
            "value:2\n한\n",
            "value:3\n한",
            "value:3\n한\ntrailing",
            "value:3\n한\nvalue:1\nx\n",
            "value:18446744073709551616\nx\n",
            "",
        ] {
            let malformed = format!("{DELEGATED_PROMPT_V3_PREFIX}{body}");
            assert!(read_delegated_prompt_fields(malformed.as_bytes()).is_err());
        }
    }

    #[test]
    fn plan_authority_codec_binds_exact_plan_and_revision_and_rejects_corruption() {
        let authority = DelegatedPlanAuthority::new("implement exact lifecycle", "revision-17")
            .expect("exact plan authority should validate");
        assert_eq!(authority.orchestra_plan(), "implement exact lifecycle");
        assert_eq!(authority.orchestra_plan_revision(), "revision-17");
        let encoded = authority.encode();
        assert_eq!(&encoded[..PLAN_AUTHORITY_MAGIC.len()], PLAN_AUTHORITY_MAGIC);
        assert_eq!(DelegatedPlanAuthority::decode(&encoded), Ok(authority));

        let mut payload_tamper = encoded.clone();
        payload_tamper[PLAN_AUTHORITY_MAGIC.len() + 8] ^= 1;
        assert_eq!(
            DelegatedPlanAuthority::decode(&payload_tamper),
            Err(DelegationError::InvalidPlanAuthorityEncoding)
        );
        let mut checksum_tamper = encoded.clone();
        *checksum_tamper.last_mut().expect("plan authority has a checksum") ^= 1;
        assert_eq!(
            DelegatedPlanAuthority::decode(&checksum_tamper),
            Err(DelegationError::InvalidPlanAuthorityEncoding)
        );
        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(
            DelegatedPlanAuthority::decode(&trailing),
            Err(DelegationError::InvalidPlanAuthorityEncoding)
        );

        assert_eq!(
            DelegatedPlanAuthority::new(" ", "revision-17"),
            Err(DelegationError::BlankField("orchestra_plan"))
        );
        assert_eq!(
            DelegatedPlanAuthority::new("plan", "bad\0revision"),
            Err(DelegationError::NulByte("orchestra_plan_revision"))
        );
    }

    #[test]
    fn delegated_stage_role_mapping_is_exact_and_stage_nine_close_operations_are_not_dispatchable()
    {
        let mut state = stage_four();
        let expected = [
            (CanonicalStage::ImplementationPlanning, CanonicalRole::Planning, "planning"),
            (CanonicalStage::Implementation, CanonicalRole::Codegen, "code"),
            (CanonicalStage::Review, CanonicalRole::Review, "review"),
            (CanonicalStage::Correction, CanonicalRole::Codegen, "correction"),
            (CanonicalStage::Verification, CanonicalRole::Test, "test"),
            (CanonicalStage::ReportClose, CanonicalRole::CycleReport, "report"),
        ];
        for (stage, role, starter_role) in expected {
            let attempt = DelegatedAttempt::from_active(state).expect("stage should be delegated");
            assert_eq!(attempt.stage(), stage);
            assert_eq!(attempt.expected_role(), role);
            let mut base = input(role, NextDecision::Enter(stage));
            if stage == CanonicalStage::ReportClose {
                base.report_contract = ReportInjectionContract::required(
                    "stage8-cutoff", "no-code-change", "missing-evidence", "data-only", "not-applicable",
                );
            }
            let current = CompleteDelegatedInjection::new_with_return_correlation(state, base.clone())
                .expect("every new delegated stage must support its current role path");
            let historical = CompleteDelegatedInjection::new_with_return_correlation_version(
                state, base.clone(), DelegatedPromptVersion::RoleScopedV2,
            )
            .expect("every historical delegated stage must retain its original role path");
            let historical_v3 = CompleteDelegatedInjection::new_with_return_correlation_version(
                state, base.clone(), DelegatedPromptVersion::RoleScopedV3,
            )
            .expect("stored V3 instructions must retain their original document paths");
            for (injection, prefix, starter_root) in [
                (current, DELEGATED_PROMPT_V4_PREFIX, "ody_doc/sub_agent"),
                (historical_v3, DELEGATED_PROMPT_V3_PREFIX, "xavi_doc/sub_agent"),
                (historical, DELEGATED_PROMPT_V2_PREFIX, "docs/agent/roles"),
            ] {
                let prompt = std::str::from_utf8(injection.exact_prompt()).unwrap();
                assert!(prompt.starts_with(prefix));
                assert!(prompt.contains(&format!("{starter_root}/{starter_role}/starter.md")));
                let bytes = injection.encode();
                let decoded = CompleteDelegatedInjection::decode(&bytes).unwrap();
                assert_eq!(decoded.encode(), bytes);
                assert_eq!(
                    CompleteDelegatedInjection::replay_with_return_correlation(state, base.clone(), &decoded),
                    Ok(injection)
                );
            }
            if stage != CanonicalStage::ReportClose {
                state = accepted(state);
            }
        }
        let close_operations = state
            .apply_judgment(
                JudgmentKind::AcceptedForCloseOperations,
                "reporter return accepted",
                NextDecision::ContinueReportClose,
            )
            .expect("Stage 9 reporter should enter close operations")
            .next_state();
        assert_eq!(
            DelegatedAttempt::from_active(close_operations),
            Err(DelegationError::DelegatedStageNotActive)
        );
        assert_eq!(
            DelegatedAttempt::from_active(CycleState::start()),
            Err(DelegationError::UnsupportedDelegatedStage)
        );
    }

    #[test]
    fn stage_five_prompt_forbids_later_stage_execution_even_when_the_overall_plan_mentions_it() {
        let state = accepted(stage_four());
        let mut stage_input =
            input(CanonicalRole::Codegen, NextDecision::Enter(CanonicalStage::Implementation));
        stage_input.orchestra_plan =
            "implement now, then review, verify, build the report, and close".to_owned();
        let injection = CompleteDelegatedInjection::new(state, stage_input)
            .expect("Stage 5 injection should validate");
        let prompt = std::str::from_utf8(injection.exact_prompt())
            .expect("deterministic delegated prompt should be UTF-8");

        assert!(prompt.contains("Stage 5 구현만 수행하세요"));
        assert!(prompt.contains("Stage 9 보고서 생성"));
        assert!(
            prompt.contains("오케스트라 계획의 이후 단계 참조는 배경 정보일 뿐입니다")
        );
    }

    #[test]
    fn stage_eight_prompt_preserves_only_the_verification_boundary() {
        let state = accepted(accepted(accepted(accepted(stage_four()))));
        let injection = CompleteDelegatedInjection::new(
            state,
            input(CanonicalRole::Test, NextDecision::Enter(CanonicalStage::Verification)),
        )
        .expect("Stage 8 injection should validate");
        let prompt = std::str::from_utf8(injection.exact_prompt())
            .expect("deterministic delegated prompt should be UTF-8");
        assert!(prompt.contains("Stage 8 검증만 수행하세요"));
        assert!(prompt.contains("제품 파일 수정·Stage 9 보고서 생성·Stage 10 마감을 수행하지 마세요"));
        assert!(prompt.contains("정확한 검증 결과를 반환한 뒤 중단하세요"));
    }

    #[test]
    fn stage_eight_check_matrix_decodes_typed_outcomes_and_rejects_malformed() {
        let verification = accepted(accepted(accepted(accepted(stage_four()))));
        let mut stage_eight_input =
            input(CanonicalRole::Test, NextDecision::Enter(CanonicalStage::Verification));
        stage_eight_input.expected_output = STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT.to_owned();
        let injection = CompleteDelegatedInjection::new_with_return_correlation(
            verification,
            stage_eight_input,
        )
        .expect("Stage 8 injection should declare its correlated matrix contract");
        assert!(injection.declares_stage8_check_matrix_contract());

        let correlation_line = injection.delegated_return_correlation_line();
        let fail_payload = format!(
            "{correlation_line}\n{STAGE8_CHECK_MATRIX_MAGIC}\n\
             CHECK\tcompile\tPASS\nCHECK\tdeferred\tUNRUN\nCHECK\tfocused\tFAIL\n\
             {STAGE8_CHECK_MATRIX_END}"
        );
        let fail_matrix = injection
            .decode_stage8_check_matrix_return(fail_payload.as_bytes())
            .expect("an exact correlated matrix should decode");
        assert_eq!(fail_matrix.rows().len(), 3);
        assert_eq!(fail_matrix.outcome(), Stage8CheckMatrixOutcome::Fail);

        let pass_payload = format!(
            "{correlation_line}\n{STAGE8_CHECK_MATRIX_MAGIC}\n\
             CHECK\tcompile\tPASS\nCHECK\tfocused\tPASS\n{STAGE8_CHECK_MATRIX_END}"
        );
        assert_eq!(
            decode_stage8_check_matrix(&injection, pass_payload.as_bytes())
                .expect("an all-PASS matrix should decode")
                .outcome(),
            Stage8CheckMatrixOutcome::Pass
        );

        let unrun_payload = format!(
            "{correlation_line}\n{STAGE8_CHECK_MATRIX_MAGIC}\n\
             CHECK\tdeferred\tUNRUN\n{STAGE8_CHECK_MATRIX_END}"
        );
        assert_eq!(
            decode_stage8_check_matrix(&injection, unrun_payload.as_bytes())
                .expect("a typed UNRUN matrix should decode")
                .outcome(),
            Stage8CheckMatrixOutcome::Unrun
        );
        let malformed_payload = format!(
            "{correlation_line}\n{STAGE8_CHECK_MATRIX_MAGIC}\n\
             CHECK\tfocused\tSUCCESS\n{STAGE8_CHECK_MATRIX_END}"
        );
        assert_eq!(
            decode_stage8_check_matrix(&injection, malformed_payload.as_bytes()),
            Err(DelegationError::InvalidStage8CheckMatrix)
        );
    }

    #[test]
    fn case15_stage8_new_report_contract_preserves_historical_injection_replay() {
        for contract in [LEGACY_STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT, STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT] {
            let state = accepted(accepted(accepted(accepted(stage_four()))));
            let mut work = input(CanonicalRole::Test, NextDecision::Enter(CanonicalStage::Verification));
            work.expected_output = contract.to_owned();
            let injection = CompleteDelegatedInjection::new_with_return_correlation(state, work).unwrap();
            let saved = injection.encode();
            let replay = CompleteDelegatedInjection::decode(&saved).unwrap();
            assert_eq!(replay.encode(), saved);
            assert_eq!(replay.exact_prompt(), injection.exact_prompt());
            let details = r#"{"schema":"xavi.stage8-report-evidence.v1","checks":[],"artifacts":[]}"#;
            let payload = format!("{}\n{STAGE8_CHECK_MATRIX_MAGIC}\nCHECK\tblocked\tUNRUN\n{STAGE8_CHECK_MATRIX_END}\n{details}", replay.delegated_return_correlation_line());
            let matrix = replay.decode_stage8_check_matrix_return(payload.as_bytes()).unwrap();
            assert_eq!(matrix.outcome(), Stage8CheckMatrixOutcome::Unrun);
            assert_eq!(matrix.detailed_raw_evidence(), details.as_bytes());
        }
    }

    #[test]
    fn stage9_v1_and_v2_exact_contracts_decode_common_body_and_reject_cross_version() {
        let report = accepted(accepted(accepted(accepted(accepted(stage_four())))));
        let mut report_input = input(
            CanonicalRole::CycleReport,
            NextDecision::Enter(CanonicalStage::ReportClose),
        );
        report_input.report_contract = ReportInjectionContract::required(
            "trusted cutoff",
            "typed code changes",
            "missing evidence manifest",
            "artifact publish readiness",
            "matching server and browser",
        );

        let mut v1_input = report_input.clone();
        v1_input.expected_output = STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT.to_owned();
        let v1 = CompleteDelegatedInjection::new_with_return_correlation(report, v1_input)
            .expect("exact Stage 9 V1 declaration should validate");
        let mut v2_input = report_input.clone();
        v2_input.expected_output = STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V2.to_owned();
        let v2 = CompleteDelegatedInjection::new_with_return_correlation(report, v2_input)
            .expect("exact Stage 9 V2 declaration should validate");
        assert_eq!(v1.stage9_reporter_contract_version(), Some(Stage9ReporterContractVersion::V1));
        assert_eq!(v2.stage9_reporter_contract_version(), Some(Stage9ReporterContractVersion::V2));

        let common_body = "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V1
FORMAT_IDENTIFIER\txavi.developer-presentation.v1
LOCALE\tko-KR
PRESENTATION
LOGICAL_CYCLE_ID\tcycle-1
REPORT_INPUT_KEY\tinput-1
STAGE\t5
ATTEMPT_SEQUENCE\t1
SOURCE_RECORD_ID\treturn-5
TRANSFORMATION_STATUS\tUNAVAILABLE
ONE_LINE_SUMMARY_KO\t-
WORK_PERFORMED_KO\t-
RATIONALE_KO\t-
RESULT_AND_IMPACT_KO\t-
VERIFICATION_KO\t-
REMAINING_AND_NEXT_KO\t-
UNAVAILABLE_REASON\texact transformation unavailable
END_PRESENTATION
XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V1";
        let v1_payload = format!("{}\n{common_body}", v1.delegated_return_correlation_line());
        let v2_payload = format!("{}\n{common_body}", v2.delegated_return_correlation_line());
        assert_eq!(
            v1.decode_stage9_developer_presentations_return(v1_payload.as_bytes())
                .expect("V1 should decode the common body")
                .entries()
                .len(),
            1
        );
        assert_eq!(
            v2.decode_stage9_developer_presentations_return(v2_payload.as_bytes())
                .expect("V2 should decode the common body")
                .entries()
                .len(),
            1
        );

        let mut v3_input = report_input.clone();
        v3_input.expected_output = STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V3.to_owned();
        let v3 = CompleteDelegatedInjection::new_with_return_correlation(report, v3_input).unwrap();
        let compact_body = common_body.replace("PRESENTATIONS_V1", "PRESENTATIONS_V3")
            .replace("PRESENTATIONS_END_V1", "PRESENTATIONS_END_V3")
            .replace("xavi.developer-presentation.v1", "xavi.developer-presentation.v3")
            .replace("LOGICAL_CYCLE_ID\tcycle-1\nREPORT_INPUT_KEY\tinput-1\nSTAGE\t5\nATTEMPT_SEQUENCE\t1\nSOURCE_RECORD_ID\treturn-5", "ENTRY\t1");
        let compact_payload = format!("{}\n{compact_body}", v3.delegated_return_correlation_line());
        assert!(matches!(v3.decode_stage9_presentation_return(compact_payload.as_bytes()).unwrap(),
            Stage9DeveloperPresentationReturn::Compact(_)));
        let mut v4_input = report_input.clone();
        v4_input.expected_output = STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V4.to_owned();
        let v4 = CompleteDelegatedInjection::new_with_return_correlation(report, v4_input).unwrap();
        assert_eq!(v4.stage9_reporter_contract_version(), Some(Stage9ReporterContractVersion::V4));
        let narrative_payload = format!("{}\n{compact_body}", v4.delegated_return_correlation_line());
        assert!(matches!(v4.decode_stage9_presentation_return(narrative_payload.as_bytes()).unwrap(),
            Stage9DeveloperPresentationReturn::Compact(_)));
        assert!(v4.decode_stage9_presentation_return(v2_payload.as_bytes()).is_err());
        for (injection, payload) in [(&v1, &v1_payload), (&v2, &v2_payload), (&v3, &compact_payload), (&v4, &narrative_payload)] {
            let (line, body) = payload.split_once('\n').unwrap();
            let mistyped = format!("{line}d\n{body}");
            assert_eq!(
                injection.decode_stage9_presentation_return(mistyped.as_bytes()).unwrap_err(),
                DelegationError::Stage9ReturnCorrelationMismatch,
            );
            assert!(injection.decode_stage9_presentation_return(payload.as_bytes()).is_ok());
        }
        assert!(v3.decode_stage9_presentation_return(v2_payload.as_bytes()).is_err());
        assert!(v2.decode_stage9_presentation_return(compact_payload.as_bytes()).is_err());
        for (injection, payload) in [(&v3, &compact_payload), (&v4, &narrative_payload)] {
            for bad in [payload.replace("ENTRY\t1", "ENTRY\t2"),
                payload.replace("ENTRY\t1", "ENTRY\t01"),
                format!("{payload}\n"),
                payload.replace("ONE_LINE_SUMMARY_KO\t-", "ONE_LINE_SUMMARY_KO\tfalse PASS")]
            {
                assert!(injection.decode_stage9_presentation_return(bad.as_bytes()).is_err());
            }
        }

        let mut mixed_input = report_input.clone();
        mixed_input.expected_output = format!(
            "{STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT}\n\
             {STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V2}"
        );
        let mixed = CompleteDelegatedInjection::new_with_return_correlation(report, mixed_input)
            .expect("an injection can preserve an unknown historical declaration exactly");
        assert_eq!(mixed.stage9_reporter_contract_version(), None);
        assert_eq!(
            mixed.decode_stage9_developer_presentations_return(v1_payload.as_bytes()),
            Err(DelegationError::Stage9DeveloperPresentationContractNotDeclared)
        );

        let mut near_match_input = report_input;
        near_match_input.expected_output =
            format!("{STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V2} ");
        let near_match =
            CompleteDelegatedInjection::new_with_return_correlation(report, near_match_input)
                .expect("unknown declaration bytes remain stored without inferred semantics");
        assert_eq!(near_match.stage9_reporter_contract_version(), None);
    }

    #[test]
    fn stage_eight_correction_transition_preserves_exact_return_and_stage_five_boundary() {
        let verification = accepted(accepted(accepted(accepted(stage_four()))));
        let verification_attempt =
            verification.attempt().expect("Stage 8 should retain its active attempt");
        let exact_stage8_return =
            "XAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tfocused\tFAIL\nXAVI_STAGE8_CHECK_MATRIX_END_V1";

        let transition = verification
            .apply_judgment(
                JudgmentKind::VerificationCorrectionRequired,
                "strict Stage 8 matrix contains FAIL",
                NextDecision::Enter(CanonicalStage::Correction),
            )
            .expect("FAIL should create a new Stage 7 correction attempt");
        let correction_attempt = transition
            .next_state()
            .attempt()
            .expect("correction should retain a new active attempt");
        assert_eq!(correction_attempt.stage(), CanonicalStage::Correction);
        assert_eq!(correction_attempt.sequence().get(), verification_attempt.sequence().get() + 1);

        let action = PersistedCycleAction::from_transition(&transition);
        let encoded = action.encode();
        assert_eq!(encoded[14], 30);
        let decoded = PersistedCycleAction::decode(&encoded)
            .expect("verification-correction action should decode");
        assert_eq!(decoded, action);
        assert_eq!(
            decoded.replay(verification).expect("decoded action should replay append-only"),
            transition.next_state()
        );

        let mut correction_input =
            input(CanonicalRole::Codegen, NextDecision::Enter(CanonicalStage::Correction));
        correction_input.purpose =
            "apply only the root-approved verification correction".to_owned();
        correction_input.stage_work_input = exact_stage8_return.to_owned();
        correction_input.approved_scope = "only systems/work-cycle/domain/src/lib.rs".to_owned();
        correction_input.existing_structure_constraints =
            "preserve the existing Stage 5 implementation and inherited changes".to_owned();
        correction_input.previous_judgment_record_id =
            "root-approved-stage8-correction-judgment".to_owned();
        let correction = CompleteDelegatedInjection::new_with_return_correlation(
            transition.next_state(),
            correction_input,
        )
        .expect("the root-approved Stage 8 return should create a Stage 7 injection");
        let prompt = std::str::from_utf8(correction.exact_prompt())
            .expect("the deterministic Stage 7 prompt should be UTF-8");
        assert_eq!(prompt.matches(STAGE7_TWO_SOURCE_CORRECTION_BOUNDARY).count(), 1);
        assert!(prompt.contains(exact_stage8_return));
        assert!(prompt.contains("only systems/work-cycle/domain/src/lib.rs"));
        assert!(prompt.contains("기존 Stage 5 구현·인계받은 변경·허용 파일 경계를 보존하세요"));
        assert!(prompt.contains("롤백·전체 승인 범위 재구현·승인되지 않은 정리·이후 단계 수행을 하지 마세요"));
    }

    #[test]
    fn delegated_return_correlation_is_explicit_exact_and_independent_of_expected_output() {
        let state = stage_four();
        let base = input(
            CanonicalRole::Planning,
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        );
        let legacy = CompleteDelegatedInjection::new(state, base.clone())
            .expect("legacy injection should remain readable");
        assert!(!legacy.declares_delegated_return_correlation());
        assert!(!legacy.exact_return_matches_delegated_correlation(b"concrete plan"));

        let correlated =
            CompleteDelegatedInjection::new_with_return_correlation(state, base.clone())
                .expect("new production injection should declare return correlation");
        let line = correlated.delegated_return_correlation_line();
        assert!(correlated.declares_delegated_return_correlation());
        assert!(correlated.exact_return_matches_delegated_correlation(line.as_bytes()));
        assert!(correlated.exact_return_matches_delegated_correlation(
            format!("{line}\nconcrete plan").as_bytes()
        ));
        assert!(
            !correlated
                .exact_return_matches_delegated_correlation(format!(" concrete {line}").as_bytes())
        );
        assert!(!correlated.exact_return_matches_delegated_correlation(
            format!("concrete plan\n{line}").as_bytes()
        ));
        assert!(!correlated.exact_return_matches_delegated_correlation(
            format!("{line}\r\nconcrete plan").as_bytes()
        ));

        let mut changed_output = base;
        changed_output.expected_output = "a different result body".to_owned();
        let changed =
            CompleteDelegatedInjection::new_with_return_correlation(state, changed_output)
                .expect("expected-output text is not part of the correlation digest");
        assert_eq!(changed.delegated_return_correlation_line(), line);
        assert_eq!(CompleteDelegatedInjection::decode(&correlated.encode()), Ok(correlated));
    }

    #[test]
    fn role_scoped_prompt_omits_duplicate_and_root_only_context() {
        let state = stage_four();
        let base = input(
            CanonicalRole::Planning,
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        );
        let injection =
            CompleteDelegatedInjection::new_with_return_correlation(state, base.clone())
                .expect("role-scoped production injection should validate");
        let prompt = std::str::from_utf8(injection.exact_prompt())
            .expect("role-scoped delegated prompt should be UTF-8");

        assert!(prompt.starts_with(DELEGATED_PROMPT_V4_PREFIX));
        assert!(prompt.contains("ody_doc/sub_agent/planning/starter.md"));
        assert!(!prompt.contains("docs/agent/roles/"));
        assert_eq!(prompt.matches("produce the Stage 4 plan").count(), 1);
        for omitted in [
            "work_information",
            "orchestra_plan",
            "runtime-session-1",
            "implement delegated lifecycle",
            "reuse exact evidence store",
        ] {
            assert!(!prompt.contains(omitted), "prompt retained root-only field {omitted}");
        }
        assert_eq!(CompleteDelegatedInjection::decode(&injection.encode()), Ok(injection.clone()));
        assert_eq!(
            CompleteDelegatedInjection::replay_with_return_correlation(
                state,
                base.clone(),
                &injection,
            ),
            Ok(injection)
        );

        let legacy_v2 = CompleteDelegatedInjection::new_with_return_correlation_version(
            state,
            base.clone(),
            DelegatedPromptVersion::RoleScopedV2,
        )
        .expect("stored V2 injections must retain their original role paths");
        let legacy_prompt = std::str::from_utf8(legacy_v2.exact_prompt()).unwrap();
        assert!(legacy_prompt.starts_with(DELEGATED_PROMPT_V2_PREFIX));
        assert!(legacy_prompt.contains("docs/agent/roles/planning/starter.md"));
        assert!(!legacy_prompt.contains("ody_doc/sub_agent/"));
        let legacy_bytes = legacy_v2.encode();
        let restored = CompleteDelegatedInjection::decode(&legacy_bytes).unwrap();
        assert_eq!(restored.encode(), legacy_bytes);
        assert_eq!(
            CompleteDelegatedInjection::replay_with_return_correlation(state, base.clone(), &restored),
            Ok(legacy_v2.clone())
        );
        let mut relabeled = restored;
        relabeled.exact_prompt = legacy_prompt
            .replacen(DELEGATED_PROMPT_V2_PREFIX, DELEGATED_PROMPT_V3_PREFIX, 1)
            .into_bytes();
        assert_eq!(
            CompleteDelegatedInjection::decode(&relabeled.encode()),
            Err(DelegationError::InvalidInjectionEncoding)
        );

        let legacy = CompleteDelegatedInjection::new_with_return_correlation_version(
            state,
            base.clone(),
            DelegatedPromptVersion::FullEvidenceV1,
        )
        .expect("legacy correlated injection should remain reconstructable");
        assert!(legacy.exact_prompt().starts_with(DELEGATED_PROMPT_V1_PREFIX.as_bytes()));
        assert_eq!(
            CompleteDelegatedInjection::replay_with_return_correlation(state, base, &legacy),
            Ok(legacy)
        );
    }

    #[test]
    fn legacy_stage_seven_v1_v2_prompts_decode_and_replay_only_at_exact_boundary() {
        let correction = accepted(accepted(accepted(stage_four())));
        let base = input(CanonicalRole::Codegen, NextDecision::Enter(CanonicalStage::Correction));

        let current = CompleteDelegatedInjection::new_with_return_correlation(
            correction,
            base.clone(),
        )
        .expect("new Stage 7 injection should use the two-source boundary");
        let current_prompt = std::str::from_utf8(current.exact_prompt())
            .expect("the current Stage 7 prompt should be UTF-8");
        assert!(current_prompt.contains(STAGE7_TWO_SOURCE_CORRECTION_BOUNDARY));
        assert!(!current_prompt.contains(LEGACY_STAGE7_ROLE_SCOPED_BOUNDARY));

        let mut legacy_v2 = current;
        legacy_v2.exact_prompt = build_legacy_stage7_exact_prompt(
            DelegatedPromptVersion::RoleScopedV2,
            legacy_v2.attempt,
            legacy_v2.state_fingerprint,
            &legacy_v2.input,
        )
        .expect("Stage 7 has one exact historical V2 builder");
        let decoded_v2 = CompleteDelegatedInjection::decode(&legacy_v2.encode())
            .expect("the exact historical Stage 7 V2 bytes should decode");
        assert_eq!(decoded_v2, legacy_v2);
        assert_eq!(
            CompleteDelegatedInjection::replay_with_return_correlation(
                correction,
                base.clone(),
                &decoded_v2,
            ),
            Ok(decoded_v2.clone())
        );

        let mut legacy_v1 = CompleteDelegatedInjection::new_with_return_correlation_version(
            correction,
            base.clone(),
            DelegatedPromptVersion::FullEvidenceV1,
        )
        .expect("correlated Stage 7 V1 fixture should validate");
        legacy_v1.exact_prompt = build_legacy_stage7_exact_prompt(
            DelegatedPromptVersion::FullEvidenceV1,
            legacy_v1.attempt,
            legacy_v1.state_fingerprint,
            &legacy_v1.input,
        )
        .expect("Stage 7 has one exact historical V1 builder");
        let decoded_v1 = CompleteDelegatedInjection::decode(&legacy_v1.encode())
            .expect("the exact historical Stage 7 V1 bytes should decode");
        assert_eq!(
            CompleteDelegatedInjection::replay_with_return_correlation(
                correction,
                base.clone(),
                &decoded_v1,
            ),
            Ok(decoded_v1)
        );

        let mut changed_input = base.clone();
        changed_input.purpose = "an unapproved changed correction purpose".to_owned();
        assert_eq!(
            CompleteDelegatedInjection::replay_with_return_correlation(
                correction,
                changed_input,
                &decoded_v2,
            ),
            Err(DelegationError::InvalidInjectionEncoding)
        );
        let retried_correction = correction
            .apply_judgment(
                JudgmentKind::RetryCorrection,
                "retry the exact correction",
                NextDecision::RetryCurrent,
            )
            .expect("Stage 7 retry should allocate another attempt")
            .next_state();
        assert_eq!(
            CompleteDelegatedInjection::replay_with_return_correlation(
                retried_correction,
                base.clone(),
                &decoded_v2,
            ),
            Err(DelegationError::InvalidInjectionEncoding)
        );

        let mut arbitrary_stage7 = decoded_v2.encode();
        *arbitrary_stage7
            .last_mut()
            .expect("encoded Stage 7 prompt should be nonempty") ^= 1;
        assert_eq!(
            CompleteDelegatedInjection::decode(&arbitrary_stage7),
            Err(DelegationError::InvalidInjectionEncoding)
        );

        let review = accepted(accepted(stage_four()));
        let review_input = input(CanonicalRole::Review, NextDecision::Enter(CanonicalStage::Review));
        let mut wrong_stage = CompleteDelegatedInjection::new_with_return_correlation(
            review,
            review_input,
        )
        .expect("Stage 6 fixture should validate");
        wrong_stage.exact_prompt = build_role_scoped_prompt(
            DelegatedPromptVersion::RoleScopedV2,
            wrong_stage.attempt,
            &wrong_stage.input,
            LEGACY_STAGE7_ROLE_SCOPED_BOUNDARY,
        );
        assert_eq!(
            CompleteDelegatedInjection::decode(&wrong_stage.encode()),
            Err(DelegationError::InvalidInjectionEncoding)
        );
    }

    #[test]
    fn complete_injection_validates_required_fields_role_and_previous_gate_then_round_trips() {
        let duplicate = injection();
        let injection = injection();
        let encoded = injection.encode();
        assert_eq!(CompleteDelegatedInjection::decode(&encoded), Ok(injection.clone()));
        assert_eq!(duplicate.exact_prompt(), injection.exact_prompt());
        let prompt = std::str::from_utf8(injection.exact_prompt())
            .expect("deterministic delegated prompt should be UTF-8");
        assert!(prompt.starts_with("XAVI_DELEGATED_PROMPT_V1\n"));
        for expected in [
            "attempt.stage",
            "execution_boundary.current_stage_only",
            "Stage 4 계획만 수행하세요",
            "state_fingerprint.sha256",
            "runtime-session-1",
            "prepare a concrete implementation plan",
            "report_contract.kind",
            "complete typed plan",
        ] {
            assert!(prompt.contains(expected), "prompt omitted {expected}");
        }

        let mut changed_input = input(
            CanonicalRole::Planning,
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        );
        changed_input.purpose = "prepare a different implementation plan".to_owned();
        let changed = CompleteDelegatedInjection::new(stage_four(), changed_input)
            .expect("changed typed input should remain valid");
        assert_ne!(changed.exact_prompt(), injection.exact_prompt());

        let mut tampered_prompt = encoded.clone();
        let final_byte = tampered_prompt.last_mut().expect("encoded prompt should be nonempty");
        *final_byte ^= 1;
        assert_eq!(
            CompleteDelegatedInjection::decode(&tampered_prompt),
            Err(DelegationError::InvalidInjectionEncoding)
        );

        let mut blank = input(
            CanonicalRole::Planning,
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        );
        blank.approved_scope = "  ".to_owned();
        assert_eq!(
            CompleteDelegatedInjection::new(stage_four(), blank),
            Err(DelegationError::BlankField("approved_scope"))
        );

        let wrong_role = input(
            CanonicalRole::Codegen,
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        );
        assert_eq!(
            CompleteDelegatedInjection::new(stage_four(), wrong_role),
            Err(DelegationError::TargetRoleMismatch)
        );

        let wrong_gate =
            input(CanonicalRole::Planning, NextDecision::Enter(CanonicalStage::Implementation));
        assert_eq!(
            CompleteDelegatedInjection::new(stage_four(), wrong_gate),
            Err(DelegationError::InvalidPreviousNextDecision)
        );

        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(
            CompleteDelegatedInjection::decode(&trailing),
            Err(DelegationError::InvalidInjectionEncoding)
        );
    }

    #[test]
    fn stage_nine_report_contract_is_part_of_the_deterministic_prompt() {
        let mut stage_nine = stage_four();
        for _ in 0..5 {
            stage_nine = accepted(stage_nine);
        }
        let mut first_input =
            input(CanonicalRole::CycleReport, NextDecision::Enter(CanonicalStage::ReportClose));
        first_input.report_contract = ReportInjectionContract::required(
            "trusted cutoff A",
            "code change evidence",
            "missing evidence manifest",
            "artifact publish readback readiness",
            "server port browser contract",
        );
        let mut second_input = first_input.clone();
        second_input.report_contract = ReportInjectionContract::required(
            "trusted cutoff B",
            "code change evidence",
            "missing evidence manifest",
            "artifact publish readback readiness",
            "server port browser contract",
        );
        let first = CompleteDelegatedInjection::new(stage_nine, first_input)
            .expect("complete Stage 9 contract should validate");
        let second = CompleteDelegatedInjection::new(stage_nine, second_input)
            .expect("changed Stage 9 contract should validate");
        assert_ne!(first.exact_prompt(), second.exact_prompt());
        assert_eq!(CompleteDelegatedInjection::decode(&first.encode()), Ok(first));
    }

    #[test]
    fn binding_requires_exact_pre_post_correlation_and_actual_start_identity() {
        let injection = injection();
        let encoded = injection.encode();
        let reservation = DispatchReservation::new(injection.clone(), "injection-1")
            .expect("reservation should validate");
        assert_eq!(reservation.injection_hash(), Sha256Digest::of_payload(&encoded));
        let correlation = DelegatedDispatchCorrelation::new(
            injection.dispatch_id(),
            injection.expected_runtime_session_id(),
            injection.expected_runtime_turn_id(),
            "collaborationspawn_agent",
            "tool-1",
            injection.logical_agent_id(),
            Sha256Digest::of_payload(b"opaque-input"),
        )
        .expect("correlation should validate");
        let pre = DelegatedDispatchBoundary::pre_tool_use(
            correlation.clone(),
            Sha256Digest::of_payload(b"pre raw"),
        );
        assert_eq!(DelegatedDispatchBoundary::decode(&pre.encode()), Ok(pre.clone()));
        let observed =
            reservation.observe_pre_tool_use("pre-1", pre).expect("matching Pre should validate");
        let post = DelegatedDispatchBoundary::post_tool_use(
            correlation,
            Sha256Digest::of_payload(b"post raw"),
            "logical-task-handle-1",
            Sha256Digest::of_payload(b"post response"),
        )
        .expect("Post should validate");
        assert_eq!(DelegatedDispatchBoundary::decode(&post.encode()), Ok(post.clone()));
        let pending = observed
            .correlate_post_tool_use("post-1", post)
            .expect("matching Post should correlate");
        let candidate = RuntimeIdentityCandidate {
            runtime_session_id: ProvenanceRef::known("runtime_session_id", "runtime-session-1")
                .expect("known session"),
            child_runtime_turn_id: ProvenanceRef::known(
                "child_runtime_turn_id",
                "runtime-child-turn-1",
            )
            .expect("known turn"),
            runtime_agent_id: ProvenanceRef::known(
                "runtime_agent_id",
                "019f7062-fcce-7270-aa8b-97b61c8aba14",
            )
            .expect("known agent"),
            runtime_agent_type: ProvenanceRef::known("runtime_agent_type", "default")
                .expect("known 에이전트 유형"),
        };
        let bound =
            pending.bind_runtime("binding-1", &candidate).expect("matching identity should bind");
        assert_eq!(bound.runtime_session_id(), "runtime-session-1");
        assert_eq!(bound.parent_runtime_turn_id(), "runtime-turn-1");
        assert_eq!(bound.child_runtime_turn_id(), "runtime-child-turn-1");
        assert_eq!(bound.runtime_agent_type(), Some("default"));
        assert!(bound.matches_runtime_agent_id("019F7062FCCE7270AA8B97B61C8ABA14"));
        assert_eq!(&bound.encode()[..4], b"XDB2");
        let old_bytes = bound.encode();
        assert_eq!(RuntimeBoundDispatch::decode(&pending, &old_bytes).unwrap().encode(), old_bytes);
        let mut recovered_candidate = candidate.clone();
        recovered_candidate.runtime_agent_type = ProvenanceRef::Unavailable;
        let recovered = pending.bind_recovered_runtime("recovered-binding", &recovered_candidate, "original-proof").unwrap();
        assert_eq!(&recovered.encode()[..4], b"XDB3");
        assert_eq!(recovered.runtime_agent_type(), None);
        assert_eq!(recovered.recovery_proof_id(), Some("original-proof"));
        assert_eq!(RuntimeBoundDispatch::decode(&pending, &recovered.encode()).unwrap(), recovered);
        assert!(pending.bind_runtime("missing-actual-type", &recovered_candidate).is_err());
        assert!(pending.bind_recovered_runtime("missing-proof", &recovered_candidate, "").is_err());
        assert_eq!(RuntimeBoundDispatch::decode(&pending, &bound.encode()), Ok(bound));
        assert_alternate_uuid_canonicalizes(&pending, &candidate);

        let mut unavailable_session = candidate.clone();
        unavailable_session.runtime_session_id = ProvenanceRef::Unavailable;
        assert_eq!(
            pending.bind_runtime("binding-2", &unavailable_session),
            Err(DelegationError::RuntimeSessionIdentityUnavailable)
        );
        let mut wrong_session = candidate.clone();
        wrong_session.runtime_session_id =
            ProvenanceRef::known("runtime_session_id", "other-session").expect("known session");
        assert_eq!(
            pending.bind_runtime("binding-2", &wrong_session),
            Err(DelegationError::RuntimeSessionMismatch)
        );
        let mut unavailable_turn = candidate.clone();
        unavailable_turn.child_runtime_turn_id = ProvenanceRef::Unavailable;
        assert_eq!(
            pending.bind_runtime("binding-2", &unavailable_turn),
            Err(DelegationError::RuntimeTurnIdentityUnavailable)
        );
        let mut unavailable = candidate.clone();
        unavailable.runtime_agent_id = ProvenanceRef::Unavailable;
        assert_eq!(
            pending.bind_runtime("binding-2", &unavailable),
            Err(DelegationError::RuntimeAgentIdentityUnavailable)
        );
        let mut invalid_agent = candidate.clone();
        invalid_agent.runtime_agent_id =
            ProvenanceRef::known("runtime_agent_id", "not-a-runtime-uuid")
                .expect("known invalid agent text");
        assert_eq!(
            pending.bind_runtime("binding-2", &invalid_agent),
            Err(DelegationError::RuntimeAgentIdentityInvalid)
        );
        let mut unavailable_type = candidate;
        unavailable_type.runtime_agent_type = ProvenanceRef::Unavailable;
        assert_eq!(
            pending.bind_runtime("binding-2", &unavailable_type),
            Err(DelegationError::RuntimeAgentTypeUnavailable)
        );
    }

    #[test]
    fn post_runtime_agent_candidate_requires_the_same_subagent_start_uuid() {
        let injection = injection();
        let reservation = DispatchReservation::new(injection.clone(), "injection-1")
            .expect("reservation should validate");
        let correlation = DelegatedDispatchCorrelation::new(
            injection.dispatch_id(),
            injection.expected_runtime_session_id(),
            injection.expected_runtime_turn_id(),
            "spawn_agent",
            "tool-1",
            injection.logical_agent_id(),
            Sha256Digest::of_payload(b"opaque-input"),
        )
        .expect("correlation should validate");
        let observed = reservation
            .observe_pre_tool_use(
                "pre-1",
                DelegatedDispatchBoundary::pre_tool_use(
                    correlation.clone(),
                    Sha256Digest::of_payload(b"pre raw"),
                ),
            )
            .expect("matching Pre should validate");
        let post = DelegatedDispatchBoundary::post_tool_use_with_runtime_agent_candidate(
            correlation,
            Sha256Digest::of_payload(b"post raw"),
            "019F85754B9874A3A5698A2D8F89B28D",
            Sha256Digest::of_payload(b"post response"),
        )
        .expect("Codex v1 runtime candidate should validate");
        assert_eq!(post.logical_task_handle(), None);
        assert_eq!(post.runtime_agent_candidate(), Some("019f8575-4b98-74a3-a569-8a2d8f89b28d"));
        assert!(post.matches_runtime_agent_candidate("019F85754B9874A3A5698A2D8F89B28D"));
        assert!(!post.matches_runtime_agent_candidate("019f8575-4b98-74a3-a569-8a2d8f89b28e"));
        assert_eq!(DelegatedDispatchBoundary::decode(&post.encode()), Ok(post.clone()));
        let pending = observed
            .correlate_post_tool_use("post-1", post)
            .expect("matching Post should correlate");
        let mut candidate = RuntimeIdentityCandidate {
            runtime_session_id: ProvenanceRef::known("runtime_session_id", "runtime-session-1")
                .expect("known session"),
            child_runtime_turn_id: ProvenanceRef::known(
                "child_runtime_turn_id",
                "runtime-child-turn-1",
            )
            .expect("known turn"),
            runtime_agent_id: ProvenanceRef::known(
                "runtime_agent_id",
                "019f8575-4b98-74a3-a569-8a2d8f89b28d",
            )
            .expect("known agent"),
            runtime_agent_type: ProvenanceRef::known("runtime_agent_type", "default")
                .expect("known 에이전트 유형"),
        };
        pending
            .bind_runtime("binding-1", &candidate)
            .expect("the same SubagentStart UUID should bind");
        candidate.runtime_agent_id =
            ProvenanceRef::known("runtime_agent_id", "019f8575-4b98-74a3-a569-8a2d8f89b28e")
                .expect("known competing agent");
        assert_eq!(
            pending.bind_runtime("binding-2", &candidate),
            Err(DelegationError::RuntimeAgentMismatch)
        );
    }

    #[test]
    fn early_runtime_start_binds_only_after_the_same_post_agent_candidate_arrives() {
        let injection = injection();
        let reservation = DispatchReservation::new(injection.clone(), "injection-1")
            .expect("reservation should validate");
        let correlation = DelegatedDispatchCorrelation::new(
            injection.dispatch_id(),
            injection.expected_runtime_session_id(),
            injection.expected_runtime_turn_id(),
            "spawn_agent",
            "tool-1",
            injection.logical_agent_id(),
            Sha256Digest::of_payload(b"opaque-input"),
        )
        .expect("correlation should validate");
        let observed = reservation
            .observe_pre_tool_use(
                "pre-1",
                DelegatedDispatchBoundary::pre_tool_use(
                    correlation.clone(),
                    Sha256Digest::of_payload(b"pre raw"),
                ),
            )
            .expect("matching Pre should validate");
        let start_boundary = RuntimeStartBoundary::new(
            Sha256Digest::of_payload(b"start raw"),
            "runtime-session-1",
            "runtime-child-turn-1",
            "019F85754B9874A3A5698A2D8F89B28D",
            "default",
        )
        .expect("runtime Start should validate");
        assert!(start_boundary.matches_runtime_agent_id("019F85754B9874A3A5698A2D8F89B28D"));
        assert!(!start_boundary.matches_runtime_agent_id("019f8575-4b98-74a3-a569-8a2d8f89b28e"));
        assert_eq!(
            RuntimeStartBoundary::decode(&start_boundary.encode()),
            Ok(start_boundary.clone())
        );
        let started = observed
            .observe_runtime_start("start-1", start_boundary)
            .expect("early Start should correlate with selected Pre");
        let post = |agent_id| {
            DelegatedDispatchBoundary::post_tool_use_with_runtime_agent_candidate(
                correlation.clone(),
                Sha256Digest::of_payload(b"post raw"),
                agent_id,
                Sha256Digest::of_payload(b"post response"),
            )
            .expect("runtime candidate should validate")
        };
        let bound = started
            .correlate_post_tool_use("post-1", post("019f8575-4b98-74a3-a569-8a2d8f89b28d"))
            .expect("the same later Post candidate should complete the binding");
        assert_eq!(bound.binding_record_id(), "start-1");
        assert_eq!(bound.pending_dispatch().post_record_id(), "post-1");
        assert_eq!(bound.runtime_agent_id(), "019f8575-4b98-74a3-a569-8a2d8f89b28d");
        assert_eq!(
            started.correlate_post_tool_use("post-2", post("019f8575-4b98-74a3-a569-8a2d8f89b28e")),
            Err(DelegationError::RuntimeAgentMismatch)
        );
    }

    #[test]
    fn early_stop_stays_distinct_and_requires_a_matching_post_before_binding() {
        let injection = injection();
        let reservation = DispatchReservation::new(injection.clone(), "injection-1")
            .expect("reservation should validate");
        let correlation = DelegatedDispatchCorrelation::new(
            injection.dispatch_id(),
            injection.expected_runtime_session_id(),
            injection.expected_runtime_turn_id(),
            "spawn_agent",
            "tool-1",
            injection.logical_agent_id(),
            Sha256Digest::of_payload(b"opaque-input"),
        )
        .expect("correlation should validate");
        let observed = reservation
            .observe_pre_tool_use(
                "pre-1",
                DelegatedDispatchBoundary::pre_tool_use(
                    correlation.clone(),
                    Sha256Digest::of_payload(b"pre raw"),
                ),
            )
            .expect("matching Pre should validate");
        let boundary = EarlyStopBoundary::new(
            Sha256Digest::of_payload(b"Stop raw"),
            "runtime-session-1",
            "runtime-child-turn-1",
            "019F85754B9874A3A5698A2D8F89B28D",
            "default",
        )
        .expect("early Stop should validate");
        assert_eq!(EarlyStopBoundary::decode(&boundary.encode()), Ok(boundary.clone()));
        let stopped = observed
            .observe_early_stop("stop-1", boundary)
            .expect("early Stop should correlate with selected Pre");
        let candidate_less_post = DelegatedDispatchBoundary::post_tool_use(
            correlation.clone(),
            Sha256Digest::of_payload(b"post raw"),
            "logical-handle-1",
            Sha256Digest::of_payload(b"post response"),
        )
        .expect("candidate-less Post should validate");
        let pending = stopped
            .correlate_post_tool_use("post-1", candidate_less_post)
            .expect("candidate-less Post should correlate without synthesizing a Start");
        let bound = stopped
            .bind_runtime(&pending, "binding-1")
            .expect("a separate binding should be produced after Post");
        assert_eq!(stopped.stop_record_id(), "stop-1");
        assert_eq!(bound.binding_record_id(), "binding-1");

        let candidate_post = DelegatedDispatchBoundary::post_tool_use_with_runtime_agent_candidate(
            correlation.clone(),
            Sha256Digest::of_payload(b"candidate Post raw"),
            stopped.boundary().runtime_agent_id(),
            Sha256Digest::of_payload(b"candidate Post response"),
        )
        .expect("candidate-bearing Post should parse");
        let candidate_pending = stopped
            .correlate_post_tool_use("post-2", candidate_post)
            .expect("the same explicit runtime candidate should correlate");
        assert_eq!(candidate_pending.post_record_id(), "post-2");

        let conflicting_post =
            DelegatedDispatchBoundary::post_tool_use_with_runtime_agent_candidate(
                correlation,
                Sha256Digest::of_payload(b"conflicting Post raw"),
                "019f8575-4b98-74a3-a569-8a2d8f89b28e",
                Sha256Digest::of_payload(b"conflicting Post response"),
            )
            .expect("conflicting candidate-bearing Post should parse");
        assert_eq!(
            stopped.correlate_post_tool_use("post-3", conflicting_post),
            Err(DelegationError::RuntimeAgentMismatch)
        );
    }

    #[test]
    fn exact_return_remains_unjudged_and_retry_uses_a_fresh_attempt() {
        let injection = injection();
        let reservation = DispatchReservation::new(injection.clone(), "injection-1")
            .expect("reservation should validate");
        let correlation = DelegatedDispatchCorrelation::new(
            injection.dispatch_id(),
            injection.expected_runtime_session_id(),
            injection.expected_runtime_turn_id(),
            "collaborationspawn_agent",
            "tool-1",
            injection.logical_agent_id(),
            Sha256Digest::of_payload(b"opaque-input"),
        )
        .expect("correlation should validate");
        let observed = reservation
            .observe_pre_tool_use(
                "pre-1",
                DelegatedDispatchBoundary::pre_tool_use(
                    correlation.clone(),
                    Sha256Digest::of_payload(b"pre raw"),
                ),
            )
            .expect("Pre should validate");
        let pending = observed
            .correlate_post_tool_use(
                "post-1",
                DelegatedDispatchBoundary::post_tool_use(
                    correlation,
                    Sha256Digest::of_payload(b"post raw"),
                    "logical-task-handle-1",
                    Sha256Digest::of_payload(b"post response"),
                )
                .expect("Post should validate"),
            )
            .expect("Post should correlate");
        let session =
            ProvenanceRef::known("runtime_session_id", "runtime-session-1").expect("known session");
        let child_turn = ProvenanceRef::known("child_runtime_turn_id", "runtime-child-turn-1")
            .expect("known 하위 담당 턴");
        let agent =
            ProvenanceRef::known("runtime_agent_id", "019f7062-fcce-7270-aa8b-97b61c8aba14")
                .expect("known agent");
        let bound = pending
            .bind_runtime(
                "binding-1",
                &RuntimeIdentityCandidate {
                    runtime_session_id: session.clone(),
                    child_runtime_turn_id: child_turn.clone(),
                    runtime_agent_id: agent.clone(),
                    runtime_agent_type: ProvenanceRef::known("runtime_agent_type", "default")
                        .expect("known 에이전트 유형"),
                },
            )
            .expect("identity should bind");
        let raw = vec![0, 0xff, b'\r', b'\n'];
        let unjudged = bound
            .receive_return("return-1", &session, &child_turn, &agent, raw.clone())
            .expect("return identity should match");
        assert_eq!(unjudged.exact_payload(), raw);
        assert!(unjudged.bound().reservation().injection().attempt().matches_state(stage_four()));

        let retry = unjudged
            .judge(
                stage_four(),
                JudgmentKind::RetryPlanning,
                "plan is incomplete",
                NextDecision::RetryCurrent,
            )
            .expect("unjudged result should admit a retry")
            .next_state();
        let retry_attempt = DelegatedAttempt::from_active(retry).expect("retry stays delegated");
        assert_eq!(retry_attempt.stage(), CanonicalStage::ImplementationPlanning);
        assert_eq!(retry_attempt.sequence().get(), 5);
        assert_eq!(
            unjudged.judge(
                retry,
                JudgmentKind::AcceptedForCodegen,
                "stale result",
                NextDecision::Enter(CanonicalStage::Implementation),
            ),
            Err(DelegationError::AttemptMismatch)
        );
    }
}
