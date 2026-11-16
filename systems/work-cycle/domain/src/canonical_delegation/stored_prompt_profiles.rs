//! Immutable historical V1-V4 wire profiles, not current output or translation producers.
//! Preserve these literal bytes in every language edition. A new output grammar needs
//! an explicit new format/profile; never edit a stored profile to follow new wording.

use super::{
    DelegatedAttempt, DelegatedInjectionData, DelegatedPromptVersion,
    build_role_scoped_prompt_with_authority,
    build_full_evidence_prompt_v1_with_authority, CycleStateFingerprint,
};

const REPORT_ONLY_ALLOWED_WORK_V4: &str = "Read the frozen evidence, explain actual partial work, and return the report. No product edit, test, build, execution or Stage4-8 delegation.";

// Independent of role_scoped_stage_execution_boundary and its current Stage 7 constant.
const ENGLISH_V4: [&str; 6] = [
    "Perform only Stage 4 planning. Do not modify product files or perform later stages. Return the requested plan and stop.",
    "Perform only Stage 5 implementation within the approved scope. Do not perform later stages. Return the implementation result and stop.",
    "Perform only Stage 6 independent review. Do not modify product files or perform later stages. Return the exact finding list and stop.",
    "Perform only Stage 7 correction from exactly one root-approved source: either the Stage 6 finding list or the exact Stage 8 verification return selected for correction. Preserve the existing Stage 5 implementation, inherited changes, and the allowed-file boundary. Do not roll back, reimplement the full approved scope, perform unapproved cleanup, or perform later stages. Return the correction result and stop.",
    "Perform only Stage 8 focused verification. Do not modify product files or perform later stages. Return exact verification results and stop.",
    "Perform only the Stage 9 reporter task. Do not publish, close, perform Stage 10, or repeat a one-shot reporter command. Return the required receipt and stop.",
];

// Exact six boundaries observed in 141 stored Korean V4 injections, Stage 4 through 9.
const KOREAN_V4: [&str; 6] = [
    "Stage 4 계획만 수행하세요. 제품 파일을 수정하거나 이후 단계를 수행하지 마세요. 요청된 계획을 반환하고 중단하세요.",
    "승인된 범위에서 Stage 5 구현만 수행하세요. 이후 단계를 수행하지 마세요. 구현 결과를 반환하고 중단하세요.",
    "Stage 6 독립 검토만 수행하세요. 제품 파일을 수정하거나 이후 단계를 수행하지 마세요. 정확한 지적 목록을 반환하고 중단하세요.",
    "정확히 하나의 루트 승인 원문에서 Stage 7 정정만 수행하세요. 원문은 Stage 6 지적 목록 또는 정정 대상으로 선택된 정확한 Stage 8 검증 반환입니다. 기존 Stage 5 구현·인계받은 변경·허용 파일 경계를 보존하세요. 롤백·전체 승인 범위 재구현·승인되지 않은 정리·이후 단계 수행을 하지 마세요. 정정 결과를 반환하고 중단하세요.",
    "Stage 8 집중 검증만 수행하세요. 제품 파일을 수정하거나 이후 단계를 수행하지 마세요. 정확한 검증 결과를 반환하고 중단하세요.",
    "Stage 9 보고 담당 작업만 수행하세요. 게시·마감·Stage 10을 수행하거나 일회성 보고 담당 명령을 반복하지 마세요. 필요한 수신 확인서를 반환하고 중단하세요.",
];

const ENGLISH_V1: [&str; 6] = [
    "Perform only Stage 4 planning. Do not write product files or perform any Stage 5 through Stage 10 work. References to later stages in the orchestra plan are context only. Stop after returning the required Stage 4 plan.",
    "Perform only Stage 5 implementation. Do not perform or claim Stage 6 review, Stage 7 correction, Stage 8 verification, Stage 9 report build, or Stage 10 close. References to later stages in the orchestra plan are context only. Stop after returning the Stage 5 implementation result.",
    "Perform only Stage 6 independent review and return the exact fix list. Do not modify product files or perform any Stage 7 through Stage 10 work. References to later stages in the orchestra plan are context only.",
    ENGLISH_V4[3],
    "Perform only Stage 8 verification. Do not modify product files, run the Stage 9 report build, or perform Stage 10 close. References to later stages in the orchestra plan are context only. Stop after returning exact verification results.",
    "Perform only the Stage 9 reporter task and return its required exact receipt. Do not perform outer publish or close operations, do not perform Stage 10, and do not repeat a one-shot reporter command. References to Stage 10 in the orchestra plan are context only.",
];
const LEGACY_V1_STAGE7: &str = "Perform only Stage 7 correction for the accepted fix list. Do not perform or claim Stage 8 verification, Stage 9 report build, or Stage 10 close. References to later stages in the orchestra plan are context only.";
const LEGACY_V2_STAGE7: &str = "Perform only Stage 7 correction for accepted findings. Do not perform later stages. Return the correction result and stop.";

pub(super) fn matches(
    version: DelegatedPromptVersion,
    attempt: DelegatedAttempt,
    fingerprint: CycleStateFingerprint,
    input: &DelegatedInjectionData,
    exact_prompt: &[u8],
) -> bool {
    let Some(index) = attempt.stage.number().checked_sub(4).map(usize::from) else {
        return false;
    };
    let primary = match version {
        DelegatedPromptVersion::FullEvidenceV1 => ENGLISH_V1.get(index),
        _ => ENGLISH_V4.get(index),
    };
    let alternative = match (version, index) {
        (DelegatedPromptVersion::RoleScopedV4, _) => KOREAN_V4.get(index),
        (DelegatedPromptVersion::FullEvidenceV1, 3) => Some(&LEGACY_V1_STAGE7),
        (DelegatedPromptVersion::RoleScopedV2, 3) => Some(&LEGACY_V2_STAGE7),
        _ => None,
    };
    [primary, alternative].into_iter().flatten().any(|boundary| {
        // Compare the complete canonical header, field order, lengths, role path,
        // authority and body. No substring, whitespace or translation normalization.
        let expected = match version {
            DelegatedPromptVersion::FullEvidenceV1 => build_full_evidence_prompt_v1_with_authority(
                attempt, fingerprint, input, boundary, REPORT_ONLY_ALLOWED_WORK_V4),
            _ => build_role_scoped_prompt_with_authority(
                version, attempt, input, boundary, REPORT_ONLY_ALLOWED_WORK_V4),
        };
        exact_prompt == expected
    })
}
