//! Exact stored declaration grammars, independent of current instruction producers.
//! These are durable wire bytes: never translate, normalize or regenerate them.

use super::DelegatedPromptVersion;

const ENGLISH_RETURN: &str =
    include_str!("stored_output_contracts/en_delegated_return_correlation_directive.txt");
const KOREAN_RETURN: &str = "최종 위임 응답은 위의 정확한 ASCII 줄로 변경 없이 시작해야 합니다.";
const STORED_RESULT: &str =
    include_str!("stored_output_contracts/en_stored_stage8_result_directive.txt");

pub(super) fn correlated_body<'a>(
    version: DelegatedPromptVersion,
    correlation: &str,
    output: &'a str,
) -> Option<(&'static str, &'a str)> {
    let remainder = output.strip_prefix(correlation)?.strip_prefix('\n')?;
    [ENGLISH_RETURN, KOREAN_RETURN].into_iter().find_map(|directive| {
        if directive == KOREAN_RETURN && !matches!(version, DelegatedPromptVersion::RoleScopedV4) {
            return None;
        }
        remainder.strip_prefix(directive)?.strip_prefix('\n').map(|body| (directive, body))
    })
}

pub(super) fn matches_contract(
    directive: &str,
    body: &str,
    contract: &str,
    allow_stored_result: bool,
) -> bool {
    // The caller selects a stable wire identifier, never current descriptive wording.
    let marker = contract.split('\n').next().unwrap_or_default();
    PROFILES.iter().any(|(known_marker, korean, exact)| {
        *known_marker == marker
            && directive == if *korean { KOREAN_RETURN } else { ENGLISH_RETURN }
            && (body == *exact
                || allow_stored_result
                    && !korean
                    && body.strip_prefix(*exact).and_then(|tail| tail.strip_prefix('\n'))
                        == Some(STORED_RESULT))
    })
}

pub(super) fn has_report_only_contract(output: &str) -> bool {
    output.ends_with(include_str!(
        "stored_output_contracts/en_stage9_developer_presentation_output_contract_v7.txt"
    )) || output.ends_with(include_str!("stored_output_contracts/stage9_presentation_v11.txt"))
}

// Exact stored V4 output grammars. Never translate or regenerate these entries.
const PROFILES: &[(&str, bool, &str)] = &[
    ("XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V8", false, include_str!("stored_output_contracts/stage9_presentation_v8.txt")),
    ("XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V9", false, include_str!("stored_output_contracts/stage9_presentation_v9.txt")),
    ("XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V10", false, include_str!("stored_output_contracts/stage9_presentation_v10.txt")),
    ("XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V11", false, include_str!("stored_output_contracts/stage9_presentation_v11.txt")),
    (
        "XAVI_STAGE8_CHECK_MATRIX_CONTRACT_V1",
        false,
        include_str!("stored_output_contracts/en_legacy_stage8_check_matrix_output_contract.txt"),
    ),
    (
        "XAVI_STAGE_CODE_CHANGE_SET_CONTRACT_V1",
        false,
        include_str!("stored_output_contracts/en_legacy_stage_code_change_set_output_contract.txt"),
    ),
    (
        "XAVI_STAGE8_CHECK_MATRIX_CONTRACT_V2",
        false,
        include_str!("stored_output_contracts/en_stage8_check_matrix_output_contract.txt"),
    ),
    (
        "ODY_STAGE8_INDEPENDENT_CHECK_MATRIX_CONTRACT_V1",
        false,
        include_str!(
            "stored_output_contracts/en_stage8_independent_check_matrix_output_contract.txt"
        ),
    ),
    (
        "ODY_STAGE8_SELECTIVE_CHECK_MATRIX_CONTRACT_V1",
        false,
        include_str!(
            "stored_output_contracts/en_stage8_selective_check_matrix_output_contract.txt"
        ),
    ),
    (
        "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V1",
        false,
        include_str!(
            "stored_output_contracts/en_stage9_developer_presentation_output_contract.txt"
        ),
    ),
    (
        "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V2",
        false,
        include_str!(
            "stored_output_contracts/en_stage9_developer_presentation_output_contract_v2.txt"
        ),
    ),
    (
        "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V3",
        false,
        include_str!(
            "stored_output_contracts/en_stage9_developer_presentation_output_contract_v3.txt"
        ),
    ),
    (
        "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V4",
        false,
        include_str!(
            "stored_output_contracts/en_stage9_developer_presentation_output_contract_v4.txt"
        ),
    ),
    (
        "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V5",
        false,
        include_str!(
            "stored_output_contracts/en_stage9_developer_presentation_output_contract_v5.txt"
        ),
    ),
    (
        "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V6",
        false,
        include_str!(
            "stored_output_contracts/en_stage9_developer_presentation_output_contract_v6.txt"
        ),
    ),
    (
        "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V7",
        false,
        include_str!(
            "stored_output_contracts/en_stage9_developer_presentation_output_contract_v7.txt"
        ),
    ),
    (
        "XAVI_STAGE_CODE_CHANGE_SET_CONTRACT_V2",
        false,
        include_str!("stored_output_contracts/en_stage_code_change_set_output_contract.txt"),
    ),
    (
        "XAVI_STAGE_REVIEW_FINDING_SET_CONTRACT_V1",
        false,
        include_str!("stored_output_contracts/en_stage_review_finding_set_output_contract.txt"),
    ),
    (
        "XAVI_STAGE_CODE_CHANGE_SET_CONTRACT_V3",
        false,
        include_str!("stored_output_contracts/en_stored_stage_code_change_set_output_contract.txt"),
    ),
    (
        "XAVI_STAGE_CODE_CHANGE_SET_CONTRACT_V4",
        false,
        include_str!(
            "stored_output_contracts/en_stored_stage_code_change_set_output_contract_v4.txt"
        ),
    ),
    (
        "ODY_STAGE8_INDEPENDENT_CHECK_MATRIX_CONTRACT_V2",
        false,
        include_str!("stored_output_contracts/en_revised_matrix_independent_output_contract.txt"),
    ),
    (
        "ODY_STAGE8_SELECTIVE_CHECK_MATRIX_CONTRACT_V2",
        false,
        include_str!("stored_output_contracts/en_revised_matrix_output_contract.txt"),
    ),
    (
        "XAVI_STAGE_CODE_CHANGE_SET_CONTRACT_V3",
        true,
        include_str!("stored_output_contracts/ko_xavi_stage_code_change_set_contract_v3.txt"),
    ),
    (
        "XAVI_STAGE_REVIEW_FINDING_SET_CONTRACT_V1",
        true,
        include_str!("stored_output_contracts/ko_xavi_stage_review_finding_set_contract_v1.txt"),
    ),
    (
        "XAVI_STAGE8_CHECK_MATRIX_CONTRACT_V2",
        true,
        include_str!("stored_output_contracts/ko_xavi_stage8_check_matrix_contract_v2.txt"),
    ),
    (
        "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_V4",
        true,
        include_str!(
            "stored_output_contracts/ko_xavi_stage9_developer_presentation_contract_v4.txt"
        ),
    ),
    (
        "ODY_STAGE8_SELECTIVE_CHECK_MATRIX_CONTRACT_V1",
        true,
        include_str!(
            "stored_output_contracts/ko_ody_stage8_selective_check_matrix_contract_v1.txt"
        ),
    ),
];
