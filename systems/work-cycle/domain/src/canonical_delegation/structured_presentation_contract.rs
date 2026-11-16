//! New output declarations separate presentation V4 from the existing evidence semantics.
macro_rules! structured_contract {
    ($version:literal, $input:literal, $basis:literal) => { concat!(
        "XAVI_STAGE9_DEVELOPER_PRESENTATION_CONTRACT_", $version, "\n",
        "INPUT_FORMAT_IDENTIFIER\t", $input, "\n",
        "EVIDENCE_CONTRACT\t", $basis, "\n",
        "LINE_ENDING\tLF\nTRAILING_NEWLINE\tFORBIDDEN\nTRAILING_BYTES\tFORBIDDEN\n",
        "INPUT_ENTRY_NUMBERS\tEXACTLY_1_THROUGH_N_IN_ORDER\n",
        "DATA\tONE_LINE_JSON; EXACT_FIELDS; NO_DUPLICATE_KEYS; NO_CONTROL_CHARACTERS_IN_TEXT\n",
        "AVAILABLE_SCHEMA\t{\"status\":\"AVAILABLE\",\"content\":{\"summary\":string,\"work_items\":[],\"issues\":[],\"verification_items\":[],\"remaining_items\":[],\"user_review_items\":[]}}\n",
        "UNAVAILABLE_SCHEMA\t{\"status\":\"UNAVAILABLE\",\"content\":nonblank_reason_string}\n",
        "WORK_ITEM\tcategory:feature|fix|test_infrastructure|investigation_documentation; title,change,reason,before,after,completion:nonblank_string; status:complete|partial|incomplete; source_record_ids:nonempty_unique_string_array\n",
        "ISSUE\ttitle,condition,expected,actual,cause,action:nonblank_string; certainty:confirmed|hypothesis|unknown; status:resolved|partial|unresolved; source_record_ids:nonempty_unique_string_array\n",
        "VERIFICATION_ITEM\ttitle,unit,counts,limitations:nonblank_string; result:PASS|FAIL|UNRUN|UNKNOWN; execution:new|adopted|not_run|unknown; source_record_ids:nonempty_unique_string_array\n",
        "REMAINING_ITEM\ttitle,next_action,prerequisite,completion_condition:nonblank_string; priority:high|normal|low; source_record_ids:nonempty_unique_string_array\n",
        "USER_REVIEW_ITEM\ttitle,reason,evidence_and_limits,decision,impact:nonblank_string; source_record_ids:nonempty_unique_string_array\n",
        "ITEM_RULES\tONE_INDEPENDENT_TASK_OR_PROBLEM_PER_ITEM; UNIQUE_TITLE_WITHIN_LIST; REFERENCES_SUBSET_OF_OWN_ENTRY; EMPTY_LIST_MEANS_NONE; UNKNOWN_FACTS_EXPLICIT; NO_HTML\n",
        "COUNT_RULES\tDISTINGUISH_FEATURES_CHECKS_COMMANDS; PRESERVE_FAIL_UNRUN_UNREACHED_AND_PRIOR_RESULTS\n",
        "TEMPLATE_BEGIN\nXAVI_STAGE9_DEVELOPER_PRESENTATIONS_V4\n",
        "FORMAT_IDENTIFIER\txavi.developer-presentation.v4\nLOCALE\tko-KR\n",
        "PRESENTATION\nENTRY\t<1..N>\nDATA\t<JSON>\nEND_PRESENTATION\n",
        "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V4\nTEMPLATE_END"
    ) };
}

/// Structured presentation with the unchanged V4 evidence authority.
pub const STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V8: &str =
    structured_contract!("V8", "xavi.stage9-reporter-evidence.v8", "V4");

/// Structured presentation with the unchanged V5 evidence authority.
pub const STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V9: &str =
    structured_contract!("V9", "xavi.stage9-reporter-evidence.v9", "V5");

/// Structured presentation with the unchanged V6 evidence authority.
pub const STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V10: &str =
    structured_contract!("V10", "xavi.stage9-reporter-evidence.v10", "V6");

/// Structured presentation with the unchanged V7 evidence authority.
pub const STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V11: &str =
    structured_contract!("V11", "xavi.stage9-reporter-evidence.v11", "V7");
