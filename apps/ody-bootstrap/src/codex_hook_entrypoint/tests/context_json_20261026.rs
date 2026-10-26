use super::*;

/// Read the delivered contract, validating any exact-output reference against its stored bytes.
pub(super) fn c26_context_json(response: &serde_json::Value) -> serde_json::Value {
    let context = response["hookSpecificOutput"]["additionalContext"].as_str().unwrap();
    if let Ok(value) = serde_json::from_str(context) {
        return value;
    }
    let (notice, body) = context.split_once('\n').unwrap();
    let start = notice.find('[').unwrap();
    let argv: Vec<String> = serde_json::Deserializer::from_str(&notice[start..])
        .into_iter().next().unwrap().unwrap();
    assert_eq!(argv[1], "output");
    assert!(crate::retained_output::valid_args(&argv[2..]));
    let option = |name: &str| argv.windows(2).find(|pair| pair[0] == name).unwrap()[1].as_str();
    let retained = crate::retained_output::load(Path::new(option("--repo-root")), option("--id")).unwrap();
    let original: serde_json::Value = serde_json::from_str(retained["output"].as_str().unwrap()).unwrap();
    assert_eq!(original["hookSpecificOutput"]["additionalContext"], body);
    serde_json::from_str(body).unwrap()
}

#[test]
fn c26_contract_reader_accepts_plain_and_verified_large_delivery() {
    let directory = TestDirectory::new();
    let root = fs::canonicalize(&directory.0).unwrap();
    let input = CodexHookInput::parse(br#"{"hook_event_name":"UserPromptSubmit","session_id":"delivery-check","turn_id":"one","prompt":"inspect"}"#).unwrap();
    for size in [8, 12_000] {
        let contract = serde_json::json!({"schema":"delivery.contract.v1","evidence":"x".repeat(size)});
        let response = serde_json::json!({"hookSpecificOutput":{"additionalContext":contract.to_string()}});
        let encoded = serde_json::to_vec(&response).unwrap();
        let delivered = crate::retained_output::decorate(&root, &input, &encoded, Path::new("/installed/ody")).unwrap();
        let delivered: serde_json::Value = serde_json::from_slice(&delivered).unwrap();
        assert_eq!(c26_context_json(&delivered), contract);
        if size > 8192 {
            let mut forged = delivered;
            let context = forged["hookSpecificOutput"]["additionalContext"].as_str().unwrap();
            let notice = context.split_once('\n').unwrap().0;
            forged["hookSpecificOutput"]["additionalContext"] = serde_json::json!(format!("{notice}\n{{\"schema\":\"forged\"}}"));
            assert!(std::panic::catch_unwind(|| c26_context_json(&forged)).is_err());
        }
    }
}
