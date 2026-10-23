//! Fresh cross-boundary expectations from the requested 05 review.
use ody_application::services::selective_verification::managed::{self, Command};

#[test]
fn case2_review_literal_command_does_not_acquire_new_attempt_id_restrictions() {
    // The existing canonical contract accepts nonblank, NUL-free identifiers.
    // A literal invocation does not use those identifiers as newly generated argv.
    let bytes = br#"{"program":"/bin/echo","args":["preserve exact argv"],"cwd":".","environment":{"LANG":"C"}}"#;
    let command: Command = serde_json::from_slice(bytes).unwrap();
    for cycle in ["historical.cycle:2026-10-23", "기존-검증-기록"] {
        let actual = managed::resolve_command(&command, cycle, 8, "/unused-root")
            .expect("unchanged literal commands retain their existing cycle ID contract");
        assert_eq!(actual, command);
        assert_eq!(serde_json::to_vec(&actual).unwrap(), bytes);
    }
}

#[test]
fn case2_review_attempt_binding_still_requires_safe_canonical_identity_and_slots() {
    let command: Command = serde_json::from_value(serde_json::json!({
        "program":"/bin/echo", "args":["--attempt","","--output",""], "cwd":".","environment":{},
        "argument_bindings":{"1":{"kind":"attempt-id"},"3":{"kind":"runtime-directory","path":"review/output"}},
    })).unwrap();
    let resolved = managed::resolve_command(&command, "review-cycle", 17, "/review-root").unwrap();
    assert_eq!(
        resolved.args,
        [
            "--attempt",
            "review-cycle-stage8-attempt17",
            "--output",
            "/review-root/.xavi/validation/review-cycle/stage8-attempt17/runtime/review/output"
        ]
    );
    for cycle in ["../another-cycle", "cycle/other", "", "cycle\n"] {
        assert!(managed::resolve_command(&command, cycle, 17, "/review-root").is_err());
    }
    assert!(managed::resolve_command(&command, "review-cycle", 0, "/review-root").is_err());
    let mut altered = command.clone();
    altered.args[1] = "caller-supplied-attempt".into();
    assert!(managed::resolve_command(&altered, "review-cycle", 17, "/review-root").is_err());
    assert_eq!(command.args[1], "", "resolving must not rewrite the stored definition");
}
