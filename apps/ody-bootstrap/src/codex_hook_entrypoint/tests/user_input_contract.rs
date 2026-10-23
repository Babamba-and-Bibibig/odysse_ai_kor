//! Current renderer → admission → exact input → canonical/replay contracts.
//! Keep transport expectations explicit: a stored source never supplies its body on stdin.

use super::*;
use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
use ody_project_system::codex_hook::BashAdmissionStore;
use serde_json::{Value, json};

struct Harness {
    fixture: WaitingRecoveryFixture,
    installed: PathBuf,
    _directory: TestDirectory,
}

enum Input<'a> {
    Bytes(&'a [u8]),
    StoredSource(&'a str),
}

fn option<'a>(argv: &'a [String], flag: &str) -> &'a str {
    &argv.windows(2).find(|pair| pair[0] == flag).unwrap_or_else(|| panic!("missing {flag}"))[1]
}

impl Harness {
    fn new(state: RecoveryFixtureState, process: bool) -> Self {
        let directory = TestDirectory::new();
        let executable =
            process.then(|| fs::canonicalize(std::env::current_exe().unwrap()).unwrap());
        let fixture = seed_recovery_fixture_with_source_executable(
            &directory.0,
            "input-contract",
            &"d7".repeat(32),
            state,
            executable.as_deref(),
        );
        Self::from_fixture(directory, fixture)
    }

    fn returned_result() -> Self {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(
            &directory.0,
            Stage4RecoveryPhase::ResultReceivedUnjudged,
            None,
        );
        Self::from_fixture(directory, fixture)
    }

    fn from_fixture(directory: TestDirectory, fixture: WaitingRecoveryFixture) -> Self {
        let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root)
            .unwrap()
            .resolve_dispatch_target()
            .unwrap()
            .executable_path()
            .to_path_buf();
        Self { fixture, installed, _directory: directory }
    }

    fn store(&self) -> BashAdmissionStore {
        BashAdmissionStore::new(&self.fixture.bootstrap_root, "cycle-1").unwrap()
    }

    fn hook(&self, event: Value) -> Value {
        case4_run_hook(&self.fixture, &self.installed, event)
    }

    fn command(
        &self,
        expected: NextOperation,
        values: &[(&str, &str)],
        input: Input<'_>,
    ) -> String {
        let contract = NextOperationService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&self.fixture.canonical).unwrap(),
        )
        .inspect("cycle-1")
        .unwrap();
        assert_eq!(contract.operation(), Some(expected), "{contract:?}");
        let intent = operation_intent(
            &contract,
            RenderContext {
                executable: self.installed.to_str().unwrap(),
                database: self.fixture.canonical.to_str().unwrap(),
                repository_root: Some(self.fixture.bootstrap_root.to_str().unwrap()),
            },
        )
        .unwrap();
        let bytes = match input {
            Input::Bytes(bytes) => bytes,
            Input::StoredSource(_) => b"",
        };
        let hash = Sha256Digest::of_payload(bytes).to_string();
        let length = bytes.len().to_string();
        let slots = intent.argv_slots();
        let arguments = slots
            .iter()
            .enumerate()
            .map(|(index, slot)| {
                slot.clone().unwrap_or_else(|| {
                    let flag = slots[index - 1].as_deref().unwrap();
                    match flag {
                        "--stdin-sha256" => hash.clone(),
                        "--stdin-byte-length" => length.clone(),
                        _ => values
                            .iter()
                            .find(|(key, _)| *key == flag)
                            .unwrap_or_else(|| panic!("missing operation input {flag}"))
                            .1
                            .to_owned(),
                    }
                })
            })
            .collect::<Vec<_>>();
        assert!(intent.materialized_argv_mismatches(&arguments).is_empty());
        // Check resolved slots too. Supplying a body to a zero-byte command is a test bug.
        assert_eq!(option(&arguments, "--stdin-sha256"), hash);
        assert_eq!(option(&arguments, "--stdin-byte-length"), length);
        match input {
            Input::StoredSource(id) => assert_eq!(option(&arguments, "--source-record-id"), id),
            Input::Bytes(_) => assert!(!arguments.iter().any(|arg| arg == "--source-record-id")),
        }
        for (flag, value) in values {
            assert_eq!(option(&arguments, flag), *value, "caller input {flag} was not used");
        }
        let mut argv = vec![self.installed.to_str().unwrap().to_owned()];
        argv.extend(arguments);
        encode_single_shell_command(&argv).unwrap()
    }

    fn pre(&self, turn: &str, call: &str, command: &str) -> Value {
        self.hook(json!({
            "session_id":"session-old", "turn_id":turn, "hook_event_name":"PreToolUse",
            "tool_name":"Bash", "tool_use_id":call,
            "tool_input":{"command":command,"description":"input contract","timeout_ms":300_000},
        }))
    }

    fn admitted(&self, turn: &str, call: &str, command: &str) -> Value {
        let response = self.pre(turn, call, command);
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "allow", "{response}");
        let updated = response["hookSpecificOutput"]["updatedInput"].clone();
        assert_eq!(updated["description"], "input contract");
        assert_eq!(updated["timeout_ms"], 300_000);
        updated
    }

    fn execute(&self, updated: &Value, bytes: &[u8]) -> super::super::EntryResult<()> {
        let argv = parse_single_shell_command(updated["command"].as_str().unwrap())?;
        with_test_hook_executable(&self.installed, || {
            run_protected_cycle_with_io(&argv[2..], &mut Cursor::new(bytes))
        })
    }

    fn post_event(&self, turn: &str, call: &str, updated: &Value, exit: i32) -> Value {
        json!({
            "session_id":"session-old", "turn_id":turn, "hook_event_name":"PostToolUse",
            "tool_name":"Bash", "tool_use_id":call, "tool_input":updated,
            "tool_response":{"exit_code":exit}, "cwd":self.fixture.project_root,
        })
    }

    fn assert_notice(&self, response: &Value, updated: &Value, call: &str, result: &str) {
        assert!(
            response.get("hookSpecificOutput").is_none(),
            "Post must not change permissions: {response}"
        );
        assert!(response.get("decision").is_none(), "{response}");
        let notice = response["systemMessage"].as_str().unwrap();
        for required in [
            "담당: 오케스트라 (orchestra)",
            "도구: Bash",
            &format!("호출: {call}"),
            &format!("결과: {result}"),
            self.fixture.project_root.to_str().unwrap(),
        ] {
            assert!(notice.contains(required), "missing {required:?}: {notice}");
        }
        let argv = parse_single_shell_command(updated["command"].as_str().unwrap()).unwrap();
        assert!(
            !notice.contains(option(&argv, "--admission-token")),
            "notice exposed the admission token"
        );
    }

    fn prompt(&self, turn: &str, text: &str) -> (Vec<u8>, Value) {
        let event = json!({
            "session_id":"session-old", "turn_id":turn, "hook_event_name":"UserPromptSubmit", "prompt":text,
        });
        (serde_json::to_vec(&event).unwrap(), self.hook(event))
    }

    fn attach_pending(&self) -> super::super::EntryResult<()> {
        super::super::user_continuation::attach_pending(
            &self.fixture.canonical,
            &RootContext {
                cycle_id: "cycle-1",
                bootstrap_root: self.fixture.bootstrap_root.to_str().unwrap(),
                project_root: self.fixture.project_root.to_str().unwrap(),
                logical_id: "orchestra",
            },
            &self.fixture.installation_id,
            "session-old",
        )
        .map(|_| ())
    }
}

fn plan_command(h: &Harness, bytes: &[u8]) -> String {
    h.command(
        NextOperation::AppendOrchestraPlan,
        &[
            ("--record-id", "contract-plan"),
            ("--revision", "contract-revision"),
            ("--plan-sha256", &Sha256Digest::of_payload(bytes).to_string()),
            ("--plan-byte-length", &bytes.len().to_string()),
        ],
        Input::Bytes(bytes),
    )
}

fn judgment(h: &Harness, source_id: &str) -> String {
    h.command(
        NextOperation::SubmitJudgment,
        &[
            ("--record-id", "contract-accepted"),
            ("--kind", "accepted-for-codegen"),
            ("--rationale", "reviewed the exact stored return"),
        ],
        Input::StoredSource(source_id),
    )
}

#[test]
fn plan_rejects_stale_authority_and_bad_input_before_effect() {
    let h = Harness::new(RecoveryFixtureState::OrchestraPlan, false);
    let bytes = b"plan input with an exact final newline\n";
    let command = plan_command(&h, bytes);
    let before = c18_snapshot(&h.fixture.canonical);
    let mut stale = parse_single_shell_command(&command).unwrap();
    for (flag, value) in
        [("--snapshot-head-order", "0".to_owned()), ("--snapshot-head-hash", "00".repeat(32))]
    {
        let index = stale.iter().position(|arg| arg == flag).unwrap() + 1;
        stale[index] = value;
    }
    let response = h.pre("turn-old", "stale-head", &encode_single_shell_command(&stale).unwrap());
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = response["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap();
    for expected in
        ["head=0", &format!("head={}", before.0.len()), "snapshot_order", "snapshot_hash"]
    {
        assert!(reason.contains(expected), "{reason}");
    }
    assert!(!reason.contains(std::str::from_utf8(bytes).unwrap()));
    assert_eq!(
        h.pre("turn-unobserved", "stale-turn", &command)["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    for (index, read) in [
        format!("cd -- '{}' && pwd", h.fixture.project_root.display()),
        encode_single_shell_command(&[
            h.installed.to_str().unwrap().into(),
            "cycle".into(),
            "status".into(),
            "--db".into(),
            h.fixture.canonical.to_str().unwrap().into(),
            "--cycle-id".into(),
            "cycle-1".into(),
        ])
        .unwrap(),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(h.pre("turn-old", &format!("read-{index}"), read), json!({}));
    }
    assert_eq!(c18_snapshot(&h.fixture.canonical), before);
    assert!(!h.store().admissions_directory().exists());
    let wrong_hash = vec![b'x'; bytes.len()];
    let trailing = [bytes.as_slice(), b"extra"].concat();
    for (call, supplied) in [
        ("short", &bytes[..bytes.len() - 1]),
        ("hash", wrong_hash.as_slice()),
        ("trailing", trailing.as_slice()),
    ] {
        let updated = h.admitted("turn-old", call, &command);
        let error = h.execute(&updated, supplied).unwrap_err().to_string();
        assert!(error.contains("PreEffectRejected"), "{call}: {error}");
        assert_eq!(c18_snapshot(&h.fixture.canonical), before);
        let post = h.hook(h.post_event("turn-old", call, &updated, 1));
        h.assert_notice(&post, &updated, call, "명령 실패: 반환된 종료 코드 1");
    }
    assert_eq!(case4_admission_state_count(&h.fixture, ".pre-effect-rejected.json"), 3);
    assert_eq!(case4_admission_state_count(&h.fixture, ".executing.json"), 0);
}

#[test]
fn plan_commit_and_post_replay_keep_the_full_notice_contract() {
    let h = Harness::new(RecoveryFixtureState::OrchestraPlan, false);
    let bytes = b"new process plan contract\n";
    let command = plan_command(&h, bytes);
    let before = c18_snapshot(&h.fixture.canonical);
    let updated = h.admitted("turn-old", "plan-process", &command);
    h.execute(&updated, bytes).unwrap();
    let committed = c18_snapshot(&h.fixture.canonical);
    assert_eq!(&committed.0[..before.0.len()], before.0.as_slice());
    assert_eq!(committed.0.len(), before.0.len() + 1);
    let authority =
        DelegatedPlanAuthority::decode(committed.0.last().unwrap().source().payload()).unwrap();
    assert_eq!(authority.orchestra_plan().as_bytes(), bytes);
    assert_eq!(authority.orchestra_plan_revision(), "contract-revision");
    assert_eq!(committed.0.last().unwrap().source().record_id(), "contract-plan");
    let post_event = h.post_event("turn-old", "plan-process", &updated, 0);
    // A raw Post already saved before response encoding must not suppress its first notice.
    let input = CodexHookInput::parse(serde_json::to_vec(&post_event).unwrap()).unwrap();
    with_test_hook_executable(&h.installed, || {
        let trace = super::super::activity_trace::ActivityTrace::resolve(
            &[
                "--repo-root".into(),
                h.fixture.bootstrap_root.to_str().unwrap().into(),
                "--installation-id".into(),
                h.fixture.installation_id.clone(),
            ],
            &input,
        )
        .unwrap()
        .unwrap();
        trace.observe_tool(&input).unwrap();
    });
    let post = h.hook(post_event.clone());
    h.assert_notice(&post, &updated, "plan-process", "명령 실행 결과 확인");
    assert_eq!(h.hook(post_event), json!({}));
    assert_eq!(case4_admission_state_count(&h.fixture, ".fresh.json"), 1);
    let replay = h.admitted("turn-old", "plan-replay", &command);
    h.execute(&replay, bytes).unwrap();
    // A new tool call has its own observation, even when canonical execution is an exact replay.
    // Only the identical Post receipt is silent; it must not be confused with a fresh commit.
    let replay_event = h.post_event("turn-old", "plan-replay", &replay, 0);
    let replay_notice = h.hook(replay_event.clone());
    h.assert_notice(&replay_notice, &replay, "plan-replay", "명령 종료 코드 0.");
    assert!(!replay_notice["systemMessage"].as_str().unwrap().contains("명령 실행 결과 확인"));
    assert_eq!(h.hook(replay_event), json!({}));
    assert_eq!(c18_snapshot(&h.fixture.canonical), committed);
    assert_eq!(case4_admission_state_count(&h.fixture, ".replay.json"), 1);
}

#[test]
fn protected_process_consumes_exact_stdin_and_eof() {
    // Keep the real executable/EOF check small. Notice and replay checks use the same
    // protected handler with a small installed fixture instead of repeatedly hashing this binary.
    let h = Harness::new(RecoveryFixtureState::OrchestraPlan, true);
    let bytes = b"process stdin contract\n";
    let command = plan_command(&h, bytes);
    let before = c18_snapshot(&h.fixture.canonical);
    let updated = h.admitted("turn-old", "process-stdin", &command);
    let argv = parse_single_shell_command(updated["command"].as_str().unwrap()).unwrap();
    let mut child = Command::new(&h.installed)
        .args([
            "--exact",
            "codex_hook_entrypoint::tests::user_input_contract::protected_process_entry",
            "--ignored",
            "--nocapture",
        ])
        .env("ODY_TEST_INPUT_CONTRACT_ARGS", serde_json::to_string(&argv[2..]).unwrap())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let committed = c18_snapshot(&h.fixture.canonical);
    assert_eq!(&committed.0[..before.0.len()], before.0.as_slice());
    assert_eq!(committed.0.len(), before.0.len() + 1);
    let source = committed.0.last().unwrap().source();
    assert_eq!(source.record_id(), "contract-plan");
    let authority = DelegatedPlanAuthority::decode(source.payload()).unwrap();
    assert_eq!(authority.orchestra_plan().as_bytes(), bytes);
    assert_eq!(authority.orchestra_plan_revision(), "contract-revision");
    assert_eq!(case4_admission_state_count(&h.fixture, ".fresh.json"), 1);
}

#[test]
#[ignore = "subprocess entry, exercised by protected_process_consumes_exact_stdin_and_eof"]
fn protected_process_entry() {
    let encoded = std::env::var("ODY_TEST_INPUT_CONTRACT_ARGS")
        .expect("this entry requires the parent process test's admitted invocation");
    let arguments: Vec<String> = serde_json::from_str(&encoded).unwrap();
    super::super::run_protected_cycle(&arguments).unwrap();
}

#[test]
fn stored_return_judgment_requires_current_head_and_empty_stdin() {
    let h = Harness::returned_result();
    let (before, state) = c18_snapshot(&h.fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&before, state).unwrap()
    else {
        panic!("missing return")
    };
    let source = result.return_record_id();
    let stale = judgment(&h, source);
    let store = h.store();
    let lock = store.try_cycle_control_lock().unwrap();
    let (raw, response) = h.prompt("turn-supplement", "반환 내용은 유지하고 이 조건도 확인해.");
    assert!(
        response["hookSpecificOutput"]["additionalContext"].as_str().unwrap().contains("보류"),
        "{response}"
    );
    assert_eq!(c18_snapshot(&h.fixture.canonical), (before.clone(), state));
    drop(lock);
    let denied = h.pre("turn-supplement", "stale-return", &stale);
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny", "{denied}");
    let (connected, connected_state) = c18_snapshot(&h.fixture.canonical);
    assert_eq!(connected_state, state);
    assert_eq!(&connected[..before.len()], before.as_slice());
    assert_eq!(connected.len(), before.len() + 1);
    assert_eq!(connected.last().unwrap().source().payload(), raw);
    assert!(
        matches!(connected.last().unwrap().action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::UserContinuation)
    );
    let current = judgment(&h, source);
    let mut wrong = parse_single_shell_command(&current).unwrap();
    let index = wrong.iter().position(|arg| arg == "--source-record-id").unwrap() + 1;
    wrong[index] = connected.last().unwrap().source().record_id().to_owned();
    assert_eq!(
        h.pre("turn-supplement", "wrong-source", &encode_single_shell_command(&wrong).unwrap())["hookSpecificOutput"]
            ["permissionDecision"],
        "deny"
    );
    let invalid = h.admitted("turn-supplement", "extra-return-body", &current);
    let error = h.execute(&invalid, result.exact_payload()).unwrap_err().to_string();
    assert!(error.contains("PreEffectRejected") && error.contains("trailing bytes"), "{error}");
    assert_eq!(c18_snapshot(&h.fixture.canonical), (connected.clone(), state));
    let accepted = h.admitted("turn-supplement", "empty-return-input", &current);
    h.execute(&accepted, b"").unwrap();
    let committed = c18_snapshot(&h.fixture.canonical);
    assert_eq!(&committed.0[..connected.len()], connected.as_slice());
    assert_eq!(committed.0.len(), connected.len() + 1);
    let judgment = committed.0.last().unwrap().source();
    assert_eq!(judgment.payload(), result.exact_payload());
    assert!(judgment.related_source_record_ids().iter().any(|id| id == source));
    assert_eq!(judgment.runtime().runtime_turn_ref().value(), Some("turn-supplement"));
    assert_eq!(committed.1.attempt().unwrap().stage(), CanonicalStage::Implementation);
    let replay = h.admitted("turn-supplement", "return-replay", &current);
    h.execute(&replay, b"").unwrap();
    assert_eq!(c18_snapshot(&h.fixture.canonical), committed);
}

#[test]
fn continuation_retires_only_old_pending_and_never_retries_started_effects() {
    for effect in ["pending", "executing", "partial-or-unknown"] {
        for turn in ["turn-stage4-owner", "turn-new-owner"] {
            let h = Harness::returned_result();
            let (before, state) = c18_snapshot(&h.fixture.canonical);
            let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
                DelegatedLifecycleService::project_snapshot(&before, state).unwrap()
            else {
                panic!("missing return")
            };
            let command = judgment(&h, result.return_record_id());
            let old = h.admitted("turn-stage4-owner", "old-effect", &command);
            let argv = parse_single_shell_command(old["command"].as_str().unwrap()).unwrap();
            let id = option(&argv, "--admission-id");
            let store = h.store();
            if effect != "pending" {
                store.begin_execution(id, option(&argv, "--admission-token")).unwrap();
                if effect == "partial-or-unknown" {
                    store.mark_indeterminate(id).unwrap();
                }
            }
            let previous_path = store.admissions_directory().join(format!("{id}.{effect}.json"));
            let previous_bytes = fs::read(&previous_path).unwrap();
            let (raw, response) = h.prompt(turn, "판단 전에 이 보충 입력도 연결해.");
            let connected = c18_snapshot(&h.fixture.canonical);
            assert_eq!(connected.0.len(), before.len() + 1, "{effect}/{turn}: {response}");
            assert_eq!(&connected.0[..before.len()], before.as_slice());
            assert_eq!(connected.1, state);
            assert_eq!(connected.0.last().unwrap().source().payload(), raw);
            if effect == "pending" {
                assert!(!previous_path.exists());
                assert!(
                    store
                        .admissions_directory()
                        .join(format!("{id}.pre-effect-rejected.json"))
                        .exists()
                );
            } else {
                assert_eq!(fs::read(&previous_path).unwrap(), previous_bytes);
            }
            let raw_contract = NextOperationService::new(
                CanonicalEvidenceStoreFactory::new().open_read_only(&h.fixture.canonical).unwrap(),
            )
            .inspect("cycle-1")
            .unwrap();
            assert_eq!(raw_contract.operation(), Some(NextOperation::SubmitJudgment));
            let constrained = super::super::constrain_next_operation(
                raw_contract,
                &h.fixture.bootstrap_root,
                &h.fixture.canonical,
            )
            .unwrap();
            assert_eq!(
                constrained.operation(),
                if effect == "pending" { Some(NextOperation::SubmitJudgment) } else { None }
            );
            let current_command = judgment(&h, result.return_record_id());
            let current = h.pre(turn, "current-effect", &current_command);
            assert_eq!(
                current["hookSpecificOutput"]["permissionDecision"],
                if effect == "pending" { "allow" } else { "deny" },
                "{effect}/{turn}: {current}"
            );
            h.attach_pending().unwrap();
            assert_eq!(c18_snapshot(&h.fixture.canonical), connected);
            if effect == "pending" {
                h.execute(&current["hookSpecificOutput"]["updatedInput"], b"").unwrap();
                assert_eq!(case4_record_count(&h.fixture), before.len() + 2);
            } else {
                assert_eq!(fs::read(&previous_path).unwrap(), previous_bytes);
                assert_eq!(case4_admission_state_count(&h.fixture, ".pending.json"), 0);
            }
        }
    }
}

#[test]
fn clarification_observation_selection_and_judgment_have_separate_authority() {
    let h = Harness::new(RecoveryFixtureState::UserClarification, false);
    let manager = ProjectCodexHookManager::new(&h.fixture.bootstrap_root).unwrap();
    let association = manager.resolve_installed_association(&h.fixture.installation_id).unwrap();
    let history = c21_history_shape(&h.fixture);
    let (initial, waiting) = c18_snapshot(&h.fixture.canonical);
    let mut previous = initial;
    let mut selected_raw = Vec::new();
    let mut selected_digest = String::new();
    for (turn, text) in [
        ("turn-question", "어떤 답변이 필요한 상태야?"),
        ("turn-answer", "지정한 API와 모델로 진행해."),
    ] {
        let (raw, response) = h.prompt(turn, text);
        let context: Value = serde_json::from_str(
            response["hookSpecificOutput"]["additionalContext"].as_str().unwrap(),
        )
        .unwrap();
        let digest = Sha256Digest::of_payload(&raw).to_string();
        assert_eq!(context["candidate_sha256"], digest);
        assert_eq!(context["waiting_question"], "clarification required");
        assert_eq!(context["next_operation"]["operation"], "ResumeClarification");
        assert_eq!(context["next_operation"]["view"], "actionable");
        assert_eq!(
            context["next_operation"]["execution_requirement"],
            "SameObservedClarificationRootTurn"
        );
        assert_eq!(
            context["next_operation"]["details_argv"].as_array().unwrap().last().unwrap(),
            "full"
        );
        let (records, state) = c18_snapshot(&h.fixture.canonical);
        assert_eq!(records.len(), previous.len() + 1, "intake {turn}: {response}");
        assert_eq!(state, waiting, "observation alone must never resume a clarification");
        assert_eq!(&records[..previous.len()], previous.as_slice());
        let continuation = records.last().unwrap();
        assert_eq!(continuation.source().payload(), raw);
        assert_eq!(
            continuation.source().related_source_record_ids(),
            [previous.last().unwrap().source().record_id()]
        );
        assert!(
            matches!(continuation.action(), Some(PersistedCycleAction::Control(action)) if action.kind() == PersistedControlKind::UserContinuation)
        );
        assert_eq!(continuation.before_state(), continuation.after_state());
        previous = records;
        selected_raw = raw;
        selected_digest = digest;
    }
    let stop = h.hook(json!({"session_id":"session-old", "turn_id":"turn-old", "hook_event_name":"Stop", "stop_hook_active":false}));
    assert!(stop.get("decision").is_none(), "{stop}");
    assert_eq!(c18_snapshot(&h.fixture.canonical), (previous.clone(), waiting));
    let clarify = h.command(
        NextOperation::ResumeClarification,
        &[("--record-id", "selected-answer"), ("--candidate-sha256", &selected_digest)],
        Input::Bytes(b""),
    );
    assert_eq!(
        h.pre("turn-question", "wrong-answer-owner", &clarify)["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    let selected = h.admitted("turn-answer", "select-answer", &clarify);
    h.execute(&selected, b"").unwrap();
    let resumed = c18_snapshot(&h.fixture.canonical);
    assert_eq!(&resumed.0[..previous.len()], previous.as_slice());
    assert_eq!(resumed.0.len(), previous.len() + 1);
    let answer = resumed.0.last().unwrap();
    assert_eq!(answer.source().payload(), selected_raw);
    assert_eq!(answer.source().related_source_record_ids(), ["cycle-1-clarification-required"]);
    assert!(
        matches!(answer.action(), Some(PersistedCycleAction::WaitResume(action)) if action.reason() == WaitReason::UserClarification)
    );
    assert!(stored_source_is_formal_turn(&resumed.0, resumed.0.len() - 1));
    assert!(
        matches!(resumed.1.view(), CycleStateView::Active(attempt) if attempt.stage() == CanonicalStage::UserRequest && attempt.sequence().get() == 2)
    );
    let post = h.post_event("turn-answer", "select-answer", &selected, 0);
    h.assert_notice(&h.hook(post.clone()), &selected, "select-answer", "사용자 답변으로 작업 재개");
    assert_eq!(h.hook(post), json!({}));
    let replay = h.admitted("turn-answer", "select-replay", &clarify);
    h.execute(&replay, b"").unwrap();
    assert_eq!(c18_snapshot(&h.fixture.canonical), resumed);
    let judgment = h.command(
        NextOperation::SubmitJudgment,
        &[
            ("--record-id", "accepted-answer"),
            ("--kind", "request-accepted"),
            ("--rationale", "selected answer supplies the missing information"),
        ],
        Input::Bytes(&selected_raw),
    );
    let accepted = h.admitted("turn-answer", "judge-answer", &judgment);
    h.execute(&accepted, &selected_raw).unwrap();
    h.assert_notice(
        &h.hook(h.post_event("turn-answer", "judge-answer", &accepted, 0)),
        &accepted,
        "judge-answer",
        "오케스트라 판단 반영",
    );
    let complete = c18_snapshot(&h.fixture.canonical);
    assert_eq!(complete.0.len(), resumed.0.len() + 1);
    assert_eq!(&complete.0[..resumed.0.len()], resumed.0.as_slice());
    assert_eq!(complete.1.attempt().unwrap().stage(), CanonicalStage::OrchestraPlan);
    let prompt_replay = h.hook(serde_json::from_slice(&selected_raw).unwrap());
    let context: Value = serde_json::from_str(
        prompt_replay["hookSpecificOutput"]["additionalContext"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(context["snapshot"]["head_order"], complete.0.len());
    assert_eq!(context["operation"], "AppendOrchestraPlan");
    assert_eq!(
        h.hook(serde_json::from_slice(&selected_raw).unwrap())["hookSpecificOutput"],
        prompt_replay["hookSpecificOutput"]
    );
    let rows = SqliteRawEvidenceReader::open_read_only(
        h.fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"),
    )
    .unwrap()
    .list_cycle("cycle-1")
    .unwrap();
    assert!(
        rows.iter()
            .filter(|row| row.kind_raw == "UserPromptSubmit")
            .all(|row| row.role_name.as_deref() == Some("User"))
    );
    for (id, call) in [("selected-answer", "select-answer"), ("accepted-answer", "judge-answer")] {
        let observations = rows
            .iter()
            .filter(|row| {
                let metadata: Value = serde_json::from_str(&row.metadata_json_raw).unwrap();
                metadata["canonical_source_id"] == id
            })
            .collect::<Vec<_>>();
        let mut submissions = 0;
        for row in observations {
            let metadata: Value = serde_json::from_str(&row.metadata_json_raw).unwrap();
            assert_eq!(row.user_turn_id.as_deref(), Some("turn-answer"));
            assert_eq!(row.body.as_bytes(), selected_raw);
            if metadata["producer"] == "canonical_submission" {
                submissions += 1;
                assert_eq!(metadata["tool_use_id"], call);
            } else {
                // Replaying the actual user prompt may observe its selected UserBoundary.
                // The Orchestra judgment with identical bytes must never acquire that role.
                assert_eq!(id, "selected-answer");
                assert_eq!(metadata["producer"], "codex_hook");
                assert_eq!(metadata["observed_event"], "UserPromptSubmit");
                assert_eq!(metadata["tool_use_id"], Value::Null);
                assert_eq!(row.role_name.as_deref(), Some("User"));
            }
        }
        assert_eq!(submissions, 1, "one protected submission trace is required for {id}");
    }
    let stop = h.hook(json!({"session_id":"session-old", "turn_id":"turn-answer", "hook_event_name":"Stop", "stop_hook_active":false}));
    assert_eq!(stop["decision"], "block", "{stop}");
    assert_eq!(c18_snapshot(&h.fixture.canonical), complete);
    assert_eq!(c21_history_shape(&h.fixture), history);
    assert_eq!(
        manager.resolve_installed_association(&h.fixture.installation_id).unwrap(),
        association
    );
}

#[test]
fn delayed_clarification_keeps_raw_input_but_requires_a_fresh_selection() {
    let h = Harness::new(RecoveryFixtureState::UserClarification, false);
    let before = c18_snapshot(&h.fixture.canonical);
    let store = h.store();
    let lock = store.try_cycle_control_lock().unwrap();
    let (raw, response) =
        h.prompt("turn-delayed-answer", "입력이 보류돼도 이 원문으로 답변을 선택해.");
    let context: Value =
        serde_json::from_str(response["hookSpecificOutput"]["additionalContext"].as_str().unwrap())
            .unwrap();
    let digest = Sha256Digest::of_payload(&raw).to_string();
    assert_eq!(context["candidate_sha256"], digest);
    assert!(response.to_string().contains("보류"), "{response}");
    assert_eq!(c18_snapshot(&h.fixture.canonical), before);
    let values = [("--record-id", "delayed-answer"), ("--candidate-sha256", digest.as_str())];
    let stale = h.command(NextOperation::ResumeClarification, &values, Input::Bytes(b""));
    drop(lock);
    let denied = h.pre("turn-delayed-answer", "stale-answer-selection", &stale);
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny", "{denied}");
    let connected = c18_snapshot(&h.fixture.canonical);
    assert_eq!(connected.0.len(), before.0.len() + 1);
    assert_eq!(&connected.0[..before.0.len()], before.0.as_slice());
    assert_eq!(connected.1, before.1);
    assert_eq!(connected.0.last().unwrap().source().payload(), raw);
    let replay = h.hook(serde_json::from_slice(&raw).unwrap());
    let refreshed: Value =
        serde_json::from_str(replay["hookSpecificOutput"]["additionalContext"].as_str().unwrap())
            .unwrap();
    assert_eq!(refreshed["candidate_sha256"], digest);
    assert_eq!(c18_snapshot(&h.fixture.canonical), connected);
    let current = h.command(NextOperation::ResumeClarification, &values, Input::Bytes(b""));
    assert_ne!(current, stale, "the candidate must be selected against the new head");
    let selected = h.admitted("turn-delayed-answer", "fresh-answer-selection", &current);
    h.execute(&selected, b"").unwrap();
    let resumed = c18_snapshot(&h.fixture.canonical);
    assert_eq!(&resumed.0[..connected.0.len()], connected.0.as_slice());
    assert_eq!(resumed.0.len(), connected.0.len() + 1);
    assert_eq!(resumed.0.last().unwrap().source().payload(), raw);
    assert!(
        matches!(resumed.0.last().unwrap().action(), Some(PersistedCycleAction::WaitResume(action))
        if action.reason() == WaitReason::UserClarification)
    );
}
