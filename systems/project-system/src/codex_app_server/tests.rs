use super::*;

fn snapshot() -> Value {
    json!({"thread":{"id":"child-thread","turns":[
        {"id":"ordinary-before-cycle","items":[
            {"id":"old-message","type":"agentMessage","text":"outside"}
        ]},
        {"id":"formal-turn","items":[
            {"id":"user","type":"userMessage","content":[{"type":"text","text":"question"}]},
            {"id":"private","type":"reasoning","content":["not an activity input"]},
            {"id":"progress","type":"agentMessage","phase":"commentary","text":"checking"},
            {"id":"search","type":"webSearch","query":"contract","action":{"type":"search"},
                "results":[{"url":"https://example.test","snippet":"result"}]},
            {"id":"final","type":"agentMessage","text":"done"}
        ]}
    ]}})
}

#[test]
fn app_server_selects_exact_thread_turn_and_visible_items() {
    let data = snapshot();
    let items = select_turn_items(&data, "child-thread", "formal-turn").unwrap();
    assert_eq!(items.len(), 4);
    assert_eq!(items[0]["type"], "userMessage");
    assert_eq!(items[1]["phase"], "commentary");
    assert_eq!(items[2]["results"][0]["snippet"], "result");
    assert!(items[3].get("phase").is_none());
    assert!(select_turn_items(&data, "parent-thread", "formal-turn").is_err());
    assert!(select_turn_items(&data, "child-thread", "missing-turn").is_err());
    let mut invalid = data.clone();
    invalid["thread"]["turns"][1]["items"][2]["id"] = json!("");
    assert!(select_turn_items(&invalid, "child-thread", "formal-turn").is_err());
    let mut repeated = data.clone();
    repeated["thread"]["turns"].as_array_mut().unwrap().push(data["thread"]["turns"][1].clone());
    assert!(select_turn_items(&repeated, "child-thread", "formal-turn").is_err());
}

#[cfg(unix)]
#[test]
fn app_server_wire_is_read_only_and_preserves_rpc_failure() {
    use std::os::unix::net::UnixListener;
    use tungstenite::Message;
    for fail_read in [false, true] {
        let path = std::env::temp_dir().join(format!(
            "ody-as-{}.sock",
            crate::codex_hook::activity::new_hook_receipt_id()
                .unwrap()
                .replace("xavi-hook-receipt-", "")[..20]
                .to_owned()
        ));
        let listener = UnixListener::bind(&path).unwrap();
        let worker = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            let request: Value =
                serde_json::from_str(socket.read().unwrap().to_text().unwrap()).unwrap();
            assert_eq!(request["method"], "initialize");
            socket
                .send(Message::Text(json!({"id":request["id"],"result":{}}).to_string().into()))
                .unwrap();
            let initialized: Value =
                serde_json::from_str(socket.read().unwrap().to_text().unwrap()).unwrap();
            assert_eq!(initialized["method"], "initialized");
            let request: Value =
                serde_json::from_str(socket.read().unwrap().to_text().unwrap()).unwrap();
            assert_eq!(request["method"], "thread/read");
            assert_eq!(request["params"], json!({"threadId":"child-thread","includeTurns":true}));
            socket
                .send(Message::Text(
                    json!({"method":"warning","params":{"message":"unrelated"}}).to_string().into(),
                ))
                .unwrap();
            let response = if fail_read {
                json!({"id":request["id"],"error":{"code":-32600,"message":"thread unavailable"}})
            } else {
                json!({"id":request["id"],"result":snapshot()})
            };
            socket.send(Message::Text(response.to_string().into())).unwrap();
        });
        let result = read_turn_from_socket(&path, "child-thread", "formal-turn");
        worker.join().unwrap();
        std::fs::remove_file(path).unwrap();
        if fail_read {
            assert!(result.unwrap_err().to_string().contains("thread unavailable"));
        } else {
            assert_eq!(result.unwrap().len(), 4);
        }
    }
}

#[test]
#[ignore = "explicit read-only probe of an already running Codex thread"]
fn app_server_current_host_read_only() {
    let thread = std::env::var("CODEX_THREAD_ID").unwrap();
    let turn = std::env::var("ODY_ACTIVITY_PROBE_TURN").unwrap();
    let first = read_turn(&thread, &turn).unwrap();
    let second = read_turn(&thread, &turn).unwrap();
    assert!(!first.is_empty(), "probe must select an existing turn with visible activity");
    for item in &first {
        let observed = second
            .iter()
            .find(|candidate| candidate["id"] == item["id"])
            .expect("provider item identity must survive repeated reads");
        assert_eq!(observed, item, "select a completed turn for this probe");
    }
    println!(
        "same-host repeated read: {} agentMessage, {} webSearch",
        first.iter().filter(|item| item["type"] == "agentMessage").count(),
        first.iter().filter(|item| item["type"] == "webSearch").count()
    );
}

#[test]
fn case7_interruption_requires_exact_parent_and_latest_inactive_turn() {
    let observed = json!({"thread":{"id":"child","parentThreadId":"parent",
        "source":{"subAgent":{"thread_spawn":{"parent_thread_id":"parent"}}},
        "status":{"type":"notLoaded"},"turns":[{"id":"turn","status":"interrupted","completedAt":null,
            "items":[{"type":"reasoning","text":"exclude from observation"}]}]}});
    let select = |value: &Value| select_interrupted_turn(value, "child", "parent", "turn");
    let evidence: Value = serde_json::from_slice(&select(&observed).unwrap().unwrap()).unwrap();
    assert_eq!(evidence["turn"]["status"], "interrupted");
    assert!(evidence["turn"].get("items").is_none());
    for status in ["active", "systemError"] {
        let mut value = observed.clone();
        value["thread"]["status"]["type"] = json!(status);
        assert!(select(&value).unwrap().is_none());
    }
    for status in ["inProgress", "completed"] {
        let mut value = observed.clone();
        value["thread"]["turns"][0]["status"] = json!(status);
        assert!(select(&value).unwrap().is_none());
    }
    let mut later = observed.clone();
    later["thread"]["turns"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"later","status":"completed"}));
    assert!(select(&later).unwrap().is_none());
    for pointer in [
        "/thread/id",
        "/thread/parentThreadId",
        "/thread/source/subAgent/thread_spawn/parent_thread_id",
        "/thread/turns/0/id",
    ] {
        let mut value = observed.clone();
        *value.pointer_mut(pointer).unwrap() = json!("unrelated");
        assert!(select(&value).is_err());
    }
    let mut repeated = observed.clone();
    repeated["thread"]["turns"]
        .as_array_mut()
        .unwrap()
        .push(observed["thread"]["turns"][0].clone());
    assert!(select(&repeated).is_err());

    for status in ["systemError", "notLoaded", "idle"] {
        let mut failed = observed.clone();
        failed["thread"]["status"]["type"] = json!(status);
        failed["thread"]["turns"][0]["status"] = json!("failed");
        failed["thread"]["turns"][0]["error"] = json!({"message":"Selected model is at capacity.","codexErrorInfo":"serverOverloaded"});
        let evidence: Value = serde_json::from_slice(&select(&failed).unwrap().unwrap()).unwrap();
        assert_eq!(evidence["turn"]["status"], "failed");
        assert_eq!(evidence["turn"]["error"], failed["thread"]["turns"][0]["error"]);
        assert!(evidence["turn"].get("items").is_none());
        failed["thread"]["status"]["type"] = json!("active");
        assert!(select(&failed).unwrap().is_none());
    }
}

#[test]
#[ignore = "explicit read-only probe of an interrupted child on the current host"]
fn case7_current_host_interruption_read_only() {
    let child = std::env::var("ODY_INTERRUPTED_CHILD").unwrap();
    let parent = std::env::var("ODY_INTERRUPTED_PARENT").unwrap();
    let turn = std::env::var("ODY_INTERRUPTED_TURN").unwrap();
    let observation =
        read_interrupted_turn(&child, &parent, &turn).unwrap().expect("actual interrupted child");
    let evidence: Value = serde_json::from_slice(&observation).unwrap();
    assert!(matches!(evidence["turn"]["status"].as_str(), Some("interrupted" | "failed")));
    println!(
        "actual read-only observation: {} / {}",
        evidence["thread"]["status"]["type"], evidence["turn"]["status"]
    );
}

#[test]
fn case15_approval_wait_requires_exact_parent_and_latest_active_turn() {
    let observed = json!({"thread":{"id":"child","parentThreadId":"parent",
        "source":{"subAgent":{"thread_spawn":{"parent_thread_id":"parent"}}},
        "status":{"type":"active","activeFlags":["waitingOnApproval"]},
        "turns":[{"id":"turn","status":"inProgress","items":[]}]}});
    let select = |value: &Value| select_worker_turn(value, "child", "parent", "turn");
    assert_eq!(select(&observed).unwrap(), Some(WorkerTurnObservation::WaitingOnApproval));
    assert!(select_interrupted_turn(&observed, "child", "parent", "turn").unwrap().is_none());
    for (pointer, replacement) in [
        ("/thread/status/type", json!("idle")),
        ("/thread/turns/0/status", json!("completed")),
        ("/thread/turns/0/status", json!("interrupted")),
    ] {
        let mut changed = observed.clone();
        *changed.pointer_mut(pointer).unwrap() = replacement;
        assert!(select(&changed).unwrap().is_none());
    }
    for pointer in ["/thread/id", "/thread/parentThreadId",
        "/thread/source/subAgent/thread_spawn/parent_thread_id", "/thread/turns/0/id"] {
        let mut changed = observed.clone();
        *changed.pointer_mut(pointer).unwrap() = json!("other");
        assert!(select(&changed).is_err());
    }
    let mut later = observed.clone();
    later["thread"]["turns"].as_array_mut().unwrap().push(json!({"id":"later","status":"inProgress"}));
    assert!(select(&later).unwrap().is_none());
    later["thread"]["turns"][1] = observed["thread"]["turns"][0].clone();
    assert!(select(&later).is_err());
}

#[test]
fn case3_running_requires_exact_identity_latest_turn_and_active_status() {
    let observed = json!({"thread":{"id":"child","parentThreadId":"parent",
        "source":{"subAgent":{"thread_spawn":{"parent_thread_id":"parent"}}},
        "status":{"type":"active","activeFlags":[]},
        "turns":[{"id":"turn","status":"inProgress","items":[]}]}});
    let select = |value: &Value| select_worker_turn(value, "child", "parent", "turn");
    assert_eq!(select(&observed).unwrap(), Some(WorkerTurnObservation::Running));
    for pointer in ["/thread/id", "/thread/parentThreadId",
        "/thread/source/subAgent/thread_spawn/parent_thread_id", "/thread/turns/0/id"] {
        let mut value = observed.clone();
        *value.pointer_mut(pointer).unwrap() = json!("unrelated");
        assert!(select(&value).is_err());
    }
    for (pointer, replacement) in [
        ("/thread/status/type", json!("idle")),
        ("/thread/turns/0/status", json!("completed")),
        ("/thread/turns/0/status", json!("interrupted")),
    ] {
        let mut value = observed.clone();
        *value.pointer_mut(pointer).unwrap() = replacement;
        assert!(select(&value).unwrap().is_none());
    }
    let mut value = observed.clone();
    value["thread"]["turns"].as_array_mut().unwrap()
        .push(json!({"id":"later","status":"inProgress"}));
    assert!(select(&value).unwrap().is_none());
    value["thread"]["turns"][1] = observed["thread"]["turns"][0].clone();
    assert!(select(&value).is_err());
    let mut value = observed;
    value["thread"]["status"]["activeFlags"] = json!(null);
    assert!(select(&value).is_err());
}
