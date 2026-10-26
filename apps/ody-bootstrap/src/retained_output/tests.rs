use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
static NEXT: AtomicU64 = AtomicU64::new(0);

fn sandbox() -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "ody-output-case12-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&p).unwrap();
    p.canonicalize().unwrap()
}
fn actor(session: &str) -> CodexHookInput {
    CodexHookInput::parse(json!({"hook_event_name":"UserPromptSubmit","session_id":session,"turn_id":"same-source-turn","prompt":"actual requested task"}).to_string().as_bytes()).unwrap()
}
fn output() -> Vec<u8> {
    serde_json::to_vec(&json!({"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":"실제 필수 문맥🙂\n".repeat(1500)},"systemMessage":"original notice"})).unwrap()
}
fn reference_id(root: &Path) -> String {
    fs::read_dir(root.join(DIRECTORY))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .file_stem()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

#[test]
fn case12_retained_output_preserves_original_control_and_every_byte() {
    let root = sandbox();
    let input = actor("session-one");
    let original = output();
    let result = decorate(&root, &input, &original, Path::new("/installed/ody")).unwrap();
    let changed: Value = serde_json::from_slice(&result).unwrap();
    let old: Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(changed["systemMessage"], old["systemMessage"]);
    assert_eq!(
        changed["hookSpecificOutput"]["hookEventName"],
        old["hookSpecificOutput"]["hookEventName"]
    );
    assert!(
        changed["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .ends_with(old["hookSpecificOutput"]["additionalContext"].as_str().unwrap())
    );
    let id = reference_id(&root);
    let retained = load(&root, &id).unwrap();
    assert_eq!(retained["output"].as_str().unwrap().as_bytes(), original);
    assert!(matches_actor(&retained, &input));
    assert!(!matches_actor(&retained, &actor("another-session")));
    let text = retained["output"].as_str().unwrap();
    let mut position = 0;
    let mut restored = String::new();
    let mut hash = None;
    loop {
        let page = crate::work_assist::page(text, position, hash.as_deref(), 1000).unwrap();
        assert!(page.len() + 1 <= 1000);
        let page: Value = serde_json::from_str(&page).unwrap();
        restored.push_str(page["text"].as_str().unwrap());
        hash = Some(page["sha256"].as_str().unwrap().to_owned());
        if let Some(next) = page["next_offset"].as_u64() {
            position = next as usize;
        } else {
            break;
        }
    }
    assert_eq!(restored.as_bytes(), original);
    assert_eq!(decorate(&root, &input, &original, Path::new("/installed/ody")).unwrap(), result);
    assert_eq!(fs::read_dir(root.join(DIRECTORY)).unwrap().count(), 1);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn case12_wrong_reference_tampering_and_cross_workspace_are_rejected() {
    let root = sandbox();
    let input = actor("one");
    decorate(&root, &input, &output(), Path::new("/installed/ody")).unwrap();
    let id = reference_id(&root);
    assert!(load(&root, "../../outside").is_err());
    let mut bad = fs::read(path(&root, &id).unwrap()).unwrap();
    bad.push(b' ');
    fs::write(path(&root, &id).unwrap(), bad).unwrap();
    assert!(load(&root, &id).is_err());
    assert!(decorate(&root, &input, &output(), Path::new("/installed/ody")).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn case12_symlink_files_and_parents_are_never_followed() {
    let root = sandbox();
    let input = actor("one");
    decorate(&root, &input, &output(), Path::new("/installed/ody")).unwrap();
    let id = reference_id(&root);
    let p = path(&root, &id).unwrap();
    let saved = root.join("saved");
    fs::rename(&p, &saved).unwrap();
    std::os::unix::fs::symlink(&saved, &p).unwrap();
    assert!(load(&root, &id).is_err());
    fs::remove_file(p).unwrap();
    fs::rename(root.join(DIRECTORY), root.join("moved")).unwrap();
    std::os::unix::fs::symlink(root.join("moved"), root.join(DIRECTORY)).unwrap();
    assert!(decorate(&root, &input, &output(), Path::new("/installed/ody")).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn case12_small_or_noncontext_responses_do_not_create_storage() {
    let root = sandbox();
    let input = actor("one");
    for bytes in [b"{}".to_vec(),serde_json::to_vec(&json!({"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"reason".repeat(3000)}})).unwrap()] {
        assert_eq!(decorate(&root,&input,&bytes,Path::new("/installed/ody")).unwrap(),bytes);
    }
    assert!(!root.join(".xavi").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn case12_simultaneous_identical_outputs_publish_one_complete_reference() {
    let root = sandbox();
    let barrier = std::sync::Barrier::new(8);
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let root = &root;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    decorate(root, &actor("concurrent"), &output(), Path::new("/installed/ody"))
                        .unwrap()
                })
            })
            .collect();
        handles.into_iter().map(|handle| handle.join().unwrap()).collect::<Vec<_>>()
    });
    assert!(results.iter().all(|result| result == &results[0]));
    assert_eq!(fs::read_dir(root.join(DIRECTORY)).unwrap().count(), 1);
    let id = reference_id(&root);
    assert_eq!(load(&root, &id).unwrap()["output"].as_str().unwrap().as_bytes(), output());
    let args: Vec<_> =
        ["read", "--repo-root", root.to_str().unwrap(), "--id", &id, "--max-bytes", "512"]
            .into_iter()
            .map(str::to_owned)
            .collect();
    assert!(command_matches_actor(&args, &root, &actor("concurrent")).unwrap());
    assert!(!command_matches_actor(&args, &root, &actor("different")).unwrap());
    fs::remove_dir_all(root).unwrap();
}
