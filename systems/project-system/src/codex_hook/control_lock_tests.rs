use super::*;

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn control_lock_release_follows_guard_lifetime_with_a_duplicated_descriptor() {
    let directory = std::env::temp_dir().join(format!(
        "ody-control-lock-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
    ));
    fs::create_dir_all(directory.join(".xavi/cycles/cycle-1")).unwrap();
    let fixture = Fixture(fs::canonicalize(directory).unwrap());
    let store = BashAdmissionStore::new(&fixture.0, "cycle-1").unwrap();
    let owner = store.try_cycle_control_lock().unwrap();
    assert!(store.try_cycle_control_lock().is_err(), "a live guard must remain exclusive");

    // dup and fork share the locked open-file description. An unrelated spawned child may
    // retain such a descriptor until exec closes it; it does not own this control boundary.
    let inherited = owner._file.try_clone().unwrap();
    drop(owner);
    let next = store
        .try_cycle_control_lock()
        .expect("a descriptor surviving the owner must not extend the completed control boundary");
    drop(inherited);
    assert!(
        store.try_cycle_control_lock().is_err(),
        "closing the old descriptor must not release the next owner"
    );
    drop(next);
    assert!(store.try_cycle_control_lock().is_ok());
}
