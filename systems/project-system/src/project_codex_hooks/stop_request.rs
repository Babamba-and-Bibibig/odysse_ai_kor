//! Independent, immutable acceptance of a real user's End. This restricts new
//! effects; it never proves cancellation, canonical termination or disconnection.

use super::*;
use crate::codex_hook::CodexHookInput;
use crate::project_codex_hook_config::{
    create_private_directory, random_token, sync_directory, write_new_private_file,
};
use serde::{Deserialize, Serialize};
use std::io::Read;

// Process-local revocation is deliberately weaker than durable termination.
// It survives a failed publication only in this control process.
static REVOKED: std::sync::Mutex<std::collections::BTreeSet<(PathBuf, String)>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

pub(super) fn revoke_local(root: &Path, cycle: &str) {
    REVOKED.lock().unwrap_or_else(|e| e.into_inner()).insert((root.into(), cycle.into()));
}
pub(super) fn locally_revoked(root: &Path, cycle: &str) -> bool {
    REVOKED.lock().unwrap_or_else(|e| e.into_inner()).contains(&(root.into(), cycle.into()))
}

const SCHEMA: &str = "ody.user-stop-request.v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRequest {
    sha256: String,
    request: UserCycleStopRequestV1,
}

/// The original input and association, retained independently of all cycle DBs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserCycleStopRequestV1 {
    /// Versioned storage contract.
    pub schema: String,
    /// Original verified installation identity.
    pub installation_id: String,
    /// Original canonical BootstrapRoot.
    pub repository_root: String,
    /// Original admitted identity, if any.
    pub active_cycle_id: Option<String>,
    /// Original reserved successor, if any; not proof of admission.
    pub pending_cycle_id: Option<String>,
    /// Actual root input session.
    pub session_id: String,
    /// Actual root input turn.
    pub turn_id: String,
    /// Exact received hook bytes, not a reconstructed prompt.
    pub input: Vec<u8>,
    /// Digest of those exact bytes.
    pub input_sha256: String,
    /// First acceptance time; never used to expire authority.
    pub received_at: String,
    /// Stable input/installation/association identity.
    pub request_id: String,
}

impl UserCycleStopRequestV1 {
    /// Stable request identity excludes the first receipt time, so an exact
    /// redelivery preserves that time rather than colliding or rewriting it.
    fn identity(&self) -> ProjectCodexHooksResult<String> {
        Ok(digest(&serde_json::to_vec(&(
            SCHEMA, &self.installation_id, &self.repository_root,
            &self.active_cycle_id, &self.pending_cycle_id,
            &self.session_id, &self.turn_id, &self.input_sha256,
        )).map_err(unavailable)?))
    }

    /// Whether this original request restricts the selected cycle.
    pub fn contains_cycle(&self, cycle: &str) -> bool {
        self.active_cycle_id.as_deref() == Some(cycle)
            || self.pending_cycle_id.as_deref() == Some(cycle)
    }

    /// Digest of the immutable complete record, including its first receipt time.
    pub fn sha256(&self) -> ProjectCodexHooksResult<String> {
        Ok(digest(&serde_json::to_vec(self).map_err(unavailable)?))
    }

    fn validate(&self, root: &Path, installation: &str) -> ProjectCodexHooksResult<()> {
        if self.schema != SCHEMA || self.installation_id != installation
            || self.repository_root != path_text(root, "repository root")?
            || (self.active_cycle_id.is_none() && self.pending_cycle_id.is_none())
            || self.input_sha256 != digest(&self.input) || self.request_id != self.identity()?
        {
            return Err(invalid_state("사용자 종료 요청의 식별 정보 또는 내용이 다릅니다"));
        }
        require_hex("installation_id", installation)?;
        require_text("received_at", &self.received_at)?;
        for cycle in [&self.active_cycle_id, &self.pending_cycle_id].into_iter().flatten() {
            require_identifier("stop request cycle", cycle)?;
        }
        let input = CodexHookInput::parse(self.input.clone()).map_err(unavailable)?;
        validate_input(root, &input)?;
        if input.runtime_session_id() != self.session_id
            || input.runtime_turn_id() != Some(self.turn_id.as_str())
        {
            return Err(invalid_state("사용자 종료 요청의 런타임 식별 정보가 다릅니다"));
        }
        Ok(())
    }
}

fn validate_input(root: &Path, input: &CodexHookInput) -> ProjectCodexHooksResult<()> {
    if input.observed_runtime_agent_id().is_some()
        || !input.user_prompt().is_some_and(|prompt| {
            !prompt.has_subagent_context()
                && ody_domain::cycle_prompt::CURRENT.only(prompt.prompt(), ody_domain::cycle_prompt::Action::End)
        })
    {
        return Err(invalid("사용자 종료 요청에는 실제 root의 End 입력이 필요합니다"));
    }
    // A root prompt from another workspace must not restrict this installation.
    // Older supported hook payloads omit cwd. Their workspace is the exact
    // installed process/receipt checked by the caller, not a guessed path.
    if input.working_directory().is_some_and(|cwd| cwd != root && cwd != root.join("project")) {
        return Err(context_mismatch("사용자 종료 요청이 다른 작업공간에 속합니다"));
    }
    Ok(())
}

fn directory(root: &Path, installation: &str, create: bool) -> ProjectCodexHooksResult<Option<PathBuf>> {
    require_hex("installation_id", installation)?;
    // Recheck the ancestor too: accepting an installation is not permission to
    // follow a subsequently replaced private-state symlink.
    require_plain_directory(&root.join(".xavi"))?;
    let base = root.join(".xavi/cycle-stop-requests");
    let directory = base.join(installation);
    for path in [&base, &directory] {
        match fs::symlink_metadata(path) {
            Ok(metadata) if !metadata.is_dir() || metadata.file_type().is_symlink() => {
                return Err(invalid_state("사용자 종료 요청에는 심볼릭 링크가 아닌 일반 디렉터리가 필요합니다"));
            }
            Ok(metadata) if permission_mode(&metadata).is_some_and(|mode| mode & 0o777 != 0o700) => {
                return Err(invalid_state("사용자 종료 요청 디렉터리가 비공개가 아닙니다"));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !create => return Ok(None),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match create_private_directory(path) {
                    Ok(()) => {}
                    Err(error) => {
                        if !fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()
                            && !m.file_type().is_symlink()
                            && permission_mode(&m).is_none_or(|mode| mode & 0o777 == 0o700))
                        { return Err(error); }
                    }
                }
                sync_directory(path.parent().expect("private directory parent"))?;
            }
            Err(error) => return Err(unavailable(error)),
        }
    }
    Ok(Some(directory))
}

fn read_record(path: &Path, root: &Path, installation: &str) -> ProjectCodexHooksResult<UserCycleStopRequestV1> {
    read_record_with_links(path, root, installation, 1)
}

fn read_record_with_links(path: &Path, root: &Path, installation: &str, links: u64) -> ProjectCodexHooksResult<UserCycleStopRequestV1> {
    let metadata = fs::symlink_metadata(path).map_err(unavailable)?;
    if !metadata.is_file() || metadata.file_type().is_symlink()
        || permission_mode(&metadata).is_some_and(|mode| mode & 0o777 != 0o600)
    { return Err(invalid_state("사용자 종료 요청은 하나의 비공개 일반 파일이어야 하며 심볼릭 링크여서는 안 됩니다")); }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != links { return Err(invalid_state("사용자 종료 요청에 예상하지 않은 링크가 있습니다")); }
    }
    let mut file = File::open(path).map_err(unavailable)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata().map_err(unavailable)?;
        if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() || opened.nlink() != links {
            return Err(invalid_state("파일을 여는 중 사용자 종료 요청이 바뀌었습니다"));
        }
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(unavailable)?;
    let stored: StoredRequest = serde_json::from_slice(&bytes).map_err(unavailable)?;
    let record = stored.request;
    if record.sha256()? != stored.sha256 {
        return Err(invalid_state("사용자 종료 요청의 저장된 해시가 다릅니다"));
    }
    record.validate(root, installation)?;
    if path.file_name().and_then(|name| name.to_str()) != Some(format!("{}.json", record.request_id).as_str()) {
        return Err(invalid_state("사용자 종료 요청의 파일명이 다릅니다"));
    }
    Ok(record)
}

// Only an exact acceptance replay may clean the known publication staging name.
struct PublicationLock(File);
impl Drop for PublicationLock {
    fn drop(&mut self){let _=fs2::FileExt::unlock(&self.0);}
}
impl PublicationLock {
    fn acquire(file:File)->ProjectCodexHooksResult<Self> {
        fs2::FileExt::try_lock_exclusive(&file).map_err(unavailable)?;
        Ok(Self(file))
    }
}

// Only an exact acceptance replay may clean the known publication staging name.
// Ordinary readers stay read-only and reject multi-link records. A live publisher
// owns the same inode's kernel lock; elapsed time never permits cleanup.
#[cfg(unix)]
fn finish_staged_publication(path: &Path, root: &Path, request: &UserCycleStopRequestV1) -> ProjectCodexHooksResult<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).map_err(unavailable)?;
    if meta.nlink() == 1 { return Ok(()); }
    if meta.nlink() != 2 || !meta.is_file() || meta.file_type().is_symlink() {
        return Err(invalid_state("종료 요청 게시 기록에 인식할 수 없는 링크가 있습니다"));
    }
    let owner=PublicationLock::acquire(File::open(path).map_err(unavailable)?)?;
    let file=&owner.0;
    let opened = file.metadata().map_err(unavailable)?;
    if opened.ino() != meta.ino() || opened.dev() != meta.dev() || opened.nlink() != 2 {
        return Err(invalid_state("복구 전에 종료 요청 게시 기록이 바뀌었습니다"));
    }
    let stored = read_record_with_links(path, root, &request.installation_id, 2)?;
    let mut expected = request.clone();
    expected.received_at.clone_from(&stored.received_at);
    if stored != expected { return Err(invalid_state("종료 요청 게시의 재전달이 다릅니다")); }
    let parent = path.parent().expect("request parent");
    let prefix = format!(".stop-{}-", request.request_id);
    let mut stages = Vec::new();
    for entry in fs::read_dir(parent).map_err(unavailable)? {
        let entry = entry.map_err(unavailable)?;
        if !entry.file_name().to_str().is_some_and(|name| name.starts_with(&prefix)) { continue; }
        let candidate = fs::symlink_metadata(entry.path()).map_err(unavailable)?;
        if candidate.is_file() && !candidate.file_type().is_symlink()
            && candidate.ino() == meta.ino() && candidate.dev() == meta.dev() {
            stages.push(entry.path());
        }
    }
    let [stage] = stages.as_slice() else { return Err(invalid_state("종료 요청 게시의 임시 저장 파일 식별 정보가 모호합니다")); };
    fs::remove_file(stage).map_err(unavailable)?;
    sync_directory(parent)?;
    Ok(())
}

fn records(root: &Path, installation: &str) -> ProjectCodexHooksResult<Vec<UserCycleStopRequestV1>> {
    let Some(directory) = directory(root, installation, false)? else { return Ok(vec![]); };
    let mut result = Vec::new();
    for entry in fs::read_dir(directory).map_err(unavailable)? {
        let entry = entry.map_err(unavailable)?;
        // A staged file never proves acceptance. Published malformed records are
        // errors, not absence, so a damaged barrier cannot reopen new effects.
        if entry.file_name().to_str().is_some_and(|name| name.starts_with(".stop-")) { continue; }
        result.push(read_record(&entry.path(), root, installation)?);
    }
    result.sort_by(|a, b| a.request_id.cmp(&b.request_id));
    Ok(result)
}

fn publish(root: &Path, record: &UserCycleStopRequestV1) -> ProjectCodexHooksResult<UserCycleStopRequestV1> {
    record.validate(root, &record.installation_id)?;
    let directory = directory(root, &record.installation_id, true)?.expect("created directory");
    let destination = directory.join(format!("{}.json", record.request_id));
    if !destination.try_exists().map_err(unavailable)? {
        let temporary = directory.join(format!(".stop-{}-{}", record.request_id, random_token()?));
        let stored = StoredRequest { sha256: record.sha256()?, request: record.clone() };
        write_new_private_file(&temporary, &serde_json::to_vec(&stored).map_err(unavailable)?, 0o600)?;
        let _owner=PublicationLock::acquire(File::open(&temporary).map_err(unavailable)?)?;
        let published = fs::hard_link(&temporary, &destination);
        // Publication never replaces a concurrent first receipt. Unlink the
        // staging name before validating the single-link immutable record.
        fs::remove_file(&temporary).map_err(unavailable)?;
        match published {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(unavailable(error)),
        }
    }
    #[cfg(unix)]
    finish_staged_publication(&destination, root, record)?;
    sync_directory(&directory)?;
    let saved = read_record(&destination, root, &record.installation_id)?;
    let mut expected = record.clone();
    expected.received_at.clone_from(&saved.received_at);
    if saved != expected { return Err(invalid_state("사용자 종료 요청의 재전달이 충돌합니다")); }
    Ok(saved)
}

impl ProjectCodexHookManager {
    /// User End itself is a durable terminal barrier even if subsequent projection
    /// or association cleanup failed. No database or mutation lock is required.
    pub(super) fn stopped_receipt(&self, receipt: &InstallationReceipt) -> ProjectCodexHooksResult<bool> {
        for cycle in [&receipt.active_cycle_id, &receipt.pending_cycle_id].into_iter().flatten() {
            if locally_revoked(&self.repository_root, cycle)
                || self.observe_user_stop_for_cycle(&receipt.installation_id, cycle)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Accepts exact End without acquiring a cycle/installation mutation lock or
    /// opening canonical, raw or History DBs. The caller validates process provenance.
    pub fn accept_user_stop_request(
        &self, installation: &str, expected: &ProjectHookAssociation,
        input: &CodexHookInput, received_at: &str,
    ) -> ProjectCodexHooksResult<Option<UserCycleStopRequestV1>> {
        validate_input(&self.repository_root, input)?;
        let receipt = self.trusted_receipt(installation)?;
        if &Self::association(&receipt) != expected {
            return Err(context_mismatch("접수 전에 사용자 종료 요청의 연결 정보가 바뀌었습니다"));
        }
        if matches!(expected, ProjectHookAssociation::Unbound) { return Ok(None); }
        let mut record = UserCycleStopRequestV1 {
            schema: SCHEMA.into(), installation_id: installation.into(),
            repository_root: path_text(&self.repository_root, "repository root")?.into(),
            active_cycle_id: receipt.active_cycle_id, pending_cycle_id: receipt.pending_cycle_id,
            session_id: input.runtime_session_id().into(),
            turn_id: input.runtime_turn_id().ok_or_else(|| invalid("End에는 turn 식별 정보가 필요합니다"))?.into(),
            input: input.raw().to_vec(), input_sha256: digest(input.raw()),
            received_at: received_at.into(), request_id: String::new(),
        };
        record.request_id = record.identity()?;
        for cycle in [&record.active_cycle_id, &record.pending_cycle_id].into_iter().flatten() {
            revoke_local(&self.repository_root, cycle);
        }
        publish(&self.repository_root, &record).map(Some)
    }

    /// Reads immutable requests without DB access. Never changes the association
    /// or treats acceptance as canonical completion or process cancellation.
    pub fn user_stop_requests(&self, installation: &str) -> ProjectCodexHooksResult<Vec<UserCycleStopRequestV1>> {
        self.trusted_receipt(installation)?;
        records(&self.repository_root, installation)
    }

    /// Finds a request for exactly this cycle, without opening any cycle DB.
    pub fn user_stop_request_for_cycle(
        &self, installation: &str, cycle: &str,
    ) -> ProjectCodexHooksResult<Option<UserCycleStopRequestV1>> {
        require_identifier("stop request cycle", cycle)?;
        Ok(self.user_stop_requests(installation)?.into_iter().find(|record| record.contains_cycle(cycle)))
    }

    /// Reads only the immutable stop facts after the caller has verified the
    /// installation. Used to cancel a bounded read without hashing the payload
    /// at every child wait. This observation cannot grant execution authority.
    pub fn observe_user_stop_for_cycle(
        &self, installation:&str, cycle:&str,
    )->ProjectCodexHooksResult<Option<UserCycleStopRequestV1>> {
        require_identifier("stop request cycle",cycle)?;
        Ok(records(&self.repository_root,installation)?.into_iter().find(|record|record.contains_cycle(cycle)))
    }

    /// Final effect boundary for adapters that already authenticated their cycle.
    /// Resolves only installation trust; a request is never a new execution grant.
    pub fn require_no_user_stop_request(&self, cycle: &str) -> ProjectCodexHooksResult<()> {
        if locally_revoked(&self.repository_root, cycle) {
            return Err(invalid_state("현재 제어 프로세스가 이 작업싸이클의 실행 권한을 철회했습니다. 공유 종료 상태는 미확인일 수 있습니다"));
        }
        let target = self.resolve_dispatch_target()?;
        if let Some(request) = self.observe_user_stop_for_cycle(target.installation_id(), cycle)? {
            return Err(invalid_state(format!("사용자 종료 요청 {}에 따라 새 효과는 금지됩니다", request.request_id)));
        }
        if super::operational_exit::read(&self.repository_root, target.installation_id(), cycle)?.is_some() {
            return Err(invalid_state("종료 제어에 따라 새 효과를 시작할 수 없습니다"));
        }
        Ok(())
    }
}
