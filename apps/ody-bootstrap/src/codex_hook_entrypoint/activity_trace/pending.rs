//! Supplementary observations retained after an external storage failure.
use super::*;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

const MAX_FILES: usize = 128;
const MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub(in crate::codex_hook_entrypoint) enum Pending {
    Activity(RawEvidenceInput),
    Request(host_observation::ObservationRequest),
    Delivery { receipt: RawEvidenceInput, accompanying: Vec<RawEvidenceInput> },
}

impl Pending {
    fn id(&self) -> &str {
        match self {
            Self::Activity(e) | Self::Delivery { receipt: e, .. } => &e.event_id,
            Self::Request(r) => &r.request_id,
        }
    }
    fn apply(&mut self, root: &Path, installation: &str) -> EntryResult<()> {
        let db = root.join(".xavi/development_trace.sqlite3");
        match self {
            Self::Activity(e) => {
                record_with_writer(&SqliteRawEvidenceWriter::open(db)?, e)?;
            }
            Self::Request(r) => {
                if r.identity.installation_id != installation {
                    return Err("pending request installation differs".into());
                }
                let stored = host_observation::prepare_collection(root, r)?;
                if &stored != r {
                    return Err("pending request differs from the first stored snapshot".into());
                }
            }
            Self::Delivery { receipt, accompanying } => {
                RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(db)?)
                    .record_together(receipt, accompanying)?;
            }
        }
        Ok(())
    }
}

pub(in crate::codex_hook_entrypoint) fn on_storage_error<T>(
    path: &Path,
    result: EntryResult<T>,
    prepare: impl FnOnce() -> EntryResult<Pending>,
) -> EntryResult<T> {
    result.map_err(|error| {
        if !ody_evidence_db::development_trace::can_defer_observation(error.as_ref()) {
            return error;
        }
        let saved = (|| -> EntryResult<String> {
            let data = prepare()?;
            let state = path.parent().ok_or("trace state directory missing")?;
            let root = state.parent().ok_or("trace installation root missing")?;
            let install = ProjectCodexHookManager::new(root)?.resolve_dispatch_target()?;
            let id = data.id().to_owned();
            save(state, install.installation_id(), &data)
                .map_err(|e| format!("event {id}: {e}"))?;
            Ok(id)
        })();
        match saved {
            Ok(id) => format!("{error}; retained pending observation {id}").into(),
            Err(e) => format!("{error}; observation retention unconfirmed: {e}").into(),
        }
    })
}

fn directory(state: &Path, installation: &str) -> EntryResult<PathBuf> {
    if installation.len() != 64 || !installation.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid pending observation installation".into());
    }
    Ok(state.join(format!("activity-pending-{installation}")))
}

fn validate_dir(path: &Path) -> EntryResult<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() || path.canonicalize()? != path {
        return Err("invalid pending directory".into());
    }
    #[cfg(unix)]
    if m.mode() & 0o077 != 0
        || m.uid() != fs::metadata(path.parent().ok_or("missing pending parent")?)?.uid()
    {
        return Err("pending directory is not private".into());
    }
    Ok(())
}

fn read_entry(path: &Path) -> EntryResult<(Pending, Vec<u8>)> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.len() > MAX_BYTES {
        return Err("invalid pending observation file".into());
    }
    #[cfg(unix)]
    if m.nlink() != 1
        || m.mode() & 0o077 != 0
        || m.uid() != fs::metadata(path.parent().ok_or("missing pending directory")?)?.uid()
    {
        return Err("pending observation file is not private".into());
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut bytes = Vec::new();
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        let opened = file.metadata()?;
        if (m.dev(), m.ino()) != (opened.dev(), opened.ino()) {
            return Err("pending file changed during open".into());
        }
    }
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("pending file exceeds size limit".into());
    }
    let name = path.file_name().and_then(|s| s.to_str()).ok_or("invalid pending name")?;
    let body = if name.starts_with("request-") {
        let (hash, json) = bytes.split_at_checked(65).ok_or("short pending request")?;
        if hash[64] != b'\n' || hash[..64] != *Sha256Digest::of_payload(json).to_string().as_bytes()
        {
            return Err("pending request content hash differs".into());
        }
        json
    } else {
        bytes.as_slice()
    };
    let data: Pending = serde_json::from_slice(body)?;
    if entry_name(&data, body) != name {
        return Err("pending observation identity or content hash differs".into());
    }
    Ok((data, bytes))
}

fn request_name(id: &str) -> String {
    format!("request-{}.json", Sha256Digest::of_payload(id.as_bytes()))
}

fn entry_name(data: &Pending, bytes: &[u8]) -> String {
    match data {
        Pending::Request(request) => request_name(&request.request_id),
        _ => format!("{}.json", Sha256Digest::of_payload(bytes)),
    }
}

/// A retained request is the first durable snapshot even when a new foreground
/// delivery reaches the database before the background collector has drained it.
pub(in crate::codex_hook_entrypoint) fn first_request(
    root: &Path,
    candidate: &host_observation::ObservationRequest,
) -> EntryResult<Option<host_observation::ObservationRequest>> {
    let dir = directory(&root.join(".xavi"), &candidate.identity.installation_id)?;
    let path = dir.join(request_name(&candidate.request_id));
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        Ok(_) => (),
    }
    validate_dir(&dir)?;
    let owner = File::open(&dir)?;
    FileExt::try_lock_shared(&owner)?;
    if !path.try_exists()? {
        return Ok(None);
    }
    match read_entry(&path)?.0 {
        Pending::Request(saved) if saved.identity == candidate.identity => Ok(Some(saved)),
        _ => Err("retained observation belongs to a different request".into()),
    }
}

fn lock_publication(owner: &File) -> std::io::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
    loop {
        match FileExt::try_lock_exclusive(owner) {
            Err(e) if e.kind() == ErrorKind::WouldBlock && std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(2))
            }
            result => return result,
        }
    }
}

fn save(state: &Path, installation: &str, data: &Pending) -> EntryResult<()> {
    let dir = directory(state, installation)?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    if let Err(e) = builder.create(&dir) {
        if e.kind() != ErrorKind::AlreadyExists {
            return Err(e.into());
        }
    }
    validate_dir(&dir)?;
    let owner = File::open(&dir)?;
    lock_publication(&owner)?;
    let body = serde_json::to_vec(data)?;
    let dest = dir.join(entry_name(data, &body));
    let bytes = if matches!(data, Pending::Request(_)) {
        let mut encoded = format!("{}\n", Sha256Digest::of_payload(&body)).into_bytes();
        encoded.extend_from_slice(&body);
        encoded
    } else {
        body
    };
    let exists = match dest.symlink_metadata() {
        Ok(_) => true,
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    if exists {
        if read_entry(&dest)?.1 != bytes {
            return Err("conflicting pending observation".into());
        }
        return Ok(());
    }
    let mut count = 0;
    let mut size = bytes.len() as u64;
    for item in fs::read_dir(&dir)? {
        let item = item?;
        if item.file_name() == ".staging" {
            continue;
        }
        count += 1;
        size = size.saturating_add(item.metadata()?.len());
    }
    if count >= MAX_FILES || size > MAX_BYTES {
        return Err("pending observation capacity exhausted".into());
    }
    let staging = dir.join(".staging");
    // Only the holder of the directory lock uses this unpublished scratch file.
    match fs::remove_file(&staging) {
        Ok(()) => (),
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&staging)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(staging, dest)?;
    owner.sync_all()?;
    Ok(())
}

pub(in crate::codex_hook_entrypoint) fn recover(
    root: &Path,
    installation: &str,
    budget: impl Fn() -> bool,
) -> EntryResult<()> {
    let dir = directory(&root.join(".xavi"), installation)?;
    if !dir.try_exists()? {
        return Ok(());
    }
    validate_dir(&dir)?;
    let owner = File::open(&dir)?;
    // The caller owns the existing background collector lock. No second consumer
    // removes entries. Producers only publish immutable content-addressed files.
    let mut consumed = 0;
    // A long-lived error for one record must not starve other recoverable records.
    for item in fs::read_dir(&dir)?.take(MAX_FILES + 1) {
        if !budget() {
            break;
        }
        let path = item?.path();
        if path.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let attempt = (|| -> EntryResult<()> {
            let (mut pending, bytes) = read_entry(&path)?;
            consumed += bytes.len() as u64;
            pending.apply(root, installation)?;
            lock_publication(&owner)?;
            let removed = fs::remove_file(&path).and_then(|()| owner.sync_all());
            FileExt::unlock(&owner)?;
            Ok(removed?)
        })();
        if let Err(error) = attempt {
            eprintln!("Ody pending observation {}: {error}", path.display());
            if ody_evidence_db::development_trace::can_defer_observation(error.as_ref()) {
                break;
            }
        }
        if consumed >= MAX_BYTES {
            break;
        }
    }
    Ok(())
}
