//! Read-only trust reconstruction for current and History-named Stage 9 publications.

use std::error::Error;
use std::path::{Component, Path, PathBuf};

use ody_application::ports::project_history_store::ProjectHistoryReader;
use ody_application::ports::token_ledger_reader::TokenLedgerReadError;
use ody_application::services::canonical_evidence_service::CanonicalPrefixReadService;
use ody_application::services::operational_token_usage_service::{
    OperationalSelectedTokenPartition, OperationalTokenObservation,
    OperationalTokenObservationService,
};
use ody_domain::canonical_close::{ReportArtifactKind, ReportCloseEvidence};
use ody_domain::canonical_evidence::Sha256Digest;
use ody_domain::project_history::{
    CanonicalAnchorV1, ProjectHistoryLifecycleV1, Stage9SnapshotV1,
};
use ody_evidence_db::{CanonicalEvidenceStoreFactory, ProjectHistoryStoreFactory};
use ody_report_runtime::OperationalPublicationTokenUsage;
use ody_report_runtime::codex_rollout_token_reader::CodexRolloutTokenReader;
use ody_report_runtime::content_addressed_report::{
    ContentAddressedProjectReportStore, ProjectReportPublicationId,
};
use ody_report_runtime::project_cycle_catalog_reader::{
    NamedOperationalTokenSelection, ProjectCycleCatalogReader,
};
use ody_report_runtime::project_report_runtime::{
    LoadedProjectReport, OperationalTokenUsageLoad, OperationalTokenUsageTrustFailure,
    PersistentProjectReportSelection, ProjectReportPublicationLayout, PublishedProjectReport,
};

use super::stage9::historical_publication_open_request;

type TrustResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

pub(super) fn load_scoped_operational_token_usage(
    bootstrap_root: &Path,
    project_root: &Path,
    scope: &ody_report_runtime::OperationalTokenScope,
) -> TrustResult<Option<ody_report_runtime::OperationalScopedTokenUsage>> {
    use std::num::NonZeroU64;
    use ody_report_runtime::{OperationalScopedTokenUsage, OperationalTokenScope};
    let lifecycle = read_single_project_lifecycle(bootstrap_root)?;
    let project_id =
        lifecycle.state().registered_project_id().ok_or("token query lacks project identity")?;
    let catalog = ProjectCycleCatalogReader::open(bootstrap_root)?.with_terminal_control_reader(crate::project_report_entrypoint::terminal_control);
    let (cycle_id, segment) = match scope {
        OperationalTokenScope::Cycle(id) => (id.as_str(), None),
        OperationalTokenScope::Segment(id) => {
            let Some(segment) =
                lifecycle.state().segments().iter().find(|segment| segment.segment_id() == id)
            else {
                return Ok(None);
            };
            (segment.logical_cycle_id(), Some(segment))
        }
    };
    if !lifecycle.state().logical_cycles().iter().any(|cycle| cycle.logical_cycle_id() == cycle_id)
    {
        return Ok(None);
    }
    let (selection, range) = catalog.project_cycle_operational_token_selection(
        project_root,
        cycle_id,
        segment.map(|segment| (&lifecycle, segment)),
    )?;
    let selected =
        range.as_ref().and_then(|range| range.2.as_ref()).unwrap_or(selection.selected_scope());
    let mut sessions = Vec::new();
    for request in selection.session_requests() {
        let matching = lifecycle
            .state()
            .formal_sessions()
            .iter()
            .filter(|session| session.runtime_session_id() == request.root_session_id())
            .collect::<Vec<_>>();
        let [session] = matching.as_slice() else {
            return Err("ambiguous token session mapping".into());
        };
        if !lifecycle.state().segments().iter().any(|segment| {
            segment.logical_cycle_id() == cycle_id
                && segment.runtime_session_id() == request.root_session_id()
        }) {
            return Err("unbound token session".into());
        }
        sessions.push((
            request.root_session_id().to_owned(),
            NonZeroU64::new(session.project_session_sequence())
                .ok_or("invalid session sequence")?,
        ));
    }
    let related_cycles = lifecycle
        .state()
        .segments()
        .iter()
        .filter(|segment| {
            segment.logical_cycle_id() != cycle_id
                && sessions.iter().any(|(id, _)| id == segment.runtime_session_id())
        })
        .map(|segment| segment.logical_cycle_id())
        .collect::<std::collections::BTreeSet<_>>();
    let shared_root = catalog.shares_selected_root_turns(
        project_root,
        selected,
        &related_cycles.into_iter().collect::<Vec<_>>(),
    )?;
    let observation = if shared_root {
        OperationalTokenObservation::unavailable_from_source_error(
            TokenLedgerReadError::source_ambiguous(),
        )
    } else {
        match operational_token_reader() {
            Ok(reader) => match range.as_ref() {
                Some((_, _, None, Some(windows))) => {
                    OperationalTokenObservation::from_segment_snapshot(
                        selected,
                        reader.read_segment_token_attributions(
                            &bootstrap_root.join(".xavi/cycles").join(cycle_id),
                            cycle_id,
                            windows,
                        ),
                    )
                }
                Some((_, _, None, None)) => {
                    OperationalTokenObservation::unavailable_from_source_error(
                        TokenLedgerReadError::source_ambiguous(),
                    )
                }
                _ => OperationalTokenObservationService::new(&reader).observe(selected),
            },
            Err(error) => OperationalTokenObservation::unavailable_from_source_error(error),
        }
    };
    let roles = observation
        .selected()
        .as_ref()
        .ok()
        .map(|value| value.roles().iter().map(|(role, _)| *role).collect::<Vec<_>>())
        .unwrap_or_else(|| {
            selected
                .bindings()
                .iter()
                .filter_map(|binding| match binding.partition() {
                    OperationalSelectedTokenPartition::Role(role) => Some(role),
                    _ => None,
                })
                .collect()
        });
    if let (Some(segment), Some((entry, end, _, _))) = (segment, range.as_ref()) {
        let (_, sequence) = sessions
            .iter()
            .find(|(id, _)| id == segment.runtime_session_id())
            .ok_or("missing segment session")?;
        return Ok(Some(OperationalScopedTokenUsage::from_segment(
            project_id,
            segment.segment_id(),
            cycle_id,
            *sequence,
            entry,
            end,
            selected.cutoff(),
            roles,
            &observation,
            observation_time_ms()?,
        )?));
    }
    Ok(Some(OperationalScopedTokenUsage::from_cycle(
        project_id,
        cycle_id,
        selected.cutoff(),
        &sessions,
        roles,
        &observation,
        observation_time_ms()?,
    )?))
}

fn observation_time_ms() -> TrustResult<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

pub(super) fn load_cycle_progress(
    bootstrap_root: &Path,
    project_root: &Path,
    cycle_id: &str,
) -> TrustResult<Option<Vec<u8>>> {
    let lifecycle = read_single_project_lifecycle(bootstrap_root)?;
    let Some(cycle) = lifecycle
        .state()
        .logical_cycles()
        .iter()
        .find(|cycle| cycle.logical_cycle_id() == cycle_id)
    else {
        return Ok(None);
    };
    let project_id = lifecycle
        .state()
        .registered_project_id()
        .ok_or("cycle progress has no registered project")?;
    let sequence = std::num::NonZeroU64::new(cycle.project_cycle_sequence())
        .ok_or("cycle progress sequence is zero")?;
    let published = lifecycle
        .stage9_snapshots()
        .iter()
        .any(|snapshot| snapshot.triggering_cycle_id() == cycle_id);
    Ok(Some(
        ProjectCycleCatalogReader::open(bootstrap_root)?.with_terminal_control_reader(crate::project_report_entrypoint::terminal_control)
            .with_evidence_payload_filter(
                ody_project_system::codex_return_source::filtered_evidence_payload,
            )
            .read_cycle_progress(project_root, project_id, cycle_id, sequence, published)?,
    ))
}

/// Exact current publication after filesystem, project-history, and canonical-anchor validation.
pub(super) struct TrustedProjectReport {
    pub(super) published: PublishedProjectReport,
}

struct TrustedNamedPublication {
    lifecycle: ProjectHistoryLifecycleV1,
    snapshot: Stage9SnapshotV1,
}

struct TrustedOperationalTokenContext {
    selection: NamedOperationalTokenSelection,
    project_id: String,
}

/// Selects completed report files without opening canonical or Project History storage.
pub(super) fn load_for_serving(
    bootstrap_root: &Path,
    selection: &PersistentProjectReportSelection,
) -> TrustResult<Option<LoadedProjectReport>> {
    let store = ContentAddressedProjectReportStore::new(bootstrap_root)?;
    Ok(match selection {
        PersistentProjectReportSelection::Current => {
            Some(store.load_project_current_for_serving()?)
        }
        PersistentProjectReportSelection::Publication(id) => {
            store.load_named_for_serving(&ProjectReportPublicationId::parse(id)?)?
        }
    })
}

/// Loads the latest trusted publication and the digest of its exact selecting pointer bytes.
pub(super) fn load_current_with_pointer_sha256(
    bootstrap_root: &Path,
    project_root: &Path,
    required_cycle_id: Option<&str>,
) -> TrustResult<(TrustedProjectReport, Sha256Digest)> {
    match load_current_with_pointer_sha256_if_present(
        bootstrap_root,
        project_root,
        required_cycle_id,
    )? {
        Some(current) => Ok(current),
        None => Err("trusted report current pointer is absent".into()),
    }
}

/// Loads and fully validates current only when the connected-project pointer exists.
pub(super) fn load_current_with_pointer_sha256_if_present(
    bootstrap_root: &Path,
    project_root: &Path,
    required_cycle_id: Option<&str>,
) -> TrustResult<Option<(TrustedProjectReport, Sha256Digest)>> {
    let lifecycle = read_single_project_lifecycle(bootstrap_root)?;
    let snapshot = match required_cycle_id {
        Some(cycle_id) => lifecycle
            .stage9_snapshots()
            .iter()
            .rev()
            .find(|snapshot| snapshot.triggering_cycle_id() == cycle_id),
        None => lifecycle.stage9_snapshots().last(),
    };
    let Some(snapshot) = snapshot.cloned() else {
        return Ok(None);
    };
    let report_close = validate_snapshot_evidence(bootstrap_root, project_root, &snapshot)?;
    let request = historical_publication_open_request(
        bootstrap_root,
        &report_close,
        snapshot.artifact_set(),
    )?;
    let Some((published, pointer_sha256)) =
        ContentAddressedProjectReportStore::load_current_with_pointer_sha256_if_present_read_only(
            bootstrap_root,
            &request.report_root,
        )?
    else {
        return Ok(None);
    };
    let trusted = validate_trusted_receipt(&snapshot, published, &report_close)?;
    Ok(Some((trusted, pointer_sha256)))
}

/// Loads one trusted named publication and projects its operational token observation read-only.
pub(super) fn load_operational_token_usage(
    bootstrap_root: &Path,
    project_root: &Path,
    publication_id: &str,
) -> OperationalTokenUsageLoad {
    load_operational_token_usage_with(
        || load_trusted_operational_token_context(bootstrap_root, project_root, publication_id),
        observe_trusted_operational_token_usage,
    )
}

fn load_operational_token_usage_with<C>(
    load_context: impl FnOnce() -> TrustResult<Option<C>>,
    observe: impl FnOnce(C) -> TrustResult<OperationalPublicationTokenUsage>,
) -> OperationalTokenUsageLoad {
    match load_context() {
        Ok(Some(context)) => match observe(context) {
            Ok(usage) => OperationalTokenUsageLoad::Trusted(usage),
            Err(_) => OperationalTokenUsageLoad::TrustFailure(
                OperationalTokenUsageTrustFailure::Integrity,
            ),
        },
        Ok(None) => OperationalTokenUsageLoad::NotFound,
        Err(_) => {
            OperationalTokenUsageLoad::TrustFailure(OperationalTokenUsageTrustFailure::Integrity)
        }
    }
}

fn load_trusted_operational_token_context(
    bootstrap_root: &Path,
    project_root: &Path,
    publication_id: &str,
) -> TrustResult<Option<TrustedOperationalTokenContext>> {
    let Some(trusted) = load_named_publication_trust(bootstrap_root, project_root, publication_id)?
    else {
        return Ok(None);
    };

    let catalog = ProjectCycleCatalogReader::open(bootstrap_root)?.with_terminal_control_reader(crate::project_report_entrypoint::terminal_control);
    let selection = catalog.project_named_operational_token_selection(&trusted.snapshot)?;

    Ok(Some(TrustedOperationalTokenContext {
        selection,
        project_id: trusted.lifecycle.first_admission().project_id().to_owned(),
    }))
}

fn observe_trusted_operational_token_usage(
    context: TrustedOperationalTokenContext,
) -> TrustResult<OperationalPublicationTokenUsage> {
    let observation = observe_named_operational_tokens(&context.selection);
    let selected_roles =
        context.selection.selected_scope().bindings().iter().filter_map(|binding| {
            match binding.partition() {
                OperationalSelectedTokenPartition::Orchestra => None,
                OperationalSelectedTokenPartition::Role(role) => Some(role),
            }
        });
    Ok(OperationalPublicationTokenUsage::from_observation(
        context.selection.publication_id(),
        context.project_id.as_str(),
        context.selection.logical_cycle_id(),
        selected_roles,
        &observation,
        observation_time_ms()?,
    )?)
}

fn load_named_publication_trust(
    bootstrap_root: &Path,
    project_root: &Path,
    publication_id: &str,
) -> TrustResult<Option<TrustedNamedPublication>> {
    let publication_id = ProjectReportPublicationId::parse(publication_id)?;
    let lifecycle = read_single_project_lifecycle(bootstrap_root)?;
    let mut matching = lifecycle
        .stage9_snapshots()
        .iter()
        .filter(|snapshot| snapshot.publication_id() == publication_id.as_str());
    let Some(snapshot) = matching.next().cloned() else {
        return Ok(None);
    };
    if matching.next().is_some() {
        return Err("project history contains duplicate Stage 9 publication identities".into());
    }
    let report_close = validate_snapshot_evidence(bootstrap_root, project_root, &snapshot)?;
    let request = historical_publication_open_request(
        bootstrap_root,
        &report_close,
        snapshot.artifact_set(),
    )?;
    if request.publication_id != publication_id {
        return Err("canonical report-close publication differs from requested identity".into());
    }
    let published = ContentAddressedProjectReportStore::open_existing_read_only(
        bootstrap_root,
        &request.report_root,
        &request.publication_id,
        request.expected,
    )?;
    validate_trusted_receipt(&snapshot, published, &report_close)?;
    Ok(Some(TrustedNamedPublication { lifecycle, snapshot }))
}

fn observe_named_operational_tokens(
    selection: &NamedOperationalTokenSelection,
) -> OperationalTokenObservation {
    match operational_token_reader() {
        Ok(reader) => {
            OperationalTokenObservationService::new(&reader).observe(selection.selected_scope())
        }
        Err(error) => OperationalTokenObservation::unavailable_from_source_error(error),
    }
}

pub(crate) fn operational_token_reader() -> Result<CodexRolloutTokenReader, TokenLedgerReadError> {
    official_sessions_root().and_then(CodexRolloutTokenReader::new)
}

fn official_sessions_root() -> Result<PathBuf, TokenLedgerReadError> {
    if let Some(codex_home) = std::env::var_os("CODEX_HOME") {
        return official_sessions_root_from_options(Some(Path::new(&codex_home)), None);
    }
    let home = std::env::var_os("HOME");
    official_sessions_root_from_options(None, home.as_deref().map(Path::new))
}

fn official_sessions_root_from_options(
    codex_home: Option<&Path>,
    home: Option<&Path>,
) -> Result<PathBuf, TokenLedgerReadError> {
    let (root, include_dot_codex) = match codex_home {
        Some(codex_home) => (codex_home, false),
        None => (home.ok_or_else(TokenLedgerReadError::source_unavailable)?, true),
    };
    let root = safe_absolute_environment_root(root)?;
    Ok(if include_dot_codex { root.join(".codex").join("sessions") } else { root.join("sessions") })
}

fn safe_absolute_environment_root(root: &Path) -> Result<PathBuf, TokenLedgerReadError> {
    let text =
        root.as_os_str().to_str().ok_or_else(TokenLedgerReadError::source_unsafe_or_changed)?;
    if text.is_empty() {
        return Err(TokenLedgerReadError::source_unavailable());
    }
    if text.contains('\0')
        || !root.is_absolute()
        || text.split(std::path::MAIN_SEPARATOR).any(|component| matches!(component, "." | ".."))
    {
        return Err(TokenLedgerReadError::source_unsafe_or_changed());
    }
    let mut normal_components = 0_usize;
    for component in root.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {}
            Component::Normal(_) => normal_components += 1,
            Component::CurDir | Component::ParentDir => {
                return Err(TokenLedgerReadError::source_unsafe_or_changed());
            }
        }
    }
    if normal_components == 0 {
        return Err(TokenLedgerReadError::source_unsafe_or_changed());
    }
    Ok(root.to_path_buf())
}

pub(super) fn read_single_project_lifecycle(
    bootstrap_root: &Path,
) -> TrustResult<ProjectHistoryLifecycleV1> {
    let history_path = bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    require_plain_file(&history_path, "project-history database")?;
    let history = ProjectHistoryStoreFactory::new().open_read_only(&history_path)?;
    let project_ids = history.read_project_ids()?;
    let [project_id] = project_ids.as_slice() else {
        return Err("trusted report requires exactly one project-history identity".into());
    };
    Ok(history.read_lifecycle(project_id)?)
}

fn validate_snapshot_evidence(
    bootstrap_root: &Path,
    project_root: &Path,
    snapshot: &Stage9SnapshotV1,
) -> TrustResult<ReportCloseEvidence> {
    ProjectCycleCatalogReader::open(bootstrap_root)?.with_terminal_control_reader(crate::project_report_entrypoint::terminal_control)
        .require_project_root_authority(snapshot.triggering_cycle_id(), project_root)?;
    snapshot.validate_formal_live()?;

    for input in snapshot.inputs() {
        if input.database().cycle_id().is_empty() {
            return Err("publication input has no canonical cycle identity".into());
        }
        verify_anchor(bootstrap_root, input.database().cycle_id(), input.entry_anchor())?;
        verify_anchor(bootstrap_root, input.database().cycle_id(), input.visible_cutoff_anchor())?;
    }
    let report_record = verify_anchor(
        bootstrap_root,
        snapshot.triggering_cycle_id(),
        snapshot.report_close_anchor(),
    )?;
    let report_close = ReportCloseEvidence::decode(report_record.source().payload())?;
    if report_close.cycle_id() != snapshot.triggering_cycle_id() {
        return Err("canonical report-close cycle differs from project history".into());
    }
    let binding =
        report_close.publication().ok_or("trusted report close lacks its publication binding")?;
    if binding.publication_id() != snapshot.publication_id()
        || binding.input_snapshot_hash() != snapshot.input_snapshot_hash()
        || binding.artifact_set_hash() != snapshot.artifact_set().aggregate_digest()
        || binding.asset_version() != snapshot.artifact_set().asset_version()
    {
        return Err(
            "canonical report-close publication binding differs from project history".into()
        );
    }

    Ok(report_close)
}

fn validate_trusted_receipt(
    snapshot: &Stage9SnapshotV1,
    published: PublishedProjectReport,
    report_close: &ReportCloseEvidence,
) -> TrustResult<TrustedProjectReport> {
    if published.publication_id() != Some(snapshot.publication_id())
        || published.index_sha256() != snapshot.artifact_set().index_sha256()
        || published.manifest_sha256() != snapshot.artifact_set().manifest_sha256()
        || published.styles_sha256() != snapshot.artifact_set().styles_sha256()
        || published.script_sha256() != snapshot.artifact_set().script_sha256()
        || published.asset_version() != snapshot.artifact_set().asset_version()
        || published.artifact_sha256() != snapshot.artifact_set().aggregate_digest()
    {
        return Err(
            "report artifact receipt differs from its exact project-history snapshot".into()
        );
    }
    verify_report_artifacts(&published, report_close)?;
    Ok(TrustedProjectReport { published })
}

fn verify_anchor(
    bootstrap_root: &Path,
    cycle_id: &str,
    anchor: &CanonicalAnchorV1,
) -> TrustResult<ody_application::ports::canonical_evidence_store::StoredCanonicalSource> {
    validate_cycle_component(cycle_id)?;
    let database = bootstrap_root.join(".xavi/cycles").join(cycle_id).join("canonical.sqlite3");
    require_plain_file(&database, "canonical database")?;
    let factory = CanonicalEvidenceStoreFactory::new();
    let snapshot = factory.load_snapshot(&database, cycle_id)?;
    let records = snapshot.records();
    let index = usize::try_from(
        anchor.cycle_order().checked_sub(1).ok_or("canonical anchor order must be non-zero")?,
    )?;
    let record = records
        .get(index)
        .filter(|record| {
            record.order().get() == anchor.cycle_order()
                && record.source().record_id() == anchor.record_id()
                && record.source().envelope_hash() == anchor.envelope_hash()
                && record.after_state().digest() == anchor.after_state_hash()
        })
        .ok_or("canonical publication anchor differs from exact ordered readback")?
        .clone();
    let order = record.order();
    let prefix = CanonicalPrefixReadService::new(factory.open_read_only(&database)?).read_prefix(
        cycle_id,
        order,
        anchor.record_id(),
    )?;
    if anchor.prefix_digest_version() != 1 || prefix.digest() != anchor.prefix_digest() {
        return Err(
            "canonical publication anchor prefix digest differs from exact action bytes".into()
        );
    }
    Ok(record)
}

fn verify_report_artifacts(
    published: &PublishedProjectReport,
    report: &ReportCloseEvidence,
) -> TrustResult<()> {
    if published.layout() == ProjectReportPublicationLayout::DataOnly {
        let [artifact] = report.artifacts() else {
            return Err("canonical report-close artifact set is not one report-data file".into());
        };
        let path = published.report_data_path();
        let path = path.to_str().ok_or("trusted report data path is not valid UTF-8")?;
        let hash = published.report_data_sha256();
        if artifact.kind() != ReportArtifactKind::ReportDataJson
            || artifact.location() != path
            || artifact.built_hash() != hash
            || artifact.published_hash() != Some(hash)
            || artifact.readback_hash() != Some(hash)
        {
            return Err("canonical report-close data artifact differs from trusted bytes".into());
        }
        return Ok(());
    }
    let expected = [
        (ReportArtifactKind::IndexHtml, published.index_path(), published.index_sha256()),
        (ReportArtifactKind::ManifestJson, published.manifest_path(), published.manifest_sha256()),
        (ReportArtifactKind::StylesCss, published.styles_path(), published.styles_sha256()),
        (ReportArtifactKind::AppJs, published.script_path(), published.script_sha256()),
    ];
    if report.artifacts().len() != expected.len() {
        return Err("canonical report-close artifact set is not the exact four-file set".into());
    }
    for (kind, path, hash) in expected {
        let path = path.to_str().ok_or("trusted report path is not valid UTF-8")?;
        let artifact = report
            .artifacts()
            .iter()
            .find(|artifact| artifact.kind() == kind)
            .ok_or("canonical report-close lacks one trusted artifact")?;
        if artifact.location() != path
            || artifact.built_hash() != hash
            || artifact.published_hash() != Some(hash)
            || artifact.readback_hash() != Some(hash)
        {
            return Err("canonical report-close artifact differs from current trusted bytes".into());
        }
    }
    Ok(())
}

fn validate_cycle_component(cycle_id: &str) -> TrustResult<()> {
    let mut components = Path::new(cycle_id).components();
    if !matches!(components.next(), Some(Component::Normal(value)) if value == cycle_id)
        || components.next().is_some()
    {
        return Err("canonical cycle identity is not one safe path component".into());
    }
    Ok(())
}

fn require_plain_file(path: &Path, label: &str) -> TrustResult<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(
            format!("{label} is not one regular non-symlink file: {}", path.display()).into()
        );
    }
    Ok(())
}
