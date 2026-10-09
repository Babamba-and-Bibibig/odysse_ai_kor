//! Immutable content-addressed storage for rendered project reports.
//!
//! This adapter stores only already-rendered bytes. It neither renders reports nor decides whether
//! a publication is trusted by canonical or project-history evidence.

mod filesystem;
mod filesystem_helpers;
mod pointer;

#[cfg(test)]
mod tests;

use std::fmt;
use std::path::{Component, Path, PathBuf};

use ody_domain::canonical_evidence::Sha256Digest;
use ody_domain::project_history::Stage9ArtifactSetV1;

use crate::project_profile::{
    ProjectProfileError, automatic_project_state_root, ensure_automatic_cycle_html_report_root,
    resolve_automatic_cycle_html_report_root, resolve_existing_report_root_for_read,
};
use crate::project_report_runtime::{
    LoadedProjectReport, ProjectReportDataBundle, ProjectReportPublicationLayout, ProjectReportRuntimeError,
    ProjectReportRuntimeResult, PublishedProjectReport,
};

pub(super) const PUBLICATIONS_DIRECTORY: &str = "publications";
pub(super) const CURRENT_FILE: &str = "current";
pub(super) const INDEX_FILE: &str = "index.html";
pub(super) const MANIFEST_FILE: &str = "manifest.json";
pub(super) const REPORT_DATA_FILE: &str = "report.json";
pub(super) const ASSET_DIRECTORY: &str = "assets";
pub(super) const STYLES_FILE: &str = "styles.css";
pub(super) const SCRIPT_FILE: &str = "app.js";
pub(super) const MAX_INDEX_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
pub(super) const MAX_ASSET_BYTES: usize = 2 * 1024 * 1024;

const PUBLICATION_PREFIX: &str = "publication-v1-";

/// Validated filesystem-safe identifier for one immutable report publication.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProjectReportPublicationId(String);

impl ProjectReportPublicationId {
    /// Builds the v1 identifier directly from a caller-owned publication digest.
    #[must_use]
    pub fn from_digest(digest: Sha256Digest) -> Self {
        Self(format!("{PUBLICATION_PREFIX}{digest}"))
    }

    /// Parses the exact `publication-v1-<64 lowercase hex>` representation.
    ///
    /// # Errors
    ///
    /// Returns an error for any non-canonical or path-unsafe representation.
    pub fn parse(value: &str) -> ProjectReportRuntimeResult<Self> {
        let digest = value.strip_prefix(PUBLICATION_PREFIX).ok_or_else(|| {
            ProjectReportRuntimeError::InvalidInput(
                "publication id must use the publication-v1 prefix".to_owned(),
            )
        })?;
        if digest.len() != 64
            || !digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ProjectReportRuntimeError::InvalidInput(
                "publication id must end in exactly 64 lowercase hexadecimal characters".to_owned(),
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// Returns the canonical directory name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProjectReportPublicationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Existing v1 hash slots and renderer asset version for one report publication.
///
/// For a data-only publication, the index/styles/script slots identify the shared fixed frontend
/// and the historical manifest slot identifies the physical `report.json` bytes. Keeping the five
/// fields stable preserves the existing pointer and `Stage9ArtifactSetV1` encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectReportFileExpectations {
    asset_version: Sha256Digest,
    index_sha256: Sha256Digest,
    manifest_sha256: Sha256Digest,
    styles_sha256: Sha256Digest,
    script_sha256: Sha256Digest,
    layout: Option<ProjectReportPublicationLayout>,
}

impl ProjectReportFileExpectations {
    /// Creates an exact expected-file contract without consulting `manifest.json`.
    #[must_use]
    pub const fn new(
        index_sha256: Sha256Digest,
        manifest_sha256: Sha256Digest,
        styles_sha256: Sha256Digest,
        script_sha256: Sha256Digest,
        asset_version: Sha256Digest,
    ) -> Self {
        Self {
            asset_version,
            index_sha256,
            manifest_sha256,
            styles_sha256,
            script_sha256,
            layout: None,
        }
    }

    /// Creates an exact data-only contract for a physical `report.json` publication.
    #[must_use]
    pub const fn data_only(
        shell_sha256: Sha256Digest,
        report_data_sha256: Sha256Digest,
        styles_sha256: Sha256Digest,
        script_sha256: Sha256Digest,
        asset_version: Sha256Digest,
    ) -> Self {
        Self {
            asset_version,
            index_sha256: shell_sha256,
            manifest_sha256: report_data_sha256,
            styles_sha256,
            script_sha256,
            layout: Some(ProjectReportPublicationLayout::DataOnly),
        }
    }

    /// Creates an exact read-only compatibility contract for a historical four-file publication.
    #[must_use]
    pub const fn legacy_bundled(
        index_sha256: Sha256Digest,
        manifest_sha256: Sha256Digest,
        styles_sha256: Sha256Digest,
        script_sha256: Sha256Digest,
        asset_version: Sha256Digest,
    ) -> Self {
        Self {
            asset_version,
            index_sha256,
            manifest_sha256,
            styles_sha256,
            script_sha256,
            layout: Some(ProjectReportPublicationLayout::LegacyBundled),
        }
    }

    /// Computes the exact contract for an already validated data-only bundle.
    #[must_use]
    pub fn from_data_bundle(bundle: &ProjectReportDataBundle<'_>) -> Self {
        Self::data_only(
            bundle.shell_sha256,
            Sha256Digest::of_payload(bundle.report_json),
            bundle.styles_sha256,
            bundle.script_sha256,
            bundle.asset_version,
        )
    }

    pub(super) fn from_receipt(receipt: &PublishedProjectReport) -> Self {
        match receipt.layout() {
            ProjectReportPublicationLayout::DataOnly => Self::data_only(
                receipt.index_sha256(),
                receipt.manifest_sha256(),
                receipt.styles_sha256(),
                receipt.script_sha256(),
                receipt.asset_version(),
            ),
            ProjectReportPublicationLayout::LegacyBundled => Self::legacy_bundled(
                receipt.index_sha256(),
                receipt.manifest_sha256(),
                receipt.styles_sha256(),
                receipt.script_sha256(),
                receipt.asset_version(),
            ),
        }
    }

    /// Returns the renderer-owned asset version.
    #[must_use]
    pub const fn asset_version(self) -> Sha256Digest {
        self.asset_version
    }

    /// Returns the expected `index.html` hash.
    #[must_use]
    pub const fn index_sha256(self) -> Sha256Digest {
        self.index_sha256
    }

    /// Returns the shared fixed shell hash carried by the existing index hash slot.
    #[must_use]
    pub const fn shell_sha256(self) -> Sha256Digest {
        self.index_sha256
    }

    /// Returns the expected `manifest.json` hash for legacy publications, or `report.json` hash for
    /// data-only publications.
    #[must_use]
    pub const fn manifest_sha256(self) -> Sha256Digest {
        self.manifest_sha256
    }

    /// Returns the expected `assets/styles.css` hash.
    #[must_use]
    pub const fn styles_sha256(self) -> Sha256Digest {
        self.styles_sha256
    }

    /// Returns the expected `assets/app.js` hash.
    #[must_use]
    pub const fn script_sha256(self) -> Sha256Digest {
        self.script_sha256
    }

    pub(super) const fn layout(self) -> Option<ProjectReportPublicationLayout> {
        self.layout
    }

    /// Returns the domain-owned digest of the fixed artifact hashes and asset version.
    #[must_use]
    pub fn artifact_sha256(self) -> Sha256Digest {
        aggregate_artifact_sha256(self)
    }
}

pub(crate) fn aggregate_artifact_sha256(expected: ProjectReportFileExpectations) -> Sha256Digest {
    Stage9ArtifactSetV1::new(
        expected.index_sha256(),
        expected.manifest_sha256(),
        expected.styles_sha256(),
        expected.script_sha256(),
        expected.asset_version(),
    )
    .aggregate_digest()
}

impl PublishedProjectReport {
    /// Reads the exact receipt's files once, retaining the verified bytes for HTTP serving.
    pub fn load_for_serving(&self) -> ProjectReportRuntimeResult<LoadedProjectReport> {
        let publication_id = ProjectReportPublicationId::parse(self.publication_id().ok_or_else(|| {
            ProjectReportRuntimeError::InvalidInput("report receipt lacks publication identity".to_owned())
        })?)?;
        filesystem::read_publication(self.root(), &publication_id, ProjectReportFileExpectations::from_receipt(self))
    }

    /// Returns the content-addressed publication id, or `None` for the temporary legacy publisher.
    #[must_use]
    pub fn publication_id(&self) -> Option<&str> {
        self.publication_id.as_deref()
    }

    /// Returns the ordered aggregate artifact digest.
    #[must_use]
    pub const fn artifact_sha256(&self) -> Sha256Digest {
        self.artifact_sha256
    }

    /// Returns the exact verified `index.html` path.
    #[must_use]
    pub fn index_path(&self) -> PathBuf {
        self.root.join(INDEX_FILE)
    }

    /// Returns the exact verified `manifest.json` path.
    #[must_use]
    pub fn manifest_path(&self) -> PathBuf {
        self.root.join(MANIFEST_FILE)
    }

    /// Returns the exact verified `assets/styles.css` path.
    #[must_use]
    pub fn styles_path(&self) -> PathBuf {
        self.root.join(ASSET_DIRECTORY).join(STYLES_FILE)
    }

    /// Returns the exact verified `assets/app.js` path.
    #[must_use]
    pub fn script_path(&self) -> PathBuf {
        self.root.join(ASSET_DIRECTORY).join(SCRIPT_FILE)
    }
}

/// Automatic project/session/cycle report store and cycle-local atomic `current` pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentAddressedProjectReportStore {
    project_state_root: PathBuf,
    report_root: Option<PathBuf>,
}

impl ContentAddressedProjectReportStore {
    /// Opens the automatic project scope without creating report state.
    ///
    /// This unscoped form exists for project-overview inspection. Mutation and `current` access
    /// require [`Self::for_cycle`] or [`Self::open_cycle`].
    ///
    /// # Errors
    ///
    /// Returns an error unless the canonical `BootstrapRoot/project` basename is path-safe.
    pub fn new(bootstrap_root: impl AsRef<Path>) -> ProjectReportRuntimeResult<Self> {
        let project_state_root =
            automatic_project_state_root(bootstrap_root).map_err(project_profile_error)?;
        Ok(Self { project_state_root, report_root: None })
    }

    /// Creates or exactly reuses one automatic session/cycle report root for Stage 9 preparation.
    pub fn for_cycle(
        bootstrap_root: impl AsRef<Path>,
        project_root: impl AsRef<Path>,
        runtime_session_id: &str,
        triggering_cycle_id: &str,
    ) -> ProjectReportRuntimeResult<Self> {
        let project_state_root =
            automatic_project_state_root(bootstrap_root.as_ref()).map_err(project_profile_error)?;
        let report_root = ensure_automatic_cycle_html_report_root(
            bootstrap_root,
            project_root,
            runtime_session_id,
            triggering_cycle_id,
        )
        .map_err(project_profile_error)?;
        Ok(Self { project_state_root, report_root: Some(report_root) })
    }

    /// Opens one existing automatic session/cycle report root without mutation.
    pub fn open_cycle(
        bootstrap_root: impl AsRef<Path>,
        project_root: impl AsRef<Path>,
        runtime_session_id: &str,
        triggering_cycle_id: &str,
    ) -> ProjectReportRuntimeResult<Self> {
        let project_state_root =
            automatic_project_state_root(bootstrap_root.as_ref()).map_err(project_profile_error)?;
        let report_root = resolve_automatic_cycle_html_report_root(
            bootstrap_root,
            project_root,
            runtime_session_id,
            triggering_cycle_id,
        )
        .map_err(project_profile_error)?;
        Ok(Self { project_state_root, report_root: Some(report_root) })
    }

    /// Reopens the exact cycle store that owns a verified publication receipt.
    pub fn from_published(
        bootstrap_root: impl AsRef<Path>,
        published: &PublishedProjectReport,
    ) -> ProjectReportRuntimeResult<Self> {
        let bootstrap_root = bootstrap_root.as_ref();
        let project_state_root =
            automatic_project_state_root(bootstrap_root).map_err(project_profile_error)?;
        let report_root = published.root().parent().and_then(Path::parent).ok_or_else(|| {
            ProjectReportRuntimeError::UnsafePath(
                "publication receipt has no enclosing html-report root".to_owned(),
            )
        })?;
        let relative = report_root.strip_prefix(&project_state_root).map_err(|_| {
            ProjectReportRuntimeError::UnsafePath(
                "publication receipt is outside the automatic project state root".to_owned(),
            )
        })?;
        let components = relative.components().collect::<Vec<_>>();
        let [
            Component::Normal(sessions),
            Component::Normal(runtime_session_id),
            Component::Normal(cycles),
            Component::Normal(triggering_cycle_id),
            Component::Normal(html_report),
        ] = components.as_slice()
        else {
            return Err(ProjectReportRuntimeError::UnsafePath(
                "publication receipt does not have the automatic session/cycle hierarchy"
                    .to_owned(),
            ));
        };
        if *sessions != "sessions" || *cycles != "cycles" || *html_report != "html-report" {
            return Err(ProjectReportRuntimeError::UnsafePath(
                "publication receipt does not have the automatic session/cycle hierarchy"
                    .to_owned(),
            ));
        }
        let runtime_session_id = runtime_session_id.to_str().ok_or_else(|| {
            ProjectReportRuntimeError::UnsafePath(
                "publication session identity is not valid UTF-8".to_owned(),
            )
        })?;
        let triggering_cycle_id = triggering_cycle_id.to_str().ok_or_else(|| {
            ProjectReportRuntimeError::UnsafePath(
                "publication cycle identity is not valid UTF-8".to_owned(),
            )
        })?;
        Self::open_cycle(
            bootstrap_root,
            bootstrap_root.join("project"),
            runtime_session_id,
            triggering_cycle_id,
        )
    }

    /// Creates or exactly reuses one immutable content-addressed publication.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe paths, conflicting bytes, or failed exact readback.
    pub fn prepare(
        &self,
        publication_id: &ProjectReportPublicationId,
        bundle: &ProjectReportDataBundle<'_>,
    ) -> ProjectReportRuntimeResult<PublishedProjectReport> {
        filesystem::prepare(self.scoped_report_root()?, publication_id, bundle)
    }

    /// Opens an existing publication using caller-supplied exact hashes, with zero writes.
    ///
    /// # Errors
    ///
    /// Returns an error for missing, partial, extra, symlinked, or drifted content.
    pub fn open_existing(
        &self,
        publication_id: &ProjectReportPublicationId,
        expected: ProjectReportFileExpectations,
    ) -> ProjectReportRuntimeResult<PublishedProjectReport> {
        if let Some(report_root) = &self.report_root {
            filesystem::open_existing(report_root, publication_id, expected)
        } else {
            let report_root =
                filesystem::find_unique_report_root(&self.project_state_root, publication_id)?;
            filesystem::open_existing(&report_root, publication_id, expected)
        }
    }

    /// Opens one exact publication from a caller-supplied historical report root with zero writes.
    ///
    /// The root must be an exact Bootstrap-owned automatic, legacy repository, or validated manual
    /// profile report root. This compatibility boundary does not return a writable store.
    pub fn open_existing_read_only(
        bootstrap_root: impl AsRef<Path>,
        report_root: impl AsRef<Path>,
        publication_id: &ProjectReportPublicationId,
        expected: ProjectReportFileExpectations,
    ) -> ProjectReportRuntimeResult<PublishedProjectReport> {
        let report_root = resolve_existing_report_root_for_read(bootstrap_root, report_root)
            .map_err(project_profile_error)?;
        filesystem::open_existing(&report_root, publication_id, expected)
    }

    /// Atomically promotes a verified receipt through a plain exact-readback pointer file.
    ///
    /// Promoting the exact current receipt is a no-op.
    ///
    /// # Errors
    ///
    /// Returns an error unless the receipt belongs to this store and still verifies exactly.
    pub fn promote_current(
        &self,
        receipt: &PublishedProjectReport,
    ) -> ProjectReportRuntimeResult<()> {
        filesystem::promote_current(self.scoped_report_root()?, receipt)
    }

    /// Loads and verifies the exact publication named by the existing plain pointer, with zero
    /// rendering and zero writes.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing or malformed pointer or any publication drift.
    pub fn load_current(&self) -> ProjectReportRuntimeResult<PublishedProjectReport> {
        filesystem::load_current(self.scoped_report_root()?)
    }

    /// Loads the verified `current` publication and the SHA-256 digest of the exact pointer bytes
    /// that selected it, with zero rendering and zero writes.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing or malformed pointer or any publication drift.
    pub fn load_current_with_pointer_sha256(
        &self,
    ) -> ProjectReportRuntimeResult<(PublishedProjectReport, Sha256Digest)> {
        filesystem::load_current_with_pointer_sha256(self.scoped_report_root()?)
    }

    /// Loads and verifies `current` when it exists, without rendering or writing.
    ///
    /// # Errors
    ///
    /// Returns an error for every condition except an absent `current` pointer, including malformed
    /// pointers, unsafe entries, and publication drift.
    pub fn load_current_if_present(
        &self,
    ) -> ProjectReportRuntimeResult<Option<PublishedProjectReport>> {
        filesystem::load_current_if_present(self.scoped_report_root()?)
    }

    /// Loads the verified `current` publication and exact pointer digest when the pointer exists.
    ///
    /// # Errors
    ///
    /// Returns an error for every condition except an absent `current` pointer, including malformed
    /// pointers, unsafe entries, and publication drift.
    pub fn load_current_with_pointer_sha256_if_present(
        &self,
    ) -> ProjectReportRuntimeResult<Option<(PublishedProjectReport, Sha256Digest)>> {
        filesystem::load_current_with_pointer_sha256_if_present(self.scoped_report_root()?)
    }

    /// Loads an optional exact `current` publication from a validated historical report root.
    ///
    /// The caller-supplied root is accepted only when it is one exact Bootstrap-owned report
    /// layout. The operation performs no writes and exposes no mutation handle.
    pub fn load_current_with_pointer_sha256_if_present_read_only(
        bootstrap_root: impl AsRef<Path>,
        report_root: impl AsRef<Path>,
    ) -> ProjectReportRuntimeResult<Option<(PublishedProjectReport, Sha256Digest)>> {
        let report_root = resolve_existing_report_root_for_read(bootstrap_root, report_root)
            .map_err(project_profile_error)?;
        filesystem::load_current_with_pointer_sha256_if_present(&report_root)
    }

    /// Publishes the already-validated cycle pointer for subsequent DB-independent serving.
    pub fn promote_project_current(
        &self,
        published: &PublishedProjectReport,
        expected_pointer_sha256: Sha256Digest,
    ) -> ProjectReportRuntimeResult<()> {
        filesystem::promote_project_current(&self.project_state_root, self.scoped_report_root()?,
            published, expected_pointer_sha256)
    }

    /// Reads only selection metadata, optionally verifying its exact cycle membership.
    pub fn project_current_binding(
        &self,
        required_cycle_id: Option<&str>,
    ) -> ProjectReportRuntimeResult<(ProjectReportPublicationId, Sha256Digest)> {
        filesystem::project_current_binding(&self.project_state_root, required_cycle_id)
    }

    /// Loads the project's published selection and retains its verified file bytes.
    pub fn load_project_current_for_serving(&self) -> ProjectReportRuntimeResult<LoadedProjectReport> {
        filesystem::load_project_current(&self.project_state_root)
    }

    /// Loads a cycle-published ID independently of the project current pointer and all DBs.
    pub fn load_named_for_serving(
        &self,
        publication_id: &ProjectReportPublicationId,
    ) -> ProjectReportRuntimeResult<Option<LoadedProjectReport>> {
        filesystem::load_named_publication(&self.project_state_root, publication_id)
    }

    fn scoped_report_root(&self) -> ProjectReportRuntimeResult<&Path> {
        self.report_root.as_deref().ok_or_else(|| {
            ProjectReportRuntimeError::InvalidInput(
                "cycle-local report operation requires an exact session and cycle".to_owned(),
            )
        })
    }
}

fn project_profile_error(error: ProjectProfileError) -> ProjectReportRuntimeError {
    match error {
        ProjectProfileError::InvalidInput(message) => {
            ProjectReportRuntimeError::InvalidInput(message)
        }
        ProjectProfileError::UnsafePath(message) => ProjectReportRuntimeError::UnsafePath(message),
        ProjectProfileError::Conflict(message) | ProjectProfileError::Integrity(message) => {
            ProjectReportRuntimeError::Integrity(message)
        }
        ProjectProfileError::Io(error) => ProjectReportRuntimeError::Io(error),
    }
}
