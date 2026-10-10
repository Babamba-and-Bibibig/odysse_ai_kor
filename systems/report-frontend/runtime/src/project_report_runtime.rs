//! Shared file bounds and loopback serving for the reusable project report frontend.

use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use ody_domain::canonical_evidence::Sha256Digest;

use crate::operational_token_usage_json::{
    MAX_OPERATIONAL_TOKEN_USAGE_JSON_BYTES, OperationalPublicationTokenUsage,
    OperationalScopedTokenUsage, OperationalTokenScope,
    encode_operational_token_usage_json,
};

const INDEX_FILE: &str = "index.html";
const MANIFEST_FILE: &str = "manifest.json";
const REPORT_DATA_FILE: &str = "report.json";
const SUPPORTED_REPORT_DATA_SCHEMA: &str = "xavi-project-report-data-v1";
#[cfg(test)]
const ASSET_DIRECTORY: &str = "assets";
const STYLES_FILE: &str = "styles.css";
const SCRIPT_FILE: &str = "app.js";
const INDEX_ROUTE: &str = "/index.html";
const FIXED_STYLES_ROUTE: &str = "/frontend/styles.css";
const FIXED_SCRIPT_ROUTE: &str = "/frontend/app.js";
const STYLES_ROUTE: &str = "/assets/styles.css";
const SCRIPT_ROUTE: &str = "/assets/app.js";
const MANIFEST_ROUTE: &str = "/manifest.json";
const REPORT_DATA_ROUTE: &str = "/report.json";
const READINESS_ROUTE: &str = "/api/health";
const STOP_ROUTE_PREFIX: &str = "/api/stop/";
const MAX_INDEX_BYTES: usize = 16 * 1024 * 1024;
const MAX_ASSET_BYTES: usize = 2 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_REQUEST_BODY_BYTES: u64 = 0;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(2);
const SERVER_POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_CONSECUTIVE_ACCEPT_FAILURES: u8 = 16;
const MAX_CONSECUTIVE_CONNECTION_FAILURES: u8 = 64;
const MAX_ACTIVE_CONNECTIONS: usize = 16;

/// Semantic compatibility identity for persistent-worker readiness evidence.
pub const PERSISTENT_REPORT_READINESS_PROTOCOL: &str = "xavi-persistent-report-readiness-v3";

/// Result type for project-report publication and serving.
pub type ProjectReportRuntimeResult<T> = Result<T, ProjectReportRuntimeError>;

/// One immutable report-data file plus the identity of the shared fixed frontend that renders it.
#[derive(Debug, Clone, Copy)]
pub struct ProjectReportDataBundle<'a> {
    pub(crate) report_json: &'a [u8],
    pub(crate) shell_sha256: Sha256Digest,
    pub(crate) styles_sha256: Sha256Digest,
    pub(crate) script_sha256: Sha256Digest,
    pub(crate) asset_version: Sha256Digest,
}

impl<'a> ProjectReportDataBundle<'a> {
    /// Validates and borrows one report-data artifact and its fixed-frontend identity.
    ///
    /// # Errors
    ///
    /// Returns an error when a required file is empty or exceeds its fixed byte limit.
    pub fn new(
        report_json: &'a [u8],
        shell_sha256: Sha256Digest,
        styles_sha256: Sha256Digest,
        script_sha256: Sha256Digest,
        asset_version: Sha256Digest,
    ) -> ProjectReportRuntimeResult<Self> {
        validate_file_bytes(REPORT_DATA_FILE, report_json, None)?;
        Ok(Self { report_json, shell_sha256, styles_sha256, script_sha256, asset_version })
    }
}

/// Borrowed fixed frontend installed once into one persistent report server.
#[derive(Debug, Clone, Copy)]
pub struct FixedProjectReportFrontendBundle<'a> {
    index_html: &'a [u8],
    styles_css: &'a [u8],
    app_js: &'a [u8],
    asset_version: Sha256Digest,
}

impl<'a> FixedProjectReportFrontendBundle<'a> {
    /// Validates the fixed shell and assets before the listener binds.
    ///
    /// # Errors
    ///
    /// Returns an error when any fixed frontend file is empty or exceeds its byte limit.
    pub fn new(
        index_html: &'a [u8],
        styles_css: &'a [u8],
        app_js: &'a [u8],
        asset_version: Sha256Digest,
    ) -> ProjectReportRuntimeResult<Self> {
        validate_file_bytes(INDEX_FILE, index_html, Some(MAX_INDEX_BYTES))?;
        validate_file_bytes(STYLES_FILE, styles_css, Some(MAX_ASSET_BYTES))?;
        validate_file_bytes(SCRIPT_FILE, app_js, Some(MAX_ASSET_BYTES))?;
        Ok(Self { index_html, styles_css, app_js, asset_version })
    }
}

/// Verified physical layout of one immutable publication directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectReportPublicationLayout {
    /// Current layout: the publication contains exactly `report.json`.
    DataOnly,
    /// Read-only compatibility layout containing report-specific HTML, manifest, CSS, and JS.
    LegacyBundled,
}

/// Readback-verified receipt for the currently published project report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedProjectReport {
    pub(crate) root: PathBuf,
    pub(crate) publication_id: Option<String>,
    pub(crate) asset_version: Sha256Digest,
    pub(crate) artifact_sha256: Sha256Digest,
    pub(crate) index_sha256: Sha256Digest,
    pub(crate) manifest_sha256: Sha256Digest,
    pub(crate) styles_sha256: Sha256Digest,
    pub(crate) script_sha256: Sha256Digest,
    pub(crate) layout: ProjectReportPublicationLayout,
}

impl PublishedProjectReport {
    /// Returns the exact verified publication root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the renderer-owned shared asset version.
    #[must_use]
    pub const fn asset_version(&self) -> Sha256Digest {
        self.asset_version
    }

    /// Returns the verified `index.html` digest.
    #[must_use]
    pub const fn index_sha256(&self) -> Sha256Digest {
        self.index_sha256
    }

    /// Returns the verified opaque finalized `manifest.json` digest.
    #[must_use]
    pub const fn manifest_sha256(&self) -> Sha256Digest {
        self.manifest_sha256
    }

    /// Returns the verified `assets/styles.css` digest.
    #[must_use]
    pub const fn styles_sha256(&self) -> Sha256Digest {
        self.styles_sha256
    }

    /// Returns the verified `assets/app.js` digest.
    #[must_use]
    pub const fn script_sha256(&self) -> Sha256Digest {
        self.script_sha256
    }

    /// Returns the verified physical publication layout.
    #[must_use]
    pub const fn layout(&self) -> ProjectReportPublicationLayout {
        self.layout
    }

    /// Returns the exact verified report-data path.
    ///
    /// Data-only publications use `report.json`; legacy publications expose their historical
    /// `manifest.json` as the closest data artifact retained for read compatibility.
    #[must_use]
    pub fn report_data_path(&self) -> PathBuf {
        match self.layout {
            ProjectReportPublicationLayout::DataOnly => self.root.join(REPORT_DATA_FILE),
            ProjectReportPublicationLayout::LegacyBundled => self.root.join(MANIFEST_FILE),
        }
    }

    /// Returns the hash carried by the unchanged manifest hash slot.
    #[must_use]
    pub const fn report_data_sha256(&self) -> Sha256Digest {
        self.manifest_sha256
    }
}

/// Trust selection requested by one persistent report route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistentProjectReportSelection {
    /// The publication selected by the atomic `current` pointer.
    Current,
    /// One exact immutable publication selected by its content-addressed identity.
    Publication(String),
}

type TrustedPublicationLoader = dyn Fn(&PersistentProjectReportSelection) -> Result<Option<LoadedProjectReport>, String>
    + Send
    + Sync
    + 'static;

/// Opaque trust-plane failure returned by the named operational-token loader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalTokenUsageTrustFailure {
    /// The named publication context failed exact trust validation.
    Integrity,
}

/// Exact tri-state returned by the named operational-token loader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationalTokenUsageLoad {
    /// The exact named publication does not exist.
    NotFound,
    /// The named publication is trusted and carries a typed D1 observation.
    Trusted(OperationalPublicationTokenUsage),
    /// The publication trust plane failed without exposing internal detail.
    TrustFailure(OperationalTokenUsageTrustFailure),
}

type OperationalTokenUsageLoader =
    dyn Fn(&str) -> OperationalTokenUsageLoad + Send + Sync + 'static;

enum LoadedOperationalTokenUsageBody {
    NotFound,
    Trusted { publication_id: String, body: Vec<u8> },
    TrustFailure,
}

type OperationalTokenUsageBodyLoader =
    dyn Fn(&str) -> LoadedOperationalTokenUsageBody + Send + Sync + 'static;

#[derive(Debug)]
struct FixedProjectReportFrontend {
    index_html: Vec<u8>,
    styles_css: Vec<u8>,
    app_js: Vec<u8>,
    asset_version: Sha256Digest,
}

impl FixedProjectReportFrontend {
    fn from_bundle(bundle: FixedProjectReportFrontendBundle<'_>) -> Self {
        Self {
            index_html: bundle.index_html.to_vec(),
            styles_css: bundle.styles_css.to_vec(),
            app_js: bundle.app_js.to_vec(),
            asset_version: bundle.asset_version,
        }
    }
}

/// Persistent `IPv4`-loopback server that reloads one History-authorized publication per report
/// request.
type CycleProgressLoader = dyn Fn(&str) -> Result<Option<Vec<u8>>, String> + Send + Sync;
type ScopedTokenLoader = dyn Fn(&OperationalTokenScope) -> Result<Option<OperationalScopedTokenUsage>, String> + Send + Sync;
type ReportEvidenceLoader = dyn Fn(&PersistentProjectReportSelection, &str, u64) -> Result<Option<Vec<u8>>, String> + Send + Sync;

/// Non-expiring loopback server for trusted reports and isolated operational observations.
pub struct PersistentProjectReportServer {
    listener: TcpListener,
    instance_id: Arc<String>,
    executable_sha256: Arc<String>,
    fixed_frontend: Arc<FixedProjectReportFrontend>,
    load_publication: Arc<TrustedPublicationLoader>,
    load_operational_token_usage: Option<Arc<OperationalTokenUsageBodyLoader>>,
    load_cycle_progress: Option<Arc<CycleProgressLoader>>,
    load_scoped_tokens: Option<Arc<ScopedTokenLoader>>,
    load_report_evidence: Option<Arc<ReportEvidenceLoader>>,
    stop_requested: Arc<AtomicBool>,
}

impl PersistentProjectReportServer {
    /// Adds on-demand source reads without changing publication, readiness, or cycle state.
    #[must_use]
    pub fn with_report_evidence_loader<F>(mut self, loader: F) -> Self
    where
        F: Fn(&PersistentProjectReportSelection, &str, u64) -> Result<Option<Vec<u8>>, String> + Send + Sync + 'static,
    {
        self.load_report_evidence = Some(Arc::new(loader));
        self
    }

    /// Adds independent session/cycle token reads; report readiness keeps its existing authority.
    #[must_use]
    pub fn with_scoped_token_loader<F>(mut self, loader: F) -> Self
    where
        F: Fn(&OperationalTokenScope) -> Result<Option<OperationalScopedTokenUsage>, String> + Send + Sync + 'static,
    {
        self.load_scoped_tokens = Some(Arc::new(loader));
        self
    }

    /// Adds the read-only progress route without changing report loading or readiness.
    #[must_use]
    pub fn with_cycle_progress_loader<F>(mut self, loader: F) -> Self
    where
        F: Fn(&str) -> Result<Option<Vec<u8>>, String> + Send + Sync + 'static,
    {
        self.load_cycle_progress = Some(Arc::new(loader));
        self
    }

    /// Binds one non-expiring loopback listener with an exact operational instance identity.
    ///
    /// The loader is invoked for every current or named report request so an atomic `current`
    /// promotion becomes visible on this same listener without a server restart while old named
    /// URLs remain independently loadable. Health proves that this worker can load and serve the
    /// current publication with its bound fixed frontend.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid identity or when the requested loopback port cannot bind.
    pub fn bind<F>(
        instance_id: impl Into<String>,
        port: u16,
        executable_sha256: Sha256Digest,
        fixed_frontend: FixedProjectReportFrontendBundle<'_>,
        load_publication: F,
    ) -> ProjectReportRuntimeResult<Self>
    where
        F: Fn(&PersistentProjectReportSelection) -> Result<Option<LoadedProjectReport>, String>
            + Send
            + Sync
            + 'static,
    {
        Self::bind_common(
            instance_id,
            port,
            executable_sha256,
            fixed_frontend,
            load_publication,
            None,
        )
    }

    /// Binds a persistent report listener with an isolated named operational-token loader.
    ///
    /// The operational loader receives only one exact named publication ID. A trusted value must
    /// return that same ID and pass the deterministic bounded runtime codec before any body can be
    /// served. Report routes and readiness retain their existing loader and behavior.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid identity or when the requested loopback port cannot bind.
    pub fn bind_with_operational_token_usage_loader<F, O>(
        instance_id: impl Into<String>,
        port: u16,
        executable_sha256: Sha256Digest,
        fixed_frontend: FixedProjectReportFrontendBundle<'_>,
        load_publication: F,
        load_operational_token_usage: O,
    ) -> ProjectReportRuntimeResult<Self>
    where
        F: Fn(&PersistentProjectReportSelection) -> Result<Option<LoadedProjectReport>, String>
            + Send
            + Sync
            + 'static,
        O: Fn(&str) -> OperationalTokenUsageLoad + Send + Sync + 'static,
    {
        let load_operational_token_usage: Arc<OperationalTokenUsageLoader> =
            Arc::new(load_operational_token_usage);
        let load_body: Arc<OperationalTokenUsageBodyLoader> = Arc::new(move |publication_id| {
            match load_operational_token_usage(publication_id) {
                OperationalTokenUsageLoad::NotFound => LoadedOperationalTokenUsageBody::NotFound,
                OperationalTokenUsageLoad::TrustFailure(_) => {
                    LoadedOperationalTokenUsageBody::TrustFailure
                }
                OperationalTokenUsageLoad::Trusted(value)
                    if value.publication_id() != publication_id =>
                {
                    LoadedOperationalTokenUsageBody::TrustFailure
                }
                OperationalTokenUsageLoad::Trusted(value) => {
                    match encode_operational_token_usage_json(&value) {
                        Ok(body) => LoadedOperationalTokenUsageBody::Trusted {
                            publication_id: value.publication_id().to_owned(),
                            body,
                        },
                        Err(_) => LoadedOperationalTokenUsageBody::TrustFailure,
                    }
                }
            }
        });
        Self::bind_common(
            instance_id,
            port,
            executable_sha256,
            fixed_frontend,
            load_publication,
            Some(load_body),
        )
    }

    #[cfg(test)]
    fn bind_with_opaque_operational_token_usage_loader<F, O>(
        instance_id: impl Into<String>,
        port: u16,
        executable_sha256: Sha256Digest,
        fixed_frontend: FixedProjectReportFrontendBundle<'_>,
        load_publication: F,
        load_operational_token_usage: O,
    ) -> ProjectReportRuntimeResult<Self>
    where
        F: Fn(&PersistentProjectReportSelection) -> Result<Option<LoadedProjectReport>, String>
            + Send
            + Sync
            + 'static,
        O: Fn(&str) -> LoadedOperationalTokenUsageBody + Send + Sync + 'static,
    {
        let load_body: Arc<OperationalTokenUsageBodyLoader> =
            Arc::new(load_operational_token_usage);
        Self::bind_common(
            instance_id,
            port,
            executable_sha256,
            fixed_frontend,
            load_publication,
            Some(load_body),
        )
    }

    fn bind_common<F>(
        instance_id: impl Into<String>,
        port: u16,
        executable_sha256: Sha256Digest,
        fixed_frontend: FixedProjectReportFrontendBundle<'_>,
        load_publication: F,
        load_operational_token_usage: Option<Arc<OperationalTokenUsageBodyLoader>>,
    ) -> ProjectReportRuntimeResult<Self>
    where
        F: Fn(&PersistentProjectReportSelection) -> Result<Option<LoadedProjectReport>, String>
            + Send
            + Sync
            + 'static,
    {
        let instance_id = instance_id.into();
        if !valid_instance_id(&instance_id) {
            return Err(invalid(
                "persistent report server instance identity must be 32 lowercase hex characters",
            ));
        }
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
        Ok(Self {
            listener,
            instance_id: Arc::new(instance_id),
            executable_sha256: Arc::new(executable_sha256.to_string()),
            fixed_frontend: Arc::new(FixedProjectReportFrontend::from_bundle(fixed_frontend)),
            load_publication: Arc::new(load_publication),
            load_operational_token_usage,
            load_cycle_progress: None,
            load_scoped_tokens: None,
            load_report_evidence: None,
            stop_requested: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns the exact bound `IPv4` loopback address.
    ///
    /// # Errors
    ///
    /// Returns an error if the listener address can no longer be inspected.
    pub fn local_addr(&self) -> ProjectReportRuntimeResult<SocketAddrV4> {
        match self.listener.local_addr()? {
            std::net::SocketAddr::V4(address) if address.ip().is_loopback() => Ok(address),
            _ => Err(integrity("project report server listener is not an IPv4 loopback address")),
        }
    }

    /// Returns the top-level report URL on the persistent listener.
    ///
    /// # Errors
    ///
    /// Returns an error if the bound address cannot be inspected.
    pub fn index_url(&self) -> ProjectReportRuntimeResult<String> {
        Ok(format!("http://{}{INDEX_ROUTE}", self.local_addr()?))
    }

    /// Returns the instance-identifying health URL on the persistent listener.
    ///
    /// # Errors
    ///
    /// Returns an error if the bound address cannot be inspected.
    pub fn readiness_url(&self) -> ProjectReportRuntimeResult<String> {
        Ok(format!("http://{}{READINESS_ROUTE}", self.local_addr()?))
    }

    /// Requires this newly bound worker to load and serve the current trusted publication.
    ///
    /// # Errors
    ///
    /// Returns an error when Current is absent, its loader fails, or its publication and fixed
    /// frontend cannot pass the persistent serving path.
    pub fn require_current_readiness(&self) -> ProjectReportRuntimeResult<()> {
        require_current_readiness(self.load_publication.as_ref(), self.fixed_frontend.as_ref())
    }

    /// Serves until the matching instance-specific cooperative stop request is received.
    ///
    /// Each accepted connection retains the fixed two-second I/O deadline. No wall-clock or idle
    /// lifetime is applied to the listener itself.
    ///
    /// # Errors
    ///
    /// Returns an error for repeated listener/connection I/O failure.
    pub fn run(self) -> ProjectReportRuntimeResult<()> {
        let mut accept_failures = 0_u8;
        let mut connection_failures = 0_u8;
        let mut workers = Vec::with_capacity(MAX_ACTIVE_CONNECTIONS);
        let wake_address = self.local_addr()?;
        while !self.stop_requested.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((mut stream, peer)) => {
                    if self.stop_requested.load(Ordering::Acquire) { break; }
                    reap_finished_connections(&mut workers, &mut connection_failures)?;
                    accept_failures = 0;
                    if !peer.ip().is_loopback() {
                        return Err(integrity(
                            "IPv4 loopback listener accepted a non-loopback peer",
                        ));
                    }
                    stream.set_nonblocking(false)?;
                    let deadline = persistent_connection_deadline(Instant::now())?;
                    if workers.len() >= MAX_ACTIVE_CONNECTIONS {
                        record_connection_result(
                            write_error_response(
                                &mut stream,
                                503,
                                "Service Unavailable",
                                false,
                                None,
                                deadline,
                            )
                            .is_ok(),
                            &mut connection_failures,
                        )?;
                    } else {
                        let instance_id = Arc::clone(&self.instance_id);
                        let executable_sha256 = Arc::clone(&self.executable_sha256);
                        let fixed_frontend = Arc::clone(&self.fixed_frontend);
                        let load_publication = Arc::clone(&self.load_publication);
                        let load_operational_token_usage = self
                            .load_operational_token_usage
                            .as_ref()
                            .map(Arc::clone);
                        let stop_requested = Arc::clone(&self.stop_requested);
                        let load_cycle_progress = self.load_cycle_progress.as_ref().map(Arc::clone);
                        let load_scoped_tokens = self.load_scoped_tokens.as_ref().map(Arc::clone);
                        let load_report_evidence = self.load_report_evidence.as_ref().map(Arc::clone);
                        let worker = thread::Builder::new()
                            .name("ody-project-report-connection".to_owned())
                            .spawn(move || {
                                let result = serve_persistent_connection(
                                    &mut stream,
                                    instance_id.as_str(),
                                    executable_sha256.as_str(),
                                    fixed_frontend.as_ref(),
                                    load_publication.as_ref(),
                                    load_operational_token_usage.as_deref(),
                                    load_cycle_progress.as_deref(),
                                    load_scoped_tokens.as_deref(),
                                    load_report_evidence.as_deref(),
                                    stop_requested.as_ref(),
                                    deadline,
                                );
                                if stop_requested.load(Ordering::Acquire) {
                                    // Wake the blocking accept after the authenticated stop response.
                                    let _ = TcpStream::connect(wake_address);
                                }
                                result
                            })?;
                        workers.push(worker);
                    }
                }
                Err(_) => {
                    accept_failures = accept_failures.saturating_add(1);
                    if accept_failures >= MAX_CONSECUTIVE_ACCEPT_FAILURES {
                        return Err(protocol(
                            "too many consecutive report listener accept failures",
                        ));
                    }
                    thread::sleep(SERVER_POLL_INTERVAL);
                }
            }
        }
        finish_connections(workers, &mut connection_failures)
    }
}

fn require_current_readiness(
    load_publication: &TrustedPublicationLoader,
    _fixed_frontend: &FixedProjectReportFrontend,
) -> ProjectReportRuntimeResult<()> {
    let published = load_publication(&PersistentProjectReportSelection::Current)
        .map_err(|_| integrity("persistent report Current loader failed"))?
        .ok_or_else(|| integrity("persistent report Current publication is unavailable"))?;
    match published.into_served()? {
        ServedProjectReport::DataOnly { .. } => Ok(()),
        ServedProjectReport::LegacyBundled { .. } => {
            Err(integrity("persistent report readiness requires a data-only Current publication"))
        }
    }
}

type ConnectionWorker = thread::JoinHandle<ProjectReportRuntimeResult<()>>;

fn reap_finished_connections(
    workers: &mut Vec<ConnectionWorker>,
    connection_failures: &mut u8,
) -> ProjectReportRuntimeResult<()> {
    let mut index = 0;
    while index < workers.len() {
        if workers[index].is_finished() {
            let worker = workers.swap_remove(index);
            record_connection_worker(worker, connection_failures)?;
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn finish_connections(
    workers: Vec<ConnectionWorker>,
    connection_failures: &mut u8,
) -> ProjectReportRuntimeResult<()> {
    let mut first_error = None;
    for worker in workers {
        if let Err(error) = record_connection_worker(worker, connection_failures) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn record_connection_worker(
    worker: ConnectionWorker,
    connection_failures: &mut u8,
) -> ProjectReportRuntimeResult<()> {
    let result =
        worker.join().map_err(|_| protocol("project report connection worker panicked"))?;
    record_connection_result(result.is_ok(), connection_failures)
}

fn record_connection_result(
    succeeded: bool,
    connection_failures: &mut u8,
) -> ProjectReportRuntimeResult<()> {
    if succeeded {
        *connection_failures = 0;
        return Ok(());
    }
    *connection_failures = connection_failures.saturating_add(1);
    if *connection_failures >= MAX_CONSECUTIVE_CONNECTION_FAILURES {
        return Err(protocol("too many consecutive failed loopback report connections"));
    }
    Ok(())
}

/// A publication receipt and the exact file buffers verified in the same read.
#[derive(Debug)]
pub struct LoadedProjectReport {
    pub(crate) published: PublishedProjectReport,
    pub(crate) files: ServedProjectReport,
}

impl LoadedProjectReport {
    /// Borrows the same verified data bytes served over HTTP; historical bundles have no V1 data.
    ///
    /// # Errors
    /// Returns an error when the stored data schema or producer provenance is invalid.
    pub fn report_json(&self) -> ProjectReportRuntimeResult<Option<&[u8]>> {
        if let ServedProjectReport::DataOnly { report_json } = &self.files {
            require_supported_report_data_provenance(report_json, &self.published)?;
            return Ok(Some(report_json));
        }
        Ok(None)
    }

    /// Returns the metadata verified alongside these bytes.
    #[must_use]
    pub fn published(&self) -> &PublishedProjectReport {
        &self.published
    }

    fn into_served(self) -> ProjectReportRuntimeResult<ServedProjectReport> {
        if let ServedProjectReport::DataOnly { report_json } = &self.files {
            require_supported_report_data_provenance(report_json, &self.published)?;
        }
        Ok(self.files)
    }
}

#[derive(Debug)]
pub(crate) enum ServedProjectReport {
    DataOnly { report_json: Vec<u8> },
    LegacyBundled {
        index_html: Vec<u8>,
        manifest_json: Vec<u8>,
        styles_css: Vec<u8>,
        app_js: Vec<u8>,
        asset_version: Sha256Digest,
    },
}

impl ServedProjectReport {
    fn asset_version(&self, fixed_frontend: &FixedProjectReportFrontend) -> Sha256Digest {
        match self {
            Self::DataOnly { .. } => fixed_frontend.asset_version,
            Self::LegacyBundled { asset_version, .. } => *asset_version,
        }
    }

    fn route<'a>(
        &'a self,
        target: &str,
        fixed_frontend: &'a FixedProjectReportFrontend,
    ) -> Option<(&'static str, &'a [u8])> {
        match self {
            Self::DataOnly { report_json, .. } => match target {
                "/" | INDEX_ROUTE => Some(("text/html; charset=utf-8", &fixed_frontend.index_html)),
                REPORT_DATA_ROUTE => Some(("application/json; charset=utf-8", report_json)),
                STYLES_ROUTE => Some(("text/css; charset=utf-8", &fixed_frontend.styles_css)),
                SCRIPT_ROUTE => {
                    Some(("application/javascript; charset=utf-8", &fixed_frontend.app_js))
                }
                _ => None,
            },
            Self::LegacyBundled { index_html, manifest_json, styles_css, app_js, .. } => {
                match target {
                    "/" | INDEX_ROUTE => Some(("text/html; charset=utf-8", index_html)),
                    MANIFEST_ROUTE => Some(("application/json; charset=utf-8", manifest_json)),
                    STYLES_ROUTE => Some(("text/css; charset=utf-8", styles_css)),
                    SCRIPT_ROUTE => Some(("application/javascript; charset=utf-8", app_js)),
                    _ => None,
                }
            }
        }
    }
}

fn require_supported_report_data_provenance(
    report_json: &[u8],
    published: &PublishedProjectReport,
) -> ProjectReportRuntimeResult<()> {
    #[derive(Deserialize)]
    struct Provenance {
        schema: String,
        frontend: Frontend,
    }
    #[derive(Deserialize)]
    struct Frontend {
        asset_version: String,
        shell_sha256: String,
        styles_sha256: String,
        script_sha256: String,
    }
    let report_json = std::str::from_utf8(report_json)
        .map_err(|_| integrity("data-only report.json is not valid UTF-8"))?;
    let report: Provenance = serde_json::from_str(report_json)
        .map_err(|_| integrity("data-only report.json is not valid JSON or lacks frontend provenance"))?;
    if report.schema != SUPPORTED_REPORT_DATA_SCHEMA {
        return Err(integrity("data-only report.json uses an unsupported schema"));
    }
    for (field, actual, expected) in [
        ("asset_version", report.frontend.asset_version, published.asset_version()),
        ("shell_sha256", report.frontend.shell_sha256, published.index_sha256()),
        ("styles_sha256", report.frontend.styles_sha256, published.styles_sha256()),
        ("script_sha256", report.frontend.script_sha256, published.script_sha256()),
    ] {
        if actual != expected.to_string() {
            return Err(integrity(format!(
                "data-only report.json frontend producer {field} differs from publication metadata"
            )));
        }
    }
    Ok(())
}

#[derive(Debug)]
struct HttpRequest<'a> {
    method: &'a str,
    target: &'a str,
    host: &'a str,
    origin: Option<&'a str>,
}

fn loopback_authority(value: &str, default_port: u16) -> Option<(&str, u16)> {
    let (host, port) = match value.split_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) => {
            (host, port.parse::<u16>().ok()?)
        }
        Some(_) => return None,
        None => (value, default_port),
    };
    (host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")).then_some((host, port))
}

fn allowed_report_origin(request: &HttpRequest<'_>, local_port: u16) -> bool {
    // Native clients may omit the port. Browser origins must match the served authority.
    let Some((host, port)) = loopback_authority(request.host, local_port) else { return false; };
    if port != local_port { return false; }
    match request.origin {
        None => true,
        Some(origin) => origin.strip_prefix("http://")
            .and_then(|value| loopback_authority(value, 80))
            .is_some_and(|(origin_host, origin_port)| {
                host.eq_ignore_ascii_case(origin_host) && port == origin_port
            }),
    }
}

fn serve_persistent_connection(
    stream: &mut TcpStream,
    instance_id: &str,
    executable_sha256: &str,
    fixed_frontend: &FixedProjectReportFrontend,
    load_publication: &TrustedPublicationLoader,
    load_operational_token_usage: Option<&OperationalTokenUsageBodyLoader>,
    load_cycle_progress: Option<&CycleProgressLoader>,
    load_scoped_tokens: Option<&ScopedTokenLoader>,
    load_report_evidence: Option<&ReportEvidenceLoader>,
    stop_requested: &AtomicBool,
    deadline: Instant,
) -> ProjectReportRuntimeResult<()> {
    let header = match read_http_header(stream, deadline) {
        Ok(header) => header,
        Err(HttpHeaderError::TooLarge) => {
            return write_error_response(
                stream,
                431,
                "Request Header Fields Too Large",
                false,
                None,
                deadline,
            );
        }
        Err(HttpHeaderError::Incomplete | HttpHeaderError::Invalid) => {
            return write_error_response(stream, 400, "Bad Request", false, None, deadline);
        }
        Err(HttpHeaderError::Io(error)) => return Err(error.into()),
    };
    let request = match parse_http_request(&header) {
        Ok(request) => request,
        Err(HttpRequestError::BodyTooLarge) => {
            return write_error_response(stream, 413, "Content Too Large", false, None, deadline);
        }
        Err(HttpRequestError::Malformed) => {
            return write_error_response(stream, 400, "Bad Request", false, None, deadline);
        }
    };

    if !allowed_report_origin(&request, stream.local_addr()?.port()) {
        return write_error_response(stream, 403, "Forbidden", request.method == "HEAD", None, deadline);
    }

    let stop_target = format!("{STOP_ROUTE_PREFIX}{instance_id}");
    if request.target == stop_target.as_str() {
        if request.method != "POST" {
            return write_error_response(stream, 405, "Method Not Allowed", false, None, deadline);
        }
        let body = format!("{{\"status\":\"stopping\",\"instance_id\":\"{instance_id}\"}}");
        write_http_response(
            stream,
            (200, "OK"),
            "application/json; charset=utf-8",
            body.as_bytes(),
            false,
            None,
            deadline,
        )?;
        stop_requested.store(true, Ordering::Release);
        return Ok(());
    }

    let head_only = request.method == "HEAD";
    match report_evidence_route(request.target) {
        Err(()) => return write_error_response(stream, 400, "Bad Request", head_only, None, deadline),
        Ok(Some((selection, cycle_id, order))) => {
            if !matches!(request.method, "GET" | "HEAD") {
                return write_error_response(stream, 405, "Method Not Allowed", false,
                    Some("Allow: GET, HEAD\r\n"), deadline);
            }
            let result = load_report_evidence.map_or(Ok(None), |loader| loader(&selection, cycle_id, order));
            let deadline = persistent_connection_deadline(Instant::now())?;
            return match result {
                Ok(Some(body)) => write_http_response(stream, (200, "OK"),
                    "application/json; charset=utf-8", &body, head_only, None, deadline),
                Ok(None) => write_error_response(stream, 404, "Not Found", head_only, None, deadline),
                Err(_) => write_error_response(stream, 503, "Service Unavailable", head_only, None, deadline),
            };
        }
        Ok(None) => {}
    }
    match scoped_token_route(request.target) {
        Err(()) => return write_error_response(stream, 400, "Bad Request", head_only, None, deadline),
        Ok(Some(scope)) => {
            if !matches!(request.method, "GET" | "HEAD") {
                return write_error_response(stream, 405, "Method Not Allowed", false,
                    Some("Allow: GET, HEAD\r\n"), deadline);
            }
            let result = load_scoped_tokens.map_or(Ok(None), |loader| loader(&scope));
            // The socket I/O budget starts when the computed response is ready.
            let deadline = persistent_connection_deadline(Instant::now())?;
            return match result {
                Ok(Some(value)) if value.scope() == &scope => write_http_response(stream,
                    (200, "OK"), "application/json; charset=utf-8", value.body(), head_only, None, deadline),
                Ok(None) => write_error_response(stream, 404, "Not Found", head_only, None, deadline),
                _ => write_error_response(stream, 503, "Service Unavailable", head_only, None, deadline),
            };
        }
        Ok(None) => {}
    }
    if request.target.starts_with("/api/operations/cycles/") {
        let cycle_id = request.target.strip_prefix("/api/operations/cycles/")
            .and_then(|value| value.strip_suffix("/progress.json"));
        let Some(cycle_id) = cycle_id.filter(|value| !value.is_empty()
            && *value != "." && *value != ".."
            && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)))
        else {
            return write_error_response(stream, 400, "Bad Request", head_only, None, deadline);
        };
        if !matches!(request.method, "GET" | "HEAD") {
            return write_error_response(stream, 405, "Method Not Allowed", false,
                Some("Allow: GET, HEAD\r\n"), deadline);
        }
        let result = load_cycle_progress.map_or(Ok(None), |loader| loader(cycle_id));
        let deadline = persistent_connection_deadline(Instant::now())?;
        return match result {
            Ok(Some(body)) => write_http_response(stream, (200, "OK"),
                "application/json; charset=utf-8", &body, head_only, None, deadline),
            Ok(None) => write_error_response(stream, 404, "Not Found", head_only, None, deadline),
            Err(_) => write_error_response(stream, 503, "Service Unavailable", head_only, None, deadline),
        };
    }
    match operational_token_usage_route(request.target) {
        OperationalTokenUsageRoute::Exact(publication_id) => {
            if !matches!(request.method, "GET" | "HEAD") {
                return write_error_response(
                    stream,
                    405,
                    "Method Not Allowed",
                    false,
                    Some("Allow: GET, HEAD\r\n"),
                    deadline,
                );
            }
            return serve_operational_token_usage(
                stream,
                publication_id,
                load_operational_token_usage,
                head_only,
                deadline,
            );
        }
        OperationalTokenUsageRoute::Malformed => {
            return write_error_response(stream, 400, "Bad Request", head_only, None, deadline);
        }
        OperationalTokenUsageRoute::Unrelated => {}
    }
    if !matches!(request.method, "GET" | "HEAD") {
        return write_error_response(
            stream,
            405,
            "Method Not Allowed",
            false,
            Some("Allow: GET, HEAD\r\n"),
            deadline,
        );
    }
    if request.target == READINESS_ROUTE {
        let (status, body) = if require_current_readiness(load_publication, fixed_frontend).is_ok()
        {
            (
                (200, "OK"),
                format!(
                    "{{\"status\":\"ready\",\"protocol\":\"{PERSISTENT_REPORT_READINESS_PROTOCOL}\",\"instance_id\":\"{instance_id}\",\"executable_sha256\":\"{executable_sha256}\",\"frontend_asset_version\":\"{}\"}}",
                    fixed_frontend.asset_version,
                ),
            )
        } else {
            (
                (503, "Service Unavailable"),
                format!(
                    "{{\"status\":\"unavailable\",\"protocol\":\"{PERSISTENT_REPORT_READINESS_PROTOCOL}\",\"instance_id\":\"{instance_id}\",\"executable_sha256\":\"{executable_sha256}\",\"frontend_asset_version\":\"{}\"}}",
                    fixed_frontend.asset_version,
                ),
            )
        };
        return write_http_response(
            stream,
            status,
            "application/json; charset=utf-8",
            body.as_bytes(),
            head_only,
            None,
            deadline,
        );
    }
    let fixed_asset = match request.target {
        FIXED_STYLES_ROUTE => {
            Some(("text/css; charset=utf-8", fixed_frontend.styles_css.as_slice()))
        }
        FIXED_SCRIPT_ROUTE => {
            Some(("application/javascript; charset=utf-8", fixed_frontend.app_js.as_slice()))
        }
        _ => None,
    };
    if let Some((content_type, body)) = fixed_asset {
        return write_http_response(
            stream,
            (200, "OK"),
            content_type,
            body,
            head_only,
            None,
            deadline,
        );
    }
    let route = match persistent_report_route(request.target) {
        Ok(Some(route)) => route,
        Ok(None) => {
            return write_error_response(stream, 404, "Not Found", head_only, None, deadline);
        }
        Err(()) => {
            return write_error_response(stream, 400, "Bad Request", head_only, None, deadline);
        }
    };
    let published = match load_publication(&route.selection) {
        Ok(Some(published)) => published,
        Ok(None)
            if matches!(&route.selection, PersistentProjectReportSelection::Publication(_)) =>
        {
            return write_error_response(stream, 404, "Not Found", head_only, None, deadline);
        }
        Ok(None) | Err(_) => {
            return write_error_response(
                stream,
                503,
                "Service Unavailable",
                head_only,
                None,
                deadline,
            );
        }
    };
    if let PersistentProjectReportSelection::Publication(publication_id) = &route.selection {
        if published.published.publication_id.as_deref() != Some(publication_id.as_str()) {
            return write_error_response(
                stream,
                503,
                "Service Unavailable",
                head_only,
                None,
                deadline,
            );
        }
    }
    let report = match published.into_served() {
        Ok(report) => report,
        Err(_) => {
            return write_error_response(
                stream,
                503,
                "Service Unavailable",
                head_only,
                None,
                deadline,
            );
        }
    };
    if route.asset_version.is_some_and(|version| version != report.asset_version(fixed_frontend).to_string()) {
        return write_error_response(stream, 400, "Bad Request", head_only, None, deadline);
    };
    let Some((content_type, body)) = report.route(route.report_target, fixed_frontend) else {
        return write_error_response(stream, 404, "Not Found", head_only, None, deadline);
    };
    write_http_response(stream, (200, "OK"), content_type, body, head_only, None, deadline)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperationalTokenUsageRoute<'a> {
    Unrelated,
    Malformed,
    Exact(&'a str),
}

fn report_evidence_route(target: &str) -> Result<Option<(PersistentProjectReportSelection, &str, u64)>, ()> {
    let Some(path) = target.strip_prefix("/api/evidence/") else { return Ok(None) };
    let mut parts = path.split('/');
    let selection = match parts.next() {
        Some("current") => PersistentProjectReportSelection::Current,
        Some(id) if valid_publication_id(id) => PersistentProjectReportSelection::Publication(id.to_owned()),
        _ => return Err(()),
    };
    let cycle = parts.next().filter(|value| !value.is_empty() && *value != "." && *value != ".."
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))).ok_or(())?;
    let raw_order = parts.next().and_then(|value| value.strip_suffix(".json")).ok_or(())?;
    let order = raw_order.parse::<u64>().map_err(|_| ())?;
    if order == 0 || order.to_string() != raw_order || parts.next().is_some() { return Err(()) }
    Ok(Some((selection, cycle, order)))
}

fn scoped_token_route(target: &str) -> Result<Option<OperationalTokenScope>, ()> {
    if let Some(value) = target.strip_prefix("/api/operations/segments/") {
        let id = value.strip_suffix("/token-usage.json").filter(|id| {
            id.strip_prefix("segment-v1-").is_some_and(|digest| digest.len() == 64
                && digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        }).ok_or(())?;
        return Ok(Some(OperationalTokenScope::Segment(id.to_owned())));
    }
    if let Some(value) = target.strip_prefix("/api/operations/cycles/") {
        if value.ends_with("/progress.json") { return Ok(None) }
        let id = value.strip_suffix("/token-usage.json").filter(|id| !id.is_empty()
            && *id != "." && *id != ".."
            && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))).ok_or(())?;
        return Ok(Some(OperationalTokenScope::Cycle(id.to_owned())));
    }
    Ok(None)
}

fn operational_token_usage_route(target: &str) -> OperationalTokenUsageRoute<'_> {
    const FAMILY: &str = "/api/operations/publications";
    const SUFFIX: &str = "/token-usage.json";

    if target != FAMILY && !target.starts_with("/api/operations/publications/") {
        return OperationalTokenUsageRoute::Unrelated;
    }
    let Some(named) = target.strip_prefix("/api/operations/publications/") else {
        return OperationalTokenUsageRoute::Malformed;
    };
    let Some(publication_id) = named.strip_suffix(SUFFIX) else {
        return OperationalTokenUsageRoute::Malformed;
    };
    if !valid_publication_id(publication_id) {
        return OperationalTokenUsageRoute::Malformed;
    }
    OperationalTokenUsageRoute::Exact(publication_id)
}

fn serve_operational_token_usage(
    stream: &mut TcpStream,
    requested_publication_id: &str,
    loader: Option<&OperationalTokenUsageBodyLoader>,
    head_only: bool,
    deadline: Instant,
) -> ProjectReportRuntimeResult<()> {
    let Some(loader) = loader else {
        return write_error_response(stream, 404, "Not Found", head_only, None, deadline);
    };
    let result = loader(requested_publication_id);
    let deadline = persistent_connection_deadline(Instant::now())?;
    match result {
        LoadedOperationalTokenUsageBody::NotFound => {
            write_error_response(stream, 404, "Not Found", head_only, None, deadline)
        }
        LoadedOperationalTokenUsageBody::TrustFailure => write_error_response(
            stream,
            503,
            "Service Unavailable",
            head_only,
            None,
            deadline,
        ),
        LoadedOperationalTokenUsageBody::Trusted { publication_id, body }
            if publication_id != requested_publication_id
                || body.len() > MAX_OPERATIONAL_TOKEN_USAGE_JSON_BYTES =>
        {
            write_error_response(
                stream,
                503,
                "Service Unavailable",
                head_only,
                None,
                deadline,
            )
        }
        LoadedOperationalTokenUsageBody::Trusted { body, .. } => write_http_response(
            stream,
            (200, "OK"),
            "application/json; charset=utf-8",
            &body,
            head_only,
            None,
            deadline,
        ),
    }
}

#[derive(Debug)]
struct PersistentReportRoute<'a> {
    selection: PersistentProjectReportSelection,
    report_target: &'static str,
    asset_version: Option<&'a str>,
}

fn persistent_report_route(target: &str) -> Result<Option<PersistentReportRoute<'_>>, ()> {
    let (path, query) = match target.split_once('?') {
        Some((path, query)) if !query.contains('?') => (path, Some(query)),
        Some(_) => return Err(()),
        None => (target, None),
    };
    if is_unsafe_target(path) {
        return Err(());
    }

    let (selection, report_target) = if let Some(named) = path.strip_prefix("/publications/") {
        let (publication_id, artifact_path) = named.split_once('/').ok_or(())?;
        if !valid_publication_id(publication_id) {
            return Err(());
        }
        let report_target = match artifact_path {
            "index.html" => INDEX_ROUTE,
            "manifest.json" => MANIFEST_ROUTE,
            "report.json" => REPORT_DATA_ROUTE,
            "assets/styles.css" => STYLES_ROUTE,
            "assets/app.js" => SCRIPT_ROUTE,
            _ => return Err(()),
        };
        (PersistentProjectReportSelection::Publication(publication_id.to_owned()), report_target)
    } else {
        if path == "/publications" {
            return Err(());
        }
        let report_target = match path {
            "/" | INDEX_ROUTE => INDEX_ROUTE,
            MANIFEST_ROUTE => MANIFEST_ROUTE,
            REPORT_DATA_ROUTE => REPORT_DATA_ROUTE,
            STYLES_ROUTE => STYLES_ROUTE,
            SCRIPT_ROUTE => SCRIPT_ROUTE,
            _ => return Ok(None),
        };
        (PersistentProjectReportSelection::Current, report_target)
    };

    let asset_version = match query {
        Some(query) if matches!(report_target, STYLES_ROUTE | SCRIPT_ROUTE) => {
            Some(query.strip_prefix("v=").filter(|value| !value.is_empty()).ok_or(())?)
        }
        Some(_) => return Err(()),
        None => None,
    };
    Ok(Some(PersistentReportRoute { selection, report_target, asset_version }))
}

fn valid_publication_id(value: &str) -> bool {
    value.strip_prefix("publication-v1-").is_some_and(|digest| {
        digest.len() == 64
            && digest.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    })
}

#[derive(Debug)]
enum HttpHeaderError {
    TooLarge,
    Incomplete,
    Invalid,
    Io(io::Error),
}

fn read_http_header(stream: &mut TcpStream, deadline: Instant) -> Result<Vec<u8>, HttpHeaderError> {
    let mut header = Vec::with_capacity(1024);
    let mut byte = [0_u8; 1];
    loop {
        if header.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(HttpHeaderError::TooLarge);
        }
        let timeout = remaining_timeout(deadline, Instant::now()).map_err(HttpHeaderError::Io)?;
        stream.set_read_timeout(Some(timeout)).map_err(HttpHeaderError::Io)?;
        match stream.read(&mut byte) {
            Ok(0) => return Err(HttpHeaderError::Incomplete),
            Ok(_) => {
                header.push(byte[0]);
                if header.ends_with(b"\r\n\r\n") {
                    return Ok(header);
                }
            }
            Err(error)
                if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) =>
            {
                return Err(HttpHeaderError::Incomplete);
            }
            Err(error) => return Err(HttpHeaderError::Io(error)),
        }
        if header.contains(&0) {
            return Err(HttpHeaderError::Invalid);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpRequestError {
    Malformed,
    BodyTooLarge,
}

fn parse_http_request(header: &[u8]) -> Result<HttpRequest<'_>, HttpRequestError> {
    let request = std::str::from_utf8(header).map_err(|_| HttpRequestError::Malformed)?;
    let mut lines = request.split("\r\n");
    let request_line = lines.next().ok_or(HttpRequestError::Malformed)?;
    let mut fields = request_line.split(' ');
    let method = fields.next().ok_or(HttpRequestError::Malformed)?;
    let target = fields.next().ok_or(HttpRequestError::Malformed)?;
    let version = fields.next().ok_or(HttpRequestError::Malformed)?;
    if method.is_empty()
        || target.is_empty()
        || fields.next().is_some()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return Err(HttpRequestError::Malformed);
    }

    let mut content_length = None;
    let mut host = None;
    let mut origin = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            return Err(HttpRequestError::Malformed);
        }
        let (name, value) = line.split_once(':').ok_or(HttpRequestError::Malformed)?;
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err(HttpRequestError::Malformed);
        }
        let value = value.trim();
        if value.bytes().any(|byte| byte < 0x20 && byte != b'\t') {
            return Err(HttpRequestError::Malformed);
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpRequestError::Malformed);
        }
        if name.eq_ignore_ascii_case("host") {
            if host.replace(value).is_some() || value.is_empty() {
                return Err(HttpRequestError::Malformed);
            }
        }
        if name.eq_ignore_ascii_case("origin") {
            if origin.replace(value).is_some() || value.is_empty() {
                return Err(HttpRequestError::Malformed);
            }
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(HttpRequestError::Malformed);
            }
            content_length = Some(value.parse::<u64>().map_err(|_| HttpRequestError::Malformed)?);
        }
    }
    if content_length.unwrap_or_default() > MAX_REQUEST_BODY_BYTES {
        return Err(HttpRequestError::BodyTooLarge);
    }
    Ok(HttpRequest { method, target, host: host.ok_or(HttpRequestError::Malformed)?, origin })
}

fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn is_unsafe_target(target: &str) -> bool {
    !target.starts_with('/')
        || target.contains(['?', '#', '\\', '\0', '%'])
        || target.contains("..")
        || target.contains("//")
}

fn write_error_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    head_only: bool,
    extra_header: Option<&str>,
    deadline: Instant,
) -> ProjectReportRuntimeResult<()> {
    write_http_response(
        stream,
        (status, reason),
        "text/plain; charset=utf-8",
        reason.as_bytes(),
        head_only,
        extra_header,
        deadline,
    )
}

fn write_http_response(
    stream: &mut TcpStream,
    status: (u16, &str),
    content_type: &str,
    body: &[u8],
    head_only: bool,
    extra_header: Option<&str>,
    deadline: Instant,
) -> ProjectReportRuntimeResult<()> {
    let (status, reason) = status;
    validate_header_value(reason)?;
    validate_header_value(content_type)?;
    if extra_header.is_some_and(|header| header != "Allow: GET, HEAD\r\n") {
        return Err(protocol("invalid static HTTP response header"));
    }
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Length: {}\r\n\
         Content-Type: {content_type}\r\n\
         Cache-Control: no-store\r\n\
         Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         {}\
         Connection: close\r\n\r\n",
        body.len(),
        extra_header.unwrap_or_default()
    );
    write_all_before(stream, header.as_bytes(), deadline)?;
    if !head_only {
        write_all_before(stream, body, deadline)?;
    }
    Ok(())
}

fn persistent_connection_deadline(accepted_at: Instant) -> ProjectReportRuntimeResult<Instant> {
    accepted_at
        .checked_add(CONNECTION_TIMEOUT)
        .ok_or_else(|| invalid("project report connection deadline overflows the monotonic clock"))
}

fn valid_instance_id(value: &str) -> bool {
    value.len() == 32
        && value.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn remaining_timeout(deadline: Instant, now: Instant) -> io::Result<Duration> {
    deadline.checked_duration_since(now).filter(|remaining| !remaining.is_zero()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::TimedOut, "project report connection deadline expired")
    })
}

fn write_all_before(stream: &mut TcpStream, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        let timeout = remaining_timeout(deadline, Instant::now())?;
        stream.set_write_timeout(Some(timeout))?;
        match stream.write(bytes) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write the bounded project report response",
                ));
            }
            Ok(count) => bytes = &bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn validate_header_value(value: &str) -> ProjectReportRuntimeResult<()> {
    if value.is_empty() || value.contains(['\r', '\n', '\0']) {
        return Err(protocol("invalid static HTTP response header value"));
    }
    Ok(())
}

fn validate_file_bytes(
    name: &str,
    bytes: &[u8],
    maximum_bytes: Option<usize>,
) -> ProjectReportRuntimeResult<()> {
    if bytes.is_empty() {
        return Err(invalid(format!("{name}은 비어 있을 수 없습니다")));
    }
    if maximum_bytes.is_some_and(|maximum| bytes.len() > maximum) {
        return Err(invalid(format!("{name} exceeds its byte limit")));
    }
    Ok(())
}

fn invalid(message: impl Into<String>) -> ProjectReportRuntimeError {
    ProjectReportRuntimeError::InvalidInput(message.into())
}

fn integrity(message: impl Into<String>) -> ProjectReportRuntimeError {
    ProjectReportRuntimeError::Integrity(message.into())
}

fn protocol(message: impl Into<String>) -> ProjectReportRuntimeError {
    ProjectReportRuntimeError::Protocol(message.into())
}

/// Failure while publishing or serving a project report.
#[derive(Debug)]
pub enum ProjectReportRuntimeError {
    /// Caller input or bounded configuration was invalid.
    InvalidInput(String),
    /// A path or filesystem entry could escape the repository-owned boundary.
    UnsafePath(String),
    /// Written or loaded bytes failed exact integrity verification.
    Integrity(String),
    /// A bounded `HTTP` or lifecycle invariant was violated.
    Protocol(String),
    /// A filesystem or socket operation failed.
    Io(io::Error),
}

impl fmt::Display for ProjectReportRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(message) => {
                write!(formatter, "invalid project report input: {message}")
            }
            Self::UnsafePath(message) => write!(formatter, "unsafe project report path: {message}"),
            Self::Integrity(message) => {
                write!(formatter, "project report integrity failure: {message}")
            }
            Self::Protocol(message) => {
                write!(formatter, "project report protocol failure: {message}")
            }
            Self::Io(error) => write!(formatter, "project report I/O failure: {error}"),
        }
    }
}

impl std::error::Error for ProjectReportRuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InvalidInput(_)
            | Self::UnsafePath(_)
            | Self::Integrity(_)
            | Self::Protocol(_) => None,
        }
    }
}

impl From<io::Error> for ProjectReportRuntimeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use ody_application::ports::token_ledger_reader::TokenLedgerReadError;
    use ody_application::services::operational_token_usage_service::OperationalTokenObservation;
    use ody_domain::canonical_evidence::CanonicalRole;

    const INSTANCE_ID: &str = "11111111111111111111111111111111";
    const FIXED_INDEX_HTML: &[u8] =
        br#"<!doctype html><link rel="stylesheet" href="/frontend/styles.css"><main id="report"></main><script src="/frontend/app.js"></script>"#;
    const FIXED_STYLES_CSS: &[u8] = b"body { color: #123; }";
    const FIXED_APP_JS: &[u8] = b"globalThis.ODY_FIXED_FRONTEND = true;";
    const TOKEN_PUBLICATION_A: &str =
        "publication-v1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TOKEN_PUBLICATION_B: &str =
        "publication-v1-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const TOKEN_PUBLICATION_C: &str =
        "publication-v1-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn load_report(report: &PublishedProjectReport) -> Result<Option<LoadedProjectReport>, String> {
        report.load_for_serving().map(Some).map_err(|error| error.to_string())
    }

    fn fixed_asset_version() -> Sha256Digest {
        Sha256Digest::of_payload(b"fixed-project-report-frontend-v1")
    }

    fn fixed_executable_sha256() -> Sha256Digest {
        Sha256Digest::of_payload(b"fixed-project-report-worker-v1")
    }

    fn fixed_frontend() -> FixedProjectReportFrontendBundle<'static> {
        FixedProjectReportFrontendBundle::new(
            FIXED_INDEX_HTML,
            FIXED_STYLES_CSS,
            FIXED_APP_JS,
            fixed_asset_version(),
        )
        .expect("fixed frontend fixture must validate")
    }

    fn token_usage_route(publication_id: &str) -> String {
        format!(
            "/api/operations/publications/{publication_id}/token-usage.json"
        )
    }

    fn bind_opaque_token_server<O>(
        report_calls: Arc<AtomicUsize>,
        load_operational_token_usage: O,
    ) -> PersistentProjectReportServer
    where
        O: Fn(&str) -> LoadedOperationalTokenUsageBody + Send + Sync + 'static,
    {
        PersistentProjectReportServer::bind_with_opaque_operational_token_usage_loader(
            INSTANCE_ID,
            0,
            fixed_executable_sha256(),
            fixed_frontend(),
            move |_| {
                report_calls.fetch_add(1, Ordering::SeqCst);
                Err::<Option<LoadedProjectReport>, _>(
                    "operational route must not call the report loader".to_owned(),
                )
            },
            load_operational_token_usage,
        )
        .expect("opaque operational-token listener must bind")
    }

    fn assert_head_parity(get: &TestHttpResponse, head: &TestHttpResponse) {
        assert_eq!(head.status, get.status);
        for name in [
            "Content-Length",
            "Content-Type",
            "Cache-Control",
            "Content-Security-Policy",
            "Referrer-Policy",
            "X-Content-Type-Options",
        ] {
            assert_eq!(head.header(name), get.header(name), "header {name}");
        }
        assert_eq!(
            get.header("Content-Length")
                .expect("GET Content-Length")
                .parse::<usize>()
                .expect("numeric GET Content-Length"),
            get.body.len(),
        );
        assert!(head.body.is_empty());
    }

    fn report_data_json(
        schema: &str,
        report: &str,
        asset_version: Sha256Digest,
        shell_sha256: Sha256Digest,
        styles_sha256: Sha256Digest,
        script_sha256: Sha256Digest,
    ) -> Vec<u8> {
        format!(
            "{{\"schema\":\"{schema}\",\"frontend\":{{\"asset_version\":\"{asset_version}\",\"shell_sha256\":\"{shell_sha256}\",\"styles_sha256\":\"{styles_sha256}\",\"script_sha256\":\"{script_sha256}\"}},\"report\":\"{report}\"}}"
        )
        .into_bytes()
    }

    fn fixed_report_data_json(report: &str) -> Vec<u8> {
        report_data_json(
            SUPPORTED_REPORT_DATA_SCHEMA,
            report,
            fixed_asset_version(),
            Sha256Digest::of_payload(FIXED_INDEX_HTML),
            Sha256Digest::of_payload(FIXED_STYLES_CSS),
            Sha256Digest::of_payload(FIXED_APP_JS),
        )
    }

    fn fixed_report_data_json_with_roadmap(report: &str) -> Vec<u8> {
        let asset_version = fixed_asset_version();
        let shell_sha256 = Sha256Digest::of_payload(FIXED_INDEX_HTML);
        let styles_sha256 = Sha256Digest::of_payload(FIXED_STYLES_CSS);
        let script_sha256 = Sha256Digest::of_payload(FIXED_APP_JS);
        format!(
            "{{\"schema\":\"{SUPPORTED_REPORT_DATA_SCHEMA}\",\"frontend\":{{\"asset_version\":\"{asset_version}\",\"shell_sha256\":\"{shell_sha256}\",\"styles_sha256\":\"{styles_sha256}\",\"script_sha256\":\"{script_sha256}\"}},\"report\":\"{report}\",\"project_roadmap\":{{\"schema\":\"xavi-project-roadmap-v1\",\"cycles\":[]}}}}"
        )
        .into_bytes()
    }

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new(label: &str) -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("test clock must follow the Unix epoch")
                .as_nanos();
            let root = std::env::temp_dir()
                .join(format!("ody-persistent-report-{label}-{}-{unique}", std::process::id()));
            std::fs::create_dir(&root).expect("isolated test root must be created");
            Self(root)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct TestHttpResponse {
        status: String,
        headers: String,
        body: Vec<u8>,
    }

    impl TestHttpResponse {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers.lines().skip(1).find_map(|line| {
                let (observed, value) = line.split_once(':')?;
                observed.eq_ignore_ascii_case(name).then_some(value.trim())
            })
        }
    }

    fn request(address: SocketAddrV4, method: &str, target: &str) -> TestHttpResponse {
        request_with_headers(address, method, target, &format!("Host: 127.0.0.1:{}\r\n", address.port()))
    }

    fn request_with_headers(address: SocketAddrV4, method: &str, target: &str, headers: &str) -> TestHttpResponse {
        let socket = std::net::SocketAddr::V4(address);
        let mut stream = TcpStream::connect_timeout(&socket, Duration::from_secs(2))
            .expect("test client must connect to the bound loopback listener");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("test read timeout must be configured");
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .expect("test write timeout must be configured");
        write!(
            stream,
            "{method} {target} HTTP/1.1\r\n{headers}Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .expect("test request must be written");
        stream.shutdown(std::net::Shutdown::Write).expect("test request write side must close");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).expect("bounded test response must be read");
        let separator = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("test response must contain an HTTP header boundary");
        let header = std::str::from_utf8(&response[..separator])
            .expect("test response header must be UTF-8");
        TestHttpResponse {
            status: header
                .lines()
                .next()
                .expect("test response must contain a status line")
                .to_owned(),
            headers: header.to_owned(),
            body: response[separator + 4..].to_vec(),
        }
    }

    struct TestServer {
        address: SocketAddrV4,
        instance_id: String,
        completion: mpsc::Receiver<ProjectReportRuntimeResult<()>>,
        worker: Option<thread::JoinHandle<()>>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            if let Ok(mut stream) = TcpStream::connect_timeout(&self.address.into(), Duration::from_secs(1)) {
                let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                let _ = write!(stream, "POST /api/stop/{} HTTP/1.1\r\nHost: localhost\r\n\r\n", self.instance_id);
                // Keep the client alive until the stop response is sent; early close can reset TCP on Linux.
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let _ = stream.read_to_end(&mut Vec::new());
            }
            if let Some(worker) = self.worker.take() { let _ = worker.join(); }
        }
    }

    fn spawn_server(server: PersistentProjectReportServer) -> TestServer {
        let address = server.local_addr().unwrap();
        let instance_id = server.instance_id.to_string();
        let (sender, completion) = mpsc::channel();
        let worker = thread::spawn(move || { let _ = sender.send(server.run()); });
        TestServer { address, instance_id, completion, worker: Some(worker) }
    }

    fn stop_server(
        address: SocketAddrV4,
        instance_id: &str,
        completion: TestServer,
    ) {
        let response = request(address, "POST", &format!("/api/stop/{instance_id}"));
        assert_eq!(response.status, "HTTP/1.1 200 OK");
        assert_eq!(
            response.body,
            format!("{{\"status\":\"stopping\",\"instance_id\":\"{instance_id}\"}}").as_bytes()
        );
        completion.completion
            .recv_timeout(Duration::from_secs(3))
            .expect("persistent server must end after exact cooperative stop")
            .expect("persistent server must stop cleanly");
    }

    fn published_report(root: &Path, name: &str, index_html: &[u8]) -> PublishedProjectReport {
        let publication_root = root.join(name);
        let asset_root = publication_root.join(ASSET_DIRECTORY);
        std::fs::create_dir_all(&asset_root).expect("test publication directories must exist");
        let manifest_json = br#"{"test":true}"#;
        let styles_css = b"body { color: black; }";
        let app_js = b"globalThis.ODY_TEST = true;";
        std::fs::write(publication_root.join(INDEX_FILE), index_html)
            .expect("test index must be written");
        std::fs::write(publication_root.join(MANIFEST_FILE), manifest_json)
            .expect("test manifest must be written");
        std::fs::write(asset_root.join(STYLES_FILE), styles_css)
            .expect("test styles must be written");
        std::fs::write(asset_root.join(SCRIPT_FILE), app_js).expect("test script must be written");
        PublishedProjectReport {
            root: publication_root,
            publication_id: Some(name.to_owned()),
            asset_version: Sha256Digest::of_payload(styles_css),
            artifact_sha256: Sha256Digest::of_payload(manifest_json),
            index_sha256: Sha256Digest::of_payload(index_html),
            manifest_sha256: Sha256Digest::of_payload(manifest_json),
            styles_sha256: Sha256Digest::of_payload(styles_css),
            script_sha256: Sha256Digest::of_payload(app_js),
            layout: ProjectReportPublicationLayout::LegacyBundled,
        }
    }

    fn published_data_report(
        root: &Path,
        name: &str,
        report_json: &[u8],
    ) -> PublishedProjectReport {
        let publication_root = root.join(name);
        std::fs::create_dir_all(&publication_root)
            .expect("test data publication directory must exist");
        std::fs::write(publication_root.join(REPORT_DATA_FILE), report_json)
            .expect("test report data must be written");
        let report_data_sha256 = Sha256Digest::of_payload(report_json);
        PublishedProjectReport {
            root: publication_root,
            publication_id: Some(name.to_owned()),
            asset_version: fixed_asset_version(),
            artifact_sha256: report_data_sha256,
            index_sha256: Sha256Digest::of_payload(FIXED_INDEX_HTML),
            manifest_sha256: report_data_sha256,
            styles_sha256: Sha256Digest::of_payload(FIXED_STYLES_CSS),
            script_sha256: Sha256Digest::of_payload(FIXED_APP_JS),
            layout: ProjectReportPublicationLayout::DataOnly,
        }
    }

    #[test]
    fn case6_report_http_rejects_foreign_authority_before_evidence_read_or_stop() {
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let server = PersistentProjectReportServer::bind(INSTANCE_ID, 0,
            fixed_executable_sha256(), fixed_frontend(), |_| Ok(None))
            .unwrap().with_report_evidence_loader(move |_, _, _| {
                observed.fetch_add(1, Ordering::SeqCst);
                Ok(Some(b"{\"text\":\"private audit fixture\"}".to_vec()))
            });
        let address = server.local_addr().unwrap();
        let completion = spawn_server(server);
        let local = format!("127.0.0.1:{}", address.port());
        for (headers, status) in [
            ("Host: attacker.invalid\r\n".to_owned(), "403 Forbidden"),
            ("Host: localhost.attacker.invalid\r\n".to_owned(), "403 Forbidden"),
            (format!("Host: {local}\r\nOrigin: https://attacker.invalid\r\n"), "403 Forbidden"),
            (format!("Host: {local}\r\nOrigin: null\r\n"), "403 Forbidden"),
            (format!("Host: {local}\r\nOrigin: http://127.0.0.1:0\r\n"), "403 Forbidden"),
            ("Host: 127.0.0.1:0\r\n".to_owned(), "403 Forbidden"),
            (String::new(), "400 Bad Request"),
            (format!("Host: {local}\r\nhost: {local}\r\n"), "400 Bad Request"),
            (format!("Host: {local}\r\nOrigin: http://{local}\r\norigin: http://{local}\r\n"), "400 Bad Request"),
        ] {
            let response = request_with_headers(address, "GET", "/api/evidence/current/cycle-one/23.json", &headers);
            assert_eq!(response.status, format!("HTTP/1.1 {status}"), "headers: {headers}");
            assert!(!String::from_utf8_lossy(&response.body).contains("private audit fixture"));
            let stop = request_with_headers(address, "POST", &format!("/api/stop/{INSTANCE_ID}"), &headers);
            assert_eq!(stop.status, format!("HTTP/1.1 {status}"));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let allowed = request(address, "GET", "/api/evidence/current/cycle-one/23.json");
        assert_eq!(allowed.status, "HTTP/1.1 200 OK");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn case6_report_http_accepts_local_browser_and_native_authorities() {
        let server = PersistentProjectReportServer::bind(INSTANCE_ID, 0,
            fixed_executable_sha256(), fixed_frontend(), |_| Ok(None))
            .unwrap().with_report_evidence_loader(|_, _, _| Ok(Some(b"local evidence".to_vec())));
        let address = server.local_addr().unwrap();
        let completion = spawn_server(server);
        for host in [format!("127.0.0.1:{}", address.port()), format!("localhost:{}", address.port()), "localhost".to_owned()] {
            let response = request_with_headers(address, "GET", "/api/evidence/current/cycle-one/23.json", &format!("Host: {host}\r\n"));
            assert_eq!(response.body, b"local evidence");
        }
        for host in [format!("127.0.0.1:{}", address.port()), format!("LOCALHOST:{}", address.port())] {
            let headers = format!("Host: {host}\r\nOrigin: http://{host}\r\n");
            let get = request_with_headers(address, "GET", "/api/evidence/current/cycle-one/23.json", &headers);
            let head = request_with_headers(address, "HEAD", "/api/evidence/current/cycle-one/23.json", &headers);
            assert_eq!(get.status, "HTTP/1.1 200 OK");
            assert_head_parity(&get, &head);
        }
        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn case13_evidence_http_is_read_only_and_independent_of_report_readiness() {
        let root = TestRoot::new("case13-evidence");
        let bytes = fixed_report_data_json("case13");
        let report = published_data_report(root.path(), TOKEN_PUBLICATION_A, &bytes);
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let server = PersistentProjectReportServer::bind(INSTANCE_ID, 0,
            fixed_executable_sha256(), fixed_frontend(), move |_| load_report(&report))
            .unwrap().with_report_evidence_loader(move |selection, cycle, order| {
                observed.fetch_add(1, Ordering::SeqCst);
                assert_eq!(cycle, "cycle-one");
                assert!(matches!(selection, PersistentProjectReportSelection::Current)
                    || *selection == PersistentProjectReportSelection::Publication(TOKEN_PUBLICATION_A.to_owned()));
                match order {
                    23 => Ok(Some(b"{\"text\":\"exact source\"}".to_vec())),
                    24 => Ok(None),
                    _ => Err("isolated read failure".to_owned()),
                }
            });
        let address = server.local_addr().unwrap();
        let completion = spawn_server(server);
        for method in ["GET", "HEAD"] {
            for (order, status) in [(23, "200 OK"), (24, "404 Not Found"), (25, "503 Service Unavailable")] {
                let response = request(address, method, &format!("/api/evidence/current/cycle-one/{order}.json"));
                assert_eq!(response.status, format!("HTTP/1.1 {status}"));
                assert_eq!(response.header("cache-control"), Some("no-store"));
                if method == "HEAD" { assert!(response.body.is_empty()); }
            }
        }
        let named = request(address, "GET", &format!("/api/evidence/{TOKEN_PUBLICATION_A}/cycle-one/23.json"));
        assert_eq!(named.body, b"{\"text\":\"exact source\"}");
        let before = calls.load(Ordering::SeqCst);
        assert_eq!(request(address, "POST", "/api/evidence/current/cycle-one/23.json").status, "HTTP/1.1 405 Method Not Allowed");
        for path in ["/api/evidence/current/../23.json", "/api/evidence/current/cycle-one/0.json",
            "/api/evidence/current/cycle-one/23.json?path=secret", "/api/evidence/bad/cycle-one/23.json"] {
            assert_eq!(request(address, "GET", path).status, "HTTP/1.1 400 Bad Request");
        }
        assert_eq!(calls.load(Ordering::SeqCst), before);
        assert_eq!(request(address, "GET", READINESS_ROUTE).status, "HTTP/1.1 200 OK");
        assert_eq!(request(address, "GET", REPORT_DATA_ROUTE).body, bytes);
        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn supported_data_schema_accepts_historical_producer_with_different_bound_frontend() {
        const CURRENT_ID: &str =
            "publication-v1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let historical_asset_version =
            Sha256Digest::of_payload(b"historical-producer-asset-version");
        let historical_shell_sha256 = Sha256Digest::of_payload(b"historical-producer-shell");
        let historical_styles_sha256 = Sha256Digest::of_payload(b"historical-producer-styles");
        let historical_script_sha256 = Sha256Digest::of_payload(b"historical-producer-script");
        let report_json = report_data_json(
            SUPPORTED_REPORT_DATA_SCHEMA,
            "historical-producer",
            historical_asset_version,
            historical_shell_sha256,
            historical_styles_sha256,
            historical_script_sha256,
        );
        let root = TestRoot::new("historical-producer");
        let mut current = published_data_report(root.path(), CURRENT_ID, &report_json);
        current.asset_version = historical_asset_version;
        current.index_sha256 = historical_shell_sha256;
        current.styles_sha256 = historical_styles_sha256;
        current.script_sha256 = historical_script_sha256;
        assert_ne!(current.asset_version(), fixed_asset_version());

        let server = PersistentProjectReportServer::bind(
            INSTANCE_ID,
            0,
            fixed_executable_sha256(),
            fixed_frontend(),
            move |selection| {
                assert_eq!(selection, &PersistentProjectReportSelection::Current);
                load_report(&current)
            },
        )
        .expect("persistent listener must bind with a newer fixed frontend");
        let address = server.local_addr().expect("bound address must be readable");
        let completion = spawn_server(server);

        let readiness = request(address, "GET", READINESS_ROUTE);
        assert_eq!(readiness.status, "HTTP/1.1 200 OK");
        let served = request(address, "GET", REPORT_DATA_ROUTE);
        assert_eq!(served.status, "HTTP/1.1 200 OK");
        assert_eq!(served.body, report_json);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn fixed_frontend_serves_data_with_or_without_optional_project_roadmap() {
        const OLD_ID: &str =
            "publication-v1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const ROADMAP_ID: &str =
            "publication-v1-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let old_v1 = fixed_report_data_json("old-v1-without-roadmap");
        let with_roadmap = fixed_report_data_json_with_roadmap(&"r".repeat(17 * 1024 * 1024));
        let root = TestRoot::new("optional-project-roadmap");
        let old_publication = published_data_report(root.path(), OLD_ID, &old_v1);
        let roadmap_publication =
            published_data_report(root.path(), ROADMAP_ID, &with_roadmap);

        let server = PersistentProjectReportServer::bind(
            INSTANCE_ID,
            0,
            fixed_executable_sha256(),
            fixed_frontend(),
            move |selection| match selection {
                PersistentProjectReportSelection::Current => load_report(&old_publication),
                PersistentProjectReportSelection::Publication(publication_id)
                    if publication_id == ROADMAP_ID =>
                {
                    load_report(&roadmap_publication)
                }
                PersistentProjectReportSelection::Publication(_) => Ok(None),
            },
        )
        .expect("persistent listener must bind for both v1 report-data shapes");
        let address = server.local_addr().expect("bound address must be readable");
        let completion = spawn_server(server);

        let old_shell = request(address, "GET", INDEX_ROUTE);
        assert_eq!(old_shell.status, "HTTP/1.1 200 OK");
        assert_eq!(old_shell.body, FIXED_INDEX_HTML);
        let old_data = request(address, "GET", REPORT_DATA_ROUTE);
        assert_eq!(old_data.status, "HTTP/1.1 200 OK");
        assert_eq!(old_data.body, old_v1);

        let roadmap_shell =
            request(address, "GET", &format!("/publications/{ROADMAP_ID}/index.html"));
        assert_eq!(roadmap_shell.status, "HTTP/1.1 200 OK");
        assert_eq!(roadmap_shell.body, FIXED_INDEX_HTML);
        let roadmap_data =
            request(address, "GET", &format!("/publications/{ROADMAP_ID}/report.json"));
        assert_eq!(roadmap_data.status, "HTTP/1.1 200 OK");
        assert_eq!(roadmap_data.body, with_roadmap);
        let fixed_script = request(address, "GET", FIXED_SCRIPT_ROUTE);
        assert_eq!(fixed_script.status, "HTTP/1.1 200 OK");
        assert_eq!(fixed_script.body, FIXED_APP_JS);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn data_only_schema_and_producer_provenance_fail_closed() {
        const MALFORMED_ID: &str =
            "publication-v1-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const UNSUPPORTED_ID: &str =
            "publication-v1-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        const MISMATCHED_ID: &str =
            "publication-v1-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        let root = TestRoot::new("schema-provenance-fail-closed");
        let malformed = published_data_report(root.path(), MALFORMED_ID, b"{");
        let unsupported_json = report_data_json(
            "xavi-project-report-data-v2",
            "unsupported",
            fixed_asset_version(),
            Sha256Digest::of_payload(FIXED_INDEX_HTML),
            Sha256Digest::of_payload(FIXED_STYLES_CSS),
            Sha256Digest::of_payload(FIXED_APP_JS),
        );
        let unsupported = published_data_report(root.path(), UNSUPPORTED_ID, &unsupported_json);
        let mismatched_json = report_data_json(
            SUPPORTED_REPORT_DATA_SCHEMA,
            "mismatched",
            Sha256Digest::of_payload(b"mismatched-producer-asset-version"),
            Sha256Digest::of_payload(FIXED_INDEX_HTML),
            Sha256Digest::of_payload(FIXED_STYLES_CSS),
            Sha256Digest::of_payload(FIXED_APP_JS),
        );
        let mismatched = published_data_report(root.path(), MISMATCHED_ID, &mismatched_json);

        let malformed_error = malformed.load_for_serving().and_then(LoadedProjectReport::into_served)
            .expect_err("malformed report data must fail closed");
        assert!(malformed_error.to_string().contains("not valid JSON"));
        let unsupported_error = unsupported.load_for_serving().and_then(LoadedProjectReport::into_served)
            .expect_err("unsupported report schema must fail closed");
        assert!(unsupported_error.to_string().contains("unsupported schema"));
        let mismatched_error = mismatched.load_for_serving().and_then(LoadedProjectReport::into_served)
            .expect_err("producer provenance mismatch must fail closed");
        assert!(mismatched_error.to_string().contains("asset_version"));

        let mut invalid_utf8_json = fixed_report_data_json("payload");
        let offset = invalid_utf8_json.windows(7).position(|bytes| bytes == b"payload").unwrap();
        invalid_utf8_json[offset] = 0xff;
        let invalid_utf8 = published_data_report(root.path(), TOKEN_PUBLICATION_C, &invalid_utf8_json);
        assert!(invalid_utf8.load_for_serving().and_then(LoadedProjectReport::into_served).is_err());
    }

    #[test]
    fn persistent_report_readiness_contract_uses_current_loader_and_serving_path() {
        let loader_calls = Arc::new(AtomicUsize::new(0));
        let observed_calls = Arc::clone(&loader_calls);
        let unavailable_server = PersistentProjectReportServer::bind(
            INSTANCE_ID,
            0,
            fixed_executable_sha256(),
            fixed_frontend(),
            move |_| {
                observed_calls.fetch_add(1, Ordering::SeqCst);
                Err::<Option<LoadedProjectReport>, _>("trusted current unavailable".to_owned())
            },
        )
        .expect("persistent listener must bind");
        assert!(unavailable_server.require_current_readiness().is_err());
        let unavailable_address =
            unavailable_server.local_addr().expect("bound address must be readable");
        let unavailable_completion = spawn_server(unavailable_server);

        let unavailable = request(unavailable_address, "GET", READINESS_ROUTE);
        assert_eq!(unavailable.status, "HTTP/1.1 503 Service Unavailable");
        assert_eq!(
            unavailable.body,
            format!(
                "{{\"status\":\"unavailable\",\"protocol\":\"{PERSISTENT_REPORT_READINESS_PROTOCOL}\",\"instance_id\":\"{INSTANCE_ID}\",\"executable_sha256\":\"{}\",\"frontend_asset_version\":\"{}\"}}",
                fixed_executable_sha256(),
                fixed_asset_version()
            )
            .as_bytes()
        );
        assert_eq!(loader_calls.load(Ordering::SeqCst), 2);
        stop_server(unavailable_address, INSTANCE_ID, unavailable_completion);

        const CURRENT_ID: &str =
            "publication-v1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let report_json = fixed_report_data_json("current");
        let root = TestRoot::new("readiness-contract");
        let current = published_data_report(root.path(), CURRENT_ID, &report_json);
        let loader_calls = Arc::new(AtomicUsize::new(0));
        let observed_calls = Arc::clone(&loader_calls);
        let ready_server = PersistentProjectReportServer::bind(
            INSTANCE_ID,
            0,
            fixed_executable_sha256(),
            fixed_frontend(),
            move |selection| {
                assert_eq!(selection, &PersistentProjectReportSelection::Current);
                observed_calls.fetch_add(1, Ordering::SeqCst);
                load_report(&current)
            },
        )
        .expect("persistent listener must bind");
        ready_server
            .require_current_readiness()
            .expect("newly bound worker must accept valid Current data and fixed frontend");
        let ready_address = ready_server.local_addr().expect("bound address must be readable");
        let ready_completion = spawn_server(ready_server);

        let ready = request(ready_address, "GET", READINESS_ROUTE);
        assert_eq!(ready.status, "HTTP/1.1 200 OK");
        assert_eq!(
            ready.body,
            format!(
                "{{\"status\":\"ready\",\"protocol\":\"{PERSISTENT_REPORT_READINESS_PROTOCOL}\",\"instance_id\":\"{INSTANCE_ID}\",\"executable_sha256\":\"{}\",\"frontend_asset_version\":\"{}\"}}",
                fixed_executable_sha256(),
                fixed_asset_version()
            )
            .as_bytes()
        );
        let fixed_shell = request(ready_address, "GET", INDEX_ROUTE);
        assert_eq!(fixed_shell.status, "HTTP/1.1 200 OK");
        assert_eq!(fixed_shell.body, FIXED_INDEX_HTML);
        let fixed_styles = request(ready_address, "GET", FIXED_STYLES_ROUTE);
        assert_eq!(fixed_styles.status, "HTTP/1.1 200 OK");
        assert_eq!(fixed_styles.body, FIXED_STYLES_CSS);
        let fixed_script = request(ready_address, "GET", FIXED_SCRIPT_ROUTE);
        assert_eq!(fixed_script.status, "HTTP/1.1 200 OK");
        assert_eq!(fixed_script.body, FIXED_APP_JS);
        let report_data = request(ready_address, "GET", REPORT_DATA_ROUTE);
        assert_eq!(report_data.status, "HTTP/1.1 200 OK");
        assert_eq!(report_data.body, report_json);
        assert_eq!(loader_calls.load(Ordering::SeqCst), 4);

        stop_server(ready_address, INSTANCE_ID, ready_completion);
    }

    #[test]
    fn persistent_listener_keeps_fixed_shell_while_current_report_data_promotes() {
        const FIRST_ID: &str =
            "publication-v1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const SECOND_ID: &str =
            "publication-v1-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let first_report_json = fixed_report_data_json("first");
        let second_report_json = fixed_report_data_json("second");

        let root = TestRoot::new("reload");
        let first = published_data_report(root.path(), FIRST_ID, &first_report_json);
        let second = published_data_report(root.path(), SECOND_ID, &second_report_json);
        let loader_calls = Arc::new(AtomicUsize::new(0));
        let observed_calls = Arc::clone(&loader_calls);
        let server = PersistentProjectReportServer::bind(
            INSTANCE_ID,
            0,
            fixed_executable_sha256(),
            fixed_frontend(),
            move |selection| {
                assert_eq!(selection, &PersistentProjectReportSelection::Current);
                let call = observed_calls.fetch_add(1, Ordering::SeqCst);
                load_report(if call < 2 { &first } else { &second })
            },
        )
        .expect("persistent listener must bind");
        let address = server.local_addr().expect("bound address must be readable");
        let completion = spawn_server(server);

        let first_shell = request(address, "GET", INDEX_ROUTE);
        assert_eq!(first_shell.status, "HTTP/1.1 200 OK");
        assert_eq!(first_shell.body, FIXED_INDEX_HTML);
        let first_data = request(address, "GET", REPORT_DATA_ROUTE);
        assert_eq!(first_data.status, "HTTP/1.1 200 OK");
        assert_eq!(first_data.body, first_report_json);

        let second_shell = request(address, "GET", INDEX_ROUTE);
        assert_eq!(second_shell.status, "HTTP/1.1 200 OK");
        assert_eq!(second_shell.body, FIXED_INDEX_HTML);
        assert_eq!(second_shell.body, first_shell.body);
        let second_data = request(address, "GET", REPORT_DATA_ROUTE);
        assert_eq!(second_data.status, "HTTP/1.1 200 OK");
        assert_eq!(second_data.body, second_report_json);
        assert_ne!(second_data.body, first_data.body);
        assert_eq!(loader_calls.load(Ordering::SeqCst), 4);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn persistent_listener_routes_dynamic_current_and_history_authorized_publications() {
        const FIRST_ID: &str =
            "publication-v1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const SECOND_ID: &str =
            "publication-v1-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let root = TestRoot::new("named-routes");
        let first_asset_version = Sha256Digest::of_payload(b"body { color: black; }");
        let first_html = format!(
            "<link rel=\"stylesheet\" href=\"assets/styles.css?v={first_asset_version}\"><p>first</p>"
        );
        let first = published_report(root.path(), FIRST_ID, first_html.as_bytes());
        let second = published_report(root.path(), SECOND_ID, b"<p>second current</p>");
        let current_calls = Arc::new(AtomicUsize::new(0));
        let observed_current_calls = Arc::clone(&current_calls);
        let server = PersistentProjectReportServer::bind(
            INSTANCE_ID,
            0,
            fixed_executable_sha256(),
            fixed_frontend(),
            move |selection| match selection {
                PersistentProjectReportSelection::Current => {
                    let call = observed_current_calls.fetch_add(1, Ordering::SeqCst);
                    load_report(if call == 0 { &first } else { &second })
                }
                PersistentProjectReportSelection::Publication(publication_id)
                    if publication_id == FIRST_ID =>
                {
                    load_report(&first)
                }
                PersistentProjectReportSelection::Publication(_) => Ok(None),
            },
        )
        .expect("persistent listener must bind");
        let address = server.local_addr().expect("bound address must be readable");
        let completion = spawn_server(server);

        let first_current = request(address, "GET", INDEX_ROUTE);
        assert_eq!(first_current.status, "HTTP/1.1 200 OK");
        assert_eq!(first_current.body, first_html.as_bytes());

        let named_index = request(address, "GET", &format!("/publications/{FIRST_ID}/index.html"));
        assert_eq!(named_index.status, "HTTP/1.1 200 OK");
        assert_eq!(named_index.body, first_html.as_bytes());
        let named_relative_asset = request(
            address,
            "GET",
            &format!("/publications/{FIRST_ID}/assets/styles.css?v={first_asset_version}"),
        );
        assert_eq!(named_relative_asset.status, "HTTP/1.1 200 OK");
        assert_eq!(named_relative_asset.body, b"body { color: black; }");

        let promoted_current = request(address, "GET", INDEX_ROUTE);
        assert_eq!(promoted_current.status, "HTTP/1.1 200 OK");
        assert_eq!(promoted_current.body, b"<p>second current</p>");
        let retained_named =
            request(address, "GET", &format!("/publications/{FIRST_ID}/manifest.json"));
        assert_eq!(retained_named.status, "HTTP/1.1 200 OK");
        assert_eq!(retained_named.body, br#"{"test":true}"#);
        assert_eq!(current_calls.load(Ordering::SeqCst), 2);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn persistent_listener_reuses_fixed_frontend_for_distinct_data_and_rejects_data_drift() {
        const FIRST_ID: &str =
            "publication-v1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const SECOND_ID: &str =
            "publication-v1-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let first_report_json = fixed_report_data_json("first");
        let second_report_json = fixed_report_data_json("second");

        let root = TestRoot::new("fixed-frontend-data");
        let first = published_data_report(root.path(), FIRST_ID, &first_report_json);
        let second = published_data_report(root.path(), SECOND_ID, &second_report_json);
        let first_report_path = first.report_data_path();
        assert_eq!(
            std::fs::read_dir(first.root())
                .expect("first publication must be readable")
                .map(|entry| {
                    entry
                        .expect("first publication entry must be readable")
                        .file_name()
                        .into_string()
                        .expect("first publication entry must be UTF-8")
                })
                .collect::<Vec<_>>(),
            [REPORT_DATA_FILE]
        );

        let server = PersistentProjectReportServer::bind(
            INSTANCE_ID,
            0,
            fixed_executable_sha256(),
            fixed_frontend(),
            move |selection| match selection {
                PersistentProjectReportSelection::Current => load_report(&second),
                PersistentProjectReportSelection::Publication(publication_id)
                    if publication_id == FIRST_ID =>
                {
                    load_report(&first)
                }
                PersistentProjectReportSelection::Publication(publication_id)
                    if publication_id == SECOND_ID =>
                {
                    load_report(&second)
                }
                PersistentProjectReportSelection::Publication(_) => Ok(None),
            },
        )
        .expect("persistent fixed-frontend listener must bind");
        let address = server.local_addr().expect("bound address must be readable");
        let completion = spawn_server(server);

        let current_shell = request(address, "GET", INDEX_ROUTE);
        assert_eq!(current_shell.status, "HTTP/1.1 200 OK");
        assert_eq!(current_shell.body, FIXED_INDEX_HTML);
        let named_shell = request(address, "GET", &format!("/publications/{FIRST_ID}/index.html"));
        assert_eq!(named_shell.status, "HTTP/1.1 200 OK");
        assert_eq!(named_shell.body, FIXED_INDEX_HTML);

        let current_data = request(address, "GET", REPORT_DATA_ROUTE);
        assert_eq!(current_data.status, "HTTP/1.1 200 OK");
        assert_eq!(current_data.body, second_report_json);
        let named_data = request(address, "GET", &format!("/publications/{FIRST_ID}/report.json"));
        assert_eq!(named_data.status, "HTTP/1.1 200 OK");
        assert_eq!(named_data.body, first_report_json);

        std::fs::write(&first_report_path, br#"{"report":"tampered"}"#)
            .expect("tampered report data must be written");
        let tampered = request(address, "GET", &format!("/publications/{FIRST_ID}/report.json"));
        assert_eq!(tampered.status, "HTTP/1.1 503 Service Unavailable");

        std::fs::remove_file(&first_report_path).expect("tampered report data must be removed");
        let missing = request(address, "GET", &format!("/publications/{FIRST_ID}/report.json"));
        assert_eq!(missing.status, "HTTP/1.1 503 Service Unavailable");

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn persistent_listener_rejects_unregistered_publication_without_current_fallback() {
        const CURRENT_ID: &str =
            "publication-v1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const UNKNOWN_ID: &str =
            "publication-v1-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        const REGISTERED_BUT_UNAVAILABLE_ID: &str =
            "publication-v1-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

        let root = TestRoot::new("unregistered");
        let current = published_report(root.path(), CURRENT_ID, b"current fallback must not serve");
        let current_calls = Arc::new(AtomicUsize::new(0));
        let observed_current_calls = Arc::clone(&current_calls);
        let named_calls = Arc::new(AtomicUsize::new(0));
        let observed_named_calls = Arc::clone(&named_calls);
        let server = PersistentProjectReportServer::bind(
            INSTANCE_ID,
            0,
            fixed_executable_sha256(),
            fixed_frontend(),
            move |selection| match selection {
                PersistentProjectReportSelection::Current => {
                    observed_current_calls.fetch_add(1, Ordering::SeqCst);
                    load_report(&current)
                }
                PersistentProjectReportSelection::Publication(publication_id) => {
                    observed_named_calls.fetch_add(1, Ordering::SeqCst);
                    if publication_id == UNKNOWN_ID {
                        Ok(None)
                    } else {
                        Err("History-registered publication failed trust verification".to_owned())
                    }
                }
            },
        )
        .expect("persistent listener must bind");
        let address = server.local_addr().expect("bound address must be readable");
        let completion = spawn_server(server);

        let unknown = request(address, "GET", &format!("/publications/{UNKNOWN_ID}/index.html"));
        assert_eq!(unknown.status, "HTTP/1.1 404 Not Found");
        assert_eq!(current_calls.load(Ordering::SeqCst), 0);
        assert_eq!(named_calls.load(Ordering::SeqCst), 1);

        let registered_but_unavailable = request(
            address,
            "GET",
            &format!("/publications/{REGISTERED_BUT_UNAVAILABLE_ID}/index.html"),
        );
        assert_eq!(registered_but_unavailable.status, "HTTP/1.1 503 Service Unavailable");
        assert_eq!(current_calls.load(Ordering::SeqCst), 0);
        assert_eq!(named_calls.load(Ordering::SeqCst), 2);

        let malformed = request(
            address,
            "GET",
            "/publications/publication-v1-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/index.html",
        );
        assert_eq!(malformed.status, "HTTP/1.1 400 Bad Request");
        assert_eq!(current_calls.load(Ordering::SeqCst), 0);
        assert_eq!(named_calls.load(Ordering::SeqCst), 2);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn c21_g2b_path_query_and_missing_loader_fail_without_report_loader() {
        let report_calls = Arc::new(AtomicUsize::new(0));
        let observed_report_calls = Arc::clone(&report_calls);
        let server = PersistentProjectReportServer::bind(
            INSTANCE_ID,
            0,
            fixed_executable_sha256(),
            fixed_frontend(),
            move |_| {
                observed_report_calls.fetch_add(1, Ordering::SeqCst);
                Err::<Option<LoadedProjectReport>, _>("unexpected report load".to_owned())
            },
        )
        .expect("compatibility listener must bind without an operational loader");
        let address = server.local_addr().expect("bound address");
        let completion = spawn_server(server);
        let valid_route = token_usage_route(TOKEN_PUBLICATION_A);

        for malformed in [
            "/api/operations/publications".to_owned(),
            "/api/operations/publications/".to_owned(),
            format!("{valid_route}?latest=true"),
            format!("{valid_route}/extra"),
            "/api/operations/publications/publication-v1-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/token-usage.json".to_owned(),
        ] {
            let response = request(address, "GET", &malformed);
            assert_eq!(response.status, "HTTP/1.1 400 Bad Request", "{malformed}");
        }
        let lookalike = request(address, "GET", "/api/operations/publications-lookalike");
        assert_eq!(lookalike.status, "HTTP/1.1 404 Not Found");
        let missing_loader = request(address, "GET", &valid_route);
        assert_eq!(missing_loader.status, "HTTP/1.1 404 Not Found");
        let missing_loader_head = request(address, "HEAD", &valid_route);
        assert_head_parity(&missing_loader, &missing_loader_head);
        assert_eq!(report_calls.load(Ordering::SeqCst), 0);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn c21_g2b_health_current_and_named_report_never_call_operational_loader() {
        let current_report_json = fixed_report_data_json("g2b-current");
        let named_report_json = fixed_report_data_json("g2b-named");
        let root = TestRoot::new("g2b-report-route-isolation");
        let current =
            published_data_report(root.path(), TOKEN_PUBLICATION_A, &current_report_json);
        let named = published_data_report(root.path(), TOKEN_PUBLICATION_B, &named_report_json);
        let current_report_calls = Arc::new(AtomicUsize::new(0));
        let observed_current_report_calls = Arc::clone(&current_report_calls);
        let named_report_calls = Arc::new(AtomicUsize::new(0));
        let observed_named_report_calls = Arc::clone(&named_report_calls);
        let operational_calls = Arc::new(AtomicUsize::new(0));
        let observed_operational_calls = Arc::clone(&operational_calls);
        let server =
            PersistentProjectReportServer::bind_with_opaque_operational_token_usage_loader(
                INSTANCE_ID,
                0,
                fixed_executable_sha256(),
                fixed_frontend(),
                move |selection| match selection {
                    PersistentProjectReportSelection::Current => {
                        observed_current_report_calls.fetch_add(1, Ordering::SeqCst);
                        load_report(&current)
                    }
                    PersistentProjectReportSelection::Publication(publication_id) => {
                        assert_eq!(publication_id, TOKEN_PUBLICATION_B);
                        observed_named_report_calls.fetch_add(1, Ordering::SeqCst);
                        load_report(&named)
                    }
                },
                move |_| {
                    observed_operational_calls.fetch_add(1, Ordering::SeqCst);
                    LoadedOperationalTokenUsageBody::TrustFailure
                },
            )
            .expect("opaque operational-token listener must bind for report routes");
        let address = server.local_addr().expect("bound address");
        let completion = spawn_server(server);

        let health = request(address, "GET", READINESS_ROUTE);
        assert_eq!(health.status, "HTTP/1.1 200 OK");
        assert_eq!(
            health.body,
            format!(
                "{{\"status\":\"ready\",\"protocol\":\"{PERSISTENT_REPORT_READINESS_PROTOCOL}\",\"instance_id\":\"{INSTANCE_ID}\",\"executable_sha256\":\"{}\",\"frontend_asset_version\":\"{}\"}}",
                fixed_executable_sha256(),
                fixed_asset_version()
            )
            .as_bytes()
        );
        let current_response = request(address, "GET", REPORT_DATA_ROUTE);
        assert_eq!(current_response.status, "HTTP/1.1 200 OK");
        assert_eq!(current_response.body, current_report_json);
        let named_response = request(
            address,
            "GET",
            &format!("/publications/{TOKEN_PUBLICATION_B}/report.json"),
        );
        assert_eq!(named_response.status, "HTTP/1.1 200 OK");
        assert_eq!(named_response.body, named_report_json);
        assert_eq!(operational_calls.load(Ordering::SeqCst), 0);
        assert_eq!(current_report_calls.load(Ordering::SeqCst), 2);
        assert_eq!(named_report_calls.load(Ordering::SeqCst), 1);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn c21_g2b_opaque_exact_and_unavailable_bodies_return_200_without_report_loader() {
        const EXACT_BODY: &[u8] = br#"{"fixture":"independent-exact"}"#;
        const UNAVAILABLE_BODY: &[u8] = br#"{"fixture":"independent-unavailable"}"#;
        let report_calls = Arc::new(AtomicUsize::new(0));
        let operational_calls = Arc::new(AtomicUsize::new(0));
        let observed_operational_calls = Arc::clone(&operational_calls);
        let server = bind_opaque_token_server(Arc::clone(&report_calls), move |publication_id| {
            observed_operational_calls.fetch_add(1, Ordering::SeqCst);
            let body = match publication_id {
                TOKEN_PUBLICATION_A => EXACT_BODY,
                TOKEN_PUBLICATION_B => UNAVAILABLE_BODY,
                _ => return LoadedOperationalTokenUsageBody::NotFound,
            };
            LoadedOperationalTokenUsageBody::Trusted {
                publication_id: publication_id.to_owned(),
                body: body.to_vec(),
            }
        });
        let address = server.local_addr().expect("bound address");
        let completion = spawn_server(server);

        for (publication_id, expected) in [
            (TOKEN_PUBLICATION_A, EXACT_BODY),
            (TOKEN_PUBLICATION_B, UNAVAILABLE_BODY),
        ] {
            let response = request(address, "GET", &token_usage_route(publication_id));
            assert_eq!(response.status, "HTTP/1.1 200 OK");
            assert_eq!(response.header("Cache-Control"), Some("no-store"));
            assert_eq!(
                response.header("Content-Type"),
                Some("application/json; charset=utf-8"),
            );
            assert_eq!(response.body, expected);
        }
        assert_eq!(operational_calls.load(Ordering::SeqCst), 2);
        assert_eq!(report_calls.load(Ordering::SeqCst), 0);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn scoped_routes_bind_cycle_and_preserve_http_failures_after_slow_loading() {
        let report_calls = Arc::new(AtomicUsize::new(0));
        let observation = OperationalTokenObservation::unavailable_from_source_error(TokenLedgerReadError::source_unavailable());
        let hash = Sha256Digest::of_payload(b"anchor");
        let anchor = ody_domain::project_history::CanonicalAnchorV1::new("head", 1, hash, hash, 1, hash).unwrap();
        let cycle = OperationalScopedTokenUsage::from_cycle("project", "cycle-4", &anchor, &[], [], &observation, 1234).unwrap();
        let server = bind_opaque_token_server(Arc::clone(&report_calls), |_| LoadedOperationalTokenUsageBody::NotFound)
            .with_scoped_token_loader(move |scope| match scope {
                OperationalTokenScope::Cycle(id) if id == "cycle-4" || id == "cycle-6" => {
                    // Exceeds the request I/O deadline; GET and HEAD must still finish writing.
                    thread::sleep(Duration::from_millis(2100));
                    Ok(Some(cycle.clone()))
                },
                _ => Ok(None),
            });
        let address = server.local_addr().unwrap();
        let completion = spawn_server(server);
        for (target, status) in [
            ("/api/operations/cycles/cycle-4/token-usage.json", "HTTP/1.1 200 OK"),
            ("/api/operations/cycles/cycle-4/token-usage.json?x=1", "HTTP/1.1 400 Bad Request"),
            ("/api/operations/cycles/cycle-5/token-usage.json", "HTTP/1.1 404 Not Found"),
            ("/api/operations/cycles/cycle-6/token-usage.json", "HTTP/1.1 503 Service Unavailable"),
        ] {
            let get = request(address, "GET", target);
            assert_eq!(get.status, status);
            assert_head_parity(&get, &request(address, "HEAD", target));
        }
        assert_eq!(request(address, "POST", "/api/operations/cycles/cycle-4/token-usage.json").status, "HTTP/1.1 405 Method Not Allowed");
        assert_eq!(report_calls.load(Ordering::SeqCst), 0);
        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn c21_g2b_head_matches_get_for_200_400_404_and_503_without_body() {
        const EXACT_BODY: &[u8] = br#"{"fixture":"head-parity"}"#;
        let report_calls = Arc::new(AtomicUsize::new(0));
        let operational_calls = Arc::new(AtomicUsize::new(0));
        let observed_operational_calls = Arc::clone(&operational_calls);
        let server = bind_opaque_token_server(Arc::clone(&report_calls), move |publication_id| {
            observed_operational_calls.fetch_add(1, Ordering::SeqCst);
            match publication_id {
                TOKEN_PUBLICATION_A => LoadedOperationalTokenUsageBody::Trusted {
                    publication_id: publication_id.to_owned(),
                    body: EXACT_BODY.to_vec(),
                },
                TOKEN_PUBLICATION_B => LoadedOperationalTokenUsageBody::NotFound,
                _ => LoadedOperationalTokenUsageBody::TrustFailure,
            }
        });
        let address = server.local_addr().expect("bound address");
        let completion = spawn_server(server);
        let malformed = format!("{}?query=forbidden", token_usage_route(TOKEN_PUBLICATION_A));

        for (target, status) in [
            (token_usage_route(TOKEN_PUBLICATION_A), "HTTP/1.1 200 OK"),
            (malformed, "HTTP/1.1 400 Bad Request"),
            (token_usage_route(TOKEN_PUBLICATION_B), "HTTP/1.1 404 Not Found"),
            (
                token_usage_route(TOKEN_PUBLICATION_C),
                "HTTP/1.1 503 Service Unavailable",
            ),
        ] {
            let get = request(address, "GET", &target);
            let head = request(address, "HEAD", &target);
            assert_eq!(get.status, status);
            assert_head_parity(&get, &head);
        }
        assert_eq!(operational_calls.load(Ordering::SeqCst), 6);
        assert_eq!(report_calls.load(Ordering::SeqCst), 0);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn c21_g2b_not_found_trust_failure_and_method_gate_are_explicit() {
        let report_calls = Arc::new(AtomicUsize::new(0));
        let operational_calls = Arc::new(AtomicUsize::new(0));
        let observed_operational_calls = Arc::clone(&operational_calls);
        let server = bind_opaque_token_server(Arc::clone(&report_calls), move |publication_id| {
            observed_operational_calls.fetch_add(1, Ordering::SeqCst);
            if publication_id == TOKEN_PUBLICATION_A {
                LoadedOperationalTokenUsageBody::NotFound
            } else {
                LoadedOperationalTokenUsageBody::TrustFailure
            }
        });
        let address = server.local_addr().expect("bound address");
        let completion = spawn_server(server);

        let not_found = request(address, "GET", &token_usage_route(TOKEN_PUBLICATION_A));
        assert_eq!(not_found.status, "HTTP/1.1 404 Not Found");
        let trust_failure = request(address, "GET", &token_usage_route(TOKEN_PUBLICATION_B));
        assert_eq!(trust_failure.status, "HTTP/1.1 503 Service Unavailable");
        let method = request(address, "POST", &token_usage_route(TOKEN_PUBLICATION_C));
        assert_eq!(method.status, "HTTP/1.1 405 Method Not Allowed");
        assert_eq!(method.header("Allow"), Some("GET, HEAD"));
        assert_eq!(operational_calls.load(Ordering::SeqCst), 2);
        assert_eq!(report_calls.load(Ordering::SeqCst), 0);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn c21_g2b_current_latest_never_load_and_exact_id_loads_once() {
        const EXACT_BODY: &[u8] = br#"{"fixture":"one-exact-id"}"#;
        let report_calls = Arc::new(AtomicUsize::new(0));
        let operational_calls = Arc::new(AtomicUsize::new(0));
        let observed_operational_calls = Arc::clone(&operational_calls);
        let server = bind_opaque_token_server(Arc::clone(&report_calls), move |publication_id| {
            observed_operational_calls.fetch_add(1, Ordering::SeqCst);
            LoadedOperationalTokenUsageBody::Trusted {
                publication_id: publication_id.to_owned(),
                body: EXACT_BODY.to_vec(),
            }
        });
        let address = server.local_addr().expect("bound address");
        let completion = spawn_server(server);

        for forbidden in ["current", "latest"] {
            let response = request(
                address,
                "GET",
                &format!(
                    "/api/operations/publications/{forbidden}/token-usage.json"
                ),
            );
            assert_eq!(response.status, "HTTP/1.1 400 Bad Request");
        }
        for (target, expected_status) in [
            ("/api/operations/publications".to_owned(), "HTTP/1.1 400 Bad Request"),
            (
                format!("{}?latest=true", token_usage_route(TOKEN_PUBLICATION_A)),
                "HTTP/1.1 400 Bad Request",
            ),
            (
                "/api/operations/publications-lookalike".to_owned(),
                "HTTP/1.1 404 Not Found",
            ),
        ] {
            let response = request(address, "GET", &target);
            assert_eq!(response.status, expected_status, "{target}");
        }
        assert_eq!(operational_calls.load(Ordering::SeqCst), 0);
        let exact = request(address, "GET", &token_usage_route(TOKEN_PUBLICATION_A));
        assert_eq!(exact.status, "HTTP/1.1 200 OK");
        assert_eq!(exact.body, EXACT_BODY);
        assert_eq!(operational_calls.load(Ordering::SeqCst), 1);
        assert_eq!(report_calls.load(Ordering::SeqCst), 0);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn c21_g2b_mismatched_id_and_oversized_body_return_generic_503() {
        const MAXIMUM_BYTES: usize = 1_048_576;
        assert_eq!(MAX_OPERATIONAL_TOKEN_USAGE_JSON_BYTES, MAXIMUM_BYTES);
        const PRIVATE_BODY: &[u8] = br#"{"private_token_value":999}"#;
        let report_calls = Arc::new(AtomicUsize::new(0));
        let operational_calls = Arc::new(AtomicUsize::new(0));
        let observed_operational_calls = Arc::clone(&operational_calls);
        let server = bind_opaque_token_server(Arc::clone(&report_calls), move |publication_id| {
            observed_operational_calls.fetch_add(1, Ordering::SeqCst);
            if publication_id == TOKEN_PUBLICATION_A {
                LoadedOperationalTokenUsageBody::Trusted {
                    publication_id: TOKEN_PUBLICATION_B.to_owned(),
                    body: PRIVATE_BODY.to_vec(),
                }
            } else {
                LoadedOperationalTokenUsageBody::Trusted {
                    publication_id: publication_id.to_owned(),
                    body: vec![b'x'; MAXIMUM_BYTES + 1],
                }
            }
        });
        let address = server.local_addr().expect("bound address");
        let completion = spawn_server(server);

        for publication_id in [TOKEN_PUBLICATION_A, TOKEN_PUBLICATION_B] {
            let response = request(address, "GET", &token_usage_route(publication_id));
            assert_eq!(response.status, "HTTP/1.1 503 Service Unavailable");
            assert_eq!(response.body, b"Service Unavailable");
            assert!(!response.body.windows(PRIVATE_BODY.len()).any(|part| part == PRIVATE_BODY));
        }
        assert_eq!(operational_calls.load(Ordering::SeqCst), 2);
        assert_eq!(report_calls.load(Ordering::SeqCst), 0);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn c21_g2c_real_codec_reaches_named_route_without_report_loader() {
        let observation = OperationalTokenObservation::unavailable_from_source_error(
            TokenLedgerReadError::source_unavailable(),
        );
        let value = OperationalPublicationTokenUsage::from_observation(
            TOKEN_PUBLICATION_A,
            "project-g2c",
            "cycle-g2c",
            [CanonicalRole::Planning],
            &observation,
            1234,
        )
        .expect("G2C typed publication must normalize");
        let report_calls = Arc::new(AtomicUsize::new(0));
        let observed_report_calls = Arc::clone(&report_calls);
        let operational_calls = Arc::new(AtomicUsize::new(0));
        let observed_operational_calls = Arc::clone(&operational_calls);
        let server = PersistentProjectReportServer::bind_with_operational_token_usage_loader(
            INSTANCE_ID,
            0,
            fixed_executable_sha256(),
            fixed_frontend(),
            move |_| {
                observed_report_calls.fetch_add(1, Ordering::SeqCst);
                Err::<Option<LoadedProjectReport>, _>(
                    "typed operational route must not call the report loader".to_owned(),
                )
            },
            move |publication_id| {
                assert_eq!(publication_id, TOKEN_PUBLICATION_A);
                observed_operational_calls.fetch_add(1, Ordering::SeqCst);
                OperationalTokenUsageLoad::Trusted(value.clone())
            },
        )
        .expect("typed operational-token listener must bind");
        let address = server.local_addr().expect("bound address");
        let completion = spawn_server(server);

        let response = request(address, "GET", &token_usage_route(TOKEN_PUBLICATION_A));

        assert_eq!(response.status, "HTTP/1.1 200 OK");
        assert_eq!(
            response.header("Content-Type"),
            Some("application/json; charset=utf-8"),
        );
        assert_eq!(response.header("Cache-Control"), Some("no-store"));
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["schema"], "xavi-operational-token-usage-v4");
        assert_eq!(body["publication_id"], TOKEN_PUBLICATION_A);
        assert_eq!(body["cycle"]["availability"]["reason_code"], "source-unavailable");
        assert!(body.get("sessions").is_none());
        assert_eq!(report_calls.load(Ordering::SeqCst), 0);
        assert_eq!(operational_calls.load(Ordering::SeqCst), 1);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn c21_g2c_typed_loader_rejects_returned_publication_mismatch() {
        let observation = OperationalTokenObservation::unavailable_from_source_error(
            TokenLedgerReadError::source_unavailable(),
        );
        let returned_value = OperationalPublicationTokenUsage::from_observation(
            TOKEN_PUBLICATION_B,
            "project-g2c-private-90210",
            "cycle-g2c-private-73",
            [CanonicalRole::Planning],
            &observation,
            1234,
        )
        .expect("mismatched typed publication must normalize");
        let report_calls = Arc::new(AtomicUsize::new(0));
        let observed_report_calls = Arc::clone(&report_calls);
        let operational_calls = Arc::new(AtomicUsize::new(0));
        let observed_operational_calls = Arc::clone(&operational_calls);
        let server = PersistentProjectReportServer::bind_with_operational_token_usage_loader(
            INSTANCE_ID,
            0,
            fixed_executable_sha256(),
            fixed_frontend(),
            move |_| {
                observed_report_calls.fetch_add(1, Ordering::SeqCst);
                Err::<Option<LoadedProjectReport>, _>(
                    "typed operational route must not call the report loader".to_owned(),
                )
            },
            move |publication_id| {
                assert_eq!(publication_id, TOKEN_PUBLICATION_A);
                observed_operational_calls.fetch_add(1, Ordering::SeqCst);
                OperationalTokenUsageLoad::Trusted(returned_value.clone())
            },
        )
        .expect("typed operational-token listener must bind for mismatch");
        let address = server.local_addr().expect("bound address");
        let completion = spawn_server(server);

        let response = request(address, "GET", &token_usage_route(TOKEN_PUBLICATION_A));

        assert_eq!(response.status, "HTTP/1.1 503 Service Unavailable");
        assert_eq!(response.body, b"Service Unavailable");
        assert!(!response.body.iter().any(|byte| byte.is_ascii_digit()));
        for typed_detail in [
            b"xavi-operational-token-usage-v1".as_slice(),
            TOKEN_PUBLICATION_B.as_bytes(),
            b"project-g2c-private-90210".as_slice(),
            b"cycle-g2c-private-73".as_slice(),
            b"source-unavailable".as_slice(),
            b"planning".as_slice(),
        ] {
            assert!(
                !response
                    .body
                    .windows(typed_detail.len())
                    .any(|part| part == typed_detail),
                "typed mismatch detail must not leak",
            );
        }
        assert_eq!(report_calls.load(Ordering::SeqCst), 0);
        assert_eq!(operational_calls.load(Ordering::SeqCst), 1);

        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn test_server_releases_listener_when_assertion_panics() {
        let server = bind_opaque_token_server(Arc::new(AtomicUsize::new(0)), |_| LoadedOperationalTokenUsageBody::NotFound);
        let address = server.local_addr().unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _server = spawn_server(server);
            panic!("intentional assertion failure");
        }));
        assert!(result.is_err());
        assert!(TcpStream::connect_timeout(&address.into(), Duration::from_millis(100)).is_err());
    }

    #[test]
    fn persistent_connection_deadline_is_exactly_the_two_second_io_bound() {
        let accepted_at = Instant::now();
        let deadline = persistent_connection_deadline(accepted_at)
            .expect("two-second persistent connection deadline must fit");

        assert_eq!(CONNECTION_TIMEOUT, Duration::from_secs(2));
        assert_eq!(
            deadline,
            accepted_at.checked_add(Duration::from_secs(2)).expect("test duration should fit")
        );
    }

    #[test]
    fn c16_http_consumes_verified_bytes_once_and_reloads_on_the_next_request() {
        let root = TestRoot::new("verified-byte-transfer");
        let bytes = fixed_report_data_json("verified snapshot");
        let report = published_data_report(root.path(), TOKEN_PUBLICATION_A, &bytes);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let server = PersistentProjectReportServer::bind(
            INSTANCE_ID, 0, fixed_executable_sha256(), fixed_frontend(), move |_| {
                let loaded = load_report(&report)?;
                observed.fetch_add(1, Ordering::SeqCst);
                std::fs::write(report.report_data_path(), b"changed after this request's read").unwrap();
                Ok(loaded)
            },
        ).unwrap();
        let address = server.local_addr().unwrap();
        let completion = spawn_server(server);
        assert_eq!(request(address, "GET", "/report.json").body, bytes);
        assert_eq!(request(address, "GET", "/report.json").status, "HTTP/1.1 503 Service Unavailable");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        stop_server(address, INSTANCE_ID, completion);
    }

    #[test]
    fn c16_blocking_listener_reaps_completed_workers_and_wakes_for_stop() {
        let server = PersistentProjectReportServer::bind(
            INSTANCE_ID, 0, fixed_executable_sha256(), fixed_frontend(), |_| Ok(None),
        ).unwrap();
        let address = server.local_addr().unwrap();
        let completion = spawn_server(server);
        for _ in 0..MAX_ACTIVE_CONNECTIONS * 2 {
            assert_eq!(request(address, "GET", "/frontend/app.js").status, "HTTP/1.1 200 OK");
        }
        stop_server(address, INSTANCE_ID, completion);
    }
}
