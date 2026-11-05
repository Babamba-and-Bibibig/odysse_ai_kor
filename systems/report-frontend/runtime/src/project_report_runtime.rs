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
        return Err(invalid(format!("{name} must not be empty")));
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
