//! Read-only assembly of the Stage 9 project/session/segment hierarchy.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use ody_application::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_application::ports::cycle_catalog_reader::{CycleCatalogReadResult, Stage9ReportReader};
use ody_application::ports::project_history_store::ProjectHistoryReader;
use ody_domain::canonical_cycle::{CanonicalStage, JudgmentKind, NextDecision};
use ody_domain::canonical_delegation::Stage9ReporterContractVersion;
use ody_domain::canonical_evidence::{CanonicalSourceKind, PersistedCycleAction, Sha256Digest};
use ody_domain::operational_token_usage::OperationalTokenExecutionIntervals;
use ody_domain::project_history::{
    CANONICAL_EVIDENCE_APPLICATION_ID_V1, CANONICAL_EVIDENCE_USER_VERSION_V1, CanonicalAnchorV1,
    CanonicalDatabaseIdentityV1, LifecyclePhaseV1, ProjectHistoryLifecycleV1,
};
use ody_domain::project_report::{
    AdoptedCycleHead, AdoptionSnapshot, EvidenceAvailability, OrchestrationExchange,
    ProjectDevelopmentReport, ProjectHistoryReportCutoff, ReportEvidence,
    Stage9DeveloperPresentationReturn, Stage9DeveloperPresentationSequenceV1,
    Stage9PresentationBindingV3, Stage9ReportBoundary,
};

use super::{
    CycleProjectionDraft, ProjectCycleCatalogReader, integrity, require_direct_child,
    require_plain_directory, require_plain_file,
};

pub(super) mod assembly;
mod projection;
pub(super) use projection::ProjectionIndex;
pub(super) use projection::reviewed_untyped_return;
mod token_interval_codec;

const STAGE9_REPORTER_INPUT_FORMAT_V1: &str = "xavi.stage9-reporter-evidence.v1";
const STAGE9_REPORTER_INPUT_FORMAT_V2: &str = "xavi.stage9-reporter-evidence.v2";
const STAGE9_REPORTER_INPUT_FORMAT_V3: &str = "xavi.stage9-reporter-evidence.v3";
const STAGE9_REPORTER_INPUT_FORMAT_V4: &str = "xavi.stage9-reporter-evidence.v4";
const STAGE9_REPORTER_HANDOFF_HEADER: &str = "XAVI_STAGE9_REPORTER_FILE_HANDOFF_V1";
const STAGE9_REPORTER_JSON_BEGIN: &str = "<!-- XAVI_STAGE9_REPORTER_JSON_BEGIN -->";
const STAGE9_REPORTER_JSON_END: &str = "<!-- XAVI_STAGE9_REPORTER_JSON_END -->";

/// One immutable Stage 9 reporter input whose selected contract version remains attached to the
/// exact serialized handoff bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenStage9ReporterInput {
    reporter_contract_version: Stage9ReporterContractVersion,
    format_identifier: String,
    serialized_handoff: String,
    triggering_logical_cycle_id: Option<String>,
    pre_reporter_anchor: Option<CanonicalAnchorV1>,
    stage1_through_stage8_token_intervals: Option<OperationalTokenExecutionIntervals>,
}



impl FrozenStage9ReporterInput {
    /// Binds one serialized reporter handoff to its selected version and exact format.
    ///
    /// # Errors
    /// Returns an integrity error when the explicit format or encoded top-level format differs
    /// from the selected version.
    pub fn new(
        reporter_contract_version: Stage9ReporterContractVersion,
        format_identifier: impl Into<String>,
        serialized_handoff: impl Into<String>,
    ) -> CycleCatalogReadResult<Self> {
        let format_identifier = format_identifier.into();
        let serialized_handoff = serialized_handoff.into();
        let expected_format = reporter_input_format_identifier(reporter_contract_version);
        let encoded: serde_json::Value = serde_json::from_str(&serialized_handoff)
            .map_err(|error| integrity(format!("Stage 9 reporter input cannot decode: {error}")))?;
        if reporter_contract_version.evidence_version() == Stage9ReporterContractVersion::V5
            && (encoded.pointer("/report_reentry/report_attempt").and_then(serde_json::Value::as_u64).is_none_or(|n| n == 0)
                || encoded.pointer("/report_reentry/transition").is_none()
                || encoded.pointer("/report_reentry/selected_verification").is_none()
                || encoded.pointer("/report_reentry/selected_artifacts").and_then(serde_json::Value::as_array).is_none())
        { return Err(integrity("report reentry input lacks its exact attempt and selection")); }
        if format_identifier != expected_format
            || encoded.get("format_identifier").and_then(serde_json::Value::as_str)
                != Some(expected_format)
        {
            return Err(integrity("Stage 9 reporter input version and format identifier differ"));
        }
        if reporter_contract_version.evidence_version() == Stage9ReporterContractVersion::V6 {
            validate_incomplete_report_packet(&encoded)?;
        }
        if reporter_contract_version.evidence_version() == Stage9ReporterContractVersion::V7 { validate_partial_report_packet(&encoded)?; }
        let stage1_through_stage8_token_intervals = encoded
            .get("stage1_through_stage8_token_intervals")
            .map(token_interval_codec::decode)
            .transpose()?;
        if stage1_through_stage8_token_intervals.as_ref().is_some_and(|intervals|
            intervals.intervals().last().is_some_and(|interval|
                (interval.cutoff_judgment() == JudgmentKind::AcceptedIncompleteForReport)
                    != (reporter_contract_version.evidence_version() == Stage9ReporterContractVersion::V6)
                || (interval.cutoff_judgment() == JudgmentKind::PartialWorkForReport)
                    != (reporter_contract_version.evidence_version() == Stage9ReporterContractVersion::V7))) {
            return Err(integrity("token reporting judgment differs from the input version"));
        }
        let requires_inner_binding = reporter_contract_version.uses_authority_owner()
            || stage1_through_stage8_token_intervals.is_some();
        let (triggering_logical_cycle_id, pre_reporter_anchor) = if requires_inner_binding {
            let triggering_logical_cycle_id = encoded
                .get("triggering_logical_cycle_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    integrity("Stage 9 reporter input lacks its triggering logical cycle")
                })?
                .to_owned();
            let pre_reporter_anchor = encoded
                .pointer("/pre_reporter_boundary/canonical")
                .ok_or_else(|| integrity("Stage 9 reporter input lacks its canonical boundary"))
                .and_then(token_interval_codec::decode_anchor)?;
            (Some(triggering_logical_cycle_id), Some(pre_reporter_anchor))
        } else {
            (None, None)
        };
        if let Some(intervals) = &stage1_through_stage8_token_intervals {
            let (Some(triggering_cycle_id), Some(pre_reporter_anchor)) =
                (triggering_logical_cycle_id.as_deref(), pre_reporter_anchor.as_ref())
            else {
                return Err(integrity(
                    "token-bearing Stage 9 reporter input lacks its canonical binding",
                ));
            };
            validate_token_interval_binding(intervals, triggering_cycle_id, pre_reporter_anchor)?;
        }
        Ok(Self {
            reporter_contract_version,
            format_identifier,
            serialized_handoff,
            triggering_logical_cycle_id,
            pre_reporter_anchor,
            stage1_through_stage8_token_intervals,
        })
    }

    /// Returns the contract version selected before the reporter input was frozen.
    #[must_use]
    pub const fn reporter_contract_version(&self) -> Stage9ReporterContractVersion {
        self.reporter_contract_version
    }

    /// Returns the exact reporter-input format identifier bound to the selected version.
    #[must_use]
    pub fn format_identifier(&self) -> &str {
        &self.format_identifier
    }

    /// Returns the exact serialized reporter handoff JSON.
    #[must_use]
    pub fn serialized_handoff(&self) -> &str {
        &self.serialized_handoff
    }

    pub(in crate::project_cycle_catalog_reader) fn bind_presentations(
        &self,
        output: Stage9DeveloperPresentationReturn,
    ) -> CycleCatalogReadResult<Stage9DeveloperPresentationSequenceV1> {
        match &output {
            Stage9DeveloperPresentationReturn::Full(_) if !self.reporter_contract_version.uses_compact_entries() => {
                if let Stage9DeveloperPresentationReturn::Full(sequence) = output { return Ok(sequence); }
            }
            Stage9DeveloperPresentationReturn::Compact(_) if self.reporter_contract_version.uses_compact_entries()
                && !self.reporter_contract_version.uses_structured_presentation() => {}
            Stage9DeveloperPresentationReturn::Structured(_) if self.reporter_contract_version.uses_structured_presentation() => {}
            _ => return Err(integrity("reporter return differs from the frozen input version")),
        }
        let packet: serde_json::Value = serde_json::from_str(self.serialized_handoff())
            .map_err(|error| integrity(format!("compact reporter input cannot decode: {error}")))?;
        let attempts = packet["attempts"]
            .as_array()
            .ok_or_else(|| integrity("compact reporter input lacks ordered entries"))?;
        let mut bindings = Vec::with_capacity(attempts.len());
        for (index, attempt) in attempts.iter().enumerate() {
            if attempt["entry"].as_u64() != Some((index + 1) as u64) {
                return Err(integrity("compact reporter entry numbers differ from frozen order"));
            }
            let text = |key: &str| {
                attempt[key]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| integrity(format!("compact reporter entry lacks {key}")))
            };
            if attempt["logical_cycle_id"].as_str() != self.triggering_logical_cycle_id() {
                return Err(integrity("compact reporter entry belongs to another cycle"));
            }
            let stage = attempt["stage"]
                .as_u64()
                .and_then(|value| u8::try_from(value).ok())
                .and_then(|value| {
                    ody_domain::project_history::ReportableStageV1::try_from_code(value).ok()
                })
                .ok_or_else(|| integrity("compact reporter entry has an invalid stage"))?;
            let attempt_sequence =
                attempt["attempt_sequence"]
                    .as_u64()
                    .and_then(NonZeroU64::new)
                    .ok_or_else(|| integrity("compact reporter entry has an invalid attempt"))?;
            let source_record_ids = attempt["source_record_ids"]
                .as_array()
                .ok_or_else(|| integrity("compact reporter entry has no source identities"))?
                .iter()
                .map(|id| {
                    id.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| integrity("compact reporter source identity is invalid"))
                })
                .collect::<CycleCatalogReadResult<Vec<_>>>()?;
            bindings.push(Stage9PresentationBindingV3 {
                logical_cycle_id: text("logical_cycle_id")?,
                report_input_key: text("report_input_key")?,
                stage,
                attempt_sequence,
                source_record_ids,
            });
        }
        match output {
            Stage9DeveloperPresentationReturn::Compact(sequence) => sequence.bind(bindings),
            Stage9DeveloperPresentationReturn::Structured(sequence) => sequence.bind(bindings),
            Stage9DeveloperPresentationReturn::Full(_) => unreachable!("full sequence returned above"),
        }.map_err(super::report_model_error)
    }

    fn triggering_logical_cycle_id(&self) -> Option<&str> {
        self.triggering_logical_cycle_id.as_deref()
    }

    fn pre_reporter_anchor(&self) -> Option<&CanonicalAnchorV1> {
        self.pre_reporter_anchor.as_ref()
    }

    /// Returns decoded immutable execution intervals when the stored handoff contains them.
    #[must_use]
    pub const fn stage1_through_stage8_token_intervals(
        &self,
    ) -> Option<&OperationalTokenExecutionIntervals> {
        self.stage1_through_stage8_token_intervals.as_ref()
    }

    fn into_stage1_through_stage8_token_intervals(
        self,
    ) -> Option<OperationalTokenExecutionIntervals> {
        self.stage1_through_stage8_token_intervals
    }
}

pub(super) fn partial_report_binding(entry: &StoredCanonicalSource) -> CycleCatalogReadResult<serde_json::Value> {
    let data = ody_application::services::partial_report::decode(entry.source()).map_err(integrity)?;
    Ok(serde_json::json!({"entry":ody_application::services::stage_transition::SourceRef::of(entry), "data":data}))
}
fn validate_partial_report_packet(packet: &serde_json::Value) -> CycleCatalogReadResult<()> {
    let data: ody_application::services::partial_report::PartialReport = serde_json::from_value(packet["partial_report"]["data"].clone())
        .map_err(|e|integrity(format!("partial-report data absent or invalid: {e}")))?;
    ody_application::services::partial_report::validate_shape(&data).map_err(integrity)?;
    let entry: ody_application::services::stage_transition::SourceRef = serde_json::from_value(packet["partial_report"]["entry"].clone())
        .map_err(|e|integrity(format!("partial-report entry absent or invalid: {e}")))?;
    let boundary = &packet["pre_reporter_boundary"]["canonical"];
    if packet["triggering_logical_cycle_id"] != data.cycle || boundary["record_id"] != entry.record_id
        || boundary["cycle_order"] != entry.order || boundary["envelope_hash"] != entry.envelope_sha256
        || data.head.order.checked_add(1) != Some(entry.order) {
        return Err(integrity("partial-report entry differs from the frozen cutoff"));
    }
    let attempts = packet["attempts"].as_array().ok_or_else(||integrity("partial-report attempts absent"))?;
    let matching = attempts.iter().flat_map(|a|a["orchestra_decisions"].as_array().into_iter().flatten().map(move |d|(a,d)))
        .filter(|(_,d)|d["source_reference"]["record_id"] == entry.record_id).collect::<Vec<_>>();
    let [(attempt, decision)] = matching.as_slice() else { return Err(integrity("partial-report entry has no unique actual decision")); };
    if attempt["stage"] != data.from_stage || attempt["attempt_sequence"] != data.from_attempt
        || decision["kind"] != "PartialWorkForReport"
        || decision["source_reference"]["payload_hash"] != entry.payload_sha256
        || decision["next"] != "Enter(ReportClose)" || decision["source_reference"]["record_order"] != entry.order {
        return Err(integrity("partial-report attempt/decision identity changed"));
    }
    Ok(())
}

// V6 reuses the existing exact attempt/decision/matrix data instead of duplicating a result field.
fn validate_incomplete_report_packet(packet: &serde_json::Value) -> CycleCatalogReadResult<()> {
    let boundary = &packet["pre_reporter_boundary"]["canonical"];
    let id = boundary["record_id"].as_str().ok_or_else(|| integrity("V6 report cutoff absent"))?;
    let order = boundary["cycle_order"].as_u64().ok_or_else(|| integrity("V6 report cutoff order absent"))?;
    let attempts = packet["attempts"].as_array().ok_or_else(|| integrity("V6 report attempts absent"))?;
    let mut matches = 0;
    for attempt in attempts {
        if attempt["stage"].as_u64() != Some(8) { continue; }
        let Some(decisions) = attempt["orchestra_decisions"].as_array() else { continue; };
        for decision in decisions {
            if decision["source_reference"]["record_id"].as_str() != Some(id) { continue; }
            if decision["source_reference"]["record_order"].as_u64() != Some(order)
                || decision["kind"] != "AcceptedIncompleteForReport"
                || decision["next"] != "Enter(ReportClose)"
                || !matches!(attempt["stage8_check_matrix"]["outcome"].as_str(), Some("fail" | "unrun")) {
                return Err(integrity("V6 report cutoff does not bind a failed or unrun Stage 8 matrix"));
            }
            matches += 1;
        }
    }
    if matches != 1 { return Err(integrity("V6 report requires one exact Stage 8 reporting decision")); }
    Ok(())
}

fn validate_token_interval_binding(
    intervals: &OperationalTokenExecutionIntervals,
    triggering_cycle_id: &str,
    pre_reporter_anchor: &CanonicalAnchorV1,
) -> CycleCatalogReadResult<()> {
    let final_interval = intervals
        .intervals()
        .last()
        .ok_or_else(|| integrity("Stage 9 token intervals are empty"))?;
    if intervals.logical_cycle_id() != triggering_cycle_id
        || !final_interval.cutoff_judgment().is_reporting_basis()
        || final_interval.cutoff_anchor() != pre_reporter_anchor
    {
        return Err(integrity(
            "Stage 9 token intervals differ from the triggering cycle or final Stage 8 cutoff",
        ));
    }
    Ok(())
}

pub(super) const fn reporter_input_format_identifier(
    version: Stage9ReporterContractVersion,
) -> &'static str {
    match version {
        Stage9ReporterContractVersion::V1 => STAGE9_REPORTER_INPUT_FORMAT_V1,
        Stage9ReporterContractVersion::V2 => STAGE9_REPORTER_INPUT_FORMAT_V2,
        Stage9ReporterContractVersion::V3 => STAGE9_REPORTER_INPUT_FORMAT_V3,
        Stage9ReporterContractVersion::V4 => STAGE9_REPORTER_INPUT_FORMAT_V4,
        Stage9ReporterContractVersion::V5 => "xavi.stage9-reporter-evidence.v5",
        Stage9ReporterContractVersion::V6 => "xavi.stage9-reporter-evidence.v6",
        Stage9ReporterContractVersion::V7 => "xavi.stage9-reporter-evidence.v7",
        Stage9ReporterContractVersion::V8 => "xavi.stage9-reporter-evidence.v8",
        Stage9ReporterContractVersion::V9 => "xavi.stage9-reporter-evidence.v9",
        Stage9ReporterContractVersion::V10 => "xavi.stage9-reporter-evidence.v10",
        Stage9ReporterContractVersion::V11 => "xavi.stage9-reporter-evidence.v11",
    }
}

pub(super) const fn reporter_contract_version_wire_value(
    version: Stage9ReporterContractVersion,
) -> &'static str {
    match version {
        Stage9ReporterContractVersion::V1 => "v1",
        Stage9ReporterContractVersion::V2 => "v2",
        Stage9ReporterContractVersion::V3 => "v3",
        Stage9ReporterContractVersion::V4 => "v4",
        Stage9ReporterContractVersion::V5 => "v5",
        Stage9ReporterContractVersion::V6 => "v6",
        Stage9ReporterContractVersion::V7 => "v7",
        Stage9ReporterContractVersion::V8 => "v8",
        Stage9ReporterContractVersion::V9 => "v9",
        Stage9ReporterContractVersion::V10 => "v10",
        Stage9ReporterContractVersion::V11 => "v11",
    }
}

/// BootstrapRoot-backed reader for one ProjectRoot-owned Stage 9 hierarchy snapshot.
#[derive(Debug, Clone)]
pub struct ProjectDevelopmentReportReader {
    bootstrap_root: PathBuf,
    project_root: PathBuf,
    cycles: ProjectCycleCatalogReader,
}

impl ProjectDevelopmentReportReader {
    /// Opens Bootstrap-owned physical state for one already-resolved ProjectRoot identity.
    ///
    /// # Errors
    /// Returns an availability or boundary error when BootstrapRoot cannot be read safely.
    pub fn open(
        bootstrap_root: impl AsRef<Path>,
        project_root: impl AsRef<Path>,
    ) -> CycleCatalogReadResult<Self> {
        let bootstrap_root = require_plain_directory(
            bootstrap_root.as_ref(),
            "BootstrapRoot",
            ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind::Unavailable,
        )?;
        let project_root = project_root.as_ref().to_path_buf();
        let cycles = ProjectCycleCatalogReader::open(&bootstrap_root)?;
        Ok(Self { bootstrap_root, project_root, cycles })
    }

    /// Supplies provider formatting for newly produced report evidence.
    #[must_use]
    pub fn with_evidence_payload_filter(mut self, filter: super::EvidencePayloadFilter) -> Self {
        self.cycles = self.cycles.with_evidence_payload_filter(filter);
        self
    }

    /// Freezes the triggering canonical head and project-history beside the Stage 9 cutoff.
    ///
    /// This only returns an immutable input value; it does not write a publication or artifact.
    ///
    /// # Errors
    /// Returns an integrity error when project history cannot be read or the boundary is invalid.
    pub fn freeze_current_boundary(
        &self,
        triggering_cycle_id: impl Into<String>,
        canonical_cutoff: CanonicalAnchorV1,
    ) -> CycleCatalogReadResult<AdoptionSnapshot> {
        let triggering_cycle_id = triggering_cycle_id.into();
        let draft = self.cycles.read_exact_draft(&triggering_cycle_id)?;
        self.cycles.require_draft_project_root_authority(&draft, &self.project_root)?;
        let (_, lifecycle) = self.read_project_history()?;
        let history_cutoff = history_cutoff(&lifecycle)?;
        require_triggering_cycle_membership(&lifecycle, &triggering_cycle_id)?;
        let boundary = Stage9ReportBoundary::new(
            triggering_cycle_id.as_str(),
            canonical_cutoff,
            history_cutoff,
        )
        .map_err(super::report_model_error)?;
        adoption_snapshot(boundary, std::slice::from_ref(&draft))
    }

    /// Reads the exact Stage 1 through Stage 8 evidence used by the Stage 9 reporter delegation.
    ///
    /// The returned JSON is data-only input. It contains the Project History segment identity,
    /// canonical source references, raw evidence projection, child return, and orchestra judgment
    /// as separate fields. It does not render or publish a report.
    ///
    /// # Errors
    /// Returns an integrity error unless the cutoff is the exact selected reporting judgment
    /// that entered Stage 9 and every visible segment can be projected from immutable evidence.
    pub fn freeze_stage9_reporter_input(
        &self,
        triggering_cycle_id: &str,
        canonical_cutoff: &CanonicalAnchorV1,
        reporter_contract_version: Stage9ReporterContractVersion,
    ) -> CycleCatalogReadResult<FrozenStage9ReporterInput> {
        self.freeze_report_input(
            triggering_cycle_id,
            canonical_cutoff,
            reporter_contract_version,
            None,
        )
        .map(|(input, _, _)| input)
    }

    /// Freeze a new dispatch and its exact project history boundary using one verified draft.
    pub fn freeze_dispatch_input(
        &self,
        cycle: &str,
        cutoff: &CanonicalAnchorV1,
        version: Stage9ReporterContractVersion,
        attempt: NonZeroU64,
    ) -> CycleCatalogReadResult<(
        FrozenStage9ReporterInput,
        ProjectHistoryReportCutoff,
        ProjectHistoryReportCutoff,
    )> {
        self.freeze_report_input(cycle, cutoff, version, Some(attempt))
    }

    fn freeze_report_input(
        &self,
        triggering_cycle_id: &str,
        canonical_cutoff: &CanonicalAnchorV1,
        version: Stage9ReporterContractVersion,
        attempt: Option<NonZeroU64>,
    ) -> CycleCatalogReadResult<(
        FrozenStage9ReporterInput,
        ProjectHistoryReportCutoff,
        ProjectHistoryReportCutoff,
    )> {
        let reentry =
            attempt.filter(|_| version.evidence_version() == Stage9ReporterContractVersion::V5);
        let reporter_contract_version = if reentry.is_some() {
            if version.uses_structured_presentation() {
                Stage9ReporterContractVersion::V8
            } else {
                Stage9ReporterContractVersion::V4
            }
        } else {
            version
        };
        let draft = self.cycles.read_exact_draft(triggering_cycle_id)?;
        self.cycles.require_draft_project_root_authority(&draft, &self.project_root)?;
        let (_, mut lifecycle) = self.read_project_history()?;
        let observed_history = history_cutoff(&lifecycle)?;
        if attempt.is_some() {
            use ody_application::services::{
                project_history_publication_service::ProjectHistoryPublicationService,
                stage_transition as transition,
            };
            let rows = draft.snapshot.records();
            if let Some(row) = rows.iter().rev().find(|row| transition::is_record(row))
                && !transition::decode(row.source()).map_err(integrity)?.superseded_close.is_empty()
                && lifecycle.stage9_snapshots().last().is_some_and(|snapshot| {
                    snapshot.triggering_cycle_id() == triggering_cycle_id
                        && snapshot.report_close_anchor().cycle_order() < row.order().get()
                })
                && let Some(event) = ProjectHistoryPublicationService::prepare_report_revision(
                    &lifecycle,
                    rows,
                    row.source().record_id(),
                    exact_anchor(&draft, row.order())?,
                )
                .map_err(|e| integrity(e.to_string()))?
            {
                lifecycle =
                    lifecycle.apply(&event).map_err(|e| integrity(e.to_string()))?.into_lifecycle();
            }
        }
        let project_history_cutoff = history_cutoff(&lifecycle)?;
        require_triggering_cycle_membership(&lifecycle, triggering_cycle_id)?;
        validate_stage9_reporter_boundary(&draft, canonical_cutoff, reporter_contract_version)?;
        let partial = if reporter_contract_version.evidence_version() == Stage9ReporterContractVersion::V7 {
            let entry = draft.snapshot.records().iter().find(|r|r.source().record_id() == canonical_cutoff.record_id())
                .ok_or_else(|| integrity("partial-report cutoff absent"))?;
            Some(partial_report_binding(entry)?)
        } else { None };
        let reentry_binding=reentry.map(|attempt|
            ody_application::services::stage_transition::report_reentry_binding(draft.snapshot.records(),attempt.get()))
            .transpose().map_err(integrity)?;
        let drafts = BTreeMap::from([(draft.cycle_id.clone(), draft)]);
        let attempts = assembly::first_class_reporter_attempts(
            &drafts,
            &lifecycle,
            triggering_cycle_id,
            canonical_cutoff,
            reporter_contract_version,
        )?;
        if attempts.is_empty() {
            return Err(integrity(
                "Stage 9 reporter input contains no Stage 1 through Stage 8 attempts",
            ));
        }
        let mut input = encode_stage9_reporter_input_inner(
            triggering_cycle_id,
            canonical_cutoff,
            project_history_cutoff,
            reporter_contract_version,
            &attempts,
            partial,
        )?;
        if let Some(binding) = reentry_binding {
            let mut packet: serde_json::Value = serde_json::from_str(input.serialized_handoff())
                .map_err(|e| integrity(e.to_string()))?;
            let format = reporter_input_format_identifier(version);
            packet["format_identifier"] = serde_json::json!(format);
            packet["report_reentry"] = binding;
            input = FrozenStage9ReporterInput::new(version, format, packet.to_string())?;
        }
        Ok((input, observed_history, project_history_cutoff))
    }

    fn read_history(
        &self,
        triggering_cycle_id: &str,
    ) -> CycleCatalogReadResult<(String, ProjectHistoryLifecycleV1)> {
        self.cycles.require_project_root_authority(triggering_cycle_id, &self.project_root)?;
        self.read_project_history()
    }

    fn read_project_history(&self) -> CycleCatalogReadResult<(String, ProjectHistoryLifecycleV1)> {
        let ody_root = require_plain_directory(
            &self.bootstrap_root.join(".xavi"),
            "BootstrapRoot .xavi directory",
            ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind::Unavailable,
        )?;
        let history_path = require_plain_file(
            &ody_root.join("bootstrap_history.sqlite3"),
            "project-history database",
        )?;
        require_direct_child(&ody_root, &history_path, "project-history database")?;
        let reader = ody_evidence_db::ProjectHistoryStoreFactory::new()
            .open_read_only(&history_path)
            .map_err(|error| {
                integrity(format!("project history cannot open read-only: {error}"))
            })?;
        let project_ids = reader
            .read_project_ids()
            .map_err(|error| integrity(format!("project identities cannot be read: {error}")))?;
        let [project_id] = project_ids.as_slice() else {
            return Err(integrity(format!(
                "project history must contain exactly one project; observed {}",
                project_ids.len()
            )));
        };
        let lifecycle = reader
            .read_lifecycle(project_id)
            .map_err(|error| integrity(format!("project history cannot replay: {error}")))?;
        Ok((project_id.clone(), lifecycle))
    }
}

fn validate_stored_reporter_handoff(
    bootstrap_root: &Path,
    triggering_cycle_id: &str,
    reporter_contract_version: Stage9ReporterContractVersion,
    stored_reporter_format_identifier: &str,
    stored_reporter_handoff: &str,
) -> CycleCatalogReadResult<FrozenStage9ReporterInput> {
    if stored_reporter_handoff.lines().next() != Some(STAGE9_REPORTER_HANDOFF_HEADER) {
        return Err(integrity("stored Stage 9 reporter handoff header is invalid"));
    }
    let file_path = required_handoff_field(stored_reporter_handoff, "REPORTER_INPUT_FILE_PATH")?;
    let expected_hash =
        required_handoff_field(stored_reporter_handoff, "REPORTER_INPUT_FILE_SHA256")?;
    let expected_length =
        required_handoff_field(stored_reporter_handoff, "REPORTER_INPUT_FILE_BYTE_LENGTH")?
            .parse::<u64>()
            .map_err(|_| integrity("stored Stage 9 reporter handoff byte length is invalid"))?;
    if required_handoff_field(stored_reporter_handoff, "LOGICAL_CYCLE_ID")? != triggering_cycle_id {
        return Err(integrity("stored Stage 9 reporter handoff has a different logical cycle"));
    }
    let stored_version =
        optional_handoff_field(stored_reporter_handoff, "REPORTER_CONTRACT_VERSION")?;
    let stored_format =
        optional_handoff_field(stored_reporter_handoff, "REPORTER_INPUT_FORMAT_IDENTIFIER")?;

    let ody_root = require_plain_directory(
        &bootstrap_root.join(".xavi"),
        "BootstrapRoot .xavi directory",
        ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind::Unavailable,
    )?;
    let cycles_root = require_plain_directory(
        &ody_root.join("cycles"),
        "BootstrapRoot cycle directory",
        ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind::Unavailable,
    )?;
    require_direct_child(&ody_root, &cycles_root, "BootstrapRoot cycle directory")?;
    let cycle_root = require_plain_directory(
        &cycles_root.join(triggering_cycle_id),
        "Stage 9 reporter cycle directory",
        ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind::Unavailable,
    )?;
    require_direct_child(&cycles_root, &cycle_root, "Stage 9 reporter cycle directory")?;
    let requested_path = PathBuf::from(file_path);
    let canonical_path = require_plain_file(&requested_path, "stored Stage 9 reporter input")?;
    if requested_path != canonical_path {
        return Err(integrity("stored Stage 9 reporter input path is not canonical"));
    }
    require_direct_child(&cycle_root, &canonical_path, "stored Stage 9 reporter input")?;
    let expected_file_name = format!("stage9-reporter-input-{expected_hash}.md");
    if canonical_path.file_name().and_then(|value| value.to_str())
        != Some(expected_file_name.as_str())
    {
        return Err(integrity(
            "stored Stage 9 reporter input file name differs from its declared hash",
        ));
    }
    let bytes = fs::read(&canonical_path).map_err(|error| {
        integrity(format!("stored Stage 9 reporter input cannot be read: {error}"))
    })?;
    let observed_length = u64::try_from(bytes.len())
        .map_err(|_| integrity("stored Stage 9 reporter input length exceeds u64"))?;
    if observed_length != expected_length
        || Sha256Digest::of_payload(&bytes).to_string() != expected_hash
    {
        return Err(integrity(
            "stored Stage 9 reporter input differs from its exact handoff binding",
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| integrity("stored Stage 9 reporter input is not valid UTF-8"))?;
    if text.matches(STAGE9_REPORTER_JSON_BEGIN).count() != 1
        || text.matches(STAGE9_REPORTER_JSON_END).count() != 1
    {
        return Err(integrity("stored Stage 9 reporter input has invalid JSON markers"));
    }
    let (_, after_begin) = text
        .split_once(STAGE9_REPORTER_JSON_BEGIN)
        .ok_or_else(|| integrity("stored Stage 9 reporter input lacks its JSON start marker"))?;
    let (serialized_handoff, _) = after_begin
        .split_once(STAGE9_REPORTER_JSON_END)
        .ok_or_else(|| integrity("stored Stage 9 reporter input lacks its JSON end marker"))?;
    let encoded: serde_json::Value =
        serde_json::from_str(serialized_handoff.trim()).map_err(|error| {
            integrity(format!("stored Stage 9 reporter input JSON is invalid: {error}"))
        })?;
    let frozen_format = encoded
        .get("format_identifier")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| integrity("stored Stage 9 reporter input lacks its format identifier"))?;
    validate_reporter_binding_values(
        reporter_contract_version,
        stored_reporter_format_identifier,
        stored_version,
        stored_format,
        frozen_format,
    )?;
    let frozen = FrozenStage9ReporterInput::new(
        reporter_contract_version,
        stored_reporter_format_identifier,
        serialized_handoff.trim(),
    )?;
    if reporter_contract_version.uses_authority_owner() {
        if frozen.triggering_logical_cycle_id() != Some(triggering_cycle_id) {
            return Err(integrity(
                "stored Stage 9 reporter input has a different inner logical cycle",
            ));
        }
        let accepted_stage8_cutoff = required_handoff_field(
            stored_reporter_handoff,
            reporter_contract_version.cutoff_field(),
        )?;
        if frozen
            .pre_reporter_anchor()
            .is_none_or(|anchor| anchor.prefix_digest().to_string() != accepted_stage8_cutoff)
        {
            return Err(integrity(
                "stored Stage 9 reporter input has a different accepted Stage 8 cutoff",
            ));
        }
    }
    Ok(frozen)
}

fn required_handoff_field<'a>(handoff: &'a str, field: &str) -> CycleCatalogReadResult<&'a str> {
    optional_handoff_field(handoff, field)?
        .ok_or_else(|| integrity(format!("stored Stage 9 reporter handoff lacks {field}")))
}

fn optional_handoff_field<'a>(
    handoff: &'a str,
    field: &str,
) -> CycleCatalogReadResult<Option<&'a str>> {
    let prefix = format!("{field}\t");
    let mut values = handoff.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = values.next();
    if values.next().is_some() || value.is_some_and(|value| value.is_empty()) {
        return Err(integrity(format!(
            "stored Stage 9 reporter handoff has invalid duplicate or blank {field}",
        )));
    }
    Ok(value)
}

fn validate_reporter_binding_values(
    reporter_contract_version: Stage9ReporterContractVersion,
    stored_reporter_format_identifier: &str,
    stored_version: Option<&str>,
    stored_format: Option<&str>,
    frozen_format: &str,
) -> CycleCatalogReadResult<()> {
    let expected_version = reporter_contract_version_wire_value(reporter_contract_version);
    let expected_format = reporter_input_format_identifier(reporter_contract_version);
    match (stored_version, stored_format) {
        (None, None) if reporter_contract_version == Stage9ReporterContractVersion::V1 => {}
        (Some(version), Some(format))
            if version == expected_version && format == expected_format => {}
        _ => {
            return Err(integrity(
                "stored Stage 9 reporter handoff binding differs from the accepted result version",
            ));
        }
    }
    if stored_reporter_format_identifier != expected_format || frozen_format != expected_format {
        return Err(integrity(
            "stored Stage 9 reporter declaration or input format differs from the accepted result version",
        ));
    }
    Ok(())
}

impl Stage9ReportReader for ProjectDevelopmentReportReader {
    fn read_report(
        &self,
        adoption: &AdoptionSnapshot,
        reporter_contract_version: Stage9ReporterContractVersion,
        stored_reporter_format_identifier: &str,
        stored_reporter_handoff: &str,
        developer_presentations: Stage9DeveloperPresentationReturn,
    ) -> CycleCatalogReadResult<ProjectDevelopmentReport> {
        let boundary = adoption.boundary();
        let frozen_reporter_input = validate_stored_reporter_handoff(
            &self.bootstrap_root,
            boundary.triggering_cycle_id(),
            reporter_contract_version,
            stored_reporter_format_identifier,
            stored_reporter_handoff,
        )?;
        let (project_id, current_lifecycle) = self.read_history(boundary.triggering_cycle_id())?;
        let lifecycle = lifecycle_at_cutoff(&current_lifecycle, boundary.history_cutoff())?;
        let history_cutoff = history_cutoff(&lifecycle)?;
        require_triggering_cycle_membership(&lifecycle, boundary.triggering_cycle_id())?;
        let draft = self.cycles.read_exact_draft(boundary.triggering_cycle_id())?;
        if reporter_contract_version.uses_authority_owner() {
            validate_stage9_reporter_boundary(
                &draft,
                frozen_reporter_input.pre_reporter_anchor().ok_or_else(|| {
                    integrity("stored Stage 9 reporter input lacks its accepted Stage 8 boundary")
                })?,
                reporter_contract_version,
            )?;
        }
        let developer_presentations =
            frozen_reporter_input.bind_presentations(developer_presentations)?;
        if reporter_contract_version.uses_compact_entries() {
            frozen_reporter_input
                .project_presentation_label(&draft, developer_presentations.clone())?;
        }
        let observed_adoption = adoption_snapshot(boundary.clone(), std::slice::from_ref(&draft))?;
        verify_adoption(adoption, &observed_adoption)?;
        let drafts = BTreeMap::from([(draft.cycle_id.clone(), draft)]);
        validate_canonical_boundary(&drafts, boundary)?;
        let (sessions, represented) = assembly::first_class_sessions(
            &drafts,
            &lifecycle,
            boundary,
            reporter_contract_version,
            frozen_reporter_input.pre_reporter_anchor().map(CanonicalAnchorV1::cycle_order),
            developer_presentations,
        )?;
        if !represented.contains_key(boundary.triggering_cycle_id()) {
            return Err(integrity(
                "triggering Stage 9 cycle is not a first-class project-history segment",
            ));
        }
        ProjectDevelopmentReport::new_with_stage1_through_stage8_token_intervals(
            project_id,
            boundary.clone(),
            history_cutoff,
            sessions,
            Vec::new(),
            frozen_reporter_input.into_stage1_through_stage8_token_intervals(),
        )
        .map_err(super::report_model_error)
    }
}

fn require_triggering_cycle_membership(
    lifecycle: &ProjectHistoryLifecycleV1,
    triggering_cycle_id: &str,
) -> CycleCatalogReadResult<()> {
    let state = lifecycle.state();
    let current_segment_matches = state
        .segments()
        .last()
        .is_some_and(|segment| segment.logical_cycle_id() == triggering_cycle_id);
    if lifecycle.phase() != LifecyclePhaseV1::Active || !current_segment_matches {
        return Err(integrity(
            "triggering Stage 9 cycle is not the current active project-history segment",
        ));
    }
    Ok(())
}

fn adoption_snapshot(
    boundary: Stage9ReportBoundary,
    drafts: &[CycleProjectionDraft],
) -> CycleCatalogReadResult<AdoptionSnapshot> {
    let cycle_heads = drafts
        .iter()
        .map(|draft| {
            let last_order = draft
                .snapshot
                .records()
                .last()
                .ok_or_else(|| integrity("adopted canonical cycle is empty"))?
                .order();
            let database = CanonicalDatabaseIdentityV1::new(
                CANONICAL_EVIDENCE_APPLICATION_ID_V1,
                CANONICAL_EVIDENCE_USER_VERSION_V1,
                &draft.cycle_id,
            )
            .map_err(|error| {
                integrity(format!("canonical database identity is invalid: {error}"))
            })?;
            Ok(AdoptedCycleHead::new(database, exact_anchor(draft, last_order)?))
        })
        .collect::<CycleCatalogReadResult<Vec<_>>>()?;
    AdoptionSnapshot::new(boundary, cycle_heads).map_err(super::report_model_error)
}

fn verify_adoption(
    expected: &AdoptionSnapshot,
    observed: &AdoptionSnapshot,
) -> CycleCatalogReadResult<()> {
    if expected.logical_snapshot_hash() != observed.logical_snapshot_hash()
        || expected.cycle_heads() != observed.cycle_heads()
    {
        return Err(integrity(
            "canonical cycle set or exact whole-cycle head changed after adoption",
        ));
    }
    Ok(())
}

fn history_cutoff(
    lifecycle: &ProjectHistoryLifecycleV1,
) -> CycleCatalogReadResult<ProjectHistoryReportCutoff> {
    Ok(ProjectHistoryReportCutoff::new(
        positive(lifecycle.head_order(), "project-history cutoff order")?,
        lifecycle.head_event_hash(),
        lifecycle.head_state_hash(),
    ))
}

fn lifecycle_at_cutoff(
    current: &ProjectHistoryLifecycleV1,
    cutoff: ProjectHistoryReportCutoff,
) -> CycleCatalogReadResult<ProjectHistoryLifecycleV1> {
    let event_count = cutoff
        .order()
        .get()
        .checked_sub(3)
        .ok_or_else(|| integrity("project-history cutoff precedes first admission"))?;
    let event_count = usize::try_from(event_count)
        .map_err(|_| integrity("project-history cutoff event count overflows usize"))?;
    if event_count > current.events().len() {
        return Err(integrity("project-history cutoff is ahead of the validated head"));
    }
    let mut frozen = ProjectHistoryLifecycleV1::from_first_admission(current.first_admission())
        .map_err(|error| integrity(format!("project-history origin cannot replay: {error}")))?;
    for event in current.events().iter().take(event_count) {
        frozen = frozen
            .replay_stored(event)
            .map_err(|error| integrity(format!("project-history prefix cannot replay: {error}")))?
            .into_lifecycle();
    }
    if history_cutoff(&frozen)? != cutoff {
        return Err(integrity("project-history cutoff hash does not match its exact prefix"));
    }
    Ok(frozen)
}

fn validate_canonical_boundary(
    drafts: &BTreeMap<String, CycleProjectionDraft>,
    boundary: &Stage9ReportBoundary,
) -> CycleCatalogReadResult<()> {
    let draft = drafts
        .get(boundary.triggering_cycle_id())
        .ok_or_else(|| integrity("triggering Stage 9 cycle has no canonical database"))?;
    let order = positive(boundary.cutoff().cycle_order(), "Stage 9 cutoff order")?;
    let record = draft
        .snapshot
        .records()
        .iter()
        .find(|record| record.order() == order)
        .ok_or_else(|| integrity("Stage 9 cutoff record is absent"))?;
    let accepted_reporter_judgment = matches!(
        record.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::AcceptedForCloseOperations
                && action.next() == NextDecision::ContinueReportClose
    );
    if record.source().stage() != CanonicalStage::ReportClose
        || record.source().kind() != CanonicalSourceKind::OrchestraJudgment
        || !accepted_reporter_judgment
    {
        return Err(integrity(
            "Stage 9 cutoff must be the exact accepted reporter judgment boundary",
        ));
    }
    if exact_anchor(draft, order)? != *boundary.cutoff() {
        return Err(integrity("Stage 9 cutoff anchor differs from canonical evidence"));
    }
    Ok(())
}

fn validate_stage9_reporter_boundary(
    draft: &CycleProjectionDraft,
    cutoff: &CanonicalAnchorV1,
    reporter_contract_version: Stage9ReporterContractVersion,
) -> CycleCatalogReadResult<()> {
    let order = positive(cutoff.cycle_order(), "Stage 8 reporter-input cutoff order")?;
    let record = draft
        .snapshot
        .records()
        .iter()
        .find(|record| record.order() == order)
        .ok_or_else(|| integrity("Stage 8 reporter-input cutoff record is absent"))?;
    if reporter_contract_version.evidence_version() == Stage9ReporterContractVersion::V7 {
        if !ody_application::services::partial_report::is_record(record) || exact_anchor(draft, order)? != *cutoff {
            return Err(integrity("partial-report cutoff differs from its exact entry"));
        }
        ody_application::services::partial_report::decode(record.source()).map_err(integrity)?;
        return Ok(());
    }
    let accepted_for_report = matches!(
        record.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind().is_report_acceptance()
                && action.next() == NextDecision::Enter(CanonicalStage::ReportClose)
    );
    if record.source().stage() != CanonicalStage::Verification
        || record.source().kind() != CanonicalSourceKind::OrchestraJudgment
        || !accepted_for_report
    {
        return Err(integrity(
            "Stage 9 reporter input cutoff must be the exact accepted Stage 8 judgment",
        ));
    }
    if matches!(record.action(), Some(PersistedCycleAction::Judgment(action))
        if action.kind() == JudgmentKind::AcceptedIncompleteForReport)
        != (reporter_contract_version.evidence_version() == Stage9ReporterContractVersion::V6) {
        return Err(integrity("Stage 8 report acceptance differs from the requested input version"));
    }
    if exact_anchor(draft, order)? != *cutoff {
        return Err(integrity(
            "Stage 9 reporter input cutoff anchor differs from canonical evidence",
        ));
    }
    Ok(())
}


fn encode_stage9_reporter_input_inner(
    triggering_cycle_id: &str,
    canonical_cutoff: &CanonicalAnchorV1,
    history_cutoff: ProjectHistoryReportCutoff,
    reporter_contract_version: Stage9ReporterContractVersion,
    attempts: &[projection::Stage9ReporterAttemptEvidence],
    partial_report: Option<serde_json::Value>,
) -> CycleCatalogReadResult<FrozenStage9ReporterInput> {
    let mut keys = BTreeSet::new();
    let mut source_record_ids = BTreeSet::new();
    for attempt in attempts {
        if attempt.logical_cycle_id != triggering_cycle_id
            || attempt.stage == ody_domain::project_history::ReportableStageV1::Stage9
            || attempt.source_evidence.is_empty()
            || !keys.insert((
                attempt.logical_cycle_id.as_str(),
                attempt.report_input_key.as_str(),
                attempt.stage.code(),
                attempt.attempt_sequence.get(),
            ))
            || attempt.source_evidence.iter().any(|evidence| {
                evidence.reference().is_none_or(|reference| {
                    !source_record_ids.insert(reference.record_id().to_owned())
                })
            })
        {
            return Err(integrity(
                "Stage 9 reporter input has an invalid attempt key or source-record set",
            ));
        }
    }
    let attempts = attempts
        .iter()
        .enumerate()
        .map(|(index, attempt)| {
            let mut value = reporter_attempt_json(attempt, reporter_contract_version);
            if reporter_contract_version.uses_compact_entries() {
                compact_reporter_attempt(&mut value, index + 1);
            }
            if matches!(reporter_contract_version.evidence_version(), Stage9ReporterContractVersion::V4 | Stage9ReporterContractVersion::V5 | Stage9ReporterContractVersion::V6 | Stage9ReporterContractVersion::V7) {
                compact_reporter_narrative(&mut value);
            }
            value
        })
        .collect::<Vec<_>>();
    let format_identifier = reporter_input_format_identifier(reporter_contract_version);
    let mut packet = serde_json::json!({
        "format_identifier": format_identifier,
        "triggering_logical_cycle_id": triggering_cycle_id,
        "pre_reporter_boundary": {
            "canonical": {
                "record_id": canonical_cutoff.record_id(),
                "cycle_order": canonical_cutoff.cycle_order(),
                "envelope_hash": canonical_cutoff.envelope_hash().to_string(),
                "after_state_hash": canonical_cutoff.after_state_hash().to_string(),
                "prefix_digest_version": canonical_cutoff.prefix_digest_version(),
                "prefix_digest": canonical_cutoff.prefix_digest().to_string(),
            },
            "project_history": {
                "order": history_cutoff.order().get(),
                "event_hash": history_cutoff.event_hash().to_string(),
                "state_hash": history_cutoff.state_hash().to_string(),
            },
        },
        "attempts": attempts,
    });
    if let Some(partial) = partial_report { packet["partial_report"] = partial; }
    if reporter_contract_version.uses_compact_entries() {
        // Reading aids use the already validated identities; the lists retain binding authority.
        packet["entry_count"] = serde_json::json!(keys.len());
        packet["source_record_count"] = serde_json::json!(source_record_ids.len());
    }
    let serialized_handoff = serialize_reporter_packet(&packet, reporter_contract_version)?;
    FrozenStage9ReporterInput::new(reporter_contract_version, format_identifier, serialized_handoff)
}

fn serialize_reporter_packet(
    packet: &serde_json::Value,
    reporter_contract_version: Stage9ReporterContractVersion,
) -> CycleCatalogReadResult<String> {
    if reporter_contract_version.uses_compact_entries() {
        // Separate JSON fields into bounded lines without indentation inflating the worker input.
        serde_json::to_string_pretty(packet)
            .map(|text| text.lines().map(str::trim_start).collect::<Vec<_>>().join("\n"))
    } else {
        serde_json::to_string(packet)
    }
    .map_err(|error| integrity(format!("Stage 9 reporter input cannot encode: {error}")))
}

// V3 keeps the V2 factual projections. Canonical source wrappers and duplicated prompts are
// binding evidence, not additional narrative facts; the final report still reads their originals.
fn compact_reporter_attempt(value: &mut serde_json::Value, entry: usize) {
    value["entry"] = serde_json::json!(entry);
    if value["stage"].as_u64().is_some_and(|stage| stage >= 4) {
        if let Some(evidence) = value["source_evidence"].as_array_mut() {
            for source in evidence {
                if let Some(source) = source.as_object_mut() {
                    source.remove("detail");
                }
            }
        }
    }
    if value["delegated_instruction"]["availability"].as_str() == Some("available") {
        value.as_object_mut().expect("attempt object").remove("delegated_instruction_exact_prompt");
        if let Some(exchange) = value["orchestration_exchange"].as_object_mut() {
            exchange.remove("injection");
        }
    }
    if value["orchestra_decisions"].as_array().is_some_and(|decisions| !decisions.is_empty()) {
        value.as_object_mut().expect("attempt object").remove("orchestra_decision");
        if let Some(exchange) = value["orchestration_exchange"].as_object_mut() {
            for key in ["orchestra_judgment", "orchestra_rationale", "next_decision"] {
                exchange.remove(key);
            }
        }
    }
}

// V4 is a narrative input, not the final report's evidence store. Keep the exact outcome,
// attribution and decision facts; assembly still obtains instructions and patches from canonical.
fn compact_reporter_narrative(value: &mut serde_json::Value) {
    if value["stage"].as_u64().is_some_and(|stage| stage >= 4) {
        if let Some(sources) = value["source_evidence"].as_array_mut() {
            // Observed identities already occur once in source_record_ids. Never discard an
            // unavailable observation or use absence as evidence that a step succeeded.
            sources.retain(|source| source["availability"].as_str() != Some("OBSERVED"));
        }
    }
    if value["delegated_instruction"]["availability"].as_str() == Some("available") {
        if let Some(instruction) = value["delegated_instruction"].as_object_mut() {
            instruction.remove("stage_work_information");
        }
    }
    if let Some(files) =
        value.pointer_mut("/code_change_set/files").and_then(serde_json::Value::as_array_mut)
    {
        for file in files {
            if let Some(file) = file.as_object_mut() {
                // File, kind, reason and the change-set source retain narrative attribution.
                for key in ["hunks", "before_sha256", "after_sha256"] {
                    file.remove(key);
                }
            }
        }
    }
    // The typed matrix and correlated raw return sometimes contain the same detailed evidence.
    // Remove only the redundant copy; an independent detail must remain visible to the reporter.
    let duplicated_detail = value["orchestration_exchange"]["child_return"]["availability"]
        .as_str()
        == Some("OBSERVED")
        && value["stage8_check_matrix"]["detailed_raw_evidence"]
            .as_str()
            .zip(value["orchestration_exchange"]["child_return"]["detail"].as_str())
            .is_some_and(|(detail, raw)| !detail.is_empty() && raw.contains(detail));
    if duplicated_detail {
        if let Some(matrix) = value["stage8_check_matrix"].as_object_mut() {
            matrix.remove("detailed_raw_evidence");
        }
    }
}

fn reporter_attempt_json(
    attempt: &projection::Stage9ReporterAttemptEvidence,
    reporter_contract_version: Stage9ReporterContractVersion,
) -> serde_json::Value {
    let source_record_ids = attempt
        .source_evidence
        .iter()
        .filter_map(ReportEvidence::reference)
        .map(|reference| reference.record_id())
        .collect::<Vec<_>>();
    let source_evidence =
        attempt.source_evidence.iter().map(report_evidence_json).collect::<Vec<_>>();
    let mut value = serde_json::json!({
        "logical_cycle_id": attempt.logical_cycle_id,
        "report_input_key": attempt.report_input_key,
        "stage": attempt.stage.code(),
        "attempt_sequence": attempt.attempt_sequence.get(),
        "source_record_ids": source_record_ids,
        "source_evidence": source_evidence,
        "delegated_instruction_exact_prompt": attempt.delegated_instruction_exact_prompt,
        "orchestration_exchange": attempt
            .orchestration_exchange
            .as_ref()
            .map(orchestration_exchange_json),
    });
    if !attempt.followup_history.is_empty() {
        value["delegated_followup_history"] = serde_json::Value::Array(
            attempt.followup_history.iter().map(report_evidence_json).collect(),
        );
    }
    if reporter_contract_version.uses_authority_owner() {
        value["orchestra_decision"] = attempt
            .orchestra_decision
            .as_ref()
            .map(orchestra_decision_json)
            .unwrap_or(serde_json::Value::Null);
        value["orchestra_decisions"] = serde_json::Value::Array(
            attempt.orchestra_decisions.iter().map(orchestra_decision_json).collect(),
        );
        value["authority"] = attempt
            .authority
            .as_ref()
            .map(attempt_authority_json)
            .unwrap_or(serde_json::Value::Null);
        value["delegated_instruction"] = attempt
            .delegated_instruction
            .as_ref()
            .map(delegated_instruction_json)
            .unwrap_or(serde_json::Value::Null);
        value["code_change_set"] = attempt
            .code_change_set
            .as_ref()
            .map(code_change_set_json)
            .unwrap_or(serde_json::Value::Null);
        value["review_finding_set"] = attempt
            .review_finding_set
            .as_ref()
            .map(review_finding_set_json)
            .unwrap_or(serde_json::Value::Null);
        value["stage8_check_matrix"] = attempt
            .stage8_check_matrix
            .as_ref()
            .map(stage8_check_matrix_json)
            .unwrap_or(serde_json::Value::Null);
    }
    value
}

fn report_reference_json(
    reference: &ody_domain::project_report::ReportEvidenceReference,
) -> serde_json::Value {
    serde_json::json!({
        "record_order": reference.record_order().get(),
        "record_id": reference.record_id(),
        "source_ref": reference.source_ref(),
        "payload_hash": reference.payload_hash().to_string(),
    })
}

fn attempt_authority_json(
    authority: &ody_domain::project_report::AttemptAuthorityV1,
) -> serde_json::Value {
    serde_json::json!({
        "logical_cycle_id": authority.logical_cycle_id(),
        "stage": authority.stage().code(),
        "attempt_sequence": authority.attempt_sequence().get(),
        "owner_report_input_key": authority.owner_report_input_key(),
        "lineage_report_input_keys": authority.lineage_report_input_keys(),
        "authority_record": report_reference_json(authority.authority_record()),
    })
}

fn delegated_instruction_json(
    instruction: &ody_domain::project_report::DelegatedInstructionAvailabilityV1,
) -> serde_json::Value {
    use ody_domain::project_report::DelegatedInstructionAvailabilityV1;

    match instruction {
        DelegatedInstructionAvailabilityV1::Available(instruction) => serde_json::json!({
            "availability": "available",
            "target_role": format!("{:?}", instruction.target_role()),
            "purpose": instruction.purpose(),
            "stage_work_information": instruction.stage_work_information(),
            "approved_scope": instruction.approved_scope(),
            "success_criteria": instruction.success_criteria(),
            "stop_criteria": instruction.stop_criteria(),
            "source_reference": report_reference_json(instruction.source_reference()),
        }),
        DelegatedInstructionAvailabilityV1::Unavailable { origin, reason } => {
            serde_json::json!({
                "availability": "unavailable",
                "origin": format!("{origin:?}"),
                "reason": reason,
            })
        }
        DelegatedInstructionAvailabilityV1::NotApplicable => serde_json::json!({
            "availability": "not-applicable",
        }),
    }
}

fn code_change_set_json(
    changes: &ody_domain::project_report::StageCodeChangeSetV1,
) -> serde_json::Value {
    let correction_bases =
        changes.correction_bases().iter().map(code_correction_basis_json).collect::<Vec<_>>();
    let files = changes.files().iter().map(|file| {
        let mut value = code_change_file_json(file);
        if matches!(changes.version(), ody_domain::project_report::StageCodeChangeVersion::V2 | ody_domain::project_report::StageCodeChangeVersion::StoredV3) {
            value["diff_unavailable_reason"] = file.diff_unavailable_reason()
                .map(|reason| serde_json::json!({"code": reason.code().as_wire_value(), "detail": reason.detail()}))
                .unwrap_or(serde_json::Value::Null);
        }
        value
    }).collect::<Vec<_>>();
    serde_json::json!({
        "format_identifier": changes.format_identifier(),
        "outcome": changes.outcome().as_wire_value(),
        "unavailable_reason": changes.unavailable_reason().map(|reason| serde_json::json!({
            "code": reason.code().as_wire_value(),
            "detail": reason.detail(),
        })),
        "correction_bases": correction_bases,
        "files": files,
        "source_reference": report_reference_json(changes.source_reference()),
    })
}

fn code_correction_basis_json(
    basis: &ody_domain::project_report::StageCodeCorrectionBasisV1,
) -> serde_json::Value {
    use ody_domain::project_report::StageCodeCorrectionBasisV1;

    match basis {
        StageCodeCorrectionBasisV1::TransitionFinding { transition_record_id, transition_order,
            transition_payload_sha256, transition_envelope_sha256, finding_id } => serde_json::json!({
                "kind":"transition-finding", "transition_record_id":transition_record_id,
                "transition_order":transition_order.get(), "transition_payload_sha256":transition_payload_sha256,
                "transition_envelope_sha256":transition_envelope_sha256, "finding_id":finding_id,
            }),
        StageCodeCorrectionBasisV1::Stage6Finding {
            review_attempt_sequence,
            review_return_record_id,
            finding_id,
        } => serde_json::json!({
            "kind": "stage6-finding",
            "review_attempt_sequence": review_attempt_sequence.get(),
            "review_return_record_id": review_return_record_id,
            "finding_id": finding_id,
        }),
        StageCodeCorrectionBasisV1::Stage6NoFindings {
            review_attempt_sequence,
            review_return_record_id,
        } => serde_json::json!({
            "kind": "stage6-no-findings",
            "review_attempt_sequence": review_attempt_sequence.get(),
            "review_return_record_id": review_return_record_id,
        }),
        StageCodeCorrectionBasisV1::Stage8Verification {
            verification_attempt_sequence,
            verification_return_record_id,
        } => serde_json::json!({
            "kind": "stage8-verification",
            "verification_attempt_sequence": verification_attempt_sequence.get(),
            "verification_return_record_id": verification_return_record_id,
        }),
    }
}

fn code_change_file_json(
    file: &ody_domain::project_report::StageCodeChangeFileV1,
) -> serde_json::Value {
    let hunks = file
        .hunks()
        .iter()
        .map(|hunk| {
            let lines = hunk
                .lines()
                .iter()
                .map(|line| {
                    serde_json::json!({
                        "kind": line.kind().as_wire_value(),
                        "old_line": line.old_line().map(NonZeroU64::get),
                        "new_line": line.new_line().map(NonZeroU64::get),
                        "text": line.text(),
                    })
                })
                .collect::<Vec<_>>();
            serde_json::json!({
                "old_start": hunk.old_start(),
                "old_count": hunk.old_count(),
                "new_start": hunk.new_start(),
                "new_count": hunk.new_count(),
                "lines": lines,
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({
        "path": file.path().as_str(),
        "change_kind": file.change_kind().as_wire_value(),
        "language": file.language(),
        "reason": file.reason(),
        "before_sha256": file.before_sha256().map(|hash| hash.as_str()),
        "after_sha256": file.after_sha256().map(|hash| hash.as_str()),
        "hunks": hunks,
    })
}

fn review_finding_set_json(
    review: &ody_domain::project_report::StageReviewFindingSetV1,
) -> serde_json::Value {
    let findings = review
        .findings()
        .iter()
        .map(|finding| {
            let locations = finding
                .locations()
                .iter()
                .map(|location| {
                    serde_json::json!({
                        "path": location.path().as_str(),
                        "line_start": location.line_start().map(NonZeroU64::get),
                        "line_end": location.line_end().map(NonZeroU64::get),
                    })
                })
                .collect::<Vec<_>>();
            serde_json::json!({
                "finding_id": finding.finding_id(),
                "severity": finding.severity().as_wire_value(),
                "locations": locations,
                "problem": finding.problem(),
                "impact": finding.impact(),
                "minimum_fix": finding.minimum_fix(),
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({
        "format_identifier": ody_domain::project_report::StageReviewFindingSetV1::FORMAT_IDENTIFIER,
        "outcome": review.outcome().as_wire_value(),
        "findings": findings,
        "source_reference": report_reference_json(review.source_reference()),
    })
}

fn stage8_check_matrix_json(
    matrix: &ody_domain::canonical_delegation::Stage8CheckMatrix,
) -> serde_json::Value {
    use ody_domain::canonical_delegation::{Stage8CheckMatrixOutcome, Stage8CheckState};

    let state = |state| match state {
        Stage8CheckState::Pass => "pass",
        Stage8CheckState::Fail => "fail",
        Stage8CheckState::Unrun => "unrun",
    };
    let outcome = match matrix.outcome() {
        Stage8CheckMatrixOutcome::Pass => "pass",
        Stage8CheckMatrixOutcome::RequiredSetSatisfied => "required-set-satisfied",
        Stage8CheckMatrixOutcome::Fail => "fail",
        Stage8CheckMatrixOutcome::Unrun => "unrun",
    };
    let mut value = serde_json::json!({
        "rows": matrix.rows().iter().map(|row| serde_json::json!({
            "check_id": row.check_id(),
            "state": state(row.state()),
        })).collect::<Vec<_>>(),
        "outcome": outcome,
        "detailed_raw_evidence": std::str::from_utf8(matrix.detailed_raw_evidence()).ok(),
    });
    if let Some(s) = matrix.execution_summary() {
        value["execution_summary"] = serde_json::json!({"executed":s.executed, "adopted":s.adopted, "unrun":s.unrun});
    }
    value
}

fn orchestra_decision_json(
    decision: &ody_domain::project_report::OrchestraDecisionV1,
) -> serde_json::Value {
    serde_json::json!({
        "source_reference": report_reference_json(decision.source_reference()),
        "kind": format!("{:?}", decision.kind()),
        "rationale": decision.rationale(),
        "next": format!("{:?}", decision.next()),
    })
}

fn orchestration_exchange_json(exchange: &OrchestrationExchange) -> serde_json::Value {
    serde_json::json!({
        "injection": report_evidence_json(exchange.injection()),
        "pre_hook": report_evidence_json(exchange.pre_hook()),
        "post_hook": report_evidence_json(exchange.post_hook()),
        "logical_task": report_evidence_json(exchange.logical_task()),
        "runtime_identity": report_evidence_json(exchange.runtime_identity()),
        "child_return": report_evidence_json(exchange.agent_return()),
        "orchestra_judgment": report_evidence_json(exchange.judgment()),
        "orchestra_rationale": report_evidence_json(exchange.rationale()),
        "next_decision": report_evidence_json(exchange.next_decision()),
    })
}

fn report_evidence_json(evidence: &ReportEvidence) -> serde_json::Value {
    let reference = evidence.reference().map(|reference| {
        serde_json::json!({
            "record_order": reference.record_order().get(),
            "record_id": reference.record_id(),
            "source_ref": reference.source_ref(),
            "payload_hash": reference.payload_hash().to_string(),
        })
    });
    serde_json::json!({
        "availability": evidence_availability_name(evidence.availability()),
        "detail": evidence.detail(),
        "reference": reference,
    })
}

const fn evidence_availability_name(availability: EvidenceAvailability) -> &'static str {
    match availability {
        EvidenceAvailability::Observed => "OBSERVED",
        EvidenceAvailability::Missing => "MISSING",
        EvidenceAvailability::NotObserved => "NOT_OBSERVED",
        EvidenceAvailability::NotProviderAttested => "NOT_PROVIDER_ATTESTED",
        EvidenceAvailability::NotApplicable => "NOT_APPLICABLE",
    }
}

pub(super) fn exact_anchor(
    draft: &CycleProjectionDraft,
    order: NonZeroU64,
) -> CycleCatalogReadResult<CanonicalAnchorV1> {
    let index = usize::try_from(order.get() - 1)
        .map_err(|_| integrity("canonical order exceeds platform range"))?;
    let record =
        draft.snapshot.records().get(index).filter(|r| r.order() == order).ok_or_else(|| {
            integrity(format!("cycle {:?} has no canonical row at order {order}", draft.cycle_id))
        })?;
    let digest = draft
        .prefix_digests
        .get(index)
        .copied()
        .ok_or_else(|| integrity("missing report snapshot digest"))?;
    CanonicalAnchorV1::new(
        record.source().record_id(),
        order.get(),
        record.source().envelope_hash(),
        record.after_state().digest(),
        1,
        digest,
    )
    .map_err(|error| integrity(format!("canonical anchor is invalid: {error}")))
}

pub(super) fn last_reportable_order(
    draft: &CycleProjectionDraft,
) -> CycleCatalogReadResult<NonZeroU64> {
    let mut reportable = None;
    let mut post_report_scope_seen = false;
    for record in draft.snapshot.records() {
        if record.source().stage().number() > CanonicalStage::Verification.number() {
            post_report_scope_seen = true;
        } else {
            if post_report_scope_seen {
                return Err(integrity("Stage 1~8 evidence appears after Stage 9 or Stage 10"));
            }
            reportable = Some(record.order());
        }
    }
    reportable.ok_or_else(|| integrity("canonical cycle has no Stage 1~8 evidence"))
}

pub(super) fn positive(value: u64, label: &str) -> CycleCatalogReadResult<NonZeroU64> {
    NonZeroU64::new(value).ok_or_else(|| integrity(format!("{label} is zero")))
}
