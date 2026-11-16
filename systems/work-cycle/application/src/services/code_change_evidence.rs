//! Program-retained code evidence in the existing canonical stream.
//!
//! Filesystem capture belongs to the outer adapter. This module owns byte comparison,
//! immutable first-before selection, lineage checks and short-return resolution.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use base64::{Engine as _, engine::general_purpose::STANDARD};

use ody_domain::canonical_cycle::{CanonicalStage, CycleState};
use ody_domain::canonical_delegation::CompleteDelegatedInjection;
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    CycleStateFingerprint, PersistedControlKind, PersistedCycleAction, Sha256Digest,
};
use ody_domain::project_report::{
    DevelopmentEvidencePathV1, ReportEvidenceReference, StageCodeChangeSetV1,
    StageCodeChangeVersion,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::canonical_evidence_service::CanonicalEvidenceService;
use super::stage_report_evidence_decoder::{
    self as decoder, StageReportEvidenceDecodeError, StageReportEvidenceKind,
};
use crate::ports::canonical_evidence_store::StoredCanonicalSource;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const TRANSITION_SCHEMA: &str = "xavi.code-evidence.v3";
const SCHEMA: &str = "xavi.code-evidence.v2";
const LEGACY_SCHEMA: &str = "xavi.code-evidence.v1";
mod stored_diff_profiles;

/// Exact file bytes. Absent content is distinct from an empty present file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotFile {
    /// ProjectRoot-relative plain-file path.
    pub path: String,
    /// Original bytes, with no line-ending or UTF-8 normalization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_hex: Option<String>,
    /// New UTF-8 content, without normalization or lossy replacement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_utf8: Option<String>,
    /// New non-UTF-8 content in canonical padded Base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_base64: Option<String>,
}

impl SnapshotFile {
    /// Retains observed bytes without interpreting code or using a Git baseline.
    pub fn new(path: String, bytes: Option<&[u8]>) -> Result<Self> {
        DevelopmentEvidencePathV1::new(path.clone())?;
        let (bytes_utf8, bytes_base64) = match bytes {
            None => (None, None),
            Some(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) => (Some(text.to_owned()), None),
                Err(_) => (None, Some(STANDARD.encode(bytes))),
            },
        };
        Ok(Self { path, bytes_hex: None, bytes_utf8, bytes_base64 })
    }

    /// Whether the captured file exists, independent of its storage representation.
    pub fn is_present(&self) -> bool {
        self.bytes_hex.is_some() || self.bytes_utf8.is_some() || self.bytes_base64.is_some()
    }

    /// Recovers the exact retained bytes, rejecting noncanonical encodings.
    pub fn bytes(&self) -> Result<Option<Vec<u8>>> {
        Ok(self.decoded_bytes()?.map(Cow::into_owned))
    }

    // Validation and diff only borrow retained UTF-8; legacy/binary codecs still decode strictly.
    fn decoded_bytes(&self) -> Result<Option<Cow<'_, [u8]>>> {
        DevelopmentEvidencePathV1::new(self.path.clone())?;
        match (&self.bytes_hex, &self.bytes_utf8, &self.bytes_base64) {
            (None, None, None) => Ok(None),
            (Some(text), None, None) => Ok(Some(Cow::Owned(unhex(text)?))),
            (None, Some(text), None) => Ok(Some(Cow::Borrowed(text.as_bytes()))),
            (None, None, Some(text)) => Ok(Some(Cow::Owned(STANDARD.decode(text)?))),
            _ => Err("snapshot contains conflicting byte representations".into()),
        }
    }
}

/// AI-supplied meaning only. Hashes, kinds and hunks never enter through this input.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileMeaning {
    /// Exact captured path.
    pub path: String,
    /// Implementation intent, subject to independent review.
    pub reason: String,
    /// Optional language for display.
    pub language: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence {
    schema: String,
    event: String,
    injection_record_id: String,
    binding_record_id: String,
    attempt_sequence: u64,
    files: Vec<SnapshotFile>,
    before_sources: Vec<String>,
    changes: Option<Value>,
}

/// Short canonical action projection; the full artifact occurs only in the source payload.
pub fn projection(payload: &[u8]) -> Vec<u8> {
    projection_from_hash(Sha256Digest::of_payload(payload))
}

/// Reuses an immutable envelope's already verified payload digest during replay.
pub(crate) fn projection_from_hash(payload_hash: Sha256Digest) -> Vec<u8> {
    let mut bytes = vec![1];
    bytes.extend_from_slice(payload_hash.as_bytes());
    bytes
}

/// Distinguishes machine evidence without reinterpreting any historical action tag.
pub fn is_record(record: &StoredCanonicalSource) -> bool {
    matches!(record.action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::CodeChangeEvidence)
}

fn data(record: &StoredCanonicalSource) -> Result<std::rc::Rc<Evidence>> {
    if !is_record(record) {
        return Err("source is not program code evidence".into());
    }
    super::delegated_lifecycle_service::DelegatedValidationMemoFrame::decoded_code_evidence(
        record, || decode_data(record),
    )
}

fn decode_data(record: &StoredCanonicalSource) -> Result<Evidence> {
    let body: Evidence = serde_json::from_slice(record.source().payload())?;
    if body.schema != SCHEMA && body.schema != LEGACY_SCHEMA && body.schema != TRANSITION_SCHEMA {
        return Err("unknown code evidence schema".into());
    }
    let mut paths = BTreeSet::new();
    for file in &body.files {
        if (body.schema == LEGACY_SCHEMA && (file.bytes_utf8.is_some() || file.bytes_base64.is_some()))
            || (body.schema != LEGACY_SCHEMA && file.bytes_hex.is_some())
        {
            return Err("snapshot representation differs from its schema".into());
        }
        file.decoded_bytes()?;
        if !paths.insert(&file.path) {
            return Err("duplicate captured file".into());
        }
    }
    Ok(body)
}

/// Selects the first capture in this exact injection/binding. Followups never replace it.
pub fn before_files(
    records: &[StoredCanonicalSource],
    injection: &str,
    binding: &str,
) -> Result<(Vec<SnapshotFile>, Vec<String>)> {
    let mut files = BTreeMap::new();
    let mut sources = Vec::new();
    for record in records.iter().filter(|record| is_record(record)) {
        let body = data(record)?;
        if body.injection_record_id != injection
            || body.binding_record_id != binding
            || body.event != "capture"
        {
            continue;
        }
        for file in &body.files {
            if files.insert(file.path.clone(), file.clone()).is_some() {
                return Err("first-before evidence was captured twice".into());
            }
        }
        sources.push(record.source().record_id().to_owned());
    }
    Ok((files.into_values().collect(), sources))
}

/// Appends exact program bytes under an already verified current delegate binding.
/// The caller must prove the current actor; the store rechecks content and lineage.
pub fn append(
    service: &CanonicalEvidenceService,
    records: &[StoredCanonicalSource],
    state: CycleState,
    injection_record: &StoredCanonicalSource,
    binding: &StoredCanonicalSource,
    files: Vec<SnapshotFile>,
    meanings: Option<Vec<FileMeaning>>,
    captured_at: &str,
) -> Result<String> {
    let injection = CompleteDelegatedInjection::decode(injection_record.source().payload())?;
    let (before, sources) =
        before_files(records, injection_record.source().record_id(), binding.source().record_id())?;
    let (event, files, changes, before_sources) = if let Some(meanings) = meanings {
        let changes = generate_changes(&before, &files, &meanings, correction_bases(&injection)?)?;
        ("seal", files, Some(changes), sources)
    } else {
        let files = files
            .into_iter()
            .filter(|file| !before.iter().any(|old| old.path == file.path))
            .collect::<Vec<_>>();
        if files.is_empty() {
            return Err(
                "all requested files already have their first before; use seal after editing"
                    .into(),
            );
        }
        ("capture", files, None, Vec::new())
    };
    let body = Evidence {
        schema: if injection.stage_code_change_contract_version() == Some(StageCodeChangeVersion::V4) { TRANSITION_SCHEMA } else { SCHEMA }.into(),
        event: event.into(),
        injection_record_id: injection_record.source().record_id().into(),
        binding_record_id: binding.source().record_id().into(),
        attempt_sequence: injection.attempt().sequence().get(),
        files,
        before_sources,
        changes,
    };
    let payload = serde_json::to_vec(&body)?;
    let id = format!("code-evidence-{}", Sha256Digest::of_payload(&payload));
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.clone(),
            cycle_id: injection.cycle_id().into(),
            source_ref: format!("program-code-evidence:{id}"),
            stage: injection.attempt().stage(),
            role: CanonicalRole::Codegen,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: captured_at.into(),
            runtime: binding.source().runtime().clone(),
            related_source_record_ids: std::iter::once(body.injection_record_id.clone())
                .chain(std::iter::once(body.binding_record_id.clone()))
                .chain(body.before_sources.iter().cloned())
                .collect(),
        },
        payload,
    )?;
    let short = short_return(&injection, &id, source.payload_hash())?;
    if records.iter().any(|record| {
        record.source().record_id() == id
            && record.source().payload() == source.payload()
            && record.source().runtime() == source.runtime()
    }) {
        return Ok(short);
    }
    let next_order = records
        .last()
        .map_or(0, |record| record.order().get())
        .checked_add(1)
        .ok_or("code evidence order overflow")?;
    let candidate = StoredCanonicalSource::new(
        std::num::NonZeroU64::new(next_order).ok_or("zero code evidence order")?,
        source.clone(),
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(state),
        Some(PersistedCycleAction::control(
            state,
            PersistedControlKind::CodeChangeEvidence,
            projection(source.payload()),
        )?),
    );
    validate_record(&candidate, records)?;
    service.append_control_action(
        state,
        records.last().map_or(0, |record| record.order().get()),
        source.clone(),
        PersistedControlKind::CodeChangeEvidence,
        projection(source.payload()),
    )?;
    Ok(short)
}

/// Checks producer identity, attempt, original captures and regenerated diff at store/replay.
pub fn validate_record(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<()> {
    let frame = super::delegated_lifecycle_service::DelegatedValidationMemoFrame::enter(prior);
    frame.code_evidence(record, || validate_record_uncached(record, prior)).map_err(|error| {
        format!("code evidence validation failed: cycle={} order={} record={}: {error}",
            record.source().cycle_id(), record.order(), record.source().record_id()).into()
    })
}

fn validate_record_uncached(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<()> {
    let body = data(record)?;
    let source = record.source();
    let injection_record = prior
        .iter()
        .find(|row| row.source().record_id() == body.injection_record_id)
        .ok_or("code evidence injection is missing")?;
    let binding = super::delegated_lifecycle_service::DelegatedLifecycleService::executing_code_binding(
        prior, &body.injection_record_id,
    )?;
    let injection = CompleteDelegatedInjection::decode(injection_record.source().payload())?;
    if !injection.stage_code_change_contract_version().is_some_and(|version| version.is_stored_reference())
        || (body.schema == TRANSITION_SCHEMA) != (injection.stage_code_change_contract_version() == Some(StageCodeChangeVersion::V4))
        || record.before_state() != injection.state_fingerprint()
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || body.attempt_sequence != injection.attempt().sequence().get()
        || binding.source().record_id() != body.binding_record_id
        || binding.source().related_source_record_ids().first() != Some(&body.injection_record_id)
        || source.runtime() != binding.source().runtime()
        || source.role() != CanonicalRole::Codegen
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.record_id() != format!("code-evidence-{}", source.payload_hash())
        || source.related_source_record_ids()
            != std::iter::once(body.injection_record_id.clone())
                .chain(std::iter::once(body.binding_record_id.clone()))
                .chain(body.before_sources.clone())
                .collect::<Vec<_>>()
    {
        return Err("code evidence owner, attempt or lineage differs".into());
    }
    let (before, sources) =
        before_files(prior, &body.injection_record_id, &body.binding_record_id)?;
    match body.event.as_str() {
        "capture"
            if body.changes.is_none()
                && body.before_sources.is_empty()
                && !body.files.is_empty() =>
        {
            if body.files.iter().any(|file| before.iter().any(|old| old.path == file.path)) {
                return Err("first before cannot be replaced".into());
            }
        }
        "seal" if body.before_sources == sources => {
            let changes = body.changes.as_ref().ok_or("seal lacks computed changes")?;
            let meanings = changes["files"].as_array().ok_or("seal lacks file inventory")?.iter()
                .map(|file| serde_json::from_value(json!({"path":file["path"],"reason":file["reason"],"language":file["language"]})))
                .collect::<std::result::Result<Vec<FileMeaning>, _>>()?;
            let mut computed = calculate_changes(
                &before, &body.files, &meanings, correction_bases(&injection)?,
            )?;
            if !computed.matches_stored(changes) {
                return Err("stored diff differs from exact before/after bytes".into());
            }
            decode_changes(&injection, changes, reference(record)?)?;
        }
        _ => return Err("invalid code evidence event".into()),
    }
    Ok(())
}

/// Strictly resolves a V3 return from the same canonical prefix; older contracts stay byte-exact.
pub fn decode_return(
    injection: &CompleteDelegatedInjection,
    records: &[&StoredCanonicalSource],
    payload: &[u8],
    source: ReportEvidenceReference,
) -> std::result::Result<StageCodeChangeSetV1, StageReportEvidenceDecodeError> {
    if !injection.stage_code_change_contract_version().is_some_and(|version| version.is_stored_reference()) {
        return decode_legacy(
            injection,
            payload,
            source,
            injection
                .stage_code_change_contract_version()
                .ok_or_else(|| malformed("instruction has no code contract"))?,
        );
    }
    (|| -> Result<_> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Reference {
            schema: String,
            evidence_record_id: String,
            evidence_sha256: String,
        }
        let prefix = format!(
            "{}\n{}\n",
            injection.delegated_return_correlation_line(),
            injection.stage_code_change_contract_version().ok_or("code contract absent")?.header()
        );
        let text = std::str::from_utf8(payload)?
            .strip_prefix(&prefix)
            .ok_or("code reference correlation/header differs")?;
        if !text.ends_with('}') {
            return Err("code reference has trailing bytes".into());
        }
        let returned: Reference = serde_json::from_str(text)?;
        if returned.schema != injection.stage_code_change_contract_version().ok_or("code contract absent")?.format_identifier() {
            return Err("code reference schema differs".into());
        }
        let artifact = records
            .iter()
            .find(|record| record.source().record_id() == returned.evidence_record_id)
            .ok_or("referenced code evidence is missing")?;
        let body = data(artifact)?;
        let actual_return = records
            .iter()
            .find(|record| record.source().record_id() == source.record_id())
            .ok_or("original reference return is missing from the canonical prefix")?;
        let expected_parent = if actual_return.source().kind() == CanonicalSourceKind::AgentReturn {
            body.binding_record_id.clone()
        } else {
            use ody_domain::canonical_delegation::followup::DelegatedFollowupEvent;
            let followup = super::delegated_lifecycle_service::followup::decode(actual_return)?
                .ok_or("code reference is not an actual delegated return")?;
            if followup.injection_id != body.injection_record_id
                || followup.attempt_sequence.get() != body.attempt_sequence
                || followup.source_payload_hash != actual_return.source().payload_hash()
            {
                return Err("code followup differs from its assignment".into());
            }
            let DelegatedFollowupEvent::Returned { pre_id } = followup.event else {
                return Err("code reference is not a followup return".into());
            };
            pre_id
        };
        if actual_return.source().payload() != payload
            || actual_return.source().payload_hash() != source.payload_hash()
            || actual_return.order() != source.record_order()
            || actual_return.source().source_ref() != source.source_ref()
            || actual_return.source().related_source_record_ids()
                != [body.injection_record_id.clone(), expected_parent]
        {
            return Err("code evidence reference differs from its exact return lineage".into());
        }
        if body.event != "seal"
            || artifact.source().cycle_id() != injection.cycle_id()
            || body.attempt_sequence != injection.attempt().sequence().get()
            || artifact.source().stage() != injection.attempt().stage()
            || artifact.source().payload_hash().to_string() != returned.evidence_sha256
            || records
                .iter()
                .find(|record| record.source().record_id() == body.injection_record_id)
                .is_none_or(|record| record.source().payload() != injection.encode())
            || artifact.order() >= actual_return.order()
            || actual_return.source().runtime().runtime_agent_id()
                != artifact.source().runtime().runtime_agent_id()
        {
            return Err("code reference hash, owner, attempt or cutoff differs".into());
        }
        let cutoff = actual_return.order().get();
        if records.iter().any(|record| {
            record.order() > artifact.order()
                && record.order().get() < cutoff
                && is_record(record)
                && data(record).is_ok_and(|later| {
                    later.injection_record_id == body.injection_record_id
                        && later.binding_record_id == body.binding_record_id
                })
        }) {
            return Err("return references a superseded code seal".into());
        }
        decode_changes(injection, body.changes.as_ref().ok_or("code seal has no changes")?, source)
    })()
    .map_err(|error| malformed(&error.to_string()))
}

fn decode_legacy(
    injection: &CompleteDelegatedInjection,
    payload: &[u8],
    source: ReportEvidenceReference,
    version: StageCodeChangeVersion,
) -> std::result::Result<StageCodeChangeSetV1, StageReportEvidenceDecodeError> {
    match injection.attempt().stage() {
        CanonicalStage::Implementation => decoder::decode_stage5_code_change_set_for_contract(
            Some(payload),
            &injection.delegated_return_correlation_line(),
            source,
            version,
        ),
        CanonicalStage::Correction => {
            decoder::decode_stage7_work_input(injection.stage_work_input()).and_then(|work| {
                decoder::decode_stage7_code_change_set_for_contract(
                    Some(payload),
                    &injection.delegated_return_correlation_line(),
                    source,
                    work.correction_source(),
                    version,
                )
            })
        }
        _ => Err(malformed("code evidence is restricted to Stage 5/7")),
    }
}

fn decode_changes(
    injection: &CompleteDelegatedInjection,
    changes: &Value,
    source: ReportEvidenceReference,
) -> Result<StageCodeChangeSetV1> {
    let version = if injection.stage_code_change_contract_version() == Some(StageCodeChangeVersion::V4) {
        StageCodeChangeVersion::StoredV3
    } else { StageCodeChangeVersion::V2 };
    let payload = format!("{}\n{}\n{changes}", injection.delegated_return_correlation_line(), version.header());
    Ok(decode_legacy(injection, payload.as_bytes(), source, version)?)
}

fn malformed(detail: &str) -> StageReportEvidenceDecodeError {
    StageReportEvidenceDecodeError::Malformed {
        kind: StageReportEvidenceKind::CodeChange,
        detail: detail.into(),
    }
}

/// Produces only the bounded, exact final return; its evidence is already durable.
pub fn short_return(
    injection: &CompleteDelegatedInjection,
    id: &str,
    hash: Sha256Digest,
) -> Result<String> {
    let version = injection.stage_code_change_contract_version()
        .filter(|version| version.is_stored_reference()).ok_or("code reference requires a stored-evidence contract")?;
    Ok(format!(
        "{}\n{}\n{}",
        injection.delegated_return_correlation_line(),
        version.header(),
        json!({"schema":version.format_identifier(),"evidence_record_id":id,"evidence_sha256":hash.to_string()})
    ))
}

/// Selective read for root/review: metadata by default, one file's hunks on explicit selection.
pub fn read(record: &StoredCanonicalSource, path: Option<&str>) -> Result<Value> {
    let body = data(record)?;
    let changes = body.changes.as_ref().ok_or("capture has no completed diff")?;
    read_changes(record, changes, path)
}

/// Inspects retained capture metadata or a completed seal without promoting a capture to a diff.
/// The sealed-only `read` API keeps its existing contract for program consumers.
pub fn inspect(record: &StoredCanonicalSource, path: Option<&str>) -> Result<Value> {
    let body = data(record)?;
    if body.event != "capture" {
        return read_changes(record, body.changes.as_ref().ok_or("code evidence has no completed diff")?, path);
    }
    if body.changes.is_some() {
        return Err("capture cannot contain completed changes".into());
    }
    let mut files = Vec::new();
    for file in &body.files {
        if path.is_some_and(|selected| selected != file.path) {
            continue;
        }
        let bytes = file.decoded_bytes()?;
        files.push(json!({"path":file.path,"exists":bytes.is_some(),
            "byte_length":bytes.as_deref().map(<[u8]>::len),
            "sha256":bytes.as_deref().map(|bytes| Sha256Digest::of_payload(bytes).to_string())}));
    }
    if path.is_some() && files.is_empty() {
        return Err("path is not in this capture".into());
    }
    Ok(json!({
        "reference":{"record_id":record.source().record_id(),"sha256":record.source().payload_hash().to_string()},
        "capture":{"injection_record_id":body.injection_record_id,"binding_record_id":body.binding_record_id,
            "attempt_sequence":body.attempt_sequence,"files":files},
        "completed_diff":false
    }))
}

fn read_changes(record: &StoredCanonicalSource, changes: &Value, path: Option<&str>) -> Result<Value> {
    if let Some(path) = path {
        return changes["files"]
            .as_array()
            .ok_or("missing inventory")?
            .iter()
            .find(|file| file["path"] == path)
            .cloned()
            .ok_or_else(|| "path is not in this evidence".into());
    }
    let mut summary = changes.clone();
    for file in summary["files"].as_array_mut().ok_or("missing inventory")? {
        file.as_object_mut().ok_or("invalid file")?.remove("hunks");
    }
    Ok(
        json!({"reference": {"record_id":record.source().record_id(),"sha256":record.source().payload_hash().to_string()},"changes":summary}),
    )
}

fn reference(record: &StoredCanonicalSource) -> Result<ReportEvidenceReference> {
    Ok(ReportEvidenceReference::new(
        record.order(),
        record.source().record_id(),
        record.source().source_ref(),
        record.source().payload_hash(),
    )?)
}

fn correction_bases(injection: &CompleteDelegatedInjection) -> Result<Value> {
    if injection.attempt().stage() != CanonicalStage::Correction {
        return Ok(json!([]));
    }
    let work = decoder::decode_stage7_work_input(injection.stage_work_input())?;
    Ok(work.correction_source().code_change_bases_json()?)
}

/// Computes a complete file inventory and text hunks, independent of model response limits.
pub fn generate_changes(
    before: &[SnapshotFile],
    after: &[SnapshotFile],
    meanings: &[FileMeaning],
    bases: Value,
) -> Result<Value> {
    let mut computed = calculate_changes(before, after, meanings, bases)?;
    computed.render(CURRENT_DIFF_DETAILS);
    Ok(computed.value)
}

// Presentation of newly generated evidence. Historical validation never reads this table.
// Changing stored output requires a new explicit format/profile; do not edit old profiles.
const CURRENT_DIFF_DETAILS: [&str; 4] = [
    "Non-UTF-8 bytes are retained in canonical evidence.",
    "NUL-containing bytes are retained in canonical evidence.",
    "Embedded carriage returns cannot be represented by the line contract; exact bytes are retained.",
    "An empty file was added or deleted; there are no logical lines. Exact presence and hashes are retained.",
];

#[derive(Clone, Copy)]
enum DiffLimitation { NonUtf8, Nul, CarriageReturn, EmptyFile }

impl DiffLimitation {
    fn code(self) -> &'static str {
        match self {
            Self::NonUtf8 | Self::Nul => "binary-change",
            Self::CarriageReturn | Self::EmptyFile => "unrepresentable-lines",
        }
    }
}

struct CalculatedChanges {
    value: Value,
    // Derived solely from the exact before/after bytes, never from stored descriptions.
    limitations: Vec<(usize, DiffLimitation)>,
}

impl CalculatedChanges {
    fn render(&mut self, details: [&str; 4]) {
        for &(index, reason) in &self.limitations {
            self.value["files"][index]["diff_unavailable_reason"] =
                json!({"code":reason.code(), "detail":details[reason as usize]});
        }
    }

    fn matches_stored(&mut self, stored: &Value) -> bool {
        // One diff computation; only the small generated reason fields are rerendered.
        // A whole record must match one known profile, including every hash and hunk.
        for profile in [stored_diff_profiles::ENGLISH, stored_diff_profiles::KOREAN] {
            self.render(profile);
            if self.value == *stored { return true; }
        }
        false
    }
}

fn calculate_changes(
    before: &[SnapshotFile],
    after: &[SnapshotFile],
    meanings: &[FileMeaning],
    bases: Value,
) -> Result<CalculatedChanges> {
    fn index(files: &[SnapshotFile]) -> Result<BTreeMap<String, Option<Cow<'_, [u8]>>>> {
        let mut map = BTreeMap::new();
        for file in files {
            if map.insert(file.path.clone(), file.decoded_bytes()?).is_some() {
                return Err("duplicate snapshot path".into());
            }
        }
        Ok(map)
    }
    let before = index(before)?;
    let after = index(after)?;
    if before.keys().ne(after.keys()) {
        return Err("seal paths differ from captured first-before inventory".into());
    }
    let mut meaning_map = BTreeMap::new();
    for meaning in meanings {
        if meaning.reason.trim().is_empty()
            || meaning.reason.contains('\0')
            || meaning_map.insert(meaning.path.clone(), meaning).is_some()
        {
            return Err("missing/duplicate file meaning".into());
        }
    }
    let mut files = Vec::new();
    let mut limitations = Vec::new();
    for (path, old) in before {
        let new = &after[&path];
        if &old == new {
            continue;
        }
        let meaning = meaning_map.remove(&path).ok_or("changed captured file lacks a reason")?;
        let (hunks, unavailable) =
            diff(old.as_deref().unwrap_or_default(), new.as_deref().unwrap_or_default());
        if let Some(reason) = unavailable { limitations.push((files.len(), reason)); }
        files.push(json!({"path":path,"change_kind":if old.is_none() {"added"} else if new.is_none() {"deleted"} else {"modified"},
            "language":meaning.language.as_deref().unwrap_or("text"),"reason":meaning.reason,
            "before_sha256":old.as_deref().map(|bytes|Sha256Digest::of_payload(bytes).to_string()),
            "after_sha256":new.as_deref().map(|bytes|Sha256Digest::of_payload(bytes).to_string()),
            "hunks":hunks,"diff_unavailable_reason":null}));
    }
    if !meaning_map.is_empty() {
        return Err("meaning names an uncaptured or unchanged file".into());
    }
    Ok(CalculatedChanges {
        value: json!({"schema":if bases.as_array().is_some_and(|items| items.iter().any(|b| b["kind"] == "transition-finding")) { "xavi.stage-code-change-set.v3" } else { "xavi.stage-code-change-set.v2" },"outcome":if files.is_empty() {"no-change"} else {"changed"},
            "unavailable_reason":null,"correction_bases":bases,"files":files}),
        limitations,
    })
}

fn diff(old: &[u8], new: &[u8]) -> (Vec<Value>, Option<DiffLimitation>) {
    let limited = |reason| (Vec::new(), Some(reason));
    let (Ok(old), Ok(new)) = (std::str::from_utf8(old), std::str::from_utf8(new)) else {
        return limited(DiffLimitation::NonUtf8);
    };
    if old.contains('\0') || new.contains('\0') {
        return limited(DiffLimitation::Nul);
    }
    let text = |line: &str| {
        line.strip_suffix('\n')
            .unwrap_or(line)
            .strip_suffix('\r')
            .unwrap_or(line.strip_suffix('\n').unwrap_or(line))
            .to_owned()
    };
    let old = old.split_inclusive('\n').collect::<Vec<_>>();
    let new = new.split_inclusive('\n').collect::<Vec<_>>();
    if old.iter().chain(&new).any(|line| text(line).contains('\r')) {
        return limited(DiffLimitation::CarriageReturn);
    }
    let mut ranges = Vec::new();
    diff_ranges(&old, &new, 0, 0, &mut ranges);
    if ranges.is_empty() {
        return limited(DiffLimitation::EmptyFile);
    }
    let hunks = ranges.into_iter().map(|(a,b,c,d)| {
        let mut lines = Vec::new();
        for i in a..b { lines.push(json!({"kind":"deletion","old_line":i+1,"new_line":null,"text":text(old[i])})); }
        for i in c..d { lines.push(json!({"kind":"addition","old_line":null,"new_line":i+1,"text":text(new[i])})); }
        json!({"old_start":if a==b {a} else {a+1},"old_count":b-a,"new_start":if c==d {c} else {c+1},"new_count":d-c,"lines":lines})
    }).collect();
    (hunks, None)
}

// Patience anchors keep memory linear. Unmatched gaps remain exact replacement hunks;
// no size/time cutoff drops evidence or changes the observed bytes.
fn diff_ranges(
    old: &[&str],
    new: &[&str],
    old_offset: usize,
    new_offset: usize,
    out: &mut Vec<(usize, usize, usize, usize)>,
) {
    let mut pending = vec![(0, old.len(), 0, new.len())];
    while let Some((mut a, mut b, mut c, mut d)) = pending.pop() {
        while a < b && c < d && old[a] == new[c] {
            a += 1;
            c += 1;
        }
        while a < b && c < d && old[b - 1] == new[d - 1] {
            b -= 1;
            d -= 1;
        }
        if a == b && c == d {
            continue;
        }
        let mut left = BTreeMap::new();
        let mut right = BTreeMap::new();
        for i in a..b {
            left.entry(old[i])
                .and_modify(|value: &mut Option<usize>| *value = None)
                .or_insert(Some(i));
        }
        for i in c..d {
            right
                .entry(new[i])
                .and_modify(|value: &mut Option<usize>| *value = None)
                .or_insert(Some(i));
        }
        let mut pairs = left
            .into_iter()
            .filter_map(|(line, i)| Some((i?, right.get(line).copied().flatten()?)))
            .collect::<Vec<_>>();
        pairs.sort_unstable();
        let mut tails: Vec<usize> = Vec::new();
        let mut previous = vec![None; pairs.len()];
        for (i, &(_, y)) in pairs.iter().enumerate() {
            let at = tails.partition_point(|&index| pairs[index].1 < y);
            if at > 0 {
                previous[i] = Some(tails[at - 1]);
            }
            if at == tails.len() {
                tails.push(i);
            } else {
                tails[at] = i;
            }
        }
        let mut anchors = Vec::new();
        let mut cursor = tails.last().copied();
        while let Some(i) = cursor {
            anchors.push(pairs[i]);
            cursor = previous[i];
        }
        anchors.reverse();
        if anchors.is_empty() {
            out.push((a + old_offset, b + old_offset, c + new_offset, d + new_offset));
            continue;
        }
        for (x, y) in anchors {
            pending.push((a, x, c, y));
            a = x + 1;
            c = y + 1;
        }
        pending.push((a, b, c, d));
    }
    out.sort_unstable();
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    if text.len() % 2 != 0
        || !text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("noncanonical snapshot bytes".into());
    }
    Ok((0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("validated hex"))
        .collect())
}
