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
const SCHEMA: &str = "xavi.code-evidence.v2";
const LEGACY_SCHEMA: &str = "xavi.code-evidence.v1";
#[cfg(test)]
mod case25_codec_tests;
#[cfg(test)]
mod rereview_bytes_tests;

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
            _ => Err("스냅샷에 서로 충돌하는 바이트 표현이 있습니다".into()),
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
        return Err("원본이 프로그램 생성 코드 근거가 아닙니다".into());
    }
    super::delegated_lifecycle_service::DelegatedValidationMemoFrame::decoded_code_evidence(
        record, || decode_data(record),
    )
}

fn decode_data(record: &StoredCanonicalSource) -> Result<Evidence> {
    let body: Evidence = serde_json::from_slice(record.source().payload())?;
    if body.schema != SCHEMA && body.schema != LEGACY_SCHEMA {
        return Err("알 수 없는 코드 근거 스키마입니다".into());
    }
    let mut paths = BTreeSet::new();
    for file in &body.files {
        if (body.schema == LEGACY_SCHEMA && (file.bytes_utf8.is_some() || file.bytes_base64.is_some()))
            || (body.schema == SCHEMA && file.bytes_hex.is_some())
        {
            return Err("스냅샷 표현이 해당 스키마와 다릅니다".into());
        }
        file.decoded_bytes()?;
        if !paths.insert(&file.path) {
            return Err("포착한 파일이 중복됩니다".into());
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
                return Err("최초 before 근거를 두 번 포착했습니다".into());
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
                "요청한 모든 파일에 최초 before가 이미 있습니다; 수정 후 seal을 사용하세요"
                    .into(),
            );
        }
        ("capture", files, None, Vec::new())
    };
    let body = Evidence {
        schema: SCHEMA.into(),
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
    let short = short_return(&injection, &id, source.payload_hash());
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
        .ok_or("코드 근거 순서 값이 범위를 초과했습니다")?;
    let candidate = StoredCanonicalSource::new(
        std::num::NonZeroU64::new(next_order).ok_or("코드 근거 순서 값이 0입니다")?,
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
    frame.code_evidence(record, || validate_record_uncached(record, prior))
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
        .ok_or("코드 근거의 지시 주입이 없습니다")?;
    let binding = super::delegated_lifecycle_service::DelegatedLifecycleService::executing_code_binding(
        prior, &body.injection_record_id,
    )?;
    let injection = CompleteDelegatedInjection::decode(injection_record.source().payload())?;
    if injection.stage_code_change_contract_version() != Some(StageCodeChangeVersion::V3)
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
        return Err("코드 근거의 소유자, 시도 또는 계보가 다릅니다".into());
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
                return Err("최초 before는 교체할 수 없습니다".into());
            }
        }
        "seal" if body.before_sources == sources => {
            let changes = body.changes.as_ref().ok_or("seal에 계산된 변경 집합이 없습니다")?;
            let meanings = changes["files"].as_array().ok_or("seal에 파일 목록이 없습니다")?.iter()
                .map(|file| serde_json::from_value(json!({"path":file["path"],"reason":file["reason"],"language":file["language"]})))
                .collect::<std::result::Result<Vec<FileMeaning>, _>>()?;
            if *changes
                != generate_changes(&before, &body.files, &meanings, correction_bases(&injection)?)?
            {
                return Err("저장된 diff가 정확한 변경 전후 바이트와 다릅니다".into());
            }
            decode_changes(&injection, changes, reference(record)?)?;
        }
        _ => return Err("유효하지 않은 코드 근거 이벤트입니다".into()),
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
    if injection.stage_code_change_contract_version() != Some(StageCodeChangeVersion::V3) {
        return decode_legacy(
            injection,
            payload,
            source,
            injection
                .stage_code_change_contract_version()
                .ok_or_else(|| malformed("지시에 코드 계약이 없습니다"))?,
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
            "{}\nXAVI_STAGE_CODE_CHANGE_REFERENCE_V1\n",
            injection.delegated_return_correlation_line()
        );
        let text = std::str::from_utf8(payload)?
            .strip_prefix(&prefix)
            .ok_or("코드 참조의 상관관계 줄 또는 헤더가 다릅니다")?;
        if !text.ends_with('}') {
            return Err("코드 참조 뒤에 추가 바이트가 있습니다".into());
        }
        let returned: Reference = serde_json::from_str(text)?;
        if returned.schema != "xavi.stage-code-change-reference.v1" {
            return Err("코드 참조 스키마가 다릅니다".into());
        }
        let artifact = records
            .iter()
            .find(|record| record.source().record_id() == returned.evidence_record_id)
            .ok_or("참조한 코드 근거가 없습니다")?;
        let body = data(artifact)?;
        let actual_return = records
            .iter()
            .find(|record| record.source().record_id() == source.record_id())
            .ok_or("정식 기록의 접두 범위에 원래 참조 반환이 없습니다")?;
        let expected_parent = if actual_return.source().kind() == CanonicalSourceKind::AgentReturn {
            body.binding_record_id.clone()
        } else {
            use ody_domain::canonical_delegation::followup::DelegatedFollowupEvent;
            let followup = super::delegated_lifecycle_service::followup::decode(actual_return)?
                .ok_or("코드 참조가 실제 위임 반환이 아닙니다")?;
            if followup.injection_id != body.injection_record_id
                || followup.attempt_sequence.get() != body.attempt_sequence
                || followup.source_payload_hash != actual_return.source().payload_hash()
            {
                return Err("코드 후속 작업이 원래 작업 배정과 다릅니다".into());
            }
            let DelegatedFollowupEvent::Returned { pre_id } = followup.event else {
                return Err("코드 참조가 후속 반환이 아닙니다".into());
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
            return Err("코드 근거 참조가 정확한 반환 계보와 다릅니다".into());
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
            return Err("코드 참조의 해시, 소유자, 시도 또는 기준점이 다릅니다".into());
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
            return Err("반환이 뒤의 seal로 대체된 코드 seal을 참조합니다".into());
        }
        decode_changes(injection, body.changes.as_ref().ok_or("코드 seal에 변경 집합이 없습니다")?, source)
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
            decoder::decode_stage7_work_input_v1(injection.stage_work_input()).and_then(|work| {
                decoder::decode_stage7_code_change_set_for_contract(
                    Some(payload),
                    &injection.delegated_return_correlation_line(),
                    source,
                    work.correction_source(),
                    version,
                )
            })
        }
        _ => Err(malformed("코드 근거는 Stage 5/7로 제한됩니다")),
    }
}

fn decode_changes(
    injection: &CompleteDelegatedInjection,
    changes: &Value,
    source: ReportEvidenceReference,
) -> Result<StageCodeChangeSetV1> {
    let payload = format!(
        "{}\nXAVI_STAGE_CODE_CHANGE_SET_V2\n{changes}",
        injection.delegated_return_correlation_line()
    );
    Ok(decode_legacy(injection, payload.as_bytes(), source, StageCodeChangeVersion::V2)?)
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
) -> String {
    format!(
        "{}\nXAVI_STAGE_CODE_CHANGE_REFERENCE_V1\n{}",
        injection.delegated_return_correlation_line(),
        json!({"schema":"xavi.stage-code-change-reference.v1","evidence_record_id":id,"evidence_sha256":hash.to_string()})
    )
}

/// Selective read for root/review: metadata by default, one file's hunks on explicit selection.
pub fn read(record: &StoredCanonicalSource, path: Option<&str>) -> Result<Value> {
    let body = data(record)?;
    let changes = body.changes.as_ref().ok_or("capture에는 완료된 diff가 없습니다")?;
    if let Some(path) = path {
        return changes["files"]
            .as_array()
            .ok_or("파일 목록이 없습니다")?
            .iter()
            .find(|file| file["path"] == path)
            .cloned()
            .ok_or_else(|| "이 근거에 해당 경로가 없습니다".into());
    }
    let mut summary = changes.clone();
    for file in summary["files"].as_array_mut().ok_or("파일 목록이 없습니다")? {
        file.as_object_mut().ok_or("유효하지 않은 파일입니다")?.remove("hunks");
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
    let work = decoder::decode_stage7_work_input_v1(injection.stage_work_input())?;
    Ok(work.correction_source().code_change_bases_json()?)
}

/// Computes a complete file inventory and text hunks, independent of model response limits.
pub fn generate_changes(
    before: &[SnapshotFile],
    after: &[SnapshotFile],
    meanings: &[FileMeaning],
    bases: Value,
) -> Result<Value> {
    fn index(files: &[SnapshotFile]) -> Result<BTreeMap<String, Option<Cow<'_, [u8]>>>> {
        let mut map = BTreeMap::new();
        for file in files {
            if map.insert(file.path.clone(), file.decoded_bytes()?).is_some() {
                return Err("snapshot 경로가 중복됩니다".into());
            }
        }
        Ok(map)
    }
    let before = index(before)?;
    let after = index(after)?;
    if before.keys().ne(after.keys()) {
        return Err("seal 경로가 포착한 최초 before 파일 목록과 다릅니다".into());
    }
    let mut meaning_map = BTreeMap::new();
    for meaning in meanings {
        if meaning.reason.trim().is_empty()
            || meaning.reason.contains('\0')
            || meaning_map.insert(meaning.path.clone(), meaning).is_some()
        {
            return Err("파일별 변경 설명이 누락되거나 중복됩니다".into());
        }
    }
    let mut files = Vec::new();
    for (path, old) in before {
        let new = &after[&path];
        if &old == new {
            continue;
        }
        let meaning = meaning_map.remove(&path).ok_or("포착한 변경 파일에 변경 이유가 없습니다")?;
        let (hunks, unavailable) =
            diff(old.as_deref().unwrap_or_default(), new.as_deref().unwrap_or_default());
        files.push(json!({"path":path,"change_kind":if old.is_none() {"added"} else if new.is_none() {"deleted"} else {"modified"},
            "language":meaning.language.as_deref().unwrap_or("text"),"reason":meaning.reason,
            "before_sha256":old.as_deref().map(|bytes|Sha256Digest::of_payload(bytes).to_string()),
            "after_sha256":new.as_deref().map(|bytes|Sha256Digest::of_payload(bytes).to_string()),
            "hunks":hunks,"diff_unavailable_reason":unavailable}));
    }
    if !meaning_map.is_empty() {
        return Err("변경 설명이 포착하지 않았거나 변경되지 않은 파일을 가리킵니다".into());
    }
    Ok(
        json!({"schema":"xavi.stage-code-change-set.v2","outcome":if files.is_empty() {"no-change"} else {"changed"},
        "unavailable_reason":null,"correction_bases":bases,"files":files}),
    )
}

fn diff(old: &[u8], new: &[u8]) -> (Vec<Value>, Value) {
    let limited = |code, detail| (Vec::new(), json!({"code":code,"detail":detail}));
    let (Ok(old), Ok(new)) = (std::str::from_utf8(old), std::str::from_utf8(new)) else {
        return limited("binary-change", "UTF-8이 아닌 바이트는 정식 근거에 보존됩니다.");
    };
    if old.contains('\0') || new.contains('\0') {
        return limited(
            "binary-change",
            "NUL을 포함한 바이트는 정식 근거에 보존됩니다.",
        );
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
        return limited(
            "unrepresentable-lines",
            "줄 내부의 캐리지 리턴은 줄 단위 계약으로 표현할 수 없습니다; 정확한 바이트는 보존됩니다.",
        );
    }
    let mut ranges = Vec::new();
    diff_ranges(&old, &new, 0, 0, &mut ranges);
    if ranges.is_empty() {
        return limited(
            "unrepresentable-lines",
            "빈 파일이 추가되거나 삭제되어 논리적인 줄이 없습니다. 정확한 존재 여부와 해시는 보존됩니다.",
        );
    }
    let hunks = ranges.into_iter().map(|(a,b,c,d)| {
        let mut lines = Vec::new();
        for i in a..b { lines.push(json!({"kind":"deletion","old_line":i+1,"new_line":null,"text":text(old[i])})); }
        for i in c..d { lines.push(json!({"kind":"addition","old_line":null,"new_line":i+1,"text":text(new[i])})); }
        json!({"old_start":if a==b {a} else {a+1},"old_count":b-a,"new_start":if c==d {c} else {c+1},"new_count":d-c,"lines":lines})
    }).collect();
    (hunks, Value::Null)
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
        return Err("snapshot 바이트가 정규 형식이 아닙니다".into());
    }
    Ok((0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("validated hex"))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case12_validation_cache_is_scoped_to_immutable_snapshot() {
        use super::super::delegated_lifecycle_service::DelegatedValidationMemoFrame;
        use ody_domain::canonical_evidence::{ProvenanceRef, RuntimeProvenance};
        use std::{cell::Cell, num::NonZeroU64};
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "cache-test".into(),
                cycle_id: "cycle-test".into(),
                source_ref: "test".into(),
                stage: CanonicalStage::Implementation,
                role: CanonicalRole::Codegen,
                kind: CanonicalSourceKind::RuntimeBoundary,
                captured_at: "test".into(),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::Unavailable,
                ),
                related_source_record_ids: vec![],
            },
            b"test",
        )
        .unwrap();
        let state = CycleStateFingerprint::of(CycleState::start());
        let records = vec![StoredCanonicalSource::new(NonZeroU64::MIN, source, state, state, None)];
        let calls = Cell::new(0);
        let decodes = Cell::new(0);
        let decode = || {
            decodes.set(decodes.get() + 1);
            serde_json::from_value::<Evidence>(json!({
                "schema":SCHEMA, "event":"capture", "injection_record_id":"instruction",
                "binding_record_id":"binding", "attempt_sequence":1,
                "files":[{"path":"src/lib.rs","bytes_hex":"6162"}],
                "before_sources":[], "changes":null
            }))
        };
        let validate = || {
            calls.set(calls.get() + 1);
            Ok::<(), ()>(())
        };
        {
            let _root = DelegatedValidationMemoFrame::enter(&records);
            let prefix = DelegatedValidationMemoFrame::enter(&records[..0]);
            assert!(prefix.code_evidence(&records[0], || Err::<(), ()>(())).is_err());
            prefix.code_evidence(&records[0], validate).unwrap();
            prefix.code_evidence(&records[0], validate).unwrap();
            assert_eq!(calls.get(), 1);
            let independent = records.clone();
            let other = DelegatedValidationMemoFrame::enter(&independent[..0]);
            assert!(other.code_evidence(&independent[0], || Err::<(), ()>(())).is_err());
            assert!(prefix.code_evidence(&independent[0], || Err::<(), ()>(())).is_err());
            // Failed decodes cannot seed the shared immutable snapshot cache.
            assert!(DelegatedValidationMemoFrame::decoded_code_evidence(
                &records[0], || Err::<Evidence, _>("decode failed"),
            ).is_err());
            let first = DelegatedValidationMemoFrame::decoded_code_evidence(&records[0], decode).unwrap();
            let same = DelegatedValidationMemoFrame::decoded_code_evidence(&records[0], decode).unwrap();
            assert!(std::rc::Rc::ptr_eq(&first, &same));
            assert_eq!(first.files[0].bytes().unwrap(), Some(b"ab".to_vec()));
            let separate = DelegatedValidationMemoFrame::decoded_code_evidence(&independent[0], decode).unwrap();
            assert!(!std::rc::Rc::ptr_eq(&first, &separate));
            assert_eq!(decodes.get(), 2);
        }
        let _root = DelegatedValidationMemoFrame::enter(&records);
        let prefix = DelegatedValidationMemoFrame::enter(&records[..0]);
        prefix.code_evidence(&records[0], validate).unwrap();
        assert_eq!(calls.get(), 2);
        DelegatedValidationMemoFrame::decoded_code_evidence(&records[0], decode).unwrap();
        assert_eq!(decodes.get(), 3, "an independent read must decode again");
    }

    fn file(path: &str, bytes: Option<&[u8]>) -> SnapshotFile {
        SnapshotFile::new(path.into(), bytes).unwrap()
    }
    fn reason(path: &str) -> FileMeaning {
        FileMeaning {
            path: path.into(),
            reason: "actual implementation".into(),
            language: Some("text".into()),
        }
    }

    #[test]
    fn case12_large_text_and_exact_inventory_have_no_model_bound() {
        for size in [205_000, 1_000_000] {
            let old = (0..size / 25).map(|n| format!("old {n}: 한국어 text\n")).collect::<String>();
            let new = old.replace("old ", "new ");
            let changes = generate_changes(
                &[file("text.rs", Some(old.as_bytes()))],
                &[file("text.rs", Some(new.as_bytes()))],
                &[reason("text.rs")],
                json!([]),
            )
            .unwrap();
            let changed = &changes["files"][0];
            assert!(changed["diff_unavailable_reason"].is_null());
            let lines = changed["hunks"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|h| h["lines"].as_array().unwrap())
                .collect::<Vec<_>>();
            let added = lines
                .iter()
                .filter(|l| l["kind"] == "addition")
                .map(|l| format!("{}\n", l["text"].as_str().unwrap()))
                .collect::<String>();
            let deleted = lines
                .iter()
                .filter(|l| l["kind"] == "deletion")
                .map(|l| format!("{}\n", l["text"].as_str().unwrap()))
                .collect::<String>();
            assert_eq!(added, new);
            assert_eq!(deleted, old);
            assert_eq!(
                changed["before_sha256"],
                Sha256Digest::of_payload(old.as_bytes()).to_string()
            );
            assert_eq!(
                changed["after_sha256"],
                Sha256Digest::of_payload(new.as_bytes()).to_string()
            );
        }
    }

    #[test]
    fn case12_added_deleted_binary_empty_crlf_and_missing_metadata() {
        let old = [
            file("a", None),
            file("b", Some(b"gone\n")),
            file("c", Some(b"\0old")),
            file("d", None),
            file("e", Some(b"x\r\n")),
        ];
        let new = [
            file("a", Some(b"new\n")),
            file("b", None),
            file("c", Some(b"\0new")),
            file("d", Some(b"")),
            file("e", Some(b"x\n")),
        ];
        let meanings = [reason("a"), reason("b"), reason("c"), reason("d"), reason("e")];
        let value = generate_changes(&old, &new, &meanings, json!([])).unwrap();
        assert_eq!(value["files"].as_array().unwrap().len(), 5);
        assert_eq!(value["files"][0]["change_kind"], "added");
        assert_eq!(value["files"][1]["change_kind"], "deleted");
        assert_eq!(value["files"][2]["diff_unavailable_reason"]["code"], "binary-change");
        assert_eq!(value["files"][3]["diff_unavailable_reason"]["code"], "unrepresentable-lines");
        assert!(value["files"][4]["diff_unavailable_reason"].is_null());
        assert!(generate_changes(&old, &new, &meanings[..4], json!([])).is_err());
        assert!(generate_changes(&old, &new[..4], &meanings, json!([])).is_err());
        assert!(generate_changes(&old, &old, &meanings, json!([])).is_err());
        assert_eq!(generate_changes(&old, &old, &[], json!([])).unwrap()["outcome"], "no-change");
        assert!(file("c", Some(b"\xff\0")).bytes().unwrap().unwrap() == b"\xff\0");
    }

    #[test]
    fn case12_diff_ranges_reconstruct_many_repeated_and_unique_lines() {
        let mut seed = 7_u64;
        for _ in 0..1000 {
            let mut make = || {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let count = (seed % 55) as usize;
                (0..count)
                    .map(|_| {
                        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                        format!("{}\n", seed % 11)
                    })
                    .collect::<String>()
            };
            let old = make();
            let new = make();
            let a = old.split_inclusive('\n').collect::<Vec<_>>();
            let b = new.split_inclusive('\n').collect::<Vec<_>>();
            let mut ranges = Vec::new();
            diff_ranges(&a, &b, 0, 0, &mut ranges);
            let mut rebuilt = String::new();
            let mut cursor = 0;
            for (x, y, z, w) in ranges {
                assert!(x >= cursor);
                rebuilt.push_str(&a[cursor..x].concat());
                rebuilt.push_str(&b[z..w].concat());
                cursor = y;
            }
            rebuilt.push_str(&a[cursor..].concat());
            assert_eq!(rebuilt, new);
        }
    }
}
