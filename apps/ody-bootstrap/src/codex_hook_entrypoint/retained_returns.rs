//! Durable original Stop receipts before canonical gates, including unbound and historical children.

use super::*;
use serde_json::json;
use ody_application::services::delegated_lifecycle_service::return_ingestion::{
    self, ReturnObservation, ReturnTarget,
};
use ody_application::services::{
    raw_evidence_read_service::RawEvidenceReadService,
    raw_evidence_write_service::RawEvidenceWriteService,
};
use ody_domain::raw_evidence::RawEvidenceInput;
use ody_evidence_db::development_trace::{
    sqlite_raw_evidence_reader::SqliteRawEvidenceReader,
    sqlite_raw_evidence_writer::SqliteRawEvidenceWriter,
};

pub(super) struct Receipt {
    pub event_id: String,
    pub captured_at: String,
    pub attempted_head: String,
    pub target: ReturnTarget,
}

pub(super) fn identify(
    input: &CodexHookInput,
    records: &[StoredCanonicalSource],
) -> EntryResult<Option<ReturnTarget>> {
    let stop = input.subagent_stop().ok_or("return attribution requires an actual SubagentStop")?;
    let actor = stop.observation();
    let Some(message) = stop.last_assistant_message() else { return Ok(None) };
    Ok(return_ingestion::identify(
        records,
        &ReturnObservation {
            parent_session: actor.session_id(),
            child_turn: actor.turn_id(),
            agent_id: actor.agent_id(),
            agent_type: Some(actor.agent_type()),
            final_payload: message.as_bytes(),
        },
    )?)
}

pub(super) fn retain(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<Receipt> {
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records();
    let target =
        identify(input, &records)?.ok_or("Stop has no verified original delegated assignment")?;
    let stop = input.subagent_stop().ok_or("missing actual SubagentStop")?;
    let actor = stop.observation();
    let injection = target.reservation.injection();
    let raw_hash = Sha256Digest::of_payload(input.raw());
    let event_id = format!("{}-codex-subagent-stop-receipt-{raw_hash}", root.cycle_id);
    let trace_path = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    let writer = RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&trace_path)?);
    let old = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&trace_path)?)
        .show_cycle_event(root.cycle_id, &event_id)?;
    let metadata = json!({
        "producer":"codex_hook", "source_kind":"subagent_stop_receipt",
        "input_hash":raw_hash.to_string(),
        "return_hash":Sha256Digest::of_payload(stop.last_assistant_message().ok_or("missing final")?.as_bytes()).to_string(),
        "injection_id":target.reservation.injection_record_id(), "injection_hash":target.reservation.injection_hash().to_string(),
        "attempt":injection.attempt().sequence().get(), "pre_id":target.pre_id,
        "post_id":target.pending.as_ref().map(PendingDelegatedDispatch::post_record_id),
        "followup_pre_id":target.followup.as_ref().and_then(|f| f.pre()).map(CanonicalSourceEnvelope::record_id),
        "session_id":actor.session_id(), "turn_id":actor.turn_id(), "runtime_agent_id":actor.agent_id(),
        "agent_type":actor.agent_type(), "logical_agent_id":injection.logical_agent_id(),
        "parent_logical_agent_id":injection.expected_logical_parent_id(),
    });
    let metadata_json = if let Some(old) = &old {
        let mut previous: serde_json::Value = serde_json::from_str(&old.metadata_json_raw)?;
        // A delayed Post adds authority after the first receipt; the original capture remains immutable.
        if previous["post_id"].is_null() {
            previous["post_id"] = metadata["post_id"].clone();
        }
        if previous != metadata || old.body.as_bytes() != input.raw() {
            return Err(
                "retained Stop conflicts with its original bytes or dispatch authority".into()
            );
        }
        old.metadata_json_raw.clone()
    } else {
        metadata.to_string()
    };
    let received_at = old.as_ref().map_or_else(captured_at, |r| r.created_at.clone());
    writer.record(&RawEvidenceInput {
        event_id: event_id.clone(),
        cycle_id: root.cycle_id.to_owned(),
        user_turn_id: Some(actor.turn_id().to_owned()),
        kind: "SubagentStopReceipt".to_owned(),
        role_name: format!("{:?}", injection.target_role()),
        summary: "원래 하위 실행의 최종 반환 수신".to_owned(),
        body: std::str::from_utf8(input.raw())?.to_owned(),
        metadata_json,
        received_at: received_at.clone(),
    })?;
    Ok(Receipt {
        event_id,
        captured_at: received_at,
        attempted_head: records
            .last()
            .ok_or("receipt lacks canonical head")?
            .source()
            .record_id()
            .to_owned(),
        target,
    })
}

pub(super) fn retain_failure(
    root: &RootContext<'_>,
    receipt: &Receipt,
    error: &str,
) -> EntryResult<()> {
    record_failure(
        root,
        &receipt.event_id,
        &receipt.attempted_head,
        receipt.target.reservation.injection().target_role(),
        error,
    )
}

pub(super) fn record_failure(
    root: &RootContext<'_>,
    receipt_id: &str,
    attempted_head: &str,
    role: CanonicalRole,
    error: &str,
) -> EntryResult<()> {
    let body =
        json!({"receipt_id":receipt_id,"attempted_head":attempted_head,"error":error}).to_string();
    RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(
        Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3"),
    )?)
    .record(&RawEvidenceInput {
        event_id: format!(
            "{}-codex-return-pending-{}",
            root.cycle_id,
            Sha256Digest::of_payload(body.as_bytes())
        ),
        cycle_id: root.cycle_id.to_owned(),
        user_turn_id: None,
        kind: "ReturnIncorporationFailed".to_owned(),
        role_name: format!("{role:?}"),
        summary: "반환 원문 보관 후 canonical 편입 실패".to_owned(),
        body,
        metadata_json: json!({"receipt_id":receipt_id,"attempted_head":attempted_head}).to_string(),
        received_at: captured_at(),
    })?;
    Ok(())
}
