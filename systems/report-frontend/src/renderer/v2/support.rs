use std::fmt::{self, Write as _};

use ody_domain::canonical_evidence::Sha256Digest;
use ody_domain::project_history::CanonicalAnchorV1;
use ody_domain::project_report::{
    ReportInputIdentity, SegmentEntrance, SegmentExit, SequenceEvidence,
};

use super::super::{json_string, SCRIPT, SHELL, STYLES};

const ASSET_HASH_DOMAIN: &[u8] = b"xavi:report-frontend-assets:v2";

pub(super) fn frontend_asset_version() -> Sha256Digest {
    let mut exact = Vec::with_capacity(
        ASSET_HASH_DOMAIN.len() + SHELL.len() + STYLES.len() + SCRIPT.len() + 24,
    );
    exact.extend_from_slice(ASSET_HASH_DOMAIN);
    for asset in [SHELL.as_bytes(), STYLES.as_bytes(), SCRIPT.as_bytes()] {
        exact.extend_from_slice(&(asset.len() as u64).to_le_bytes());
        exact.extend_from_slice(asset);
    }
    Sha256Digest::of_payload(&exact)
}

pub(super) fn write_sequence_json(output: &mut String, value: &SequenceEvidence) -> fmt::Result {
    match value {
        SequenceEvidence::Observed(value) => {
            write!(output, "{{\"kind\":\"observed\",\"value\":{}}}", value.get())
        }
        SequenceEvidence::LegacyDerived { value, basis } => write!(
            output,
            "{{\"kind\":\"legacy-derived\",\"value\":{},\"basis\":{}}}",
            value.get(),
            json_string(basis)
        ),
        SequenceEvidence::Unavailable { reason } => {
            write!(output, "{{\"kind\":\"unavailable\",\"reason\":{}}}", json_string(reason))
        }
    }
}

pub(super) fn write_identity_json(output: &mut String, value: &ReportInputIdentity) -> fmt::Result {
    match value {
        ReportInputIdentity::FirstClassSegment { segment_id } => write!(
            output,
            "{{\"kind\":\"first-class-segment\",\"segment_id\":{}}}",
            json_string(segment_id)
        ),
        ReportInputIdentity::LegacyRange {
            cycle_id,
            start_order,
            end_order,
            provenance,
            basis,
        } => write!(
            output,
            "{{\"kind\":\"legacy-range\",\"cycle_id\":{},\"start_order\":{},\"end_order\":{},\"provenance\":{},\"derivation_basis\":{}}}",
            json_string(cycle_id),
            start_order.get(),
            end_order.get(),
            json_string(provenance),
            json_string(basis)
        ),
    }
}

pub(super) fn write_entrance_json(output: &mut String, value: &SegmentEntrance) -> fmt::Result {
    match value {
        SegmentEntrance::Origin => output.write_str("{\"kind\":\"origin\"}"),
        SegmentEntrance::ContinuedFrom { segment_id } => write!(
            output,
            "{{\"kind\":\"continued-from\",\"segment_id\":{}}}",
            json_string(segment_id)
        ),
        SegmentEntrance::UnsequencedLegacy => output.write_str("{\"kind\":\"unsequenced-legacy\"}"),
    }
}

pub(super) fn write_exit_json(output: &mut String, value: &SegmentExit) -> fmt::Result {
    match value {
        SegmentExit::InProgress => output.write_str("{\"kind\":\"in-progress\"}"),
        SegmentExit::Incomplete => output.write_str("{\"kind\":\"incomplete\"}"),
        SegmentExit::ContinuesTo { segment_id } => write!(
            output,
            "{{\"kind\":\"continues-to\",\"segment_id\":{}}}",
            json_string(segment_id)
        ),
        SegmentExit::Stage9SnapshotCutoff => {
            output.write_str("{\"kind\":\"stage9-snapshot-cutoff\"}")
        }
    }
}

pub(super) fn write_anchor_json(output: &mut String, value: &CanonicalAnchorV1) -> fmt::Result {
    write!(
        output,
        "{{\"record_id\":{},\"cycle_order\":{},\"envelope_sha256\":\"{}\",\"after_state_sha256\":\"{}\",\"prefix_digest_version\":{},\"prefix_sha256\":\"{}\"}}",
        json_string(value.record_id()),
        value.cycle_order(),
        value.envelope_hash(),
        value.after_state_hash(),
        value.prefix_digest_version(),
        value.prefix_digest()
    )
}
