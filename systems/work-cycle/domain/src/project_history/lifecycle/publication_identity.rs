//! Deterministic identities over the exact ordered Stage 9 publication input set.

use super::{Stage9PublicationInputV1, VERSION};
use crate::canonical_evidence::Sha256Digest;
use crate::project_history::{encode_fields, encode_list};

const INPUT_SNAPSHOT_HASH_DOMAIN: &[u8] = b"xavi.project-history-stage9-input-snapshot-hash.v1";
const PUBLICATION_ID_DOMAIN: &[u8] = b"xavi.project-history-stage9-publication-id.v1";

/// Renderer format frozen into every S6 Stage 9 publication identity.
pub const STAGE9_RENDERER_FORMAT_VERSION_V2: u16 = 2;

#[must_use]
pub(super) fn stage9_input_snapshot_hash_v1(inputs: &[Stage9PublicationInputV1]) -> Sha256Digest {
    Sha256Digest::of_payload(&encode_fields(&[
        INPUT_SNAPSHOT_HASH_DOMAIN,
        &VERSION.to_be_bytes(),
        &encode_list(inputs.iter().map(Stage9PublicationInputV1::encode)),
    ]))
}

#[must_use]
pub(super) fn derive_stage9_publication_id_v1(
    project_id: &str,
    triggering_cycle_id: &str,
    pre_publication_order: u64,
    pre_publication_event_hash: Sha256Digest,
    pre_publication_state_hash: Sha256Digest,
    inputs: &[Stage9PublicationInputV1],
    asset_version: Sha256Digest,
) -> String {
    let digest = Sha256Digest::of_payload(&encode_fields(&[
        PUBLICATION_ID_DOMAIN,
        &VERSION.to_be_bytes(),
        project_id.as_bytes(),
        triggering_cycle_id.as_bytes(),
        &pre_publication_order.to_be_bytes(),
        pre_publication_event_hash.as_bytes(),
        pre_publication_state_hash.as_bytes(),
        &encode_list(inputs.iter().map(Stage9PublicationInputV1::encode)),
        &STAGE9_RENDERER_FORMAT_VERSION_V2.to_be_bytes(),
        asset_version.as_bytes(),
    ]));
    format!("publication-v1-{digest}")
}
