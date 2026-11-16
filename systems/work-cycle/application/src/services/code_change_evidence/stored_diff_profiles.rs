//! Immutable descriptions emitted by the stored v1/v2/v3 code-evidence formats.
//! These are wire-format bytes, not translation inputs or current UI wording.
//! Korean provenance: source-units.json legacy_files/code_change_evidence.rs,
//! source SHA-256 5a4825f933b324bac2c7c6edea2ba9459334706260fce11f74a15c435247a156.

pub(super) const ENGLISH: [&str; 4] = [
    "Non-UTF-8 bytes are retained in canonical evidence.",
    "NUL-containing bytes are retained in canonical evidence.",
    "Embedded carriage returns cannot be represented by the line contract; exact bytes are retained.",
    "An empty file was added or deleted; there are no logical lines. Exact presence and hashes are retained.",
];

pub(super) const KOREAN: [&str; 4] = [
    "UTF-8이 아닌 바이트는 정식 근거에 보존됩니다.",
    "NUL을 포함한 바이트는 정식 근거에 보존됩니다.",
    "줄 내부의 캐리지 리턴은 줄 단위 계약으로 표현할 수 없습니다; 정확한 바이트는 보존됩니다.",
    "빈 파일이 추가되거나 삭제되어 논리적인 줄이 없습니다. 정확한 존재 여부와 해시는 보존됩니다.",
];
