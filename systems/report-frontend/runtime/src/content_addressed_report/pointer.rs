use ody_domain::canonical_evidence::Sha256Digest;

use super::{ProjectReportFileExpectations, ProjectReportPublicationId};
use crate::project_report_runtime::{ProjectReportRuntimeError, ProjectReportRuntimeResult};

pub(super) const MAX_POINTER_BYTES: usize = 1024;
const MAGIC: &str = "xavi-project-report-current-v1";

pub(super) struct CurrentPointer {
    pub(super) publication_id: ProjectReportPublicationId,
    pub(super) expected: ProjectReportFileExpectations,
}

pub(super) fn encode(
    publication_id: &ProjectReportPublicationId,
    expected: ProjectReportFileExpectations,
) -> Vec<u8> {
    format!(
        "{MAGIC}\npublication_id={publication_id}\nasset_version={}\nartifact_sha256={}\nindex_sha256={}\nmanifest_sha256={}\nstyles_sha256={}\nscript_sha256={}\n",
        expected.asset_version(),
        expected.artifact_sha256(),
        expected.index_sha256(),
        expected.manifest_sha256(),
        expected.styles_sha256(),
        expected.script_sha256(),
    )
    .into_bytes()
}

pub(super) fn decode(bytes: &[u8]) -> ProjectReportRuntimeResult<CurrentPointer> {
    if bytes.is_empty() || bytes.len() > MAX_POINTER_BYTES {
        return Err(invalid("현재 포인터가 비어 있거나 바이트 한도를 초과합니다"));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| invalid("현재 포인터는 정식 UTF-8 텍스트여야 합니다"))?;
    let lines: Vec<_> = text.split('\n').collect();
    if lines.len() != 9 || lines[0] != MAGIC || !lines[8].is_empty() {
        return Err(invalid("현재 포인터가 정식 v1 형식이 아닙니다"));
    }
    let publication_id = ProjectReportPublicationId::parse(field(lines[1], "publication_id")?)?;
    let asset_version = digest(field(lines[2], "asset_version")?)?;
    let artifact_sha256 = digest(field(lines[3], "artifact_sha256")?)?;
    let expected = ProjectReportFileExpectations::new(
        digest(field(lines[4], "index_sha256")?)?,
        digest(field(lines[5], "manifest_sha256")?)?,
        digest(field(lines[6], "styles_sha256")?)?,
        digest(field(lines[7], "script_sha256")?)?,
        asset_version,
    );
    if expected.artifact_sha256() != artifact_sha256 {
        return Err(ProjectReportRuntimeError::Integrity(
            "현재 포인터의 산출물 집계 해시가 파일 해시와 다릅니다".to_owned(),
        ));
    }
    Ok(CurrentPointer { publication_id, expected })
}

fn field<'a>(line: &'a str, name: &str) -> ProjectReportRuntimeResult<&'a str> {
    line.strip_prefix(name)
        .and_then(|value| value.strip_prefix('='))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid(format!("현재 포인터 필드 {name}이 없거나 잘못됐습니다")))
}

fn digest(value: &str) -> ProjectReportRuntimeResult<Sha256Digest> {
    if value.len() != 64
        || !value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("현재 포인터 해시가 소문자 16진수 64자리가 아닙니다"));
    }
    let mut bytes = [0_u8; 32];
    for (index, output) in bytes.iter_mut().enumerate() {
        let offset = index * 2;
        *output = u8::from_str_radix(&value[offset..offset + 2], 16)
            .map_err(|_| invalid("현재 포인터 해시에 잘못된 16진수가 있습니다"))?;
    }
    Sha256Digest::try_from_slice(&bytes)
        .map_err(|_| invalid("현재 포인터 해시의 바이트 길이가 올바르지 않습니다"))
}

fn invalid(message: impl Into<String>) -> ProjectReportRuntimeError {
    ProjectReportRuntimeError::InvalidInput(message.into())
}
