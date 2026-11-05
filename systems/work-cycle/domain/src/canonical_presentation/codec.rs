use std::num::NonZeroU64;

use crate::canonical_evidence::Sha256Digest;

use super::{
    PresentationAttempt, PresentationAttemptOutcome, PresentationBrowserMode,
    ReportPresentationError, ReportPresentationEvidence, ReportPresentationEvidenceInput,
};

const REPORT_PRESENTATION_MAGIC: &[u8; 4] = b"XRP1";

impl ReportPresentationEvidence {
    /// Decodes the explicit deterministic `XRP1` payload.
    ///
    /// # Errors
    /// Returns an error for malformed, noncanonical, contradictory, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ReportPresentationError> {
        let mut reader = Reader::new(bytes);
        if reader.take(REPORT_PRESENTATION_MAGIC.len())? != REPORT_PRESENTATION_MAGIC {
            return Err(ReportPresentationError::InvalidEncoding);
        }
        let attempt_sequence =
            NonZeroU64::new(reader.read_u64()?).ok_or(ReportPresentationError::InvalidEncoding)?;
        let input = ReportPresentationEvidenceInput {
            cycle_id: reader.read_string()?,
            publication_id: reader.read_string()?,
            stage9_close_record_id: reader.read_string()?,
            stage9_judgment_record_id: reader.read_string()?,
            report_location: reader.read_string()?,
            artifact_set_hash: reader.read_digest()?,
            server_url: reader.read_optional_string()?,
            server: reader.read_attempt()?,
            browser_mode: decode_browser_mode(reader.read_u8()?)?,
            browser: reader.read_attempt()?,
            server_ttl_seconds: NonZeroU64::new(reader.read_u64()?)
                .ok_or(ReportPresentationError::InvalidEncoding)?,
        };
        if !reader.is_empty() {
            return Err(ReportPresentationError::InvalidEncoding);
        }
        Self::from_parts(attempt_sequence, input)
    }

    /// Encodes this value with the explicit deterministic `XRP1` codec.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(REPORT_PRESENTATION_MAGIC);
        put_u64(&mut output, self.attempt_sequence.get());
        put_string(&mut output, &self.input.cycle_id);
        put_string(&mut output, &self.input.publication_id);
        put_string(&mut output, &self.input.stage9_close_record_id);
        put_string(&mut output, &self.input.stage9_judgment_record_id);
        put_string(&mut output, &self.input.report_location);
        output.extend_from_slice(self.input.artifact_set_hash.as_bytes());
        put_optional_string(&mut output, self.input.server_url.as_deref());
        put_attempt(&mut output, &self.input.server);
        output.push(browser_mode_code(self.input.browser_mode));
        put_attempt(&mut output, &self.input.browser);
        put_u64(&mut output, self.input.server_ttl_seconds.get());
        output
    }
}

const fn outcome_code(outcome: PresentationAttemptOutcome) -> u8 {
    match outcome {
        PresentationAttemptOutcome::Succeeded => 1,
        PresentationAttemptOutcome::Failed => 2,
        PresentationAttemptOutcome::Blocked => 3,
    }
}

fn decode_outcome(code: u8) -> Result<PresentationAttemptOutcome, ReportPresentationError> {
    match code {
        1 => Ok(PresentationAttemptOutcome::Succeeded),
        2 => Ok(PresentationAttemptOutcome::Failed),
        3 => Ok(PresentationAttemptOutcome::Blocked),
        _ => Err(ReportPresentationError::InvalidEncoding),
    }
}

const fn browser_mode_code(mode: PresentationBrowserMode) -> u8 {
    match mode {
        PresentationBrowserMode::AppOwnedPrivateChrome => 1,
    }
}

fn decode_browser_mode(code: u8) -> Result<PresentationBrowserMode, ReportPresentationError> {
    match code {
        1 => Ok(PresentationBrowserMode::AppOwnedPrivateChrome),
        _ => Err(ReportPresentationError::InvalidEncoding),
    }
}

fn put_u32(output: &mut Vec<u8>, value: usize) {
    output.extend_from_slice(
        &u32::try_from(value).expect("presentation payload length must fit u32").to_be_bytes(),
    );
}

fn put_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn put_string(output: &mut Vec<u8>, value: &str) {
    put_u32(output, value.len());
    output.extend_from_slice(value.as_bytes());
}

fn put_optional_string(output: &mut Vec<u8>, value: Option<&str>) {
    output.push(u8::from(value.is_some()));
    if let Some(value) = value {
        put_string(output, value);
    }
}

fn put_attempt(output: &mut Vec<u8>, attempt: &PresentationAttempt) {
    output.push(outcome_code(attempt.outcome()));
    put_string(output, attempt.detail());
}

struct Reader<'a> {
    remaining: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn new(remaining: &'a [u8]) -> Self {
        Self { remaining }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], ReportPresentationError> {
        if self.remaining.len() < length {
            return Err(ReportPresentationError::InvalidEncoding);
        }
        let (value, remaining) = self.remaining.split_at(length);
        self.remaining = remaining;
        Ok(value)
    }

    fn read_u8(&mut self) -> Result<u8, ReportPresentationError> {
        Ok(self.take(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, ReportPresentationError> {
        let bytes =
            self.take(4)?.try_into().map_err(|_| ReportPresentationError::InvalidEncoding)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn read_u64(&mut self) -> Result<u64, ReportPresentationError> {
        let bytes =
            self.take(8)?.try_into().map_err(|_| ReportPresentationError::InvalidEncoding)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn read_string(&mut self) -> Result<String, ReportPresentationError> {
        let length = usize::try_from(self.read_u32()?)
            .map_err(|_| ReportPresentationError::InvalidEncoding)?;
        String::from_utf8(self.take(length)?.to_vec())
            .map_err(|_| ReportPresentationError::InvalidEncoding)
    }

    fn read_digest(&mut self) -> Result<Sha256Digest, ReportPresentationError> {
        Sha256Digest::try_from_slice(self.take(32)?)
            .map_err(|_| ReportPresentationError::InvalidEncoding)
    }

    fn read_optional_string(&mut self) -> Result<Option<String>, ReportPresentationError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_string()?)),
            _ => Err(ReportPresentationError::InvalidEncoding),
        }
    }

    fn read_attempt(&mut self) -> Result<PresentationAttempt, ReportPresentationError> {
        PresentationAttempt::new(decode_outcome(self.read_u8()?)?, self.read_string()?)
    }

    const fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }
}
