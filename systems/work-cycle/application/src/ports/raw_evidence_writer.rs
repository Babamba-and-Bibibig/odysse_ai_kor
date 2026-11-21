//! Append boundary for verified formal activity; independent of the read-only port.

use ody_domain::raw_evidence::{RawEvidenceAppend, RawEvidenceInput};

/// Persistence failure, without changing the result of the observed activity.
pub type RawEvidenceWriteError = Box<dyn std::error::Error + Send + Sync>;
/// Result from the raw append adapter.
pub type RawEvidenceWriteResult<T> = Result<T, RawEvidenceWriteError>;

/// Stores a producer event once and rejects conflicting facts under the same identity.
pub trait RawEvidenceWriter: Send + Sync {
    /// Appends and reads back an observation, preserving all existing rows.
    ///
    /// # Errors
    /// Returns a storage error or an event-identity conflict.
    fn append(&self, input: &RawEvidenceInput) -> RawEvidenceWriteResult<RawEvidenceAppend> {
        self.append_together(input, &[])
    }

    /// Commits all observations from one output together and returns the first receipt.
    /// A conflict or failed readback leaves every pre-existing row intact.
    ///
    /// # Errors
    /// Returns a storage error or an event-identity conflict.
    fn append_together(
        &self,
        first: &RawEvidenceInput,
        accompanying: &[RawEvidenceInput],
    ) -> RawEvidenceWriteResult<RawEvidenceAppend>;
}

impl<W: RawEvidenceWriter + ?Sized> RawEvidenceWriter for &W {
    fn append_together(
        &self,
        first: &RawEvidenceInput,
        accompanying: &[RawEvidenceInput],
    ) -> RawEvidenceWriteResult<RawEvidenceAppend> {
        (**self).append_together(first, accompanying)
    }
}
