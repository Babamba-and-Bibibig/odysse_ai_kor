//! Fixed Stage 1 through Stage 9 report scope.

use super::ProjectHistoryLifecycleError;

/// A stage that may appear in Stage 9 publication input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReportableStageV1 {
    /// Stage 1 responsibility output.
    Stage1 = 1,
    /// Stage 2 responsibility output.
    Stage2,
    /// Stage 3 responsibility output.
    Stage3,
    /// Stage 4 responsibility output.
    Stage4,
    /// Stage 5 responsibility output.
    Stage5,
    /// Stage 6 responsibility output.
    Stage6,
    /// Stage 7 responsibility output.
    Stage7,
    /// Stage 8 responsibility output.
    Stage8,
    /// Stage 9 responsibility output.
    Stage9,
}

impl ReportableStageV1 {
    /// All and only the stages permitted in a Stage 9 snapshot.
    pub const ALL: [Self; 9] = [
        Self::Stage1,
        Self::Stage2,
        Self::Stage3,
        Self::Stage4,
        Self::Stage5,
        Self::Stage6,
        Self::Stage7,
        Self::Stage8,
        Self::Stage9,
    ];

    #[must_use]
    /// Returns the stable one-based stage code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Converts a stable code, rejecting Stage 10 and unknown codes.
    ///
    /// # Errors
    /// Returns an error when `code` is outside Stage 1 through Stage 9.
    pub fn try_from_code(code: u8) -> Result<Self, ProjectHistoryLifecycleError> {
        Self::ALL
            .get(usize::from(code.saturating_sub(1)))
            .copied()
            .filter(|stage| stage.code() == code)
            .ok_or(ProjectHistoryLifecycleError::InvalidEncoding)
    }

    pub(super) fn decode_all(
        bytes: &[u8],
    ) -> Result<[ReportableStageV1; 9], ProjectHistoryLifecycleError> {
        if bytes.len() != 9 {
            return Err(ProjectHistoryLifecycleError::InvalidEncoding);
        }
        let mut stages = Self::ALL;
        for (slot, code) in stages.iter_mut().zip(bytes) {
            *slot = Self::try_from_code(*code)?;
        }
        if stages != Self::ALL {
            return Err(ProjectHistoryLifecycleError::InvalidEncoding);
        }
        Ok(stages)
    }
}
