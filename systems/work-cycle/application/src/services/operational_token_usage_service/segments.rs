//! Aggregate only the targets charged to the selected History portion.
use super::*;

impl OperationalTokenObservation {
    /// Uses the same per-target aggregation for a History-windowed provider read.
    pub fn from_segment_snapshot(
        scope: &OperationalSelectedTokenScope,
        snapshot: TokenLedgerReadResult<SelectedTokenSnapshot>,
    ) -> Self {
        let selected = snapshot.and_then(|snapshot| {
            let bindings = snapshot
                .readings()
                .iter()
                .map(|(target, _)| {
                    scope
                        .bindings()
                        .iter()
                        .find(|binding| binding.target() == target)
                        .cloned()
                        .ok_or_else(TokenLedgerReadError::source_ambiguous)
                })
                .collect::<TokenLedgerReadResult<Vec<_>>>()?;
            let normalized = normalize_selected_bindings(&bindings)
                .map_err(|_| TokenLedgerReadError::source_ambiguous())?;
            if normalized.len() != bindings.len() {
                return Err(TokenLedgerReadError::source_ambiguous());
            }
            fold_selected_snapshot(scope, &bindings, snapshot)
        });
        Self { selected }
    }
}
