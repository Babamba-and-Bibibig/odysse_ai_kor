//! Select the latest provided cumulative value; response lists and completion are not prerequisites.
use super::*;

#[derive(Default)]
pub(super) struct ResponseUsage {
    latest: Option<OperationalTokenUsage>,
    responses: BTreeMap<String, OperationalTokenUsage>,
    error: Option<Error>,
}
impl ResponseUsage {
    pub(super) fn fail(&mut self, error: Error) {
        self.error.get_or_insert(error);
    }
    pub(super) fn observe(&mut self, record: &Value) {
        let next = record.get("turn_token_usage").ok_or_else(Error::token).and_then(parse_usage);
        let next = match next {
            Ok(next) => next,
            Err(error) => {
                self.fail(error);
                return;
            }
        };
        // Compaction can repeat an earlier observation. Repeated IDs never add or move the total.
        if let Some(id) = text(record, "response_id") {
            if let Some(previous) = self.responses.insert(id.to_owned(), next) {
                if previous != next {
                    self.fail(Error::conflicting_usage_evidence());
                }
                return;
            }
        }
        if self.latest.is_some_and(|previous| next.checked_delta(previous).is_err()) {
            self.fail(Error::arithmetic());
        }
        self.latest = Some(next);
    }
    pub(super) fn finish(self) -> ReadResult<OperationalTokenUsage> {
        match self.error {
            Some(error) => Err(error),
            None => self.latest.ok_or_else(Error::token),
        }
    }
}
