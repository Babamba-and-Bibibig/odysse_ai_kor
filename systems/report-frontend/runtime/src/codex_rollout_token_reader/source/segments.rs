//! Whole-turn values are reused; only actual cross-boundary turns require a saved difference.
use super::boundaries::{read_boundary, value_at_boundary};
use super::*;
use ody_application::ports::token_ledger_reader::SegmentTokenRange;

impl CodexRolloutTokenReader {
    /// Reads each thread once and preserves a missing boundary as that target's failure.
    pub fn read_segment_token_attributions(
        &self,
        cycle_directory: &Path,
        cycle_id: &str,
        windows: &[(SelectedTokenDiscoveryItem, SegmentTokenRange)],
    ) -> ReadResult<SelectedTokenSnapshot> {
        let mut grouped: BTreeMap<&str, Vec<&SelectedTokenDiscoveryItem>> = BTreeMap::new();
        for (item, range) in windows {
            if !matches!(range, SegmentTokenRange::IdentityOnly) {
                grouped.entry(target_thread(item)).or_default().push(item);
            }
        }
        let sources = grouped
            .into_iter()
            .map(|(thread, items)| {
                let result = locate_exact(&self.sessions_root, thread)
                    .and_then(|path| read_prefix(&path, None))
                    .and_then(|(bytes, identity)| {
                        let values = read_turns(&bytes, &items)?;
                        Ok((bytes, identity, values))
                    });
                (thread, result)
            })
            .collect::<BTreeMap<_, _>>();
        let readings = windows
            .iter()
            .filter(|(_, range)| !matches!(range, SegmentTokenRange::IdentityOnly))
            .map(|(item, range)| {
                let reading = (|| {
                    let (bytes, identity, values) =
                        sources[target_thread(item)].as_ref().map_err(|e| *e)?;
                    let latest = values[target_turn(item)]?;
                    let SegmentTokenRange::Child { start, end } = range else {
                        return Ok(latest);
                    };
                    let boundary_value = |pair: &(_, _)| {
                        let boundary = read_boundary(cycle_directory, cycle_id, &pair.0, &pair.1)?;
                        value_at_boundary(&boundary, item, bytes, *identity)
                    };
                    let previous = match start {
                        Some(pair) => boundary_value(pair)?,
                        None => OperationalTokenUsage::ZERO,
                    };
                    let next = match end {
                        Some(pair) => boundary_value(pair)?,
                        None => latest,
                    };
                    latest.checked_delta(next).map_err(|_| Error::arithmetic())?;
                    next.checked_delta(previous).map_err(|_| Error::arithmetic())
                })();
                (item.target().clone(), reading)
            })
            .collect();
        Ok(SelectedTokenSnapshot::new(readings))
    }
}
