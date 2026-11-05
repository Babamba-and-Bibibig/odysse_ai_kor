use std::collections::BTreeMap;

use ody_domain::project_history::{
    CANONICAL_EVIDENCE_APPLICATION_ID_V1, CANONICAL_EVIDENCE_USER_VERSION_V1,
    CanonicalDatabaseIdentityV1, ProjectHistoryLifecycleV1, Stage9PublicationInputIdentityV1,
    Stage9PublicationInputV1,
};
use ody_domain::project_report::{
    CycleSegmentReport, ProjectDevelopmentReport, ReportInputIdentity,
};

use super::Stage9Result;

pub(super) fn publication_inputs(
    report: &ProjectDevelopmentReport,
    lifecycle: &ProjectHistoryLifecycleV1,
) -> Stage9Result<Vec<Stage9PublicationInputV1>> {
    let (mut first_class, legacy) = report_segments(report)?;
    if !legacy.is_empty() {
        return Err("formal Stage 9 publication inputs must not contain legacy ranges".into());
    }
    let triggering_cycle_id = report.stage9_boundary().triggering_cycle_id();
    if first_class.values().any(|segment| segment.logical_cycle_id() != triggering_cycle_id) {
        return Err("formal Stage 9 report contains a non-triggering first-class segment".into());
    }
    let mut inputs = Vec::new();
    for segment in lifecycle
        .state()
        .segments()
        .iter()
        .filter(|segment| segment.logical_cycle_id() == triggering_cycle_id)
    {
        let report_segment = first_class
            .remove(segment.segment_id())
            .ok_or("project-history segment is absent from the report input set")?;
        inputs.push(publication_input(report_segment)?);
    }
    if !first_class.is_empty() {
        return Err("report contains a first-class segment absent from project history".into());
    }
    Ok(inputs)
}

fn report_segments(
    report: &ProjectDevelopmentReport,
) -> Stage9Result<(BTreeMap<String, &CycleSegmentReport>, Vec<&CycleSegmentReport>)> {
    let mut first_class = BTreeMap::<String, &CycleSegmentReport>::new();
    let mut legacy = Vec::new();
    for segment in report
        .sessions()
        .iter()
        .flat_map(ody_domain::project_report::FormalSessionReport::segments)
    {
        if let Some(segment_id) = segment.input_identity().segment_id() {
            if first_class.insert(segment_id.to_owned(), segment).is_some() {
                return Err("report contains a duplicate first-class segment".into());
            }
        } else {
            legacy.push(segment);
        }
    }
    legacy.extend(
        report
            .unsequenced_legacy()
            .iter()
            .flat_map(ody_domain::project_report::LegacyReportGroup::segments),
    );
    Ok((first_class, legacy))
}

fn publication_input(segment: &CycleSegmentReport) -> Stage9Result<Stage9PublicationInputV1> {
    let identity = match segment.input_identity() {
        ReportInputIdentity::FirstClassSegment { segment_id } => {
            Stage9PublicationInputIdentityV1::first_class(segment_id)?
        }
        ReportInputIdentity::LegacyRange {
            cycle_id,
            start_order,
            end_order,
            provenance,
            basis,
        } => Stage9PublicationInputIdentityV1::legacy_range(
            cycle_id,
            start_order.get(),
            end_order.get(),
            provenance,
            basis,
        )?,
    };
    let database = CanonicalDatabaseIdentityV1::new(
        CANONICAL_EVIDENCE_APPLICATION_ID_V1,
        CANONICAL_EVIDENCE_USER_VERSION_V1,
        segment.logical_cycle_id(),
    )?;
    Ok(Stage9PublicationInputV1::new(
        identity,
        database,
        segment.entry_anchor().clone(),
        segment.cutoff().clone(),
    )?)
}
