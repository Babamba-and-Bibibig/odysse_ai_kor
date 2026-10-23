use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use ody_domain::canonical_cycle::{CanonicalStage, JudgmentKind, NextDecision, WaitReason};
use ody_domain::canonical_delegation::{
    Stage8CheckMatrix, Stage8CheckMatrixOutcome, Stage8CheckState,
};
use ody_domain::canonical_evidence::{CanonicalRole, Sha256Digest};
use ody_domain::project_history::CanonicalAnchorV1;
use ody_domain::operational_token_usage::{
    OPERATIONAL_TOKEN_EXECUTION_INTERVALS_FORMAT_V1, OperationalTokenCheckpoint,
    OperationalTokenExecutionIntervals, OperationalTokenUsage,
    OperationalTokenUsageAttribution, OperationalTokenUsageIntervalAvailability,
    OperationalTokenUsageTarget,
};
use ody_domain::project_report::{
    AttemptFragmentRoleV1, AttemptTimeline, CycleReportStatus, CycleReportSummary,
    CycleSegmentReport, DelegatedInstructionAvailabilityV1, DelegatedInstructionV1,
    DeveloperPresentationTransformationStatus, DeveloperPresentationV1,
    DevelopmentEvidenceUnavailableOriginV1, EvidenceAvailability, EvidenceDisclosure,
    EvidenceDisclosureKind, OrchestraDecisionV1, OrchestrationExchange,
    ProjectDevelopmentReport, ProjectOverview, ProjectOverviewCycleStatus,
    ProjectOverviewPublicationAvailability, ProjectOverviewPublicationReference,
    ProjectReportCatalog, ReportEvidence, ReportEvidenceReference, SegmentBoundaryKindV1,
    SegmentEntryOriginV1, SegmentResultV1, SegmentStageAttemptV1,
    SegmentSuccessorKindV1, StageCodeChangeSetV1, StageCodeCorrectionBasisV1,
    StageReviewFindingSetV1, StageTimeline, StageTimelineV2,
};

use super::super::{json_string, FixedReportFrontendIdentity};
use super::support::{
    write_anchor_json, write_entrance_json, write_exit_json, write_identity_json,
    write_sequence_json,
};

const MAX_HUMAN_SUMMARY_DETAIL_CHARS: usize = 8 * 1024;

pub(super) fn render_report_data(
    report: &ProjectDevelopmentReport,
    overview: &ProjectOverview,
    catalog: &ProjectReportCatalog,
    frontend: FixedReportFrontendIdentity,
) -> Result<String, fmt::Error> {
    let history = report.history_cutoff();
    let boundary = report.stage9_boundary();
    let mut output = String::new();
    write!(
        output,
        "{{\"schema\":\"xavi-project-report-data-v1\",\"project_id\":{},\"frontend\":{{\"asset_version\":\"{}\",\"shell_sha256\":\"{}\",\"styles_sha256\":\"{}\",\"script_sha256\":\"{}\"}},\"project_history_cutoff\":{{\"order\":{},\"event_sha256\":\"{}\",\"state_sha256\":\"{}\"}},\"stage9_boundary\":{{\"triggering_cycle_id\":{},\"canonical_cutoff\":",
        json_string(report.project_id()),
        frontend.asset_version(),
        frontend.shell_sha256(),
        frontend.styles_sha256(),
        frontend.script_sha256(),
        history.order().get(),
        history.event_hash(),
        history.state_hash(),
        json_string(boundary.triggering_cycle_id()),
    )?;
    write_anchor_json(&mut output, boundary.cutoff())?;
    output.push('}');
    if let Some(intervals) = report.stage1_through_stage8_token_intervals() {
        output.push_str(",\"stage1_through_stage8_token_intervals\":");
        write_token_execution_intervals(&mut output, intervals)?;
    }
    output.push_str(",\"project_overview\":");
    write_project_overview(&mut output, overview)?;
    output.push_str(",\"project_roadmap\":");
    write_project_roadmap(&mut output, report, overview, catalog)?;
    write!(
        output,
        ",\"counts\":{{\"formal_sessions\":{},\"logical_cycles\":{},\"first_class_segments\":{},\"legacy_ranges\":{}}},\"sessions\":[",
        report.formal_session_count(),
        report.logical_cycle_count(),
        report.first_class_segment_count(),
        report.legacy_range_count(),
    )?;
    for (session_index, session) in report.sessions().iter().enumerate() {
        comma(&mut output, session_index);
        write!(
            output,
            "{{\"session_id\":{},\"project_session_sequence\":",
            json_string(session.session_id()),
        )?;
        write_sequence_json(&mut output, session.project_sequence())?;
        output.push_str(",\"segments\":[");
        for (segment_index, segment) in session.segments().iter().enumerate() {
            comma(&mut output, segment_index);
            write_segment(&mut output, segment)?;
        }
        output.push_str("]}");
    }
    output.push_str("],\"unsequenced_legacy\":[");
    for (group_index, group) in report.unsequenced_legacy().iter().enumerate() {
        comma(&mut output, group_index);
        write!(output, "{{\"label\":{},\"segments\":[", json_string(group.label()))?;
        for (segment_index, segment) in group.segments().iter().enumerate() {
            comma(&mut output, segment_index);
            write_segment(&mut output, segment)?;
        }
        output.push_str("]}");
    }
    output.push_str("]}");
    Ok(output)
}

fn write_token_execution_intervals(
    output: &mut String,
    intervals: &OperationalTokenExecutionIntervals,
) -> fmt::Result {
    write!(
        output,
        "{{\"format_identifier\":{},\"logical_cycle_id\":{},\"clean_final\":{},\"intervals\":[",
        json_string(OPERATIONAL_TOKEN_EXECUTION_INTERVALS_FORMAT_V1),
        json_string(intervals.logical_cycle_id()),
        intervals.clean_final(),
    )?;
    for (index, interval) in intervals.intervals().iter().enumerate() {
        comma(output, index);
        write!(
            output,
            "{{\"sequence\":{},\"entry_stage\":{},\"entry_anchor\":",
            interval.sequence(),
            json_string(token_stage_wire(interval.entry_stage())),
        )?;
        write_token_anchor(output, interval.entry_anchor())?;
        write!(
            output,
            ",\"cutoff_judgment\":{},\"cutoff_anchor\":",
            json_string(token_judgment_wire(interval.cutoff_judgment())?),
        )?;
        write_token_anchor(output, interval.cutoff_anchor())?;
        output.push_str(",\"availability\":");
        match interval.availability() {
            OperationalTokenUsageIntervalAvailability::Exact(exact) => {
                output.push_str("{\"status\":\"exact\",\"aggregate\":");
                write_token_usage(output, exact.aggregate())?;
                write!(
                    output,
                    ",\"failure_free\":{},\"attributions\":[",
                    exact.failure_free(),
                )?;
                for (attribution_index, attribution) in exact.attributions().iter().enumerate() {
                    comma(output, attribution_index);
                    write_token_attribution(output, attribution)?;
                }
                output.push_str("]}");
            }
            OperationalTokenUsageIntervalAvailability::Unavailable(reason) => write!(
                output,
                "{{\"status\":\"unavailable\",\"reason\":{}}}",
                json_string(reason.code()),
            )?,
        }
        output.push('}');
    }
    output.push_str("]}");
    Ok(())
}

fn write_token_attribution(
    output: &mut String,
    attribution: &OperationalTokenUsageAttribution,
) -> fmt::Result {
    output.push_str("{\"target\":");
    write_token_target(output, attribution.target())?;
    output.push_str(",\"previous_checkpoint\":");
    match attribution.previous_checkpoint() {
        Some(checkpoint) => write_token_checkpoint(output, checkpoint)?,
        None => output.push_str("null"),
    }
    output.push_str(",\"next_checkpoint\":");
    write_token_checkpoint(output, attribution.next_checkpoint())?;
    output.push_str(",\"usage\":");
    write_token_usage(output, attribution.usage())?;
    output.push('}');
    Ok(())
}

fn write_token_target(output: &mut String, target: &OperationalTokenUsageTarget) -> fmt::Result {
    match target {
        OperationalTokenUsageTarget::Root { runtime_session_id, runtime_turn_id } => write!(
            output,
            "{{\"kind\":\"root\",\"runtime_session_id\":{},\"runtime_turn_id\":{}}}",
            json_string(runtime_session_id),
            json_string(runtime_turn_id),
        ),
        OperationalTokenUsageTarget::Child {
            root_runtime_session_id,
            runtime_agent_id,
            child_runtime_turn_id,
            logical_task_name,
        } => write!(
            output,
            "{{\"kind\":\"child\",\"root_runtime_session_id\":{},\"runtime_agent_id\":{},\"child_runtime_turn_id\":{},\"logical_task_name\":{}}}",
            json_string(root_runtime_session_id),
            json_string(runtime_agent_id),
            json_string(child_runtime_turn_id),
            json_string(logical_task_name),
        ),
    }
}

fn write_token_checkpoint(
    output: &mut String,
    checkpoint: &OperationalTokenCheckpoint,
) -> fmt::Result {
    let boundary = checkpoint.boundary();
    write!(
        output,
        "{{\"thread_id\":{},\"parent\":",
        json_string(boundary.thread_id()),
    )?;
    match boundary.parent() {
        Some(parent) => write!(
            output,
            "{{\"thread_id\":{},\"task_name\":{}}}",
            json_string(parent.thread_id()),
            json_string(parent.task_name()),
        )?,
        None => output.push_str("null"),
    }
    let ordinal_key = if boundary.aggregation_basis()
        == ody_domain::operational_token_usage::OperationalTokenAggregationBasis::LegacyTokenCount
    {
        "token_count_ordinal"
    } else {
        write!(output, ",\"aggregation_basis\":{}", json_string(boundary.aggregation_basis().code()))?;
        "usage_record_ordinal"
    };
    write!(
        output,
        ",\"runtime_turn_id\":{},\"{}\":{},\"record_end_byte_offset\":{},\"prefix_sha256\":{},\"cumulative_usage\":",
        json_string(boundary.runtime_turn_id()),
        ordinal_key,
        boundary.usage_record_ordinal(),
        checkpoint.record_end_byte_offset(),
        json_string(&checkpoint.prefix_sha256().to_string()),
    )?;
    write_token_usage(output, checkpoint.cumulative_usage())?;
    output.push('}');
    Ok(())
}

fn write_token_usage(output: &mut String, usage: OperationalTokenUsage) -> fmt::Result {
    write!(
        output,
        "{{\"input\":{},\"cached_input\":{},\"cache_write_input\":{},\"output\":{},\"reasoning_output\":{},\"total\":{}}}",
        usage.input(),
        usage.cached_input(),
        usage.cache_write_input(),
        usage.output(),
        usage.reasoning_output(),
        usage.total(),
    )
}

fn write_token_anchor(output: &mut String, anchor: &CanonicalAnchorV1) -> fmt::Result {
    write!(
        output,
        "{{\"record_id\":{},\"cycle_order\":{},\"envelope_hash\":{},\"after_state_hash\":{},\"prefix_digest_version\":{},\"prefix_digest\":{}}}",
        json_string(anchor.record_id()),
        anchor.cycle_order(),
        json_string(&anchor.envelope_hash().to_string()),
        json_string(&anchor.after_state_hash().to_string()),
        anchor.prefix_digest_version(),
        json_string(&anchor.prefix_digest().to_string()),
    )
}

fn token_stage_wire(stage: CanonicalStage) -> &'static str {
    match stage {
        CanonicalStage::UserRequest => "user-request",
        CanonicalStage::OrchestraPlan => "orchestra-plan",
        CanonicalStage::UserApproval => "user-approval",
        CanonicalStage::ImplementationPlanning => "implementation-planning",
        CanonicalStage::Implementation => "implementation",
        CanonicalStage::Review => "review",
        CanonicalStage::Correction => "correction",
        CanonicalStage::Verification => "verification",
        CanonicalStage::ReportClose => "report-close",
        CanonicalStage::FinalReport => "final-report",
    }
}

fn token_judgment_wire(judgment: JudgmentKind) -> Result<&'static str, fmt::Error> {
    let value = match judgment {
        JudgmentKind::RequestAccepted => "request-accepted",
        JudgmentKind::ClarificationRequired => "clarification-required",
        JudgmentKind::InterruptReceived => "interrupt-received",
        JudgmentKind::PlanReadyForApproval => "plan-ready-for-approval",
        JudgmentKind::PlanRevisionRequired => "plan-revision-required",
        JudgmentKind::Approved => "approved",
        JudgmentKind::CorrectionRequiresStage2 => "correction-requires-stage2",
        JudgmentKind::AcceptedForCodegen => "accepted-for-codegen",
        JudgmentKind::RetryPlanning => "retry-planning",
        JudgmentKind::AcceptedForReview => "accepted-for-review",
        JudgmentKind::RetryCodegen => "retry-codegen",
        JudgmentKind::AcceptedFixList => "accepted-fix-list",
        JudgmentKind::RetryReview => "retry-review",
        JudgmentKind::AcceptedForTest => "accepted-for-test",
        JudgmentKind::RetryCorrection => "retry-correction",
        JudgmentKind::AcceptedForReport => "accepted-for-report",
        JudgmentKind::RetryTest => "retry-test",
        JudgmentKind::AcceptedForCloseOperations => "accepted-for-close-operations",
        JudgmentKind::RetryReport => "retry-report",
        JudgmentKind::Rejected => "rejected",
        JudgmentKind::Stage9Complete => "stage9-complete",
        JudgmentKind::Stage9Incomplete => "stage9-incomplete",
        JudgmentKind::Blocked => "blocked",
        JudgmentKind::Failed => "failed",
        JudgmentKind::Incomplete => "incomplete",
        JudgmentKind::InterruptedHandoffReady => "interrupted-handoff-ready",
        JudgmentKind::FinalCloseReady => "final-close-ready",
        JudgmentKind::UserTerminated => "user-terminated",
        JudgmentKind::FailureTerminated => "failure-terminated",
        JudgmentKind::VerificationCorrectionRequired => "verification-correction-required",
        JudgmentKind::VerificationPlanRevisionRequired => "verification-plan-revision-required",
        _ => return Err(fmt::Error),
    };
    Ok(value)
}

#[test]
fn case2_field_plan_revision_is_serialized_for_both_report_consumers() {
    let kind = JudgmentKind::VerificationPlanRevisionRequired;
    assert_eq!(token_judgment_wire(kind).unwrap(), "verification-plan-revision-required");
    assert_eq!(judgment_kind_code(kind).unwrap(), "verification-plan-revision-required");
}

fn write_project_roadmap(
    output: &mut String,
    report: &ProjectDevelopmentReport,
    overview: &ProjectOverview,
    catalog: &ProjectReportCatalog,
) -> fmt::Result {
    let roadmap = project_roadmap_json(overview, catalog);
    write_project_roadmap_json(output, Some(report), &roadmap)
}

struct ProjectRoadmapJson<'a> {
    formal_sessions: Vec<FormalSessionJson>,
    cycles: Vec<RoadmapCycleJson<'a>>,
}

struct RoadmapCycleJson<'a> {
    logical_cycle_id: String,
    project_cycle_sequence: u64,
    overview_status: &'static str,
    summary: Option<&'a CycleReportSummary>,
    publication: PublicationJson,
}

use ody_domain::project_report::CycleDevelopmentStatus as Stage1ThroughStage8StatusV1;

fn project_roadmap_json<'a>(
    overview: &ProjectOverview,
    catalog: &'a ProjectReportCatalog,
) -> ProjectRoadmapJson<'a> {
    ProjectRoadmapJson {
        formal_sessions: overview_formal_sessions_json(overview),
        cycles: overview
            .logical_cycles()
            .iter()
            .map(|overview_cycle| {
                let logical_cycle_id = overview_cycle.reference().logical_cycle_id();
                RoadmapCycleJson {
                    logical_cycle_id: logical_cycle_id.to_owned(),
                    project_cycle_sequence: overview_cycle
                        .reference()
                        .project_cycle_sequence()
                        .get(),
                    overview_status: overview_cycle_status(overview_cycle.status()),
                    summary: catalog_summary_for_cycle(catalog, logical_cycle_id),
                    publication: publication_json(overview_cycle.publication()),
                }
            })
            .collect(),
    }
}

fn write_project_roadmap_json(
    output: &mut String,
    report: Option<&ProjectDevelopmentReport>,
    roadmap: &ProjectRoadmapJson<'_>,
) -> fmt::Result {
    output.push_str("{\"schema\":\"xavi-project-roadmap-v1\",\"formal_sessions\":");
    write_formal_sessions(output, &roadmap.formal_sessions)?;
    output.push_str(",\"cycles\":[");
    for (index, cycle) in roadmap.cycles.iter().enumerate() {
        comma(output, index);
        let summary = cycle.summary;
        let stage1_through_stage8_status =
            stage1_through_stage8_status(report, summary, &cycle.logical_cycle_id);
        write!(
            output,
            "{{\"logical_cycle_id\":{},\"project_cycle_sequence\":{},\"presentation_label\":",
            json_string(&cycle.logical_cycle_id),
            cycle.project_cycle_sequence,
        )?;
        match roadmap_presentation_label(report, cycle)? {
            Some(label) => output.push_str(&json_string(&label)),
            None => output.push_str("null"),
        }
        write!(
            output,
            ",\"summary_availability\":\"{}\",\"overview_status\":\"{}\",\"report_status\":",
            if summary.is_some() { "available" } else { "unavailable" },
            cycle.overview_status,
        )?;
        match summary {
            Some(summary) => {
                write!(
                    output,
                    "\"{}\",\"stage1_through_stage8_status\":\"{}\",\"user_request\":",
                    cycle_report_status(summary.status()),
                    stage1_through_stage8_status_code(stage1_through_stage8_status),
                )?;
                write_evidence(output, summary.user_request())?;
                output.push_str(",\"human_summary\":");
                write_cycle_human_summary(output, report, summary)?;
                output.push_str(",\"stages\":[");
                let mut stage_index = 0;
                for stage in summary.stages().iter().filter(|stage| primary_stage(stage)) {
                    comma(output, stage_index);
                    stage_index += 1;
                    write_roadmap_stage(output, report, summary.cycle_id(), stage)?;
                }
                output.push_str("],\"final_close\":");
                write_evidence(output, summary.final_close())?;
                output.push_str(",\"disclosures\":[");
                write_disclosures(output, summary.disclosures())?;
                output.push(']');
            }
            None => write!(
                output,
                "null,\"stage1_through_stage8_status\":\"{}\",\"user_request\":null,\"human_summary\":{{\"purpose\":{{\"source\":\"unavailable\",\"availability\":\"unavailable\",\"detail\":null}},\"result\":{{\"source\":\"unavailable\",\"availability\":\"unavailable\",\"detail\":null}},\"current_judgment\":{{\"source\":\"unavailable\",\"availability\":\"unavailable\",\"detail\":null}},\"verification\":{{\"source\":\"unavailable\",\"availability\":\"unavailable\",\"detail\":null}},\"remaining_next\":{{\"source\":\"unavailable\",\"availability\":\"unavailable\",\"detail\":null}}}},\"stages\":[],\"final_close\":null,\"disclosures\":[]",
                stage1_through_stage8_status_code(stage1_through_stage8_status),
            )?,
        }
        output.push_str(",\"stage9_publication\":");
        write_publication_json(output, &cycle.publication)?;
        output.push('}');
    }
    output.push_str("]}");
    Ok(())
}

fn stage1_through_stage8_status(
    report: Option<&ProjectDevelopmentReport>,
    summary: Option<&CycleReportSummary>,
    cycle_id: &str,
) -> Stage1ThroughStage8StatusV1 {
    if let Some(status) = summary.filter(|summary| summary.cycle_id() == cycle_id)
        .and_then(CycleReportSummary::development_status)
    {
        return status;
    }
    let Some(report) = report else {
        return Stage1ThroughStage8StatusV1::Unavailable;
    };
    let mut latest: Option<(u64, &CycleSegmentReport)> = None;
    for segment in report
        .sessions()
        .iter()
        .flat_map(|session| session.segments())
        .chain(report.unsequenced_legacy().iter().flat_map(|group| group.segments()))
        .filter(|segment| {
            segment.logical_cycle_id() == cycle_id && !segment.input_identity().is_legacy()
        })
    {
        let Some(sequence) = segment.cycle_segment_sequence().value() else {
            return Stage1ThroughStage8StatusV1::Unavailable;
        };
        match latest {
            Some((latest_sequence, _)) if latest_sequence > sequence.get() => {}
            Some((latest_sequence, _)) if latest_sequence == sequence.get() => {
                return Stage1ThroughStage8StatusV1::Unavailable;
            }
            _ => latest = Some((sequence.get(), segment)),
        }
    }
    let Some((_, latest)) = latest else {
        return Stage1ThroughStage8StatusV1::Unavailable;
    };
    if latest
        .segment_result()
        .boundary()
        .attempt()
        .is_some_and(|attempt| attempt.stage().number() > CanonicalStage::Verification.number())
    {
        return completed_stage1_through_stage8_status(report, summary, cycle_id);
    }
    match latest.segment_result().boundary().kind() {
        Some(SegmentBoundaryKindV1::Failed) => Stage1ThroughStage8StatusV1::Failed,
        Some(SegmentBoundaryKindV1::Interrupted) => Stage1ThroughStage8StatusV1::Interrupted,
        Some(SegmentBoundaryKindV1::Blocked) => Stage1ThroughStage8StatusV1::Blocked,
        Some(SegmentBoundaryKindV1::InProgress | SegmentBoundaryKindV1::Waiting) => {
            Stage1ThroughStage8StatusV1::Incomplete
        }
        Some(SegmentBoundaryKindV1::Stage8Succeeded) => {
            completed_stage1_through_stage8_status(report, summary, cycle_id)
        }
        None => Stage1ThroughStage8StatusV1::Unavailable,
    }
}

fn completed_stage1_through_stage8_status(
    report: &ProjectDevelopmentReport,
    summary: Option<&CycleReportSummary>,
    cycle_id: &str,
) -> Stage1ThroughStage8StatusV1 {
    let Some(summary) = summary.filter(|summary| summary.cycle_id() == cycle_id) else {
        return Stage1ThroughStage8StatusV1::Unavailable;
    };
    let mut stage8_timelines = summary
        .stages()
        .iter()
        .filter(|stage| stage.stage() == CanonicalStage::Verification);
    let Some(stage8) = stage8_timelines.next() else {
        return Stage1ThroughStage8StatusV1::Unavailable;
    };
    if stage8_timelines.next().is_some() {
        return Stage1ThroughStage8StatusV1::Unavailable;
    }
    let Some(attempt) = stage8.attempts().last() else {
        return Stage1ThroughStage8StatusV1::Unavailable;
    };
    let Some(selected) = attempt.orchestra_decision() else {
        return Stage1ThroughStage8StatusV1::Unavailable;
    };
    if !stage8.accepted_for_report(selected.source_reference()) {
        return Stage1ThroughStage8StatusV1::Unavailable;
    }
    let completion_count = report
        .sessions()
        .iter()
        .flat_map(|session| session.segments())
        .filter(|segment| segment.logical_cycle_id() == cycle_id)
        .filter_map(|segment| segment.segment_result().completed().completed())
        .flatten()
        .filter(|completion| {
            completion.attempt().stage() == CanonicalStage::Verification
                && completion.attempt().attempt_sequence() == attempt.sequence()
                && completion.accepted_judgment() == selected.source_reference()
        })
        .count();
    if completion_count != 1 {
        return Stage1ThroughStage8StatusV1::Unavailable;
    }
    Stage1ThroughStage8StatusV1::Complete
}

fn roadmap_presentation_label(
    report: Option<&ProjectDevelopmentReport>,
    cycle: &RoadmapCycleJson<'_>,
) -> Result<Option<String>, fmt::Error> {
    let Some(report) = report else {
        return Ok(cycle
            .summary
            .and_then(CycleReportSummary::presentation_label)
            .map(str::to_owned));
    };
    if report.stage9_boundary().triggering_cycle_id() != cycle.logical_cycle_id.as_str() {
        return Ok(cycle
            .summary
            .and_then(CycleReportSummary::presentation_label)
            .map(str::to_owned));
    }
    let summary = cycle.summary.ok_or(fmt::Error)?;
    if summary.cycle_id() != cycle.logical_cycle_id.as_str() {
        return Err(fmt::Error);
    }
    triggering_presentation_label(report, summary).map(|label| label.map(str::to_owned))
}

fn triggering_presentation_label<'a>(
    report: &'a ProjectDevelopmentReport,
    summary: &CycleReportSummary,
) -> Result<Option<&'a str>, fmt::Error> {
    let cycle_id = report.stage9_boundary().triggering_cycle_id();
    if summary.cycle_id() != cycle_id {
        return Err(fmt::Error);
    }
    let first_user_boundary = summary.user_request().reference().ok_or(fmt::Error)?;
    let mut selected_owner = None;
    let mut roleless_v1_first_source_found = false;
    let mut v2_fragment_role_found = false;
    for segment in report
        .sessions()
        .iter()
        .flat_map(|session| session.segments())
        .chain(report.unsequenced_legacy().iter().flat_map(|group| group.segments()))
        .filter(|segment| segment.logical_cycle_id() == cycle_id)
    {
        let report_input_key = segment.input_identity().key();
        for attempt in segment
            .stages()
            .iter()
            .filter(|timeline| timeline.stage().code() == 1)
            .flat_map(StageTimelineV2::attempts)
        {
            let fragment_role = attempt.fragment_role();
            v2_fragment_role_found |= fragment_role.is_some();
            let first_source_count = attempt
                .evidence()
                .iter()
                .filter(|evidence| evidence.reference() == Some(first_user_boundary))
                .count();
            if first_source_count == 0 {
                continue;
            }
            let Some(fragment_role) = fragment_role else {
                roleless_v1_first_source_found = true;
                continue;
            };
            let Some(authority) = fragment_role.authority() else {
                continue;
            };
            let authority_decision = attempt.orchestra_decisions().last().ok_or(fmt::Error)?;
            if first_source_count != 1
                || authority.logical_cycle_id() != cycle_id
                || authority.stage().code() != 1
                || authority.attempt_sequence() != attempt.sequence()
                || authority.owner_report_input_key() != report_input_key
                || authority
                    .lineage_report_input_keys()
                    .iter()
                    .filter(|key| key.as_str() == report_input_key)
                    .count()
                    != 1
                || authority.authority_record() != authority_decision.source_reference()
                || attempt
                    .evidence()
                    .iter()
                    .filter(|evidence| {
                        evidence.reference() == Some(authority.authority_record())
                    })
                    .count()
                    != 1
                || selected_owner.replace(attempt).is_some()
            {
                return Err(fmt::Error);
            }
        }
    }
    if !v2_fragment_role_found && roleless_v1_first_source_found {
        return Ok(None);
    }
    if roleless_v1_first_source_found {
        return Err(fmt::Error);
    }
    let attempt = selected_owner.ok_or(fmt::Error)?;
    let presentation = attempt.developer_presentation().ok_or(fmt::Error)?;
    if presentation.source_evidence() != attempt.evidence()
        || presentation
            .source_evidence()
            .iter()
            .filter(|evidence| evidence.reference() == Some(first_user_boundary))
            .count()
            != 1
    {
        return Err(fmt::Error);
    }
    match presentation.transformation_status() {
        DeveloperPresentationTransformationStatus::Available => {
            presentation.one_line_summary_ko().map(Some).ok_or(fmt::Error)
        }
        DeveloperPresentationTransformationStatus::Unavailable => {
            if presentation.one_line_summary_ko().is_some() {
                Err(fmt::Error)
            } else {
                Ok(None)
            }
        }
    }
}

fn catalog_summary_for_cycle<'a>(
    catalog: &'a ProjectReportCatalog,
    cycle_id: &str,
) -> Option<&'a CycleReportSummary> {
    catalog.cycles().iter().find(|summary| summary.cycle_id() == cycle_id)
}

fn primary_stage(stage: &&StageTimeline) -> bool {
    stage.stage().number() <= 8
}

#[derive(Clone, Copy)]
enum HumanSummarySection {
    Purpose,
    CurrentJudgment,
    Verification,
    RemainingNext,
}

fn write_cycle_human_summary<'a>(
    output: &mut String,
    report: Option<&'a ProjectDevelopmentReport>,
    summary: &'a CycleReportSummary,
) -> fmt::Result {
    output.push('{');
    match catalog_attempt_with_judgment(summary, 1, JudgmentKind::RequestAccepted) {
        Some((attempt, decision)) => {
            let selected =
                selected_current_attempt(report, summary.cycle_id(), 1, attempt, decision);
            if selected
                .developer_presentation()
                .and_then(DeveloperPresentationV1::one_line_summary_ko)
                .is_some()
            {
                write_attempt_human_field(
                    output,
                    "purpose",
                    1,
                    selected,
                    decision,
                    HumanSummarySection::Purpose,
                )?;
            } else {
                write_human_evidence_field(output, "purpose", summary.user_request())?;
            }
        }
        None => write_human_evidence_field(output, "purpose", summary.user_request())?,
    }
    output.push(',');
    write_accepted_stage_results(output, report, summary)?;
    output.push(',');
    let latest_current = latest_catalog_attempt(summary).and_then(|(stage, attempt)| {
        latest_attempt_judgment(attempt).map(|decision| (stage, attempt, decision))
    });
    match latest_current {
        Some((stage, attempt, decision)) => write_attempt_human_field(
            output,
            "current_judgment",
            stage,
            selected_current_attempt(
                report,
                summary.cycle_id(),
                stage,
                attempt,
                decision,
            ),
            decision,
            HumanSummarySection::CurrentJudgment,
        )?,
        None => write_human_unavailable_field(output, "current_judgment"),
    }
    output.push(',');
    match latest_catalog_stage_attempt(summary, 8) {
        Some(attempt) => match latest_attempt_judgment(attempt) {
            Some(decision) => {
                let selected = selected_current_attempt(
                    report,
                    summary.cycle_id(),
                    8,
                    attempt,
                    decision,
                );
                if selected.stage8_check_matrix().is_some() {
                    write_attempt_human_field(
                        output,
                        "verification",
                        8,
                        selected,
                        decision,
                        HumanSummarySection::Verification,
                    )?;
                } else if let Some(evidence) = catalog_agent_return(attempt) {
                    write_bounded_human_evidence_field(output, "verification", evidence)?;
                } else {
                    write_human_unavailable_field(output, "verification");
                }
            }
            None => match catalog_agent_return(attempt) {
                Some(evidence) => {
                    write_bounded_human_evidence_field(output, "verification", evidence)?;
                }
                None => write_human_unavailable_field(output, "verification"),
            },
        },
        None => write_human_unavailable_field(output, "verification"),
    }
    output.push(',');
    match latest_current {
        Some((stage, attempt, decision)) => write_attempt_human_field(
            output,
            "remaining_next",
            stage,
            selected_current_attempt(
                report,
                summary.cycle_id(),
                stage,
                attempt,
                decision,
            ),
            decision,
            HumanSummarySection::RemainingNext,
        )?,
        None => write_human_unavailable_field(output, "remaining_next"),
    }
    output.push('}');
    Ok(())
}

fn write_accepted_stage_results(
    output: &mut String,
    report: Option<&ProjectDevelopmentReport>,
    summary: &CycleReportSummary,
) -> fmt::Result {
    let implementation = catalog_attempt_with_judgment(summary, 5, JudgmentKind::AcceptedForReview);
    let implementation_order = implementation.map_or(0, |(_, decision)| decision.source_reference().record_order().get());
    let mut results = implementation.into_iter().map(|(attempt, decision)| (5, attempt, decision)).collect::<Vec<_>>();
    for attempt in summary.stages().iter().filter(|stage| stage.stage().number() == 7).flat_map(StageTimeline::attempts) {
        if let Some(decision) = latest_attempt_judgment(attempt).filter(|decision| {
            decision.kind() == JudgmentKind::AcceptedForTest
                && decision.source_reference().record_order().get() > implementation_order
        }) {
            results.push((7, attempt, decision));
        }
    }
    results.sort_by_key(|(_, _, decision)| decision.source_reference().record_order());
    let candidates = results.iter().map(|(stage, attempt, decision)| {
        ((*stage, attempt.sequence().get(), decision.source_reference().record_order().get()), *decision)
    }).collect::<BTreeMap<_, _>>();
    let mut owners = BTreeMap::new();
    if let Some(report) = report.filter(|report| !candidates.is_empty()
        && report.stage9_boundary().triggering_cycle_id() == summary.cycle_id()) {
        for segment in report.sessions().iter().flat_map(|session| session.segments())
            .chain(report.unsequenced_legacy().iter().flat_map(|group| group.segments()))
            .filter(|segment| segment.logical_cycle_id() == summary.cycle_id()) {
            let input_key = segment.input_identity().key();
            for timeline in segment.stages().iter().filter(|stage| matches!(stage.stage().code(), 5 | 7)) {
                for attempt in timeline.attempts() {
                    let Some(decision) = attempt.orchestra_decisions().last() else { continue };
                    let key = (timeline.stage().code(), attempt.sequence().get(), decision.source_reference().record_order().get());
                    if candidates.get(&key).is_some_and(|expected| exact_authority_matches(
                        attempt, &input_key, summary.cycle_id(), key.0, key.1, expected,
                    )) {
                        owners.entry(key).and_modify(|owner| *owner = None).or_insert(Some(attempt));
                    }
                }
            }
        }
    }
    let mut detail = String::new();
    let mut sources = Vec::new();
    let mut missing = implementation.is_none();
    if missing { detail.push_str("[구현] 채택된 구현 요약 근거가 없습니다."); }
    for (stage, attempt, decision) in results {
        let key = (stage, attempt.sequence().get(), decision.source_reference().record_order().get());
        let selected = owners.get(&key).copied().flatten().unwrap_or(attempt);
        let text = selected.developer_presentation().and_then(DeveloperPresentationV1::result_and_impact_ko)
            .or_else(|| attempt.developer_presentation().and_then(DeveloperPresentationV1::result_and_impact_ko));
        if !detail.is_empty() { detail.push('\n'); }
        detail.push_str(if stage == 5 { "[구현] " } else { "[후속 수정] " });
        if let Some(text) = text {
            detail.push_str(text);
            sources.push((stage, attempt.sequence(), decision));
        } else {
            detail.push_str("채택된 결과의 요약 근거가 없습니다.");
            missing = true;
        }
    }
    if sources.is_empty() {
        write_human_unavailable_field(output, "result");
        return Ok(());
    }
    write!(output, "\"result\":{{\"source\":\"accepted-stage-results\",\"availability\":\"{}\",\"detail\":{},\"source_references\":[",
        if missing { "partial" } else { "observed" }, json_string(&detail))?;
    for (index, (stage, sequence, decision)) in sources.iter().enumerate() {
        comma(output, index);
        write!(output, "{{\"stage\":{stage},\"attempt_sequence\":{sequence},\"source_reference\":")?;
        write_evidence_reference(output, decision.source_reference())?;
        output.push('}');
    }
    output.push_str("]}");
    Ok(())
}

fn catalog_attempt_with_judgment(
    summary: &CycleReportSummary,
    stage_number: u8,
    expected_kind: JudgmentKind,
) -> Option<(&AttemptTimeline, &OrchestraDecisionV1)> {
    summary
        .stages()
        .iter()
        .find(|stage| stage.stage().number() == stage_number)?
        .attempts()
        .iter()
        .rev()
        .find_map(|attempt| {
            latest_attempt_judgment(attempt)
                .filter(|decision| decision.kind() == expected_kind)
                .map(|decision| (attempt, decision))
        })
}

fn latest_catalog_attempt(
    summary: &CycleReportSummary,
) -> Option<(u8, &AttemptTimeline)> {
    let mut latest = None;
    for stage in summary
        .stages()
        .iter()
        .filter(|stage| stage.stage().number() <= 8)
    {
        for attempt in stage.attempts() {
            let Some(decision) = latest_attempt_judgment(attempt) else {
                continue;
            };
            let record_order = decision.source_reference().record_order().get();
            match latest {
                Some((latest_order, _, _)) if record_order < latest_order => {}
                Some((latest_order, _, _)) if record_order == latest_order => return None,
                _ => latest = Some((record_order, stage.stage().number(), attempt)),
            }
        }
    }
    latest.map(|(_, stage, attempt)| (stage, attempt))
}

fn latest_catalog_stage_attempt(
    summary: &CycleReportSummary,
    stage_number: u8,
) -> Option<&AttemptTimeline> {
    summary
        .stages()
        .iter()
        .find(|stage| stage.stage().number() == stage_number)?
        .attempts()
        .last()
}

fn latest_attempt_judgment(attempt: &AttemptTimeline) -> Option<&OrchestraDecisionV1> {
    attempt.orchestra_decisions().last().or_else(|| attempt.orchestra_decision())
}

fn catalog_agent_return(attempt: &AttemptTimeline) -> Option<&ReportEvidence> {
    attempt
        .exchange()
        .map(OrchestrationExchange::agent_return)
        .filter(|evidence| evidence.availability() == EvidenceAvailability::Observed)
}

fn selected_current_attempt<'a>(
    report: Option<&'a ProjectDevelopmentReport>,
    cycle_id: &str,
    stage: u8,
    catalog_attempt: &'a AttemptTimeline,
    catalog_decision: &OrchestraDecisionV1,
) -> &'a AttemptTimeline {
    report
        .and_then(|report| {
            exact_current_authority_owner(
                report,
                cycle_id,
                stage,
                catalog_attempt.sequence().get(),
                catalog_decision,
            )
        })
        .unwrap_or(catalog_attempt)
}

fn exact_current_authority_owner<'a>(
    report: &'a ProjectDevelopmentReport,
    cycle_id: &str,
    stage: u8,
    attempt_sequence: u64,
    catalog_decision: &OrchestraDecisionV1,
) -> Option<&'a AttemptTimeline> {
    if report.stage9_boundary().triggering_cycle_id() != cycle_id {
        return None;
    }
    let mut exact_owner = None;
    for segment in report
        .sessions()
        .iter()
        .flat_map(|session| session.segments())
        .chain(report.unsequenced_legacy().iter().flat_map(|group| group.segments()))
        .filter(|segment| segment.logical_cycle_id() == cycle_id)
    {
        let report_input_key = segment.input_identity().key();
        for attempt in segment
            .stages()
            .iter()
            .filter(|timeline| timeline.stage().code() == stage)
            .flat_map(StageTimelineV2::attempts)
            .filter(|attempt| attempt.sequence().get() == attempt_sequence)
        {
            if !exact_authority_matches(attempt, &report_input_key, cycle_id, stage, attempt_sequence, catalog_decision) {
                continue;
            }
            if exact_owner.replace(attempt).is_some() {
                return None;
            }
        }
    }
    exact_owner
}

fn exact_authority_matches(
    attempt: &AttemptTimeline,
    input_key: &str,
    cycle_id: &str,
    stage: u8,
    sequence: u64,
    decision: &OrchestraDecisionV1,
) -> bool {
    let Some(AttemptFragmentRoleV1::Authority(authority)) = attempt.fragment_role() else { return false };
    authority.authority_record() == decision.source_reference()
        && authority.logical_cycle_id() == cycle_id
        && authority.stage().code() == stage
        && authority.attempt_sequence().get() == sequence
        && authority.owner_report_input_key() == input_key
        && authority.lineage_report_input_keys().iter().any(|key| key == input_key)
        && attempt.orchestra_decisions().last() == Some(decision)
}

fn write_human_evidence_field(
    output: &mut String,
    name: &str,
    evidence: &ReportEvidence,
) -> fmt::Result {
    write!(
        output,
        "\"{name}\":{{\"source\":\"typed-evidence\",\"availability\":\"{}\",\"detail\":{}}}",
        availability_code(evidence.availability()),
        json_string(evidence.detail()),
    )
}

fn write_bounded_human_evidence_field(
    output: &mut String,
    name: &str,
    evidence: &ReportEvidence,
) -> fmt::Result {
    let detail = evidence.detail();
    let bounded_detail = match detail.char_indices().nth(MAX_HUMAN_SUMMARY_DETAIL_CHARS) {
        Some((end, _)) => format!(
            "{} [{}자로 잘림]",
            &detail[..end],
            MAX_HUMAN_SUMMARY_DETAIL_CHARS,
        ),
        None => detail.to_owned(),
    };
    write!(
        output,
        "\"{name}\":{{\"source\":\"bounded-catalog-evidence\",\"availability\":\"{}\",\"detail\":{}}}",
        availability_code(evidence.availability()),
        json_string(&bounded_detail),
    )
}

fn write_human_unavailable_field(output: &mut String, name: &str) {
    let _ = write!(
        output,
        "\"{name}\":{{\"source\":\"unavailable\",\"availability\":\"unavailable\",\"detail\":null}}",
    );
}

fn write_attempt_human_field(
    output: &mut String,
    name: &str,
    stage: u8,
    attempt: &AttemptTimeline,
    decision: &OrchestraDecisionV1,
    section: HumanSummarySection,
) -> fmt::Result {
    let presentation = attempt.developer_presentation();
    let presentation_detail = presentation.and_then(|presentation| match section {
        HumanSummarySection::Purpose | HumanSummarySection::CurrentJudgment => {
            presentation.one_line_summary_ko()
        }
        HumanSummarySection::Verification => presentation.verification_ko(),
        HumanSummarySection::RemainingNext => presentation.remaining_and_next_ko(),
    });
    let detail = match section {
        HumanSummarySection::CurrentJudgment | HumanSummarySection::RemainingNext => {
            presentation_detail.or_else(|| Some(decision.rationale()))
        }
        _ => presentation_detail,
    };
    let matrix = matches!(section, HumanSummarySection::Verification)
        .then(|| attempt.stage8_check_matrix())
        .flatten();
    let has_typed_fact = detail.is_some() || matrix.is_some();
    write!(
        output,
        "\"{name}\":{{\"source\":\"typed-attempt\",\"availability\":\"{}\",\"detail\":",
        if has_typed_fact { "observed" } else { "unavailable" },
    )?;
    match detail {
        Some(detail) => output.push_str(&json_string(detail)),
        None => match matrix {
            Some(matrix) => output.push_str(&json_string(&format!(
                "Stage 8 검사표 결과: {}",
                matrix_outcome_code(matrix.outcome()),
            ))),
            None => output.push_str("null"),
        },
    }
    write!(
        output,
        ",\"stage\":{stage},\"attempt_sequence\":{},\"judgment_kind\":\"{}\",\"decision_rationale\":{},\"next_decision\":",
        attempt.sequence(),
        judgment_kind_code(decision.kind())?,
        json_string(decision.rationale()),
    )?;
    write_next_decision(output, decision.next())?;
    output.push_str(",\"source_reference\":");
    write_evidence_reference(output, decision.source_reference())?;
    output.push_str(",\"stage8_matrix_outcome\":");
    match matrix {
        Some(matrix) => output.push_str(&json_string(matrix_outcome_code(matrix.outcome()))),
        None => output.push_str("null"),
    }
    output.push('}');
    Ok(())
}

fn write_roadmap_stage<'a>(
    output: &mut String,
    report: Option<&'a ProjectDevelopmentReport>,
    cycle_id: &str,
    stage: &'a StageTimeline,
) -> fmt::Result {
    write!(output, "{{\"stage\":{},\"attempts\":[", stage.stage().number())?;
    for (index, attempt) in stage.attempts().iter().enumerate() {
        comma(output, index);
        let join_decision = latest_attempt_judgment(attempt);
        let selected = join_decision.map_or(attempt, |decision| {
            selected_current_attempt(report, cycle_id, stage.stage().number(), attempt, decision)
        });
        write!(output, "{{\"sequence\":{},\"presentation\":", attempt.sequence())?;
        match selected.developer_presentation() {
            Some(presentation) => write_compact_presentation(output, presentation)?,
            None => output.push_str("null"),
        }
        output.push_str(",\"stage8_matrix_result\":");
        match selected.stage8_check_matrix() {
            Some(matrix) => write_compact_stage8_matrix(output, matrix)?,
            None => output.push_str("null"),
        }
        output.push('}');
    }
    output.push_str("]}");
    Ok(())
}

fn write_compact_presentation(
    output: &mut String,
    presentation: &DeveloperPresentationV1,
) -> fmt::Result {
    write!(
        output,
        "{{\"format\":{},\"transformation_status\":\"{}\",\"derived\":",
        json_string(presentation.format_identifier()),
        presentation_status_code(presentation.transformation_status()),
    )?;
    match presentation.transformation_status() {
        DeveloperPresentationTransformationStatus::Available => write!(
            output,
            "{{\"one_line_summary_ko\":{},\"work_performed_ko\":{},\"rationale_ko\":{},\"result_and_impact_ko\":{},\"verification_ko\":{},\"remaining_and_next_ko\":{}}},\"unavailable_reason\":null}}",
            json_string(presentation.one_line_summary_ko().ok_or(fmt::Error)?),
            json_string(presentation.work_performed_ko().ok_or(fmt::Error)?),
            json_string(presentation.rationale_ko().ok_or(fmt::Error)?),
            json_string(presentation.result_and_impact_ko().ok_or(fmt::Error)?),
            json_string(presentation.verification_ko().ok_or(fmt::Error)?),
            json_string(presentation.remaining_and_next_ko().ok_or(fmt::Error)?),
        ),
        DeveloperPresentationTransformationStatus::Unavailable => write!(
            output,
            "null,\"unavailable_reason\":{}}}",
            json_string(presentation.unavailable_reason().ok_or(fmt::Error)?),
        ),
    }
}

fn write_compact_stage8_matrix(
    output: &mut String,
    matrix: &Stage8CheckMatrix,
) -> fmt::Result {
    write!(output, "{{\"outcome\":\"{}\",\"rows\":[", matrix_outcome_code(matrix.outcome()))?;
    for (index, row) in matrix.rows().iter().enumerate() {
        comma(output, index);
        write!(
            output,
            "{{\"check_id\":{},\"state\":\"{}\"}}",
            json_string(row.check_id()),
            check_state_code(row.state()),
        )?;
    }
    output.push(']');
    write_stage8_execution_summary(output, matrix)?;
    output.push('}');
    Ok(())
}

fn write_project_overview(output: &mut String, overview: &ProjectOverview) -> fmt::Result {
    write!(output, "{{\"project_id\":{},\"logical_cycles\":[", json_string(overview.project_id()),)?;
    for (index, cycle) in overview.logical_cycles().iter().enumerate() {
        comma(output, index);
        write!(
            output,
            "{{\"logical_cycle_id\":{},\"project_cycle_sequence\":{},\"status\":\"{}\",\"stage9_publication\":",
            json_string(cycle.reference().logical_cycle_id()),
            cycle.reference().project_cycle_sequence(),
            overview_cycle_status(cycle.status()),
        )?;
        write_publication(output, cycle.publication())?;
        output.push('}');
    }
    output.push_str("],\"formal_sessions\":");
    write_overview_formal_sessions(output, overview)?;
    output.push('}');
    Ok(())
}

fn write_overview_formal_sessions(
    output: &mut String,
    overview: &ProjectOverview,
) -> fmt::Result {
    let sessions = overview_formal_sessions_json(overview);
    write_formal_sessions(output, &sessions)
}

fn overview_formal_sessions_json(overview: &ProjectOverview) -> Vec<FormalSessionJson> {
    overview
        .formal_sessions()
        .iter()
        .map(|session| FormalSessionJson {
            runtime_session_id: session.runtime_session_id().to_owned(),
            project_session_sequence: session.project_session_sequence().get(),
            cycles: session
                .cycle_relationships()
                .iter()
                .map(|relationship| FormalSessionCycleJson {
                    logical_cycle_id: relationship.cycle().logical_cycle_id().to_owned(),
                    project_cycle_sequence: relationship.cycle().project_cycle_sequence().get(),
                    segments: relationship
                        .segments()
                        .iter()
                        .map(|segment| FormalSessionSegmentJson {
                            segment_id: segment.segment_id().to_owned(),
                            session_work_sequence: segment.session_work_sequence().get(),
                            cycle_segment_sequence: segment.cycle_segment_sequence().get(),
                            continued_from_segment_id: segment
                                .continued_from_segment_id()
                                .map(str::to_owned),
                        })
                        .collect(),
                })
                .collect(),
        })
        .collect()
}

struct FormalSessionJson {
    runtime_session_id: String,
    project_session_sequence: u64,
    cycles: Vec<FormalSessionCycleJson>,
}

struct FormalSessionCycleJson {
    logical_cycle_id: String,
    project_cycle_sequence: u64,
    segments: Vec<FormalSessionSegmentJson>,
}

struct FormalSessionSegmentJson {
    segment_id: String,
    session_work_sequence: u64,
    cycle_segment_sequence: u64,
    continued_from_segment_id: Option<String>,
}

fn write_formal_sessions(output: &mut String, sessions: &[FormalSessionJson]) -> fmt::Result {
    output.push('[');
    for (index, session) in sessions.iter().enumerate() {
        comma(output, index);
        write!(
            output,
            "{{\"runtime_session_id\":{},\"project_session_sequence\":{},\"cycles\":[",
            json_string(&session.runtime_session_id),
            session.project_session_sequence,
        )?;
        for (cycle_index, relationship) in session.cycles.iter().enumerate() {
            comma(output, cycle_index);
            write!(
                output,
                "{{\"logical_cycle_id\":{},\"project_cycle_sequence\":{},\"segments\":[",
                json_string(&relationship.logical_cycle_id),
                relationship.project_cycle_sequence,
            )?;
            for (segment_index, segment) in relationship.segments.iter().enumerate() {
                comma(output, segment_index);
                write!(
                    output,
                    "{{\"segment_id\":{},\"session_work_sequence\":{},\"cycle_segment_sequence\":{},\"continued_from_segment_id\":{}}}",
                    json_string(&segment.segment_id),
                    segment.session_work_sequence,
                    segment.cycle_segment_sequence,
                    segment
                        .continued_from_segment_id
                        .as_deref()
                        .map_or_else(|| "null".to_owned(), json_string),
                )?;
            }
            output.push_str("]}");
        }
        output.push_str("]}");
    }
    output.push(']');
    Ok(())
}


fn write_publication(
    output: &mut String,
    publication: &ProjectOverviewPublicationAvailability,
) -> fmt::Result {
    write_publication_json(output, &publication_json(publication))
}

enum PublicationJson {
    NotPublished,
    Available(PublicationReferenceJson),
    Unavailable {
        reference: PublicationReferenceJson,
        reason: String,
    },
}

struct PublicationReferenceJson {
    publication_id: String,
    renderer_format_version: u16,
    index_sha256: Sha256Digest,
    manifest_sha256: Sha256Digest,
    styles_sha256: Sha256Digest,
    script_sha256: Sha256Digest,
    asset_version: Sha256Digest,
    aggregate_sha256: Sha256Digest,
    report_close_anchor: CanonicalAnchorV1,
    input_snapshot_sha256: Sha256Digest,
}

fn publication_json(publication: &ProjectOverviewPublicationAvailability) -> PublicationJson {
    match publication {
        ProjectOverviewPublicationAvailability::NotPublished => PublicationJson::NotPublished,
        ProjectOverviewPublicationAvailability::Available(reference) => {
            PublicationJson::Available(publication_reference_json(reference))
        }
        ProjectOverviewPublicationAvailability::Unavailable { reference, reason } => {
            PublicationJson::Unavailable {
                reference: publication_reference_json(reference),
                reason: reason.to_owned(),
            }
        }
    }
}

fn publication_reference_json(
    reference: &ProjectOverviewPublicationReference,
) -> PublicationReferenceJson {
    let artifacts = reference.artifact_set();
    PublicationReferenceJson {
        publication_id: reference.publication_id().to_owned(),
        renderer_format_version: reference.renderer_format_version(),
        index_sha256: artifacts.index_sha256(),
        manifest_sha256: artifacts.manifest_sha256(),
        styles_sha256: artifacts.styles_sha256(),
        script_sha256: artifacts.script_sha256(),
        asset_version: artifacts.asset_version(),
        aggregate_sha256: reference.artifact_set_hash(),
        report_close_anchor: reference.report_close_anchor().clone(),
        input_snapshot_sha256: reference.input_snapshot_hash(),
    }
}

fn write_publication_json(output: &mut String, publication: &PublicationJson) -> fmt::Result {
    match publication {
        PublicationJson::NotPublished => {
            output.push_str("{\"availability\":\"not-published-at-cutoff\",\"reference\":null}");
        }
        PublicationJson::Available(reference) => {
            output.push_str("{\"availability\":\"available\",\"reference\":");
            write_publication_reference_json(output, reference)?;
            output.push('}');
        }
        PublicationJson::Unavailable { reference, reason } => {
            output.push_str("{\"availability\":\"unavailable\",\"reference\":");
            write_publication_reference_json(output, reference)?;
            write!(output, ",\"reason\":{}}}", json_string(reason))?;
        }
    }
    Ok(())
}

fn write_publication_reference_json(
    output: &mut String,
    reference: &PublicationReferenceJson,
) -> fmt::Result {
    write!(
        output,
        "{{\"publication_id\":{},\"renderer_format_version\":{},\"physical_layout\":\"not-recorded-in-stage9-artifact-set-v1\",\"artifact_set_v1_compatibility\":{{\"index_or_fixed_shell_sha256\":\"{}\",\"manifest_or_report_data_sha256\":\"{}\",\"bundled_or_fixed_styles_sha256\":\"{}\",\"bundled_or_fixed_script_sha256\":\"{}\",\"asset_version\":\"{}\",\"aggregate_sha256\":\"{}\"}},\"report_close_anchor\":",
        json_string(&reference.publication_id),
        reference.renderer_format_version,
        reference.index_sha256,
        reference.manifest_sha256,
        reference.styles_sha256,
        reference.script_sha256,
        reference.asset_version,
        reference.aggregate_sha256,
    )?;
    write_anchor_json(output, &reference.report_close_anchor)?;
    write!(output, ",\"input_snapshot_sha256\":\"{}\"}}", reference.input_snapshot_sha256,)
}

fn write_segment(output: &mut String, segment: &CycleSegmentReport) -> fmt::Result {
    write!(
        output,
        "{{\"logical_cycle_id\":{},\"project_cycle_sequence\":",
        json_string(segment.logical_cycle_id()),
    )?;
    write_sequence_json(output, segment.project_cycle_sequence())?;
    output.push_str(",\"input_identity\":");
    write_identity_json(output, segment.input_identity())?;
    output.push_str(",\"session_work_sequence\":");
    write_sequence_json(output, segment.session_work_sequence())?;
    output.push_str(",\"cycle_segment_sequence\":");
    write_sequence_json(output, segment.cycle_segment_sequence())?;
    output.push_str(",\"entrance\":");
    write_entrance_json(output, segment.entrance())?;
    output.push_str(",\"exit\":");
    write_exit_json(output, segment.exit())?;
    output.push_str(",\"canonical_entry_anchor\":");
    write_anchor_json(output, segment.entry_anchor())?;
    output.push_str(",\"canonical_cutoff\":");
    write_anchor_json(output, segment.cutoff())?;
    output.push_str(",\"segment_result\":");
    write_segment_result(output, segment.segment_result())?;
    output.push_str(",\"developer_overview\":{");
    let overview = segment.overview();
    for (index, (name, evidence)) in [
        ("user_request", overview.user_request()),
        ("change_result", overview.change_result()),
        ("verification", overview.verification()),
        ("failure", overview.failure()),
        ("unrun", overview.unrun()),
        ("residual_risk", overview.residual_risk()),
    ]
    .into_iter()
    .enumerate()
    {
        comma(output, index);
        write!(output, "\"{name}\":")?;
        write_evidence(output, evidence)?;
    }
    output.push_str("},\"stages\":[");
    for (index, stage) in segment.stages().iter().enumerate() {
        comma(output, index);
        write_stage(output, stage)?;
    }
    output.push_str("],\"disclosures\":[");
    write_disclosures(output, segment.disclosures())?;
    output.push_str("]}");
    Ok(())
}

fn write_segment_result(output: &mut String, result: &SegmentResultV1) -> fmt::Result {
    write!(
        output,
        "{{\"format_identifier\":{},\"entry\":",
        json_string(SegmentResultV1::FORMAT_IDENTIFIER),
    )?;
    if let (Some(attempt), Some(origin)) = (result.entry().attempt(), result.entry().origin()) {
        write!(output, "{{\"origin\":\"{}\",\"stage_attempt\":", entry_origin_code(origin))?;
        write_segment_stage_attempt(output, attempt)?;
        output.push_str(",\"unavailable_reason\":null}");
    } else {
        write!(
            output,
            "{{\"origin\":\"unavailable\",\"stage_attempt\":null,\"unavailable_reason\":{}}}",
            json_string(result.entry().unavailable_reason().ok_or(fmt::Error)?),
        )?;
    }

    output.push_str(",\"completed\":");
    if let Some(completed) = result.completed().completed() {
        output.push_str("{\"availability\":\"available\",\"attempts\":[");
        for (index, completion) in completed.iter().enumerate() {
            comma(output, index);
            output.push_str("{\"stage_attempt\":");
            write_segment_stage_attempt(output, completion.attempt())?;
            output.push_str(",\"accepted_judgment_reference\":");
            write_evidence_reference(output, completion.accepted_judgment())?;
            output.push('}');
        }
        output.push_str("],\"unavailable_reason\":null}");
    } else {
        write!(
            output,
            "{{\"availability\":\"unavailable\",\"attempts\":[],\"unavailable_reason\":{}}}",
            json_string(result.completed().unavailable_reason().ok_or(fmt::Error)?),
        )?;
    }

    output.push_str(",\"boundary\":");
    if let (Some(kind), Some(attempt), Some(reason), Some(reference)) = (
        result.boundary().kind(),
        result.boundary().attempt(),
        result.boundary().reason(),
        result.boundary().source_reference(),
    ) {
        write!(output, "{{\"kind\":\"{}\",\"stage_attempt\":", boundary_kind_code(kind))?;
        write_segment_stage_attempt(output, attempt)?;
        write!(output, ",\"reason\":{},\"source_reference\":", json_string(reason))?;
        write_evidence_reference(output, reference)?;
        output.push_str(",\"unavailable_reason\":null}");
    } else {
        write!(
            output,
            "{{\"kind\":\"unavailable\",\"stage_attempt\":null,\"reason\":null,\"source_reference\":null,\"unavailable_reason\":{}}}",
            json_string(result.boundary().unavailable_reason().ok_or(fmt::Error)?),
        )?;
    }

    output.push_str(",\"successor\":");
    if let (Some(kind), Some(segment_id), Some(attempt)) = (
        result.successor().kind(),
        result.successor().segment_id(),
        result.successor().attempt(),
    ) {
        write!(
            output,
            "{{\"kind\":\"{}\",\"segment_id\":{},\"stage_attempt\":",
            successor_kind_code(kind),
            json_string(segment_id),
        )?;
        write_segment_stage_attempt(output, attempt)?;
        output.push_str(",\"unavailable_reason\":null}");
    } else {
        write!(
            output,
            "{{\"kind\":\"unavailable\",\"segment_id\":null,\"stage_attempt\":null,\"unavailable_reason\":{}}}",
            json_string(result.successor().unavailable_reason().ok_or(fmt::Error)?),
        )?;
    }
    output.push('}');
    Ok(())
}

fn write_segment_stage_attempt(
    output: &mut String,
    attempt: &SegmentStageAttemptV1,
) -> fmt::Result {
    write!(
        output,
        "{{\"stage\":{},\"attempt_sequence\":{}}}",
        attempt.stage().number(),
        attempt.attempt_sequence(),
    )
}

const fn entry_origin_code(origin: SegmentEntryOriginV1) -> &'static str {
    match origin {
        SegmentEntryOriginV1::NormalAdvance => "normal-advance",
        SegmentEntryOriginV1::FreshStart => "fresh-start",
        SegmentEntryOriginV1::Restarted => "restarted",
        SegmentEntryOriginV1::Correction => "correction",
        SegmentEntryOriginV1::ResumedWait => "resumed-wait",
    }
}

const fn boundary_kind_code(kind: SegmentBoundaryKindV1) -> &'static str {
    match kind {
        SegmentBoundaryKindV1::InProgress => "in-progress",
        SegmentBoundaryKindV1::Waiting => "waiting",
        SegmentBoundaryKindV1::Interrupted => "interrupted",
        SegmentBoundaryKindV1::Failed => "failed",
        SegmentBoundaryKindV1::Blocked => "blocked",
        SegmentBoundaryKindV1::Stage8Succeeded => "stage8-succeeded",
    }
}

const fn successor_kind_code(kind: SegmentSuccessorKindV1) -> &'static str {
    match kind {
        SegmentSuccessorKindV1::SameStageRestart => "same-stage-restart",
        SegmentSuccessorKindV1::NextStage => "next-stage",
        SegmentSuccessorKindV1::CorrectionRoute => "correction-route",
        SegmentSuccessorKindV1::SameAttemptContinuation => "same-attempt-continuation",
    }
}

fn write_stage(output: &mut String, stage: &StageTimelineV2) -> fmt::Result {
    write!(output, "{{\"stage\":{},\"attempts\":[", stage.stage().code())?;
    for (index, attempt) in stage.attempts().iter().enumerate() {
        comma(output, index);
        write_attempt(output, attempt)?;
    }
    output.push_str("]}");
    Ok(())
}

fn write_attempt(output: &mut String, attempt: &AttemptTimeline) -> fmt::Result {
    write!(output, "{{\"sequence\":{},\"attempt_fragment_role\":", attempt.sequence())?;
    match attempt.fragment_role() {
        Some(role) => write_attempt_fragment_role(output, role)?,
        None => output.push_str("null"),
    }
    output.push_str(",\"orchestra_decision\":");
    match attempt.orchestra_decision() {
        Some(decision) => write_orchestra_decision(output, decision)?,
        None => output.push_str("null"),
    }
    output.push_str(",\"orchestra_decisions\":[");
    for (index, decision) in attempt.orchestra_decisions().iter().enumerate() {
        comma(output, index);
        write_orchestra_decision(output, decision)?;
    }
    output.push(']');
    output.push_str(",\"delegated_instruction\":");
    match attempt.delegated_instruction() {
        Some(instruction) => write_delegated_instruction(output, instruction)?,
        None => output.push_str("null"),
    }
    output.push_str(",\"code_changes\":");
    match attempt.code_change_set() {
        Some(changes) => write_code_changes(output, changes)?,
        None => output.push_str("null"),
    }
    output.push_str(",\"review_findings\":");
    match attempt.review_finding_set() {
        Some(findings) => write_review_findings(output, findings)?,
        None => output.push_str("null"),
    }
    output.push_str(",\"raw_evidence\":[");
    for (index, evidence) in attempt.evidence().iter().enumerate() {
        comma(output, index);
        write_evidence(output, evidence)?;
    }
    output.push_str("],\"orchestration_exchange\":");
    match attempt.exchange() {
        Some(exchange) => write_exchange(output, exchange, attempt)?,
        None => output.push_str("null"),
    }
    output.push_str(",\"stage8_check_matrix\":");
    match attempt.stage8_check_matrix() {
        Some(matrix) => write_stage8_matrix(output, matrix)?,
        None => output.push_str("null"),
    }
    output.push_str(",\"disclosures\":[");
    write_disclosures(output, attempt.disclosures())?;
    output.push_str("],\"derived_developer_presentation\":");
    match attempt.developer_presentation() {
        Some(presentation) => write_developer_presentation(output, presentation)?,
        None => output.push_str("null"),
    }
    output.push('}');
    Ok(())
}

fn write_exchange(
    output: &mut String,
    exchange: &OrchestrationExchange,
    attempt: &AttemptTimeline,
) -> fmt::Result {
    output.push('{');
    for (index, (name, evidence)) in [
        ("injection", exchange.injection()),
        ("pre_hook", exchange.pre_hook()),
        ("post_hook", exchange.post_hook()),
        ("logical_task", exchange.logical_task()),
        ("runtime_identity", exchange.runtime_identity()),
    ]
    .into_iter()
    .enumerate()
    {
        comma(output, index);
        write!(output, "\"{name}\":")?;
        write_evidence(output, evidence)?;
    }
    output.push_str(",\"agent_return\":");
    write_bounded_agent_return(output, exchange.agent_return(), attempt)?;
    for (name, evidence) in [
        ("judgment", exchange.judgment()),
        ("rationale", exchange.rationale()),
        ("next_decision", exchange.next_decision()),
    ] {
        write!(output, ",\"{name}\":")?;
        write_evidence(output, evidence)?;
    }
    output.push('}');
    Ok(())
}

fn write_bounded_agent_return(
    output: &mut String,
    evidence: &ReportEvidence,
    attempt: &AttemptTimeline,
) -> fmt::Result {
    let bounded_detail = attempt
        .code_change_set()
        .filter(|changes| evidence.reference() == Some(changes.source_reference()))
        .map(|_| "정형 코드 변경 반환은 code_changes에 한 번 표시됩니다")
        .or_else(|| {
            attempt
                .review_finding_set()
                .filter(|findings| evidence.reference() == Some(findings.source_reference()))
                .map(|_| "정형 검토 반환은 review_findings에 한 번 표시됩니다")
        });
    let Some(detail) = bounded_detail else {
        return write_evidence(output, evidence);
    };
    write!(
        output,
        "{{\"availability\":\"{}\",\"detail\":{},\"reference\":",
        availability_code(evidence.availability()),
        json_string(detail),
    )?;
    match evidence.reference() {
        Some(reference) => write_evidence_reference(output, reference)?,
        None => output.push_str("null"),
    }
    output.push('}');
    Ok(())
}

fn write_attempt_fragment_role(
    output: &mut String,
    role: &AttemptFragmentRoleV1,
) -> fmt::Result {
    if let Some(authority) = role.authority() {
        write!(
            output,
            "{{\"kind\":\"authority\",\"owner\":{{\"logical_cycle_id\":{},\"stage\":{},\"attempt_sequence\":{},\"owner_report_input_key\":{},\"lineage_report_input_keys\":[",
            json_string(authority.logical_cycle_id()),
            authority.stage().code(),
            authority.attempt_sequence(),
            json_string(authority.owner_report_input_key()),
        )?;
        for (index, key) in authority.lineage_report_input_keys().iter().enumerate() {
            comma(output, index);
            output.push_str(&json_string(key));
        }
        output.push_str("],\"authority_record\":");
        write_evidence_reference(output, authority.authority_record())?;
        output.push('}');
    } else {
        write!(
            output,
            "{{\"kind\":\"covered-by\",\"owner_report_input_key\":{},\"authority_record\":",
            json_string(role.owner_report_input_key()),
        )?;
        write_evidence_reference(output, role.authority_record())?;
    }
    output.push('}');
    Ok(())
}

fn write_orchestra_decision(
    output: &mut String,
    decision: &OrchestraDecisionV1,
) -> fmt::Result {
    write!(
        output,
        "{{\"kind\":\"{}\",\"rationale\":{},\"next\":",
        judgment_kind_code(decision.kind())?,
        json_string(decision.rationale()),
    )?;
    write_next_decision(output, decision.next())?;
    output.push_str(",\"source_reference\":");
    write_evidence_reference(output, decision.source_reference())?;
    output.push('}');
    Ok(())
}

fn write_delegated_instruction(
    output: &mut String,
    availability: &DelegatedInstructionAvailabilityV1,
) -> fmt::Result {
    if let Some(instruction) = availability.instruction() {
        output.push_str("{\"availability\":\"available\",\"instruction\":");
        write_available_instruction(output, instruction)?;
        output.push_str(",\"unavailable_origin\":null,\"unavailable_reason\":null}");
    } else if let Some(origin) = availability.unavailable_origin() {
        write!(
            output,
            "{{\"availability\":\"unavailable\",\"instruction\":null,\"unavailable_origin\":\"{}\",\"unavailable_reason\":{}}}",
            unavailable_origin_code(origin),
            json_string(availability.unavailable_reason().ok_or(fmt::Error)?),
        )?;
    } else {
        output.push_str(
            "{\"availability\":\"not-applicable\",\"instruction\":null,\"unavailable_origin\":null,\"unavailable_reason\":null}",
        );
    }
    Ok(())
}

fn write_available_instruction(
    output: &mut String,
    instruction: &DelegatedInstructionV1,
) -> fmt::Result {
    write!(
        output,
        "{{\"target_role\":\"{}\",\"purpose\":{},\"stage_work_information\":{},\"approved_scope\":{},\"success_criteria\":{},\"stop_criteria\":{},\"source_reference\":",
        canonical_role_code(instruction.target_role()),
        json_string(instruction.purpose()),
        json_string(instruction.stage_work_information()),
        json_string(instruction.approved_scope()),
        json_string(instruction.success_criteria()),
        json_string(instruction.stop_criteria()),
    )?;
    write_evidence_reference(output, instruction.source_reference())?;
    output.push('}');
    Ok(())
}

fn write_code_changes(output: &mut String, changes: &StageCodeChangeSetV1) -> fmt::Result {
    write!(
        output,
        "{{\"format\":{},\"outcome\":\"{}\",\"unavailable_reason\":",
        json_string(changes.format_identifier()),
        changes.outcome().as_wire_value(),
    )?;
    match changes.unavailable_reason() {
        Some(reason) => write!(
            output,
            "{{\"code\":\"{}\",\"detail\":{}}}",
            reason.code().as_wire_value(),
            json_string(reason.detail()),
        )?,
        None => output.push_str("null"),
    }
    output.push_str(",\"correction_bases\":[");
    for (index, basis) in changes.correction_bases().iter().enumerate() {
        comma(output, index);
        write_code_correction_basis(output, basis)?;
    }
    output.push_str("],\"files\":[");
    for (file_index, file) in changes.files().iter().enumerate() {
        comma(output, file_index);
        write!(
            output,
            "{{\"path\":{},\"change_kind\":\"{}\",\"language\":{},\"reason\":{},\"before_sha256\":",
            json_string(file.path().as_str()),
            file.change_kind().as_wire_value(),
            json_string(file.language()),
            json_string(file.reason()),
        )?;
        match file.before_sha256() {
            Some(hash) => output.push_str(&json_string(hash.as_str())),
            None => output.push_str("null"),
        }
        output.push_str(",\"after_sha256\":");
        match file.after_sha256() {
            Some(hash) => output.push_str(&json_string(hash.as_str())),
            None => output.push_str("null"),
        }
        if changes.version() == ody_domain::project_report::StageCodeChangeVersion::V2 {
            output.push_str(",\"diff_unavailable_reason\":");
            match file.diff_unavailable_reason() {
                Some(reason) => write!(output, "{{\"code\":{},\"detail\":{}}}",
                    json_string(reason.code().as_wire_value()), json_string(reason.detail()))?,
                None => output.push_str("null"),
            }
        }
        output.push_str(",\"hunks\":[");
        for (hunk_index, hunk) in file.hunks().iter().enumerate() {
            comma(output, hunk_index);
            write!(
                output,
                "{{\"old_start\":{},\"old_count\":{},\"new_start\":{},\"new_count\":{},\"lines\":[",
                hunk.old_start(),
                hunk.old_count(),
                hunk.new_start(),
                hunk.new_count(),
            )?;
            for (line_index, line) in hunk.lines().iter().enumerate() {
                comma(output, line_index);
                write!(
                    output,
                    "{{\"kind\":\"{}\",\"old_line\":",
                    line.kind().as_wire_value(),
                )?;
                write_optional_nonzero(output, line.old_line());
                output.push_str(",\"new_line\":");
                write_optional_nonzero(output, line.new_line());
                write!(output, ",\"text\":{}}}", json_string(line.text()))?;
            }
            output.push_str("]}");
        }
        output.push_str("]}");
    }
    output.push_str("],\"source_reference\":");
    write_evidence_reference(output, changes.source_reference())?;
    output.push('}');
    Ok(())
}

fn write_code_correction_basis(
    output: &mut String,
    basis: &StageCodeCorrectionBasisV1,
) -> fmt::Result {
    match basis {
        StageCodeCorrectionBasisV1::Stage6Finding {
            review_attempt_sequence,
            review_return_record_id,
            finding_id,
        } => write!(
            output,
            "{{\"kind\":\"stage6-finding\",\"review_attempt_sequence\":{},\"review_return_record_id\":{},\"finding_id\":{}}}",
            review_attempt_sequence,
            json_string(review_return_record_id),
            json_string(finding_id),
        ),
        StageCodeCorrectionBasisV1::Stage6NoFindings {
            review_attempt_sequence,
            review_return_record_id,
        } => write!(
            output,
            "{{\"kind\":\"stage6-no-findings\",\"review_attempt_sequence\":{},\"review_return_record_id\":{}}}",
            review_attempt_sequence,
            json_string(review_return_record_id),
        ),
        StageCodeCorrectionBasisV1::Stage8Verification {
            verification_attempt_sequence,
            verification_return_record_id,
        } => write!(
            output,
            "{{\"kind\":\"stage8-verification\",\"verification_attempt_sequence\":{},\"verification_return_record_id\":{}}}",
            verification_attempt_sequence,
            json_string(verification_return_record_id),
        ),
    }
}

fn write_review_findings(
    output: &mut String,
    findings: &StageReviewFindingSetV1,
) -> fmt::Result {
    write!(
        output,
        "{{\"format\":{},\"outcome\":\"{}\",\"findings\":[",
        json_string(StageReviewFindingSetV1::FORMAT_IDENTIFIER),
        findings.outcome().as_wire_value(),
    )?;
    for (finding_index, finding) in findings.findings().iter().enumerate() {
        comma(output, finding_index);
        write!(
            output,
            "{{\"finding_id\":{},\"severity\":\"{}\",\"locations\":[",
            json_string(finding.finding_id()),
            finding.severity().as_wire_value(),
        )?;
        for (location_index, location) in finding.locations().iter().enumerate() {
            comma(output, location_index);
            write!(output, "{{\"path\":{},\"line_start\":", json_string(location.path().as_str()))?;
            write_optional_nonzero(output, location.line_start());
            output.push_str(",\"line_end\":");
            write_optional_nonzero(output, location.line_end());
            output.push('}');
        }
        write!(
            output,
            "],\"problem\":{},\"impact\":{},\"minimum_fix\":{}}}",
            json_string(finding.problem()),
            json_string(finding.impact()),
            json_string(finding.minimum_fix()),
        )?;
    }
    output.push_str("],\"source_reference\":");
    write_evidence_reference(output, findings.source_reference())?;
    output.push('}');
    Ok(())
}

fn write_optional_nonzero(output: &mut String, value: Option<std::num::NonZeroU64>) {
    match value {
        Some(value) => {
            let _ = write!(output, "{value}");
        }
        None => output.push_str("null"),
    }
}

fn write_evidence(output: &mut String, evidence: &ReportEvidence) -> fmt::Result {
    write!(
        output,
        "{{\"availability\":\"{}\",\"detail\":{},\"reference\":",
        availability_code(evidence.availability()),
        json_string(evidence.detail()),
    )?;
    match evidence.reference() {
        Some(reference) => write_evidence_reference(output, reference)?,
        None => output.push_str("null"),
    }
    output.push('}');
    Ok(())
}

fn write_evidence_reference(
    output: &mut String,
    reference: &ReportEvidenceReference,
) -> fmt::Result {
    write!(
        output,
        "{{\"record_order\":{},\"record_id\":{},\"source_ref\":{},\"payload_sha256\":\"{}\"}}",
        reference.record_order(),
        json_string(reference.record_id()),
        json_string(reference.source_ref()),
        reference.payload_hash(),
    )
}

fn write_disclosures(output: &mut String, disclosures: &[EvidenceDisclosure]) -> fmt::Result {
    for (index, disclosure) in disclosures.iter().enumerate() {
        comma(output, index);
        write!(
            output,
            "{{\"kind\":\"{}\",\"detail\":{},\"references\":[",
            disclosure_kind_code(disclosure.kind()),
            json_string(disclosure.detail()),
        )?;
        for (reference_index, reference) in disclosure.references().iter().enumerate() {
            comma(output, reference_index);
            write_evidence_reference(output, reference)?;
        }
        output.push_str("]}");
    }
    Ok(())
}

fn write_stage8_matrix(output: &mut String, matrix: &Stage8CheckMatrix) -> fmt::Result {
    let detail = std::str::from_utf8(matrix.detailed_raw_evidence()).map_err(|_| fmt::Error)?;
    write!(output, "{{\"outcome\":\"{}\",\"rows\":[", matrix_outcome_code(matrix.outcome()),)?;
    for (index, row) in matrix.rows().iter().enumerate() {
        comma(output, index);
        write!(
            output,
            "{{\"check_id\":{},\"state\":\"{}\"}}",
            json_string(row.check_id()),
            check_state_code(row.state()),
        )?;
    }
    output.push(']');
    write_stage8_execution_summary(output, matrix)?;
    write!(output, ",\"detailed_raw_evidence\":{}}}", json_string(detail))
}

fn write_stage8_execution_summary(output: &mut String, matrix: &Stage8CheckMatrix) -> fmt::Result {
    if let Some(summary) = matrix.execution_summary() {
        write!(output, ",\"execution_summary\":{{\"executed\":{},\"adopted\":{},\"unrun\":{}}}",
            summary.executed, summary.adopted, summary.unrun)?;
    }
    Ok(())
}

fn write_developer_presentation(
    output: &mut String,
    presentation: &DeveloperPresentationV1,
) -> fmt::Result {
    write!(
        output,
        "{{\"format\":{},\"locale\":{},\"transformation_status\":\"{}\",\"raw_source_evidence\":[",
        json_string(presentation.format_identifier()),
        json_string(presentation.locale()),
        presentation_status_code(presentation.transformation_status()),
    )?;
    for (index, evidence) in presentation.source_evidence().iter().enumerate() {
        comma(output, index);
        write_evidence(output, evidence)?;
    }
    output.push_str("],\"derived\":");
    match presentation.transformation_status() {
        DeveloperPresentationTransformationStatus::Available => write!(
            output,
            "{{\"one_line_summary_ko\":{},\"work_performed_ko\":{},\"rationale_ko\":{},\"result_and_impact_ko\":{},\"verification_ko\":{},\"remaining_and_next_ko\":{}}},\"unavailable_reason\":null}}",
            json_string(presentation.one_line_summary_ko().ok_or(fmt::Error)?),
            json_string(presentation.work_performed_ko().ok_or(fmt::Error)?),
            json_string(presentation.rationale_ko().ok_or(fmt::Error)?),
            json_string(presentation.result_and_impact_ko().ok_or(fmt::Error)?),
            json_string(presentation.verification_ko().ok_or(fmt::Error)?),
            json_string(presentation.remaining_and_next_ko().ok_or(fmt::Error)?),
        ),
        DeveloperPresentationTransformationStatus::Unavailable => write!(
            output,
            "null,\"unavailable_reason\":{}}}",
            json_string(presentation.unavailable_reason().ok_or(fmt::Error)?),
        ),
    }
}

fn judgment_kind_code(kind: JudgmentKind) -> Result<&'static str, fmt::Error> {
    match kind {
        JudgmentKind::RequestAccepted => Ok("request-accepted"),
        JudgmentKind::ClarificationRequired => Ok("clarification-required"),
        JudgmentKind::InterruptReceived => Ok("interrupt-received"),
        JudgmentKind::PlanReadyForApproval => Ok("plan-ready-for-approval"),
        JudgmentKind::PlanRevisionRequired => Ok("plan-revision-required"),
        JudgmentKind::Approved => Ok("approved"),
        JudgmentKind::CorrectionRequiresStage2 => Ok("correction-requires-stage2"),
        JudgmentKind::AcceptedForCodegen => Ok("accepted-for-codegen"),
        JudgmentKind::RetryPlanning => Ok("retry-planning"),
        JudgmentKind::AcceptedForReview => Ok("accepted-for-review"),
        JudgmentKind::RetryCodegen => Ok("retry-codegen"),
        JudgmentKind::AcceptedFixList => Ok("accepted-fix-list"),
        JudgmentKind::RetryReview => Ok("retry-review"),
        JudgmentKind::AcceptedForTest => Ok("accepted-for-test"),
        JudgmentKind::RetryCorrection => Ok("retry-correction"),
        JudgmentKind::AcceptedForReport => Ok("accepted-for-report"),
        JudgmentKind::RetryTest => Ok("retry-test"),
        JudgmentKind::AcceptedForCloseOperations => Ok("accepted-for-close-operations"),
        JudgmentKind::RetryReport => Ok("retry-report"),
        JudgmentKind::Rejected => Ok("rejected"),
        JudgmentKind::Stage9Complete => Ok("stage9-complete"),
        JudgmentKind::Stage9Incomplete => Ok("stage9-incomplete"),
        JudgmentKind::Blocked => Ok("blocked"),
        JudgmentKind::Failed => Ok("failed"),
        JudgmentKind::Incomplete => Ok("incomplete"),
        JudgmentKind::InterruptedHandoffReady => Ok("interrupted-handoff-ready"),
        JudgmentKind::FinalCloseReady => Ok("final-close-ready"),
        JudgmentKind::UserTerminated => Ok("user-terminated"),
        JudgmentKind::FailureTerminated => Ok("failure-terminated"),
        JudgmentKind::VerificationCorrectionRequired => {
            Ok("verification-correction-required")
        }
        JudgmentKind::VerificationPlanRevisionRequired => {
            Ok("verification-plan-revision-required")
        }
        _ => Err(fmt::Error),
    }
}

fn write_next_decision(output: &mut String, next: NextDecision) -> fmt::Result {
    match next {
        NextDecision::Enter(stage) => {
            write!(output, "{{\"kind\":\"enter\",\"stage\":{}}}", stage.number())
        }
        NextDecision::RetryCurrent => output.write_str("{\"kind\":\"retry-current\"}"),
        NextDecision::ContinueReportClose => {
            output.write_str("{\"kind\":\"continue-report-close\"}")
        }
        NextDecision::Wait { reason, resume_at } => write!(
            output,
            "{{\"kind\":\"wait\",\"reason\":\"{}\",\"resume_at_stage\":{}}}",
            wait_reason_code(reason)?,
            resume_at.number(),
        ),
        NextDecision::RemainBlocked => output.write_str("{\"kind\":\"remain-blocked\"}"),
        NextDecision::BeginInterruptedHandoff => {
            output.write_str("{\"kind\":\"begin-interrupted-handoff\"}")
        }
        NextDecision::InterruptedHandoffComplete => {
            output.write_str("{\"kind\":\"interrupted-handoff-complete\"}")
        }
        NextDecision::FinalClose => output.write_str("{\"kind\":\"final-close\"}"),
        _ => Err(fmt::Error),
    }
}

fn wait_reason_code(reason: WaitReason) -> Result<&'static str, fmt::Error> {
    match reason {
        WaitReason::UserClarification => Ok("user-clarification"),
        WaitReason::UserApproval => Ok("user-approval"),
        _ => Err(fmt::Error),
    }
}

const fn canonical_role_code(role: CanonicalRole) -> &'static str {
    match role {
        CanonicalRole::User => "user",
        CanonicalRole::Orchestra => "orchestra",
        CanonicalRole::Planning => "planning",
        CanonicalRole::Codegen => "codegen",
        CanonicalRole::Review => "review",
        CanonicalRole::Test => "test",
        CanonicalRole::CycleReport => "cycle-report",
    }
}

const fn unavailable_origin_code(origin: DevelopmentEvidenceUnavailableOriginV1) -> &'static str {
    match origin {
        DevelopmentEvidenceUnavailableOriginV1::ProducerDeclared => "producer-declared",
        DevelopmentEvidenceUnavailableOriginV1::LegacyAbsent => "legacy-absent",
        DevelopmentEvidenceUnavailableOriginV1::Missing => "missing",
        DevelopmentEvidenceUnavailableOriginV1::Malformed => "malformed",
        DevelopmentEvidenceUnavailableOriginV1::Oversized => "oversized",
        DevelopmentEvidenceUnavailableOriginV1::AggregateExcluded => "aggregate-excluded",
    }
}

const fn overview_cycle_status(status: ProjectOverviewCycleStatus) -> &'static str {
    match status {
        ProjectOverviewCycleStatus::Active => "active",
        ProjectOverviewCycleStatus::Paused => "paused",
        ProjectOverviewCycleStatus::Published => "published",
        ProjectOverviewCycleStatus::TerminalPrepared => "terminal-prepared",
        ProjectOverviewCycleStatus::TerminalBound => "terminal-bound",
    }
}

const fn cycle_report_status(status: CycleReportStatus) -> &'static str {
    match status {
        CycleReportStatus::Complete => "complete",
        CycleReportStatus::CompleteWithDisclosures => "complete-with-disclosures",
        CycleReportStatus::Failed => "failed",
        CycleReportStatus::Interrupted => "interrupted",
        CycleReportStatus::Blocked => "blocked",
        CycleReportStatus::Incomplete => "incomplete",
    }
}

const fn stage1_through_stage8_status_code(
    status: Stage1ThroughStage8StatusV1,
) -> &'static str {
    match status {
        Stage1ThroughStage8StatusV1::Complete => "complete",
        Stage1ThroughStage8StatusV1::Failed => "failed",
        Stage1ThroughStage8StatusV1::Interrupted => "interrupted",
        Stage1ThroughStage8StatusV1::Blocked => "blocked",
        Stage1ThroughStage8StatusV1::Incomplete => "incomplete",
        Stage1ThroughStage8StatusV1::Unavailable => "unavailable",
    }
}

const fn availability_code(availability: EvidenceAvailability) -> &'static str {
    match availability {
        EvidenceAvailability::Observed => "observed",
        EvidenceAvailability::Missing => "missing",
        EvidenceAvailability::NotObserved => "not-observed",
        EvidenceAvailability::NotProviderAttested => "not-provider-attested",
        EvidenceAvailability::NotApplicable => "not-applicable",
    }
}

const fn disclosure_kind_code(kind: EvidenceDisclosureKind) -> &'static str {
    match kind {
        EvidenceDisclosureKind::MissingEvidence => "missing-evidence",
        EvidenceDisclosureKind::TraceGap => "trace-gap",
        EvidenceDisclosureKind::OperationalRecovery => "operational-recovery",
        EvidenceDisclosureKind::NotProviderAttested => "not-provider-attested",
        EvidenceDisclosureKind::Other => "other",
    }
}

const fn presentation_status_code(
    status: DeveloperPresentationTransformationStatus,
) -> &'static str {
    match status {
        DeveloperPresentationTransformationStatus::Available => "available",
        DeveloperPresentationTransformationStatus::Unavailable => "unavailable",
    }
}

const fn matrix_outcome_code(outcome: Stage8CheckMatrixOutcome) -> &'static str {
    match outcome {
        Stage8CheckMatrixOutcome::Pass => "pass",
        Stage8CheckMatrixOutcome::Fail => "fail",
        Stage8CheckMatrixOutcome::Unrun => "unrun",
    }
}

const fn check_state_code(state: Stage8CheckState) -> &'static str {
    match state {
        Stage8CheckState::Pass => "pass",
        Stage8CheckState::Fail => "fail",
        Stage8CheckState::Unrun => "unrun",
    }
}

fn comma(output: &mut String, index: usize) {
    if index != 0 {
        output.push(',');
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use super::*;

    #[test]
    fn binary_file_metadata_survives_manifest_without_changing_legacy_shape() {
        use ody_domain::project_report::*;
        let reference = ReportEvidenceReference::new(NonZeroU64::MIN, "return", "canonical:return",
            Sha256Digest::of_payload(b"return")).unwrap();
        let file = StageCodeChangeFileV1::with_diff_availability(
            DevelopmentEvidencePathV1::new("assets/logo.png").unwrap(), StageCodeFileChangeKindV1::Added,
            "binary", "provided brand", None, Some(StageCodeChangeHashV1::new("a".repeat(64)).unwrap()),
            Vec::new(), Some(StageCodeChangeUnavailableReasonV1::new(
                StageCodeChangeUnavailableReasonCodeV1::BinaryChange, "PNG image").unwrap())).unwrap();
        let changes = StageCodeChangeSetV1::for_version(StageCodeChangeVersion::V2,
            StageCodeChangeOutcomeV1::Changed, None, Vec::new(), vec![file], reference.clone()).unwrap();
        let mut output = String::new();
        write_code_changes(&mut output, &changes).unwrap();
        let expected = format!("{{\"format\":\"xavi.stage-code-change-set.v2\",\"outcome\":\"changed\",\"unavailable_reason\":null,\"correction_bases\":[],\"files\":[{{\"path\":\"assets/logo.png\",\"change_kind\":\"added\",\"language\":\"binary\",\"reason\":\"provided brand\",\"before_sha256\":null,\"after_sha256\":\"{}\",\"diff_unavailable_reason\":{{\"code\":\"binary-change\",\"detail\":\"PNG image\"}},\"hunks\":[]}}],\"source_reference\":", "a".repeat(64));
        assert!(output.starts_with(&expected), "{output}");
        let legacy = StageCodeChangeSetV1::new(StageCodeChangeOutcomeV1::NoChange, None,
            Vec::new(), Vec::new(), reference).unwrap();
        output.clear();
        write_code_changes(&mut output, &legacy).unwrap();
        assert!(output.starts_with("{\"format\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"no-change\",\"unavailable_reason\":null,\"correction_bases\":[],\"files\":[],\"source_reference\":"));
        assert!(!output.contains("diff_unavailable_reason"));
    }
    use ody_domain::canonical_cycle::CycleState;
    use ody_domain::canonical_delegation::{
        CompleteDelegatedInjection, CompleteDelegatedInjectionInput, ReportInjectionContract,
        STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT,
    };
    use ody_domain::operational_token_usage::{
        OperationalTokenCheckpointBoundary, OperationalTokenCheckpointDelta,
        OperationalTokenExecutionInterval, OperationalTokenUsageUnavailableReason,
    };
    use ody_domain::project_report::{
        CompletedStageAttemptV1, CycleReportHead, CycleReportSummaryInput, DeveloperOverview,
        FormalSessionReport, ProjectHistoryReportCutoff, ReportInputIdentity,
        SegmentBoundaryResultV1, SegmentCompletedResultV1, SegmentEntryResultV1, SegmentEntrance,
        SegmentExit, SegmentSuccessorResultV1, SequenceEvidence, Stage9ReportBoundary,
    };

    #[test]
    fn writes_ordered_exact_and_unavailable_intervals_without_global_token_sum() {
        let anchor = |cycle_order: u64| {
            CanonicalAnchorV1::new(
                format!("record-{cycle_order}"),
                cycle_order,
                Sha256Digest::of_payload(format!("envelope-{cycle_order}").as_bytes()),
                Sha256Digest::of_payload(format!("state-{cycle_order}").as_bytes()),
                1,
                Sha256Digest::of_payload(format!("prefix-{cycle_order}").as_bytes()),
            )
            .expect("시험 자료의 기준점이 유효해야 합니다")
        };
        let usage = OperationalTokenUsage::new(3, 1, 0, 2, 1, 5)
            .expect("fixture usage must validate");
        let checkpoint = OperationalTokenCheckpoint::new(
            OperationalTokenCheckpointBoundary::new(
                "root-session",
                None,
                "root-turn",
                2,
            )
            .expect("fixture checkpoint boundary must validate"),
            17,
            Sha256Digest::of_payload(b"checkpoint-prefix"),
            usage,
        )
        .expect("fixture checkpoint must validate");
        let attribution = OperationalTokenUsageAttribution::new(
            OperationalTokenUsageTarget::root("root-session", "root-turn")
                .expect("fixture target must validate"),
            OperationalTokenCheckpointDelta::new(None, checkpoint)
                .expect("fixture checkpoint delta must validate"),
        )
        .expect("fixture attribution must validate");
        let exact = OperationalTokenExecutionInterval::exact(
            1,
            CanonicalStage::UserRequest,
            anchor(1),
            JudgmentKind::AcceptedForReport,
            anchor(2),
            usage,
            vec![attribution],
            true,
        )
        .expect("fixture exact interval must validate");
        let unavailable = OperationalTokenExecutionInterval::unavailable(
            2,
            CanonicalStage::Verification,
            anchor(3),
            JudgmentKind::AcceptedForReport,
            anchor(4),
            OperationalTokenUsageUnavailableReason::SourceUnavailable,
        )
        .expect("fixture unavailable interval must validate");
        let intervals =
            OperationalTokenExecutionIntervals::new("cycle-17", vec![exact, unavailable])
                .expect("ordered intervals must validate");

        let mut output = String::new();
        write_token_execution_intervals(&mut output, &intervals)
            .expect("ordered intervals must render");

        assert!(output.starts_with(concat!(
            "{\"format_identifier\":\"xavi.operational-token-execution-intervals.v1\",",
            "\"logical_cycle_id\":\"cycle-17\",\"clean_final\":false,\"intervals\":[",
        )));
        let exact_position = output.find("\"status\":\"exact\"").expect("exact shape must exist");
        let unavailable_position = output
            .find("\"status\":\"unavailable\"")
            .expect("unavailable shape must exist");
        assert!(exact_position < unavailable_position);
        assert!(output.contains("\"sequence\":1"));
        assert!(output.contains("\"sequence\":2"));
        assert!(output.contains("\"reason\":\"source-unavailable\""));
        assert_eq!(output.matches("\"aggregate\":").count(), 1);
        assert!(!output.contains("\"global_aggregate\""));
        assert!(!output.contains("\"sum\""));
    }

    const CYCLE_ID: &str = "cycle-c18-2";

    fn nz(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).expect("fixture value must be positive")
    }

    fn reference(order: u64, record_id: &str) -> ReportEvidenceReference {
        ReportEvidenceReference::new(
            nz(order), record_id, format!("canonical://{record_id}"),
            Sha256Digest::of_payload(record_id.as_bytes()),
        ).expect("fixture reference must validate")
    }

    fn anchor(cycle_id: &str, order: u64, record_id: &str) -> CanonicalAnchorV1 {
        CanonicalAnchorV1::new(
            record_id, order,
            Sha256Digest::of_payload(format!("{record_id}-envelope").as_bytes()),
            Sha256Digest::of_payload(format!("{record_id}-state").as_bytes()), 1,
            Sha256Digest::of_payload(format!("{cycle_id}-prefix-{order}").as_bytes()),
        ).expect("시험 자료의 기준점이 유효해야 합니다")
    }

    fn overview() -> DeveloperOverview {
        let missing = || ReportEvidence::not_observed("fixture evidence unavailable").unwrap();
        DeveloperOverview::new(
            missing(), missing(), missing(), missing(), missing(), missing(),
        )
    }

    fn result_attempt(stage: u8, order: u64, detail: Option<&str>) -> AttemptTimeline {
        let evidence = ReportEvidence::observed("internal projection notice", reference(order, &format!("result-{order}"))).unwrap();
        let presentation = detail.map(|detail| DeveloperPresentationV1::available(
            vec![evidence.clone()], "요약", "작업", "근거", detail, "검사", "다음",
        ).unwrap());
        let decision = OrchestraDecisionV1::new(
            if stage == 5 { JudgmentKind::AcceptedForReview } else { JudgmentKind::AcceptedForTest },
            "채택", NextDecision::Enter(if stage == 5 { CanonicalStage::Review } else { CanonicalStage::Verification }),
            evidence.reference().unwrap().clone(),
        ).unwrap();
        let exchange = OrchestrationExchange::new(evidence.clone(), evidence.clone(), evidence.clone(),
            evidence.clone(), evidence.clone(), evidence.clone(), evidence.clone(), evidence.clone(), evidence.clone());
        AttemptTimeline::new(nz(order), vec![evidence], Some(exchange), presentation, Vec::new())
            .unwrap().with_orchestra_decision(decision)
    }

    fn result_summary(implementation: Vec<AttemptTimeline>, corrections: Vec<AttemptTimeline>) -> CycleReportSummary {
        let stages = [(CanonicalStage::Implementation, implementation), (CanonicalStage::Correction, corrections)]
            .into_iter().filter(|(_, attempts)| !attempts.is_empty())
            .map(|(stage, attempts)| StageTimeline::new(stage, attempts).unwrap()).collect();
        CycleReportSummary::new(CycleReportSummaryInput {
            sequence: nz(1), cycle_id: CYCLE_ID.into(), presentation_label: None,
            status: CycleReportStatus::Incomplete, head: CycleReportHead::new(nz(20), Sha256Digest::of_payload(b"head")),
            stage9_artifact_manifest_hash: None, user_request: ReportEvidence::not_observed("request").unwrap(),
            final_close: ReportEvidence::not_observed("not closed").unwrap(), stages, disclosures: Vec::new(),
        }).unwrap()
    }

    #[test]
    fn cycle_result_keeps_implementation_and_all_later_corrections() {
        for middle in [None, Some("오류 처리 보완")] {
            let mut corrections = vec![result_attempt(7, 2, Some("이전 구현의 보완"))];
            if let Some(detail) = middle { corrections.push(result_attempt(7, 8, Some(detail))); }
            corrections.push(result_attempt(7, 10, Some("추가 변경 없음")));
            let summary = result_summary(vec![result_attempt(5, 1, Some("이전 구현")), result_attempt(5, 5, Some("기능 구현"))], corrections);
            let mut output = String::new();
            write_cycle_human_summary(&mut output, None, &summary).unwrap();
            let expected = if middle.is_some() { "[구현] 기능 구현\n[후속 수정] 오류 처리 보완\n[후속 수정] 추가 변경 없음" }
                else { "[구현] 기능 구현\n[후속 수정] 추가 변경 없음" };
            assert!(output.contains(&format!("\"detail\":{}", json_string(expected))));
            assert!(output.contains("\"source\":\"accepted-stage-results\""));
            let mut result = String::new();
            write_accepted_stage_results(&mut result, None, &summary).unwrap();
            assert!(!result.contains("이전 구현의 보완"));
            assert!(!result.contains("이전 구현"));
            assert_eq!(result.matches("\"source_reference\":").count(), if middle.is_some() { 3 } else { 2 });
            assert!(result.contains("\"record_id\":\"result-5\""));
            assert!(result.contains("\"record_id\":\"result-10\""));
        }
        for (implementation, correction, availability) in [
            (None, None, "unavailable"), (Some("구현"), None, "partial"), (None, Some("보완"), "partial"),
        ] {
            let summary = result_summary(vec![result_attempt(5, 5, implementation)], vec![result_attempt(7, 7, correction)]);
            let mut output = String::new();
            write_accepted_stage_results(&mut output, None, &summary).unwrap();
            assert!(output.contains(&format!("\"availability\":\"{availability}\"")));
            assert!(!output.contains("internal projection notice"));
        }
    }

    #[test]
    fn result_owner_requires_exact_identity_and_latest_decision() {
        use ody_domain::project_report::AttemptAuthorityV1;
        use ody_domain::project_history::ReportableStageV1;
        let catalog = result_attempt(5, 5, None);
        let decision = latest_attempt_judgment(&catalog).unwrap();
        let owner = result_attempt(5, 5, Some("구현")).with_fragment_role(AttemptFragmentRoleV1::Authority(
            AttemptAuthorityV1::new(CYCLE_ID, ReportableStageV1::Stage5, nz(5), "owner",
                vec!["owner".into()], decision.source_reference().clone()).unwrap(),
        ));
        assert!(exact_authority_matches(&owner, "owner", CYCLE_ID, 5, 5, decision));
        for (input, cycle, stage, sequence) in [("other", CYCLE_ID, 5, 5), ("owner", "other-cycle", 5, 5),
            ("owner", CYCLE_ID, 7, 5), ("owner", CYCLE_ID, 5, 6)] {
            assert!(!exact_authority_matches(&owner, input, cycle, stage, sequence, decision));
        }
        let different = OrchestraDecisionV1::new(decision.kind(), decision.rationale(), decision.next(), reference(5, "other-source")).unwrap();
        assert!(!exact_authority_matches(&owner, "owner", CYCLE_ID, 5, 5, &different));

        let identity = ReportInputIdentity::first_class("result-owner").unwrap();
        let key = identity.key();
        let owner = owner.with_fragment_role(AttemptFragmentRoleV1::Authority(
            AttemptAuthorityV1::new(CYCLE_ID, ReportableStageV1::Stage5, nz(5), key.clone(),
                vec![key], decision.source_reference().clone()).unwrap(),
        ));
        let cutoff = anchor(CYCLE_ID, 20, "report-cutoff");
        let segment = CycleSegmentReport::new(CYCLE_ID, SequenceEvidence::Observed(nz(1)), identity,
            SequenceEvidence::Observed(nz(1)), SequenceEvidence::Observed(nz(1)), SegmentEntrance::Origin,
            SegmentExit::Stage9SnapshotCutoff, anchor(CYCLE_ID, 1, "entry"), cutoff.clone(), overview(),
            vec![StageTimelineV2::new(ReportableStageV1::Stage5, vec![owner]).unwrap()], Vec::new()).unwrap();
        let history = ProjectHistoryReportCutoff::new(nz(1), Sha256Digest::of_payload(b"event"), Sha256Digest::of_payload(b"state"));
        let report = ProjectDevelopmentReport::new("project-result",
            Stage9ReportBoundary::new(CYCLE_ID, cutoff, history).unwrap(), history,
            vec![FormalSessionReport::new("session-result", SequenceEvidence::Observed(nz(1)), vec![segment]).unwrap()],
            Vec::new()).unwrap();
        for (attempt, expected) in [(catalog.clone(), "observed"), (catalog.clone().with_orchestra_decision(different), "unavailable")] {
            let summary = result_summary(vec![attempt], Vec::new());
            let mut output = String::new();
            write_accepted_stage_results(&mut output, Some(&report), &summary).unwrap();
            assert!(output.contains(&format!("\"availability\":\"{expected}\"")), "{output}");
            if expected == "observed" { assert!(output.contains("[구현] 구현")); }
            else { assert!(output.contains("\"detail\":null")); }
        }
        let only_correction = result_summary(Vec::new(), vec![result_attempt(7, 7, Some("보완"))]);
        let mut output = String::new();
        write_accepted_stage_results(&mut output, Some(&report), &only_correction).unwrap();
        assert!(output.contains("[구현] 채택된 구현 요약 근거가 없습니다."));
        assert!(output.contains("[후속 수정] 보완"));
        assert_eq!(output.matches("\"source_reference\":").count(), 1);
    }

    fn strict_matrix(outcome: &str) -> (Stage8CheckMatrix, SegmentStageAttemptV1, SegmentStageAttemptV1) {
        let advance = |state: CycleState, kind, next| {
            state.apply_judgment(kind, "fixture judgment", next).unwrap().next_state()
        };
        let mut state = advance(
            CycleState::start(), JudgmentKind::RequestAccepted,
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        );
        state = advance(state, JudgmentKind::PlanReadyForApproval, NextDecision::Wait {
            reason: WaitReason::UserApproval, resume_at: CanonicalStage::UserApproval,
        });
        state = state.resume_wait(WaitReason::UserApproval).unwrap();
        for (kind, next) in [
            (JudgmentKind::Approved, NextDecision::Enter(CanonicalStage::ImplementationPlanning)),
            (JudgmentKind::AcceptedForCodegen, NextDecision::Enter(CanonicalStage::Implementation)),
            (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review)),
            (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction)),
            (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification)),
        ] { state = advance(state, kind, next); }
        let predecessor = SegmentStageAttemptV1::new(
            CanonicalStage::Verification, state.attempt().unwrap().sequence(),
        );
        state = advance(state, JudgmentKind::RetryTest, NextDecision::RetryCurrent);
        let successor = SegmentStageAttemptV1::new(
            CanonicalStage::Verification, state.attempt().unwrap().sequence(),
        );
        let injection = CompleteDelegatedInjection::new_with_return_correlation(
            state,
            CompleteDelegatedInjectionInput {
                cycle_id: CYCLE_ID.into(), dispatch_id: "dispatch-stage8-retry".into(),
                target_role: CanonicalRole::Test, logical_agent_id: "test-agent".into(),
                expected_logical_parent_id: "root-agent".into(),
                expected_runtime_session_id: "runtime-session".into(),
                expected_runtime_turn_id: "runtime-turn".into(),
                purpose: "verify recovery".into(), relevant_context: "interruption".into(),
                work_information: "run checks".into(),
                expected_output: STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT.into(),
                approved_scope: "read-only verification".into(),
                approval_evidence_record_id: "approval-1".into(),
                orchestra_plan: "complete Stage 8".into(),
                orchestra_plan_revision: "plan-r1".into(),
                orchestra_plan_record_id: "plan-1".into(),
                stage_work_input: "produce matrix".into(),
                architecture_constraints: "preserve dependencies".into(),
                existing_structure_constraints: "preserve report types".into(),
                cautions: "do not infer checks".into(), key_information: "recovery".into(),
                previous_judgment_record_id: "retry-test-1".into(),
                previous_next_decision: NextDecision::RetryCurrent,
                report_contract: ReportInjectionContract::NotApplicable,
                success_criteria: "all checks pass".into(),
                stop_criteria: "stop on malformed evidence".into(),
            },
        ).expect("fixture injection must validate");
        let payload = format!(
            "{}\nXAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tfocused\t{outcome}\nXAVI_STAGE8_CHECK_MATRIX_END_V1",
            injection.delegated_return_correlation_line(),
        );
        let matrix = injection.decode_stage8_check_matrix_return(payload.as_bytes())
            .expect("fixture matrix must decode strictly");
        (matrix, predecessor, successor)
    }

    fn stage8_summary(cycle_id: &str, attempt: SegmentStageAttemptV1,
        matrix: Stage8CheckMatrix, sources: Vec<ReportEvidenceReference>) -> CycleReportSummary {
        let decisions = sources.into_iter().map(|source| OrchestraDecisionV1::new(
            JudgmentKind::AcceptedForReport, "exact Stage 8 result accepted",
            NextDecision::Enter(CanonicalStage::ReportClose), source,
        ).unwrap()).collect::<Vec<_>>();
        let selected = decisions[0].clone();
        let evidence = ReportEvidence::observed("accepted Stage 8",
            selected.source_reference().clone()).unwrap();
        let attempt = AttemptTimeline::new(attempt.attempt_sequence(), vec![evidence],
            None, None, Vec::new()).unwrap().with_stage8_check_matrix(matrix)
            .with_orchestra_decisions(decisions, Some(selected)).unwrap();
        CycleReportSummary::new(CycleReportSummaryInput {
            sequence: nz(1), cycle_id: cycle_id.into(),
            presentation_label: Some("C18-2 fixture".into()), status: CycleReportStatus::Incomplete,
            head: CycleReportHead::new(nz(4), Sha256Digest::of_payload(b"catalog-head")),
            stage9_artifact_manifest_hash: None, user_request: ReportEvidence::not_observed(
                "fixture request unavailable").unwrap(),
            final_close: ReportEvidence::not_observed("FinalClose not relevant").unwrap(),
            stages: vec![StageTimeline::new(CanonicalStage::Verification, vec![attempt]).unwrap()],
            disclosures: Vec::new(),
        }).unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn first_class_segment(
        id: &str, session_sequence: u64, segment_sequence: u64,
        entrance: SegmentEntrance, exit: SegmentExit,
        entry: CanonicalAnchorV1, cutoff: CanonicalAnchorV1, result: SegmentResultV1,
    ) -> CycleSegmentReport {
        CycleSegmentReport::new_with_segment_result(
            CYCLE_ID, SequenceEvidence::Observed(nz(1)),
            ReportInputIdentity::first_class(id).unwrap(),
            SequenceEvidence::Observed(nz(session_sequence)),
            SequenceEvidence::Observed(nz(segment_sequence)), entrance, exit, entry, cutoff,
            result, overview(), Vec::new(), Vec::new(),
        ).expect("fixture first-class segment must validate")
    }

    #[test]
    fn selective_verification_counts_reach_compact_and_full_report_views() {
        let (legacy, _, _) = strict_matrix("PASS");
        let mut old = String::new();
        write_compact_stage8_matrix(&mut old, &legacy).unwrap();
        assert!(!old.contains("execution_summary"));
        let matrix = legacy.with_execution_summary(ody_domain::canonical_delegation::Stage8ExecutionSummary {
            executed:0, adopted:1, unrun:0,
        }).unwrap();
        for write in [write_compact_stage8_matrix, write_stage8_matrix] {
            let mut output = String::new();
            write(&mut output, &matrix).unwrap();
            assert!(output.contains("\"execution_summary\":{\"executed\":0,\"adopted\":1,\"unrun\":0}"));
        }
        assert!(matrix.with_execution_summary(ody_domain::canonical_delegation::Stage8ExecutionSummary {
            executed:2, adopted:16, unrun:0,
        }).is_err());
    }

    #[test]
    fn roadmap_keeps_completed_development_during_report_only_recovery() {
        let (matrix, _, stage8) = strict_matrix("PASS");
        let accepted = reference(4, "accepted-stage8");
        let reporting = SegmentStageAttemptV1::new(CanonicalStage::ReportClose, nz(1));
        let previous = first_class_segment(
            "development", 1, 1, SegmentEntrance::Origin,
            SegmentExit::continues_to("report-only").unwrap(),
            anchor(CYCLE_ID, 1, "request"), anchor(CYCLE_ID, 5, "report-start"),
            SegmentResultV1::new(
                SegmentEntryResultV1::available(SegmentStageAttemptV1::new(
                    CanonicalStage::UserRequest, nz(1)), SegmentEntryOriginV1::FreshStart),
                SegmentCompletedResultV1::available(vec![CompletedStageAttemptV1::new(
                    stage8, accepted.clone())]).unwrap(),
                SegmentBoundaryResultV1::available(SegmentBoundaryKindV1::InProgress,
                    reporting, "reporting", reference(5, "report-start")).unwrap(),
                SegmentSuccessorResultV1::available("report-only", reporting,
                    SegmentSuccessorKindV1::SameStageRestart).unwrap(),
            ),
        );
        let cutoff = anchor(CYCLE_ID, 7, "report-accepted");
        let resumed = first_class_segment(
            "report-only", 1, 2, SegmentEntrance::continued_from("development").unwrap(),
            SegmentExit::Stage9SnapshotCutoff, anchor(CYCLE_ID, 6, "report-recovery"), cutoff.clone(),
            SegmentResultV1::new(
                SegmentEntryResultV1::available(reporting, SegmentEntryOriginV1::Restarted),
                SegmentCompletedResultV1::available(Vec::new()).unwrap(),
                SegmentBoundaryResultV1::available(SegmentBoundaryKindV1::InProgress,
                    reporting, "reporting", reference(7, "report-accepted")).unwrap(),
                SegmentSuccessorResultV1::unavailable("no later segment").unwrap(),
            ),
        );
        let history = ProjectHistoryReportCutoff::new(nz(1),
            Sha256Digest::of_payload(b"history-event"), Sha256Digest::of_payload(b"history-state"));
        let report = ProjectDevelopmentReport::new("project-report-recovery",
            Stage9ReportBoundary::new(CYCLE_ID, cutoff, history).unwrap(), history,
            vec![FormalSessionReport::new("previous", SequenceEvidence::Observed(nz(1)), vec![previous]).unwrap(),
                 FormalSessionReport::new("resumed", SequenceEvidence::Observed(nz(2)), vec![resumed]).unwrap()],
            Vec::new()).unwrap();
        let summary = stage8_summary(CYCLE_ID, stage8, matrix, vec![accepted]);
        assert!(matches!(stage1_through_stage8_status(Some(&report), Some(&summary), CYCLE_ID),
            Stage1ThroughStage8StatusV1::Complete));
        assert_eq!(summary.status(), CycleReportStatus::Incomplete);
    }

    #[test]
    fn roadmap_preserves_interrupted_segment_and_completes_only_exact_stage8_pass() {
        let (matrix, predecessor_attempt, successor_attempt) = strict_matrix("PASS");
        let interrupted = reference(2, "interrupted-stage8");
        let accepted = reference(4, "accepted-stage8");
        let predecessor = first_class_segment(
            "segment-predecessor", 1, 1, SegmentEntrance::Origin,
            SegmentExit::continues_to("segment-successor").unwrap(),
            anchor(CYCLE_ID, 1, "user-request"), anchor(CYCLE_ID, 2, "interrupted-stage8"),
            SegmentResultV1::new(
                SegmentEntryResultV1::available(
                    SegmentStageAttemptV1::new(CanonicalStage::UserRequest, nz(1)),
                    SegmentEntryOriginV1::FreshStart,
                ),
                SegmentCompletedResultV1::available(Vec::new()).unwrap(),
                SegmentBoundaryResultV1::available(
                    SegmentBoundaryKindV1::Interrupted, predecessor_attempt,
                    "Stage 8 was interrupted", interrupted,
                ).unwrap(),
                SegmentSuccessorResultV1::available(
                    "segment-successor", successor_attempt,
                    SegmentSuccessorKindV1::SameStageRestart,
                ).unwrap(),
            ),
        );
        let successor = first_class_segment(
            "segment-successor", 2, 2,
            SegmentEntrance::continued_from("segment-predecessor").unwrap(),
            SegmentExit::Stage9SnapshotCutoff,
            anchor(CYCLE_ID, 3, "recovery-stage8"), anchor(CYCLE_ID, 4, "accepted-stage8"),
            SegmentResultV1::new(
                SegmentEntryResultV1::available(
                    successor_attempt, SegmentEntryOriginV1::Restarted,
                ),
                SegmentCompletedResultV1::available(vec![CompletedStageAttemptV1::new(
                    successor_attempt, accepted.clone(),
                )]).unwrap(),
                SegmentBoundaryResultV1::available(
                    SegmentBoundaryKindV1::Stage8Succeeded, successor_attempt,
                    "Stage 8 passed", accepted.clone(),
                ).unwrap(),
                SegmentSuccessorResultV1::unavailable("no later segment").unwrap(),
            ),
        );
        let legacy_cutoff = anchor("legacy-cycle", 1, "legacy-cutoff");
        let legacy_order = |value| {
            SequenceEvidence::legacy_derived(nz(value), "fixture legacy order").unwrap()
        };
        let legacy = CycleSegmentReport::new(
            "legacy-cycle", legacy_order(2),
            ReportInputIdentity::legacy_range(
                "legacy-cycle", nz(1), nz(1), "fixture provenance", "fixture range",
            ).unwrap(),
            legacy_order(3), legacy_order(1), SegmentEntrance::UnsequencedLegacy,
            SegmentExit::Stage9SnapshotCutoff, legacy_cutoff.clone(), legacy_cutoff.clone(),
            overview(), Vec::new(), Vec::new(),
        ).expect("fixture legacy segment must validate");
        let history = ProjectHistoryReportCutoff::new(
            nz(1), Sha256Digest::of_payload(b"history-event"),
            Sha256Digest::of_payload(b"history-state"),
        );
        let report = ProjectDevelopmentReport::new(
            "project-c18-2",
            Stage9ReportBoundary::new("legacy-cycle", legacy_cutoff, history).unwrap(), history,
            vec![FormalSessionReport::new(
                "session-1", SequenceEvidence::Observed(nz(1)),
                vec![predecessor, successor, legacy],
            ).unwrap()],
            Vec::new(),
        ).expect("fixture report must validate");

        let summary = stage8_summary(CYCLE_ID, successor_attempt, matrix, vec![accepted.clone()]);

        assert!(matches!(
            stage1_through_stage8_status(Some(&report), Some(&summary), CYCLE_ID),
            Stage1ThroughStage8StatusV1::Complete
        ));
        let predecessor = report.sessions()[0].segments().iter().find(|segment| {
            segment.input_identity().segment_id() == Some("segment-predecessor")
        }).unwrap();
        assert_eq!(predecessor.segment_result().boundary().kind(),
            Some(SegmentBoundaryKindV1::Interrupted));
        assert!(matches!(stage1_through_stage8_status(Some(&report), None, CYCLE_ID),
            Stage1ThroughStage8StatusV1::Unavailable));
        assert!(matches!(stage1_through_stage8_status(Some(&report), None, "legacy-cycle"),
            Stage1ThroughStage8StatusV1::Unavailable));
        let failed = stage8_summary(CYCLE_ID, successor_attempt, strict_matrix("FAIL").0, vec![accepted.clone()]);
        assert!(matches!(stage1_through_stage8_status(Some(&report), Some(&failed), CYCLE_ID),
            Stage1ThroughStage8StatusV1::Unavailable));
        let duplicate = stage8_summary(CYCLE_ID, successor_attempt, strict_matrix("PASS").0,
            vec![accepted.clone(), reference(5, "duplicate-accepted-stage8")]);
        assert!(matches!(stage1_through_stage8_status(Some(&report), Some(&duplicate), CYCLE_ID),
            Stage1ThroughStage8StatusV1::Unavailable));
        let mismatch = stage8_summary(CYCLE_ID, successor_attempt, strict_matrix("PASS").0,
            vec![reference(5, "mismatched-accepted-stage8")]);
        assert!(matches!(stage1_through_stage8_status(Some(&report), Some(&mismatch), CYCLE_ID),
            Stage1ThroughStage8StatusV1::Unavailable));
        let legacy_summary = stage8_summary("legacy-cycle", successor_attempt,
            strict_matrix("PASS").0, vec![reference(1, "legacy-accepted-stage8")]);
        assert!(matches!(stage1_through_stage8_status(Some(&report),
            Some(&legacy_summary), "legacy-cycle"),
            Stage1ThroughStage8StatusV1::Unavailable));

        let roadmap = ProjectRoadmapJson {
            formal_sessions: Vec::new(),
            cycles: vec![RoadmapCycleJson {
                logical_cycle_id: CYCLE_ID.into(), project_cycle_sequence: 1,
                overview_status: "published", summary: Some(&summary),
                publication: PublicationJson::NotPublished,
            }],
        };
        let mut output = String::new();
        write_project_roadmap_json(&mut output, Some(&report), &roadmap).unwrap();
        assert!(output.contains("\"stage1_through_stage8_status\":\"complete\""));
        assert!(output.contains("\"report_status\":\"incomplete\""));
        for status in [Stage1ThroughStage8StatusV1::Complete, Stage1ThroughStage8StatusV1::Unavailable,
            Stage1ThroughStage8StatusV1::Blocked] {
            let projected = summary.clone().with_development_status(status);
            assert_eq!(stage1_through_stage8_status(None, Some(&projected), CYCLE_ID), status);
            assert_eq!(stage1_through_stage8_status(Some(&report), Some(&projected), CYCLE_ID), status);
            assert_eq!(stage1_through_stage8_status(None, Some(&projected), "another-cycle"),
                Stage1ThroughStage8StatusV1::Unavailable);
        }
    }
}
