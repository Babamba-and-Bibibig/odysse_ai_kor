(() => {
  "use strict";

  const loading = document.getElementById("report-loading");
  const error = document.getElementById("report-error");
  const root = document.getElementById("report-root");
  const reportContent = document.getElementById("report-content");
  const skipLink = document.querySelector('.skip-link[href="#report-content"]');
  const publicationId = /^publication-v1-[0-9a-f]{64}$/;
  const digest = /^[0-9a-f]{64}$/;
  const stageNames = [null, "개발자 최초 요청", "작업 계획 수립", "개발자 계획 확인 및 승인", "구현 방법 구체화", "코드 구현", "독립 코드 검토", "검토사항 수정", "테스트 및 검증"];
  const acceptedKinds = { 1: "request-accepted", 2: "plan-ready-for-approval", 3: "approved", 4: "accepted-for-codegen", 5: "accepted-for-review", 6: "accepted-fix-list", 7: "accepted-for-test", 8: "accepted-for-report" };
  const stage1ThroughStage8Statuses = { complete: "완료", failed: "실패", interrupted: "중단", blocked: "차단", incomplete: "미완료", unavailable: "확인 불가" };
  const segmentEntryOrigins = { "normal-advance": "정상 진행", "fresh-start": "시작", restarted: "재시작", correction: "수정", "resumed-wait": "대기 재개" };
  const segmentBoundaryKinds = { "in-progress": "진행 중", waiting: "대기", interrupted: "중단", "early-termination": "계획 변경으로 조기 종료", failed: "실패", blocked: "차단" };
  const segmentSuccessorKinds = new Set(["same-stage-restart", "next-stage", "correction-route", "same-attempt-continuation"]);
  const checkLabels = { pass: "PASS", fail: "FAIL", unrun: "UNRUN" };
  const matrixOutcomeLabels = { ...checkLabels, "required-set-satisfied": "적용 검사 충족 · 제외 항목 미검증" };
  const severityLabels = { blocker: "차단급", high: "높음", medium: "보통", low: "낮음" };
  const lineKindLabels = { context: "CONTEXT", addition: "ADD", deletion: "DELETE" };
  const evidenceLabels = { observed: "Observed", unavailable: "Unavailable", missing: "Missing", "not-observed": "Not observed", "not-provider-attested": "Not provider-attested", "not-applicable": "Not applicable", unknown: "Unknown" };
  let state = null;
  const internalDisplayValues = new Set();
  let orderedInternalDisplayValues = [];

  // Only values identified by the report schema are internal; code hunks stay verbatim.
  function collectInternalDisplayValues(value, key = "") {
    if (typeof value === "string" && value.length >= 8 && key !== "check_id" && key !== "finding_id"
      && (/(?:^|_)(?:id|sha256|hash|digest|source_ref)$/.test(key) || key === "asset_version")) {
      internalDisplayValues.add(value);
    } else if (Array.isArray(value)) value.forEach((item) => collectInternalDisplayValues(item, key));
    else if (isRecord(value)) Object.entries(value).forEach(([name, item]) => collectInternalDisplayValues(item, name));
  }

  function displayText(value) {
    let result = String(value);
    for (const internal of orderedInternalDisplayValues) result = result.replaceAll(internal, "내부 근거");
    // Human prose may cite a digest absent from structured references. Only explicitly labelled
    // verification values are presentation metadata; arbitrary literals and code remain intact.
    return result.replace(/(?:SHA[- ]?256|hash|해시)(?:값)?(?:은|는)?\s*[:=]?\s*[0-9a-f]{64}/gi, "검증값");
  }

  skipLink.addEventListener("click", (event) => {
    event.preventDefault();
    reportContent.focus();
  });

  function node(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined && text !== null) element.textContent = className === "code-line-text" ? String(text) : displayText(text);
    return element;
  }

  function add(parent, tag, className, text) {
    const element = node(tag, className, text);
    parent.append(element);
    return element;
  }

  function values(value) {
    return Array.isArray(value) ? value : [];
  }

  function isRecord(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

  function text(value, fallback = "이 snapshot에 기록 없음") {
    return typeof value === "string" && value.length > 0 ? value : fallback;
  }

  function positiveInteger(value) {
    return Number.isSafeInteger(value) && value > 0;
  }

  function nonnegativeInteger(value) {
    return Number.isSafeInteger(value) && value >= 0;
  }

  function nonemptyString(value) {
    return typeof value === "string" && value.length > 0 && !value.includes("\0");
  }

  function sha256(value) {
    return typeof value === "string" && digest.test(value);
  }

  function ordinalId(prefix, ...ordinals) {
    if (ordinals.some((value) => !positiveInteger(value))) return null;
    return `${prefix}-${ordinals.join("-")}`;
  }

  function whitelistedClass(prefix, value, whitelist) {
    return `${prefix}-${Object.prototype.hasOwnProperty.call(whitelist, value) ? value : "unknown"}`;
  }

  function dataUrl() {
    const named = /^\/publications\/([^/]+)(?:\/index\.html)?\/?$/.exec(
      window.location.pathname,
    );
    if (!named) return "/report.json";
    if (!publicationId.test(named[1])) throw new Error("publication 식별자가 올바르지 않습니다.");
    return `/publications/${encodeURIComponent(named[1])}/report.json`;
  }

  function stageTitle(number) {
    return `Stage ${number} — ${stageNames[number] || "기록"}`;
  }

  function sequenceNumber(value) {
    if (positiveInteger(value)) return value;
    if (!isRecord(value) || !positiveInteger(value.value)) return null;
    if (value.kind === "observed") return value.value;
    return value.kind === "legacy-derived" && nonemptyString(value.basis) ? value.value : null;
  }

  function validSequence(value) {
    return isRecord(value) && ((value.kind === "observed" && positiveInteger(value.value)) || (value.kind === "legacy-derived" && positiveInteger(value.value) && nonemptyString(value.basis)) || (value.kind === "unavailable" && nonemptyString(value.reason)));
  }

  function reportInputKey(identity) {
    if (!isRecord(identity)) return null;
    if (identity.kind === "first-class-segment" && nonemptyString(identity.segment_id)) {
      return `first:${identity.segment_id}`;
    }
    if (
      identity.kind === "legacy-range" &&
      nonemptyString(identity.cycle_id) &&
      nonemptyString(identity.provenance) &&
      nonemptyString(identity.derivation_basis) &&
      positiveInteger(identity.start_order) &&
      positiveInteger(identity.end_order) &&
      identity.start_order <= identity.end_order
    ) {
      return `legacy:${identity.cycle_id}:${identity.start_order}:${identity.end_order}`;
    }
    return null;
  }

  function validReference(reference) {
    return Boolean(
      isRecord(reference) &&
        positiveInteger(reference.record_order) &&
        nonemptyString(reference.record_id) &&
        nonemptyString(reference.source_ref) &&
        sha256(reference.payload_sha256),
    );
  }

  function sameReference(left, right) {
    return Boolean(
      validReference(left) &&
        validReference(right) &&
        left.record_order === right.record_order &&
        left.record_id === right.record_id &&
        left.source_ref === right.source_ref &&
        left.payload_sha256 === right.payload_sha256,
    );
  }

  function recordIntegrity(index, message, logicalAttempt = null, fatal = true) {
    if (logicalAttempt && !logicalAttempt.issues.includes(message)) {
      logicalAttempt.issues.push(message);
    }
    if (!index.integrityErrors.some((entry) => entry.message === message && entry.logicalAttempt === logicalAttempt)) {
      index.integrityErrors.push({ logicalAttempt, message, fatal });
    }
  }

  function requiredArray(owner, key, path, index) {
    if (isRecord(owner) && Array.isArray(owner[key])) return owner[key];
    recordIntegrity(index, `${path}는 array여야 합니다.`);
    return [];
  }

  function requiredObjects(owner, key, path, index) {
    return requiredArray(owner, key, `${path}.${key}`, index).filter((item, ordinal) => {
      if (isRecord(item)) return true;
      recordIntegrity(index, `${path}.${key}[${ordinal}]는 object여야 합니다.`);
      return false;
    });
  }

  function validateReferenceFields(value, path, index) {
    if (Array.isArray(value)) {
      value.forEach((item, ordinal) => validateReferenceFields(item, `${path}[${ordinal}]`, index));
      return;
    }
    if (!isRecord(value)) return;
    for (const [key, child] of Object.entries(value)) {
      const childPath = `${path}.${key}`;
      if (["reference", "source_reference", "authority_record"].includes(key)) {
        if (child !== null && !validReference(child)) recordIntegrity(index, `${childPath}가 올바르지 않습니다.`);
      } else validateReferenceFields(child, childPath, index);
    }
  }

  function requireReference(index, reference, path) {
    if (!validReference(reference)) recordIntegrity(index, `${path}가 올바르지 않습니다.`);
  }

  function validateEvidence(evidence, path, index) {
    if (!Object.prototype.hasOwnProperty.call(evidenceLabels, evidence.availability) || ["unknown", "unavailable"].includes(evidence.availability)) recordIntegrity(index, `${path}.availability가 올바르지 않습니다.`);
    if (!Object.prototype.hasOwnProperty.call(evidence, "reference")) recordIntegrity(index, `${path}.reference가 없습니다.`);
    else if (evidence.reference !== null) requireReference(index, evidence.reference, `${path}.reference`);
  }

  function isPreC15Attempt(attempt) {
    const markers = ["attempt_fragment_role", "orchestra_decision", "orchestra_decisions", "delegated_instruction", "code_changes", "review_findings"];
    return isRecord(attempt) && markers.every((key) => !Object.prototype.hasOwnProperty.call(attempt, key));
  }

  function validateNativeAttemptShape(attempt, stage, path, index) {
    const decisions = requiredObjects(attempt, "orchestra_decisions", path, index);
    const rawEvidence = requiredObjects(attempt, "raw_evidence", path, index);
    const disclosures = requiredObjects(attempt, "disclosures", path, index);
    for (const key of ["attempt_fragment_role", "orchestra_decision", "delegated_instruction", "code_changes", "review_findings", "orchestration_exchange", "stage8_check_matrix", "derived_developer_presentation"]) {
      if (!Object.prototype.hasOwnProperty.call(attempt, key) || (attempt[key] !== null && !isRecord(attempt[key]))) {
        recordIntegrity(index, `${path}.${key}는 object 또는 null이어야 합니다.`);
      }
    }
    decisions.forEach((decision, ordinal) => requireReference(index, decision.source_reference, `${path}.orchestra_decisions[${ordinal}].source_reference`));
    if (decisions.some((decision, ordinal) => ordinal > 0
      && decision.source_reference?.record_order <= decisions[ordinal - 1].source_reference?.record_order)) {
      recordIntegrity(index, `${path}의 판단 순서가 저장 기록 순서와 다릅니다.`);
    }
    rawEvidence.forEach((evidence, ordinal) => validateEvidence(evidence, `${path}.raw_evidence[${ordinal}]`, index));
    if (isRecord(attempt.orchestra_decision)) requireReference(index, attempt.orchestra_decision.source_reference, `${path}.orchestra_decision.source_reference`);
    disclosures.forEach((disclosure, ordinal) => requiredObjects(disclosure, "references", `${path}.disclosures[${ordinal}]`, index).forEach((reference, referenceOrdinal) => requireReference(index, reference, `${path}.disclosures[${ordinal}].references[${referenceOrdinal}]`)));
    const changes = attempt.code_changes;
    if (isRecord(changes)) {
      if (stage !== 5 && stage !== 7) recordIntegrity(index, `${path}.code_changes는 Stage 5/7 전용입니다.`);
      const bases = requiredObjects(changes, "correction_bases", `${path}.code_changes`, index);
      if (stage === 5 && bases.length > 0) recordIntegrity(index, `${path}.code_changes.correction_bases는 Stage 5에서 비어 있어야 합니다.`);
      if (stage === 7 && bases.length === 0) recordIntegrity(index, `${path}.code_changes.correction_bases는 Stage 7에서 비어 있을 수 없습니다.`);
      bases.forEach((basis, ordinal) => {
        const basisPath = `${path}.code_changes.correction_bases[${ordinal}]`;
        const stage6Finding = basis.kind === "stage6-finding" && positiveInteger(basis.review_attempt_sequence) && nonemptyString(basis.review_return_record_id) && nonemptyString(basis.finding_id);
        const stage6NoFindings = basis.kind === "stage6-no-findings" && positiveInteger(basis.review_attempt_sequence) && nonemptyString(basis.review_return_record_id);
        const stage8Verification = basis.kind === "stage8-verification" && positiveInteger(basis.verification_attempt_sequence) && nonemptyString(basis.verification_return_record_id);
        const transitionFinding = changes.format === "xavi.stage-code-change-set.v3" && basis.kind === "transition-finding"
          && positiveInteger(basis.transition_order) && nonemptyString(basis.transition_record_id)
          && sha256(basis.transition_payload_sha256) && sha256(basis.transition_envelope_sha256) && nonemptyString(basis.finding_id);
        if (!stage6Finding && !stage6NoFindings && !stage8Verification && !transitionFinding) recordIntegrity(index, `${basisPath}가 올바르지 않습니다.`);
      });
      const files = requiredObjects(changes, "files", `${path}.code_changes`, index);
      const fileDiffContract = ["xavi.stage-code-change-set.v2", "xavi.stage-code-change-set.v3"].includes(changes.format);
      const unavailable = isRecord(changes.unavailable_reason);
      if ((!fileDiffContract && changes.format !== "xavi.stage-code-change-set.v1") || !Object.prototype.hasOwnProperty.call(changes, "unavailable_reason") || !["changed", "no-change", "unavailable"].includes(changes.outcome) || (changes.outcome === "changed") !== (files.length > 0) || (changes.outcome === "unavailable") !== unavailable || (unavailable && (!["binary-change", "unrepresentable-lines", "exceeds-return-bound"].includes(changes.unavailable_reason.code) || !nonemptyString(changes.unavailable_reason.detail) || (fileDiffContract && changes.unavailable_reason.code === "binary-change")))) recordIntegrity(index, `${path}.code_changes outcome shape가 올바르지 않습니다.`);
      files.forEach((file, fileOrdinal) => {
        const filePath = `${path}.code_changes.files[${fileOrdinal}]`;
        if (!nonemptyString(file.path) || !nonemptyString(file.language) || !nonemptyString(file.reason) || !["added", "modified", "deleted"].includes(file.change_kind)) recordIntegrity(index, `${filePath} metadata가 올바르지 않습니다.`);
        const hashShape = (file.change_kind === "added" && file.before_sha256 === null && sha256(file.after_sha256)) || (file.change_kind === "modified" && sha256(file.before_sha256) && sha256(file.after_sha256)) || (file.change_kind === "deleted" && sha256(file.before_sha256) && file.after_sha256 === null);
        if (!hashShape) recordIntegrity(index, `${filePath} hash가 올바르지 않습니다.`);
        const hunks = requiredObjects(file, "hunks", filePath, index);
        const missingDiff = file.diff_unavailable_reason;
        const declaredMissingDiff = isRecord(missingDiff)
          && ["binary-change", "unrepresentable-lines", "exceeds-return-bound"].includes(missingDiff.code)
          && nonemptyString(missingDiff.detail);
        if (fileDiffContract ? !(hunks.length > 0 && missingDiff === null || hunks.length === 0 && declaredMissingDiff)
          : (hunks.length === 0 || Object.prototype.hasOwnProperty.call(file, "diff_unavailable_reason"))) {
          recordIntegrity(index, `${filePath}의 파일별 변경 구간·미제공 사유가 올바르지 않습니다.`);
        }
        hunks.forEach((hunk, hunkOrdinal) => {
          const hunkPath = `${filePath}.hunks[${hunkOrdinal}]`;
          const lines = requiredObjects(hunk, "lines", hunkPath, index);
          if (lines.length === 0 || ![hunk.old_start, hunk.old_count, hunk.new_start, hunk.new_count].every(nonnegativeInteger)) recordIntegrity(index, `${hunkPath} range가 올바르지 않습니다.`);
          lines.forEach((line, lineOrdinal) => {
            const oldValid = line.old_line === null || positiveInteger(line.old_line);
            const newValid = line.new_line === null || positiveInteger(line.new_line);
            const numberShape = (line.kind === "context" && line.old_line !== null && line.new_line !== null) || (line.kind === "addition" && line.old_line === null && line.new_line !== null) || (line.kind === "deletion" && line.old_line !== null && line.new_line === null);
            if (!lineKindLabels[line.kind] || !oldValid || !newValid || !numberShape || typeof line.text !== "string" || /[\0\r\n]/.test(line.text)) recordIntegrity(index, `${hunkPath}.lines[${lineOrdinal}]가 올바르지 않습니다.`);
          });
        });
      });
      requireReference(index, changes.source_reference, `${path}.code_changes.source_reference`);
    }
    const review = attempt.review_findings;
    if (isRecord(review)) {
      if (stage !== 6) recordIntegrity(index, `${path}.review_findings는 Stage 6 전용입니다.`);
      const findings = requiredObjects(review, "findings", `${path}.review_findings`, index);
      if (review.format !== "xavi.stage-review-finding-set.v1" || (review.outcome === "findings") !== (findings.length > 0) || !["findings", "no-findings"].includes(review.outcome)) recordIntegrity(index, `${path}.review_findings outcome과 findings가 일치하지 않습니다.`);
      const findingIds = new Set();
      findings.forEach((finding, ordinal) => {
        const findingPath = `${path}.review_findings.findings[${ordinal}]`;
        if (!nonemptyString(finding.finding_id) || findingIds.has(finding.finding_id) || !severityLabels[finding.severity] || ![finding.problem, finding.impact, finding.minimum_fix].every(nonemptyString)) recordIntegrity(index, `${findingPath} metadata가 올바르지 않습니다.`);
        findingIds.add(finding.finding_id);
        requiredObjects(finding, "locations", findingPath, index).forEach((location, locationOrdinal) => {
          const bothNull = location.line_start === null && location.line_end === null;
          const bothOrdered = positiveInteger(location.line_start) && positiveInteger(location.line_end) && location.line_start <= location.line_end;
          if (!nonemptyString(location.path) || (!bothNull && !bothOrdered)) recordIntegrity(index, `${findingPath}.locations[${locationOrdinal}]가 올바르지 않습니다.`);
        });
      });
      requireReference(index, review.source_reference, `${path}.review_findings.source_reference`);
    }
    if (isRecord(attempt.stage8_check_matrix)) {
      if (stage !== 8) recordIntegrity(index, `${path}.stage8_check_matrix는 Stage 8 전용입니다.`);
      const rows = requiredObjects(attempt.stage8_check_matrix, "rows", `${path}.stage8_check_matrix`, index);
      if (!matrixOutcomeLabels[attempt.stage8_check_matrix.outcome] || typeof attempt.stage8_check_matrix.detailed_raw_evidence !== "string") recordIntegrity(index, `${path}.stage8_check_matrix outcome/raw evidence가 올바르지 않습니다.`);
      rows.forEach((row, ordinal) => {
        if (!nonemptyString(row.check_id) || !checkLabels[row.state]) recordIntegrity(index, `${path}.stage8_check_matrix.rows[${ordinal}]가 올바르지 않습니다.`);
      });
    }
    if (isRecord(attempt.orchestration_exchange)) Object.entries(attempt.orchestration_exchange).forEach(([key, evidence]) => {
      if (isRecord(evidence)) validateEvidence(evidence, `${path}.orchestration_exchange.${key}`, index);
      else recordIntegrity(index, `${path}.orchestration_exchange.${key}는 evidence object여야 합니다.`);
    });
    if (isRecord(attempt.delegated_instruction) && attempt.delegated_instruction.availability === "available") {
      requireReference(index, attempt.delegated_instruction.instruction && attempt.delegated_instruction.instruction.source_reference, `${path}.delegated_instruction.instruction.source_reference`);
    }
    if (isRecord(attempt.derived_developer_presentation)) requiredObjects(attempt.derived_developer_presentation, "raw_source_evidence", `${path}.derived_developer_presentation`, index).forEach((evidence, ordinal) => validateEvidence(evidence, `${path}.derived_developer_presentation.raw_source_evidence[${ordinal}]`, index));
    validateReferenceFields(attempt, path, index);
  }

  function decodedStages(owner, path, index) {
    const decoded = [];
    const stageNumbers = new Set();
    for (const stage of requiredArray(owner, "stages", `${path}.stages`, index)) {
      if (!isRecord(stage) || !positiveInteger(stage.stage) || stage.stage > 8) {
        recordIntegrity(index, `${path}의 Stage 값이 올바르지 않습니다.`);
        continue;
      }
      if (stageNumbers.has(stage.stage)) {
        recordIntegrity(index, `${path}에 Stage ${stage.stage}가 중복됩니다.`);
        continue;
      }
      stageNumbers.add(stage.stage);
      const attempts = [];
      const sequences = new Set();
      for (const attempt of requiredArray(stage, "attempts", `${path}.Stage ${stage.stage}.attempts`, index)) {
        if (!isRecord(attempt) || !positiveInteger(attempt.sequence)) {
          recordIntegrity(index, `${path} Stage ${stage.stage}의 attempt가 올바르지 않습니다.`);
        } else if (sequences.has(attempt.sequence)) {
          recordIntegrity(index, `${path} Stage ${stage.stage} 시도 ${attempt.sequence}가 중복됩니다.`);
        } else {
          sequences.add(attempt.sequence);
          attempts.push(attempt);
        }
      }
      decoded.push({ stage: stage.stage, attempts });
    }
    return decoded;
  }

  function normalizeLegacyReport(data, index) {
    const overview = isRecord(data.project_overview) ? data.project_overview : {};
    if (!isRecord(data.project_overview)) {
      recordIntegrity(index, "old-V1 project_overview가 없습니다.");
    }
    const formalSessions = requiredArray(overview, "formal_sessions", "project_overview.formal_sessions", index);
    const logicalCycles = requiredArray(overview, "logical_cycles", "project_overview.logical_cycles", index);
    return {
      ...data,
      project_roadmap: {
        schema: "xavi-project-roadmap-v1",
        formal_sessions: formalSessions,
        cycles: logicalCycles.map((cycle, ordinal) => {
          const value = isRecord(cycle) ? cycle : {};
          if (!isRecord(cycle)) {
            recordIntegrity(index, `project_overview.logical_cycles[${ordinal}]가 object가 아닙니다.`);
          }
          return {
            logical_cycle_id: value.logical_cycle_id,
            project_cycle_sequence: value.project_cycle_sequence,
            presentation_label: null,
            summary_availability: "unavailable",
            overview_status: value.status,
            report_status: null,
            stage1_through_stage8_status: "unavailable",
            user_request: null,
            human_summary: {},
            stages: [],
            final_close: null,
            disclosures: [],
            stage9_publication: value.stage9_publication,
          };
        }),
      },
    };
  }

  function selectedDecision(attempt) {
    return isRecord(attempt && attempt.orchestra_decision)
      ? attempt.orchestra_decision
      : null;
  }

  function effectiveDecision(attempt) {
    const current = Array.isArray(attempt && attempt.orchestra_decisions)
      ? attempt.orchestra_decisions
      : [];
    return current.length > 0 ? current[current.length - 1] : selectedDecision(attempt);
  }

  function advancesDecision(number, decision) {
    if (!isRecord(decision) || (decision.kind !== acceptedKinds[number]
      && !(number === 8 && decision.kind === "accepted-incomplete-for-report")) || !isRecord(decision.next)) {
      return false;
    }
    if (number === 8) return decision.next.kind === "enter" && decision.next.stage === 9;
    if (number === 2) {
      return decision.next.kind === "wait" && decision.next.resume_at_stage === 3;
    }
    return decision.next.kind === "enter" && decision.next.stage === number + 1;
  }

  function finalizeAttempt(index, logicalAttempt) {
    const physicalKeys = new Set();
    for (const fragment of logicalAttempt.fragments) {
      const key = JSON.stringify([
        fragment.cycleId,
        fragment.reportInputKey,
        fragment.stage,
        fragment.sequence,
      ]);
      if (physicalKeys.has(key)) {
        recordIntegrity(index, "같은 physical fragment key가 둘 이상 존재합니다.", logicalAttempt);
      }
      physicalKeys.add(key);
      if (!fragment.reportInputKey) {
        recordIntegrity(index, "stable report-input key를 만들 수 없습니다.", logicalAttempt);
      }
    }
    const preC15Attempt = logicalAttempt.fragments.every((fragment) => isPreC15Attempt(fragment.attempt));
    const roles = logicalAttempt.fragments.map((fragment) => {
      const role = fragment.attempt.attempt_fragment_role;
      if (role === null || role === undefined) return "legacy";
      return role.kind === "authority" || role.kind === "covered-by" ? role.kind : "unknown";
    });
    const roleless = roles.filter((role) => role === "legacy").length;
    if (roleless === roles.length) {
      if (preC15Attempt && logicalAttempt.fragments.length === 1 && logicalAttempt.issues.length === 0) {
        logicalAttempt.mode = "legacy-single";
        logicalAttempt.primary = logicalAttempt.fragments[0].attempt;
      } else {
        logicalAttempt.mode = "legacy-collision";
        const recoverable = preC15Attempt && logicalAttempt.fragments.length > 1 && logicalAttempt.issues.length === 0;
        recordIntegrity(index, "레거시 조각의 권한을 확인할 수 없습니다", logicalAttempt, !recoverable);
      }
      return;
    }
    logicalAttempt.mode = "typed-v2";
    if (roleless > 0) {
      recordIntegrity(index, "roleless legacy와 typed V2 fragment가 섞여 있습니다.", logicalAttempt);
      return;
    }
    const authorities = logicalAttempt.fragments.filter(
      (fragment) => fragment.attempt.attempt_fragment_role.kind === "authority",
    );
    const covered = logicalAttempt.fragments.filter(
      (fragment) => fragment.attempt.attempt_fragment_role.kind === "covered-by",
    );
    if (authorities.length !== 1 || authorities.length + covered.length !== roles.length) {
      recordIntegrity(index, "typed V2 Authority가 exact-one이 아니거나 알 수 없는 role이 있습니다.", logicalAttempt);
      return;
    }
    const authority = authorities[0];
    const owner = authority.attempt.attempt_fragment_role.owner;
    if (!owner || !validReference(owner.authority_record)) {
      recordIntegrity(index, "stable authority record가 없습니다.", logicalAttempt);
      return;
    }
    if (
      owner.logical_cycle_id !== authority.cycleId ||
      owner.stage !== authority.stage ||
      owner.attempt_sequence !== authority.sequence ||
      owner.owner_report_input_key !== authority.reportInputKey
    ) {
      recordIntegrity(index, "Authority owner가 logical key와 exact match하지 않습니다.", logicalAttempt);
    }
    const lineage = values(owner.lineage_report_input_keys);
    const physicalInputKeys = logicalAttempt.fragments.map((fragment) => fragment.reportInputKey);
    if (
      lineage.length !== physicalInputKeys.length ||
      new Set(lineage).size !== lineage.length ||
      lineage.some((key) => !nonemptyString(key) || !physicalInputKeys.includes(key))
    ) {
      recordIntegrity(index, "Authority lineage가 physical report-input key의 exact set과 다릅니다.", logicalAttempt);
    }
    for (const fragment of covered) {
      const role = fragment.attempt.attempt_fragment_role;
      if (
        role.owner_report_input_key !== owner.owner_report_input_key ||
        !sameReference(role.authority_record, owner.authority_record)
      ) {
        recordIntegrity(index, "CoveredBy reference가 Authority와 일치하지 않습니다.", logicalAttempt);
      }
      if (
        fragment.attempt.derived_developer_presentation !== null ||
        fragment.attempt.stage8_check_matrix !== null ||
        fragment.attempt.delegated_instruction !== null ||
        fragment.attempt.code_changes !== null ||
        fragment.attempt.review_findings !== null ||
        fragment.attempt.orchestra_decision !== null ||
        values(fragment.attempt.orchestra_decisions).length > 0
      ) {
        recordIntegrity(index, "CoveredBy fragment가 Authority 전용 presentation 또는 typed evidence를 소유합니다.", logicalAttempt);
      }
    }
    const currentDecision = effectiveDecision(authority.attempt);
    if (!currentDecision || !sameReference(owner.authority_record, currentDecision.source_reference)) {
      recordIntegrity(index, "Authority record와 effective decision source reference가 exact match하지 않습니다.", logicalAttempt);
    }
    if (logicalAttempt.issues.length > 0) return;
    const recordId = owner.authority_record.record_id;
    if (index.authorityAttempts.has(recordId)) {
      recordIntegrity(index, "authority record id가 중복됩니다.", logicalAttempt);
      return;
    }
    logicalAttempt.primary = authority.attempt;
    index.authorityAttempts.set(recordId, logicalAttempt);
  }

  function validateDirectionalSegments(index) {
    const cycleSequences = new Map();
    const sessionWorkSequences = new Map();
    // Session registration order is stable across revisits; cycle/segment order is chronological.
    for (const segment of index.cycles.flatMap((cycle) => cycle.segments)) {
      const previousWork = sessionWorkSequences.get(segment.session);
      if (previousWork !== undefined && previousWork >= segment.sessionWorkSequence) {
        recordIntegrity(index, `세션 ${segment.session.sequence}의 작업 순서가 실제 진행 순서와 다릅니다.`);
      }
      sessionWorkSequences.set(segment.session, segment.sessionWorkSequence);
      if (!cycleSequences.has(segment.cycle.id)) cycleSequences.set(segment.cycle.id, new Set());
      const sequences = cycleSequences.get(segment.cycle.id);
      if (sequences.has(segment.cycleSegmentSequence)) {
        recordIntegrity(index, `${cycleLabel(segment.cycle)}의 segment sequence ${segment.cycleSegmentSequence}가 중복됩니다.`);
      }
      sequences.add(segment.cycleSegmentSequence);
      const predecessorId = segment.continuedFromSegmentId;
      if (predecessorId === null) {
        if (segment.cycleSegmentSequence !== 1) {
          recordIntegrity(index, `구간 ${segment.id}의 predecessor가 끊어져 있습니다.`);
        }
        continue;
      }
      if (predecessorId === segment.id) {
        recordIntegrity(index, `구간 ${segment.id}가 자신을 predecessor로 가리킵니다.`);
        continue;
      }
      const predecessor = index.segmentsById.get(predecessorId);
      if (!predecessor) {
        recordIntegrity(index, `구간 ${segment.id}의 predecessor ${predecessorId}가 없습니다.`);
        continue;
      }
      if (predecessor.cycle !== segment.cycle) {
        recordIntegrity(index, `구간 ${segment.id}의 predecessor가 다른 cycle에 있습니다.`);
        continue;
      }
      if (predecessor.cycleSegmentSequence + 1 !== segment.cycleSegmentSequence) {
        recordIntegrity(index, `구간 ${segment.id}의 이전 작업 구간이 실제 진행 순서와 다릅니다.`);
      }
      if (index.successorMap.has(predecessorId)) {
        recordIntegrity(index, `구간 ${predecessorId}에서 둘 이상의 successor가 분기합니다.`);
      } else {
        index.successorMap.set(predecessorId, segment);
      }
    }
  }

  function buildReportIndex(input) {
    collectInternalDisplayValues(input);
    orderedInternalDisplayValues = [...internalDisplayValues].sort((left, right) => right.length - left.length);
    const source = isRecord(input) ? input : {};
    const legacyMode = !Object.prototype.hasOwnProperty.call(source, "project_roadmap");
    const index = {
      data: source,
      legacyMode,
      cycles: [],
      cyclesById: new Map(),
      cyclesBySequence: new Map(),
      sessions: [],
      sessionsBySequence: new Map(),
      segmentsById: new Map(),
      cycleOccurrences: new Map(),
      successorMap: new Map(),
      searchEntries: [],
      publicationDetailCache: new Map(),
      authorityAttempts: new Map(),
      integrityErrors: [],
    };
    if (!isRecord(input)) recordIntegrity(index, "보고서 root는 object여야 합니다.");
    const data = legacyMode ? normalizeLegacyReport(source, index) : source;
    index.data = data;
    if (data.schema !== "xavi-project-report-data-v1") {
      recordIntegrity(index, "지원하지 않는 보고서 data schema입니다.");
    }
    if (!nonemptyString(data.project_id)) {
      recordIntegrity(index, "보고서 project_id가 올바르지 않습니다.");
    }
    if (!legacyMode && !validFrontend(data.frontend)) {
      recordIntegrity(index, "native report frontend identity가 올바르지 않습니다.");
    }
    const roadmap = isRecord(data.project_roadmap) ? data.project_roadmap : {};
    if (!isRecord(data.project_roadmap) || roadmap.schema !== "xavi-project-roadmap-v1") {
      recordIntegrity(index, "지원하지 않는 roadmap schema입니다.");
    }
    const roadmapCycles = requiredArray(roadmap, "cycles", "project_roadmap.cycles", index);
    const availablePublicationOwners = new Map();
    for (const [ordinal, cycleRoadmap] of roadmapCycles.entries()) {
      const path = `project_roadmap.cycles[${ordinal}]`;
      if (!isRecord(cycleRoadmap) || !nonemptyString(cycleRoadmap.logical_cycle_id) || !positiveInteger(cycleRoadmap.project_cycle_sequence)) {
        recordIntegrity(index, `${path}의 cycle identity가 올바르지 않습니다.`);
        continue;
      }
      if (cycleRoadmap.presentation_label !== null && !nonemptyString(cycleRoadmap.presentation_label)) {
        recordIntegrity(index, `${path}.presentation_label이 올바르지 않습니다.`);
      }
      if (index.cyclesById.has(cycleRoadmap.logical_cycle_id)) {
        recordIntegrity(index, `roadmap cycle id가 중복됩니다: ${cycleRoadmap.logical_cycle_id}`);
        continue;
      }
      if (index.cyclesBySequence.has(cycleRoadmap.project_cycle_sequence)) {
        recordIntegrity(index, `roadmap cycle sequence가 중복됩니다: ${cycleRoadmap.project_cycle_sequence}`);
      }
      if (!legacyMode && !validPublication(cycleRoadmap.stage9_publication)) {
        recordIntegrity(index, `${path}의 publication state가 올바르지 않습니다.`);
      }
      const availableReference = cycleRoadmap.stage9_publication && cycleRoadmap.stage9_publication.availability === "available"
        ? cycleRoadmap.stage9_publication.reference
        : null;
      if (validPublicationReference(availableReference)) {
        const owner = availablePublicationOwners.get(availableReference.publication_id);
        if (owner && owner !== cycleRoadmap.logical_cycle_id) {
          recordIntegrity(index, `사용 가능한 게시본 ${availableReference.publication_id}가 둘 이상의 cycle에 연결됩니다.`);
        }
        availablePublicationOwners.set(availableReference.publication_id, cycleRoadmap.logical_cycle_id);
      }
      const compactDecoded = decodedStages(cycleRoadmap, path, index);
      const compactByNumber = new Map(compactDecoded.map((stage) => [stage.stage, stage]));
      const cycle = {
        ordinal: ordinal + 1,
        id: cycleRoadmap.logical_cycle_id,
        sequence: cycleRoadmap.project_cycle_sequence,
        title: cycleRoadmap.presentation_label,
        roadmap: cycleRoadmap,
        compactStages: Array.from({ length: 8 }, (_, offset) => compactByNumber.get(offset + 1) || { stage: offset + 1, attempts: [] }),
        stageMaps: new Map(),
        occurrences: [],
        segments: [],
      };
      index.cycles.push(cycle);
      index.cyclesById.set(cycle.id, cycle);
      index.cyclesBySequence.set(cycle.sequence, cycle);
      index.cycleOccurrences.set(cycle.id, cycle.occurrences);
    }

    const roadmapSessions = requiredArray(roadmap, "formal_sessions", "project_roadmap.formal_sessions", index);
    for (const [sessionIndex, sessionRoadmap] of roadmapSessions.entries()) {
      const sessionPath = `project_roadmap.formal_sessions[${sessionIndex}]`;
      if (!isRecord(sessionRoadmap) || !positiveInteger(sessionRoadmap.project_session_sequence) || !nonemptyString(sessionRoadmap.runtime_session_id)) {
        recordIntegrity(index, `${sessionPath}의 identity가 올바르지 않습니다.`);
        continue;
      }
      const sequence = sessionRoadmap.project_session_sequence;
      if (index.sessionsBySequence.has(sequence)) {
        recordIntegrity(index, `roadmap session sequence가 중복됩니다: ${sequence}`);
        continue;
      }
      const session = {
        sequence,
        runtimeSessionId: sessionRoadmap.runtime_session_id,
        roadmap: sessionRoadmap,
        occurrences: [],
      };
      index.sessions.push(session);
      index.sessionsBySequence.set(sequence, session);
      const occurrenceCycleIds = new Set();
      const sessionWorkSequences = new Set();
      const relationships = requiredArray(sessionRoadmap, "cycles", `${sessionPath}.cycles`, index);
      for (const [cycleIndex, relationship] of relationships.entries()) {
        const path = `${sessionPath}.cycles[${cycleIndex}]`;
        const cycle = isRecord(relationship) && nonemptyString(relationship.logical_cycle_id)
          ? index.cyclesById.get(relationship.logical_cycle_id)
          : null;
        if (!cycle) {
          recordIntegrity(index, `${path}가 존재하지 않는 roadmap cycle을 가리킵니다.`);
          continue;
        }
        if (relationship.project_cycle_sequence !== cycle.sequence) {
          recordIntegrity(index, `${path}의 cycle sequence가 cycle identity와 다릅니다.`);
        }
        if (occurrenceCycleIds.has(cycle.id)) {
          recordIntegrity(index, `${path}에 같은 cycle 관계가 중복됩니다.`);
        }
        occurrenceCycleIds.add(cycle.id);
        const occurrence = { session, cycle, relationship, segments: [] };
        session.occurrences.push(occurrence);
        cycle.occurrences.push(occurrence);
        for (const [segmentIndex, segmentRoadmap] of requiredArray(relationship, "segments", `${path}.segments`, index).entries()) {
          const segmentPath = `${path}.segments[${segmentIndex}]`;
          const continuationValid = segmentRoadmap && (segmentRoadmap.continued_from_segment_id === null || nonemptyString(segmentRoadmap.continued_from_segment_id));
          if (!isRecord(segmentRoadmap) || !nonemptyString(segmentRoadmap.segment_id) || !positiveInteger(segmentRoadmap.session_work_sequence) || !positiveInteger(segmentRoadmap.cycle_segment_sequence) || !continuationValid) {
            recordIntegrity(index, `${segmentPath}의 identity 또는 continuation이 올바르지 않습니다.`);
            continue;
          }
          if (index.segmentsById.has(segmentRoadmap.segment_id)) {
            recordIntegrity(index, `roadmap segment id가 중복됩니다: ${segmentRoadmap.segment_id}`);
            continue;
          }
          if (sessionWorkSequences.has(segmentRoadmap.session_work_sequence)) {
            recordIntegrity(index, `세션 ${sequence}의 work sequence ${segmentRoadmap.session_work_sequence}가 중복됩니다.`);
          }
          sessionWorkSequences.add(segmentRoadmap.session_work_sequence);
          const segment = {
            id: segmentRoadmap.segment_id,
            session,
            cycle,
            occurrence,
            roadmap: segmentRoadmap,
            sessionWorkSequence: segmentRoadmap.session_work_sequence,
            cycleSegmentSequence: segmentRoadmap.cycle_segment_sequence,
            continuedFromSegmentId: segmentRoadmap.continued_from_segment_id,
            physical: null,
            physicalProvenance: null,
          };
          occurrence.segments.push(segment);
          cycle.segments.push(segment);
          index.segmentsById.set(segment.id, segment);
        }
      }
    }
    index.sessions.sort((left, right) => left.sequence - right.sequence);
    index.cycles.sort((left, right) => left.sequence - right.sequence);
    for (const session of index.sessions) {
      session.occurrences.sort((left, right) => left.cycle.sequence - right.cycle.sequence);
      session.occurrences.forEach((occurrence) => occurrence.segments.sort((left, right) => left.sessionWorkSequence - right.sessionWorkSequence));
    }
    for (const cycle of index.cycles) {
      cycle.occurrences.sort((left, right) => left.session.sequence - right.session.sequence);
      cycle.segments.sort((left, right) => left.cycleSegmentSequence - right.cycleSegmentSequence);
    }
    validateDirectionalSegments(index);

    let physicalOrdinal = 0;
    function collect(segment, provenance, physicalSession) {
      if (!isRecord(segment) || !nonemptyString(segment.logical_cycle_id)) {
        recordIntegrity(index, `${provenance}에 올바르지 않은 physical segment가 있습니다.`);
        return;
      }
      const cycle = index.cyclesById.get(segment.logical_cycle_id);
      if (!cycle) {
        recordIntegrity(index, `${provenance} segment가 존재하지 않는 cycle ${segment.logical_cycle_id}을 가리킵니다.`);
        return;
      }
      const sequenceValues = [segment.project_cycle_sequence, segment.session_work_sequence, segment.cycle_segment_sequence];
      if (sequenceValues.some((value) => !validSequence(value))) {
        recordIntegrity(index, `${provenance} segment sequence evidence가 올바르지 않습니다.`);
      }
      const projectCycleSequence = sequenceNumber(segment.project_cycle_sequence);
      const sessionWorkSequence = sequenceNumber(segment.session_work_sequence);
      const cycleSegmentSequence = sequenceNumber(segment.cycle_segment_sequence);
      const inputKey = reportInputKey(segment.input_identity);
      if (!inputKey) recordIntegrity(index, `${provenance}의 report input identity가 올바르지 않습니다.`);
      const identityKind = segment.input_identity && segment.input_identity.kind;
      const firstClassId = identityKind === "first-class-segment"
        ? segment.input_identity.segment_id
        : null;
      if (segment.input_identity && segment.input_identity.kind === "legacy-range" && segment.input_identity.cycle_id !== segment.logical_cycle_id) {
        recordIntegrity(index, `${provenance}의 legacy input cycle이 segment cycle과 다릅니다.`);
      }
      let candidates = [];
      if (identityKind === "first-class-segment" && nonemptyString(firstClassId)) {
        const declared = index.segmentsById.get(firstClassId);
        if (declared) candidates = [declared];
      } else if (identityKind === "legacy-range" && physicalSession) {
        candidates = cycle.segments.filter((declared) =>
          declared.session === physicalSession &&
          declared.sessionWorkSequence === sessionWorkSequence &&
          declared.cycleSegmentSequence === cycleSegmentSequence
        );
      }
      if (candidates.length !== 1) {
        recordIntegrity(index, `${provenance}의 physical segment가 roadmap exact-one counterpart를 갖지 않습니다.`);
        return;
      }
      const declared = candidates[0];
      if (declared.cycle !== cycle || declared.session !== physicalSession || projectCycleSequence !== cycle.sequence || declared.sessionWorkSequence !== sessionWorkSequence || declared.cycleSegmentSequence !== cycleSegmentSequence || (firstClassId && firstClassId !== declared.id)) {
        recordIntegrity(index, `${provenance}의 physical/roadmap segment identity가 exact match하지 않습니다.`);
      }
      const entrance = segment.entrance;
      const physicalPredecessor = entrance && entrance.kind === "origin"
        ? null
        : entrance && entrance.kind === "continued-from" && nonemptyString(entrance.segment_id)
          ? entrance.segment_id
          : undefined;
      if (physicalPredecessor === undefined || physicalPredecessor !== declared.continuedFromSegmentId) {
        recordIntegrity(index, `${provenance}의 continuation entrance가 roadmap과 exact match하지 않습니다.`);
      }
      const expectedSuccessor = index.successorMap.get(declared.id) || null;
      const physicalExit = segment.exit;
      if (physicalExit && physicalExit.kind === "continues-to" && nonemptyString(physicalExit.segment_id)) {
        if (!expectedSuccessor || physicalExit.segment_id !== expectedSuccessor.id) {
          recordIntegrity(index, `${provenance}의 continuation exit가 roadmap과 exact match하지 않습니다.`);
        }
      } else if (!physicalExit || !["in-progress", "incomplete", "stage9-snapshot-cutoff"].includes(physicalExit.kind) || expectedSuccessor) {
        recordIntegrity(index, `${provenance}의 terminal exit가 roadmap successor와 exact match하지 않습니다.`);
      }
      if (declared.physical) {
        recordIntegrity(index, `${provenance}의 roadmap segment ${declared.id}에 physical data가 중복됩니다.`);
      } else {
        declared.physical = segment;
        declared.physicalProvenance = provenance;
      }
      declared.stages = decodedStages(segment, `${provenance}.segment`, index);
      for (const decoded of declared.stages) {
        if (!cycle.stageMaps.has(decoded.stage)) cycle.stageMaps.set(decoded.stage, new Map());
        const stageMap = cycle.stageMaps.get(decoded.stage);
        for (const attempt of decoded.attempts) {
          if (!isPreC15Attempt(attempt)) validateNativeAttemptShape(attempt, decoded.stage, `${provenance}.segment.Stage ${decoded.stage}.attempt ${attempt.sequence}`, index);
          if (!stageMap.has(attempt.sequence)) {
            stageMap.set(attempt.sequence, {
              cycle,
              stage: decoded.stage,
              sequence: attempt.sequence,
              fragments: [],
              issues: [],
              mode: null,
              primary: null,
            });
          }
          physicalOrdinal += 1;
          stageMap.get(attempt.sequence).fragments.push({
            ordinal: physicalOrdinal,
            cycleId: cycle.id,
            reportInputKey: inputKey,
            stage: decoded.stage,
            sequence: attempt.sequence,
            segment,
            provenance,
            attempt,
          });
        }
      }
    }
    for (const [ordinal, sessionData] of requiredArray(data, "sessions", "sessions", index).entries()) {
      if (!isRecord(sessionData) || !validSequence(sessionData.project_session_sequence)) {
        recordIntegrity(index, `sessions[${ordinal}]의 project sequence evidence가 올바르지 않습니다.`);
      }
      const sessionSequence = sequenceNumber(sessionData && sessionData.project_session_sequence);
      const physicalSession = sessionSequence ? index.sessionsBySequence.get(sessionSequence) : null;
      if (!physicalSession || !nonemptyString(sessionData && sessionData.session_id) || sessionData.session_id !== physicalSession.runtimeSessionId) {
        recordIntegrity(index, `sessions[${ordinal}]가 roadmap session identity와 exact match하지 않습니다.`);
      }
      const provenance = `정식 session ${sessionSequence || ordinal + 1}`;
      for (const segment of requiredArray(sessionData, "segments", `sessions[${ordinal}].segments`, index)) {
        collect(segment, provenance, physicalSession || null);
      }
    }
    for (const [ordinal, group] of requiredArray(data, "unsequenced_legacy", "unsequenced_legacy", index).entries()) {
      const provenance = text(group && group.label, `레거시 그룹 ${ordinal + 1}`);
      for (const segment of requiredArray(group, "segments", `unsequenced_legacy[${ordinal}].segments`, index)) {
        collect(segment, provenance, null);
      }
    }
    for (const cycle of index.cycles) {
      cycle.stages = [];
      for (let number = 1; number <= 8; number += 1) {
        const attempts = cycle.stageMaps.has(number)
          ? [...cycle.stageMaps.get(number).values()].sort((left, right) => left.sequence - right.sequence)
          : [];
        attempts.forEach((attempt) => finalizeAttempt(index, attempt));
        cycle.stages.push({ stage: number, attempts });
      }
      if (!legacyMode) {
        for (const logicalAttempt of cycle.stages[6].attempts) {
          const bases = logicalAttempt.primary && logicalAttempt.primary.code_changes && logicalAttempt.primary.code_changes.correction_bases;
          values(bases).forEach((basis) => {
            if (basis.kind !== "transition-finding" && !resolveCorrectionBasis(cycle, basis)) recordIntegrity(index, `Stage 7 시도 ${logicalAttempt.sequence} correction basis가 source와 exact match하지 않습니다.`, logicalAttempt);
          });
        }
      }
      index.searchEntries.push({
        label: cycleLabel(cycle),
        href: `#cycle/${cycle.sequence}`,
        searchText: [`작업싸이클 ${cycle.sequence}`, cycle.title || ""].join(" ").toLocaleLowerCase(),
      });
    }
    for (const session of index.sessions) {
      index.searchEntries.push({
        label: `세션 ${session.sequence}`,
        href: `#session/${session.sequence}`,
        searchText: `session ${session.sequence}`.toLocaleLowerCase(),
      });
    }
    return index;
  }

  function selectTriggeringCycle(index, boundary) {
    const id = boundary && boundary.triggering_cycle_id;
    if (typeof id !== "string") {
      return { cycle: null, error: "Stage 9 boundary에 triggering cycle id가 없습니다." };
    }
    const cycle = index.cyclesById.get(id);
    return cycle
      ? { cycle, error: null }
      : {
          cycle: null,
          error:
            "Stage 9 boundary와 roadmap cycle이 exact match하지 않습니다. 마지막 item이나 timestamp로 대체하지 않았습니다.",
        };
  }

  function exactAttempt(cycle, stageNumber, sequence) {
    if (!positiveInteger(sequence) || !cycle.stages || !cycle.stages[stageNumber - 1]) return null;
    const logical = cycle.stages[stageNumber - 1].attempts.find((attempt) => attempt.sequence === sequence);
    return logical && logical.primary ? logical.primary : null;
  }

  function resolveCorrectionBasis(cycle, basis) {
    if (!isRecord(basis)) return null;
    if (basis.kind === "transition-finding") {
      for (const stage of values(cycle.stages)) {
        for (const logical of values(stage.attempts)) {
          const decisions = values(logical.primary?.orchestra_decisions);
          if (decisions.some(decision => decision.source_reference?.record_id === basis.transition_record_id
            && decision.source_reference?.record_order === basis.transition_order
            && decision.source_reference?.payload_sha256 === basis.transition_payload_sha256)) {
            return { stage: stage.stage, sequence: logical.sequence };
          }
        }
      }
      return null; // A Stage 9/10 discovery can be outside the bounded Stage 1–8 display.
    }
    if (basis.kind === "stage6-finding" || basis.kind === "stage6-no-findings") {
      const attempt = exactAttempt(cycle, 6, basis.review_attempt_sequence);
      const review = attempt && attempt.review_findings;
      if (!isRecord(review) || !validReference(review.source_reference) || review.source_reference.record_id !== basis.review_return_record_id) return null;
      const findings = values(review.findings);
      if (basis.kind === "stage6-no-findings") {
        return review.outcome === "no-findings" && findings.length === 0 ? { stage: 6, sequence: basis.review_attempt_sequence } : null;
      }
      const matches = findings.map((finding, index) => ({ finding, index })).filter(({ finding }) => finding.finding_id === basis.finding_id);
      return review.outcome === "findings" && matches.length === 1
        ? { stage: 6, sequence: basis.review_attempt_sequence, findingIndex: matches[0].index }
        : null;
    }
    if (basis.kind === "stage8-verification") {
      const attempt = exactAttempt(cycle, 8, basis.verification_attempt_sequence);
      const returned = attempt && attempt.orchestration_exchange && attempt.orchestration_exchange.agent_return;
      const reference = returned && (returned.reference || returned.source_reference);
      return isRecord(attempt && attempt.stage8_check_matrix) && isRecord(returned) && returned.availability === "observed" && validReference(reference) && reference.record_id === basis.verification_return_record_id
        ? { stage: 8, sequence: basis.verification_attempt_sequence }
        : null;
    }
    return null;
  }

  function cycleLabel(cycle) {
    const prefix = `작업싸이클 ${cycle.sequence}`;
    if (!nonemptyString(cycle.title)) return `${prefix} - 제목 확인 불가`;
    return cycle.title === prefix || cycle.title.startsWith(`${prefix} -`)
      ? cycle.title
      : `${prefix} - ${cycle.title}`;
  }

  function stage1ThroughStage8StatusLabel(cycle) {
    const status = cycle.roadmap.stage1_through_stage8_status;
    return stage1ThroughStage8Statuses[status] || "확인 불가";
  }

  function validateCycleProgress(index, cycle, value) {
    if (!isRecord(value) || value.schema !== "xavi-operational-cycle-progress-v1"
      || value.project_id !== index.data.project_id || value.logical_cycle_id !== cycle.id
      || value.project_cycle_sequence !== cycle.sequence || !validReference(value.canonical_cutoff)
      || !Object.hasOwn(stage1ThroughStage8Statuses, value.development_status)
      || !["published", "not-published"].includes(value.report_status)
      || !["final-close", "user-terminated", "nonterminal", "early-terminated"].includes(value.terminal_status)
      || !Array.isArray(value.stages) || value.stages.length !== 8) {
      throw new Error("선택한 회차와 진행 정보의 소속 또는 형식이 다릅니다.");
    }
    value.stages.forEach((stage, index) => {
      if (!isRecord(stage) || stage.stage !== index + 1 || !Array.isArray(stage.attempts)) throw new Error("단계 정보가 올바르지 않습니다.");
      stage.attempts.forEach((attempt, position) => {
        const previous = stage.attempts[position - 1];
        if (!positiveInteger(attempt.attempt_sequence) || (previous && previous.attempt_sequence >= attempt.attempt_sequence)
          || typeof attempt.accepted !== "boolean" || (attempt.accepted && !validReference(attempt.source_reference))
          || !["observed", "not-observed"].includes(attempt.return_status)
          || (attempt.return_status === "observed" && !validReference(attempt.return_reference))
          || (attempt.changed_files !== null && (!Array.isArray(attempt.changed_files)
            || !attempt.changed_files.every(nonemptyString) || attempt.changed_file_count !== attempt.changed_files.length))) {
          throw new Error("단계의 반환·채택·변경 근거가 올바르지 않습니다.");
        }
        const matrix = attempt.stage8_matrix_result;
        if (matrix !== null && (stage.stage !== 8 || !isRecord(matrix) || !Object.hasOwn(matrixOutcomeLabels, matrix.outcome)
          || !Array.isArray(matrix.rows) || !matrix.rows.length
          || !matrix.rows.every((row) => nonemptyString(row.check_id) && Object.hasOwn(checkLabels, row.state)))) {
          throw new Error("검사 결과가 올바르지 않습니다.");
        }
      });
    });
    return value;
  }

  function requestCycleProgress(cycles, routeToken) {
    const index = state.index;
    const pending = cycles.filter((cycle) => !cycle.progress && !cycle.progressError);
    if (!pending.length) return;
    Promise.allSettled(pending.map((cycle) => {
      if (!cycle.progressRequest) {
        cycle.progressRequest = fetch(`/api/operations/cycles/${encodeURIComponent(cycle.id)}/progress.json`, {
          headers: { Accept: "application/json" }, cache: "no-store",
        }).then((response) => {
          if (!response.ok) throw new Error(`진행 정보를 읽지 못했습니다 (HTTP ${response.status}).`);
          return response.json();
        }).then((value) => {
          cycle.progress = validateCycleProgress(index, cycle, value);
        }).catch((cause) => { cycle.progressError = cause.message; });
      }
      return cycle.progressRequest;
    })).then(() => {
      if (state.index === index && state.routeToken === routeToken) applyRoute(false);
    });
  }

  function renderCycleProgress(parent, cycle, stageNumber = null) {
    const section = add(parent, "section", "cycle-card");
    add(section, "h3", null, "조회한 개발 진행");
    const progress = cycle.progress;
    if (!progress) add(section, "p", null, cycle.progressError || (cycle.progressRequest ? "진행 정보를 읽는 중입니다." : "진행 정보는 아래 버튼으로 조회할 수 있습니다."));
    else {
      add(section, "p", null, `개발 ${stage1ThroughStage8Statuses[progress.development_status]} · 보고서 ${progress.report_status === "published" ? "발행" : "미발행"} · ${progress.terminal_status === "nonterminal" ? "진행 중" : progress.terminal_status === "early-terminated" ? "계획 변경으로 조기 종료" : "회차 종료"}`);
      add(section, "p", "detail-notice", "아래 내용은 저장된 개발·검사 기록입니다.");
      for (const stage of progress.stages.filter((stage) => stageNumber === null ? [5, 8].includes(stage.stage) : stage.stage === stageNumber)) {
        add(section, "h4", null, stageTitle(stage.stage));
        if (!stage.attempts.length) add(section, "p", null, "아직 이 단계의 수행 기록이 없습니다.");
        for (const attempt of stage.attempts) {
          add(section, "p", null, attempt.accepted ? "오케스트라가 결과를 채택했습니다." : attempt.return_status === "observed" ? "담당자가 결과를 반환했고 오케스트라의 판정을 기다립니다." : "담당자의 결과 반환이 확인되지 않았습니다.");
          if (attempt.changed_files !== null) {
            add(section, "p", null, `${attempt.changed_file_count}개 파일 변경`);
            const files = add(section, "details");
            add(files, "summary", null, "변경 파일 보기");
            const list = add(files, "ul");
            attempt.changed_files.forEach((path) => add(list, "li", null, path));
          } else if (attempt.unavailable_reason) add(section, "p", null, attempt.unavailable_reason);
          if (attempt.stage8_matrix_result) renderStage8Matrix(section, attempt.stage8_matrix_result);
        }
      }
    }
    const refresh = add(section, "button", null, "진행 정보 다시 읽기");
    refresh.type = "button";
    refresh.disabled = Boolean(cycle.progressRequest && !progress && !cycle.progressError);
    refresh.addEventListener("click", () => {
      cycle.progress = null; cycle.progressError = null; cycle.progressRequest = null;
      requestCycleProgress([cycle], state.routeToken + 1);
      applyRoute(false);
    });
  }

  const tokenCounters = ["input_tokens", "cached_input_tokens", "cache_write_input_tokens", "output_tokens", "reasoning_output_tokens", "total_tokens"];
  const tokenRoles = { planning: "계획", codegen: "구현·수정", review: "검수", test: "검사", "cycle-report": "보고" };
  const tokenReasons = {
    "query-failed": "사용량 조회에 실패했습니다. 다시 읽기를 시도해 주세요.",
    "query-pending": "일부 사용량을 읽는 중입니다.",
    "source-unavailable": "필요한 원본 기록을 읽을 수 없습니다.",
    "source-ambiguous": "사용량을 하나의 대상에 정확히 연결할 수 없습니다.",
    "source-unsafe-or-changed": "조회 중 원본이 변경됐거나 동일한 원본인지 확인할 수 없습니다.",
    "unsupported-consumed-grammar": "현재 지원하는 기록 형식으로 해석할 수 없습니다.",
    "malformed-or-ordinal": "원본 기록의 형식 또는 순서를 확인할 수 없습니다.",
    "turn-boundary-unavailable": "선택한 실행의 시작·종료 경계를 확인할 수 없습니다.",
    "exact-checkpoint-unavailable": "정확한 누적 사용량 기준점이 없습니다.",
    "selected-spawn-unavailable": "담당 생성 기록을 정확히 연결할 수 없습니다.",
    "selected-child-unavailable": "선택한 담당의 기록이 완전하지 않습니다.",
    "completion-proof-unavailable": "선택한 실행의 완료 근거가 부족합니다.",
    "canonical-runtime-join-unavailable": "작업 기록과 실제 실행의 소속을 확인할 수 없습니다.",
    "counter-decreased-or-overflow": "누적 사용량의 증분을 정확히 계산할 수 없습니다.",
    "conflicting-usage-evidence": "응답별 사용량과 누적 기록이 서로 일치하지 않습니다.",
    "aggregation-basis-mismatch": "사용량을 합산할 공통 집계 기준이 없습니다.",
  };

  function validateUsage(usage) {
    if (!isRecord(usage) || !tokenCounters.every((key) => nonnegativeInteger(usage[key]))
      || usage.input_tokens + usage.output_tokens !== usage.total_tokens
      || usage.cached_input_tokens > usage.input_tokens || usage.cache_write_input_tokens > usage.input_tokens
      || usage.reasoning_output_tokens > usage.output_tokens) throw new Error("사용량 수치를 확인할 수 없습니다.");
  }

  function validateTokenAvailability(value) {
    if (!isRecord(value)) throw new Error("사용량 응답 형식이 올바르지 않습니다.");
    if (value.kind === "Exact" && value.aggregation_basis === "provided-turn-total") validateUsage(value.usage);
    else if (value.kind === "Unavailable" && nonemptyString(value.reason_code) && !Object.hasOwn(value, "usage")) {
      if (value.known_usage !== undefined) validateUsage(value.known_usage);
    } else throw new Error("사용량의 범위 또는 집계 기준을 확인할 수 없습니다.");
  }

  function validateOperationalTokens(index, target, kind, value) {
    if (!isRecord(value) || value.schema !== "xavi-operational-token-usage-v4"
      || value.project_id !== index.data.project_id || value.scope?.kind !== kind
      || !nonnegativeInteger(value.observed_at_unix_ms)
      || (kind === "segment" ? value.scope.segment_id !== target.id : value.scope.logical_cycle_id !== target.id)
      || !Array.isArray(value.roles) || !Array.isArray(value.parts)) throw new Error("선택한 작업과 사용량 응답의 소속이 다릅니다.");
    if (kind === "segment" && (value.logical_cycle_id !== target.cycle.id
      || value.project_session_sequence !== target.session.sequence)) throw new Error("실행 구간의 소속이 다릅니다.");
    validateTokenAvailability(value[kind]?.availability);
    validateTokenAvailability(value.orchestra?.availability);
    const roles = new Set();
    for (const role of value.roles) {
      if (!Object.hasOwn(tokenRoles, role.role) || roles.has(role.role)) throw new Error("담당 역할을 확인할 수 없습니다.");
      roles.add(role.role);
      validateTokenAvailability(role.availability);
    }
    for (const part of value.parts) {
      if (!positiveInteger(part.sequence) || !positiveInteger(part.project_session_sequence)) throw new Error("수행 구간을 확인할 수 없습니다.");
      validateTokenAvailability(part.availability);
    }
    return value;
  }

  function tokenSources(target, kind) {
    if (kind === "session") return target.occurrences.flatMap((occurrence) => occurrence.segments);
    if (kind === "cycle" || kind === "occurrence") return target.segments;
    return [target];
  }

  function requestOperationalTokens(targets) {
    const index = state.index;
    const sources = new Set(targets.flatMap(([target, kind]) => tokenSources(target, kind)));
    const requests = [...sources].map((target) => {
      if (target.tokenRequest) return target.tokenRequest;
      if (target.tokenUsage || target.tokenError) return Promise.resolve();
      const request = fetch(`/api/operations/segments/${encodeURIComponent(target.id)}/token-usage.json`, {
        headers: { Accept: "application/json" }, cache: "no-store",
      }).then((response) => {
        if (!response.ok) throw new Error("사용량을 읽을 수 없습니다. 다시 읽기를 시도해 주세요.");
        return response.json();
      }).then((value) => {
        if (state.index === index) target.tokenUsage = validateOperationalTokens(index, target, "segment", value);
      }).catch(() => {
        if (state.index === index) target.tokenError = "사용량 응답을 확인할 수 없습니다. 다시 읽기를 시도해 주세요.";
      }).finally(() => {
        if (state.index !== index || target.tokenRequest !== request) return;
        target.tokenRequest = null;
        updateTokenViews();
      });
      target.tokenRequest = request;
      return request;
    });
    updateTokenViews();
    return Promise.allSettled(requests);
  }

  function refreshOperationalTokens(target, kind) {
    for (const source of tokenSources(target, kind)) {
      if (!source.tokenRequest) { source.tokenUsage = null; source.tokenError = null; }
    }
    return requestOperationalTokens([[target, kind]]);
  }

  function sumTokenAvailability(parts) {
    const usage = Object.fromEntries(tokenCounters.map((key) => [key, 0]));
    let known = parts.length === 0;
    let reason = null;
    for (const part of parts) {
      if (part.kind !== "Exact") reason ||= part.reason_code;
      const value = part.kind === "Exact" ? part.usage : part.known_usage;
      if (!value) continue;
      const next = Object.fromEntries(tokenCounters.map((key) => [key, usage[key] + value[key]]));
      if (!tokenCounters.every((key) => nonnegativeInteger(next[key]))) {
        reason = "counter-decreased-or-overflow";
        continue;
      }
      Object.assign(usage, next);
      known = true;
    }
    return reason ? { kind: "Unavailable", reason_code: reason, ...(known ? { known_usage: usage } : {}) }
      : { kind: "Exact", aggregation_basis: "provided-turn-total", usage };
  }

  function operationalTokenState(target, kind) {
    if (kind === "segment") return target;
    const sources = tokenSources(target, kind);
    const observations = sources.map((source) => source.tokenUsage);
    const observedTimes = observations.filter(Boolean).map((value) => value.observed_at_unix_ms);
    const combined = (select) => sumTokenAvailability(observations.map((value, i) => value ? select(value)
      : { kind: "Unavailable", reason_code: sources[i].tokenError ? "query-failed" : sources[i].tokenRequest ? "query-pending" : "source-unavailable" }));
    return {
      tokenRequest: sources.some((source) => source.tokenRequest),
      tokenUsage: {
        observed_at_unix_ms: observedTimes.length ? Math.min(...observedTimes) : null,
        [kind]: { availability: combined((value) => value.segment.availability) },
        orchestra: { availability: combined((value) => value.orchestra.availability) },
        roles: Object.keys(tokenRoles).map((role) => ({ role, availability: combined((value) =>
          value.roles.find((item) => item.role === role)?.availability || sumTokenAvailability([])) })),
        parts: observations.filter(Boolean).flatMap((value) => value.parts),
      },
    };
  }

  function tokenSummary(availability) {
    const usage = availability.kind === "Exact" ? availability.usage : availability.known_usage;
    if (!usage) return availability.reason_code === "query-failed" ? "조회 실패" : availability.reason_code === "query-pending" ? "읽는 중" : "확인 불가";
    return `총 ${usage.total_tokens.toLocaleString("ko-KR")} 토큰 · 그중 캐시 입력 ${usage.cached_input_tokens.toLocaleString("ko-KR")} 토큰${availability.kind === "Exact" ? "" : " · 확인된 일부 합계"}`;
  }

  function updateSidebarTokens() {
    for (const { target, kind, label, refresh } of state.sidebarTokens?.values() || []) {
      const status = operationalTokenState(target, kind);
      const availability = status.tokenUsage?.[kind].availability;
      const prefix = kind === "session" ? "이 보고서의 세션 합계" : "이 세션 사용량";
      label.textContent = `${prefix} · ${availability ? tokenSummary(availability) : "확인 불가"}${status.tokenRequest ? " · 읽는 중" : ""}`;
      refresh.disabled = Boolean(status.tokenRequest);
    }
  }

  function updateTokenViews() {
    updateSidebarTokens();
    for (const [section, update] of state.tokenViews || []) {
      if (!section.isConnected) state.tokenViews.delete(section);
      else update();
    }
  }

  function renderTokenAvailability(parent, label, availability) {
    add(parent, "h4", null, label);
    add(parent, "p", "status-badge", tokenSummary(availability));
    if (availability.kind === "Unavailable") add(parent, "p", "token-unavailable", tokenReasons[availability.reason_code] || "일부 사용량을 확인할 수 없습니다.");
    const usage = availability.kind === "Exact" ? availability.usage : availability.known_usage;
    if (!usage) return;
    renderFacts(parent, "facts token-facts", [
      ["입력 · 캐시 포함", usage.input_tokens.toLocaleString("ko-KR")],
      ["출력 · 추론 포함", usage.output_tokens.toLocaleString("ko-KR")],
      ["캐시 입력", usage.cached_input_tokens.toLocaleString("ko-KR")],
    ]);
  }

  function renderTokenPart(parent, part, label) {
    renderTokenAvailability(parent, label, part.availability);
    const context = part.context;
    if (!isRecord(context) || !positiveInteger(context.first_record_order)
      || !positiveInteger(context.last_record_order) || !positiveInteger(context.cutoff_order)
      || context.first_record_order > context.last_record_order || context.last_record_order > context.cutoff_order
      || !Array.isArray(context.stages) || !context.stages.length
      || !context.stages.every(stage => positiveInteger(stage) && stage <= 10)) {
      add(parent, "p", "detail-notice", "실행 구간의 시작 이유·정식 기록 범위는 미확인입니다.");
      return;
    }
    const origins = { "user-request": "사용자 요청", "approval-or-correction-input": "사용자 승인·정정 입력",
      "user-approval": "사용자 승인", "user-input": "후속 사용자 입력", "root-recovery": "중단 뒤 root 복구" };
    const endings = { PlanReadyForApproval: "계획 승인 대기", FinalCloseReady: "최종 종료 판단",
      AcceptedForReport: "보고 단계 진입", AcceptedIncompleteForReport: "미완료 결과 보고",
      OperationalFailureTerminated: "Ody 오류 종료", UserTermination: "사용자 종료" };
    add(parent, "p", "detail-notice", `시작 근거: ${origins[context.start_reason] || "미확인"}. 정식 기록의 단계: ${context.stages.map(stage => `Stage ${stage}`).join(", ")}. 마지막 확인: ${endings[context.last_event] || "정식 기록"}.`);
    const evidence = add(parent, "details");
    add(evidence, "summary", null, "실행 구간 근거");
    add(evidence, "p", null, `정식 기록 #${context.first_record_order}~#${context.last_record_order}; 조회 기준 #${context.cutoff_order}. 원래 root 실행과 연결된 담당의 사용량을 포함합니다. 프로그램 실행 시간이나 검사 차수를 뜻하지 않습니다.`);
    if (typeof context.first_record_id === "string" && typeof context.last_record_id === "string") {
      add(evidence, "p", null, `첫 근거: ${context.first_record_id} · 마지막 근거: ${context.last_record_id}`);
    }
  }

  function renderOperationalTokens(parent, target, kind) {
    const section = add(parent, "section", "cycle-card token-card");
    add(section, "h3", null, "토큰 사용량");
    add(section, "p", "detail-notice", kind === "session"
      ? "이 보고서에 표시된 세션별 작업싸이클 사용량의 합계입니다."
      : "선택한 실행 구간의 제공 누계를 합산합니다. 실행 구간은 root의 턴과 연결된 담당의 묶음이며 검사 차수가 아닙니다. 캐시 입력과 추론 출력은 각각 입력과 출력에 포함됩니다.");
    const body = add(section, "div", "token-values");
    const details = kind === "cycle" || kind === "occurrence" ? add(section, "details") : null;
    if (details) add(details, "summary", null, "오케스트라·역할별 사용량");
    const roles = details && add(details, "div");
    const refresh = add(section, "button", null, "사용량 다시 읽기");
    refresh.type = "button";
    refresh.addEventListener("click", () => refreshOperationalTokens(target, kind));
    function update() {
      const status = operationalTokenState(target, kind);
      const value = status.tokenUsage;
      body.replaceChildren();
      if (status.tokenRequest) add(body, "p", "token-loading", "사용량을 읽는 중입니다.");
      if (value) {
        renderTokenAvailability(body, kind === "session" ? `세션 ${target.sequence} 합계`
          : kind === "occurrence" ? "이 세션의 회차 합계" : "회차 전체 합계", value[kind].availability);
        if (value.observed_at_unix_ms !== null) add(body, "p", "detail-notice", `조회 시점: ${new Date(value.observed_at_unix_ms).toLocaleString("ko-KR")}`);
        if (kind === "cycle") {
          for (const occurrence of target.occurrences) {
            const portion = operationalTokenState(occurrence, "occurrence").tokenUsage;
            renderTokenAvailability(body, `세션 ${occurrence.session.sequence}분`, portion.occurrence.availability);
            portion.parts.forEach((part, i) => renderTokenPart(body, part, `Session ${occurrence.session.sequence} · 실행 구간 ${i + 1}`));
          }
        }
        if (kind === "occurrence") {
          value.parts.forEach((part, i) => renderTokenPart(body, part, `실행 구간 ${i + 1}`));
        }
        if (roles) {
          roles.replaceChildren();
          renderTokenAvailability(roles, "오케스트라", value.orchestra.availability);
          value.roles.forEach((role) => renderTokenAvailability(roles, tokenRoles[role.role], role.availability));
        }
      } else add(body, "p", "token-unavailable", status.tokenError || "사용량 확인 불가");
      refresh.disabled = Boolean(status.tokenRequest);
    }
    state.tokenViews.set(section, update);
    update();
  }

  function focusHeading(heading) {
    if (!heading) return;
    heading.focus();
    heading.scrollIntoView({ block: "start" });
  }

  function focusableHeading(parent, tag, textValue, id = null) {
    const heading = add(parent, tag, null, textValue);
    if (id) heading.id = id;
    heading.tabIndex = -1;
    return heading;
  }

  function routeAnchor(parent, label, href, className = null, cycleSequence = null) {
    const link = add(parent, "a", className, label);
    link.href = href;
    link.dataset.route = href;
    if (positiveInteger(cycleSequence)) link.dataset.cycleSequence = String(cycleSequence);
    return link;
  }

  function parseRoute(hash) {
    if (hash === "#project") return { kind: "project" };
    let match = /^#session\/([1-9][0-9]*)$/.exec(hash);
    if (match && positiveInteger(Number(match[1]))) return { kind: "session", sessionSequence: Number(match[1]) };
    match = /^#cycle\/([1-9][0-9]*)$/.exec(hash);
    if (match && positiveInteger(Number(match[1]))) return { kind: "cycle", cycleSequence: Number(match[1]) };
    match = /^#cycle\/([1-9][0-9]*)\/stage\/([1-8])$/.exec(hash);
    if (match && positiveInteger(Number(match[1]))) return { kind: "stage", cycleSequence: Number(match[1]), stageNumber: Number(match[2]) };
    return { kind: "invalid", raw: hash };
  }

  function updateRouteCurrent(route) {
    const activeHash = window.location.hash;
    root.querySelectorAll("a[data-route]").forEach((link) => {
      if (link.dataset.route === activeHash) {
        link.setAttribute("aria-current", "page");
      } else if (route.kind === "stage" && link.dataset.cycleSequence === String(route.cycleSequence)) {
        link.setAttribute("aria-current", "location");
      } else {
        link.removeAttribute("aria-current");
      }
    });
  }

  function renderTopMenu(currentState) {
    const menu = node("nav", "view-switcher");
    menu.setAttribute("aria-label", "주요 보고서 경로");
    routeAnchor(menu, "Project 전체", "#project", "view-link");
    const latestSession = currentState.index.sessions[currentState.index.sessions.length - 1];
    if (latestSession) routeAnchor(menu, `세션 ${latestSession.sequence}`, `#session/${latestSession.sequence}`, "view-link");
    routeAnchor(menu, cycleLabel(currentState.triggeringCycle), `#cycle/${currentState.triggeringCycle.sequence}`, "view-link", currentState.triggeringCycle.sequence);
    return menu;
  }

  function validFrontend(frontend) {
    return isRecord(frontend) && ["asset_version", "shell_sha256", "styles_sha256", "script_sha256"].every((key) => sha256(frontend[key]));
  }

  function validAnchor(anchor) {
    return isRecord(anchor) && nonemptyString(anchor.record_id) && positiveInteger(anchor.cycle_order) &&
      sha256(anchor.envelope_sha256) && sha256(anchor.after_state_sha256) &&
      positiveInteger(anchor.prefix_digest_version) && sha256(anchor.prefix_sha256);
  }

  function validPublicationReference(reference) {
    const artifacts = reference && reference.artifact_set_v1_compatibility;
    return Boolean(isRecord(reference) && publicationId.test(reference.publication_id) &&
      positiveInteger(reference.renderer_format_version) && isRecord(artifacts) &&
      ["index_or_fixed_shell_sha256", "manifest_or_report_data_sha256", "bundled_or_fixed_styles_sha256", "bundled_or_fixed_script_sha256", "asset_version", "aggregate_sha256"].every((key) => sha256(artifacts[key])) &&
      validAnchor(reference.report_close_anchor) && sha256(reference.input_snapshot_sha256));
  }

  function validPublication(publication) {
    if (!isRecord(publication)) return false;
    if (publication.availability === "not-published-at-cutoff") return publication.reference === null;
    if (publication.availability === "available") return validPublicationReference(publication.reference);
    return publication.availability === "unavailable" && validPublicationReference(publication.reference) && nonemptyString(publication.reason);
  }

  function renderSidebar(index, currentState) {
    const aside = node("aside", "report-sidebar");
    currentState.sidebarTokens = new Map();
    function addUsage(parent, target, kind) {
      const row = add(parent, "div", "sidebar-token");
      const label = add(row, "span");
      const refresh = add(row, "button", null, "↻");
      refresh.type = "button";
      refresh.setAttribute("aria-label", `${kind === "session" ? `세션 ${target.sequence}`
        : kind === "occurrence" ? `${cycleLabel(target.cycle)} 이 세션` : cycleLabel(target)} 사용량 다시 읽기`);
      refresh.addEventListener("click", () => refreshOperationalTokens(target, kind));
      currentState.sidebarTokens.set(row, { target, kind, label, refresh });
    }
    const details = add(aside, "details", "hierarchy-navigation");
    details.open = !window.matchMedia("(max-width: 1100px)").matches;
    add(details, "summary", null, "보고서 탐색");
    const nav = add(details, "nav");
    nav.setAttribute("aria-label", "Session, 작업싸이클, Stage 탐색");
    routeAnchor(nav, "Project 전체", "#project", "sidebar-page-link");
    const search = add(nav, "section", "report-search");
    const searchLabel = add(search, "label", null, "Session · 작업싸이클 검색");
    const searchInput = add(search, "input");
    searchInput.type = "search";
    searchInput.id = "report-search-input";
    searchInput.autocomplete = "off";
    searchLabel.htmlFor = searchInput.id;
    const searchResults = add(search, "ul", "search-results");
    searchResults.setAttribute("aria-live", "polite");
    function updateSearch() {
      searchResults.replaceChildren();
      const query = searchInput.value.trim().toLocaleLowerCase();
      if (!query) return;
      const matches = index.searchEntries.filter((entry) => entry.searchText.includes(query));
      if (matches.length === 0) {
        add(searchResults, "li", "summary-unavailable", "일치하는 Session 또는 작업싸이클 없음");
        return;
      }
      matches.forEach((entry) => {
        const item = add(searchResults, "li");
        routeAnchor(item, entry.label, entry.href);
      });
      updateRouteCurrent(currentState.route || { kind: "project" });
    }
    searchInput.addEventListener("input", updateSearch);
    add(nav, "h3", "sidebar-group-heading", "Project 관계");
    const sessionList = add(nav, "ol", "hierarchy-list");
    if (index.sessions.length === 0) add(sessionList, "li", "summary-unavailable", "기록 없음");
    for (const session of index.sessions) {
      const sessionItem = add(sessionList, "li");
      routeAnchor(sessionItem, `세션 ${session.sequence}`, `#session/${session.sequence}`);
      addUsage(sessionItem, session, "session");
      const cycles = add(sessionItem, "ol");
      for (const occurrence of session.occurrences) {
        const item = add(cycles, "li");
        routeAnchor(item, cycleLabel(occurrence.cycle), `#cycle/${occurrence.cycle.sequence}`, null, occurrence.cycle.sequence);
        addUsage(item, occurrence, "occurrence");
        const stages = add(item, "details", "sidebar-stages");
        add(stages, "summary", null, "Stage 목록");
        const list = add(stages, "ol");
        for (const stage of new Set(occurrenceStageAttempts(occurrence).map((attempt) => attempt.stage))) {
          routeAnchor(add(list, "li"), stageTitle(stage), `#cycle/${occurrence.cycle.sequence}/stage/${stage}`, null, occurrence.cycle.sequence);
        }
      }
    }
    updateSidebarTokens();
    return aside;
  }

  function fact(parent, label, value, mono = false) {
    add(parent, "dt", null, label);
    add(parent, "dd", mono ? "mono" : null, value);
  }

  function renderFacts(parent, className, entries) {
    const list = add(parent, "dl", className);
    for (const entry of entries) fact(list, ...entry);
    return list;
  }



  function presentationSection(parent, heading, count = null, className = "") {
    const section = add(parent, "details", `presentation-list-section ${className}`);
    section.open = false;
    const summary = add(section, "summary", "presentation-section-toggle");
    add(summary, "span", "presentation-section-title", heading);
    if (count !== null) add(summary, "span", "presentation-section-count", count);
    return section;
  }

  function renderStructuredPresentation(parent, data, showTitle, stageNumber = null) {
    if (showTitle) add(parent, "h4", "stage-one-line-summary", text(data.summary));
    add(parent, "p", "presentation-help", "항목을 누르면 내용을 펼치거나 접을 수 있습니다. Stage 표시는 보고 근거의 위치이며, 실제 수행 여부나 다음 실행 단계를 뜻하지 않습니다.");
    const labels = {
      feature: "신규 기능", fix: "기능 수정", test_infrastructure: "검사 기반 정비",
      investigation_documentation: "조사·문서", complete: "완료", partial: "부분 완료", incomplete: "미완료",
      resolved: "해결", unresolved: "미해결", confirmed: "원인 확인", hypothesis: "추정", unknown: "미확인",
      PASS: "통과", FAIL: "실패", UNRUN: "미실행", UNKNOWN: "미확인",
      new: "이번 실행", adopted: "과거 결과 채택", not_run: "실행하지 않음",
      high: "높음", normal: "보통", low: "낮음",
    };
    const sections = [
      ["수행한 작업", "work_items", [["분류", "category"], ["상태", "status"], ["변경", "change"], ["이유", "reason"], ["이전 동작", "before"], ["현재 동작", "after"], ["완료 범위", "completion"]]],
      ["발견한 문제와 처리", "issues", [["상태", "status"], ["발생 조건", "condition"], ["기대 동작", "expected"], ["실제 동작", "actual"], ["원인 판단", "certainty"], ["원인", "cause"], ["조치", "action"]]],
      ["검증 결과", "verification_items", [["결과", "result"], ["실행 구분", "execution"], ["집계 단위", "unit"], ["개수와 범위", "counts"], ["미도달·한계", "limitations"]]],
      ["남은 작업", "remaining_items", [["다음 행동", "next_action"], ["선행 조건", "prerequisite"], ["우선순위", "priority"], ["완료 조건", "completion_condition"]]],
      ["사용자가 유심히 확인할 사항", "user_review_items", [["중요한 이유", "reason"], ["근거·미확인", "evidence_and_limits"], ["필요한 확인·판단", "decision"], ["판단의 영향", "impact"]]],
    ];
    const enumFields = new Set(["category", "status", "certainty", "result", "execution", "priority"]);
    for (const [heading, key, fields] of sections) {
      const entries = values(data[key]);
      const history = key === "remaining_items" ? values(data.remaining_history) : [];
      const basis = key === "remaining_items" ? data.remaining_basis : null;
      const currentCount = basis && !basis.available ? "확인 불가" : `${entries.length}개`;
      const count = history.length ? `${currentCount} · 이전 기록 ${history.length}개` : currentCount;
      const section = presentationSection(parent, heading, count, key === "user_review_items" ? "user-review-section" : "");
      if (basis) {
        add(section, "h5", "remaining-basis", "마지막 보고 단계에 남긴 작업");
        add(section, "p", "presentation-help", basis.available
          ? "이 단계의 보고 시점에 남긴 내용입니다. 보고 이후의 완료 여부는 포함하지 않습니다."
          : "마지막 보고 단계에 목록형 설명이 없어 남은 작업을 확인할 수 없습니다.");
      } else if (key === "remaining_items") {
        add(section, "p", "presentation-help", "이 보고 단계 당시의 후속 계획입니다. 이후 단계에서 완료됐을 수 있으며, 표시된 Stage에서 실행하라는 뜻은 아닙니다.");
      }
      function renderItems(target, items) {
        const list = add(target, "ul", "presentation-items");
        for (const item of items) {
          const entry = add(list, "li", "presentation-item");
          add(entry, "h6", null, text(item.title));
          const sourceStage = item.report_stage || stageNumber;
          if (sourceStage) add(entry, "p", "presentation-origin", `보고 근거: ${stageTitle(sourceStage)}${item.report_attempt ? ` · 기록 ${item.report_attempt}` : ""}`);
          const status = item.result || item.status;
          if (status) add(entry, "p", ["FAIL", "UNRUN", "unresolved", "partial", "incomplete"].includes(status) ? "presentation-attention" : "presentation-status", labels[status] || status);
          renderFacts(entry, "facts presentation-item-facts", fields.map(([label, field]) => [label, enumFields.has(field) ? labels[item[field]] || text(item[field]) : text(item[field])]));
          if (values(item.source_record_ids).length) rawText(disclosure(entry, "근거 기록 ID"), item.source_record_ids.join("\n"));
        }
      }
      if (entries.length) renderItems(section, entries);
      else if (!basis || basis.available) {
        add(section, "p", "presentation-empty", key === "user_review_items" ? "별도 확인 요청 없음" : basis ? "마지막 보고 단계에서 남긴 항목 없음. 이전 항목이 모두 완료됐다는 뜻은 아닙니다." : "해당 항목 없음");
      }
      if (history.length) {
        const previous = disclosure(section, `이전 단계 당시의 후속 계획 (${history.length}개)`);
        add(previous, "p", "presentation-help", "당시 기록을 보존한 목록입니다. 현재 남은 작업으로 합산하지 않습니다.");
        renderItems(previous, history);
      }
    }
  }

  function renderPresentation(parent, presentation, stageNumber, showTitle = true) {
    if (!presentation || presentation.transformation_status !== "available" || !presentation.derived) {
      add(parent, "p", "summary-unavailable", "이 단계의 작업 설명이 기록되어 있지 않습니다.");
      return;
    }
    if (presentation.format === "xavi.developer-presentation.v4" && isRecord(presentation.structured)) {
      renderStructuredPresentation(parent, presentation.structured, showTitle, stageNumber);
      return;
    }
    const description = presentation.derived;
    if (showTitle) add(parent, "h4", "stage-one-line-summary", text(description.one_line_summary_ko));
    for (const [label, keys] of [
      ["배경 설명", ["rationale_ko"]],
      ["작업 요약", ["work_performed_ko"]],
      ["결과와 영향 요약", ["result_and_impact_ko"]],
      ["검증·남은 작업 요약", ["verification_ko", "remaining_and_next_ko"]],
    ]) {
      const field = presentationSection(parent, label);
      const content = add(field, "div", "presentation-legacy-content");
      for (const key of keys) add(content, "p", null, text(description[key]));
    }
    const review = presentationSection(parent, "사용자가 유심히 확인할 사항", null, "user-review-section");
    add(review, "p", "presentation-empty", "구형 보고서에 별도 항목 없음");
  }

  function rawText(parent, value) {
    const pre = add(parent, "pre", "evidence-source");
    pre.textContent = value; // Original code and evidence never pass through prose redaction or HTML.
    return pre;
  }

  function disclosure(parent, label, open = false) {
    const details = add(parent, "details", "stage-detail");
    add(details, "summary", null, label);
    details.open = open;
    return details;
  }

  function requestEvidence(cycle, reference) {
    if (!validReference(reference)) return Promise.reject(new Error("이 자료의 원본 참조가 없습니다."));
    const publication = cycle.roadmap.stage9_publication;
    const named = publication?.availability === "available" && validPublicationReference(publication.reference)
      ? publication.reference.publication_id : null;
    const pagePublication = /^\/publications\/(publication-v1-[0-9a-f]{64})/.exec(window.location.pathname)?.[1];
    const selection = named || (cycle === state.triggeringCycle && pagePublication) || "current";
    const key = `${selection}/${cycle.id}/${reference.record_order}.json`;
    const cache = state.evidenceRequests;
    if (!cache.has(key)) {
      cache.set(key, fetch(`/api/evidence/${key}`, { headers: { Accept: "application/json" }, cache: "no-store" })
        .then((response) => {
          if (!response.ok) throw new Error("이 게시본에 연결된 저장 원문을 읽을 수 없습니다.");
          return response.json();
        }).then(async (value) => {
          if (value.schema !== "xavi-report-evidence-v1" || value.cycle_id !== cycle.id || !sameReference(value.reference, reference)) {
            throw new Error("원문이 선택한 작업의 근거와 일치하지 않습니다.");
          }
          const bytes = typeof value.text === "string" ? new TextEncoder().encode(value.text)
            : typeof value.payload_hex === "string" && /^(?:[0-9a-f]{2})+$/.test(value.payload_hex)
              ? Uint8Array.from(value.payload_hex.match(/../g), byte => parseInt(byte, 16)) : null;
          if (!bytes) throw new Error("원본의 저장 형식을 확인할 수 없습니다.");
          const hash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), b => b.toString(16).padStart(2, "0")).join("");
          if (hash !== value.content_sha256 || (!value.filtered && hash !== reference.payload_sha256)) throw new Error("원문 내용의 해시가 일치하지 않습니다.");
          return value;
        }).catch((cause) => { cache.delete(key); throw cause; }));
    }
    return cache.get(key);
  }

  function sourceDisclosure(parent, label, cycle, evidence) {
    const details = disclosure(parent, label);
    let loaded = false;
    details.addEventListener("toggle", async () => {
      if (!details.open || loaded) return;
      loaded = true;
      const body = add(details, "div", "evidence-body");
      add(body, "p", "detail-notice", "저장 원문을 읽는 중입니다.");
      try {
        const value = await requestEvidence(cycle, evidence?.reference || evidence?.source_reference);
        body.replaceChildren();
        if (value.filtered) add(body, "p", "detail-notice", "전송 본문 제외 정책이 적용된 열람본입니다. 저장 원본은 보존됩니다.");
        if (typeof value.prompt === "string") {
          add(body, "p", "detail-notice", "등록된 전달 지시 원문입니다. 실제 호출 관측은 아래 전달 기록에서 확인할 수 있습니다.");
          rawText(body, value.prompt);
          storedSource(disclosure(body, "DB에 저장된 전체 원문"), value);
        } else storedSource(body, value);
        for (const artifact of values(value.artifacts)) {
          const file = disclosure(body, `검증 파일 · ${artifact.path}`);
          if (artifact.availability === "available") rawText(file, artifact.text);
          else add(file, "p", "summary-unavailable", text(artifact.reason));
        }
      } catch (cause) {
        body.replaceChildren();
        add(body, "p", "summary-unavailable", cause.message);
        const retry = add(body, "button", null, "다시 읽기");
        retry.type = "button";
        retry.addEventListener("click", () => { body.remove(); loaded = false; details.dispatchEvent(new Event("toggle")); });
      }
    });
    return details;
  }

  function storedSource(parent, value) {
    if (typeof value.text === "string") return rawText(parent, value.text);
    add(parent, "p", "detail-notice", "지시의 문맥·계약을 함께 보관한 바이너리 원본입니다. 해시를 대조한 그대로 내려받을 수 있습니다.");
    const button = add(parent, "button", null, "저장 원본 내려받기");
    button.type = "button";
    button.addEventListener("click", () => {
      const bytes = Uint8Array.from(value.payload_hex.match(/../g), byte => parseInt(byte, 16));
      const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
      const link = document.createElement("a");
      link.href = url; link.download = `source-${value.reference.record_order}.bin`;
      link.click(); URL.revokeObjectURL(url);
    });
  }

  function evidenceLink(parent, label, cycle, stage, sequence, target = {}) {
    const button = add(parent, "button", "evidence-link", label);
    button.type = "button";
    button.addEventListener("click", () => {
      state.evidenceFocus = { stage, sequence, ...target };
      const hash = `#cycle/${cycle.sequence}/stage/${stage}`;
      if (location.hash === hash) applyRoute(true); else location.hash = hash;
    });
    return button;
  }

  function renderAttemptEvidence(parent, cycle, attempt, stage) {
    const focused = state.evidenceFocus?.stage === stage && state.evidenceFocus.sequence === attempt.sequence;
    const details = disclosure(parent, "지시·전달·반환·판정 근거", focused && state.evidenceFocus.context);
    if (focused && state.evidenceFocus.context) details.dataset.evidenceFocus = "true";
    const instruction = attempt.delegated_instruction?.instruction;
    if (instruction) {
      renderFacts(details, "facts", [["최초 목적", instruction.purpose], ["승인 범위", instruction.approved_scope], ["완료 조건", instruction.success_criteria]]);
      rawText(disclosure(details, "지시 컨텍스트·제약"), instruction.stage_work_information);
      rawText(disclosure(details, "중단 조건"), instruction.stop_criteria);
    }
    const exchange = attempt.orchestration_exchange;
    if (exchange) {
      sourceDisclosure(details, "등록된 전달 지시 원문", cycle, exchange.injection);
      sourceDisclosure(details, "실제 반환 원문", cycle, exchange.agent_return);
      for (const decision of values(attempt.orchestra_decisions)) {
        const judgment = disclosure(details, "오케스트라가 기록한 판정 이유");
        rawText(judgment, decision.rationale);
        sourceDisclosure(judgment, "이 판정과 연결된 저장 원문", cycle, { source_reference: decision.source_reference });
      }
      const delivery = disclosure(details, "전달 호출과 수신 관측 기록");
      sourceDisclosure(delivery, "전달 전 기록", cycle, exchange.pre_hook);
      sourceDisclosure(delivery, "전달 후 기록", cycle, exchange.post_hook);
      add(delivery, "p", "detail-notice", "호출·수신 관측과 모델이 실제 읽은 내부 컨텍스트는 구분합니다. 제공되지 않은 내부 내용은 복원하지 않습니다.");
    }
    const history = disclosure(details, "최초 지시·보완·반환·판단의 저장 순서");
    const labels = { "injection-bundle": "지시 등록", "orchestra-judgment": "오케스트라 검토·판단", "runtime-boundary": "실행 관측", "runtime-identity-binding": "담당 연결", "agent-return": "담당 반환", "user-boundary": "사용자 입력" };
    values(attempt.raw_evidence).forEach((evidence, i) => {
      const kind = /^kind=([\w-]+)/.exec(evidence.detail || "")?.[1];
      sourceDisclosure(history, `${i + 1}. ${labels[kind] || "작업 기록"}`, cycle, evidence);
    });
    if (!values(attempt.raw_evidence).length) add(history, "p", "summary-unavailable", "원본 기록이 이 게시본에 연결되어 있지 않습니다.");
  }

  function renderCodeHunks(parent, hunks) {
    for (const hunk of hunks) {
      const block = add(parent, "section", "code-hunk");
      add(block, "h6", null, `변경 전 ${hunk.old_start}행부터 ${hunk.old_count}줄 → 변경 후 ${hunk.new_start}행부터 ${hunk.new_count}줄`);
      const lines = add(block, "ol", "code-lines");
      for (const line of hunk.lines) {
        const row = add(lines, "li", `code-line code-line-${line.kind}`);
        add(row, "span", "code-line-kind", { addition: "+ 추가", deletion: "− 삭제", context: "유지" }[line.kind]);
        add(row, "span", "code-line-number", `이전 ${line.old_line ?? "—"} / 이후 ${line.new_line ?? "—"}`);
        add(row, "code", "code-line-text", line.text);
      }
    }
  }

  function renderCodeSupplement(parent, original, reference, supplement) {
    if (supplement?.availability !== "available") throw new Error(supplement?.reason || "검증된 보완 자료가 없습니다.");
    if (supplement.source_payload_sha256 !== reference?.payload_sha256) throw new Error("보완 자료의 원래 반환이 다릅니다.");
    const file = values(supplement.files).find(file => file.path === original.path);
    if (!file || file.before_sha256 !== original.before_sha256 || file.after_sha256 !== original.after_sha256
      || file.change_kind !== original.change_kind || file.diff_unavailable_reason || !values(file.hunks).length) {
      throw new Error("보완 비교의 파일·전후 해시가 당시 기록과 다릅니다.");
    }
    add(parent, "p", "detail-notice", supplement.notice);
    renderCodeHunks(parent, file.hunks);
  }

  function renderChanges(parent, cycle, detailCycle, attempt, stage) {
    const section = add(parent, "section", "code-change-viewer");
    add(section, "h4", null, stage === 7 ? "정정한 파일" : "변경한 파일");
    const changes = attempt.code_changes;
    for (const basis of values(changes?.correction_bases)) {
      const resolved = resolveCorrectionBasis(detailCycle, basis);
      if (basis.kind === "transition-finding") {
        if (resolved) evidenceLink(section, `${basis.finding_id} 단계 전환 근거 보기`, cycle, resolved.stage, resolved.sequence, {});
        else add(section, "p", "detail-notice", `교정 근거: 단계 전환 ${basis.transition_record_id}, 지적 ${basis.finding_id}. 원본 기록은 보존되어 있으며 이 단계별 표시 범위 밖에 있습니다.`);
        continue;
      }
      if (resolved) evidenceLink(section, basis.kind === "stage6-finding" ? `${basis.finding_id} 검수 지적 보기`
        : resolved.stage === 8 ? "정정 근거인 검증 보기" : "정정 근거인 검수 보기", cycle, resolved.stage, resolved.sequence, { finding: basis.finding_id });
    }
    if (!changes || changes.outcome !== "changed") {
      add(section, "p", "summary-unavailable", changes?.outcome === "no-change" ? "이 수행에서 변경한 파일이 없습니다."
        : changes?.unavailable_reason?.code === "binary-change"
          ? "이전 반환이 이미지 등 바이너리 파일을 표현하지 못해 파일 목록 전체를 미제공으로 기록했습니다. 변경한 파일이 없다는 뜻은 아닙니다."
          : "당시 반환에 정형 파일 목록이 없어 파일별 변경 내용을 표시할 수 없습니다.");
      if (changes?.unavailable_reason?.detail) {
        const original = disclosure(section, "당시 반환의 사유 원문");
        rawText(original, changes.unavailable_reason.detail);
      }
      if (changes?.outcome === "unavailable") evidenceLink(section, "당시 지시·실제 반환·판정 보기", cycle, stage, attempt.sequence, { context: true });
      return;
    }
    const selector = add(section, "div", "code-file-selector");
    const panel = add(section, "div", "file-evidence-panel");
    if (state.evidenceFocus?.stage === stage && state.evidenceFocus.sequence === attempt.sequence
      && !state.evidenceFocus.context) panel.dataset.evidenceFocus = "true";
    const buttons = [];
    function select(file, index) {
      buttons.forEach((button, i) => button.setAttribute("aria-pressed", String(i === index)));
      panel.replaceChildren();
      add(panel, "h5", null, file.path);
      renderFacts(panel, "facts", [["변경 종류", { added: "추가", modified: "수정", deleted: "삭제" }[file.change_kind]], ["변경 이유 · 담당이 기록한 설명", file.reason]]);
      evidenceLink(panel, "목적·지시·실제 반환·판정 보기", cycle, stage, attempt.sequence, { path: file.path, context: true });
      const verification = detailCycle.stages[7].attempts.find(a => a.sequence > attempt.sequence);
      if (verification) evidenceLink(panel, "이후 검증 기록 보기", cycle, 8, verification.sequence);
      if (stage === 5) {
        for (const review of detailCycle.stages[5].attempts) {
          for (const finding of values(review.primary?.review_findings?.findings)) {
            if (review.sequence > attempt.sequence && values(finding.locations).some(location => location.path === file.path)) {
              evidenceLink(panel, `${finding.finding_id} 후속 검수 보기`, cycle, 6, review.sequence, { finding: finding.finding_id });
            }
          }
        }
      }
      if (file.diff_unavailable_reason) {
        add(panel, "p", "detail-notice", file.diff_unavailable_reason.code === "binary-change"
          ? "이미지 등 바이너리 파일입니다. 파일 변경은 기록되어 있으며 줄 단위 비교는 제공하지 않습니다."
          : "이 파일의 변경은 기록되어 있지만 줄 단위 비교 자료는 제공되지 않았습니다.");
        renderFacts(panel, "facts", [["표시 제한 사유", file.diff_unavailable_reason.detail]]);
      } else add(panel, "p", "detail-notice", "당시 반환에 기록된 변경 구간입니다. 이전·이후 줄 번호와 삭제(−)·추가(+)를 함께 표시합니다. 전체 파일 본문이 저장됐다는 뜻은 아닙니다.");
      renderCodeHunks(panel, file.hunks);
      if (file.diff_unavailable_reason && file.diff_unavailable_reason.code !== "binary-change") {
        const button = add(panel, "button", "code-supplement-button", "전후 해시로 검증한 보완 비교 열기");
        button.type = "button";
        const recovered = add(panel, "div", "code-supplement");
        button.addEventListener("click", async () => {
          button.disabled = true;
          recovered.replaceChildren();
          try {
            const value = await requestEvidence(cycle, changes.source_reference);
            renderCodeSupplement(recovered, file, changes.source_reference, value.code_diff_supplement);
          } catch (cause) { add(recovered, "p", "summary-unavailable", cause.message); }
          finally { button.disabled = false; }
        });
      }

    }
    changes.files.forEach((file, i) => {
      const button = add(selector, "button", "code-file-selector-button", file.path);
      button.type = "button";
      button.addEventListener("click", () => select(file, i));
      buttons.push(button);
    });
    const focus = state.evidenceFocus;
    const selected = focus?.stage === stage && focus.sequence === attempt.sequence
      ? changes.files.findIndex(file => file.path === focus.path) : -1;
    select(changes.files[Math.max(selected, 0)], Math.max(selected, 0));
  }

  function renderFindings(parent, cycle, detailCycle, attempt) {
    const section = add(parent, "section", "review-findings");
    add(section, "h4", null, "검수 지적 사항");
    const review = attempt.review_findings;
    if (!review || review.outcome === "no-findings") {
      add(section, "p", "summary-unavailable", review ? "이 검수에서 발견한 지적 사항이 없습니다." : "검수 자료가 없어 지적 유무를 확인할 수 없습니다.");
      return;
    }
    for (const finding of review.findings) {
      const focus = state.evidenceFocus;
      const entry = disclosure(section, `${finding.finding_id} · ${severityLabels[finding.severity]} · ${finding.locations.map(l => l.path).join(", ")}`,
        focus?.stage === 6 && focus.sequence === attempt.sequence && focus.finding === finding.finding_id);
      if (entry.open && !focus.context) entry.dataset.evidenceFocus = "true";
      renderFacts(entry, "facts", [["문제와 원인", finding.problem], ["영향", finding.impact], ["요구한 최소 수정", finding.minimum_fix]]);
      for (const location of finding.locations) {
        add(entry, "p", null, `${location.path}${location.line_start ? `:${location.line_start}–${location.line_end}` : " · 줄 위치 미제공"}`);
        const code = detailCycle.stages[4].attempts.filter(a => a.sequence < attempt.sequence
          && values(a.primary?.code_changes?.files).some(file => file.path === location.path)).at(-1);
        if (code) evidenceLink(entry, "검수 대상 변경 보기", cycle, 5, code.sequence, { path: location.path });
      }
      for (const correction of detailCycle.stages[6].attempts) {
        if (values(correction.primary?.code_changes?.correction_bases).some(basis => basis.kind === "stage6-finding"
          && basis.review_return_record_id === review.source_reference.record_id && basis.finding_id === finding.finding_id)) {
          evidenceLink(entry, "이 지적에 대한 정정 보기", cycle, 7, correction.sequence);
        }
      }
      evidenceLink(entry, "검수 지시·반환·판정 보기", cycle, 6, attempt.sequence, { finding: finding.finding_id, context: true });
    }
  }

  function stage8ReportDetails(matrix) {
    try {
      const detail = JSON.parse(matrix.detailed_raw_evidence);
      const rows = values(matrix.rows);
      if (!["xavi.stage8-report-evidence.v1", "xavi.stage8-check-matrix.v2"].includes(detail.schema)
        || !nonemptyString(detail.scope) || !nonemptyString(detail.limitations)
        || !Array.isArray(detail.checks) || detail.checks.length !== rows.length
        || !rows.every(row => detail.checks.filter(check => isRecord(check) && check.id === row.check_id).length === 1)
        || !detail.checks.every(check => ["name", "method", "actual_result"].every(key => nonemptyString(check[key])))) return null;
      return detail;
    } catch { return null; }
  }

  function renderStage8Matrix(parent, matrix, cycle, attempt) {
    const section = add(parent, "section", "check-matrix");
    if (state.evidenceFocus?.stage === 8 && state.evidenceFocus.sequence === attempt?.sequence) section.dataset.evidenceFocus = "true";
    add(section, "h4", null, "검증 결과");
    if (!isRecord(matrix)) {
      add(section, "p", "summary-unavailable", "이 작업의 검증 결과가 기록되어 있지 않습니다.");
      return;
    }
    const outcome = matrixOutcomeLabels[matrix.outcome] || `UNKNOWN (${text(matrix.outcome)})`;
    renderFacts(section, "facts", [["이번 시도의 결과", outcome], ["검사 묶음 수", values(matrix.rows).length]]);
    if (isRecord(matrix.execution_summary)) {
      const summary = matrix.execution_summary;
      renderFacts(section, "facts", [["이번 신규 실행", summary.executed], ["이전 PASS 채택", summary.adopted], ["미실행·판정 보류", summary.unrun]]);
    }
    const detail = stage8ReportDetails(matrix);
    if (detail) {
      renderFacts(section, "facts", [["실제 검사 범위", detail.scope], ["제외·미검증·한계", detail.limitations]]);
      if (detail.schema === "xavi.stage8-check-matrix.v2") {
        renderFacts(section, "facts", [["검사 정의 개정", detail.definition_revision?.number],
          ["전체 요구 검사", values(detail.coverage?.required).length], ["이번 적용 검사", values(detail.coverage?.active).length]]);
        for (const excluded of values(detail.coverage?.excluded)) {
          const request = excluded.request || {};
          const target = request.selector ? `${text(request.check_id)} / ${text(request.selector)}` : text(request.check_id);
          add(section, "p", "verification-exclusion", `미검증 제외: ${target} · ${text(request.reason)} · ${text(request.limitation)} · 사용자 입력 ${text(excluded.user_input?.record_id)}`);
        }
      }
    }
    else add(section, "p", "summary-unavailable", "이 반환에는 검사별 이름·방법·실제 결과가 연결된 자료가 없습니다. 기록된 판정과 아래 설명·원문을 확인하세요.");
    const table = add(section, "table", "check-results-table");
    const heading = add(add(table, "thead"), "tr");
    ["검사 이름", "방법·대상", "실제 결과", "판정"].forEach(label => {
      const cell = add(heading, "th", null, label); cell.scope = "col";
    });
    const body = add(table, "tbody");
    values(matrix.rows).forEach((row) => {
      const check = detail?.checks.find(check => check.id === row.check_id);
      const entry = add(body, "tr");
      const name = add(entry, "td");
      add(name, "strong", null, check?.name || "검사 이름 미제공");
      add(name, "small", "check-id", row.check_id);
      add(entry, "td", null, check?.method || "기록에서 확인 불가");
      const resultCell = add(entry, "td", null, check?.actual_result || "기록에서 확인 불가");
      if (check?.basis?.kind === "adopted") add(resultCell, "small", null, `이전 PASS 채택 · ${text(check.basis.source?.record_id)}`);
      else if (check?.basis?.kind === "executed") add(resultCell, "small", null, "이번 시도에서 실행");
      add(add(entry, "td"), "span", `check-state ${whitelistedClass("check-state", row.state, checkLabels)}`, checkLabels[row.state] || "확인 불가");
    });
    if (cycle && attempt) sourceDisclosure(section, "검사 반환·근거 파일 보기", cycle, attempt.orchestration_exchange?.agent_return);
    if (matrix.detailed_raw_evidence) rawText(disclosure(section, "반환의 상세 기록"), matrix.detailed_raw_evidence);
  }

  function renderStage(stage, cycle, detailCycle) {
    const item = node("li", "stage-card");
    item.id = `cycle-stage-${stage.stage}`;
    focusableHeading(item, "h3", stageTitle(stage.stage), `cycle-stage-heading-${stage.stage}`);
    if (!stage.attempts.length) add(item, "p", "summary-unavailable", "이 단계의 작업 기록이 없습니다.");
    const attempts = stage.stage === 8 ? [...stage.attempts].reverse() : stage.attempts;
    for (const [position, logicalAttempt] of attempts.entries()) {
      const priorCheck = stage.stage === 8 && position > 0;
      const label = matrixOutcomeLabels[logicalAttempt.primary?.stage8_check_matrix?.outcome] || "결과 미확인";
      const entry = priorCheck ? disclosure(item, `이전 검사 시도 · ${label}`,
        state.evidenceFocus?.stage === 8 && state.evidenceFocus.sequence === logicalAttempt.sequence)
        : add(item, "article", "stage-work-entry");
      if (!logicalAttempt.primary) {
        add(entry, "p", "integrity-state", "이 작업 기록의 연결 관계를 확인할 수 없습니다.");
        continue;
      }
      const attempt = logicalAttempt.primary;
      const legacyCheck = stage.stage === 8 && !stage8ReportDetails(attempt.stage8_check_matrix);
      if (stage.stage === 8 && !priorCheck) {
        add(entry, "h4", null, advancesDecision(8, effectiveDecision(attempt)) ? "최종 채택 검사" : "최근 검사 · 채택 여부는 판정 기록 참고");
      } else if (stage.stage !== 8 && stage.attempts.length > 1) add(entry, "h4", null, `수행 기록 ${position + 1}`);
      if (stage.stage === 5 || stage.stage === 7) renderChanges(entry, cycle, detailCycle, attempt, stage.stage);
      if (stage.stage === 6) renderFindings(entry, cycle, detailCycle, attempt);
      if (legacyCheck) renderPresentation(entry, attempt.derived_developer_presentation, stage.stage);
      if (stage.stage === 8) renderStage8Matrix(entry, attempt.stage8_check_matrix, cycle, attempt);
      renderAttemptEvidence(entry, cycle, attempt, stage.stage);
      if (!legacyCheck) renderPresentation(attempt.derived_developer_presentation?.format === "xavi.developer-presentation.v4" ? entry : disclosure(entry, "보고 담당의 요약 설명", stage.stage < 5 || stage.stage === 8), attempt.derived_developer_presentation, stage.stage);
    }
    return item;
  }

  function compactStageDetail(stage) {
    if (!stage || stage.attempts.length === 0) return "작업 기록 없음";
    const attempt = stage.attempts[stage.attempts.length - 1];
    const presentation = attempt.presentation;
    const oneLine = presentation && presentation.transformation_status === "available" && presentation.derived
      ? presentation.derived.one_line_summary_ko
      : null;
    if (!nonemptyString(oneLine) && stage.stage === 8 && isRecord(attempt.stage8_matrix_result)) {
      const outcome = matrixOutcomeLabels[attempt.stage8_matrix_result.outcome] || text(attempt.stage8_matrix_result.outcome);
      return `검증 결과: ${outcome}`;
    }
    return nonemptyString(oneLine) ? oneLine : "작업 설명 없음";
  }

  function renderCycleStageIndex(parent, cycle) {
    const nav = add(parent, "nav", "cycle-stage-index");
    nav.setAttribute("aria-label", `${cycleLabel(cycle)} Stage 1부터 8`);
    const list = add(nav, "ol", "cycle-stage-summary-strip");
    cycle.compactStages.forEach((stage) => {
      const item = add(list, "li", "cycle-stage-summary-item");
      routeAnchor(item, stageTitle(stage.stage), `#cycle/${cycle.sequence}/stage/${stage.stage}`, null, cycle.sequence);
      add(item, "span", null, compactStageDetail(stage));
    });
  }

  function renderCycleResultPage(cycle) {
    const section = node("section", "report-view");
    section.routeHeading = focusableHeading(section, "h2", cycleLabel(cycle));
    const article = add(section, "article", "cycle-card");
    add(article, "h3", null, "이번 작업과 결과");
    const latest = number => cycle.stages?.[number - 1]?.attempts.at(-1)?.primary;
    const implementation = latest(5);
    const implemented = implementation && implementation.code_changes?.outcome !== "no-change";
    const changedStage = implemented ? 5 : latest(7)?.code_changes?.outcome === "changed" ? 7 : null;
    const mainStage = changedStage || (cycle.compactStages[7]?.attempts.at(-1)?.stage8_matrix_result ? 8
      : [...cycle.compactStages].reverse().find(stage => stage.attempts.length)?.stage || 1);
    const compact = cycle.compactStages[mainStage - 1]?.attempts.at(-1);
    const presentation = compact?.presentation || latest(mainStage)?.derived_developer_presentation;
    const request = cycle.compactStages[0]?.attempts.at(-1)?.presentation || latest(1)?.derived_developer_presentation;
    const taskTitle = request?.transformation_status === "available" ? request.derived?.one_line_summary_ko : null;
    add(article, "h4", "cycle-task-summary", nonemptyString(taskTitle) ? taskTitle : cycle.title || "작업 결과");
    const presentedAttempts = cycle.compactStages.flatMap(stage => values(stage.attempts).map((attempt, index) => ({
      presentation: attempt.presentation, stage: stage.stage, sequence: attempt.sequence || index + 1,
    }))).sort((left, right) => left.sequence - right.sequence || left.stage - right.stage);
    const hasStructured = ({presentation}) => presentation?.transformation_status === "available"
      && presentation.format === "xavi.developer-presentation.v4" && isRecord(presentation.structured);
    const structured = presentedAttempts.filter(hasStructured);
    if (structured.length) {
      const combined = { summary: structured.at(-1).presentation.structured.summary };
      const itemsAt = (attempt, key) => values(attempt.presentation.structured[key]).map(item => ({...item, report_stage:attempt.stage, report_attempt:attempt.sequence}));
      for (const key of ["work_items", "issues", "verification_items", "user_review_items"]) combined[key] = structured.flatMap(attempt => itemsAt(attempt, key));
      // Remaining work is a snapshot, not an accumulated current to-do list.
      // Preserve earlier plans without inferring completion from later prose.
      const lastAttempt = presentedAttempts.at(-1);
      combined.remaining_basis = { available: hasStructured(lastAttempt) };
      combined.remaining_items = hasStructured(lastAttempt) ? itemsAt(lastAttempt, "remaining_items") : [];
      combined.remaining_history = structured.filter(attempt => attempt !== lastAttempt).flatMap(attempt => itemsAt(attempt, "remaining_items"));
      add(article, "p", "cycle-result-summary", text(combined.summary));
      if (structured.length !== presentedAttempts.length) {
        add(article, "p", "presentation-attention", "일부 수행 기록에 목록형 설명이 없습니다. 아래 목록만으로 전체 작업의 완료 여부를 판단할 수 없습니다.");
        for (const attempt of presentedAttempts.filter(attempt => !hasStructured(attempt))) {
          const detail = add(article, "section", "presentation-list-section");
          add(detail, "h5", null, `${stageTitle(attempt.stage)} · 수행 기록 ${attempt.sequence}`);
          renderPresentation(detail, attempt.presentation, attempt.stage);
        }
      }
      renderStructuredPresentation(article, combined, false);
    } else renderPresentation(article, presentation, mainStage, false);
    const codeResults = [5, 7].flatMap(number => values(cycle.stages?.[number - 1]?.attempts).map(attempt => attempt.primary?.code_changes));
    if (codeResults.length && codeResults.every(result => ["changed", "no-change"].includes(result?.outcome))) {
      const paths = new Set(codeResults.flatMap(result => values(result.files).map(file => file.path)));
      add(article, "p", "cycle-result-fact", `기록된 코드 변경: ${paths.size}개 파일`);
    }
    const matrix = latest(8)?.stage8_check_matrix || cycle.compactStages[7]?.attempts.at(-1)?.stage8_matrix_result;
    if (matrix) {
      add(article, "p", "cycle-result-fact", `최근 검사: ${matrixOutcomeLabels[matrix.outcome] || "확인 불가"} · ${values(matrix.rows).length}개 검사 묶음`);
      const detail = stage8ReportDetails(matrix);
      if (detail) renderFacts(disclosure(article, "검사 범위와 한계"), "facts", [["실제 검사 범위", detail.scope], ["제외·미검증·한계", detail.limitations]]);
    }
    routeAnchor(article, `${stageTitle(mainStage)} 자세히 보기`, `#cycle/${cycle.sequence}/stage/${mainStage}`, "evidence-link", cycle.sequence);
    const stages = disclosure(article, "단계별 작업 내용");
    renderCycleStageIndex(stages, cycle);
    add(stages, "p", "detail-notice", "단계를 선택하면 상황 판단과 지시, 작업 내용, 판정을 순서대로 볼 수 있습니다.");
    return section;
  }

  function validSegmentStageAttempt(value) {
    return isRecord(value) && positiveInteger(value.stage) && value.stage <= 10 && positiveInteger(value.attempt_sequence);
  }

  function segmentEntryLabel(entry) {
    if (!isRecord(entry)) return null;
    if (entry.origin === "unavailable") {
      return entry.stage_attempt === null && nonemptyString(entry.unavailable_reason)
        ? "확인 불가"
        : null;
    }
    const origin = segmentEntryOrigins[entry.origin];
    if (!origin || !validSegmentStageAttempt(entry.stage_attempt) || entry.unavailable_reason !== null) return null;
    return `Stage ${entry.stage_attempt.stage} attempt ${entry.stage_attempt.attempt_sequence} · ${origin}`;
  }

  function segmentCompletedLabel(completed) {
    if (!isRecord(completed) || !Array.isArray(completed.attempts)) return null;
    if (completed.availability === "unavailable") {
      return completed.attempts.length === 0 && nonemptyString(completed.unavailable_reason)
        ? "확인 불가"
        : null;
    }
    if (completed.availability !== "available" || completed.unavailable_reason !== null) return null;
    const attempts = [];
    let previousRecordOrder = null;
    for (const completion of completed.attempts) {
      if (!isRecord(completion) || !validSegmentStageAttempt(completion.stage_attempt) || !validReference(completion.accepted_judgment_reference)) return null;
      const recordOrder = completion.accepted_judgment_reference.record_order;
      if (!positiveInteger(recordOrder) || (previousRecordOrder !== null && previousRecordOrder >= recordOrder)) return null;
      previousRecordOrder = recordOrder;
      attempts.push(completion.stage_attempt);
    }
    if (attempts.length === 0) return "없음";
    if (attempts.length === 1) return `Stage ${attempts[0].stage}`;
    const contiguous = attempts.every((attempt, index) => index === 0 || attempt.stage === attempts[index - 1].stage + 1);
    return contiguous
      ? `Stage ${attempts[0].stage}~${attempts[attempts.length - 1].stage}`
      : attempts.map((attempt) => `Stage ${attempt.stage} attempt ${attempt.attempt_sequence}`).join(", ");
  }

  function segmentBoundaryLabel(boundary) {
    if (!isRecord(boundary)) return null;
    if (boundary.kind === "unavailable") {
      return boundary.stage_attempt === null && boundary.reason === null && boundary.source_reference === null && nonemptyString(boundary.unavailable_reason)
        ? { kind: "unavailable", text: "확인 불가" }
        : null;
    }
    if (!validSegmentStageAttempt(boundary.stage_attempt) || !nonemptyString(boundary.reason) || !validReference(boundary.source_reference) || boundary.unavailable_reason !== null) return null;
    if (boundary.kind === "stage8-succeeded") {
      return boundary.stage_attempt.stage === 8
        ? { kind: boundary.kind, text: "Stage 8 성공 · PASS" }
        : null;
    }
    const kind = segmentBoundaryKinds[boundary.kind];
    return kind
      ? { kind: boundary.kind, text: `Stage ${boundary.stage_attempt.stage} ${kind}` }
      : null;
  }

  function segmentSuccessorLabel(successor, boundary, segment) {
    if (!isRecord(successor)) return null;
    if (successor.kind === "unavailable") {
      if (successor.segment_id !== null || successor.stage_attempt !== null || !nonemptyString(successor.unavailable_reason)) return null;
      return boundary.kind === "stage8-succeeded" ? "없음" : "확인 불가";
    }
    if (!segmentSuccessorKinds.has(successor.kind) || !nonemptyString(successor.segment_id) || !validSegmentStageAttempt(successor.stage_attempt) || successor.unavailable_reason !== null) return null;
    const next = state.index.segmentsById.get(successor.segment_id);
    if (!next || next.cycle !== segment.cycle) return null;
    const prefix = `구간 ${next.cycleSegmentSequence} · Stage ${successor.stage_attempt.stage}`;
    if (successor.kind === "same-stage-restart") return `${prefix} 새 attempt로 재시작`;
    if (successor.kind === "next-stage") return `${prefix} attempt ${successor.stage_attempt.attempt_sequence}로 진행`;
    if (successor.kind === "correction-route") return `${prefix} attempt ${successor.stage_attempt.attempt_sequence}로 수정`;
    return `${prefix} attempt ${successor.stage_attempt.attempt_sequence}로 계속`;
  }

  function verifiedSegmentResult(segment) {
    const physical = segment.physical;
    if (!isRecord(physical) || !isRecord(physical.input_identity) || physical.input_identity.kind !== "first-class-segment") return null;
    const result = physical.segment_result;
    if (!isRecord(result) || result.format_identifier !== "xavi.segment-result.v1") return null;
    const entry = segmentEntryLabel(result.entry);
    const completed = segmentCompletedLabel(result.completed);
    const boundary = segmentBoundaryLabel(result.boundary);
    if (entry === null || completed === null || boundary === null) return null;
    const successor = segmentSuccessorLabel(result.successor, boundary, segment);
    if (successor === null) return null;
    return result;
  }

  function occurrenceStageAttempts(occurrence) {
    const attempts = new Map();
    function observed(identity) {
      const key = `${identity.stage}:${identity.attempt_sequence}`;
      if (!attempts.has(key)) attempts.set(key, { stage: identity.stage, sequence: identity.attempt_sequence, origin: null, status: "수행 기록", completed: false });
      return attempts.get(key);
    }
    for (const segment of occurrence.segments) {
      for (const stage of segment.stages || []) {
        for (const attempt of stage.attempts) observed({ stage: stage.stage, attempt_sequence: attempt.sequence });
      }
      const result = verifiedSegmentResult(segment);
      if (!result) continue;
      if (result.entry.origin !== "unavailable") {
        observed(result.entry.stage_attempt).origin = segmentEntryOrigins[result.entry.origin];
      }
      for (const completion of result.completed.attempts) {
        const attempt = observed(completion.stage_attempt);
        attempt.completed = true;
        attempt.status = "완료";
      }
      if (result.boundary.kind !== "unavailable") {
        const attempt = observed(result.boundary.stage_attempt);
        if (!attempt.completed) attempt.status = segmentBoundaryLabel(result.boundary).text;
      }
    }
    return [...attempts.values()].filter((attempt) => attempt.stage <= 8)
      .sort((left, right) => left.stage - right.stage || left.sequence - right.sequence);
  }

  function renderOccurrenceStages(parent, occurrence) {
    const stages = [...new Set(occurrenceStageAttempts(occurrence).map((attempt) => attempt.stage))];
    if (!stages.length) {
      add(parent, "p", "summary-unavailable", "이 세션의 단계별 작업 기록이 없습니다.");
      return;
    }
    const list = add(parent, "ol", "session-stage-list");
    for (const stage of stages) {
      routeAnchor(add(list, "li"), stageTitle(stage), `#cycle/${occurrence.cycle.sequence}/stage/${stage}`, null, occurrence.cycle.sequence);
    }
  }

  function renderSessionPage(session) {
    const section = node("section", "report-view");
    section.routeHeading = focusableHeading(section, "h2", `세션 ${session.sequence}`);

    renderOperationalTokens(section, session, "session");
    if (session.occurrences.length === 0) add(section, "p", "empty-state", "이 Session에 연결된 작업싸이클이 없습니다.");
    const list = add(section, "div", "session-cycle-list");
    for (const occurrence of session.occurrences) {
      const article = add(list, "article", "project-cycle-node");
      const heading = add(article, "h3");
      routeAnchor(heading, cycleLabel(occurrence.cycle), `#cycle/${occurrence.cycle.sequence}`, null, occurrence.cycle.sequence);
      renderOccurrenceStages(article, occurrence);
      renderOperationalTokens(article, occurrence, "occurrence");
    }
    return section;
  }

  function renderProjectOverviewPage(index) {
    const section = node("section", "report-view");
    section.routeHeading = focusableHeading(section, "h2", "Project 전체 관계");

    const totals = add(section, "section", "project-totals");
    add(totals, "h3", null, "범위별 합계");
    renderFacts(totals, "facts", [
      ["Project 전체 Session", index.sessions.length],
      ["Project 전체 작업싸이클", index.cycles.length],
    ]);
    const completed = index.cycles.some((cycle) => ["complete", "complete-with-disclosures"].includes(cycle.roadmap.report_status));
    if (!completed) add(section, "p", "empty-state", "Project History에 완료된 보고서가 없습니다.");
    const hierarchy = add(section, "ol", "project-hierarchy");
    for (const session of index.sessions) {
      const sessionItem = add(hierarchy, "li", "project-session-node");
      const sessionHeading = add(sessionItem, "h3");
      routeAnchor(sessionHeading, `세션 ${session.sequence}`, `#session/${session.sequence}`);
      const cycles = add(sessionItem, "ol");
      for (const occurrence of session.occurrences) {
        const item = add(cycles, "li");
        const article = add(item, "article", "project-cycle-node");
        const cycleHeading = add(article, "h4");
        routeAnchor(cycleHeading, cycleLabel(occurrence.cycle), `#cycle/${occurrence.cycle.sequence}`, null, occurrence.cycle.sequence);
        renderOccurrenceStages(article, occurrence);
        renderOperationalTokens(article, occurrence, "occurrence");
      }
    }
    for (const cycle of index.cycles) {
      if (cycle.occurrences.length > 0) continue;
      const item = add(hierarchy, "li", "project-session-node");
      add(item, "h3", null, "Session 관계 기록 없음");
      routeAnchor(item, cycleLabel(cycle), `#cycle/${cycle.sequence}`, null, cycle.sequence);
    }
    return section;
  }

  function renderStageDetailPage(cycle, detailCycle, stageNumber) {
    const section = node("section", "report-view");
    section.routeHeading = focusableHeading(section, "h2", `${cycleLabel(cycle)} · ${stageTitle(stageNumber)}`);
    routeAnchor(section, "작업싸이클로 돌아가기", `#cycle/${cycle.sequence}`, "back-link", cycle.sequence);
    const detailStage = detailCycle.stages[stageNumber - 1] || { stage: stageNumber, attempts: [] };
    if (stageNumber >= 5) {
      const links = add(section, "nav", "evidence-navigation");
      links.setAttribute("aria-label", "관련 작업 근거");
      for (const [number, label] of [[1, "처음 요청"], [5, "구현 파일"], [6, "검수 지적"], [7, "정정 파일"], [8, "검증 결과"]]) {
        if (number !== stageNumber) routeAnchor(links, label, `#cycle/${cycle.sequence}/stage/${number}`, "evidence-link", cycle.sequence);
      }
    }
    const stages = add(section, "ol", "stage-list selected-stage-list");
    stages.append(renderStage(detailStage, cycle, detailCycle));
    return section;
  }

  function renderRouteMessage(title, message, className = "empty-state") {
    const section = node("section", "report-view");
    section.routeHeading = focusableHeading(section, "h2", title);
    add(section, "p", className, message);
    return section;
  }

  function verifyPublicationDetail(rootIndex, cycle, input) {
    const detailIndex = buildReportIndex(input);
    const fatal = detailIndex.integrityErrors.find((entry) => entry.fatal);
    if (fatal) throw new Error(`named publication integrity 오류: ${fatal.message}`);
    if (detailIndex.data.project_id !== rootIndex.data.project_id) {
      throw new Error("named publication project_id가 현재 Project와 다릅니다.");
    }
    const selection = selectTriggeringCycle(detailIndex, detailIndex.data.stage9_boundary);
    if (!selection.cycle || detailIndex.data.stage9_boundary.triggering_cycle_id !== cycle.id) {
      throw new Error("named publication triggering_cycle_id가 선택 cycle과 다릅니다.");
    }
    if (selection.cycle.id !== cycle.id || selection.cycle.sequence !== cycle.sequence) {
      throw new Error("named publication cycle id 또는 sequence identity가 다릅니다.");
    }
    return { index: detailIndex, cycle: selection.cycle };
  }

  function loadPublicationDetail(index, cycle) {
    const publication = cycle.roadmap.stage9_publication;
    const reference = publication && publication.availability === "available" && validPublicationReference(publication.reference)
      ? publication.reference
      : null;
    if (!reference) return Promise.reject(new Error("이 historical cycle에는 available named publication이 없습니다."));
    const publicationIdValue = reference.publication_id;
    let cached = index.publicationDetailCache.get(publicationIdValue);
    if (!cached) {
      cached = { promise: null, result: null, error: null };
      cached.promise = fetch(`/publications/${encodeURIComponent(publicationIdValue)}/report.json`, {
        headers: { Accept: "application/json" },
      })
        .then((response) => {
          if (!response.ok) throw new Error(`HTTP ${response.status}`);
          return response.json();
        })
        .then((input) => {
          cached.result = verifyPublicationDetail(index, cycle, input);
          return cached.result;
        })
        .catch((cause) => {
          cached.error = cause;
          throw cause;
        });
      index.publicationDetailCache.set(publicationIdValue, cached);
    }
    if (cached.result) return Promise.resolve(cached.result);
    if (cached.error) return Promise.reject(cached.error);
    return cached.promise;
  }

  function mountRoute(section, route, focus) {
    state.routeView.replaceChildren(section);
    state.route = route;
    updateRouteCurrent(route);
    const evidence = section.querySelector('[data-evidence-focus="true"]');
    if (evidence) {
      evidence.tabIndex = -1; evidence.focus(); evidence.scrollIntoView({ block: "start" });
      state.evidenceFocus = null;
    } else if (focus) focusHeading(section.routeHeading);
  }

  function applyRoute(focus = true) {
    const route = parseRoute(window.location.hash);
    const routeToken = state.routeToken + 1;
    state.routeToken = routeToken;
    updateSidebarTokens();
    if (route.kind === "invalid") {
      mountRoute(renderRouteMessage("올바르지 않은 보고서 경로", "지원하지 않는 보고서 경로입니다.", "integrity-state"), route, focus);
      return;
    }
    if (route.kind === "project") {
      mountRoute(renderProjectOverviewPage(state.index), route, focus);
      return;
    }
    if (route.kind === "session") {
      const session = state.index.sessionsBySequence.get(route.sessionSequence);
      mountRoute(session
        ? renderSessionPage(session)
        : renderRouteMessage("Session 경로를 찾을 수 없습니다", `세션 ${route.sessionSequence}은 validated navigation index에 없습니다.`, "integrity-state"), route, focus);
      if (session) requestOperationalTokens([[session, "session"]]);
      return;
    }
    const cycle = state.index.cyclesBySequence.get(route.cycleSequence);
    if (!cycle) {
      mountRoute(renderRouteMessage("작업싸이클 경로를 찾을 수 없습니다", `작업싸이클 ${route.cycleSequence}은 validated navigation index에 없습니다.`, "integrity-state"), route, focus);
      return;
    }
    if (route.kind === "cycle") {
      mountRoute(renderCycleResultPage(cycle), route, focus);
      requestOperationalTokens([[cycle, "cycle"]]);
      return;
    }
    if (cycle === state.triggeringCycle) {
      mountRoute(renderStageDetailPage(cycle, cycle, route.stageNumber), route, focus);
      return;
    }
    const publication = cycle.roadmap.stage9_publication;
    if (!publication || publication.availability !== "available") {
      const section = renderRouteMessage(
        `${cycleLabel(cycle)} · ${stageTitle(route.stageNumber)}`,
        "당시 보고서가 발행되지 않았습니다. 확인된 개발·검사 기록은 아래에 표시합니다.",
      );
      routeAnchor(section, "작업싸이클 요약으로 돌아가기", `#cycle/${cycle.sequence}`, "back-link", cycle.sequence);
      renderCycleProgress(section, cycle, route.stageNumber);
      mountRoute(section, route, focus);
      return;
    }
    mountRoute(renderRouteMessage(
      `${cycleLabel(cycle)} · ${stageTitle(route.stageNumber)}`,
      "exact named publication의 report.json 한 건을 검증하며 불러오는 중입니다.",
    ), route, focus);
    loadPublicationDetail(state.index, cycle)
      .then((detail) => {
        const expectedHash = `#cycle/${cycle.sequence}/stage/${route.stageNumber}`;
        if (state.routeToken !== routeToken || window.location.hash !== expectedHash) return;
        mountRoute(renderStageDetailPage(
          cycle,
          detail.cycle,
          route.stageNumber,
          "당시 발행된 보고서",
        ), route, true);
      })
      .catch((cause) => {
        const expectedHash = `#cycle/${cycle.sequence}/stage/${route.stageNumber}`;
        if (state.routeToken !== routeToken || window.location.hash !== expectedHash) return;
        mountRoute(renderRouteMessage(
          `${cycleLabel(cycle)} · ${stageTitle(route.stageNumber)}`,
          "당시 보고서의 상세 기록을 확인할 수 없습니다.",
          "integrity-state",
        ), route, true);
      });
  }

  function renderIntegrity(index, reason) {
    root.replaceChildren();
    const section = add(root, "section", "integrity-state");
    add(section, "h1", null, "보고서 기록을 확인할 수 없습니다");
    add(section, "p", null, "작업 기록의 연결 관계가 올바른지 확인이 필요합니다.");
    const causes = index.integrityErrors.filter((entry) => entry.fatal).map((entry) => entry.message);
    if (causes.length === 0 && reason) causes.push(reason);
    const list = add(section, "ul");
    for (const cause of new Set(causes)) add(list, "li", null, cause);
  }

  function renderReport(input) {
    const index = buildReportIndex(input);
    if (index.integrityErrors.some((entry) => entry.fatal)) {
      renderIntegrity(index, "필수 hierarchy 또는 Authority fact가 올바르지 않아 부분 화면을 만들지 않았습니다.");
      return;
    }
    const selection = selectTriggeringCycle(index, index.data.stage9_boundary);
    if (!selection.cycle) {
      renderIntegrity(index, selection.error);
      return;
    }
    root.replaceChildren();
    state = {
      index,
      triggeringCycle: selection.cycle,
      route: null,
      routeToken: 0,
      routeView: null,
      tokenViews: new Map(),
      evidenceRequests: new Map(),
    };
    if (!window.location.hash) history.replaceState(null, "", `#cycle/${selection.cycle.sequence}`);
    const grid = add(root, "div", "report-app-grid");
    grid.append(renderTopMenu(state));
    grid.append(renderSidebar(index, state));
    const content = add(grid, "div", "report-content-column");
    const header = add(content, "header", "report-header");
    add(header, "p", "report-kicker", "Ody Stage 9 프로젝트 보고서");
    add(header, "h1", null, "프로젝트 개발 보고서");
    add(header, "p", "report-summary", "작업싸이클 결과와 Project 전체 흐름");
    state.routeView = add(content, "div", "route-view");
    window.addEventListener("hashchange", () => applyRoute(true));
    applyRoute(false);
  }

  loading.hidden = false;
  error.hidden = true;
  root.hidden = true;
  Promise.resolve()
    .then(() => fetch(dataUrl(), { headers: { Accept: "application/json" } }))
    .then((response) => {
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return response.json();
    })
    .then((data) => {
      renderReport(data);
      loading.hidden = true;
      root.hidden = false;
      if (state && state.routeView && state.routeView.firstElementChild) {
        focusHeading(state.routeView.firstElementChild.routeHeading);
      }
    })
    .catch((cause) => {
      loading.hidden = true;
      error.textContent = "보고서 데이터를 불러올 수 없습니다. 다시 열어 주세요.";
      error.hidden = false;
    });
})();
