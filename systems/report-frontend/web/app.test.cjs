const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { test } = require("node:test");

function loadFrontend() {
  class Element {
    constructor(tag) { this.tag = tag; this.children = []; this.textContent = ""; this.dataset = {}; }
    append(...children) { this.children.push(...children); }
    replaceChildren(...children) { this.children = children; }
    addEventListener(name, listener) { (this.events ||= {})[name] = listener; }
    setAttribute(name, value) { this[name] = value; }
  }
  const root = new Element("div");
  const context = vm.createContext({
    document: {
      getElementById: (id) => id === "report-root" ? root : new Element("div"),
      querySelector: () => new Element("a"),
      createElement: (tag) => new Element(tag),
    },
    // Keep the automatic fetch pending; tests exercise the production consumer directly.
    fetch: () => new Promise(() => {}),
    window: { location: { pathname: "/index.html", hash: "" } },
  });
  const file = process.env.ODY_FRONTEND_SCRIPT || path.join(__dirname, "app.js");
  const script = fs.readFileSync(file, "utf8");
  assert.match(script, /\}\)\(\);\s*$/);
  vm.runInContext(script.replace(/\}\)\(\);\s*$/, `
    state = { evidenceFocus: null };
    globalThis.consumer = { validateDirectionalSegments, buildReportIndex, renderIntegrity,
      stage8ReportDetails, renderStage8Matrix, renderStage, renderCycleResultPage,
      renderChanges, renderCodeSupplement, validateNativeAttemptShape };
  })();`), context, { filename: file });
  return { ...context.consumer, root };
}

// The same identities and order fields that buildReportIndex produces from the roadmap.
function history(visits = [[28, 1], [29, 1], [28, 2]]) {
  const sessions = new Map();
  const cycle = { id: "cycle-a", sequence: 1, roadmap: {}, segments: [] };
  for (const [ordinal, [registration, work]] of visits.entries()) {
    if (!sessions.has(registration)) sessions.set(registration, { sequence: registration });
    cycle.segments.push({
      id: `segment-${ordinal + 1}`, cycle, session: sessions.get(registration),
      cycleSegmentSequence: ordinal + 1, sessionWorkSequence: work,
      continuedFromSegmentId: ordinal ? `segment-${ordinal}` : null,
    });
  }
  return {
    cycles: [cycle], segmentsById: new Map(cycle.segments.map((item) => [item.id, item])),
    successorMap: new Map(), integrityErrors: [],
  };
}

test("accepts A to B to A to B without changing session registration numbers", () => {
  const frontend = loadFrontend();
  const index = history([[28, 1], [29, 1], [28, 2], [29, 2]]);
  frontend.validateDirectionalSegments(index);
  assert.equal(index.integrityErrors.length, 0);
  assert.equal(index.successorMap.get("segment-2").id, "segment-3");
  assert.equal(index.successorMap.get("segment-3").id, "segment-4");
});

for (const [name, mutate] of [
  ["missing predecessor", (s) => { s[2].continuedFromSegmentId = "absent"; }],
  ["missing continuation", (s) => { s[2].continuedFromSegmentId = null; }],
  ["self reference", (s) => { s[2].continuedFromSegmentId = s[2].id; }],
  ["wrong cycle", (s) => { s[1].cycle = { id: "cycle-b" }; }],
  ["skipped predecessor", (s) => { s[2].continuedFromSegmentId = s[0].id; }],
  ["duplicate sequence and branch", (s) => {
    s[2].cycleSegmentSequence = 2; s[2].continuedFromSegmentId = s[0].id;
  }],
  ["work reversal across a revisit", (s) => {
    s[0].sessionWorkSequence = 2; s[2].sessionWorkSequence = 1;
  }],
  ["duplicate work across a revisit", (s) => { s[2].sessionWorkSequence = 1; }],
]) {
  test(`rejects ${name}`, () => {
    const frontend = loadFrontend();
    const index = history();
    mutate(index.cycles[0].segments);
    frontend.validateDirectionalSegments(index);
    assert.ok(index.integrityErrors.some((error) => error.fatal));
  });
}

test("same-session continuation still requires increasing work order", () => {
  const frontend = loadFrontend();
  const valid = history([[28, 1], [28, 2]]);
  frontend.validateDirectionalSegments(valid);
  assert.equal(valid.integrityErrors.length, 0);
  const invalid = history([[28, 2], [28, 1]]);
  frontend.validateDirectionalSegments(invalid);
  assert.ok(invalid.integrityErrors.some((error) => error.fatal));
});

function textNodes(element) {
  return [element.textContent, ...element.children.flatMap(textNodes)].filter(Boolean);
}

function verification(state = "pass") {
  return { outcome: state, rows: [{ check_id: "planned-save", state }], detailed_raw_evidence: JSON.stringify({
    schema: "xavi.stage8-report-evidence.v1", scope: "MD 1개 · 명령 2회", limitations: "장시간 감시는 미검증",
    checks: [{ id: "planned-save", name: "생성 자료 저장", method: "MD를 저장하고 render bytes와 비교", actual_result: "8개 파일 일치" }],
    artifacts: [],
  }) };
}

test("check names, method, actual results, scope and exclusions are visible without opening disclosures", () => {
  const frontend = loadFrontend();
  frontend.renderStage8Matrix(frontend.root, verification());
  const table = frontend.root.children[0].children.find(child => child.tag === "table");
  assert.ok(table);
  for (const expected of ["생성 자료 저장", "MD를 저장하고 render bytes와 비교", "8개 파일 일치", "PASS"]) {
    assert.ok(textNodes(table).includes(expected), expected);
  }
  assert.ok(textNodes(frontend.root).includes("장시간 감시는 미검증"));
});

test("missing legacy detail and mismatched check identities cannot produce invented explanations", () => {
  const frontend = loadFrontend();
  const matrix = verification();
  matrix.detailed_raw_evidence = "Old raw return with commands and separate comparison files.";
  assert.equal(frontend.stage8ReportDetails(matrix), null);
  frontend.renderStage8Matrix(frontend.root, matrix);
  assert.ok(textNodes(frontend.root).includes("검사 이름 미제공"));
  const mismatch = verification();
  mismatch.rows[0].check_id = "different-check";
  assert.equal(frontend.stage8ReportDetails(mismatch), null);
});

test("selective verification shows adoption separately from new execution", () => {
  const frontend = loadFrontend();
  const matrix = verification();
  matrix.execution_summary = { executed: 2, adopted: 16, unrun: 0 };
  const detail = JSON.parse(matrix.detailed_raw_evidence);
  matrix.rows = Array.from({length:18}, (_, i) => ({check_id:`C${i + 1}`,state:"pass"}));
  detail.checks = matrix.rows.map((row, i) => ({...detail.checks[0], id:row.check_id,
    basis:i < 16 ? {kind:"adopted",source:{record_id:"original-execution"}} : {kind:"executed"}}));
  matrix.detailed_raw_evidence = JSON.stringify(detail);
  frontend.renderStage8Matrix(frontend.root, matrix);
  const text = textNodes(frontend.root).join("\n");
  assert.ok(text.includes("이번 신규 실행"));
  assert.ok(text.includes("이전 PASS 채택"));
  assert.ok(text.includes("이전 PASS 채택 · original-execution"));
  assert.ok(text.includes("이번 시도에서 실행"));
});

test("latest failure is displayed before an earlier accepted PASS, which remains available", () => {
  const frontend = loadFrontend();
  const stage = { stage: 8, attempts: [
    { sequence: 8, primary: { sequence: 8, stage8_check_matrix: verification(), orchestra_decisions: [{ kind: "accepted-for-report", next: { kind: "enter", stage: 9 } }] } },
    { sequence: 9, primary: { sequence: 9, stage8_check_matrix: verification("fail"), orchestra_decisions: [] } },
  ] };
  const rendered = frontend.renderStage(stage, { sequence: 1 }, {});
  const latest = rendered.children.find(child => child.tag === "article");
  assert.ok(textNodes(latest).includes("FAIL"));
  assert.ok(!textNodes(latest).includes("최종 채택 검사"));
  const previous = rendered.children.find(child => child.tag === "details");
  assert.equal(previous.open, false);
  assert.ok(textNodes(previous).includes("PASS"));
});

test("cycle landing leads with real work and links to the applicable stage", () => {
  const frontend = loadFrontend();
  const stages = Array.from({ length: 8 }, (_, i) => ({ stage: i + 1, attempts: [] }));
  const presentation = { transformation_status: "available", derived: {
    one_line_summary_ko: "자료 저장 오류 수정", work_performed_ko: "중복 저장 수정", rationale_ko: "재실행 때 중복 발생",
    result_and_impact_ko: "기존 자료 보존", verification_ko: "집중 검사 통과", remaining_and_next_ko: "장시간 실행 미검증",
  } };
  stages[4].attempts.push({ presentation });
  const cycle = { sequence: 1, title: "자료 정리", compactStages: stages, stages: stages.map(stage => ({ ...stage, attempts: [] })) };
  cycle.stages[4].attempts.push({ primary: { code_changes: { outcome: "changed", files: [{ path: "save.rs" }] } } });
  const rendered = frontend.renderCycleResultPage(cycle);
  assert.ok(textNodes(rendered).includes("자료 정리"));
  assert.ok(textNodes(rendered).includes("장시간 실행 미검증"));
  assert.ok(textNodes(rendered).includes("기록된 코드 변경: 1개 파일"));
  assert.ok(rendered.children[1].children.some(child => child.href === "#cycle/1/stage/5"));
});

function descendants(element) { return [element, ...element.children.flatMap(descendants)]; }

function mixedChanges() {
  const reference = { record_order: 1, record_id: "return", source_ref: "canonical:return", payload_sha256: "a".repeat(64) };
  return { format: "xavi.stage-code-change-set.v2", outcome: "changed", unavailable_reason: null,
    correction_bases: [], source_reference: reference, files: [
      { path: "src/lib.rs", change_kind: "added", language: "rust", reason: "구현",
        before_sha256: null, after_sha256: "a".repeat(64), diff_unavailable_reason: null,
        hunks: [{ old_start: 0, old_count: 0, new_start: 1, new_count: 1,
          lines: [{ kind: "addition", old_line: null, new_line: 1, text: "fn main() {}" }] }] },
      { path: "assets/logo.png", change_kind: "added", language: "binary", reason: "제공 로고",
        before_sha256: null, after_sha256: "b".repeat(64), hunks: [],
        diff_unavailable_reason: { code: "binary-change", detail: "PNG 이미지" } },
    ] };
}

test("mixed text and binary changes both remain selectable with separate diff availability", () => {
  const frontend = loadFrontend();
  const changes = mixedChanges();
  const attempt = { sequence: 5, code_changes: changes };
  const cycle = { sequence: 1, stages: Array.from({ length: 8 }, () => ({ attempts: [] })) };
  frontend.renderChanges(frontend.root, cycle, cycle, attempt, 5);
  const buttons = descendants(frontend.root).find(node => node.className === "code-file-selector").children;
  assert.deepEqual(buttons.map(button => button.textContent), ["src/lib.rs", "assets/logo.png"]);
  assert.ok(textNodes(frontend.root).includes("fn main() {}"));
  buttons[1].events.click();
  assert.ok(textNodes(frontend.root).includes("PNG 이미지"));
  assert.ok(!textNodes(frontend.root).includes("fn main() {}"));
  assert.equal(buttons[1]["aria-pressed"], "true");
  buttons[0].events.click();
  assert.ok(textNodes(frontend.root).includes("fn main() {}"));
  assert.equal(changes.files.length, 2);
});

test("legacy unavailable prose is a closed source disclosure, never a file list", () => {
  const frontend = loadFrontend();
  const detail = "Stage 5 implementation completed. Long original explanation <b>literal</b>";
  frontend.renderChanges(frontend.root, { sequence: 1 }, {}, { sequence: 5, code_changes: {
    outcome: "unavailable", files: [], unavailable_reason: { code: "binary-change", detail },
  } }, 5);
  const disclosure = descendants(frontend.root).find(node => node.tag === "details");
  assert.equal(disclosure.open, false);
  assert.ok(textNodes(disclosure).includes(detail));
  assert.ok(!frontend.root.children[0].children.filter(node => node.tag === "p").some(node => node.textContent === detail));
});

test("V2 frontend rejects absent or contradictory per-file diff evidence", () => {
  const frontend = loadFrontend();
  const validate = changes => {
    const attempt = { orchestra_decisions: [], raw_evidence: [], disclosures: [],
      attempt_fragment_role: null, orchestra_decision: null, delegated_instruction: null,
      code_changes: changes, review_findings: null, orchestration_exchange: null,
      stage8_check_matrix: null, derived_developer_presentation: null };
    const index = { integrityErrors: [] };
    frontend.validateNativeAttemptShape(attempt, 5, "attempt", index);
    return index.integrityErrors;
  };
  assert.equal(validate(mixedChanges()).length, 0);
  for (const mutate of [
    c => { delete c.files[0].diff_unavailable_reason; },
    c => { c.files[0].hunks = []; },
    c => { c.files[1].hunks = c.files[0].hunks; },
    c => { c.files[1].after_sha256 = null; },
  ]) {
    const changes = mixedChanges(); mutate(changes);
    assert.ok(validate(changes).length > 0);
  }
});

for (const outcome of ["changed", "unavailable"]) {
  test(`whole task leads after a small final correction when implementation is ${outcome}`, () => {
    const frontend = loadFrontend();
    const presentation = title => ({ transformation_status: "available", derived: {
      one_line_summary_ko: title, work_performed_ko: "한영 사이트 전체 구현", rationale_ko: "소개와 광고",
      result_and_impact_ko: "사이트 완성", verification_ko: "검사 완료", remaining_and_next_ko: "배포 안내",
    } });
    const compactStages = Array.from({ length: 8 }, (_, i) => ({ stage: i + 1, attempts: [] }));
    compactStages[0].attempts.push({ presentation: presentation("OdysseAI 한영 소개 사이트 구현") });
    compactStages[4].attempts.push({ presentation: presentation("독립 사이트 구현") });
    compactStages[6].attempts.push({ presentation: presentation("시도18의 데스크톱 장식 넘침 CSS 수정") });
    const stages = compactStages.map(stage => ({ ...stage, attempts: [] }));
    stages[4].attempts.push({ primary: { code_changes: { outcome, files: [] } } });
    stages[6].attempts.push({ primary: { code_changes: { outcome: "changed", files: [{ path: "site.css" }] } } });
    const rendered = frontend.renderCycleResultPage({ sequence: 1, title: "사이트", compactStages, stages });
    const article = rendered.children[1];
    assert.equal(article.children.find(node => node.tag === "h4").textContent, "OdysseAI 한영 소개 사이트 구현");
    assert.ok(article.children.some(node => node.href === "#cycle/1/stage/5"));
    assert.ok(!article.children.filter(node => node.tag === "h4").some(node => node.textContent.includes("시도18")));
    assert.ok(textNodes(article).includes("시도18의 데스크톱 장식 넘침 CSS 수정"), "correction stays in its stage history");
  });
}

test("verification-only work still leads with Stage 8", () => {
  const frontend = loadFrontend();
  const compactStages = Array.from({ length: 8 }, (_, i) => ({ stage: i + 1, attempts: [] }));
  compactStages[7].attempts.push({ stage8_matrix_result: verification() });
  const stages = compactStages.map(stage => ({ ...stage, attempts: [] }));
  stages[4].attempts.push({ primary: { code_changes: { outcome: "no-change", files: [] } } });
  const rendered = frontend.renderCycleResultPage({ sequence: 1, title: "실제 기능 검사", compactStages, stages });
  assert.ok(rendered.children[1].children.some(node => node.href === "#cycle/1/stage/8"));
});

test("error screen exposes the actual fatal cause as text and preserves the source", () => {
  const frontend = loadFrontend();
  const cause = "이전 작업 구간 누락 <img src=x onerror=alert(1)>";
  const index = { integrityErrors: [{ message: cause, fatal: true }, { message: "nonfatal", fatal: false }] };
  frontend.renderIntegrity(index, "generic reason");
  assert.ok(textNodes(frontend.root).includes(cause));
  assert.ok(!textNodes(frontend.root).includes("nonfatal"));
  assert.equal(index.integrityErrors[0].message, cause);
  assert.equal(frontend.root.children[0].children.at(-1).children[0].tag, "li");
});

test("selection failure uses the caller's reason when there is no fatal index error", () => {
  const frontend = loadFrontend();
  frontend.renderIntegrity({ integrityErrors: [] }, "선택한 작업싸이클 기록이 없습니다.");
  assert.ok(textNodes(frontend.root).includes("선택한 작업싸이클 기록이 없습니다."));
});

if (process.env.ODY_CASE14_REPORT) {
  test("the actual immutable publication accepts its stored 28 to 29 to 28 history", () => {
    const frontend = loadFrontend();
    const bytes = fs.readFileSync(process.env.ODY_CASE14_REPORT);
    const report = JSON.parse(bytes);
    const before = JSON.stringify(report);
    const index = frontend.buildReportIndex(report);
    assert.deepEqual(Array.from(index.integrityErrors.filter((entry) => entry.fatal)), []);
    assert.ok(index.cycles.some((cycle) => cycle.segments.map((s) => s.session.sequence).join(",") === "28,29,28"));
    assert.equal(JSON.stringify(report), before);
    assert.ok(fs.readFileSync(process.env.ODY_CASE14_REPORT).equals(bytes));
  });
}


test("Case12 supplemental hunks retain source identity, original limitation and text escaping", () => {
  const frontend = loadFrontend();
  const original = { path: "content.rs", change_kind: "modified", before_sha256: "a".repeat(64), after_sha256: "b".repeat(64),
    hunks: [], diff_unavailable_reason: { code: "exceeds-return-bound", detail: "original" } };
  const reference = { payload_sha256: "c".repeat(64) };
  const supplemental = { availability: "available", source_payload_sha256: reference.payload_sha256, notice: "보완 자료 · 원본 보존",
    files: [{ ...original, diff_unavailable_reason: null, hunks: [{ old_start: 1, old_count: 1, new_start: 1, new_count: 1,
      lines: [{ kind: "deletion", old_line: 1, new_line: null, text: "old" },
        { kind: "addition", old_line: null, new_line: 1, text: "<script>exact code</script>" }] }] }] };
  frontend.renderCodeSupplement(frontend.root, original, reference, supplemental);
  assert.equal(descendants(frontend.root).filter(node => node.className?.startsWith("code-line code-line-")).length, 2);
  assert.ok(descendants(frontend.root).some(node => node.tag === "code" && node.textContent === "<script>exact code</script>"));
  assert.deepEqual(original.hunks, []);
  assert.equal(original.diff_unavailable_reason.code, "exceeds-return-bound");
  for (const bad of [{ ...supplemental, source_payload_sha256: "d".repeat(64) },
    { ...supplemental, files: [{ ...supplemental.files[0], after_sha256: "wrong" }] },
    { availability: "unavailable", reason: "missing" }]) {
    assert.throws(() => frontend.renderCodeSupplement(frontend.root, original, reference, bad));
  }
});
