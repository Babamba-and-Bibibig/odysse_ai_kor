# 수정 전 보호할 핵심 동작

## 등록 기준과 사용법

- **등록 대상** — 다시 발생할 위험이 구체적인 복잡·중대·민감한 동작만 관리한다. 파일·함수, 보호 이유, 허용·금지할 동작, 실패 뒤 복구 경로와 근거를 남긴다. 같은 목적은 기존 항목을 갱신한다.
- **수정 전** — 목록에서 관련 항목을 고르고 [00의 구조](00_base_code_structrue.md)와 실제 호출·저장·소비 경로를 확인한다. 과거 기록이나 05 자체가 잘못됐을 수 있다. 최신 요구·원래 근거·현재 구현과 대조해 무엇을 유지·변경·대체·폐기할지 판단한다.
- **충돌 시** — [확정 우선순위](01_full_implementation_plan.md#cycle-design-priorities)와 [종료 기준](../starter.md#mode-and-exit)을 따른다. 미해결 충돌은 [수정 지침](../skills/ody-edit-guidelines/SKILL.md)에 따라 알린다. 보호할 동작과 대체 경로·검증 조건을 정하고 승인 범위에서 구현·검사·05를 맞춘다.
- **기록과 검증** — 문제·계획은 [현재 Case](03_defects_and_cases.md), 지난 사건·검사 결과는 [이력](03_case_history.md)에 둔다. 단순 변경이나 근거 없는 우려를 쌓지 않는다. 새 검사 전 [검증 원칙](#fresh-verification)을, 여러 Case의 마감·진행 정책 변경 전 [공통 점검](#change-review)을 확인한다.


## 보호 항목 목록

- [05-01. 같은 세션·턴에도 서로 다른 입력이 있다](#guard-05-01)
- [05-02. 새 권한은 이전 실행 사실을 지우지 않는다](#guard-05-02)
- [05-03. 작업공간 관측과 실행 권한을 구분한다](#guard-05-03)
- [05-04. 실제 Stop·종료 근거·연결 해제를 구분한다](#guard-05-04)
- [05-18. 호스트 요청 관측·화면·결정을 구분한다](#guard-05-18)
- [05-19. 제품 자동 마감과 Ody 수동 마감을 구분한다](#guard-05-19)
- [05-05. 관리 문서가 제품 수정 권한을 만들지 않는다](#guard-05-05)
- [05-06. 검증된 이전 기록을 재사용하되 무결성을 지킨다](#guard-05-06)
- [05-07. 보고 반환 형식과 수락을 별도로 검사한다](#guard-05-07)
- [05-08. 게시·서버 접근·화면 표시를 구분한다](#guard-05-08)
- [05-09. 지시·대기의 불필요한 반복을 줄인다](#guard-05-09)
- [05-10. 필수 검사 실패와 보조 오류를 구분한다](#guard-05-10)
- [05-11. 실제 근거와 보고 요약의 권위를 구분한다](#guard-05-11)
- [05-12. 복구는 원래 신원과 FAIL을 보존한다](#guard-05-12)
- [05-13. 저장 경합은 실행 재시도를 승인하지 않는다](#guard-05-13)
- [05-14. UUID 관측과 재개를 실제 위임에 연결한다](#guard-05-14)
- [05-15. 전송 필터링에서도 근거 신원을 보존한다](#guard-05-15)
- [05-16. 배포 소스와 사용자 상태를 분리한다](#guard-05-16)
- [05-17. 세션 등록 순서는 작업 진행 순서가 아니다](#guard-05-17)

<a id="change-review"></a>

## 여러 Case의 마감과 진행 정책 변경

유효한 보호 항목은 Case를 이관한 뒤에도 유지한다. 핵심 변경에 맞춰 05를 갱신하고 변동이 없을 때만 `NO CHANGE`로 둔다. 거절 한 건이나 문구 변경만으로 전체 적용·설치·실전 성공을 주장하지 않는다.

**Case 마감과 마지막 전체 검사:** 여러 Case로 나눈 구조/흐름 수정은 기본 번호 순서로 한 세션에 하나씩 진행하되 사용자가 해당 세션의 수정 범위·순서를 명시하면 그 지시를 우선한다. 각 Case 끝에서 실제 caller·공유 validator·저장/재생·next-operation/실행·보고/종료를 다시 대조하고 정상 허용과 금지 뒤의 적법한 다음 행동을 함께 확인한다. 마지막에는 변경 간 연결·회귀·권한·비용·설치/실전 확인 범위를 별도로 검토한다. 이 최종 검토로 개별 검사를 대신하거나 새로운 런타임 통과 조건을 추가하지 않는다.  유효한 기존 결과를 재사용하고 새 결합 위험/변경/실패에 필요한 집중 검사만 추가하며 실전 인수를 문서/소스 검사로 대체하지 않는다.

**2026-11-02 목표 변경과 현재 구현:** [01의 순방향 단일 싸이클 목표](01_full_implementation_plan.md#forward-cycle-policy)가 기존 역단계 허용 목표를 대체했다. 같은 단계의 재지시·재시도와 각 단계의 역할은 유지하고, 프로젝트 오류는 HTML에 상세히 보고하고 보고·정식 종료를 마친 싸이클은 성공으로 표시한다. Ody가 진행할 수 없는 장애는 즉시 종료하고 수행 미완료와 미확정 효과를 보존한다. DB 기록은 종료의 선행조건이 아니다. 과거 역단계·이전 실패 종료 원문은 저장 호환 근거이며 새 실행 권한이 아니다. 변경 대상·성능 비용·충돌과 검증을 함께 대조한다.

신규 쓰기 정책을 바꿔도 과거 action/codec·원문·해시·FAIL/UNRUN·불변 발행물을 바꾸지 않는다. 도메인/서비스의 과거 재생 경로까지 신규 역단계 금지를 일괄 적용하지 않고, 실패 보고 소비 경로 없이 전환만 막지 않는다. 같은 snapshot의 해석/근거 참조를 공유하되 쓰기 직전 현재 권한·상태 검증을 생략하지 않는다. 기존 보호 목적·새 허용/금지·정상 대기/실행 중 반례를 실제 구현과 함께 갱신한다.

**구체적인 공유 경로의 주의:** `stage_transition::validate→build`와 Stage8의 신규/과거 판단 검증은 공통 함수를 사용한다. 새 역단계 금지를 그 함수 전체에 적용하면 기존 DB의 판독·재생까지 거절될 수 있다. `CanonicalSourceCommit`의 action 검증·store 후보/과거 읽기도 함께 대조하고 외부 `legacy` 옵션으로 신규 쓰기를 우회하지 않는다. `BashAdmissionStore`의 파일 관측은 canonical DB snapshot에 포함되지 않으므로 기존 잠금·최신 외부 관측을 유지한다. application/domain에 DB·호스트 구현 의존을 추가하지 않고 바깥 adapter가 제한된 사실을 전달한다. 계층 간 책임과 전체 흐름을 함께 검토하기 위한 보호 기준이다.



<a id="fresh-verification"></a>

## 새 수정의 검증 원칙

새 수정에 사용하는 테스트·검증 코드는 매번 새로 작성한다. 이전 코드를 복사·재사용하거나 재실행해 새 검증을 대신하지 않는다. 기대 결과는 사용자 요구·승인된 수용 조건·이번 원본 사건에서 도출하며 현재 구현이나 과거 assertion을 정답으로 삼지 않는다. 정상·금지·복구 경로를 함께 확인한다.

과거 테스트·FAIL/UNRUN·저장 PASS 호환은 보존하되 이번 완료 근거로 전용하지 않는다. 아래 driver·채택·기존 자동 검사 설명도 이 원칙의 예외가 아니다. 같은 수정에서 이미 확보한 유효한 결과는 새 변경·실패·구체적 우려 없이 반복하지 않는다. 매번 새 검증 코드를 작성하는 의무와 이를 상시 회귀 테스트로 유지할지는 [01의 검사 범위·비용 기준](01_full_implementation_plan.md#검사의-범위와-비용)에서 구분한다.

문서만 바꾸는 작업은 변경 문단·참조·diff·공백을 검수하며 제품 테스트·빌드를 추가하지 않는다.

<a id="guard-05-01"></a>

## 05-01. 같은 세션·턴에도 서로 다른 입력이 있다

세션·턴만으로 중복을 판단하지 않고 정확한 원문 바이트와 근거를 대조한다. 원본 해시·수신 순서·현재 권한·싸이클 잠금·최신 상태 검증을 보존한다. 입력 연결은 단계·시도의 승인이나 완료가 아니다. 연결 후 다음 제어 작업을 새로 조회하며 이전 상태의 명령을 재사용하지 않는다. 원본 수신만으로 정식 연결 성공을 판단하지 않는다. 정식 source에 연결되지 않은 현재 훅 입력은 Unconfirmed/scope_only 관측이다. UserPromptSubmit이라는 이름이나 같은 DB/cycle만으로 사람의 입력·루트 권한을 증명하지 않는다. 과거 정확한 영수증은 역할·본문·메타데이터를 다시 쓰지 않고 재생하며 권한 승격 근거로 사용하지 않는다.

시작 표식만의 접수와 작업 목적 확정은 다르다. 목적이 없으면 기존 Stage1 질문 대기를 사용하고, 대화에서 추정한 목적은 이번 싸이클의 목적이 맞는지 확인받는다. 원래 시작 입력을 채워 쓰지 않고 질문·실제 답변·목적을 포함한 판단을 기존 연결로 보존한다. 확인 전 RequestAccepted나 계획 승인으로 승격하지 않는다. 목적 확인 전 수동 종료도 가능해야 하며, 표시할 과제 본문 부재를 원문·계보의 부재로 오판하지 않는다. 절차는 [10단계 지침 §3.1](../JOB_CYCLE_FLOW.md#stage-1)을 따른다.

요청 질문의 선택/직접 입력 답변을 다룰 때는 실제 질문·응답 소유, 호스트 전달 원문, 훅의 접수/차단, 모델 전달 여부를 구분한다. 설명·인용에 포함된 제어 표식의 분류를 고치면서 답변 본문을 지우거나 원래 요청 연결·현재 단계/권한·정확 재전달 보호를 약화하지 않는다. UI의 전송 대기만으로 실제 훅 수신이나 특정 차단 원인을 단정하지 않는다.

**새 명령·안내·과거 판독의 분리:** `systems/work-cycle/domain/src/cycle_prompt.rs`의 `CURRENT.input/only`는 첫 비어 있지 않은 줄을 trim한 뒤 현재판 표식으로 시작하는 경우만 명령으로 판독한다. 앞 공백/빈 줄과 뒤 설명은 허용하되 같은 명령 줄의 서로 다른 표식은 Ambiguous로 거절하고 뒤 줄은 데이터로 보존한다. `needs_guidance`는 명령이 아닌 첫 내용 줄에서 현재 표식의 잘못된 위치나 표식 앞부분의 가까운 철자만 검사한다. 인용·코드·JSON/XML·제목으로 시작한 줄과 후속 보고서 줄은 안내 탐색에서 제외한다. hook의 안내는 기존 일반 입력 응답을 보존하며 해당판 네 표식·위치를 설명할 뿐 자동 교정/실행하지 않는다. `stored_only/stored_plain`·`STORED_PROFILES`는 정확한 저장 신원·계보를 확인한 과거 판독에만 사용한다. 새 Start/Continue/Restart/End의 caller와 SQLite 신규 쓰기/정확 replay를 함께 대조하며 과거 포함 판독으로 신규 권한을 열지 않는다. 첫 줄부터 정확한 명령으로 시작하는 붙여넣기 원문은 명령과 구별할 수 없다는 한계를 유지한다.

입력 검토의 작성자 생성과 복구 검증을 수정할 때 `input_review::{append,validate_record,author_runtime}`와 `control_boundary_service::identity_stream_matches`를 함께 맞춘다. `root_turn_recovery::latest_root`가 선택한 사용자 경계는 권한의 출처이며 Orchestra 작성자 신원을 그대로 복사할 대상이 아니다. v2는 같은 불변 prefix의 정식 RecoveryAuthority와 현재 경계의 실제 session/turn으로 작성자를 구성하고 `root`·`inputs`의 원래 SourceRef를 보존한다. 생성·전용 검증은 같은 작성자 규칙을 사용하고, 공통 복구는 VerificationInputReview 종류에 정확한 root provenance를 요구한다. 사용자 경계를 전역 선택에서 제외하거나 일반 RuntimeBoundary를 허용하지 않는다. v1은 기존의 정확한 runtime 복사·참조 계약으로 읽되 잘못된 사용자 작성자를 실행 가능한 복구로 보정하지 않는다. 기존 바이트·해시·종료와 control tag 16·DB 스키마를 보존한다. 동일 snapshot의 검증을 공유하고 저장 전에 문맥을 끝낸다.

<a id="guard-05-02"></a>

## 05-02. 새 권한은 이전 실행 사실을 지우지 않는다

최초 검토·실행·판단·후속 작업은 유효한 UserContinuation을 포함한 동일한 현재 루트를 선택한다. 이전 최신 상태에서 발급됐고 아직 실행하지 않은 Pending만 대체한다. 새 소유자는 미실행 옛 지시를 검토·수정한다. 시작된 작업의 늦은 Post와 반환은 원래 계보로 수신한다. Executing·PartialOrUnknown·새로 발급된 Pending을 버리거나 재시도 권한을 추정하지 않는다.

`run_protected_cycle_with_io`는 기존 `canonical_cycle_entrypoint::validate_protected_input`에서 `dispatch-review`의 `InitialReviewInput::decode`를 실행 시작 전에 호출한다. 실제 처리·저장 검증도 같은 decoder를 유지한다. 후속 수정에서는 이 실행 시작 경계를 함께 대조한다. 명령별 형식·허용값 검사를 실제 효과 전에 수행하는 것과 시작 뒤 효과 불명을 구분한다. 오류 문자열·DB 행 부재로 무효과를 추정하거나 대소문자를 자동 변환하지 않는다. 최신 권한 검증·실제 시작 뒤 저장 실패/응답 유실의 재실행 금지는 유지한다.

배정의 허용 인자와 새 담당 이름은 `dispatch_identity`로 준비와 실제 저장에서 똑같이 검사한다. 새 배정의 목적은 필수이며, 저장된 정확 재생에서 목적 생략은 허용한다. 실행을 시작한 뒤 효과가 불확실하면 `Unknown` 관측과 `PartialOrUnknownEffect`를 유지한다. 미시작 교정을 권하거나 오류 문구만으로 필수 저장 장애를 단정하지 않는다.

`plan`은 `prepare_plan_append`와 `ControlBoundaryService::validate_plan_from_snapshot`을 실행 전 검사와 실제 append에서 공유한다. 본문 hash/bytes·revision·현재 권위·정확한 활성 판단·동일 ID 재생을 시작 전에 검증하며, 저장 시점의 최신 근거도 다시 검증한다. Stage2의 신규 정상 활성은 1→2와 같은 단계 재시도다. 이미 저장된 3→2·8→2는 원래 위임 반환·판단 전체를 검증해 과거 상태로 읽으며 새 역단계 생성은 금지한다. 보충 입력 뒤에도 의미상 활성 판단을 참조하고 실제 최신 head에 append한다. 불명 효과를 무효과로 다시 분류하거나 원래 FAIL/UNRUN을 바꾸지 않는다.

`approve/correct`는 `prepare_plan_decision`과 application의 `validate_plan_decision_from_snapshot`을 실행 시작 전 검사와 실제 append에서 공유한다. 신규 CLI는 실제 pending과 빈 stdin/정확한 옵션을 요구하며 서비스 직접 source 진입은 보존한다. 정확 replay는 원래 prefix의 source·plan ID/revision·scope/action을 대조하고 현재 pending을 다시 요구하지 않는다. 쓰기 직전 최신 snapshot 검증·원래 저장 원문/태그·시작 뒤 불명 효과 분류를 유지한다. 신규 호출의 source 검증과 과거 DB 판독을 혼동하지 않는다. 

<a id="guard-05-03"></a>

## 05-03. 작업공간 관측과 실행 권한을 구분한다

실제 종료까지 연결된 싸이클을 일반 세션 재시작 너머로 유지한다. 정식 연결 전에도 범위 안 이벤트를 관측하되 실행 권한을 주지 않는다. SessionStart에서 턴·루트를 합성하지 않는다. 같은 세션의 새 복구 턴은 실제 PreToolUse/Stop에서 같은 부모의 공개 thread/read·rootTurnId 계보가 확인될 때만 state-neutral `RootTurnRecovery`로 연결한다. 이전 턴은 interrupted/failed, 현재 턴은 유일한 최신 inProgress이며 같은 root session·parent여야 하고 새 사용자 입력이 없어야 한다. 전체 항목이 없는 summary/notLoaded, child·과거·종료·의도적인 중단 인계·문서 마감은 자동 연결 근거가 아니다. 정확한 훅·선택한 호스트 관측·이전 formal root·현재 head를 보존하고 잠금 뒤 다시 확인한다. 연속 복구는 이전에 저장한 rootTurnId chain과도 일치해야 하며 실제 사용자 경계 뒤 새 chain과 구분한다. cycle 전체 마감 의도를 호스트 조회 전과 잠금 뒤 확인하고 RuntimeBoundary를 실제 사용자 입력이나 마감 소유권으로 바꾸지 않는다. 실제 보충 입력이 우선하며 일반 질문도 연결될 수 있다. Stage 3 승인용 `job_cycle continue)`을 복구의 필수조건으로 요구하지 않는다. 연결은 승인·단계·시도·담당·반환·불명 효과를 변경하거나 실행 재개를 증명하지 않는다. 정상 세션 중단만 자동 인계하고 Blocked·오류 상태를 무조건 재개하지 않는다. 허용된 복구·예외 실패 종료는 [05-04](#guard-05-04)를 따르며 의도적인 중단 인계의 수동 복구·종료 경계는 유지한다. 검증된 BootstrapRoot/ProjectRoot 안의 루트 입력만 연결하고 기존 cwd 없는 자료 읽기 호환을 보존한다. 재방문은 최초 관측을 고치지 않고 새 구간을 만든다. 정확한 재생은 싸이클과 대상 정식 기록을 선택한다. 유지보수는 제품 Git 상태에 의존하지 않으며 조회·설정 실패를 유지보수로 간주하지 않는다.

**현재 구현·과거 재생:** `services/stage_transition.rs`의 공통 검증·저장·재생과 `canonical_cycle_entrypoint/stage_transition.rs`의 보호 진입은 [단계 재진입](../JOB_CYCLE_FLOW.md#stage-reentry)의 같은 계약을 사용한다. `StageTransitionReviewed`(tag33)를 일반 판단 경로로 저장하거나 pending/실행 중/결과 불명·미검토 반환·종료를 새 시도로 우회하지 않는다. 유지 산출물은 현재 승인 뒤의 실제 채택·최신 반환과 대조하고, 영향받는 의존성과 동시에 재사용하지 않는다. 다음 지시의 cautions와 replay까지 같은 전환 원문·참조가 전달되어야 한다. 새 진행은 현재보다 낮지 않은 단계만 허용하고 Stage10에서 재진입하지 않는다. 제품/목표 변경은 실제 결과와 미수행 요구를 보고한 뒤 실제 사용자 Start의 별도 싸이클로 넘긴다. 과거 전체 재계획의 원문/승인은 그대로 읽는다. 좁은 검사 정의 변경은 `verification_revision`을 가진 전환 v2로 따로 결속하며 아래05-10의 개정·제외 계약을 따른다.

**신규 진행과 과거 action의 분리:** `canonical_cycle::apply_judgment`는 기존 상태 검증 뒤 `validate_forward_decision`을 적용하고, `PersistedCycleAction::replay/replay_transition`은 원래 의미를 재생한다. `stage_transition::validate→build`의 불변 참조/승인 검사를 신규 방향 gate로 바꾸지 않는다. `CanonicalSourceCommit::validate_new_progress`를 실제 SQLite 신규 append에서 호출하며 정확한 기존 source/action 재전달은 전체 이력 검증 뒤 기존 receipt만 돌려준다. CLI 입력 버전/boolean으로 옛 전환 쓰기를 열지 않는다. 손상 이력·최신 head/root·잠금/CAS 검사를 생략하거나 과거 codec/tag를 변경하지 않는다. next-operation/describe와 실제 Pre를 함께 맞추고 정상 같은 역할 보완·Continue·검토된 RetryStage를 유지한다. 

**Stage3 정정과 역할 경계:** `resume_correction`의 실제 UserBoundary/WaitResume는 `TerminatePlanChange`→`cycle early-terminate`로 이어진다. `stage3_early_termination`이 정확한 current head/root·plan ID/revision·정정 원문과 구체적 변경 계획을 검증해 별도 `EarlyTerminated`를 저장한다. 일반 판단·승인·설명 질문으로 이 전이를 만들지 않는다. 기존 plan/원문·Stage3 시도와 시각은 그대로 참조하고 `changed_plan`을 새 Start 요청문에도 동일하게 사용한다. 신규 계획 정정의 partial-report append만 거절하고 과거 WaitResume→부분 보고의 검증·codec/DB 재생은 보존한다. 실제 프로젝트 문제의 적법한 부분 보고, 정상 승인→Stage4, 질문/호스트 대기는 유지한다. 공통 product-effect·actor·실제 배정·쓰기 보호를 우회하지 않는다.


**부분 보고의 주 작업과 선택 작업:** `codex_hook_entrypoint::case4_operation_intent`는 resolver가 이미 주 작업으로 제시한 `ReviewPartialReport`를 보조 조회로 덮어쓰지 않는다. 다른 주 작업에서 명시 선택할 때만 `partial_report_operation()`을 조회한다. 두 경우 모두 최신 snapshot·현재 root/head와 기존 Pending/Executing/Unknown 제약을 먼저 적용하며, 정상 승인 대기를 보고 실행권으로 바꾸지 않는다. 주 작업 표시만 가능하고 실제 보호 명령은 거절되는 연결 누락을 되살리지 않는다. 

**보고 권위의 제품 실행 금지:** `partial_report` 선택 경로와 실제 `codex_hook_entrypoint/product_effect::pre`·`product_effect_gate`는 보고 담당의 제품 patch·빌드/검사를 허용하지 않는다. `stage_transition::build`와 next-operation은 보고 전용 cycle의 일반 단계 전환을 함께 막는다. 과거 실제 승인이 선택 자료에 남아 있어도 보고 전용 주입을 Stage4~8 실행권으로 승격하지 않는다. 읽기·설명/보고 보완·기존 전용 발행만 해당 권위로 처리한다.

**정상 거절과 위임 조회의 구분:** `codex_hook_entrypoint/product_effect::pre`의 root 중복 실행 확인에서 Active Stage4~9용 `DelegatedLifecycleService::project_snapshot`을 비위임 상태에 호출하면 정상 승인 전 거절이 위임 오류·장애 종료로 바뀔 수 있다. 수정 시 상태 종류와 위임 단계 조건을 함께 적용하고 이후 actor·승인·배정/쓰기 검사는 계속 수행한다. 일반 허용으로 조기 반환하거나 도메인 단계 제한·실제 위임 오류를 무시하지 않는다. `current_child`의 기존 Active 조건은 유지하되 Stage8 번호만 검사하는 `managed_execution_gate`/verification 자료 분기와 `codex_hook_entrypoint.rs`의 검사·철회 명령도 실제 도달 조건을 대조한다. 비위임 요청의 정상 거절·근거 읽기·실제 위임 장애 종료를 함께 확인하며, 실제 delegated 사건의 과거 관측/정확 replay에는 일괄 조건을 덧씌우지 않는다.

<a id="guard-05-04"></a>

## 05-04. 실제 Stop·종료 근거·연결 해제를 구분한다

**독립 종료와 다음 시작의 연결:** 사용자 End·Ody 오류로 실행권이 폐기돼도 History는 Active·Paused·Published·TerminalPrepared에 남을 수 있다. 실제 새 Start에서 원래 미확정 실행을 검토하고, 새 예약/Stage1 요청을 쓰기 전에 **History의 정확한 마지막 cycle**과 설치·원본 사용자 종료 요청 또는 오류 종료 기록의 전체 해시·기존 canonical prefix를 대조한다. 최근 실패 파일 하나로 이전 History cycle을 대신하지 않는다. 검증된 근거만 `IndependentTerminationObserved`(kind10)/`IndependentlyTerminated`로 관측하며 정상 FinalClose·실제 Stop·외부 중단 성공을 합성하지 않는다. 이 별도 관측은 정상 History 완료를 새 시작의 필수조건으로 만들지 않는다. 종료 접수 시점에 History 후처리를 강제하지 않고 같은 근거의 재전달은 최초 관측 사건을 재사용한다. 나중에 생긴 보조 종료 영수증으로 먼저 소비한 원본을 바꾸지 않는다. 부분 저장된 세션 관측은 삭제하지 않으며 독립 종료 뒤 새 Start는 현재 실제 session/turn으로 후속 싸이클을 연다. 다른 cycle/설치·변조된 prefix·미확정 효과는 통과하지 않으며 실패는 새 싸이클을 만들기 전에 알린다. 기존 TerminalBound·구형 사건의 인코딩/해시·불변 발행물은 보존하고, 이전 싸이클의 목록 상태도 정상 완료로 바꾸지 않는다. 실제 새 입력 없이 과거 실패 Start를 재접수하지 않는다.

**직접 제어 입력의 보존:** `cycle_prompt::PromptMarkers::input`·`codex_hook_entrypoint::user_prompt_intent`는 사용자가 직접 보낸 첫 유효 행의 정식 표식을 해석하고, 질문 응답 wrapper·인용문 속 표식은 일반 입력으로 유지한다. 사용자의 명령이 필요한 안내는 [01의 직접 입력 원칙](01_full_implementation_plan.md#direct-control-input-policy)을 따른다. 질문/선택 도구로 End를 받거나 그 문제를 이유로 파서를 넓히면 의도하지 않은 제어 실행을 만들 수 있다. `termination::accept_end_before_observation`의 독립 End 접수·종료 기록·연결 정리는 보존한다. Stage3의 새 계획 조기 종료는 별도 canonical 상태·사유·목록 표시까지 연결해야 하며 기존 UserEnd/RuntimeFailure를 새 상태로 위장하지 않는다. Stage3 조기 종료는 전용 판단37·결정10·state fingerprint9와 History XTP5로 구분한다. 기존 코드 번호·hash를 바꾸지 않는다.

**Stage3 조기 종료의 전달·정리:** canonical 저장 성공, History 준비/결속, 실제 root Stop, 설치 연결 해제, 사용자 전달은 각각 확인한다. `EarlyTerminated`의 원래 root session/turn과 현재 실행 제약을 확인하며 다른 턴의 Stop·미확정 효과로 해제하지 않는다. History·해제 실패는 같은 종료 ID의 정리만 남기고 새 사용자/장애 종료·새 Start를 합성하지 않는다. CLI 브리핑은 정리 대기 사실을, Stop 해제 성공 알림은 실제 완료 사실을 표시한다. 최초 계획·변경 요청·변경 계획·실제 종료/정리 상태·복사 가능한 새 Start의 5항목은 생략하지 않는다. `stage3_early_termination::correction_text`는 정정 기록이 참조하는 근거로 직접 입력과 훅 입력을 구분한다. 대기·계획만 참조한 직접 입력은 JSON 모양이어도 그대로 표시한다. 훅 입력은 `prompt`만 표시해 세션·턴·경로를 노출하지 않는다. `history_binding_text`는 이력 준비와 해시 검증을 위해 원래 훅 본문을 포함하며 사용자 안내에 쓰지 않는다. 표시용 문구로 해시를 다시 계산하면 과거 준비 기록과 일치하지 않아 연결 해제가 막힐 수 있다. 이 경로에는 Stage9/10·HTML·보고서 서버·제품 9문서 마감을 요구하지 않는다. `hierarchy/projection::project_segment_boundary`도 실제 `PlanChangeTerminated`와 Stage3 시도를 `EarlyTermination`으로 표시한다. 전체 목록만 고치고 구간 경계를 확인 불가·실패·중단으로 남기지 않으며 manifest/웹의 같은 구분을 유지한다.

**현재 종료 계약(2026-11-10):** 실제 사용자 End 또는 확인된 Ody 진행 장애는 독립 terminal-control.v2를 먼저 공개하고 실행 권한을 폐기한다. DB·문서·History·담당 반환·잠금·root Stop을 그 선행조건으로 요구하지 않는다. 실제 root Stop에는 FinalizeRootStop을 보내며 외부 실행 취소는 확인 전 미확정으로 보고한다. 정상 완료는 기존 FinalClose를 사용한다. 아래의 XFT1/XFT2·action31/34·문서→History 설명은 **이미 저장된 과거 종료의 판독·정합성 및 정상 마감 경로**에 한정한다. 새 사용자/장애 종료를 그 순서로 지연시키지 않는다.

**End 뒤 제한적 담당 중단 요청:** `project_codex_hooks::resolve_installed_association`은 stop request만 수리돼도 실효 Unbound를 반환할 수 있다. 물리적 receipt 정리 여부만으로 권한을 판단하지 않는다. `termination::stop_request_gate`·`delegation_control::end_interrupt_authorized`의 연결을 수정할 때 원래 설치/cycle·실제 End 수신 root session/turn·미반환 실제 runtime target을 확인하고, 새 cycle·다른 actor·logical alias·spawn/followup으로 확장하지 않는다. 첫 End 대신 현재 호출과 정확히 일치하는 영수증을 사용한다. 원래 DB를 읽을 수 없으면 대상 확인은 미확정이지만 End 효력은 유지한다. `activity_trace::resolve_in_phase`는 End 요청만 남거나 End turn이 정본에 없는 경우도 정확한 원래 호출에 귀속해야 한다. Pre 권한과 Post 사실은 구별한다. 담당 반환·새 cycle 연결 뒤 늦게 온 Post에 현재 실행 허가를 다시 요구하거나 현재 cycle로 대신 귀속하지 않으며, 정본 root/완료/중단 성공을 합성하지 않는다.

새 종료 요약과 목록의 작업명은 `cycle_prompt::stored_task_description`으로 최초 입력의 첫 시작 위치에서만 현재/저장 언어판 표식 하나를 제거한다. 일반 설명 속 인용과 남은 표식은 보존하며 설명 없음과 원본 누락/비UTF8 오류를 구별한다. 이는 표시 규칙이며 `CURRENT`의 신규 명령 문법을 넓히지 않는다. `close_stream_validation`은 과거 종료 요약의 당시 `replacen`·정규화·길이 제한·언어별 정확 형식도 별도로 검증한다. 빈 작업의 설명도 당시 한국어/영어 프로필의 정확한 문구로 판독하며 현재 표시 번역을 과거 저장 바이트에 소급하지 않는다. 새 append는 새 요약을 요구하고 과거 payload/hash/종료 행·History는 다시 쓰지 않는다. 해독은 같은 검증 안에서 한 번 수행하고 원문 계보·현재 Stop·문서 완료/소유권의 기존 검증을 유지한다.

운영 오류 종료의 `ControlBoundaryService::operational_failure_pending_boundary`는 **단계 번호와 실제 상태를 함께 구분**한다. `ReportCloseOperations`는 보고 담당의 반환을 채택한 뒤에도 Stage9 attempt를 보존하므로 Active 전용 위임 조회에 넣지 않는다. 기존 `validate_current_accepted_stage9_reporter`로 현재 시도의 정확한 injection·실제 반환·채택 판단을 확인한다. Active의 실제 실행/반환·미실행 증명, 선행 permission 대기, 최신 root/head와 보호 명령의 Pending/Executing/Unknown은 유지한다. 이 공통 검사를 실제 Stop 준비와 최종 실패 증거 검증이 함께 소비한다. Waiting/Blocked를 무조건 통과시키거나 `DelegatedAttempt::from_active`의 제한을 풀지 않는다.

`terminal::close_unresolved_protected_effect`→`close_failed_cycle`의 알림 검증은 `CodexHookResponse::encode`가 실제 전달하는 `systemMessage`와 `FailureTerminationEvidenceV1`의 고정 이유·요약을 함께 확인한다. Debug 출력의 옛 부분 문자열이나 실행 전 next-operation 안내를 Stop 알림의 계약으로 쓰지 않는다. 표시 일치만으로 완료하지 않고 Pending/Executing 대기, 원래 미확정 효과·Stop·단계/시도·이전 기록, 실패 종료·History·해제의 각 근거를 보존한다.

**확정한 결과 기준:** 프로젝트 오류는 상세 HTML에 남기고 보고·최종 전달·정식 종료까지 마친 **싸이클은 성공**이다. Ody/싸이클 실행 환경의 장애로 진행 불가이면 **싸이클 실패를 기록하고 즉시 종료**한다. 수행은 해당 단계에서 미완료이며 성공 Stage10을 만들지 않는다. 정상 대기/입력 거절과 실제 운영 장애는 실패한 기능·오류 원문·현재 가능한 다음 행동을 함께 확인해 구별한다. 

입력·승인·위임·실행·반환·판단·단계/시도 변경의 운용 근거와 마지막 실패는 기존 소유 DB/정식 저장 경로에 남겨야 한다. 현재 root·실제 사건·원래 단계/시도·마지막 저장 기준점·오류 원문 참조·미확정 효과·남은 작업·싸이클 실패를 연결한다. canonical/raw/History/해제의 부분 성공은 별개다. canonical 종료가 이미 성공했으면 다시 실행/삭제하지 않고 실패한 후속 처리의 관측을 보존한다. 운영 장애 관측은 raw DB의 `ody.operational-failure.v1`을 사용한다. 현재 유효한 control18 검토는 독립 종료의 근거로 소비하며 XFT2/action34는 과거 canonical 종료 판독을 유지한다.  소스 구현과 실제 설치는 구분한다. DB 자체 장애에서는 마지막 확인 지점·미저장/미확정을 터미널/가능한 Case에 알리고 성공 영수증을 합성하거나 같은 실패를 반복하지 않는다.

**구현 소유:** bootstrap `codex_hook_entrypoint/operational_exit.rs`의 `pending_conversation_boundary`·`review_before_new_cycle`가 실제 진입/새 시작 검토를, project-system `project_codex_hooks/operational_exit.rs`의 `end_idle_preparation`·`end_failure`가 정확한 association 확인·불변 journal·정리를, `project_codex_hooks/mutation_lock.rs`가 설치 예약 소유를 맡는다. `termination::bound_cycle_end_context`의 cycle control 잠금은 설치 변경 lease와 다른 보호다. 상태 표시·setup·maintenance guard·legacy repair·늦은 관측·History 후처리가 같은 종료 장벽을 소비하는지 함께 대조한다.

**진행·종료 자체가 고장 난 경우의 탈출:** 정식 진행·종료가 실패하면 `operational_exit`가 먼저 로컬 권한을 폐기하고 `.xavi/operational-exits`에 설치/cycle·원래 입력·head·오류를 원자적으로 보존한다. raw DB 관측과 연결 정리는 독립 종료 뒤의 후처리다. 이 기록은 정상 FinalClose나 프로그램 취소가 아니다. 영수증 정리가 실패해도 새 실행파일은 해당 association을 자동 실행 대상으로 읽지 않는다. 실제 새 root SessionStart/사용자 입력에서 현재 context가 재조회에도 불가하거나 명시 End의 처리 자체가 실패한 경우도 같은 오류 종료를 적용한다. child·옛 Stop·다른 설치/cycle은 해제 권위를 얻지 않는다. 설치 신원·저장 매체를 확인하지 못하면 저장/해제 성공을 주장하지 않으며 Stop에서 같은 오류를 무한 반복시키지 않는다. 단순 잠금 경합·사용자/호스트 승인 대기·제품 FAIL은 이 탈출의 근거가 아니다.

시작 준비 예약(Pending/TerminalPending)이 남았을 때도 실제 root SessionStart/사용자 입력에서 소유를 확인한다. 설치 변경은 운영체제 잠금과 완성된 전용 표식을 함께 사용한다. 살아 있는 소유자는 보존하고, 같은 잠금을 획득하여 중단이 확인된 예약만 관측·오류 종료·영수증 정리를 한 잠금 안에서 처리한다. 프로세스 중단으로 남은 새 표식은 회수할 수 있지만 소유를 증명할 수 없는 구형/알 수 없는 표식은 삭제하지 않는다. 시간 경과를 소유 소멸로 추정하지 않는다. 최초 요청을 기록하기 전의 실제 저장 실패도 오류 종료하며, 준비 예약과 원래 입력·DB 상태·미확정을 보존한다. 장벽은 원래 active/pending 두 신원과 동일 pending의 Bound 승격까지 보호하고 다른 cycle 연결을 해제하지 않는다.

정상 설치 변경을 마칠 때는 표식의 자기 소유를 확인해 제거하고 커널 잠금을 명시적으로 푼다. 다른 스레드가 fork한 자식에 복제 descriptor가 잠시 남아도 끝난 변경이 실행 중으로 오인되지 않아야 한다. persistent lease 파일은 삭제하지 않으며 두 프로세스가 서로 다른 inode를 잠그게 만들지 않는다. `termination::accept_end_before_observation`의 독립 접수 뒤 `bound_cycle_end_context`는 짧은 cycle control 잠금 아래 최신 context를 다시 읽어 문서/종료/History 후처리를 수행한다. 잠금 경합이면 접수와 미완료 후처리를 나누어 알린다. 잠금을 탈취하거나 경합을 실제 운영 장애로 바꾸지 않으며 오류 탈출 직전에도 실제 소유를 확인한다.

**수동 종료 선접수와 권한 축소:** 실제 root UserPromptSubmit의 현재판 End·설치 실행파일/신원·정확 association을 확인한 뒤, trace DB·외부 조회·제어 잠금·문서 마감보다 먼저 `project_codex_hooks/stop_request.rs`가 원문/hash·session/turn·설치·active/pending 두 신원·최초 시각을 불변 파일로 저장한다. 전용0700 폴더/0600 일반 파일, fsync·덮어쓰기 없는 원자 공개·정확 readback·링크/변조 거절을 유지한다. raw DB 복사는 원래 사건으로 재시도하되 실패가 파일 접수나 정식 후처리를 취소하지 않는다. 파일 저장도 실패하면 접수·취소·종료 미확정을 알리며 성공을 합성하지 않는다. Pending/TerminalPending의 살아 있는 설치 lease와 부분 자료를 보존하고 실제 소유가 끝난 예약만 기존 오류 탈출로 정리한다. root/child Pre·Permission·보호 명령·검사 예약/spawn·후속 Pre·새 Start/예약 승격은 실행 직전까지 같은 stop 사실을 확인한다. 기존 결과·빈 stdin 수신과 허용된 읽기·대기는 원래 권한 검사를 거친다. End 뒤에는 문서 마감을 새로 시작하지 않는다. End를 받은 정확한 root/session/turn만 같은 부모에 결속한 실제 runtime 담당의 기존 interrupt를 요청할 수 있으며 다른 담당·child·과거 턴으로 넓히지 않는다. 이미 허용된 효과·Executing/Unknown·늦은 Post/반환을 보존한다. 접수·호스트 interrupt 수락·실제 실행 종료·canonical 종료·History·해제는 별도 근거다. 호스트 미배달/OS·저장 매체 장애까지 내구 중지를 보장하지 않는다.

오류 종료 기록은 기존 receipt/gate 형식을 바꾸지 않는다. 업데이트·유지보수는 이미 저장된 장벽의 잔여 receipt 정리를 완료하고, legacy repair는 종료된 cycle을 되살리지 않는다. 늦은 사건은 정확한 원래 actor가 확인될 때 원래 cycle의 관측으로 저장하며 실행권·새 진행 보고를 만들지 않는다. 원래 FinalClose가 이미 저장되고 History 저장소가 복구되면 정확한 원래 실제 Stop은 남은 History 준비·결속만 처리할 수 있다. 이 후처리는 canonical 종료를 다시 쓰거나 싸이클을 재연결하지 않으며 오류 종료 기록도 보존한다. 새 Start는 기존 오류 cycle의 독립 종료 사실과 원래 미확정 실행을 확인한다. History 완료 자체를 새 시작의 필수조건으로 삼지 않으며 미확정 실행을 중복 실행하지 않는다. 단, 접수 전 중단된 준비는 canonical 부재 또는 전체 DB가 비어 있음과 보호 실행 기록 부재를 확인하면 새 실제 Start를 허용한다. 읽기 불가·기존 실행·알 수 없는 파일은 이 예외로 통과시키지 않는다. 일반 대화·승인된 Ody 유지보수와 새 제품 실행의 권한은 별개다.

기본은 Stage10 완료이며 실제 작업·담당·사용자·호스트 승인 대기를 유지한다. Ody 장애로 진행할 수 없으면 [즉시 종료 기준](../JOB_CYCLE_FLOW.md#operational-failure-review)을 적용한다. 오류·확인한 복구·보존한 작업·남은 일을 알리고 Case 기록은 가능한 후처리로 남긴다. 예외 입증용 반복·대기 시간을 만들지 않는다. 실제 Stop 뒤 소비하는 실패 진단은 독립적인 작업 포기 권한이 아니다. 준비 누락·전체 UNRUN·한 번의 admission 거절·단순 지연만으로 영구 진행 불가를 단정하지 않는다. 최신 상태에서 준비 교정·반환 회수·호스트 조건·정식 실행권 연결과 실제 선행조건을 먼저 확인하되 불명 효과나 같은 실패를 반복하지 않는다. 검증된 복구 턴은 기존 WorkRemaining·반환·종료 관문을 따르고, 미연결 응답은 `작업 중단 / 실행권 연결 대기`로 끝날 수 있어도 싸이클 종료·해제 권한은 갖지 않는다. 사용자 종료 수락·문서 마감·실제 Stop 확정의 표시는 [05-19](#guard-05-19)를 따른다.

실제 현재 formal root Stop에서 정확한 root/session/turn·원래 Stage/attempt·검토한 prefix·Stop 바이트·이유·FAIL/UNRUN·미완료를 보존한다. 정상 FinalClose와 허용된 실패 종료는 History kind7/8 결속 뒤 추가 종료 표식 없이 자동 해제한다. 실패 종료를 사용자 종료·정상 Stage10으로 표시하거나 없는 Stage9 발행물·Stage10 timeline을 만들지 않는다. ExecutionEndProof만으로 사용 가능한 RuntimeRecovery와 root 검토를 건너뛰지 않는다. 정확한 승인·외부 결과 대기의 WorkRemaining은 응답만 종료할 수 있고 싸이클은 유지한다. timeout·`stop_hook_active=true`는 실행·종료 권한이 아니다. 의도적인 중단 인계·실제 사용자 대기는 별도다.

XFT1·XTP4·action31·과거 codec·불변 FinalClose/고정 전달·과거 저장 입력의 종료 표식 포함 판독·사용자 종료 reconciliation을 유지한다. 신규 입력은 첫 비어 있지 않은 줄의 현재 명령 규칙을 사용하며 과거 포함 판독으로 새 권한을 열지 않는다. `persist_terminal_bound`는 anchor/summary뿐 아니라 종류별 정확한 prepared basis를 대조한다. 부분 저장·해제 실패는 같은 근거로 복구하고 입력·Stop·시각·직접 DB 수정·강제 Unbound를 만들지 않는다. 옛 고정 응답을 미반영 후속 요청의 결과로 출력하지 않으며 해제 후 승인된 Ody 유지보수와 정식 Start가 필요한 제품 변경을 구분한다.

일반 WorkRemaining의 복구 안내는 `codex_hook.rs`의 Stop 분기이 이미 얻은 `StopInspection.next_operation`의 실제 operation·대기·실행 요구를 사용한다. 안내 때문에 상태를 다시 읽거나 승인 대기·Blocked·Stop 판정을 바꾸지 않는다. 준비 거부는 앞선 실행의 무효과나 싸이클 종료 허가가 아니다.

보호 명령의 미완료 실행은 `unresolved_operations_at_heads_except`에서 동일 의미 경계의 검증된 head 전체를 한 번 조회하고 다음 작업·실행 직전 검사·Stop에 연결한다. 실행 전 대기(Pending), 실행 중(Executing), 결과 불명(PartialOrUnknown)을 구분한다. 인증된 실행자 자신의 Pending만 제외하며 다른 Pending·시작된 실행은 제외하지 않는다. Pending/Executing은 승인·실제 결과 대기를 유지하고 오류 종료하지 않는다. `apply_admission_constraints`는 여러 상태가 섞여도 주 작업과 RuntimeRecovery 모두 Executing→Pending→PartialOrUnknown 순서로 선택한다. 복구 자신의 Pending/결과 불명을 먼저 택해 다른 실행 중 상태를 가리지 않으며 실제 Stop도 같은 제약을 소비한다. 결과 불명은 같은 효과의 새 ID·새 head 우회를 막되 독립적인 누락 보고와 실제 근거가 있는 RuntimeRecovery는 보존한다. 해당 보조 명령 자체의 미확정 실행도 별도로 제한하며, 다른 명령이 실행 전 대기·실행 중이면 복구로 동시 변경하지 않는다.

**기존 비대기 실패 종료의 보호:** RuntimeRecovery의 Ready 표시만으로 복구 가능하다고 판정하지 않는다. 현재 injection과 실제 반환·실행 종료·중단 근거가 있어야 불명 효과가 막은 주 작업과 별도로 복구를 제시한다. 주입·근거가 없는 빈 검토 양식은 진행 불가 종료를 막지 않는다. 허용된 진행·복구가 없는 결과 불명은 현재 formal root의 실제 Stop에서 cycle control lock을 잡고 최신 head/상태를 재확인한 뒤 `terminal::close_failed_cycle`에서 `operational_exit::after_failed_stop`으로 연결한다. 과거 `FailureTerminated`와 History kind7/8의 판독을 보존하되 문서 마감이나 이력 저장을 새 종료 조건으로 쓰지 않는다. 실제 잠금 경합·동시 head 변경을 치명적 실행 실패로 바꾸지 않는다. Ody 저장·조회 자체가 불가능해 정식 진행·종료를 할 수 없는 경우는 위 운영 오류 종료 보호로 구분한다. 같은 원래 Stage/attempt·FAIL/UNRUN·오류를 보존하고 canonical/History 저장 실패와 해제 실패는 각각 미완료로 반환한다.

현재 운영 장애 종료는 `operational_failure_service`가 현재 root·정확한 prefix/상태의 검토를 확인하고 `codex_hook_entrypoint/operational_failure`이 즉시 독립 종료를 공개한다. adapter가 직접 확인한 필수 저장·연결 장애도 같은 종료를 사용한다. control18 자체는 상태를 바꾸지 않으며 과거 XFT2/action34의 Waiting 종료 판독을 유지한다. 기존 XFT1/action31의 거절/바이트/의미는 넓히지 않는다. 현재 root/head가 달라지면 새 검토가 필요하다. 같은 head/관측의 정확 replay만 기존 review를 반환한다. 일반 상태 해석과 저장 lineage의 투명 control 판독을 함께 유지해 늦은 실제 입력을 버리지 않는다.

`validate_close`와 Stop은 실제 permission·담당 실행 대기를 모두 확인한다. permission 대기 중 control18 기록 허용은 승인/종료 허용이 아니며 SQLite 쓰기·역사 판독이 같은 예외를 사용한다. admission은 ID/operation/head/session/turn/call/state를 원래 scan에서 한 번 모으고 표시 요약을 파생한다. 저장 후 재생은 당시 고정 사실을 사용하며 현재 파일로 과거 종료를 재분류하지 않는다. normal wait·Pending/Executing·원래 효과·사용자 결정은 삭제하지 않는다.

`NextOperationService::project_snapshot`과 `operational_failure::route`의 장애 검토 분기는 모든 terminal 및 InterruptHandoffPending을 제외한다. FinalClose만 제외하면 과거 review가 정식 중단 인계 완료를 Blocked로 되돌린다. `operational_failure_pending_boundary`는 현재 DispatchPreObserved의 정확한 injection/pre와 일치하는 정식 `NonExecutionProof`를 `runtime_recovery_service::non_execution_proof_for`로 확인한다. 증거 저장·재생의 원래 call/tool·주입 해시 검증을 유지하며, 오래된 거부나 결과 부재를 현재 미실행으로 간주하지 않는다. 이 확인은 permission/admission 대기를 없애거나 새 실행을 허용하지 않는다.

과거 `project_documents`의 실패 마감 pending과 review ID/hash는 판독용으로 보존한다. 새 사용자·장애 종료에는 아홉 문서 마감을 요구하지 않는다. 실제 읽기 불가 의존성은 별도 raw 관측과 Unavailable로 보존하며 일반 대기에 이를 적용하지 않는다. raw/canonical/History/해제/요청 전달은 별도 성공이다. canonical을 확인할 수 없으면 이 정상 마감 경로에서 진단을 남기며 대체 canonical DB·종료 재실행·근거 없는 직접 해제를 만들지 않는다. 실제 진행/종료 장애의 운영상 해제는 위 `operational_exit`의 설치 신원·원래 사건·독립 journal 보호로만 수행하며 정상 종료 증명으로 바꾸지 않는다. `after_release/recover_output`의 오류는 원래 안내와 저장 anchor를 보존한다. Case 기록은 실제 root의 반영 확인이 필요하며 raw receipt를 Case 작성으로 세지 않는다.

catalog는 새 Ody 종료를 싸이클 Failed로 표시하되 제품 FAIL을 합성하지 않는다. 실제 Stage8 matrix 결과·미완료를 보존하고 Stage10 timeline을 만들지 않는다. History의 기존 failure basis, codec/commit/close 판독, manifest와 token interval의 `operational-failure-terminated`를 함께 유지한다. 

pending 없는 승인 대기에는 resolver가 `SubmitPlanDecision`을 표시하지 않는다. `operation_intent`/live 실행은 같은 contract를 소비한다. `constrain_next_operation_except/from_snapshot`은 미종료 활성/대기 상태에서 operation이 없어도 admission을 확인하고 `with_execution_constraint`는 그 관측을 보존한다. 명령 표시 부재를 무효과·종료 허가로 해석하지 않으며 Executing→Pending→PartialOrUnknown 우선순위를 유지한다. 

<a id="guard-05-05"></a>

## 05-05. 관리 문서가 제품 수정 권한을 만들지 않는다

거부가 확정되면 훅의 최종 사용자 알림에서 해당 호출의 명령·인자 또는 도구와 대상, 거부 사유를 함께 표시한다. 동일 호출의 재전달만 억제하고 같은 명령을 다시 제출해 거부한 경우에는 새로 알린다. 사유가 명령을 인용해도 실제 대상은 한 번만 표시한다. 보호 인수가 있는 호출은 본문을 가리고 호출 ID 등 공개 가능한 구별 근거를 남긴다. 보호 입력을 가린 뒤 사유를 축약하며, 이미 짧아진 안내도 전체 진단에 대조한다. 사유·대상·기존 짧은 안내 모두에서 보호 범위를 확인하고 전체 제어 진단과 원래 결정을 보존한다.

### 권한·모드·문서 쓰기

모든 직접 patch는 DirectWrite다. 작업싸이클의 Ody 문서 쓰기 예외는 영속 현재 root가 `ody_doc/03_defects_and_cases.md`의 기존 내용을 보존하며 하네스·작업싸이클 설계 문제와 관측 근거만 추가하는 것이다. 제거 줄·파일 Add/Delete/Move·기존 Case 재작성/상태 변경·다른 문서/이력/계획·혼합 대상·hardlink·경로 alias는 거절한다. 넓은 공식 관리 문서 목록은 Git 읽기용이지 patch 권위가 아니다. 마감·자동 이관 지침도 예외를 넓히지 않으며 정식 해제 뒤 일반 유지보수에서 처리한다. 이전 선언 근거 읽기는 쓰기·실행 권한이 아니다. 관리형 v2의 `managed_execution_gate`는 기존 `product_effect::pre`보다 먼저 실행되며 `managed_read_only`도 정확한 관리 Git·보호된 SQLite 읽기 분류를 소비한다. 뒤의 실제 대상·scope·현재 actor/Stage 검사는 유지한다. 공식 문서 검수와 허용된 DB·반환 근거 읽기를 보존하되 일반 Git·Python·혼합 쓰기를 허용하지 않는다. 선언 근거의 직접 Add·redirect·상위 mkdir/runtime 예외는 허용된 legacy 경로에 한정하며 v2 runner 밖 준비·쓰기 권한이 아니다.

일반 유지보수에서는 `project/`의 문서·소스·목록·크기·해시 읽기와 문서 파일 쓰기를 허용한다. 문서는 `.md/.markdown/.mdown/.txt/.rst/.adoc/.asciidoc/.pdf/.doc/.docx/.odt/.rtf`의 실제 파일 경로로 판정한다. patch/native Write/Edit와 해석 가능한 명시 문서 파일 연산은 같은 경계를 사용한다. 제품 코드 쓰기·실행·검사·빌드·설치와 하위 에이전트 사용은 금지한다. 문서명 링크가 코드로 향하거나 hardlink로 다른 파일을 함께 바꾸는 쓰기와 문서/코드 혼합 쓰기를 허용하지 않는다. 실제 설치 연결에서 선택한 모드, `workspace_scope`의 경로 판정, 앱 `product_effect::pre`의 현재 actor/Stage 검증을 함께 보존한다. 연결 없음의 조기 Continue나 QueueOnly/Interrupt 분기로 경계를 우회하지 않는다. 읽기 대상·cwd·cd 허용은 뒤따르는 각 명령·redirect·실행파일의 검사를 면제하지 않는다.

Ody 조사에 필요한 외부 자료 읽기·작업 폴더를 루트 prefix로 일괄 차단하지 않으며 외부 쓰기는 기존 호스트 권한 절차를 따른다. 읽기 허용은 업무 승인·호스트 권한·새 검사 근거 작성 권한을 부여하지 않는다. 선언된 근거의 읽기와 현재 검사 담당에게 한정된 새 출력 권한을 구분하며 정확한 선언·현재 담당/오케스트라 권위를 유지한다. 작업싸이클의 프로그램 작업은 승인된 제품 루트에 한정한다. Ody 문서 patch는 위 현재 root의 Case 추가 예외만 허용하며 별도 프로젝트 마감은 정확한 제품 문서 아홉 개로 제한한다. 소스 반영·검사·설치·실제 호스트 적용을 구분한다.

### 읽기 분류·스킬·DB·공식 조회

`verification read-evidence`의 순수 출처 판정은 `managed/evidence.rs`, 실제 일반 파일·tar 읽기는 `project-system/verification_evidence.rs`가 소유한다. 원래 run/injection/cycle과 정확한 선언 또는 검사 전용 출력 runtime을 결속하며 현재 root/현재 Test 확인은 `codex_hook_entrypoint/verification_reads.rs`를 Pre·PermissionRequest·종료/철회 앞단에서 공유한다. FinalClose·다른 담당/시도·미확정 공유 runtime을 허용하지 않는다. 조회는 새 실행·봉인·결과 갱신을 하지 않고 최초 artifact hash와 현재 관측 hash를 구분한다. 선택 member의 링크/중복/이탈, 실제 열린 파일과 경로의 읽기 전후 변경을 거절하고 총 JSON 출력 예산·해시가 결속된 연속 읽기를 유지한다. 완료된 전체 페이지는 다음 페이지 argv가 필요 없으므로 전체 후보의 실제 예산을 먼저 확인하고, 분할이 필요한 때에만 UTF-8 경계 탐색을 한다. 일반 tar 실행·stdin·runtime 전체 탐색 예외로 넓히지 않는다. 상세 사용은 [완료 실행 자료 조회](verification-reuse.md#read-verification-evidence)를 따른다.

유지보수의 `sed`는 확인 가능한 행 출력 프로그램만 읽기로 분류한다. 파일 쓰기·실행·스크립트 파일과 `rg`의 `--pre`·`--hostname-bin` 실행을 읽기 예외로 열지 않는다. 검색의 `-i`를 파일 수정으로 오인하지 않는다. 정상 symlink 읽기는 허용하되 해석된 프로젝트 대상의 쓰기·실행 금지는 유지한다. 읽기 분류가 없는 Git·임의 인터프리터 실행을 읽기 권한으로 함께 허용하지 않는다. 작업 폴더와 명시적 경로를 검사하는 범위를 임의 스크립트 내부 격리라고 설명하지 않는다.

유지보수에서 `find`는 실제 실행 파일과 인수 전체를 확인한 목록 조회에 한해 탐색 시작점을 읽기로 검사한다. `-name`·`-path` 등의 패턴은 경로 대상에서 제외한다. 셸 확장으로 인수가 달라지거나 식을 해석할 수 없는 경우와 삭제·외부 실행·파일 출력에는 이 예외를 적용하지 않는다. 제품 상위에서 시작해 하위 파일에 작용할 수 있는 삭제·실행도 차단한다. 리다이렉션과 뒤따르는 명령은 각각 검사하며 작업싸이클의 실행 권한과 관리형 읽기 분류는 유지한다.

일반 파일 읽기는 스킬 등록·패키지 소속·문서 확장자·현재/과거 근거 선언 유무로 거절하지 않는다. 설치된 스킬 밖의 파일과 정상 해석되는 symlink도 같은 읽기 규칙을 사용하며, 실제 호스트 접근 권한·현재 cwd와 경로 해석 오류는 유지한다. 이를 외부 쓰기·실행·redirect·혼합 명령의 권한으로 확대하지 않는다. 작업싸이클에서 rg/grep/ls의 명시적 link-follow 옵션은 기존 순수 읽기 분류에 포함되지 않으며 실제 명령/cwd/효과 검사를 따른다. 스킬 등록 위치의 확인과 일반 읽기 권한을 혼동하지 않는다.

Ody DB의 현재·과거·종료 기록과 저장 원문은 두 모드 모두 원래 위치에서 읽는다. DB·WAL/SHM/journal의 직접 쓰기는 금지하고 Ody 정식 저장 경로는 유지한다. 파일 변경의 디렉터리 대상에 Ody DB가 포함되는지도 검사하되 이를 cwd 선택·mkdir 제한이나 제품 검사용 `validation` DB 보호로 확대하지 않는다. SQLite 읽기는 `-readonly -safe -init /dev/null`과 단일 DB·query 인수를 요구한다. `-readonly`만으로 충분하지 않으며 `-nonce`·`-cmd`·다른 init 파일·query 위치의 CLI 옵션은 읽기 예외가 아니다. SQL·dot command의 실제 쓰기·파일 I/O는 SQLite가 제한한다. SQL 본문을 경로로 오인하거나 SQL 문자열 속 점으로 시작하는 줄을 자체 규칙으로 거절하지 않는다. 실행파일·redirect·후속 명령 검사는 유지하며 임의 프로그램 내부 격리라고 설명하지 않는다. 따옴표 안의 비확장 `$.`는 literal로 보존하고 실제 변수·명령 치환과 구분한다.

정확한 프로젝트 prefix 뒤의 단일 공개 cycle 조회·trace list/show·`code-evidence read`는 각각 기존 권위·workspace·cycle 검사를 따른다. 이 예외를 mutation·capture/seal·파이프·redirect·추가 명령에 확대하지 않는다. 공식 mutation은 제공된 executable·argv의 단독 제출을 안내하며 DB 직접 쓰기나 복합 명령 admission을 허용하지 않는다. 공통 문서·지시·근거는 절대 경로로 읽는다. 공식 문서 Git 조회는 `-C`로 실제 추적 저장소를 선택하고 `--` 뒤의 정확한 문서만 사용한다. Ody 문서는 BootstrapRoot, `PROJECT_DOCUMENT_FILES`의 제품9문서는 BootstrapRoot의 `project/doc/<파일>` 또는 실제 ProjectRoot의 `doc/<파일>`이다. 읽기용 제품 목록은 patch 권한을 넓히지 않는다. 정확한 문서만 지정한 `ls-files --error-unmatch`로 추적을 확인하며 빈 diff만으로 PASS를 판단하지 않는다. 두 저장소가 추적하면 양쪽 기준을 보고한다. 본문 diff는 `--no-ext-diff --no-textconv`를 요구한다. 미해석 shell 본문·설정 주입·symlink·임의 루트 Git·혼합 쓰기는 예외가 아니다. tokenizer는 빈 인수와 큰따옴표 안의 일반 역슬래시를 실제 shell argv대로 보존한다.

관리형 8단계는 `check_managed_read`의 같은 판정에서 Git 문서 조회가 실패한 첫 경로 순번(`--` 다음부터), 셸의 작업 위치 오류, `sed` 인수 확장을 구분한다. 단순 조회 거절을 검사 실행으로 단정하지 않는다. `managed_read_only`를 쓰는 철회·종료 경로도 허용 범위가 같다.

`main.rs::is_help_request`는 CLI와 훅의 정적 도움말 분류를 함께 소유한다. `code-evidence --help/-h/help`는 기존 사용법 출력만 수행하며 상태를 만들지 않는다. 훅은 정확한 설치 실행파일의 단일 명령만 이 경로로 보내고 이미 확인된 FinalClose 턴의 실행 금지는 유지한다. 추가 인수·복합 명령·`capture/seal/read/context`를 도움말 권한으로 허용하지 않으며 `.xavi` 실행 범위를 넓혀 누락을 우회하지 않는다.

<a id="guard-05-05-runtime"></a>

### 실행 도구와 명령 인수

`workspace_scope::copy_paths`는 확인된 실제 `cp`의 일반 파일 문법에서 원본 읽기와 목적지 쓰기를 구분한다. `cp [-f | -i | -n] [-p] [--] SOURCE... DEST`의 마지막 목적지와 디렉터리 내부의 실제 출력 파일 각각을 검사한다. 숫자·옵션 모양 파일명도 경로이며 다중 원본에는 기존 디렉터리가 필요하다. 출력의 symlink 해석·hardlink 공유 파일·Ody DB/디렉터리 보호를 유지한다. 미지원 옵션·재귀·특수 파일·실행파일 위장에는 새 읽기 예외를 부여하지 않는다. `mv`의 원본 삭제, `ln`, `install`, `rsync`, redirect를 cp의 읽기 예외로 확대하지 않는다. 복사는 기존 BuildOrRun 효과와 실제 담당/단계, `explicit_code_write_paths`의 개별 목적지 최초 원본 기록을 계속 요구한다. 설치·수신자 제품 복구는 격리 검사와 별도다.

최초 PASS를 후속 경계 검증의 대체 근거로 사용하지 않는다.

`execution_tools::resolve`는 명령의 실제 cwd와 명시된 PATH만으로 실행파일을 해석한다. 설치 prefix·언어 이름·브라우저 위치는 실행 허용 목록이 아니다. 관리형 명령의 절대 경로와 기존 ProjectRoot 상대 경로를 유지하고, `/` 없는 이름은 `environment.PATH`가 있으면 그 순서로 찾으며 없으면 기존 ProjectRoot 상대 의미를 유지한다. PATH의 상대/빈 항목은 명령 cwd 기준이다. 호출 경로와 symlink의 실제 대상을 함께 보존하고 일반 파일·실행 가능 여부를 확인한다. 프로젝트 입력 파일/트리의 별도 symlink·저장소 보호를 실행 도구 규칙으로 완화하지 않는다.

`verification_inputs::{command_executable,capture_resolved,process_command}`와 `verification_entrypoint::run`은 같은 해석을 소비한다. snapshot은 실제 대상 바이트와 명령/환경을 결속하고 PATH 이름에는 선택된 호출 위치도 포함한다. 실행 직전 capture가 반환한 절대 호출 경로를 사용하여 새 PATH 검색으로 다른 도구를 실행하지 않는다. 호출 이름에 의존하는 shim·가상환경 때문에 실제 대상을 실행 경로로 무조건 치환하지 않으며, 실행 직전 link 확인과 실행 후 입력 대조를 유지한다. 파일시스템 변경을 OS 수준에서 잠그는 기능은 아니다. 정의·영수증·기존 저장 바이트와 재생 규칙은 바꾸지 않는다. 기존의 `/` 없는 프로젝트 프로그램에 PATH도 선언했다면 새 조회 결과가 입력 변경으로 검출될 수 있다. 필요하면 정식 정의 개정에서 `./프로그램`으로 의미를 명시하며 과거 실행을 재시작하지 않는다.

`workspace_scope::verification_executable`은 권한 없는 입력 수집에서 Bootstrap 비제품 영역·Ody 저장소를 가리키는 실행파일을 거부한다. 실제 명령의 `Scope::execution_tool`은 현재 검증 담당에게 선언된 runtime의 일반 경로인 경우에만 기존 예외를 연결한다. 호출 경로와 실제 대상 모두 일치해야 하며 다른 담당·과거 시도·symlink 우회는 허용하지 않는다. 현재 증거 파일 권한과 Ody 제어 저장소 보호를 유지한다.

`product_effect::{classify,classify_literal_command_with_environment}`는 새로운 언어·외부 도구·불투명한 제품 실행을 기존 BuildOrRun/actor/Stage 검사로 보낸다. shell/env의 실제 선택 파일을 확인한 뒤 본문/인수를 해석하고, 중첩 shell과 같은 shell의 독립 PATH 대입도 이어서 적용한다. 관리형 명령은 지시의 환경을 사용하며 호스트 PATH를 빌려 안쪽 명령을 읽기 전용으로 판정하지 않는다. 관측된 shell 시작/loader 환경은 실행 효과로 분류한다. bare `cd`/`command`만 builtin으로 취급하며 임의 `cd` 파일로 후속 증거 cwd를 바꾸지 않는다. 알려진 Cargo 직접 수정 분류는 유지한다. 직접 훅·관리형 읽기 예외 모두 인수 목적과 관측 PATH의 실제 같은 도구를 대조하고 제품 실행파일을 reader로 인정하지 않는다. basename/PATH 재지정만으로 읽기 예외를 얻지 못하며, 직접 호스트의 사적인 shell 초기화/함수/미전달 환경 전체를 관측한 것으로 주장하지 않는다.

**외부 의존성과 캐시의 권한 경계:** 정상 실행에 필요한 외부 의존성·캐시 쓰기를 허용한다. 환경의 검색·설정·캐시 값은 명시 파일 출력 인수와 구분하되 Ody 영역은 기존 보호/현재 runtime 선언을 대조한다. 명시 제품 파일·출력·redirect·cwd와 일반모드의 제품 실행 금지는 유지하고, 임의 외부 제품 파일 수정 권한이나 호스트 권한 면제로 확대하지 않는다. 언어별 모든 옵션·스크립트 내부의 파일 효과를 추론하는 sandbox를 만들지 않는다.

`verification_inputs::rust_toolchain`은 선택된 Cargo proxy가 호스트 PATH에서 독립적으로 발견한 Rustup과 같은 실제 파일/내용인지 확인한다. 명령이 제공한 PATH·형제 파일 이름만으로 자동 조회를 허용하지 않는다. 일치할 때 호스트 Rustup의 고정 `which`만 실행하고, 환경은 선택에 필요한 HOME/CARGO_HOME/RUSTUP_HOME/RUSTUP_TOOLCHAIN과 자동 설치 금지 값으로 한정한다. 실제 cwd·`+toolchain` 우선순위는 보존한다. 사용자 지정 compiler의 `-vV` 실행은 하지 않으며 선택된 실행파일과 해당 lib 디렉터리의 compiler driver/LLVM 파일 바이트로 신원을 결속한다. 미확인 proxy/일반 도구의 자동 조회는 생략하고 일반 실행파일 계약·명시 의존성 검토·`environment_sensitive`를 적용한다. 고정 설치 prefix 허용 목록이나 다른 언어의 Cargo 설치 요구는 만들지 않는다.

도구와 compiler runtime 파일 해시는 같은 capture pass에서 공유하고 다음 pass·실행 전/후 확인은 유지한다. 선택된 lib의 해당 파일만 검사하며 전체 HOME/설치/캐시를 순회하지 않는다. compiler runtime 바이트를 포함하므로 기존 준비 snapshot과 달라지면 정식 입력 변경/정의 검토 경로를 사용한다. 과거 정의·영수증·재생 바이트를 다시 쓰거나 완료 실행을 재시작하지 않는다. 추가 라이브러리 읽기 비용과 metadata 프로세스 감소를 전체 시간/토큰 절감률로 환산하지 않는다.

생성 prompt의 직접 `wc -c`·`shasum -a 256`·제한된 `sed -n` 읽기와 기존 관리 Git·SQLite 읽기 계약을 유지한다. interpreter pipeline은 읽기 예외가 아니다. 경로 검사·새 입력 관측·실제 프로세스 시작/종료·설치/실전 인수는 각각 구분한다.

`workspace_scope::Scope::command`는 Python의 값 없는 선행 `-B`·`-I`와 이 둘의 조합 뒤 실제 `-c` 또는 stdin 프로그램 `-`를 식별한다. Node/Perl/Ruby의 인라인 코드는 `-e`이며 파일 검사 `-c`의 다음 인수는 파일로 검사한다. 모듈·스크립트·`--` 뒤의 `-c`나 인라인 코드 뒤 일반 인수가 다음 경로를 숨기지 않게 한다. 실제 프로그램 선택 뒤 JSON 문자열/객체/배열은 명시 데이터로 구분하고 `--file`/`--output`·redirect·명령별 cwd·실행파일·symlink 검사는 유지한다. 직접 shell과 관리형 argv가 같은 함수를 사용한다. raw argv의 의미를 길이·줄바꿈만으로 결정하지 않는다. 텍스트를 전달해야 하면 `json.dumps(text)`로 JSON 문자열을 만들고 소비 코드에서 `json.loads`로 원문을 복원한다. 이는 임의 스크립트 내부 효과를 격리하는 기능이나 모든 JSON 모양 경로의 허용이 아니다. 소스 검사·설치·실제 호스트 인수를 구분한다.

### 경로·작업 디렉터리·검증 근거

일반 파일 읽기와 정식 검증 자료 API의 출처 검증을 구분한다. `Scope::check`의 일반 읽기는 미선언·다른 시도·파일 확장자만으로 거절하지 않으며 누락된 일반 파일·디렉터리의 실제 NotFound는 호출 도구가 반환한다. 해석할 수 없는 dangling symlink와 잘못된 cwd는 계속 거절한다. 정식 `verification read-evidence`는 원래 run/injection/actor·정확한 선언·경로·해시 계약을 유지한다. 새 파일·부모 준비·runtime 쓰기는 현재 검증 담당·정확한 선언·부모·symlink/alias 검사를 계속 요구하며 읽기 허용에서 생성 권한을 얻지 않는다. 이름의 바이트를 보존하고 파일 경로의 trim 제한을 부모/runtime의 유효한 끝 공백 이름으로 확대하지 않는다. rg/grep 출력·문맥 옵션과 stdin reader를 구분하며 명시 파일 인수·redirect·file-list·실행파일 검사를 유지한다. 유지보수의 문서 파일 쓰기 허용을 검사할 때 제품 코드 금지 반례는 코드 경로를 사용하고, 같은 읽기 명령에 쓰기·실행을 붙인 경우의 거절과 기존 근거 불변성도 함께 확인한다.

Git의 명시적 `-C`는 해당 Git 명령의 작업 폴더와 상대 인수에만 적용한다. shell redirect·실행파일·후속 명령은 원래 shell cwd를 사용한다. 빈 인수·옵션 모양 파일명·여러 `-C`·symlink·`--git-dir`/`--work-tree`와 실제 actor/Stage 검사를 유지한다. host가 생략한 workdir를 ProjectRoot로 추정하지 않으며 두 효과/경로 분류기는 실제 같은 cwd와 `project_shell_prefix`를 소비한다.

`codex_hook/shell_directory.rs`는 PreToolUse·PostToolUse·PermissionRequest의 수신 `tool_input.workdir`과 host `cwd`를 구별한다. 상대 workdir은 수신한 절대 host cwd에 붙이고, 현재 실행 검사에는 존재하는 실제 디렉터리를 사용한다. 부재를 BootstrapRoot/ProjectRoot로 채우거나 잘못된 문자열·타입·파일·누락 디렉터리를 정상 cwd로 바꾸지 않는다. `workspace_scope`·효과 분류·명시 쓰기·관리형 읽기·알림은 같은 해석을 소비하며, 선언 파일의 별도 symlink·저장소 보호는 유지한다. 알림의 수신값/정규화 값은 실제 자식 프로세스의 pwd 관측과 구별한다. 과거 프로젝트 작업 조회는 당시 수신 위치도 보존하여 디렉터리의 후속 삭제로 성공 관측을 지우지 않는다. raw 훅·저장 schema·실행 권위는 바꾸지 않는다.

명시 `cd`는 논리 PWD와 실제 cwd를 함께 보존한다. 기본/`-L`의 `..`와 `-P`의 실제 부모를 구별하고 파일 인수·redirect는 실제 cwd를 쓴다. `--` 뒤 옵션 모양 이름도 경로로 처리하며 `env cd`나 cd라는 외부 파일로 부모 cwd를 바꾸지 않는다. 후속 명령이 cd 성공 뒤에만 실행되는 `&&` 연결과 중첩 셸의 독립 cwd는 유지한다. 작은 문법으로 위치를 확정할 수 없는 cd의 파이프·비동기·실패 분기/재합류는 추정하지 않고 명시 `cd -- '<절대 경로>' && <명령>`을 안내한다. cd 없는 기존 파이프/읽기, `cd ... && reader | consumer`처럼 위치 확정 뒤의 일반 파이프와 Git·Ody 제어 명령의 경계는 유지한다. 미전달 PWD/CDPATH·셸 초기화·함수·호스트의 원래 workdir 전달을 관측했다고 주장하지 않는다. 직접 검사·로컬 설치 확인·호스트 실전 확인은 서로 다른 근거다.

### 거부와 실행 결과의 표시

실제 actor·도구/call·행동·cwd·판정/이유는 추적 기록과 상세 진단에 보존하며 사람용 기본 알림은 관측 상태와 핵심 사유를 짧게 안내한다. 명시적 오류·거절을 우선하고 종료 코드·실행 session 등 실제 구조화 필드만으로 상태를 설명한다. 문자열/null Bash 응답에서 성공을 추정하거나 출력 속 JSON을 호스트 상태로 해석하지 않는다. 명령 생략·원문 trace를 구분하고 admission token을 노출하지 않는다. trace 실패·거절 이유·정확 replay의 재알림 억제를 유지하며 표시를 제어 결정으로 바꾸지 않는다.

`workspace_scope::pre`가 명시한 거부 요약은 `CodexHookResponse::WithDenialSummary`로 전달한다. `control_response`와 `activity_trace::observe_decision_in_phase`에는 원래 deny·전체 이유가 남고, 인코딩은 deny를 유지하면서 짧은 `permissionDecisionReason`과 전체 이유의 `additionalContext`를 분리한다. 이 표시 래퍼는 PreToolUse의 실제 거부에만 사용할 수 있다. `tool_notice_with_closeout`는 정책·cwd를 다시 붙이지 않고 실행 전 거부를 짧게 알리며, 새 기록 실패 등 별도 알림과 기존 Stage 표시·정확 replay의 표시 억제는 보존한다. 진단 문자열에서 오류 종류를 추측하거나 일반 거부·실행 결과의 제어 응답까지 일괄 바꾸지 않는다. 원래 상세 이유와 실제 추적 기록의 일치를 확인하며 로컬 인코딩 검사를 호스트의 실제 화면·모델 전달 검증으로 확대하지 않는다. 

<a id="guard-05-06"></a>

## 05-06. 검증된 이전 기록을 재사용하되 무결성을 지킨다

상태 조회의 설명 두 항목을 줄일 때에는 같은 세션·턴·싸이클·압축 구간에서 이미 읽고 보관한 원문과 현재 값·지문이 모두 일치하는지 확인한다. 현재 권한·실패·후속 명령은 현재 응답에서 읽는다. 전체 객체가 없거나 설명이 바뀌면 새 원문을 표시한다. 6,144바이트를 넘는 원본 출력을 모델에 전달했다는 영수증을 만들지 않는다.

검증 프레임이 같은 불변 루트 상태와 정확한 이전 범위를 참조하는 동안에만 성공한 재생·권한 결과를 재사용한다. 프레임 종료 시 버리며 독립 읽기와 변경된 최신 상태는 검증한다. 불변 조회 상태는 공유하고 후속 지역 변경은 쓰기 시 복사한다. DB 최신 상태·계보·변조 거부·과거 읽기를 보존한다. xavi 스키마·해시 영역·메타데이터 이름공간·원문 참조·호환 표식을 유지한다. 표시 번역은 저장 바이트 재작성이나 해독기 완화를 승인하지 않는다.

`canonical_close::compose_v1/from_current_parts`처럼 표시 라벨이 동결 응답의 정확 비교에 참여하거나 `record_unlinked_conversation`처럼 과거 요약이 호환 분기를 고르는 경우, 새 언어 출력과 과거 판독을 따로 검증한다. 이미 게시된 형식은 원래 응답/메타데이터/본문/해시를 유지하여 판독해야 하며 새 라벨만 바꿔 기존 기록을 거절하지 않는다. `SqliteRawEvidenceWriter::append`의 신원·본문·해시·역할·턴·메타데이터 충돌 거절은 유지한다. 현재 요약 자체를 이 저장기의 충돌 조건에 추가하거나 보호를 느슨하게 하는 대신 생산부의 알려진 과거 형식 식별을 대조한다. 공개 제어 표식은 `cycle_prompt::CURRENT`와 동결 `source-policy.edition_contracts`를 통해 문서·코드가 같은 값을 소비한다. 알려진 `STORED_PROFILES`와 과거 종료의 전체 요약 판독은 새 접수와 구분한다. 정확 replay 뒤 신규 `validate_new_progress` 및 서비스 경계의 현재 규약 검사, 원문·세션·턴·관련 prefix·상태·권위는 유지하여 과거 호환성을 새 실행 권한으로 확대하지 않는다.

**저장 위임 지시의 문구 호환:** `canonical_delegation::CompleteDelegatedInjection::{decode,replay_with_return_correlation}`을 함께 확인한다. 새 지시 생성 규칙과 알려진 과거 prompt의 정확한 판독 규칙을 구분하며, 현재 번역/문구만 재생성해 정상 과거 bytes를 거절하지 않는다. 같은 V4의 단계별 한국어와 현재 영어 모두를 고정된 저장 형식으로 보존하고, 현재 생성용 문구를 과거 영어 판독의 유일한 원본으로 남기지 않는다. 기존 Stage7 V1/V2도 전체 prompt·구조 필드·신원·승인을 대조하고 원래 encode 바이트를 유지한다. 앞으로 저장 문구/구조를 바꾸는 작업은 명시적인 새 형식/프로필 계약으로 구분하며 과거 판독 규칙을 덮지 않는다. 임의 안내문 허용·부분 비교·원문 치환·신규 실행권 확대는 금지한다. `canonical_evidence_store::reconstruct_pre`에서 해독 오류를 실제 부모 불일치로 감추지 않도록 원인과 record/parent 좌표를 보존한다. 전체 catalog의 엄격한 오류 전파를 무조건 skip으로 바꾸지 않는다.

V1~V3의 기존 영어 실행 안내와 V1/V2 Stage7 옛 문구도 `stored_prompt_profiles`의 고정 자료로 판독한다. 이 버전들의 판독에서 현재 `build_exact_prompt`를 다시 호출하지 않는다. 버전별 전체 필드와 `docs/agent/roles`·`xavi_doc/sub_agent`·`ody_doc/sub_agent` 역할 경로를 유지하고, V4 한국어 지원을 관측하지 않은 구형 언어로 확대하지 않는다.

**저장 코드 근거의 문구와 무결성:** `code_change_evidence::calculate_changes`는 최초 before/실제 after로 파일 종류·해시·hunk·표현 불가 사유를 계산한다. 새 출력의 `CURRENT_DIFF_DETAILS`와 과거 판독의 `stored_diff_profiles`는 별개다. v1/v2/v3의 알려진 EN/KO 네 사유(non-UTF8/NUL/줄 내부 CR/빈 파일)는 계산된 사유에 맞는 한 가지 전체 profile의 JSON과 정확히 같아야 한다. detail 무시·저장값 번역·같은 code라는 이유의 임의 문구 허용·파일별 언어 혼합은 허용하지 않는다. 현재 문구를 수정해도 역사 profile은 바꾸지 않으며 새 저장 형식은 명시적 계약으로 추가한다. `validate_record`와 canonical/위임 소비자는 실패의 cycle/order/record와 실제 원인을 보존한다. 이 호환은 실제 담당·시도·최초 capture·반환 cutoff·전체 파일/해시/hunk 검증과 catalog의 손상 거절을 완화하지 않는다.

큰 코드 snapshot/diff의 검증 재사용도 같은 불변 루트 할당의 정확한 다음 기록에만 한정한다. 성공 결과만 보관하고 독립 할당·stack 후보·실패·다음 읽기에 주소나 결과를 넘기지 않는다. 해시 비교만으로 실제 전후 바이트에서 diff를 재생성하는 검증을 생략하거나 장기 캐시로 바꾸지 않는다. 저장 profile 비교는 한 번 계산한 diff에서 작은 사유 필드만 다시 렌더링하며 큰 snapshot/diff를 언어별로 다시 계산하지 않는다.

`load_snapshot`은 모든 cycle의 rows/head를 같은 읽기 트랜잭션에서 확보한 뒤 트랜잭션을 끝내고 검증한다. 선택한 cycle이 비어 있어도 schema·경로·다른 cycle·역사적 gate·계보·최종 head를 검사한다. `HookReadPhase`의 공유는 한 요청의 명시적 관측 구간에 한정하며 root·installation·expected cycle을 함께 선택한다. 같은 설치의 cycle 전환이나 실패한 새 선택에 이전 성공을 넘기지 않는다. 제어 라우팅·root 연결·실제 문서 보충 뒤에는 새로 읽고 raw pending·association·admission·실행 직전 head/미해결 효과·commit/readback·History·해제 검사는 유지한다. 출력 write/flush 뒤 전달 영수증을 기록한다.

검증 문맥은 같은 불변 할당과 정확한 prefix의 해독·검증 성공만 공유한다. 실제 InjectionBundle 소유권과 원문/SourceRef를 확인하고 저장 호출 전에 사전 검증 문맥을 끝낸다. 독립 DB 읽기·다른 할당·실패·외부 후보를 옛 성공으로 통과시키지 않는다. 단일 검사 후보는 실제 채택과 같은 검증을 사용하며 환경 민감 후보의 탐색 생략은 실행 승인이 아니다.

`selective_verification/managed/input_review.rs`의 `Assessment::read`는 봉인 영수증을 같은 불변 조회 구간의 `ValidationContext::receipt`로 해독한다. 개별 소비자에 `execution::decode` 직접 호출을 되살려 같은 영수증을 반복 해독하지 않는다. 성공한 해독만 같은 할당에서 공유하며 prefix별 봉인/새 입력/반환 판단, 독립 snapshot·변조 거절·프레임 종료 뒤 새 읽기, 봉인 뒤 원래 결과 반환·root의 새 입력 검토·신규 실행 차단을 보존한다.

정의 개정 해독도 `ValidationContext::transition`에서 같은 불변 할당의 성공한 해독만 공유한다. 별도 조회·다른 할당·외부 후보·변조·프레임 종료 뒤 새 해독을 생략하지 않으며, 상태별 승인·계보 검증은 계속 수행한다. 전환 준비의 `latest_return_orders`는 같은 검증 prefix에서 단계별 최신 실제 반환을 한 번 모아 산출물 유효성을 대조한다. `ValidatedDelegatedPrefix`를 재사용하되 독립 읽기·다른 prefix·변조 거부를 생략하거나 전환 검증 안에서 과거 prefix를 재귀적으로 전부 재생하지 않는다. 작은 격리 자료의 반복 전환 통과를 전체 시간·토큰 절감 근거로 바꾸지 않는다.

<a id="guard-05-07"></a>

## 05-07. 보고 반환 형식과 수락을 별도로 검사한다

보고 지시를 생성하는 `delegated_execution_contract`와 사용자 화면 사이에서 단계별 출처와 원래 실패를 보존한다. 마지막 시도의 설명은 그 단계의 근거로 실제 도달한 결과와 남은 작업을 연결한다. 부분 수행이면 없는 검사 결과를 채우지 않는다. 형식 검사가 끝나도 오케스트라는 [본문의 여섯 질문](sub_agent/orchestra/starter.md#report-content-review)을 검토한다.

새 실패 보고에서 `FinalReportOutcome::Complete`/`CycleReportStatus`의 보고·종료 의미와 `CycleDevelopmentStatus`의 제품 결과를 구별한다. 보고/종료 요건을 마친 프로젝트 FAIL/UNRUN은 **싸이클 성공 + 프로젝트 실패/미실행**이다. 제품 FAIL만으로 정상 FinalClose를 Failed로 바꾸거나 싸이클 성공을 제품 PASS로 추론하지 않는다. 각 상태의 정확한 분류와 버전별 소비를 대조하며 기존 보고/과거 결과는 원래 의미를 보존한다. 

**Stage8 보고 수락과 종료의 공통 근거:** domain의 `Stage8CheckMatrixOutcome::accepts_report_judgment`는 PASS/RequiredSetSatisfied에 기존 `AcceptedForReport`(tag17), 유효 FAIL/UNRUN에 `AcceptedIncompleteForReport`(tag35)를 대응시키고 목적지는 Stage9로 한정한다. application의 typed 반환·현재 입력 검토·선택 판단 검증과 결합해야 하며 `is_report_acceptance`만으로 수락하지 않는다. `validate_injection_authority`의 실제 Stage1~3 권위·Stage3 승인·동일 approved_scope, 실행/권한 대기·불명 효과·같은 시도 FAIL/UNRUN 보존은 유지한다. `close_lifecycle_service`는 `validate_accepted_stage9_reporter`의 정확한 원문/판단/버전 증명을 재사용한다. PASS 전용 종료 조건을 되살리거나 이를 이유로 원문·settled control·readback·발행/전달/종료 요구까지 제거하지 않는다.

**V6 파일 인계와 재조회:** `stage9::ReporterFilePlan::publish`·`hierarchy::FrozenStage9ReporterInput`·저장/과거 publication reader는 V6의 `REPORT_STAGE8_CUTOFF_PREFIX_SHA256`와 새 판단을 함께 검증한다. 기존 V1~V5는 `ACCEPTED_STAGE8_CUTOFF_PREFIX_SHA256`와 원래 bytes/해시를 유지한다. V6는 기존 attempt/decision/matrix의 정확한 Stage8 선택과 FAIL/UNRUN, cycle/attempt, 파일 경로/해시/길이·실제 cutoff에 결속한다. 생성과 재조회가 같은 버전/판단 검사에 도달해야 한다. V6도 V3 ENTRY 반환 본문을 사용하며 이름만 바꾸거나 FAIL을 tag17로 수락하지 않는다. 손상·자료 부재를 유효 UNRUN으로 합성하거나 다른 기준점·변조된 파일을 재사용하지 않는다.

**승인 전·부분 수행 보고의 별도 권위:** `services/partial_report.rs`의 전용 검토/append와 tag36 `PartialWorkForReport`만 Active Stage1~7 또는 원래 실행 사실을 검토한 Blocked Stage1~8에서 보고를 연다. Blocked라는 이름만으로 Ody 장애 종료를 선택하지 않는다. Blocked의 담당 상태는 차단 직전의 같은 Active attempt와 전체 검증된 기록에서 조회하며 새 제품 실행권을 만들지 않는다. 실제 intake·현재 root/head·cycle/attempt·선택 원문·현재 반환 검토·현재 단계부터 Stage8까지의 미수행 이유/참조를 검증한다. Waiting·권한 대기·예약/실행·미정리 followup·철회·운영 장애 검토를 우회하지 않는다. 일반 judgment/위임 append로 이 판단을 저장하지 않으며 commit/replay가 같은 근거를 대조한다. `DelegatedInjectionAuthority::ReportOnly`/XDI2는 Stage9의 구형 V7·목록형 V11 전용이고 존재하는 실제 승인/계획만 선택적으로 보존한다. 일반 Approved/XDI1의 Stage3 승인·scope/plan 비교를 약화하거나 빈 값·가짜 ID로 채우지 않는다. 승인 전 dispatch는 검증된 부분 보고가 있을 때 실제 접수/현재 root를 사용한다. 보고 소유자·시도·부모/turn·이전 판단 계보를 재검증하고 같은 보고 보완/RetryReport와 제품 단계 실행권을 구별한다.

**V7 기준점과 부재:** `stage_transition::report_verification_basis`가 선택한 부분 수행 판단과 `PARTIAL_REPORT_CUTOFF_PREFIX_SHA256`를 파일 인계·동결/재조회·close proof가 함께 소비한다. 버전·cycle/attempt·실제 decision의 `record_order`·payload/envelope hash·원본 부분 수행 데이터를 대조한다. V7이 채택한 검증 기준점의 Stage8 matrix는 None이며 V6·tag35 또는 가짜 PASS로 대체하지 않는다. 이미 존재하는 Stage8 반환·실제 matrix는 원래 단계/시도와 근거에서 보존·표시하고 미수행 이유와 구분한다. 과거 V1~V6 입력/바이트는 보존한다. Stage3 실제 정정은 이 기반으로 보고하며 정상 승인/권한 대기·실행을 보고로 우회하지 않는다.

**부분 반환의 선택과 해독:** `hierarchy/projection::typed_evidence_disposition`은 검증된 `PartialWorkForReport`/Stage9 전환을 Accepted·Retry·Other와 구분한다. `typed_owner_evidence`는 주입/반환 연결과 부분 판단의 cycle/stage/attempt·정확한 reviewed_return·순서/payload/envelope hash가 있는 SourceRef를 확인한 뒤 해당 미완료 반환에 성공 모델을 요구하지 않는다. 타임라인과 보고 담당자 입력이 같은 판단을 소비한다. 모든 Other나 모든 해독 오류를 무시하거나 정상 승인된 CodeChange/ReviewFinding 검사를 약화하지 않는다. 없는 검사표·변경 모델을 PASS·빈 성공 객체로 만들지 않는다.

정확한 첫 상관관계 줄·확정 계약 버전·입력 파일 경로/해시/길이·싸이클/시도/기준점·출력 개수를 검증한다. 기존 *_KO 필드명은 통신 규약 식별자이며 값과 고정 언어 설정은 배포판을 따른다. 원본 근거와 번역 설명을 분리해 보존한다. 봉투 형식이 맞아도 내용 충실성·검증 범위·채택·게시·마감을 입증하지 않는다. 검토 후 보완에서도 원래 거부된 반환을 보존한다.

**목록형 표시와 근거 버전의 분리:** `project_report/presentation/structured.rs`는 `xavi.developer-presentation.v4`의 요약과 작업·문제·검증·남은 일·사용자 확인 배열을 엄격히 판독한다. 새 위임 V8/V9/V10/V11은 `evidence_version()`으로 각각 기존 정상 V4/재보고 V5/실패 V6/부분 V7의 권위·기준점 규칙을 사용한다. `canonical_delegation` 선언·저장 문법 등록·bootstrap 파일 인계·runtime 재조회·close proof를 함께 맞춘다. V10의 실제 FAIL/UNRUN 검사표와 V11의 검사표 부재·ReportOnly를 합치거나 Approved 권위로 대신하지 않는다. 기존 V1~V7 선언/바이트·V3 ENTRY는 원래 decoder로 읽고 새 JSON을 구형 필드에 끼우지 않는다.

`Stage9StructuredPresentationSequenceV4::decode/bind`는 정확한 ENTRY 순서/개수·필수/미지/중복 필드·상태·제어 문자를 검사하고 각 항목의 근거 ID를 해당 동결 ENTRY의 source 집합에 결속한다. 이 검사는 설명의 사실 여부까지 보증하지 않는다. 담당 작성과 반환 검토는 기존/신규 검사·명령/기능 단위·원래 FAIL/UNRUN/미도달·미확인을 보존해야 한다. `manifest`의 전체/축약은 같은 배열을 내보내며 추가 DB 조회나 문장 추측을 하지 않는다. `renderStructuredPresentation`은 작업·문제·검증·남은 일·사용자 확인을 처음에는 접힌 제목/개수로 보여주고 각 항목의 네이티브 펼침/접기로 전체 내용을 제공한다. 구형 설명도 같은 접기 방식을 사용한다. 단계/시도는 ‘보고 근거’의 위치이며 실제 수행 단계·수행 완료·예정 실행 단계를 추정하지 않는다. 싸이클의 남은 일은 실제 시도 기록 순서로 선택한 마지막 보고 단계의 목록과 이전 단계 당시의 후속 계획을 분리하고, 뒤의 설명이 누락/구형이면 앞 목록을 현재 남은 일로 승격하거나 0건으로 합성하지 않는다. 빈 마지막 목록도 이전 항목의 완료를 입증하지 않는다. 누락·구형 설명과 원래 실패는 확인 가능한 상태로 보존한다. 명시 빈 사용자 확인 목록, 구형 항목 부재, 설명 불가를 같은 ‘확인 필요 없음’으로 바꾸지 않는다. 원문은 HTML로 실행하지 않고 과거 발행물을 다시 쓰지 않는다.

Stage5~8 수락 검사와 next-operation은 같은 decoder의 `return_validation_error`를 전달한다. 상관관계·경로·수정 근거 오류를 `unavailable_reason`과 섞지 않으며 유효한 FAIL/UNRUN의 정책 제한을 형식 오류로 만들지 않는다. 원래 반환을 자동 교정하거나 상관·개수 검사를 완화하지 않는다. V4 Stage4~8의 OBSERVED 사본 생략은 동결 source ID를 검증된 cycle/stage/attempt에 결속하는 계약이다. 순서·중복·authority/lineage와 V2/V3·V4 Stage1~3의 reference/hash 검사를 보존하고 최종 채택 소비자까지 확인한다. V4가 V3 ENTRY 본문을 쓰는 정상 계약을 버전 문자열만으로 거절하지 않는다.

보고 재진입의 V5 handoff는 선택한 실제 검증 근거·새 보고 시도·전환을 `report_reentry`로 동결하고 runtime이 정확한 주입 직전 prefix와 대조한다. V3 ENTRY 본문을 그대로 사용하며 과거 V1~V4 입력에 새 필드를 소급 강제하지 않는다. `stage_transition::report_verification_basis`가 선택한 근거를 무조건 마지막 PASS로 바꾸거나 그 뒤 실제 FAIL/UNRUN을 숨기지 않는다.

<a id="guard-05-08"></a>

## 05-08. 게시·서버 접근·화면 표시를 구분한다

불변 산출물 해시와 정확한 프로젝트 이력 연결을 보존한다. 게시 성공은 루프백 서버 접근이나 브라우저 표시 성공을 입증하지 않는다. 시작·중지·교체 전에 실행 파일·인스턴스·포트·현재 게시본·수명주기 잠금 소유권을 맞춘다. 알 수 없는 상태나 다른 프로세스를 제거하지 않는다. 접근 불가는 사실대로 남기며 저장된 접근 결과를 좋게 만들려고 완료된 FinalClose를 재실행하지 않는다.

`project_report_runtime.rs`의 `parse_http_request`·`allowed_report_origin`은 단일 Host가 127.0.0.1/localhost와 실제 서버 포트를 가리키는지 확인한다. 기존 네이티브 요청에서 Host 포트를 생략하면 실제 로컬 포트로 해석한다. Origin이 있으면 같은 HTTP 주소·포트여야 한다. 누락·중복·잘못된 헤더와 외부 출처는 근거 조회나 종료 처리 전에 거절한다. 루프백 bind만으로 외부 페이지의 접근을 막았다고 가정하지 않는다. 브라우저 열기는 명시적 `report open` 경로이며 macOS Chrome과 Linux의 정해진 Chrome/Chromium 경로를 사용하고 시크릿 창 인수와 URL 인수를 구분한다. 화면 없는 환경은 `report start`가 반환한 주소를 이용하며 원격 환경의 같은 포트 SSH 터널은 README의 안내를 따른다. 서버·브라우저 운영 결과를 개발 근거로 다시 넣거나 운영 오류를 이유로 확정된 개발 결과·발행물을 바꾸지 않는다.

FreshExecution FinalClose는 `begin_execution` 전에 실제 프로세스의 loopback bind/connect 요구를 확인한다. 실패는 `PreEffectRejected`로 남기며 canonical·History·서버 상태를 변경하지 않는다. 새 권한 호출은 새 tool-use와 현재 연산을 사용한다. ExactStoredReplay·다른 연산에 이 사전 검사를 추가하거나 효과 불명·완료 명령을 재실행하지 않는다. 사전 확인은 실제 서버 소유권·readiness·current binding을 대신하지 않으며 Indeterminate 상태를 임의 교체하지 않는다.

보고 재진입의 `ReportClose`·`ReportPresentation` 중복 판정은 현재 전환 이후 범위에서 하고 토큰 귀속은 해당 발행의 정확한 close 기록을 선택한다. `project_history_publication_service::reconcile_report_revision`은 실제 canonical 전환·전체 prefix digest·기존 발행을 대조한 `ReportRevisionOpened`만 연결한다. canonical 저장 뒤 History 실패는 별도 오류로 보존하며 다음 보호 효과 전에 정확한 미반영 전환을 연결한다. 전환을 다시 저장하거나 완료된 발행을 지우지 않는다.

`project_history/schema.rs::enable_report_revisions`는 첫 재진입 쓰기의 같은 트랜잭션에서만 History v2로 바꾸고 기존 발행·입력과 수정 금지 제약을 보존한다. 읽기/open 시 자동 변경하거나 실패 후 v2 일부만 남기지 않는다. 같은 싸이클의 새 발행을 허용하되 기존 발행 ID 덮어쓰기·같은 시도의 충돌·TerminalPrepared/Bound 재개는 거절한다. v2를 모르는 구형 reader가 새 DB를 읽을 수 있다고 주장하지 않는다.

<a id="guard-05-09"></a>

## 05-09. 지시·대기의 불필요한 반복을 줄인다

**의미 있는 보고와 외부 대기:** `ToolActivity::is_idle_wait/is_progress_evidence`는 clock의 단순 시간 경과와 위임 timeout/unknown을 새 진척으로 세지 않는다. 실제 구조화된 오류·새 사용자 원문·담당 알림은 원래 경로로 보존하고 대기 반환에서 사용자 입력·작업 완료를 추측하지 않는다. native 명령의 알려진 전송 필드만 의미 비교에서 제외한다. raw 원문·call 신원·A→B→A 변화는 유지한다. `progress_report::meaningful_head`는 입력/계획/반환/판단·실제 상태 변화로 보고 근거를 선택하고 중립 runtime receipt/head 변경만으로 재보고하지 않는다. 대기에는 보고 DB·잠금 조회도 추가하지 않는다. `NextOperationContract::awaits_external_result`를 Stop 어댑터·bootstrap이 함께 소비하여 정상 Pending/Executing/외부 이벤트 대기의 현재 응답을 Continue로 끝낼 수 있게 하되 싸이클·승인·연결을 해제하거나 완료로 저장하지 않는다. 결과 불명·실행 가능한 교정·확인된 진행 장애는 별도로 처리하며 기존 실패 검토·독립 종료를 유지한다. 호스트 미지원 숨김 옵션·시간/횟수 만료·감시기를 추가하지 않는다. `terminal::route_stop_after_recovery`는 응답이 Continue여도 실제 복구 실패를 검토한다. 현재 root/정식 복구 검토/허용 실행 없음의 기존 검증이 확인된 때만 독립 오류 종료로 연결하며, 과거 턴·단순 지연·호스트 승인 대기를 그 근거로 바꾸지 않는다. idle wait에는 첫 주기 보고도 만들지 않고, 빈도 제한으로 미전달된 실제 결과는 다음 실제 이벤트에서 소비한다.


브라우저 실행·캡처·실시간 검수는 [05-10의 조건부 지침](#guard-05-10-browser), 호스트 승인 요청의 관측·비용 해석은 [05-18](#guard-05-18)이 소유한다. 운영 지침의 보완·등록 확인과 실전 효과를 구분한다.

### 다음 행동 안내와 반복 억제의 변경 경계

실행 전 거절이 저장되면 `operational_failure_entrypoint::diagnostic`이 원래 오류와 현재 root의 조회 인수를 제공한다. 이미 수락한 종료를 먼저 확인한다. 종료됨·원장 읽기 불가·관측 저장 실패에는 재조회를 권하지 않는다. [장애 검토 절차](../JOB_CYCLE_FLOW.md#operational-failure-review)에서 조회와 명시 제출을 구분한다. 유효한 진행 불가 판단이 저장되면 즉시 실행을 중단하고 공유 종료 기록, 연결 정리, History와 외부 중단 여부를 따로 확인한다.

상태 출력과 실제 root의 Stop은 같은 싸이클에서 인덱스로 찾은 최신 운영 관측 한 건만 안내에 사용한다. 관측 ID·내용·root와 head의 전체 참조·세션·턴·단계·시도·상태 지문과 현재 작업이 맞는 미시작 거절이어야 한다. 같은 head의 새 관측이 캐시에 가려지지 않도록 상태 조회 재사용 버전에 관측 ID를 반영한다. 전체 이력 복제나 추가 재생 없이 검증한 snapshot을 공유하며, 명시 제출 시의 원래 계보 검증은 유지한다. 저장소가 없거나 관측이 낡았을 때, 실제 대기 또는 실행 제약이 있을 때는 기존 결정을 유지한다. 보조 안내로 실행권·재시도·종료를 부여하지 않는다.

`next_operation_service/contract.rs`의 disposition·실행 제약·대기 경계·효과·불가 이유를 보존한다. `resolver.rs`의 일반 Blocked는 자동 다음 작업으로 `RefreshStatus`를 지정하지 않으며, 정확한 refresh/details 조회 경로와 적법한 `ReviewPartialReport`는 유지한다. 조회할 수 있다는 사실을 계속 조회해야 할 작업으로 안내하지 않는다. 원래 오류·현재 필요한 사실·실제 재확인 조건을 직접 설명하고 같은 근거를 다시 조립하게 하지 않는다. 정상 FAIL/UNRUN 보고·부분 보고·실제 Ody 장애 검토/Stop은 기존 서로 다른 권위를 유지한다. `managed/diagnostics.rs`는 현행 Stage8 재시도와 미수행 보고를 안내하고 과거 저장의 역단계 바이트를 고치지 않는다. `operational_failure_entrypoint::review_context`는 기존 current/pending-boundary 검사를 설명할 뿐 새 종료 권한을 만들지 않으며 실제 Stop의 최신 검사를 유지한다.

반복 억제의 보조 표시·축약 실패가 원래 결과 수신·정상 인자 교정·독립 작업·실패 저장·보고/종료를 막지 않아야 한다. 성공 경로에 새 전역 분류·전달 기록 조회·전체 해시·모델 심사를 붙이지 않는다. 같은 읽기 구간의 재사용은05-06, 현재 head/admission·독립 읽기·실제 실행/Stop 검사는05-02/04/13, 정확한 원문/새 수신자·압축 뒤 재독은05-15/19를 따른다. 전달 영수증을 이해의 증거로 쓰거나 의미상 반복 추정으로 모든 도구를 금지하지 않는다. 정상 작업 오차단과 다른 명령을 통한 같은 질문의 반복을 함께 검증하며, 출력만 줄어든 결과는 실제 행동 개선과 구분한다.

### 필요한 지시·원문·사용량 전달

실행 구간 설명은 `OperationalSelectedTokenScope::with_canonical_context`가 이미 검증한 prefix를 한 번 순회해 같은 cycle·root session/turn의 시작 원인·첫/마지막 기록·단계·cutoff를 파생한다. 추가 DB/호스트 조회 없이 선택 binding과 토큰 합산을 그대로 유지하며, JSON의 선택적 `context`가 없거나 근거가 불명하면 프런트엔드는 미확인으로 표시한다. 구간 번호로 계획/승인 후를 추정하지 않는다. 구간 총계에는 원래 root와 연결 담당이 포함되며 캐시/추론을 다시 더하지 않는다. 표시용 증거 범위를 검사 차수·프로그램 CPU 시간으로 바꾸거나 구형 응답을 거절하지 않는다.

**현재 역할의 재지시 보존:** 단일 싸이클 완료를 1회 위임·1회 검사로 제한하지 않는다. 실제 반환 검토 뒤 같은 역할의 후속 지시·설명 보완·동일 단계 새 시도를 구별한다. 이전/다음 단계 업무를 현재 담당에게 넘기지 않으며, 봉인된 결과의 재실행과 같은 시도의 FAIL 덮어쓰기는 허용하지 않는다. 신규 정책과 실제 followup/dispatch/반환·생성 안내의 일치를 함께 확인한다. 

`codex_hook_entrypoint::case4_bash_post_diagnostic`는 큰 원래 오류 응답을 이미 수신한 Post에 전문을 다시 넣지 않고, 상태·재실행 금지·호출 ID·원문 일부와 `output read` 참조를 전달한다. `retained_output::reference`는 기존 actor/session/workspace 결속 아래 token을 가린 전체 Ody 진단을 먼저 원자적으로 보관한다. 보관 실패는 전체 오류 직접 전달로 돌아가며 짧은/빈 응답은 기존 진단을 유지한다. 일반 필수 문맥·새 호출의 거부/다른 오류·원래 raw 관측·Block/Deny·효과 불명 상태와 stdout 성공 뒤 영수증을 바꾸지 않는다. 출력 일부의 축약을 원문/실제 반환 검토 생략이나 실행권으로 쓰지 않는다.

알고 있는 내용을 재전송하지 않고 준비 필드·보유 해시·정확한 저장 원문 판단·현재 argv를 사용한다. 재사용은 같은 수신자가 실제 검토한 동일 출처·내용에 한하며 해시만으로 최초 읽기·새 반환·변경분 의미 검토를 생략하지 않는다. 유효한 원문 참조가 없으면 필요한 본문을 직접 전달하고, 출처가 바뀌면 이전 읽기 위치를 그대로 적용하지 않는다. 선택·최종 포장 합산·미독 범위 회수의 실행 순서는 [운영 스킬](../skills/ody_skills/SKILL.md)의 Output·Delegation과 조건부 assistance가 소유한다. 현재 루트가 발행한 지시에 중복 자기 Approve는 필요 없지만 실제 Revise와 오래된 소유자 검증은 유지한다. 위임에는 명시된 모델·추론 수준과 해당 역할 문맥만 전달한다. 기억 저장·복원은 범위와 해시가 있는 메모이며 현재 실행 권한이 아니다. 압축은 Codex가 담당하고 자동 압축 추가나 Codex 수정은 하지 않는다. 제공자 사용량·입력에 포함된 캐시·출력에 포함된 추론·정확한 기준점·미관측 시간을 보존하고 [비용 보고 기준](../skills/ody_skills/references/assistance.md#usage-and-cost)을 적용한다. 출력 축소만으로 실측 절감을 주장하지 않는다.

`short_term_memory::MemoryStore::save`는 필수8절의 선택 원문을 문자열로 저장하고 schema1 판독·해시·원자 entry/index·session/scope 경계를 유지한다. `short_term_memory/compaction.rs`의 pending queue/순번과 v2 checkpoint는 여러 미소비 저장본을 고정하며 동일 Pre 재전달과 완료 뒤 새 묶음을 구분한다. 최신1개만 남기거나 원문을 summary로 바꾸지 않는다. 압축 때 만든 페이지 위치/해시 manifest로 복원 시 현재 UTF-8 페이지 범위만 읽으며 매 페이지 전체 본문/묶음 재해석을 되살리지 않는다.

`short_term_memory_entrypoint::run_with_output`의 stdout write/flush **뒤**에만 `acknowledge_restore`를 호출한다. 안내 출력·단순 read·출력 실패로 삭제하지 않는다. cleanup 의도를 checkpoint에 먼저 원자 기록하고 index→본문/manifest→의도 해제 순서와 부분 실패 재개를 보존한다. 같은 restore 재실행은 미기록 페이지 재전달 또는 직전 기록 페이지의 작은 현재 위치 영수증으로 처리한다. 새 내용/같은 내용의 새 저장 순번과 다른 소유자·새 묶음을 지우지 않으며 마지막 소비 뒤 본문 목록은 비우고 작은 중복 판정 정보만 남긴다. 저장할 때 legacy checkpoint 본문을 불필요하게 검증해 새 원문 저장을 막지 않는다.

`after_hook`의 root 저장 안내는 기존 UserPromptSubmit 문맥 **앞**에 붙여 문서 전달의 끝줄 표식·알림·차단을 보존한다. 일반 도구마다 memory IO·전체 scan·별도 모델/감시를 추가하지 않는다. 기억 없음은 알리되 압축 제어를 바꾸지 않는다. 설치별로 꺼지면 안내·저장·압축 묶음 처리와 복원을 중지하고 기존 원문과 공식 기록을 보존한다. 설치 갱신 전의 단일 기억 명령은 현재 루트의 권한과 같은 설치의 보존 파일·해시를 확인한 뒤 현재 실행 경로로만 전달한다. 켜진 상태의 필수 기억 저장 시점은 작업 중 중요 내용 확정 시이며, PreCompact는 저장본 고정이다. 원문 출력 영수증은 모델의 실제 이해나 새 실행권이 아니다. 

반복 준비에는 `cycle prompt --format fields`, `cycle context --delegated-review`, actionable의 현재 argv/검사 보기와 `verification review-inputs` 등 기존 producer를 먼저 사용한다. 공식 `assist`는 이미 얻은 자료의 선택·조립·분할만 수행하며 source/head/owner·실제 역할/단계·허용 읽기 경계를 보존한다. 일반 interpreter·파일/DB 조회·제품 실행 권한을 열거나 `reviewed_changes`·환경 민감도·승인·재실행 이유를 합성하지 않는다. 최종 JSON과 LF를 포함한 전체 bytes를 출력 예산에 넣고 연속 읽기는 원문 hash를 확인한다. 필요한 새 원문은 읽되 이미 소비한 본문을 다시 대량 반환하지 않는다.

`selective_verification::INPUT_GUIDANCE`는 공통 준비 지침을, `current_view`는 현재 반환 검토·관리형 진행·기존 결과의 짧은 안내를 소유한다. 과거 검사 보기에 전체 준비 절차를 다시 싣지 않는다. 새 지시의 긴 공통 규칙은 실제 root starter 공통 절과 역할 starter의 필수 최초 읽기로 연결하되 현재 argv·실시간 검수·버전별 FAIL/UNRUN·새 입력 검토·봉인 뒤 재실행 금지는 가까이에 유지한다. V4 prompt는 `key_information` 독립 필드를 전달하지 않으므로 cautions의 해당 삽입을 저장 중복으로 오인해 삭제하지 않는다. 저장 지시/반환·codec·hash·과거 replay를 바꾸거나 새 수신자의 필요한 문맥을 자동 생략하지 않는다. 같은 hash의 생략도 정확한 원문 회수와 실제 반환 검토를 보존한다.

8단계 새 배정의 요청 형식은 `NextOperationContract::describe_verification_request`가 같은 승인에서 최신 개정 전환을 찾아 안내한다. 이전 결과의 `definition_revision`·현재 여부와 다음 `next_request`를 섞지 않는다. `stage_transition::instruction_context`는 새 8단계 개정 지시만 활성 정의를 `stage_work_input`에 한 번 담고 검토·계보·제외 원문과 비활성 정의를 유지한다. 전환 자체와 지시의 일치는 `has_instruction_context`와 기존 계획 검증을 함께 거친다. 이전 전체 전환 표기와 현재 표기는 각각 정확히 검사한다.


실제 위임·반환 검토·후속 실행 전에 [ody-job-cycle의 Delegation](../skills/ody_skills/SKILL.md#delegation)을 읽고 적용한다. 새 담당을 만들 때는 그 절의 역할 대응과 배정 응답의 `spawn_settings`를 실제 생성 인자와 대조한다. `ody::selected_models`와 `validate_models`는 설치별 선택을 우선하고, 추론 수준이 없는 기존 두 모델 설정은 양쪽 모두 high로 읽는다. 모델만 바꾸면 추론 수준을, 추론 수준만 바꾸면 모델을 보존한다. 설정 변경·초기화는 같은 잠금을 사용하고 저장은 파일 단위로 교체해 동시 편집 때 다른 그룹 설정이 사라지거나 조회가 일부만 쓰인 파일을 읽는 일을 막는다. 읽기와 초기화가 겹쳐도 완성된 이전 설정 또는 기본값을 읽어야 한다. 시작 시 설정 명령을 실행하지 않는다. 새 배정 응답의 `spawn_settings`는 현재 단계의 재정의를 먼저 적용한다. 같은 코드 생성 역할인 5·7단계도 구분한다. 새 배정이 가능한 상태 응답은 다시 조회할 때 최신 선택을 읽는다. 기존 담당의 후속 지시에는 모델을 다시 지정하지 않는다. 조회와 배정은 로컬 파일이 없을 때만 기본 파일을 검사한다. 양쪽 모두 UTF-8 JSON의 중복 키, 공백이나 표시할 수 없는 문자가 든 모델 ID, 권한 오류를 보고한다. 모델 ID를 다른 지침에 복제하지 않는다. 기본값 상속·임의 대체로 지정된 조합을 우회하지 않고 사용할 수 없으면 알린다. 설정·스킬 등록은 실제 실행·검토·검증 품질의 증거가 아니다.

### 실제 대기와 대기 입력 정규화

독립 작업 없이 식별된 담당의 결과만 기다릴 때는 [Delegation의 대기 규칙](../skills/ody_skills/SKILL.md#delegation)에 따라 native `collaboration.wait_agent`를 사용한다. 이 무변경 대기는 일반 60초 보고·짧은 대기 지침의 예외이며 실제 도구·명시적 사용자·상위 한도 안의 가장 긴 유용한 수신 창을 사용한다. 새 사실이 없으면 진행 메시지·추가 조회·중단·재시도·후속 지시 없이 기존 대기를 이어간다. 정상 승인 대기·실제 새 입력·결과·필수 checkpoint를 보존한다. timeout·침묵·직접 만든 감시기는 실패·재시도 권한이나 독립 작업이 아니다. 자체 명령의 native session·출력·대기 기준은 [starter 공통 지침](../starter.md#shared-agent-guidance)을 따르며 필요한 stdin·EOF·live 검수를 처리한다.

`delegation_control::wait_input`은 일반 Bound 응답과 `product_effect::root_case_or_dialogue`의 조기 반환 모두에서 같은 검증을 소비한다. 현재 정식 root가 선택된 미수신 담당의 기존 AwaitExternalBoundary(Post/Return)를 기다리는 경우만 짧은 입력을 정규화한다. 정규화는 Stage3·일반모드·child/과거 root·이미 긴 입력이나 비정상 입력을 바꾸지 않는다. 현재 정식 root·반환 검토/복구·실제 중단 근거 검사는 정규화보다 먼저 적용하되 관측 미확인만으로 대기를 금지하지 않는다. 긴/비정상 입력이나 정규화 설정으로 상태 검사를 건너뛰지 않으며 일반 질문·Case 기록은 유지한다. 정규화 실패와 상태 확인 실패를 구분한다. 선택적 `.xavi/codex-hooks/wait-policy.json`의 `max_timeout_ms`는 더 낮은 호스트/사용자 상한이며 0 또는 잘못된 설정은 정규화를 끈다. 같은 root turn·상한의 이전 제안은 같은 call의 실제 정상 Post와 일치해야 후속 호출을 계속 변경한다. Post 부재·다른 인자·오류·알 수 없는 응답이면 후속 caller 입력을 보존한다. 동일 Pre 재전송·늦은 정상 Post·명시적으로 교정한 상한을 구분하고 원래 Pre·제안·실제 Post를 별도로 보존한다. 제안이나 오류는 승인·완료·중단·재실행권이 아니다. Bash rewrite 검증과 PermissionRequest·Stop·실제 반환 검토를 유지한다. 유한 만료는 여전히 호스트 모델을 재개하므로 대기 연장이나 지침만으로 재호출 제거·절감을 주장하지 않는다.

`activity_trace/app_server::request_collection`은 실제 동기 제어에서 수집 요청만 불변 raw 사건으로 등록하며 App Server IO를 수행하지 않는다. 별도 `observe-project`의 `host_observation/background`가 kind/event_id 인덱스와100행 cursor로 현재/종료된 원래 cycle의 미완료 요청을 처리한다. async가 control보다 먼저 실행되거나 순서가 바뀌어도 다음 실제 사건에서 남은 요청을 읽으며 상시 감시/모델 호출을 만들지 않는다. native wait Pre/timeout은 새 상태 조회 계기가 아니고 Interrupt는 외부 IO0회다. 일반 Pre/Permission의 거부 후 Post가 없어도 원래 요청을 보존한다. 활동만 `thread/read(includeTurns:false)`와 정확 turn의 `thread/items/list` 전체 페이지(오름차순100개)를 사용한다. 전체 admission 유일성·원래 actor/cycle·내용 버전·cursor/중복 신원·전송 필터를 검증하며 partial/uncollected와 누락 범위를 남긴다. 정확 RPC -32601일 때만 같은 시도 예산 안에서 전체 thread 읽기로 대체한다. root 계보와 중단 증명은 원래 전체 snapshot 검증을 유지한다.

<a id="진행-문맥의-전달과-중복-판정"></a>

### 진행 문맥의 전달과 중복 판정

**위임 생성.** 원래 주체·지시·호출에 연결된 새 생성 응답에서만 생성 결과를 표시한다. 기존 담당의 후속 작업·메시지·실행 시작·반환은 원문과 판단 근거를 보존한다. `CodexHookNoticeKind`는 생산자가 선언한다. 다른 언어의 문구나 도구 이름 일부로 차단 여부를 추측하지 않는다.

**실제 거절.** 화면에서는 독립적으로 차단된 각 호출에 사유와 대상을 표시한다. 같은 호출 재전달과 같은 이유로 차단된 다음 호출을 구분한다. `prepare_blockage_report`의 중복 판정은 모델에 붙일 추가 설명에 적용한다. 추가 설명 생략·잠금 경합·부가 저장 실패로 원래 차단 제어나 해당 호출의 사람용 안내를 제거하지 않는다. 보호된 피연산자는 화면에서 가리고 원래 제어와 기록을 유지한다.

**사건별 보고.** 화면 표시를 결정할 때 차단 제어, 실제 도구 오류, 새 담당 생성, 종료, 정식 단계와 판단 기록을 사용한다. 승인 요청 도착·단순 대기·정상 명령 결과는 원문 기록을 유지한다. 일반 호출이나 출력 본문에 적힌 단어가 오류 알림을 만들지 않게 한다.

**단계 전환과 중요 판단.** 정식 검증에서 수집한 전환·판단 순번에서 마지막 전달 이후의 사건을 찾는다. 이전 단계 종료와 새 단계 시작, 같은 단계에서 결정한 재작업을 구분한다. 같은 기록을 다시 읽을 때 판단을 재보고하지 않는다. 기존 전달 기록에 순번이 없으면 원래 기록 ID로 위치를 확인한다. 제어 범위와 원래 도구 결과를 유지한다. 다음 행동은 같은 상태와 최근 판단을 사용한다. 3단계의 실제 대기와 승인·정정 접수를 구별하고 5·7단계에서는 수정 여부를 단계명이나 자유 문장으로 확정하지 않는다.

**부가 근거와 전달 기록.** 최근 근거는 이미 선택된 사건에만 붙는다. 시간 구간만 바뀌어도 정상 호출이 보고를 만들지 않아야 한다. 같은 훅의 상태 조회를 재사용하고 단계·사건·근거 기록은 출력·flush 성공 뒤 한 트랜잭션으로 저장한다. 저장 실패·재접속·구형 전달 기록을 함께 검사한다. 마감 턴의 근거는 당시 소유자·세션·원래 마감 ID로 제한한다.

**Bash 출력 본문과 실제 명령 결과:** `progress_report/events.rs::event`는 Bash의 PostToolUse 응답이 문자열/null이면 사건 보고용 해시·잠금·DB 조회 전에 제외한다. 본문이 `exit_code`·`isError`·`session_id`를 담은 JSON처럼 보여도 실행 결과로 해석하거나 직전 실제 실패의 회복 근거로 사용하지 않는다. 실제 객체형 Bash 결과와 native `exec_command/write_stdin`이 제공하는 JSON 포장 결과는 기존 해석을 유지한다. 모든 도구의 문자열 응답을 일괄 제외하는 변경은 정상 실행 중·완료 보고를 손상하므로 금지한다.

### 검증 위임·입력 검토·반환 통지

`query_grants_execution:false`와 호환용 deprecated `execution_authorized:false`는 조회의 비권한성만 뜻한다. `review-inputs`의 `current_execution`은 같은 불변 prefix의 기존 입력 검토·allow_start·선행조건·철회·예약/봉인·현재 역할/담당 검사에서 조건과 이유를 파생한다. 호스트 승인과 새 입력 무결성은 미확인/실행 직전 검사로 구분한다. 일반 `input_review::view`·run/result/current-view에는 상세 조회를 매번 붙이지 않으며, 명시적인 `view_with_execution_conditions`와 실패 진단만 상세 설명을 계산한다. 같은 조회 안의 성공한 해독은 기존 `ValidationContext` 범위에서 공유하고 독립 읽기·최신 예약/spawn·Stop 검사를 생략하지 않는다. 조회 뒤 새 입력·철회·담당 변경이 우선하며 긍정 조건을 실행권 발급이나 봉인·반환의 재개로 소비하지 않는다.

root Stage8 입력 안내와 실제 Test cautions는 버전에 맞는 증거 계약을 함께 전달한다. `canonical_cycle_entrypoint::prepare_dispatch`에서 새 정의3의 실패 영향 안내를 선택할 때 현재 단계가 Verification인지 함께 확인한다. 다른 단계의 자유 JSON에 같은 키가 있어도 검사 안내로 바꾸지 않는다. 관리형 v2는 공식 runner만 출력을 만들고 Test의 runner 밖 mkdir/redirect/Add File·제품 prep을 허용하지 않는다. 아래 파일 선언·직접 캡처 설명은 기존 자유형/v1 경로에 적용하며 자유형은 v2를 선택하지 않은 싸이클에서만 유효하다. dispatch 전에 준비·원문 출력·최종 기록에 필요한 새 파일을 최상위 `verification_evidence_files`에 모두 선언하고 실제 유효 목록과 대조한다. 빈 목록·prose·디렉터리명은 쓰기 권한이 아니다. 자유 형식 입력·과거 지시 바이트·정확 replay를 유지하고 새 JSON 게이트·임의 기본 파일을 추가하지 않는다.

명시적 새 선택 검증 요청만 현재 전체 필수 검사표와 직접 출처로 새로 구성한다. 이전 입력 객체·지시 전문·채택 계약을 재귀 복사하거나 저장 원문을 사후 필터링하지 않는다. legacy의 실행 전 누락 지시 정식 Revise와 v2의 정의 고정을 구분한다. v2는 같은 승인 아래 실제 위임 Pre·검사 기록·반환으로 리터럴 경로를 포함한 전체 definition이 고정된다. 좁은 변경은 저장된 전환 개정에 결속한 v3로만 이동하고, 해당 개정 안에서 정확한 정의를 유지한다. 준비 교정·계획 개정·새 시도의 적법한 경로는 [05-10](#guard-05-10)을 따른다. 선택 검증 계약은 수정 권한이 아니다. 같은 상태의 준비/조회는 읽기이며 새 실행·재위임·진행/기억 저장을 만들지 않는다. actionable의 입력 hash와 전체 복원 argv는 이미 검토한 입력에만 활용하고 새 반환·실제 hunk는 의미 검토한다. 상태 변경 뒤 현재 head와 명령을 다시 조회하며 기존 자기 Approve 생략·wait·토큰 집계를 유지한다. [검사별 근거 계약](verification-reuse.md)을 따른다.

입력 검토 통지·대기를 수정할 때 `product_effect::root_case_or_dialogue`·`followup::input_review_notice`·`input_review::ready_notice`·`worker_wait_state`와 Test starter/생성 안내를 함께 맞춘다. root의 최종 반환 대기와 현재 검증 담당의 입력 검토 대기는 목적·권한이 다르다. root 대기 정규화를 child 전체의 대기 금지로 해석하지 않으며 같은 주입의 실제 담당에게 필요한 범위만 연다. 검토 저장이 대기보다 먼저면 기존 판단을 소비하고 이미 봉인·반환한 실행은 재개하지 않는다. 봉인과 최종 반환 완료를 구분하여, 봉인된 미반환 결과는 새 입력 검토가 남아 있어도 원래 result 명령으로 읽어 반환할 수 있어야 한다. 이 경로는 대기·통지·신규 실행을 다시 열지 않으며 root는 결과 판단 전에 새 입력을 검토한다. 공개 호스트에서 검증 가능한 값으로 통지를 결속하며 target·불투명 본문 외형·해시만으로 새 지시를 허용하지 않는다. 05-15의 전송 본문 저장 제외, 실제 반환 검토, 비폴링 대기를 보존한다. 사용자가 선택한 기존 `followup_task` 사실 통지는 현재 root·저장된 검토·같은 미봉인/미반환 담당으로 결속한다. 암호화된 본문을 일치 증거나 실행권으로 쓰지 않으며 `send_message`는 금지한다.

`verification_entrypoint::input_review_reply`는 검토 저장 뒤 최신 snapshot을 읽고 미검토 입력·봉인·반환·현재 주입을 다시 확인한다. 통지를 만든 뒤에도 새 입력이 올 수 있으므로 Pre와 실제 검사 예약에서 현재 상태를 각각 검사한다. `assignment_sealed`는 runner와 같은 cycle/attempt 실행 키로 판정하며 같은 시도의 지시 개정으로 봉인을 숨기지 않는다. 대기 생략 안내를 FAIL·결과 봉인 지시로 해석하지 않고, 미예약 검사만 기존 실행권 안에서 계속한다. 새로운 영속 큐·감시·시간 만료 실행권으로 대기 문제를 우회하지 않는다.

`followup::pre/post`는 이미 등록된 일반 followup 호출을 통지 예외보다 먼저 연결한다. 실제 원래 반환은 FollowupPending에서도 통지 재개 대상이 아니며, 이전 root의 새 Pre는 거절하되 같은 과거 검토/담당에 연결된 늦은 Post는 raw 관측으로만 보존한다. 통지 Post 수용을 전달 성공·새 실행권·반환 검토 완료로 승격하지 않는다.

<a id="guard-05-10"></a>

## 05-10. 필수 검사 실패와 보조 오류를 구분한다

### 준비·실패·계획 개정

**적용 구분:** 신규 8→7/2는 금지하고 원래 검사 결과를 보고한다. 현재 검증 역할의 정식 보완·검토된 새 동일 단계 시도는 유지하며 제품 코드/fixture 수정과 목표/수용 조건 변경을 맡기지 않는다. 신규 판단/과거 재생 분리를 유지하고 과거 정의·개정·제외와 역단계 기록은 원래 의미로 판독한다. 

검사 의미·수용 조건·의존 입력과 원래 FAIL/UNRUN을 보존하면서 적법한 다음 시도를 설계한다. root는 위임 전에 준비 산출물·담당 역할/허용 단계·실제 완료 근거·알려진 호스트 조건을 확인한다. 제품 준비는 승인된 Implementation/Correction 또는 명시적으로 검토한 완전한 검사 adapter가 수행하며 준비 exit 0은 품질 PASS가 아니다. 준비가 없으면 UNRUN과 실제 원인을 반환한다. 유효한 FAIL/UNRUN matrix는 `AcceptedIncompleteForReport → Stage9`로 보고하거나 실제 현재 역할의 재검사가 필요할 때 검토된 새 Stage8 시도로 연결한다. **현재 구현**은 좁은 명령·준비 변경과 명시적 사용자 제외를 전환 v2의 `verification_revision`으로 저장하고 새 관리형 v3 시도로 실행한다. 목표·구조·수용 조건 변경은 미수행 요구로 보고하고 실제 사용자 Start 뒤 별도 계획·승인을 받는다. `VerificationPlanRevisionRequired`/`full-replan` 역단계는 과거 판독 계약으로만 보존한다. 일반 판단과 개정 전환을 혼동하지 않는다. [실행 중 입력 검토](verification-reuse.md#input-review-and-confirmed-no-commit)는 원래 지시·승인·시도·PASS/FAIL/UNRUN을 보존한다. 미검토 입력은 같은 시도의 대기이며 반환 뒤 검토는 새 판단의 근거일 뿐 담당 재시작이 아니다. 손상·누락 matrix로 수정 권한을 만들거나 FAIL을 조작하지 않는다.

**개정·제외 계약:** `selective_verification/managed/revision.rs`와 `stage_transition.rs`는 직전 유효 정의·고정 사건·순번·실제 UserBoundary 제외를 전환과 함께 원자적으로 저장한다. 현재 Stage8의 좁은 명령/실행 준비 보완은 `target:8` 새 시도로만 진입하고, 제품/fixture와 지난 단계 준비 수정은 미수행으로 보고한다. 과거 target7 개정 원문은 보존한다. request/plan/run v3와 matrix v2는 정확한 개정·현재 입력·주입·새 시도를 결속한다. 전체 요구를 조용히 삭제하거나 고정 정의를 덮지 않는다. 전체 제외는 UNRUN, 하위 제외는 새 명령과 정확한 선택자·미검증 조건으로 남는다. RequiredSetSatisfied는 적용 항목 충족이며 제외의 PASS가 아니다. 반환·Stage9·HTML·첨부 로그 소비는 같은 coverage/원래 영수증을 검사한다. 기존 v1/v2·FAIL/UNRUN·새 입력 검토·단일 예약/봉인·누적 철회·과거 계획/승인을 보존한다. [상세 입력](verification-reuse.md#definition-revision)을 따른다.

**정확한 입력 검토 대체:** `managed/input_review::{append,validate_record,Assessment::read}`의 v3 `supersedes`는 동일 배정에서 아직 대체되지 않은 검토 하나와 그 입력 묶음을 정확히 지정한다. 현재 root/head·작성자·입력/배정의 순번·payload/envelope hash와 관련 참조를 검증한다. 원래 v1/v2와 다른 유효 changed·미검토 입력은 유지하고 같은 정정의 정확 재전달은 새 행을 만들지 않는다. 입력 의미 정정으로 완료·예약·봉인·반환·원래 FAIL/UNRUN을 되돌리지 않는다. `stage8_pair_with_input_review`는 changed를 지우지 않고 실제 결과에 맞는 보고를 허용하며 신규 역단계는 별도 prospective gate에서 막는다. 일반 입력을 continue-unchanged로 덮어 보고나 실행권을 만드는 회귀를 금지한다.

**제외 입력과 확대의 일관성:** `managed/revision.rs::validate_change`는 하위 선택자의 앞뒤 공백·제어문자를 저장 전에 거절하며 `revised_matrix.rs::decode`와 같은 조건을 유지한다. selector를 자동 trim해 다른 선택자로 바꾸거나 결과 생산 때만 거절하지 않는다. 기존 하위 제외 뒤 전체 제외가 추가되면 원래 하위 제외의 정확한 사용자 참조·사유·한계를 함께 보존하고 해당 전체 행만 UNRUN으로 둔다. 새 하위 제외는 활성 명령을 바꿔야 하며, 전체 제외 근거 없이 비활성 요구를 숨기거나 이전 제외를 취소할 수 없다. 개정 생산·coverage 해독·실제 영수증 결과를 함께 확인하며 목록 순서로 수락 여부를 바꾸지 않는다.

실제 필수 검사 실패 뒤에는 FAIL을 보존한다. 새 definition3은 종료가 확인되고 공통/준비된 입력이 보존된 경우 독립 선택 검사를 계속하고 `requires_success`가 충족되지 않은 검사만 UNRUN으로 남긴다. 과거 definition1/2는 첫 실패 뒤 신규 실행을 멈춘다. 이미 검토한 유효한 채택 PASS를 신규 실행으로 표시하거나 일괄 폐기하지 않는다. 실패를 예상하는 검사(negative test)는 예상 결과로 판단한다. 보조 읽기·기록 오류만으로 정상 프로세스를 종료하거나 필수 실시간 검수 지점을 넘지 않는다. 원래 오류와 정정을 보존하며 필수 근거를 복구하지 못하면 실제 실패·미실행을 보고한다. await 완료는 종료 코드 성공이 아니다. 의존 신호·검사 전에 각 결과를 확인한다. 같은 시도에서 코드·검사·시험 자료를 고치고 실패 검사를 재실행하지 않는다.

운영 스킬의 [실패 판단 순서](../skills/ody_skills/SKILL.md#failure-triage)는 보조 도구 언어·제품 필수 의존성·관측된 실행 도구를 구분하고, 원래 거부 필드·이번 요청과 앞선 실행의 효과·기존 진단의 선택/고정/다음 행동을 연결한다. 진단 부재를 false로 채우거나 원인 미확인을 언어 변경·재작성·조사 확대·종료의 근거로 삼지 않는다. [보조 도구 리뷰](../skills/ody_skills/references/verification-selection.md#helper-review)는 필요한 관측과 실제 producer 형식·타입·허용 출력에 한정한다. 서로 다른 사건의 원문을 보존하고 수집 성공·기능 성공·유효한 성능 표본을 구별한다. 실패/미확인 표본을 성공 통계에 섞지 않으며 실패 뒤 기존 근거 정리를 신규 검사·재실행 허가로 바꾸지 않는다. 이 지침의 검수와 실제 담당 행동·현장 효과는 별개다.

### 관리형 정의·실행·영수증

입력 처리의 비용 계측은 읽기·해시·직렬화·pass·전체를 구분하며 중첩 시간을 더하지 않는다. `verification_inputs/cost_observation.rs::Span`의 유지보수 계측은 테스트에서 명시적으로 켠 현재 스레드에만 적용한다. 운영 감시기·주기 모델 호출·다른 캡처까지 남는 캐시를 만들지 않는다. 기존 동일 pass의 실행파일 캐시와 두 번 캡처·실행 전후 관측·실제 바이트/오류를 보존하고, 작은 fixture의 측정값을 원제품 helper의 지연 원인이나 전체 시간/토큰 절감으로 보고하지 않는다.

정의3의 선택적 `command.input_mode`는 `noninteractive`/`interactive` 입력 요구다. 생략은 기존 직렬화 바이트와 null stdin 동작을 유지한다. `Command::require_supported_input`을 최초 capture·예약 전·process 구성에서 함께 사용하고, 명시된 interactive는 현재 비대화형 runner의 준비 불가로 기록한다. 실제 경로/권한 검증을 이 불가 사유로 숨기지 않는다. 해당 UNRUN·성공 의존성·독립 검사·봉인은 기존 prerequisites를 사용하며 이미 실행한 EOF FAIL은 소급 변경하지 않는다. prepare의 능력 안내와 Test starter/생성 cautions/helper 검토는 같은 계약을 설명해야 한다. 외부 PTY·후속 사용자 입력 검토를 프로그램 stdin 지원으로 설명하거나 자유형으로 우회하지 않는다.

`verification_inputs::tree`의 제외 목록은 읽지 않을 하위 이름의 지정이며 실제 입력 읽기와 구별한다. `exclusion_path`는 이미 검증한 tree base 아래에서만 해석하고 `.git/.xavi` 자동 제외와 명시 제외를 함께 허용한다. 보호 저장소 하위는 읽거나 symlink를 따라가지 않으며, 빈/전체 트리 제외·절대/상위 이탈·일반 symlink 별칭은 거절한다. file/section/tree·cwd의 실제 읽기 보호를 제외 규칙으로 완화하거나 runtime/생성 출력을 입력으로 합치지 않는다. `dependency`·`once`·`managed::validate_definition`은 frozen/check·의존성·필드·요청 경로, tree 순회의 확인된 실패 항목을 오류에 연결하되 env/argv 값을 덤프하지 않는다. 순수 정의 검증에 파일시스템 접근을 추가하지 않고 성공 시 관측/digest·schema·정의 고정·일관된 두 번 capture·실행 전후 확인·출력 영수증을 보존한다. definition3은 최초 검사별 국소 실패만 `unavailable_checks`에 field/target/error로 기록한다. 원래 준비 불가는 재수집해 승격하지 않고, 후속 두 번 capture는 공통 입력과 준비 완료 검사만 대조한다. scope/공통 고정 실패와 준비됐던 입력의 후속 손실을 이 필드로 숨기지 않는다. `CaptureProtectionError`는 하위 트리·제외 경로의 alias/이탈·비정상 파일과 입력/도구 관측 무결성 오류를 구별하며, 문맥을 붙이는 dependency·명령·toolchain 경로에서도 표식을 보존한다. 이 오류는 검사별 준비 불가로 흡수하지 않고 전체 거절한다. 오류 설명만을 위한 재수집은 하지 않는다.

관리형 `verification prepare`와 배정의 입력 검토·저장은 `prepare_request_for_attempt`에서 준비된 실행 대상의 실제 도구와 현재 시도에 결속한 argv·근거 파일·runtime을 검사한다. 경로 거절은 검사 ID를 포함한 준비 오류다. 준비 불가·미선택을 임의로 실행하거나 거절을 실행 영수증·봉인 근거로 바꾸지 않는다. 일반·개정 정의를 모두 검사하며 별도 재수집 없이 기존 두 관측을 재사용한다. 예약 전과 실행 직전에도 다시 확인한다. 저장된 조건의 `runnable`만으로 현재 경로나 호스트 권한을 추정하지 않는다.

`canonical_cycle_entrypoint::prepare_protected_input`은 새 검사 위임의 `--purpose`가 비어 있지 않은지 확인한 뒤 검사 선택을 검토한다. 목적 누락·공백에 따른 거절과 재사용 가능한 PASS의 재실행 거절은 따로 확인한다. 사전 검토는 실행 기록을 만들지 않는다. 기존 PASS를 채택한 항목은 실행 순서에서 제외한다.

`verification prepare`의 `managed::review`는 dispatch와 같은 preflight·정의 고정을 사용하고 `dispatch_preflight.valid/error`, `definition_locked_by`, `query_grants_execution:false`와 호환용 deprecated `execution_authorized:false`를 제공한다. false는 조회가 새 실행권을 주지 않는다는 뜻이며 현재 담당의 시작 가능성을 대신 판정하지 않는다. JSON 응답 성공은 실행 허가가 아니다. `environment_sensitive`는 재사용 조건이지 호스트 권한이 아니다. root는 검사별 실제 명령·준비·호스트 조건·적용 승인 근거 또는 미확인점·명시적 사용자 제외를 기존 `current_task`와 발행 입력에 연결한다. Ody 승인·OS 접근성/화면 기록·호스트 sandbox 허용·listener/GUI 의존성을 구분하고 제외를 먼저 적용한다. 이전 injection의 성공만으로 현재 허용을 추정하지 않으며, 포함된 검사의 정확한 `run_argv`를 이미 포괄하는 유효 승인에는 재요청하지 않는다. 필요한 미승인은 첫 시작 전에 요청하되 제외된 효과의 승인은 요청하지 않는다. 좁은 하위 제외는 저장 개정과 실제 명령 선택자가 함께 바뀌어야 하며 전체 요구·FAIL/UNRUN·미검증을 보존한다. 이미 시작·완료·효과 불명인 예약을 권한 변경으로 재시작하지 않는다. 선택·전달 판단은 [운영 스킬](../skills/ody_skills/references/verification-selection.md#host-conditions-and-explicit-exclusions)을 따른다. `selective_verification::INPUT_GUIDANCE`와 `canonical_cycle_entrypoint::prepare_dispatch`의 생성 안내도 이 경계를 유지하며 안내 변경을 실행 권한 부여로 해석하지 않는다.

prepare와 dispatch의 사전/실제 준비 실패는 `verification_entrypoint::diagnostics`에서 원래 필드·경로 오류와 동일 prefix의 상태·허용 next-operation을 연결한다. `managed::diagnostics::inspect`는 선택·정의 고정·담당·영수증을 읽기만 한다. 실패 응답은 계속 오류이며 진단 실패도 최초 오류를 가리지 않는다. 진단의 `execution_authorized:false`, 기존 head 대조, 입력/승인/담당 반환 대기를 유지한다. 관리형 선택 뒤 미고정은 자유형 전환 허가가 아니며 실행 0건·NotStarted도 고정을 해제하지 않는다. 미완료 예약은 원래 실행 조회로 연결하고 자동 재시도하지 않는다. 정상 준비에 진단용 재조회·추가 capture를 넣거나 run/result의 실행 후 실패를 이 준비 전 거부로 합치지 않는다.

`definition.version:2/3`의 불변 `argument_bindings`는 명시된 빈 전체 argv 슬롯만 원래 cycle/attempt의 ID 또는 현재 runtime 하위 경로로 결속한다. runner·scope·실행 영수증은 같은 완성 명령을 사용한다. 결속 없는 리터럴 명령은 기존 argv·환경·cycle ID 계약을 유지하며 새 경로용 제한을 추가하지 않는다. 기존 version1 정의·영수증 bytes를 보존한다. 고정된 version1을 version2로 바꿀 때도 위 정의 개정 또는 전체 재계획을 사용하며 형식 변경만으로 잠금을 해제하지 않는다. 의미 입력·검사 코드·실행파일·환경 변경을 출력 경로 변경으로 숨기거나 원 FAIL을 덮지 않는다. [상세 계약](verification-reuse.md#attempt-bound-argv)을 따른다.

명시적 v2는 실제 파일/구간/트리·명령·환경·도구 신원을 산출하고 Adopt/Execute 모두에 현재 승인·직접 PASS·이후 FAIL·변경 검토를 적용한다. 줄번호나 AI 제출 해시로 실측을 대체하지 않는다. 전체 source/envelope/binary와 외부 상태 의존을 유지하며 실제 위임 Pre 뒤 같은 승인·개정 안에서 정의·필수 목록을 좁히거나 v1/자유형으로 보호를 해제하지 않는다. 실제 argv는 예약 전에 기존 범위 검사와 `classify_literal_command`→`product_effect_gate`를 통과해야 하며 Test의 `cargo fmt`·`clippy --fix` 같은 직접 수정은 허용하지 않는다.

cycle/attempt/check의 새 예약 커밋 성공자만 시작한다. 재전달·경합·응답 유실은 기존 실행 조회로 처리하며 Started/PID·시간 경과는 현재 실행 중·종료·재실행 증거가 아니다. 실제 setup/spawn 실패만 NotStarted이고 늦은 관측은 원래 주입/binding/시도에 속한다. 모두 Adopt인 경우도 최종 전체 입력 관측과 실제 출력 해시가 필요하며 수락·현재 보기·next-operation·보고 replay가 같은 영수증을 검증한다. 관측 오류가 있는 exit 0은 PASS가 아니며 실제 비정상 종료의 FAIL·독립 검사 결과·정당한 UNRUN과 남은 근거를 보존한다. 등록된 검사 프로그램의 계약이지 임의 프로그램 내부나 외부 도구 전체의 sandbox가 아니다.

### 결과 조회·반환·봉인

`project_cycle_catalog_reader::stage8_check_matrix_at`는 형식을 해독할 수 없는 과거 반환만, 같은 cycle/stage/attempt의 정확한 반환 참조·correlation·전체 주입/실행 계보와 후속 재시도 근거를 확인해 표 없이 읽는다. 기존 `RetryTest/RetryCurrent` 또는 실제 미봉인 반환을 명시 검토해 8단계의 새 시도로 진입한 `StageTransitionReviewed`여야 한다. 후자는 `stage_transition::reviews_verification_reentry`로 해당 전환·직전 head·검토 대상·근거 해시와 실제 판단을 대조한다. 일반 근거 목록 포함만으로 허용하지 않으며 저장 결과 참조나 봉인 손상을 원문 반환으로 낮추지 않는다. 원문과 판단은 보고에 남기며 검사 결과를 합성하지 않는다. 유효한 FAIL/UNRUN 표는 그대로 보존하고, 채택/미검토 반환 오류와 해독 가능한 표의 실행 영수증 오류는 계속 거절한다. visible 범위에 반환이 없어도 전체 계보 검사를 생략하지 않는다. flat catalog·계층 보고·Stage9 입력은 이 공통 소비를 사용한다.

**재검사 채택 시점의 근거.** `stage8_check_matrix_at`은 시도에서 주입·반환을 선택하고 `report_return_basis`로 같은 싸이클의 첫 행부터 해당 판단 직전까지 검증한다. 이전 시도의 개정과 봉인 뒤 판단 전의 영수증을 포함한다. 구간 밖 반환은 표시하지 않으며 게시된 첨부는 당시 참조와 상한을 다시 확인한다. 보고 준비는 같은 읽기 스냅샷의 원래 action 바이트로 기준 해시를 계산한다. 제어 잠금을 얻은 뒤 `validate_report_head`는 새 읽기 트랜잭션 하나로 정식 원장을 다시 검증한다. 준비 당시 마지막 행의 순번·ID·상태·봉투 해시와 원본 action 바이트를 포함한 누적 해시까지 일치해야 한다. 이어서 History의 순번과 두 해시, 종료 요청을 확인한 뒤 파일 게시와 배정을 시작한다. 파일을 만든 뒤 정식 커밋 여부가 불분명하면 효과 미확정으로 보존한다.

기존·선택 v1의 `verification result --input-json`은 현재 Stage8 담당·정확한 주입과 엄격한 관측을 검증하고 correlation/basis/직접 채택 출처는 저장 지시에서, 경로/hash는 선언된 일반 파일 바이트에서 조립한다. 미선언·중복·symlink·기존 로그 변조를 거절하며 기존 validator와 최초/후속 FAIL·잔여 UNRUN을 출력 전에 확인한다. 형식 정정은 재실행·새 시도·정식 기록 추가·로그 쓰기 권한이 아니다. v2는 수동 관측으로 영수증을 우회하지 않는다. [입력 계약과 한계](verification-reuse.md#result-assembly)를 따른다.

최초 AgentReturn과 typed DelegatedFollowup Returned를 같은 출처·변경·최신 실패 검사에 연결하고 기존 명시적 후속/중단 관계로 현재 반환을 선택한다. 같은 시도의 후속 반환은 전체 결과가 FAIL이어도 기존 개별 FAIL이나 잔여 UNRUN을 바꾸거나 후속 실행을 계속할 수 없다. 설명·근거만 정정할 수 있다. ReturnProof의 최신 실제 FAIL은 오래된 PASS 채택을 차단하지만 정식 PASS 출처나 현재 채택된 검사표가 아니다. 원래 최종 원문/hash·복구 판단·root 검토는 [05-12](#guard-05-12)를 따른다.

조회·반환 안내를 수정할 때 운영 스킬만 아니라 Test starter, `canonical_cycle_entrypoint`의 Stage8 cautions, `selective_verification::INPUT_GUIDANCE`의 실제 소비를 함께 확인한다. `verification status`는 기존 실행 조회, input-json 없는 `review-inputs`는 입력 검토 조회이며 관리형 v2의 `result`는 결과 봉인과 이후 검사 종료다. 미봉인 상태에서 검토 대기 응답을 받았어도 result를 진행 조회로 사용하지 않는다. 이미 봉인된 result 재조회는 원래 실행 증거·출력 무결성을 검증하는 읽기 전용 반환이며, 새 입력 검토 대기로 이 반환을 막지 않는다. 최초 봉인 전과 직후의 입력 도착을 함께 검사하고 미봉인 대기 응답의 봉인 표시를 같은 snapshot의 실제 상태와 맞춘다. 효과 불명 저장 오류는 성공이나 무효과로 바꾸지 않는다. `assignment_returned:false`는 미봉인 보장이 아니며 기존 v1의 읽기 전용 결과 조립과 v2를 구분한다. 정당한 FAIL/UNRUN 반환·봉인 뒤 실행 금지·원래 결과를 유지하고 root가 실제 반환을 검토한다.

**최초 결과 설명 저장과 봉인 준비:** `verification_entrypoint`의 신규 result에서 `ResultMetadata` 전에 결정적인 봉인 거절 조건을 확인하는 교정은 `managed/execution::Event::Sealed`·`prerequisites::allow_seal`의 규칙과 일치해야 한다. CLI 진입 한 번의 확인으로 끝내지 않고 `execution::append_once`의 기존 동일 영수증 반환 뒤·신규 metadata 작성 전 경계에 적용해 `refresh_confirmed_conflict`와 `compact_wait::append`의 실제 재시도에서도 최신 prefix를 검사한다. 화면용 `conditions::view` JSON을 권한으로 쓰지 않고 최신 입력/결속·미확정 실행·남은 독립 검사·적법한 stop reason을 구분한다. 과거 `validate_record` 판독에는 새 조건을 소급하지 않고 application에 파일 IO를 넣지 않는다. 실제 seal 직전 재검증과 최초 설명 불변은 유지한다. 과거 metadata replay에 새 조건을 소급하거나 이미 저장된 설명을 삭제·교체하지 않는다. 사전 확인 뒤 경합/부분 저장은 원래 commit-effect로 보고하며 전체 명령 무효과·원자성을 합성하지 않는다.

### 이전 PASS 채택과 저장 호환

[선택 검증](verification-reuse.md)의 기존 채택 기능·저장 호환을 보존하며, 새 수정의 검사 코드와 완료 근거에는 [새 수정의 검증 원칙](#fresh-verification)을 적용한다. 기존 자료의 판독·replay에서 채택은 같은 싸이클·승인에서 실제로 실행해 성공한 원래 반환을 직접 가리켜야 한다. 다른 채택을 출처로 연결하지 않는다. 수용 조건·관련 입력·공통 helper 소비·원래 반환/hash/owner/cutoff와 이후 변경 검토를 확인한다. 최신 FAIL·승인/계획 변경·A→B→A를 옛 성공으로 덮지 않으며 외부 상태 의존 검사는 현재 실행한다. prep·기존 binary 사용 가능성과 이번 build/format/regression 실행 성공을 구분하고 시도 전체 source/envelope/binary 고정을 유지한다. 과거 V1/V2 matrix·원문·FAIL/UNRUN은 보존하며 복사한 `.status`는 신규 실행 근거가 아니다. 해시는 AI의 영향 판단을 대신하지 않는다.

<a id="guard-05-10-browser"></a>

### 브라우저 검사의 조건부 지침

검증 공통 지시와 필수 Test starter에는 공통 규칙과 조건부 읽기 지시를 둔다. 승인된 브라우저 검사가 있을 때만 BootstrapRoot의 [브라우저 검증 상세](../skills/ody_skills/references/browser-verification.md)에서 driver·target·준비·캡처·연결 지침을 읽는다. 명령 단어로 검사 종류를 추정하거나 자유 형식 입력에 새 필수 필드를 요구하지 않는다. 실패 중단·FAIL/UNRUN·권한·근거 보존·실시간 입력·EOF·검수·시간 만료 금지는 공통 규칙으로 유지한다. 공통 starter에 브라우저 상세를 다시 중복하지 않으며 저장된 지시·해시·재생 자료는 변경하지 않는다. 입력 바이트 감소를 전체 시간 절감으로 보고하지 않는다.

보호할 실행 경계는 [새 검증 코드 원칙](#fresh-verification), 현재 선언 runtime·정확한 실행 명령·실제 호스트 승인·소유 자원 정리다. 자유형/v1의 driver 호출과 관리형 v2의 주입된 `run_argv`를 구분하며 상세 구성은 위 브라우저 참조가 소유한다. 환경 대입·redirect를 이유로 일반 셸/Python 권한을 넓히거나 같은 승인 범위를 넘어 재사용하지 않는다. 단순 검사에 wrapper·gate·감시·시간 제한을 추가하지 않는다. 실제 페이지·세션·OS 입력·필수 검수와 원문 증거를 보존한다.

보호할 판정 근거는 승인된 의미·필수 순서·정확한 대상과 실제 이미지다. 첫 page 임의 선택, 요구하지 않은 영어 단어·애니메이션 중 정확한 좌표·DOM 경계·section padding·임의 정렬을 제품 합격의 대리 조건으로 삼지 않는다. 정상 `clone && cd`와 별도 줄 순차 명령처럼 같은 의미의 표현을 인정한다. 준비·측정 오류는 실제 원인과 필요한 교정을 새 승인 시도로 연결하며, 과거 PASS는 원래 파일 동일성·근거와 보존하고 새 수정의 검증 결과로 전용하지 않는다. FAIL/UNRUN·미검수·현재 runtime 소유권은 유지한다.

실행 중 사용자 정정은 수신 내용과 실제 반영을 구분하고 정식 입력·반환·후속 절차로 처리한다. EOF와 예기치 않은 연결/소유 브라우저 종료는 진행 중·후속 검수에도 반영하며 부분 결과를 보존한다. 정상 정리와 실패를 구분하고 실행권·승인·검수 입력에 시간 만료를 추가하지 않는다. 구체적인 포커스·캡처·stdin·연결 처리 순서는 브라우저 참조를 따른다. 증거 정리만 남았다고 전체 제품 재실행을 요구하거나 없는 근거를 PASS로 바꾸지 않는다. 지침 전달·제한된 실행은 실제 브라우저 인수나 전체 효율 개선의 증명이 아니다.

<a id="guard-05-11"></a>

## 05-11. 실제 근거와 보고 요약의 권위를 구분한다

계획 저장·위임이 같은 승인 원문에 연결돼 있어도 최초 계획이 원래 요청을 충분히 다뤘는지는 별도 판단이다. [제품 작업 범위 기준](01_full_implementation_plan.md#request-scope-and-cycle-work-unit)에 따라 승인 전에는 포함·보류의 근거를, 마감 때는 실제 변경과 인수 결과를 원 요청에 대조한다.

### 근거의 권위와 보고 축약

Stage 5/7 코드 변경·Stage 6 지적·Stage 8 검사표·순서 있는 루트 결정이 각 사실의 권위를 가진다. 보고 요약은 이를 설명하며 파일·판정·채택을 만들 수 없다. 상세를 정확한 원문 기록과 권한 소유자에 연결하고 CoveredBy 조각이 소유 설명을 중복하지 않게 한다. 바이너리 파일도 목록에 보존하며 비교 한계는 파일별로 기록한다. 선언 산출물 경로·해시를 함께 검증하고 불변 원문을 안전하게 표시한다. 현재 화면을 고치려고 과거 게시본을 다시 쓰지 않는다.

검증된 matrix에만 `Stage8ExecutionSummary`를 붙이며 Stage9 준비·전체/축약 manifest·HTML은 신규 실행/이전 PASS 채택/미실행을 구분한다. 원래 반환·직접 채택 출처·과거 실패를 보존한다. 구형 계약의 집계 부재는 0이나 전부 신규 실행을 뜻하지 않으며 과거 동결 입력에 새 null 필드를 소급 추가하지 않는다. 개수는 검사 항목 단위이지 제품 커버리지·모델 응답 수·토큰 절감량이 아니다. 제품 검증기 적용·빌드·설치·실전 인수는 [별도 적용 계약](verification-reuse.md)대로 구분한다.

**typed 모델이 없는 검토 반환의 원문:** `project_cycle_catalog_reader::project_agent_return`은 선언된 정상 산출물 계약만으로 원문을 전용 typed 영역 안내로 대체하지 않는다. 부분 보고/Retry에서 `hierarchy::reviewed_untyped_return`이 동일 증거 선택으로 실제 모델 부재를 확인한 경우 기존 정확한 상관 줄·UTF-8 검사 뒤 담당자 본문과 원문 참조를 보존한다. 정상 typed 반환은 기존 중복 제거를 유지한다. 루트 판단에 같은 문장이 있다는 사실을 담당자 원문 보존의 증거로 삼지 말고, 보고 입력과 발행 타임라인 각각의 실제 반환 ID·본문을 대조한다. 상관하지 않는 본문을 임의 추정하거나 손상 참조를 정상 변경으로 소비하지 않는다.

보고용 V4 축약은 설명에 불필요한 상세/hunk/중복 hash만 제외하고 파일별 이유·검사 상태·반환·판단·후속 이력·출처를 보존한다. matrix raw는 관측된 반환에 정확히 같은 문자열이 있을 때만 중복 사본을 제외한다. 없는 typed 자료의 null을 빈 객체로 바꾸지 않는다. 최종 manifest와 원문 조회는 전체 지시·patch·검사 원문을 제공한다. 원문 조회는 게시본의 cycle/cutoff/order/record/source/hash와 실제 선언 artifact 바이트를 대조하며 모호한 digest·변경·누락은 확인 불가다. 필터 여부를 밝히고 원문을 HTML이나 설명으로 치환하지 않는다. 열람 실패는 게시·readiness·완료를 바꾸지 않는다. 화면은 선택한 cycle/session의 토큰만 자동 조회하고 과거 전체 조회를 앞세우지 않는다.

**보고 완료와 제품 결과의 분리:** `StageTimeline::accepted_for_report`와 catalog·manifest는 선택한 실제 판단/검사표로 개발 결과를 산출한다. 보고/종료 Complete를 제품 PASS로 추론하지 않으며 tag35의 FAIL/UNRUN은 각각 Failed/Incomplete로 남긴다. `hierarchy/projection::project_local_stage8_acceptance`는 이를 Stage8 성공 목록에 넣지 않는다. `ProjectDevelopmentReport`·`validate_token_interval_binding`·`token_interval_codec`는 같은 정확한 보고 판단/cutoff를 소비하고 V6 여부를 대조한다. 선택적 사용량 부재·손상·다른 anchor를 0이나 새 성공으로 바꾸지 않고 실패 보고를 clean-success로 계산하지 않는다. 오류 단계/위치·원문 참조·미실행 이유·미확인점·추가 요청 뒤 미수행과 남은 수정을 설명에 남긴다. 

부분 수행 V7의 `partial_report` 원문과 실제 반환 목록·역할별 미수행 사유/참조는 catalog 공시와 보고 설명에 남긴다. 없는 단계 완료·승인·Stage8 matrix·토큰 0을 생성하지 않는다. 개발 상태는 Incomplete이며 보고/정식 종료 Complete와 구별한다. 선택적인 사용량 구간은 tag36의 실제 cutoff에만 결속하고 clean-success로 표시하지 않는다. 원문·관측 부족·미수행을 최종 설명으로 보완할 수 있어도 실제 사실로 변경할 수 없다.

### 최초 캡처·저장 참조·반환 기준

늦은 지적의 Stage7 입력 v2(`transition-findings`)는 실제 전환·지적 ID에 결속한다. 신규 입력은 적법한 순방향/같은 단계 전환에서만 만들며 Stage8/9에서 되돌아가는 근거로 사용하지 않는다. 코드 계약 V4·짧은 참조 V2·저장 근거 v3는 이 출처를 capture/seal·수락·replay·화면까지 보존한다. 기존 V1~V3 해독을 느슨하게 하거나 가짜 Stage6/8 반환으로 포장하지 않는다. 보고 화면은 전환의 실제 source/hash를 연결하고 개발 근거 표시 범위 밖의 Stage9/10을 가짜 검수·검사 결과로 만들지 않는다. 아래의 최초 before·전체 diff·파일 대상·외부 편집 경계는 같은 기준으로 적용한다.

새 Stage 5/7의 `XAVI_STAGE_CODE_CHANGE_SET_CONTRACT_V3` 지시는 첫 수정 전 정확한 capture argv로 제품 상대 파일의 바이트 또는 부재를 보존하고 실제 after의 seal에서 전체 diff를 생성한다. AI는 파일별 이유와 짧은 `XAVI_STAGE_CODE_CHANGE_REFERENCE_V1` 참조를 반환하며 파일 전문·Base64·hunk JSON을 재작성하지 않는다. 저장 전 정형 검증을 유지하고 선택 language의 부재를 잘못된 null로 저장하지 않는다. 현재 실제 실행 담당·설치/작업공간·싸이클·지시 주입/binding·시도·경로를 확인하며 루트 조회 권한은 capture/seal 권한이 아니다. 실제 후속 Pre 없이 예약만 있거나 전송이 실패했으면 변경 기록을 열지 않는다. 최초 before를 반복 capture나 후속 수정으로 교체하지 않고 누락·미포착 변경·동시 외부 편집의 작성자를 HEAD·현재 작업 트리·다른 담당 자료로 추정하지 않는다. symlink 이탈·시스템 저장소 접근·현재 싸이클 밖의 Bound 조회 제한을 유지한다.

최초 캡처는 `{path,intent:modify|create|delete}`를 사용한다. modify/delete는 실재, create는 부재를 요구하고 구형 문자열은 기존 파일 수정으로 처리한다. 경로는 `BootstrapRoot/project` 기준이며 `project/`를 중복하지 않는다. 응답의 실제 경로·존재·hash·재사용 여부는 저장할 첫 바이트 기준이다. 현재 V3 Code/Correction의 실제 패치·명시적 파일 쓰기/출력은 같은 injection/binding의 최초 before를 편집 전에 확인한다. 읽기·데이터 문구·Git -C를 쓰기로 혼동하거나 쓰기 없는 동적 cwd를 차단하지 않는다. symlink 자체/참조 파일과 cp의 실제 출력 이름을 구분한다. 루트/Review 조회·Stage8 근거·문서 마감·유지보수 권한은 넓히지 않는다. 임의 프로그램 내부·외부 동시 쓰기 추적이나 HEAD 복원을 주장하지 않으며 저장 schema·과거 replay·seal/반환 cutoff를 보존한다.

**파일 대상·실패 처리:** 일반 파일 전용 계약을 유지한다.  [code_snapshot](../systems/project-system/src/code_snapshot.rs)의 `create`는 최초 부재만 뜻하며 미래 폴더·번들 종류를 보장하지 않는다. 경로·실패 구성요소·관측 종류를 알리고 확장자로 종류를 추정하지 않는다. [seal 준비](../apps/ody-bootstrap/src/code_evidence_entrypoint.rs)의 `prepare_seal`은 [before_files](../systems/work-cycle/application/src/services/code_change_evidence.rs)가 보존한 전체 경로를 읽는다. 이유 목록에서 폴더를 빼도 대상이 제거되지 않으며 파일 읽기 실패는 append 전의 실패·보존 capture 참조·정확한 반환 첫 줄을 제공한다. 이 진단을 저장 도중 효과 불명이나 이전 seal 부재로 일반화하지 않는다. CLI `read`의 `inspect`는 capture 존재·크기·hash와 `completed_diff:false`를 제공하지만, 봉인 전용 `read`·반환 수락은 capture를 계속 거절한다. 최초 before 삭제/현재 파일·HEAD 대체·일부 대상의 조용한 누락·가짜 성공 참조는 허용하지 않는다. 정상 참조를 못 만들면 기존 사실 원문 반환과 root 검토 경로를 사용한다. 준비 메모에 성공을 선기입하거나 receipt 뒤 성공 문구로 봉인된 파일을 바꾸지 않으며, 후속 정정 seal은 최초 구현 diff의 복구가 아니다. 설치·실제 담당의 행동 개선은 개발판 격리 검증과 구별한다.

`product_effect::code_writes::command_targets`는 해석할 수 없는 cd를 미확정 cwd로 남기고, 이후 실제 상대 쓰기의 위치를 결정할 수 없을 때 거절한다. cd만으로 파일 쓰기를 만들어 내지 않는다. 이 수집기의 무쓰기 결과는 shell/workspace 검사나 명령 실행 허가를 대체하지 않는다.

현재 코드 근거 binding은 `executing_code_binding`이 선택한 정확한 기록을 사용한다. 정식 Start가 Post보다 먼저 왔으면 Post 결속 뒤 그 Start 자체가 binding일 수 있으므로 `RuntimeIdentityBinding` 종류만 찾지 않는다. raw Start만으로 권한을 주거나 별도 binding을 합성하지 않는다. Post 부재·다른 injection/담당·반환 완료·미실행/실패 후속을 거절하며 최초 before·seal·반환 cutoff를 유지한다. Review는 실제 cautions의 `code_evidence_read_argv`에 저장된 구현 반환의 record binding만 채우고 필요한 `--path`를 추가한다. 설치 실행파일 재탐색·경로/hash 수동 전사를 요구하지 않고 과거 지시 원문은 바꾸지 않는다.

수락·진단·재생·보고·진행 조회는 같은 정식 저장 참조를 해석한다. 최초 반환은 binding, 후속 반환은 실제 followup Pre에 연결한다. 정확한 반환 order/record/source/hash, 같은 싸이클·시도·담당, 반환 이전 seal과 이후 새 capture/seal 관계를 확인한다. 임시 신원·inline JSON·누락/변조 참조로 채택하거나 최신 seal로 과거 반환의 기준점을 바꾸지 않는다. 루트/독립 검수는 `code-evidence read --repo-root <BootstrapRoot> --record-id <evidence_record_id>`로 목록·이유·해시를 확인하고 `--path`로 실제 hunk를 검토한다. 짧은 참조나 해시 일치가 의미 검수를 대신하지 않는다.

과거 V1/V2 원문·codec·해시·재생·발행물과 파일 목록·바이너리/줄 표현 한계·Stage7 수정 근거·FAIL/UNRUN을 보존한다. 새 V3는 텍스트 분량 때문에 diff를 생략하지 않는다. Stage9 입력의 snapshot 중복을 줄여도 최종 manifest/HTML의 전체 비교는 유지한다. 과거 빈 목록을 현재 파일이나 설명에서 복원하지 않으며 Stage5 자료 미제공을 구현 없음으로 바꾸거나 마지막 Stage7 제목을 전체 작업 제목으로 승격하지 않는다.

프로그램이 저장한 diff의 고정 설명은 [05-06의 저장 profile](#guard-05-06)로 검증한다. 반환·선택 조회·typed 보고 모델은 검증된 원래 설명을 보존하며 현재 표시 문구로 바꿔 저장하지 않는다. 과거 담당이 직접 작성한 V1/V2 inline 변경 설명은 프로그램 생성 사유와 다른 계약이므로 같은 고정 profile을 소급 강제하지 않는다.

### 종료된 과거 근거의 보완

과거 누락 보완은 연결 해제 상태의 Ody 유지보수에서 종료된 싸이클의 정확한 원래 source와 전후 해시에 맞는 실제 바이트만 별도 자료로 추가한다. 완성 파일의 원자적 추가·동일 바이트 재실행·다른 내용 덮어쓰기 거절·조회 때 재검증을 유지한다. 원래 누락 사유·반환·판정·불변 게시본·FinalClose는 바꾸지 않는다. 보완 부재나 변조는 열람의 한계이며 완료 상태나 새 성공 근거가 아니다. 직접 검사·기존 보고서 보완·바이트 크기를 새 실전 PASS나 제공자 토큰/전체 시간 절감으로 확대하지 않는다.

<a id="guard-05-12"></a>

## 05-12. 복구는 원래 신원과 FAIL을 보존한다

### 현재 권위와 원래 실행의 복구

복구 뒤에는 임시 live-agent 목록보다 현재 권위·status/context·저장된 실행과 최종 반환을 먼저 확인한다. 완료 반환이 있으면 회수·검토하며 목록 부재나 제어 명령 한 건의 성공만으로 새 담당·검사를 시작하거나 정상 복구 완료를 주장하지 않는다. root 재연결은 [05-03](#guard-05-03), 하위 담당의 실제 중단 뒤 followup은 [05-14](#guard-05-14)의 별도 근거를 따른다.

루트 NonExecutionProof/RootReview는 루트 권한으로, 하위 담당 ReturnProof/ExecutionEndProof는 원래 하위·상위 계보로 검증한다. 같은 시도의 FAIL 때문에 거부된 실제 완료 후속 PASS는 검토된 새 시도의 근거가 될 수 있지만 FAIL을 덮지 않는다. 늦은 옛 반환은 새 시도의 성공이 아니다. PID 부재·Stop·경과 시간·가짜 증명은 실행 완료가 아니다. 종료된 싸이클에 새 반환을 편입하지 않고 원래 관측을 보존하며 실제 종료 연결은 별도로 처리한다.

`delegated_lifecycle_service/followup::collect_source`의 일반 반환 검토, 중단 근거의 Continue, `RuntimeRecoveryService::apply_reviewed_retry`의 새 시도는 서로 다른 근거를 요구한다. 최신 predecessor·실제 호출 Pre·관측된 Post/새 child turn·현재 root/원래 부모를 보존하고 도착 순서를 고정하지 않는다. `would_replace_actual_failure`는 반환 수집과 완료 반환 회수에서 함께 적용한다. 신규 순방향 정책을 적용하면서 정상 재지시를 막거나 timeout·늦은 원래 반환으로 새 실행 권한을 만들지 않는다.

### 실제 대기 사건·상태·늦은 반환

현재 정식 root turn의 실제 위임 대기 사건은 PostToolUse의 정확한 wait 도구와 객체/직렬화 JSON 객체의 `timed_out:false`, `Wait completed.` 또는 `Wait interrupted by new input.`를 확인해 기존 native 원문·proof 검증으로 회수한다. 정식 연결된 새 사용자 입력도 같은 경로를 사용한다. 연결 보류 뒤에는 `after_post`가 이번에 실제 연결한 최신 입력만 처리하며 새 연결 없는 Post에서 안내를 반복하지 않는다. 알림·입력은 조회 계기이지 완료·실패 proof가 아니다. native 완료를 먼저 소비하고 미완료인 정확한 parent/child/최신 turn만 기존 observer로 확인한다. timeout·child·다른 도구·terminal은 새 조회나 재시도 권위가 아니다. 같은 입력의 `DelegatedWaitEventInspected`는 원래 입력 hash를 검증하고 호스트 재조회 없이 현재 안내만 읽는다. 과거 Stop은 원래 실행으로 회수하며 현재 followup 조회를 대체하지 않는다. 현재 owner/head·반환 검토·명시적 재시도·원래 승인/FAIL과 제공된 `evidence_ids`를 보존한다.

`recover_returns/wait_observation`의 V2는 원래 dispatch·binding·followup Pre의 실행 범위에 `ObservedRunning / ObservedApprovalWait / InterruptedProof / Unknown / InvalidObservation`을 저장한다. Running은 실제 최신 active/inProgress 관측이며 도구 실행 증거는 아니다. 미확인·관측 DB 오류만으로 원래 native wait/소통을 막거나 Running·실패·완료를 합성하지 않는다. 옛 ready:false는 원문을 보존한 미분류 관측으로 읽는다. 다음 wait는 현재 canonical 권위·반환/검토/복구·정식 중단의 기존 제약을 먼저 소비하며 raw의 InterruptedProof 표지만으로 거절하지 않는다. 정확한 원래 canonical 중단 proof와 head를 확인한다. timeout·wait Pre에 조회·자동 승인/취소·재시도·작업 만료를 추가하지 않는다. 새 실제 사건은 새 관측 계기이며 새 followup에 이전 실행 관측을 전용하지 않는다.

**관측과 제어의 공통 계약:** `host_observation::ObservationContext`는 한 실제 hook/보호 명령의 첫 조회부터 전경 합산2,000ms·동일 사건/대상/용도1회 예산을 공유한다. snapshot을 비워도 예산을 갱신하지 않는다. 부가 요청은 최대3회, 시도당3,000ms·대기 포함 합산10,000ms이며 새 프로세스가 소진 횟수를 되돌리지 않는다. 이 값은 App Server 조회 예산이며 전체 훅·DB/로컬 검증·호스트 배달 지연이나 담당 작업의 만료값이 아니다. 현재 검증된 payload 자신을 직접 실행하는 `__ody-host-observation-read`와 supervisor가 읽기/해독을 수행하고 자신의 자식만 종료·회수한다. 자기 watchdog·동시 pipe 배수·단일 deadline을 유지하고 원래 daemon/담당 turn을 취소하지 않는다. 작은 임의 응답 한도로 정상 원문을 버리지 않는다.

`Observed / NoMatchingEvidence / Unavailable / InvalidEvidence / Cancelled / StaleDiscarded`와 `Stored / Unstored`는 별개다. `HostObservationRequestedV1 → AttemptStartedV1 → AttemptFinishedV1 → FinishedV1`은 원래 설치/cycle/사건/실행 범위에 결속하고 원문/hash/readback을 검증한다. Started는 외부 IO 전에 저장하며 미완료 owner 소멸도 기존 시도 예산을 소비한다. 완료 replay는 IO0이고 새 효과의 최신 증명이 될 수 없다. foreground/background는 각각 비차단 별도 관측 잠금을 쓰며 cycle lock을 공유하거나 시간으로 소유권을 탈취하지 않는다. 부가 오류는 원래 제어 응답을 보존한다. `HostObservationNoticeDeliveredV1`은 실제 stdout write+flush 뒤만 기록하며 동일 실행 범위의 같은 오류를 반복하지 않고 새 오류/회복을 다음 실제 응답에 전달한다. 전경 관측 잠금 경합의 `Busy/Deferred`도 완료로 바꾸지 않은 채 최초 대기 안내만 전달한다. 본문 schema2는 원래 요청·실제 입력·상태 hash로 대기 안내와 최종 안내를 구분하므로 같은 입력의 뒤늦은 결과가 이전 영수증을 덮지 않는다. 대기 안내 준비 뒤 결과가 먼저 저장되어도 원래 안내 영수증은 유효하며, schema1의 기존 최종 안내도 검증해 재사용한다. 일반 비동기 요청 등록만으로 대기 알림을 만들지 않는다. 전달은 사용자가 읽었다는 증명이 아니다.

복구 소비자는 원래 native 완료/실패를 관측보다 먼저 읽고 `RecoveryInspection.recovery_failure_basis`에 실제 회수/검증 실패만 담는다. 관측 미확인만으로 Stop 실패 종료나 새 담당/재시도를 만들지 않는다. root 자동 연결과 중단 followup은 새 실제 사건의 최신 증명과 원래 부모/턴을 요구하고 저장 직전 End·head·권한·늦은 완료를 재검증한다. 보호된 RecoverReturn은 `recover_returns/prepared`에서 외부 IO를 cycle lock/Executing 전에 준비하며 실제 실행 경계에서 원래 admission·입력·대상·head를 다시 확인한다. 저장된 RootReview의 정확 영수증과 부가 관측 성공/실패를 나누고, 조회 Unknown만으로 이미 저장한 효과를 PartialOrUnknown이나 무효과로 재분류하지 않는다. 실제 append/응답 불명은 기존 부분 효과 계약을 유지한다.

native reader는 선택한 현재 turn의 `task_complete.error`를 부분 final보다 우선해 ExecutionEndProof로 보존한다. 현재 injection·원래 Pre/Post·현재 소비한 followup Pre·child/turn에 맞는 proof만 복구·next-operation·RetryStage에 사용한다. 중단 근거의 Continue가 아직 미실행이어도 정확한 predecessor의 늦은 종료 proof를 반영하여 오래된 예약으로 새 호출을 허용하지 않는다. 일반 반환 검토의 미사용 예약에는 이 예외를 확대하지 않으며 소비한 Pre의 정확 replay와 과거 기록 호환성을 유지한다. App Server의 inactive thread `failed`·`systemError` 관측만으로 native 완료나 Ended를 합성하지 않는다. 같은 원래 부모의 Continue는 호출 직전에 재확인하고 다른 root는 원래 child 트리의 부모 권한을 가져오지 않는다.

### 복구 불가능한 경우의 실패 종료

복구 실패 종료는 현재 formal root·현재 실행 Pre 이후 검토·이번 실제 회수 실패·같은 snapshot의 실행 operation 부재를 요구한다. [진행 불가 장애의 종료 기준](../JOB_CYCLE_FLOW.md#operational-failure-review)에 따라 즉시 종료하고 보존한 결과·남은 일을 보고한다. Case 기록은 종료 조건이 아니다. 반복 횟수·대기 시간을 만들지 않는다. 기록·종료도 막히면 가능한 근거·미저장을 보존해 알린다. 정상 WorkRemaining·실행 중·검토 전·정상 승인 대기·무관하거나 superseded root/child에는 권한을 넓히지 않는다. 현재 ExecutionEndProof만으로 사용 가능한 RuntimeRecovery·root 검토를 생략하지 않는다. 원래 FAIL/UNRUN·효과 불명 재실행 금지를 유지하고 문서 변경을 런타임 해결로 보고하지 않는다. 후속 유지보수·새 과제 승인은 별도다.

<a id="guard-05-13"></a>

## 05-13. 저장 경합은 실행 재시도를 승인하지 않는다

**관리형 검사의 압축 대기:** `verification_entrypoint/compact_wait`는 정확한 압축 gate 오류와 저장 어댑터의 rollback·transaction 종료·원래 source 부재/head 불변 증명이 함께 있는 `ConfirmedNoCommit`만 같은 호출에서 이어간다. Pre/Post 인접 계약을 풀지 않으며 일반 gate·Storage·Unknown에는 적용하지 않는다. 대기는 DB transaction·cycle control lock 밖에서 head 변화와 독립 End 접수만 관측하고, 재개 때 전체 snapshot·설치 신뢰·현재 담당/입력/제한을 다시 검증한다. **가장 최근 Pre 바로 뒤의 실제 Post**를 확인하며, 이번 Pre가 중단으로 해제됐는데 과거 압축의 Matched가 남은 경우는 재개하지 않는다. Post가 최초 대기 조회 전에 도착한 경우에도 같은 검증을 한다. 시간 경과로 완료·실패·새 실행권을 만들지 않는다.

`with_prepared_execution_boundary`는 파일·실행파일 재캡처를 잠금 밖에서 수행하고, 뒤이은 잠금 안에서 압축이 확인되면 해제·대기 후 다시 캡처한다. 실제 spawn 직전 현재 배정·입력 검토·철회·End를 확인하며 새 예약 commit 승자만 한 번 시작한다. Started 저장은 spawn 잠금 밖에서 처리하고 원래 child를 계속 소유한다. Started/Finished/NotStarted는 원래 PID·결과·시각·본문을, 미저장 Reserved/Sealed는 재확인한 현재 입력을 사용한다. 봉인 전 실제 출력 해시도 다시 검사한다. 완료 사실 저장 실패는 기존 로그·예약·미확정 안내로 보존하며 실행을 반복하지 않는다. 이미 봉인된 결과 조회·일반 보호 명령·복구 권한은 이 대기로 확대하지 않는다.

싸이클 제어·진행 보고 guard는 작업 완료 때 명시적으로 unlock해 복제·상속 descriptor가 잠금을 연장하지 않게 하며 살아 있는 guard·새 owner의 배타성을 유지한다. worker에 의도적으로 인계하는 보고 서버 lifecycle lock에는 확대하지 않는다.

보고 서버 잠금 검사는 별도 단일 검사 프로세스에서 마지막 descriptor 종료를 확인해 무관한 병렬 spawn의 일시적 상속을 잠금 누수로 오판하지 않는다. 실제 자식 검사 실행·살아 있는 guard의 배타성·종료 뒤 재획득·기존 worker handoff 검사를 유지한다. 검사 격리는 런타임 잠금 완화나 검사 제외가 아니다.

원본 행·최신 상태를 확보하고 읽기 트랜잭션을 끝낸 뒤 비용이 큰 검증을 수행하되 재생·무결성 검사를 생략하지 않는다. 확인된 롤백·정확한 재조회와 미확정 효과를 구분한다. 행 부재·동일 최신 상태·quick_check만으로 과거 불명 효과를 해소하지 않는다. 새 검증 상태에 동일한 관측 이벤트를 대조하며 생성·작업 실행을 반복하지 않는다. 정확한 정형 충돌에만 해당 대조를 적용한다. 실행 관측 append는 typed `StaleHead + ConfirmedNoCommit`에만 최신 전체 검증 snapshot으로 동일 관측을 한 번 재검토한다. 현재 역할·주입·시도·입력·기존 영수증을 다시 확인한다. 두 번째 충돌은 현재 상태와 `reservation-not-committed`로 반환하며 반복하지 않는다. Unknown·Storage·변조·이미 시작한 효과는 자동 재예약하지 않고 새 예약 commit 승자만 spawn한다. 원문 해독·전체 재생은 쓰기 잠금 밖에서 수행하되 쓰기 안에서는 준비 snapshot의 모든 저장 열/head 동일성·append-only schema·참조·head CAS·정확한 readback을 유지한다. 실행 전에 전달·논리 식별자 고유성을 검증하고 코드가 생성한 Known 전달 식별자를 실제 argv에 전달한다. 식별자만으로 권한이 생기지 않는다.

raw 조회 인덱스 설치는 writer 준비 경로가 소유하며 query-only reader는 기존 DB·원문을 바꾸지 않는다. 같은 사건의 writer 재사용에서도 파일 신원·schema 변경을 확인한다. 변환은 트랜잭션 밖에서, 최종 ID/내용 대조와 exact readback은 원자적 append 안에서 수행한다. 같은 Start의 typed ConflictingReplay만 검증된 readback의 원문·신원·관계와 관측 시각 차이를 대조할 수 있다. 동일 결속 확인은 spawn·append 재실행이 아니며 범용 충돌 검사를 완화하지 않는다.

**활동 수집 요청의 최초 사실.** `host_observation::Store::prepare`는 같은 신원의 요청이 다시 오면 먼저 저장한 시각·스냅샷·수집 범위를 사용한다. 최초 조회 뒤 다른 본문이 먼저 저장돼 쓰기 충돌이 발생하면 그 호출의 오류를 유지한다. 조회와 쓰기 횟수를 줄일 때도 이 두 경우를 구별하고, 이미 완료된 관측은 저장된 결과로 응답한다. 활동 DB의 접근 순서를 조정할 때 읽기 전용 호출의 파일 생성과 사용자 End 선접수의 DB 대기를 만들지 않는다.

활동 DB는 비공개 임시 파일에서 초기화를 마치고 기존 경로를 덮어쓰지 않는 방식으로 게시한다. 기존 DB의 읽기 전용 접근은 잠금 파일을 만들지 않는다. 열린 쓰기 연결에서도 스키마 버전이 바뀌면 인덱스 정의를 다시 확인한다. 누락 인덱스는 조회 중에 만들지 않고 배타 잠금 안에서 한 트랜잭션으로 설치한다. 연산의 잠금은 호스트 조회나 훅 출력 전에 해제한다. 외부 점유로 보존한 사건은 다음 수집 때 원래 ID·필터링된 내용으로 대조하고, 저장된 최초 요청이 있으면 나중 스냅샷으로 바꾸지 않는다. 안내 전달 영수증과 함께 써야 하는 행은 한 트랜잭션으로 복구한다.

<a id="guard-05-14"></a>

## 05-14. UUID 관측과 재개를 실제 위임에 연결한다

생성 Post의 작업 이름은 UUID가 아니다. 정식 연결 전에 실제 Start 바이트·agent_id를 보존하고 원래 상위 전달·호출·턴·하위 담당으로 나중에 연결한다. Post/Start 도착 순서를 가정하지 않는다. 같은 담당 재개에는 실제 중단 턴·현재 루트 검토·원래 상위 세션·호출 직전 상태 확인이 필요하다. 늦은 원래 최종 반환을 먼저 사용한다. 내부 복구 신호나 대기 만료는 사용자 입력 또는 Ended/RetryStage 근거를 대신하지 않는다.

<a id="guard-05-15"></a>

## 05-15. 전송 필터링에서도 근거 신원을 보존한다

새 저장에서는 협업 전송 message 본문과 encrypted_content를 제외하되 모든 JSON message를 재귀 삭제하지 않는다. 별도 등록된 평문 지시·검토·판단·실제 최종 반환은 보존한다. 과거 DB·네이티브 자료·게시본 바이트와 호환 읽기를 유지한다. 원래 훅·입력 해시와 보존 본문 해시는 서로 다른 권위이며 외부 입력이 주장하는 해시를 신뢰하지 않는다. xavi_original_tool_input_hash와 정확한 호출·턴·최종 반환 관계를 보존한다. 필터링된 바이트로 원문을 복원할 수 없다. 선택된 근거의 손상·모호함을 숨기지 않는다. raw의 UTF-8·Base64·과거 json_bytes와 code-evidence.v2의 UTF-8/Base64·과거 v1 hex를 엄격히 복원해 원본 바이트로 필터·해시·diff를 확인한다. 부재와 빈 파일·원래 payload hash와 필터 뒤 stored hash를 구분하고 혼합 표현·잘못된 인코딩·스키마 불일치를 거절한다. 같은 과거 이벤트의 표현만 바뀐 재전달은 복원 바이트와 인코딩 외 전체 메타데이터가 같을 때만 과거 표현으로 대조하며 identity/content 검사를 생략하거나 과거 DB를 다시 쓰지 않는다.

긴 출력 참조는 완성된 Ody 응답을 원자적으로 공개하고 작업공간·세션·에이전트·전체 원문 해시에 결속한다. 정확한 허용 `output read`와 UTF-8 바이트 cursor로 누락분만 복구한다. 임의 host 임시 경로를 열거나 새 상태를 과거 호출의 원문으로 대체하지 않는다. 보관 실패는 원래 응답을 유지하면서 해당 복구 참조가 없음을 알린다.

<a id="guard-05-16"></a>

## 05-16. 배포 소스와 사용자 상태를 분리한다



아래의 해당 소주제와 직접 호출·소비 경로를 함께 읽는다. 문서·스킬을 개발 저장소에 추가한 사실과 공개 배포 대상에 선언·검토·게시한 사실은 구분한다.

**신규 키워드와 저장 언어의 전환:** 한영 신규 제어 표식을 같게 만들더라도 `cycle_prompt::STORED_PROFILES`·저장 원문·해시를 치환하지 않는다. `CURRENT.input`의 신규 접수와 정확한 신원/계보를 확인한 과거 판독을 구별한다. 구형 한국어 표식을 새 실행 별칭으로 자동 승격하거나 문장 중간·인용문에 있는 명령을 접수하지 않는다. 공개 안내와 실제 후보의 네 상수는 함께 확인하고, 기존 설치의 문서 보존/명시 문서 갱신 규칙도 유지한다.

<a id="guard-05-16-sources"></a>

### 공개 범위·문서·스킬 정본

선별한 소스와 새 언어별 문서를 배포하며 개발자 Git 이력·프로젝트·DB·설치 훅·인증 정보·컴퓨터 경로·기억·캐시·로그를 포함하지 않는다. 설치기 실행 전에 소스를 빌드한다. 소스 갱신·컴파일 실행 파일·설치 본문·호스트 훅 적재·실제 동작은 별개 결과다. 갱신 중 사용자 상태와 수명주기 수신 확인서를 보존하고 개발자 설치 신원을 복사하지 않는다. `project_codex_hooks`의 setup-plan/setup/status에 전달할 정확한 대상 root와 실제 빌드 payload의 digest·권한을 확인한다. 개발 작업공간 설치 요청을 다른 root의 배포판 교체로 확대하거나 별도 GitHub 업데이트 대상에 진단 후보를 직접 설치하지 않는다. 개발 저장소 commit/push는 언어별 게시·수신자 업데이트가 아니다. 같은 root의 갱신은 installation 관계를 유지하고 receipt 저장 뒤 설정 반영 전 중단도 정확한 후보로 재개한다. 잘못된 대상을 복원할 때는 원래 실행파일·저장 형식의 호환, 설치 ID·훅·활성/대기 연결·원장을 보존하고 상태 복원을 전체 파일 무변경으로 보고하지 않는다. 다른 root의 receipt를 경로 치환해 이식하거나 시간만으로 잠금/staging을 삭제하지 않는다. 제삼자 구성요소의 고지와 출처를 보존한다.

`skills/link.py`는 표준 연결만 추가하고 기존 스킬·부모 디렉터리 링크·MCP 설정을 덮지 않는다. 실제 탐색 디렉터리를 기준으로 상대 링크를 만들어 기존 공유 폴더 구성을 보존한다. `start.command`는 빌드 성공 뒤 등록하며 공개 배포는 정확한 번들 파일만 포함한다. 개인 `skills/`·`.agents/` 자료와 인증은 공개·Git 대상에 확대하지 않고 갱신 때 보존한다.

배포판은 새 제품을 위한 `project/doc/` 아홉 문서의 역할·관리 방법을 제공한다. 제품 코드·기존 개발 문서·DB를 섞거나 `project/` 전체를 공개 허용하지 않는다. 공용 규칙이 바뀌면 다시 검토한다. 사용자별 내용은 일반 실행이나 최초 설치 때 초기화하지 않으며, 명시적인 업데이트 문서 초기화만 [수신자 선택 업데이트](#guard-05-16-update)의 범위·백업 규칙에 따라 허용한다. manifest·실제 Git index/커밋·fresh clone에 필요한 문서가 포함되는지와 기존 파일이 보존되는지를 함께 확인한다. 문서별 역할은 각 제품의 `project/doc/starter.md`를 따른다.

새 배포의10단계 문서는 `JOB_CYCLE_FLOW.md` 하나로 대응한다. 기본 업데이트로 기존 문서를 보존한 설치는 런처·루트 식별·정확한 공통 문서 읽기에서 이전 WORKFLOW 이름을 수용한다. 새 경로가 존재하지만 비정상일 때 이전 파일로 우회하지 않는다. 새 파일명을 거절하는 구버전 updater에는 공식 임시 updater 진입을 사용하며, 문서 교체는 명시적인 `-ody_doc`과 기존 충돌·백업 경계를 따른다.



<a id="guard-05-16-install"></a>

### 최초 설치·실행 진입·업데이트 호환

시작 명령은 필수 도구·소스·출력 경로가 요구되는 일반 파일/디렉터리인지 확인하고 사용자 PC에서 `cargo build --release --locked`로 소스를 빌드한다. 빌드와 실행파일 확인은 Git 준비·프로젝트 준비·훅 설치보다 먼저 끝나야 한다. 빌드 실패를 기존 실행파일로 우회하거나 설치 설정을 먼저 바꾸지 않는다. 도구체인·사전 빌드 실행파일은 공급하거나 자동 설치하지 않는다. 빌드·소스 게시 성공을 설치 본문 갱신·호스트 적재 성공으로 보고하지 않는다.

`start.command`·`ody::build_candidate`는 같은 Cargo 호출의 `compiler-artifact`에서 요청한 bin의 실제 실행파일 하나를 선택한다. 빌드는 해당 소스 디렉터리에서 실행해 Cargo 설정을 적용하고, `.cargo/config.toml`·`CARGO_BUILD_TARGET`으로 출력이 달라져도 고정 release/debug 경로로 우회하지 않는다. 성공 종료 뒤 결과 없음·복수·빌드 폴더 밖·실행 불가 파일이면 기존 설치를 보존하며 중단한다. updater의 로그·작업별 후보 복사·setup-plan/setup 순서를 유지한다. 설치 검증 뒤 `finish_install`이 `target/release/ody`에 만드는 호환용 사본은 빌드 결과를 추정하는 경로가 아니다. 독립 updater에 개발용 배포 모듈 의존을 추가하지 않는다.

최초 설치 시 `start.command`는 독립 `project/.git`이 없으면 빈 폴더 또는 배포 manifest의 해시와 정확히 일치하는 기본 `doc/` 아홉 문서만 있는 폴더를 문서를 보존하며 초기화한다. 기본 문서가 포함된 새 clone도 최초 설치할 수 있어야 한다. 기본 문서가 있는 폴더는 정확한 파일 목록·일반 파일/디렉터리 여부·파일의 하드 링크 수가 1인지·본문 해시를 검증하고, 추가·수정·누락 파일, 심볼릭 링크 또는 검증 자료 부재가 있으면 초기화를 거절한다. 기존 프로젝트 Git과 사용자 파일은 유지하며 시작·최초 설치 때 문서를 덮어쓰지 않는다. 명시적 업데이트 문서 초기화는 [수신자 선택 업데이트](#guard-05-16-update)의 별도 범위를 따른다. 양 언어 시작 스크립트의 최초 실행과 거절 조건을 격리 검사하고, 빌드·훅 대역을 사용한 검사는 실제 설치 인수와 구분한다.

**기존 업데이트 명령과 새 배포의 호환:** `ody.allowed/public_tree`의 protocol 2는 배포 파일 이름·폴더의 고정 허용 목록을 두지 않는다. 공식 같은 언어 원격에서 받은 manifest가 공개 파일 목록을 소유하며 실제 Git 트리·SHA-256·실행 권한과 정확히 일치해야 한다. 안전한 새 문서·코드 경로와 이름 변경·삭제는 updater 수정 없이 처리한다. 상대 경로 정규화·중복 JSON 키·대소문자/유니코드 별칭 충돌을 검사하고 상태·비공개 경로·프로젝트 경계를 보호한다. 



공식 같은 언어 원격·manifest·hash/mode·일반 경로, 로컬 소스 충돌·설치 변조·다른 갱신의 잠금 검사는 유지하되 작업싸이클 종료는 업데이트 조건으로 삼지 않는다. 설치 무결성과 싸이클 자료 유효성을 구분하고 연결·연결 대기 상태·DB·기록을 보존한다. 빌드 전후에는 설치 신원·실행파일·훅·stable gate만 비교하며, 그동안 바뀐 정상 연결은 설치기가 잠금 아래 최신 값으로 보존한다. 도구가 없거나 구버전이 새 경로를 거절하거나 fetch 전에 작업싸이클 종료를 요구하면 [README의 공식 임시 updater 실행 절차](../README.md#업데이트와-로컬-자료)로 한 번 전환한다. 기존 파일 편집·싸이클 종료를 요구하지 않으며 이후 파일 추가 때문에 이 절차를 반복하지 않는다. 새 게시만으로 이미 실행 중인 구버전이 고쳐졌다고 설명하지 않는다.

소스판 CLI는 `ody`, 빌드 대상은 `apps/ody-bootstrap`이다. `.xavi`와 xavi gate/payload 파일명·wrapper 형식은 설치 호환 계약으로 유지한다. `apps/xavi-bootstrap/Cargo.toml`은 이전 gate/실행파일의 소스 루트 확인을 위한 호환 표식이며 현재 빌드 대상이 아니다. 소스판 `project_context`의 설치된 훅 진입과 기존 설치 관리 진입은 문서·소스 파일명 대신 canonical Git 루트·실행파일 위치와 manager의 receipt/해시/설정 검증을 사용한다. 최초 설치의 소스 표식 확인은 유지한다. 문서명 변경이 동결된 gate에서 최신 payload로 넘어가는 과정을 차단하면 안 된다.

소스판의 새 설치 receipt/gate 형식은 v3이며 v1/v2는 `setup-plan/setup`의 정식 전환으로 올린다. `project_codex_hook_store/gate_upgrade.rs`는 새 해시 경로에 gate/payload를 저장하고 기존 실행파일을 덮어쓰지 않는다. 설치 ID·원래 사용자 훅·active/pending·DB를 유지하며 관리 wrapper·receipt·저장된 정의만 동결 계획대로 바꾼다. 과거 v1→v2 pending journal은 검증된 원래 artifact로 원래 v2 완료까지 먼저 재개한 뒤 별도 v3 전환을 수행한다. 원래 artifact 유실/변조·외부 수정·현재 소유 잠금은 우회하지 않는다. `setup-plan`은 재개 중에도 읽기 전용이다. 전환 중 훅 진입/연결 변경을 차단하며 같은 형식의 일반 payload 갱신은 gate/wrapper를 유지한다. 캐시된 구 gate는 새 세션이 필요하고 `fresh_session_required`를 표시한다. 영수증 정상만으로 새 호스트 적재 성공을 주장하지 않는다.

macOS 베타 0.1.6부터는 전용 v4 영수증의 `project_identity_sha256`이 설치 ID·저장된 언어·정규 경로와 Ody 루트·직속 `project/`의 파일 식별자를 묶는다. 폴더 교체, 다른 설치의 영수증, 외부 연결이나 훼손이 확인되면 설치 ID를 새로 발급해 덮지 않는다. 구형 프로젝트를 처음 전환할 때는 두 기존 Git 디렉터리를 원래 위치에 둔다. 전환 뒤에도 기존 이력은 보존하고 새 프로젝트에 Git을 강제하지 않는다.

**고정 gate의 두 채널:** v3는 기존11개 동기 control과 Interrupt를 제외한10개 `--channel observation` async handler를 별도 정의로 설치한다. async timeout15초는 내부 부가 조회/정리의 호스트 창이며 control/Interrupt의 기존 제어 계약은 유지한다. 두 채널 모두 같은 설치 provenance·shell→gate→현재 payload를 검증하고 알 수 없는 채널은 거절한다. v2 gate의 인수 계약에 hooks.json만 덧붙여 전환을 우회하지 않는다. 설치 완료 전 두 채널의 읽기 전용 check를 실행하며 disable/rollback은 원래 사용자 훅 bytes/mode를 복원한다. 실제21개 명령·구 cached wrapper 거절·새 세션 적재·async 실행은 정의 JSON 검사와 별도로 인수한다. async의 관측은 승인/거절·Stop·canonical 권위를 만들지 않는다.

설치 CLI는 완료 응답 전에 실제 설치 gate→payload의 `--check-only true` 진입을 검사한다. 이 검사는 세션 이벤트·사용자 입력·작업 이력을 만들지 않는다. 실제 사용자 설치에는 가짜 성공 이벤트를 넣지 않으며 읽기 전용 진입과 새 Codex 호스트 화면 인수는 구분한다. README의 제삼자 고지는 배포본에 포함된 `THIRD_PARTY_NOTICES`로 연결하고, 의존성 목록을 `Cargo.lock`과 대조한다.

<a id="guard-05-16-update"></a>

### 수신자 선택 업데이트

새 배포 경로가 기존 사용자 파일이나 staged 추가 자료와 충돌하면 문서 옵션과 무관하게 HEAD/index 갱신 전에 거절한다. 기본 업데이트에서 문서를 건너뛴다는 이유로 사용자 문서의 소유를 배포판에 넘기지 않는다.

**복제 권한 보존.** `public_tree`는 Git 트리와 manifest의 일반 파일·실행파일 모드를 정확히 대조한다. 일반 갱신에서 루트 `ody`의 `check_working`은 `checkout_modes`가 manifest와 `ody`에서 구한 일반·실행 권한을 비문서 소스 전체와 대조한다. 예를 들어 0600/0700으로 복제한 소스는 그 권한으로 갱신하며 새 디렉터리는 0700으로 만든다. 개별 권한·실행 속성·본문 변경은 일반 갱신에서 거부한다. 일부 파일만 보고 전체에 그룹 쓰기를 부여하지 않는다. 최초 조사 결과는 해당 계획 안에서만 재사용한다. 빌드 후와 적용·복구 시에는 실제 전후 권한까지 다시 확인한다. 이 규칙은 배포자 파일 적용의 권한 비교를 완화하지 않는다.

`--force`로 복구할 때는 기준 파일 하나가 바뀌거나 없어져도 나머지 소스의 권한을 일괄 확대하지 않는다. `checkout_modes`는 `check_working`이 이미 읽은 파일에서 이전 배포본과 본문 해시·실행 속성이 일치하는 소스를 찾는다. 근거가 부족하면 소유자 전용으로 제한하고, 권한이 엇갈려 하나로 정할 수 없으면 공통으로 확인한 읽기 권한까지만 더한다. 한 파일에 그룹 쓰기를 복구하려면 나머지 소스가 세 개 이상이고 모두 같은 권한 규칙을 따라야 한다. 저장소 루트를 제외한 소스의 상위 디렉터리가 하나 이상 있어야 하며, 그 권한도 모두 같은 규칙과 일치해야 한다.

루트 `ody`의 `wanted`·`check_working`·`apply_update`·`recover`는 기본 소스 갱신과 명시 문서 초기화를 통제한다. 일반 터미널에서 `./ody update`를 실행하며 기본은 `project/` 전체와 배포 소유 Markdown을 보존한다. `-project_doc`은 정확한 기본 아홉 문서만, `-ody_doc`은 배포 소유 Ody 문서만 백업 후 베어본으로 초기화한다. 기본 명령은 로컬 소스 변경을 거절하고, 사용자 명시적 `--force`만 이전 공식 배포가 소유한 비문서 소스의 내용·삭제·권한·같은 경로의 staged 변경을 백업 후 교체한다. 새 공개 경로의 사용자 파일 충돌은 force와 문서 옵션에 관계없이 거절한다. 추가 사용자 문서·제품 코드·독립 프로젝트 Git은 항상 제외한다. 작업싸이클 종료는 업데이트의 선행 조건이 아니다. 공식 같은 언어 원격·manifest·분기·일반 경로·설치 무결성과 갱신 잠금을 검사하며 연결·예약·DB를 보존한다.

공식 같은 언어 원격·manifest·hash/mode·일반 경로 검증과 로컬 소스 충돌·설치 무결성·실제 갱신 잠금 검사를 유지한다. 임시 index는 staged 사용자 문서와 제품 파일의 변경·삭제를 보존하고 기존 HEAD와 대조해 갱신한다. 변경 전 파일은 `.xavi/updates/<id>/before/`에, 원래 루트 Git index는 그 옆 `index.before`에 백업한다. 단계 기록과 소유가 확인된 잠금으로 파일 적용 실패를 복구하고 설치 단계는 정식 `setup-plan`/`setup`으로 재개한다. 필요한 빌드를 먼저 마친 뒤 기존 설치 신원을 유지해 갱신하며 AI 호출·최초 설치·프로젝트 초기화는 하지 않는다. 중단 뒤 같은 명령으로 재개하고 백업·기존 잠금을 임의로 삭제하지 않는다. 이 선택 갱신을 전체 `pull`/`reset`/`clean`/`stash`나 시작 스크립트의 프로젝트 초기화로 대체하지 않는다. 수신자 인수 검사는 개발자의 실제 설치와 분리한다.

**컴파일 입력 전달:** 공식 manifest의 `compilation_inputs.manifest_inputs`는 빌드에 필요한 입력 목록이다. `ody.public_tree/compilation_paths`는 중복·잘못된 타입·manifest 자체·후보 밖 경로를 거절한다. `build_candidate`는 이전/새 입력 합집합의 내용·권한 차이로 삭제·이동까지 판정하므로 확장자만으로 include 문서를 일반 문서라고 제외하지 않는다. 도구체인·`.cargo` 설정도 포함한다. 해석되지 않은 의존 또는 Cargo custom-build는 후보 전체를 보수적 입력으로 쓰고, 목록 없는 구 manifest는 기존 프로젝트 보존 경계를 제외한 파일을 보수적으로 비교한다. 일반 문서 보존 옵션과 공식 후보의 빌드 필요성을 분리하고, 설치가 없으면 최초 설치를 만들지 않는다. 실행 중인 구 updater가 새 목록·전환 기능을 이미 안다고 가정하지 않으며 필요한 첫 전환은 기존 공식 임시 updater 경로를 따른다.

**업데이트 파일 계획의 보호:** `ody.file_plan`은 이전·새 소유 파일과 필요한 부모 디렉터리의 내용·권한·형태를 함께 기록한다. `verify_file_plan`은 쓰기 전에 전체 전환과 미등록 자식·심볼릭/하드 링크·외부 변경을 확인한다. `apply_file_plan`은 각 변경 대상도 다시 확인하며 계획된 소유 경로만 깊은 자식부터 삭제한다. 파일↔디렉터리 전환에서 `rmdir`를 재귀 삭제로 바꾸지 않는다. 새 디렉터리의 mkdir→chmod 사이 제한된 권한은 기록된 전환의 중간 상태로만 허용하고 기존 디렉터리의 권한은 임의 변경하지 않는다. 일반 파일은 원자적으로 교체하고 변경 부모 디렉터리의 fsync와 최종 내용·권한 확인을 끝낸다. 변경 없는 파일의 inode는 보존하되 검증을 생략하지 않는다. 같은 계획의 역방향 적용은 아래 복구 계약을 따른다.

**선택 업데이트의 전환·복구:** `check_working`은 선택한 소유 파일·문서와 보존할 staged 경로의 부모/자식 충돌을 함께 대조한다. 선택하지 않은 프로젝트와 문서를 전환 소유로 편입하지 않는다. `apply_update`는 같은 파일 계획을 기존 transaction의 `layout`에 넣고 실제 원문·권한·index를 백업한다. `recover`는 모든 대상·백업 검증을 복구 쓰기 전에 마친 뒤 계획을 반대로 적용하고 HEAD/index를 복원한다. 외부 변경 시 백업·pending을 보존하며 거절하고, layout 없는 기존 journal의 복구도 유지한다. 일반 갱신의 `next_index(reject_staged_sources=True)`는 준비 중 새로 생긴 staged 소스를 불변 index 사본에서 다시 확인해 거절한다. 명시적 force와 보존 문서의 staged 변경까지 일괄 거절하거나 지우지 않는다.

강제 갱신의 `next_index`는 원래 index 사본에서 staged 목록과 내용을 읽고, 교체할 관리 소스의 차이를 `staged.patch`로 보관한다. `staged_names`와 staged patch의 Git diff는 `--no-renames`로 경로별 삭제·추가를 명시한다. 이름 변경의 새 경로만 반환하는 표시용 추론을 소유 판단에 쓰면 원래 소스의 staged 삭제를 놓쳐 기본 거절·강제 no-op 판정이 틀리거나 사용자 문서/프로젝트의 staged 삭제가 사라진다. 이동 전후 경로를 함께 처리하되 해당 소스만 공식 index로 정리하고 staged 제품·문서·범위 밖 사용자 자료는 유지한다. 작업 파일이 공식 본문과 같아도 staged 소스만 다르면 no-op으로 넘기지 않는다. `apply_update`는 백업할 바이트·권한을 원래 변경 계획과 대조한 뒤 쓰고 force 여부·교체한 staged 경로·patch 해시를 단계 기록에 남긴다. 빌드·적용 준비 중 작업 파일이나 강제 갱신의 index가 달라지면 최신 사용자 상태를 보존하며 중단한다. 같은 공식 버전이어도 복원하는 컴파일 입력이 있으면 `build_candidate(rebuild=True)`로 공식 설치 후보를 만든다. 파일 적용 실패는 실제 원문/권한/index로 복구하고 설치 실패는 기록된 후보로 재개한다. 설치가 없는 경우 최초 설치를 만들지 않는다.

**실제로 복원할 index 백업의 무결성:** `ody.recover`에서 현재 index가 기록된 전후 해시와 일치한다는 사실만으로 `index.before`를 신뢰하지 않는다. 잠금 생성·파일 복원·HEAD 변경 전에 기존 `plain`으로 실제 백업의 일반 파일·심볼릭/하드 링크 조건을 확인하고, 읽은 바이트의 SHA-256을 기록과 대조한다. 확인한 바이트를 index 복원에 재사용하며 검증 후 경로를 다시 읽지 않는다. 현재 `next_index`·`apply_update`는 존재하는 원래 index의 백업과 해시를 반드시 생성하므로 누락 백업을 정상 부재로 간주하지 않는다. 원래 index가 없으면 기록·복구 쓰기 전에 거절하는 기존 경계를 유지한다. 손상·누락·링크 백업 거절 시 index·HEAD·대상 파일·기존 잠금·백업·pending·transaction을 보존하고 복구 완료를 출력하지 않는다. 정상 복구의 staged 추가·수정·삭제와 이후 작업 내용, `installing` 분기의 별도 재개와 소유 불명 잠금 보호를 유지한다.

<a id="guard-05-16-privacy"></a>

### 값을 노출하지 않는 배포 개인정보 검사

Ody를 수정하거나 소스를 공유할 때 사용자 DB·프로젝트·설치 신원·인증·개인 경로와 진단 원문을 공개 자료에 넣지 않는다. 민감한 값은 오류 설명에도 재출력하지 않는다. 검사한 범위와 미확인 영역을 구분하며 검사 통과를 모든 자료의 무유출 보장으로 표현하지 않는다.



<a id="guard-05-16-private-state-files"></a>

### 새 비공개 상태 파일의 접근 권한

`SqliteCanonicalEvidenceStore::create_new`와 project-history `schema::reserve_new_file`은 새 Unix DB를 `OpenOptions`의 `0600`으로 배타 생성한다. report runtime의 `private_filesystem::{create_file, create_directory}`는 파일 `0600`·폴더 `0700`을 **생성 시점에** 지정하며 `project_profile`의 관리 계층·프로필·staging과 `content_addressed_report/filesystem_helpers`의 발행 파일·staging·current 포인터가 이를 소비한다. 실제 Start 훅의 `cycle_create_entrypoint::prepare_empty_cycle`이 만드는 새 `.xavi/cycles/<cycle>` 폴더도 `DirBuilder`의 `0700`을 사용한다.

호출 프로세스의 전역 `umask`를 변경하거나 래퍼의 `077`에만 의존하지 않는다. 기존 파일·폴더의 권한을 재귀/일괄 변경하지 않으며 배타적 생성·기존 파일/링크 거절·sync/readback/rename·충돌과 실패 정리·정상 DB/보고서 소비를 보존한다. 추가 chmod·전체 경로 순회·해독을 넣지 않는다. 비 Unix 분기는 기존 생성 동작을 유지한다. Unix 파일 모드 검증과 상위 폴더를 포함한 실제 다른 계정 열람·실제 설치·다른 OS 확인은 구분한다.

기존 부모 폴더를 재사용할 때는 새 부모의 `0700`에 의존해 자식 파일까지 보호됐다고 판단하지 않는다. `project_report_entrypoint/stage9::ReporterFilePlan::publish`·`code_supplement::publish`·`server_lifecycle::write_state`는 새 Unix 파일의 OpenOptions에 `0600`을 지정한다. `code_supplement::create_supplement_directory`는 기존 재귀 생성 의미를 유지하며 새 폴더에 `0700`을, 서버의 `write_state` staging과 `ensure_server_directory`는 비재귀 DirBuilder에 `0700`을 지정한다. 비 Unix에서는 mode 지정만 제외한다. 임시 파일을 hard link·rename으로 최종 배치해도 최초 생성 권한은 유지된다. Reporter의 read 플래그·원문/해시/길이·기존 inode 재사용, 보충 자료의 배타 발행/충돌 거절, 서버의 단일 상태 소유권·실패 staging 제거·신원별 정리를 보존한다. 기존 부모·파일·상태의 권한을 변경하거나 전역 umask·추가 chmod·탐색·잠금으로 교정하지 않는다.

<a id="guard-05-17"></a>

## 05-17. 세션 등록 순서는 작업 진행 순서가 아니다

A→B→A 재방문을 포함한 실제 싸이클·구간 진행과 세션 내부 작업 순서를 검증한다. 이전 구간은 같은 싸이클의 정확히 바로 앞 구간이어야 하며 중복·누락·분기를 거부한다. 구체적 무결성 진단을 안전한 텍스트 표시 경계 안에 보존한다. 화면 관계 검사는 AI 판단이나 실행 권한이 아니다.

<a id="guard-05-18"></a>

## 05-18. 호스트 요청 관측·화면·결정을 구분한다

### 권한 요청 관측과 비용 보고

PermissionRequest는 호스트 권한 요청 관측이며 승인 UI 표시·결정·사용자 응답은 별도 근거가 필요하다. 요청→Post 구간을 순수 사용자 승인 대기·클릭 수·모델 처리 시간으로 바꾸지 않는다. 미관측 구간을 임의 배정하거나 새 감시 서비스·짧은 폴링·재위임을 추가하지 않는다. 같은 조건의 같은 거절이 반복되면 추가 시도를 멈추고 먼저 알린다.

### 현재 승인 요청과 실제 결정

실제 대기 사건·정식 연결된 새 사용자 입력과 기존 Stop/복구 읽기에서 정확한 parent/child·유일한 최신 active/inProgress turn·waitingOnApproval을 확인하며 새 polling을 추가하지 않는다. 이는 중단/완료 proof가 아니며 Running도 실제 도구 실행 증거가 아니다. 사건과 다음 대기의 상태 소비는 [05-12](#guard-05-12)를 따른다. 요청 hash·actor/turn과 원래 유일 Pre를 연결하고 Post가 이미 있거나 후보가 모호하면 현재 미결 요청으로 특정하지 않는다. 새 Pre가 없는 write_stdin은 실제 approval_id·parent_call_id·native session·별개 요청 수·마지막 관측 ID를 보존하되 stdin 내용이나 현재 미결 UI라는 추정을 노출하지 않는다. prefix 승인은 개별 stdin 승인·표시 증거가 아니다.

정확한 승인 대기/pending permission의 WorkRemaining은 Block을 유지한다. 화면 부재를 확인하면 지원되는 호스트 응답 경로를 확인하고 자동 승인·재요청·재실행·UI 내부 원인 추정을 하지 않는다. 실제 완료는 대기 관측보다 우선하고 정식 반환 검토로 이어진다. 연결 해제는 호스트 취소·프로세스 정리 증거가 아니며 별도 정식 권한·acknowledgement가 필요하다. 늦은 사건은 원래 실행에 보존한다.

### 명시적 사용자 철회의 저장·통지·다음 효과

`delegated_restriction_service::{append,validate,active}`는 현재 root가 해석한 실제 후속 UserBoundary와 같은 담당 지시·단계·시도를 결속한다. 자연어의 의미는 root가 판단하며 일반 질문을 철회로 추정하지 않는다. state-neutral `DelegatedRestriction`(추가 codec tag17)은 권한 축소만 저장한다. 기존 태그·원문·상태 전이를 바꾸거나 새 root turn·같은 시도 followup·대기 만료로 제한을 해제하지 않는다. 현재 head와 원본 참조의 검증·CAS를 유지하고 과거 prefix를 재귀적으로 재생하지 않는다.

`delegated_restriction_entrypoint`는 실제 설치 영수증·연결·정확한 프로젝트/현재 root를 확인한다. 개발 소스의 문서명·marker를 설치 명령의 권위로 대신하지 않는다. `followup::pre/post`·`withdrawal::notice`·`delegation_control::pre`는 저장된 제한에 따라 현재 root가 같은 미반환 담당에게 사실 통지와 명시적으로 요청된 interrupt만 보낼 수 있게 한다. 이전 root·다른 대상·임의 후속 업무·`send_message`는 이 예외로 열지 않는다. 통지 본문은 실행권이 아니며 실제 반환이 먼저 도착하면 다시 깨우지 않는다. 늦은 Post는 원래 관측으로 보존하고 전송 성공·프로세스 취소·최종 반환을 합성하지 않는다.

`handle_project_response_in_phase`의 관측 경로도 `withdrawal::permission`을 거쳐 저장된 제한을 확인해야 한다. PermissionRequest를 조기 Continue로 빼면 실제 거부가 적용되지 않는다. agent_id 없는 관측은 정식으로 결속된 유일한 담당 turn으로 제한할 수 있지만 실행권을 부여하는 근거는 아니다. 직접 Pre의 도구 분류는 `project-system/codex_hook/withdrawal.rs`가 맡는다. 분류 불명 프로그램·GUI 도구·새 stdin 입력은 철회 효과 가능성 때문에 보류하고 정확한 읽기·허용된 편집·빈 native-session 수신·기존 결과는 원래 권한을 유지한다.

`managed/execution::validate_record_from_prefix`의 새 예약과 `verification_entrypoint::with_prepared_execution_boundary`의 실제 spawn 직전은 같은 제한을 소비한다. 파일 준비·재캡처와 압축 대기는 잠금 밖에서 수행하고, 시작과 철회 등록은 기존 짧은 cycle-control 잠금으로 직렬화하며 최신 담당·head·입력 검토를 다시 확인한다. 잠금을 프로그램 실행/대기 전체에 유지하지 않는다. 이미 시작된 child와 Started 저장 오류·Finished/실패·출력은 보존하고 재실행으로 복구하지 않는다. 압축 재개 조건은 [05-13](#guard-05-13)도 함께 따른다. 직접 호스트의 이미 허용된 호출이나 실행 중 프로그램 내부 OS 팝업의 소급 취소는 이 gate가 보장하지 않는다. 요청·실제 취소·호스트 적용을 구분한다.

단계 재진입의 `inherited_restrictions`는 실제 제한 원문 참조를 계속 보존한다. 새 시도·일반 단계 진행·새 root만으로 철회를 해제하지 않으며 현재 효과와 관리형 예약/시작이 누적 제한을 같은 기준으로 소비해야 한다. 전환의 범위 판단을 새 권한 허가로 해석하지 않는다.

<a id="guard-05-19"></a>

## 05-19. 제품 자동 마감과 Ody 수동 마감을 구분한다

**정상 마감의 문서 검토와 새 요청 검토:** `project_documents::review_basis`는 같은 cycle/session·정상 마감 kind·최초 파일 기준의 정확한 supersedes 계보에서 완료 영수증을 찾는다. 실제 stdout 전달 영수증이 있는 이전 문서 검토만 새 pending에 재사용하고, 재진입·다른 소유자·종류 변경을 넘지 않는다. 파일이 같으면 새 requests만 판정하며 문서 편집·02 재작성을 요구하지 않는다. 실제 파일 변경은 영향 경로만 다시 검토하고, ender 변경은 현재 본문 전달을 요구한다. 같은 불변 pending에서 A→B→A로 돌아오면 `review_basis::for_documents`가 같은 소유자·바이트·요청 검증의 기존 완료를 선택한다. 최신 검토 B만 보고 완료 A를 미완료로 돌리거나, 다른 pending의 같은 hash를 무조건 재사용하지 않는다. 최신 내용이 같을 때는 추가 완료 조회를 하지 않는다. 저장된 원문·완료·요청 판정을 덮지 않으며 요청 누락·가짜 source_id·중복·기존 판정 변경을 거절한다. 과거 사용자/오류 마감의 기존 종료 계약은 유지한다.  [Stage3 조기 종료 목표](01_full_implementation_plan.md#stage3-plan-change-early-termination)에는 정상 문서 마감을 요구하지 않는다.

### 문서 체계와 시작 영수증

루트 starter/ender·ody_doc/는 수동 Ody 유지보수이며 자동 대상은 제품의 `project/doc/` 아홉 문서뿐이다. 실제 starter/ender 본문을 소비하고 제품 사실에 하네스 Case·DB 실행 근거를 섞지 않는다. 시작 또는 마감 영수증이 있는 문서의 폴더 전체가 사라져도 미설정으로 바꾸지 않으며 저장된 pending과 정상 FinalClose 관문·자동 root 복구 제한을 유지한다. 새 시작 영수증 ID는 `<cycle-id>-project-documents-start-v1`이며 구형 고정 영수증은 원래 cycle에서만 읽는다. raw 전역 identity·hash 검사와 과거 행은 유지한다.

### 사용자/장애 종료와 정상 문서 마감의 분리

사용자 End와 필수 Ody 장애는 `ody.terminal-control.v2`의 독립 종료를 먼저 공개한다. 문서 pending·완료·owner 인계·실행 잠금·담당 반환·실제 Stop·History는 종료 조건이 아니다. 화면은 원래 단계의 진행 재개 대신 사용자 종료/오류 종료와 미완료를 표시한다. 외부 실행 취소는 실제 확인 전까지 미확인이다. 공유 기록 실패 때는 로컬 폐기와 영속 종료를 구분한다.

`project-docs prepare/pending/finish`와 제품 문서 쓰기 예외는 정상 완료에만 적용한다. 종료 뒤 문서 자동 갱신이나 옛 종료 pending의 복구를 실행하지 않는다. 과거 pending·trigger·History 원문은 삭제하거나 새 사용자 권위로 합성하지 않는다. 종료 후 순수 결과 읽기는 원래 cycle과 허용 수신자를 확인하며 실행권을 발급하지 않는다.

정상 마감의 현재 owner·canonical prefix·최초 파일 기준·`supersedes`·입력 요구 대조·실제 finish 검증은 유지한다. 정상 재진입은 정확한 전환으로 대체된 정상 pending만 갱신하고, 정상 완료 영수증을 사용자/장애 종료 증거로 쓰지 않는다.

### snapshot·문서 완료·미처리 요청 전달

**화면 안내와 본문 전달:** 실제 Stop 및 FinalClose PreTool의 문서 마감 거절은 짧은 현재 상태와 정확한 `project-docs status` 한 명령만 출력한다. 이 안내는 ender 읽기·본문 전달 영수증이 아니다. status는 기존 설치/cycle/session/turn/head 검증 뒤 전체 ender·문서 목록·검토 schema·실제 미처리 요청을 제공하고 stdout write+flush 성공 뒤 전달을 기록한다. 지원되는 UserPrompt 모델 문맥의 최초 본문 전달은 유지한다. 아래의 같은 본문 참조 축소 조건은 이 모델 문맥에 적용하며, 짧은 Stop 안내를 실제 읽기나 문서 완료로 취급하지 않는다. 변경 ender·새 수신자·압축 뒤 필요한 본문은 다시 전달한다. 새 head 자체는 본문 재전달·문서 재검토 사유가 아니다. status는 현재 남은 작업을 표시하고 명시 `--reread true`는 같은 본문도 다시 제공한다. 실제 finish·Stop·History·해제 검사는 유지한다. 숨김 미지원 `suppressOutput`이나 표시용 systemMessage로 Stop reason이 숨겨진다고 가정하지 않는다.

End의 대상 cycle/generation은 설치 연결과 원래 입력에서 고정하며 canonical snapshot 오류 때문에 접수를 지연하지 않는다. `project-docs`는 현재 설치 문맥의 기존 receipt·설정·실행파일·cycle 검증을 사용한다. 문서 완료 응답과 실제 Stop은 각각 새 snapshot을 읽으며 raw pending·파일 해시·association·commit/readback·History 검사를 대체하지 않는다.

`finish`의 문서 완료 저장 뒤 종료 안내 생성이 실패할 수 있다. 이때 저장 receipt·원래 오류·현재 종료 확인 범위를 보고하고 기존 완료 row를 삭제하지 않는다. 같은 pending/files 재전달은 원래 receipt를 재사용하며 변경된 근거는 재검토한다. 전달 실패만으로 무효과나 전체 미종료를 단정하지 않고 현재 canonical 조회 결과에 따라 미종료·최종 상태 관측·조회 실패를 구분한다.

**무작업 생략의 근거:** `project_documents::has_work`는 canonical의 `OrchestraPlan`·`AgentReturn`, 또는 authority에 연결된 성공 Post의 실제 프로젝트 접근을 확인한다. `observed_project_tool_work`→`workspace_scope::observed_project_access`는 실제 셸 파일 피연산자(`exec_command.cmd` 포함), 명시 파일 도구의 경로, patch 대상을 사용한다. 검색 패턴·출력 문자열·프로그램 본문·메시지의 `project/` 부분 문자열을 파일 접근으로 세지 않는다. 실패 Post를 성공 접근으로 합성하지 않으며 계획/반환 근거와 이미 삭제된 과거 접근 경로는 보존한다. DB 읽기 오류를 무작업(false)로 바꾸거나 실제 접근 관측을 새 실행권으로 사용하지 않는다. 정식 종료 자체가 고장 난 때의 탈출은 [05-04](#guard-05-04)로 구분한다.

실작업 뒤 정상 FinalClose admission·저장 전에 원래 사유·owner·head를 보존해 문서 마감을 요구한다. 사용자/장애 종료에는 이 요구를 적용하지 않는다. 현재 마감 root만 아홉 파일을 추가·갱신하며 삭제·이동·혼합·링크·새 구현/검사/위임·Ody 문서 쓰기는 허용하지 않는다. `finish`는 실제 해시·updated/unchanged 이유·02 실제 변경·현재 ender 해시 소비를 확인한다. ender 수정/복구 뒤 제공된 정확한 cycle/session/turn의 `project-docs status`로 다시 읽는다. 이후 파일 변경은 완료를 무효화한다.

새 입력이나 늦은 head만으로 최초 문서 비교 기준을 덮지 않는다. 늦은 head는 같은 canonical prefix에 속해야 하며 원래 승인된 종료 의도를 보존하고 새 입력 검토와 문서 변경 검토를 구분한다. 같은 turn의 서로 다른 실제 원문과 옛 입력 replay를 구분하고 pending 계보의 처리한 요청 판정을 보존하며 새 요청만 검토한다. `finish`의 `requests`에는 각 실제 입력의 `source_id`, `disposition`(`closeout` 또는 `after_closeout`), `reason`을 한 번씩 기록한다. 혼합 요청을 포함해 종료 뒤 별도 처리가 필요한 원문은 `after_closeout`으로 둔다.

`requests::sources`의 수집 범위는 pending의 trigger/continuation_prompt 계보이며 마감 전 대화 전체가 아니다. 목록이 비어도 미처리 요구·Case 반영이 모두 끝났다고 판단하지 않는다. root는 [운영 스킬의 요구 대조](../skills/ody_skills/SKILL.md#closeout-requests)에 따라 실제 Case 위치·보류 이유·후속 처리를 확인하고 목록 밖 source_id를 합성하지 않는다. `review_context`는 빈 목록에서도 이 범위를 안내하며 `validate_review`의 구조 검사로 의미 판단·Case 반영·업무 완료를 대신하지 않는다. 입력 저장·Case 반영·인계·업무 완료를 구별하고 현재 root의 허용된 Case 추가, 고정 최종 전달과 해제 후 모드 경계를 유지한다.

stdout 성공 영수증이 있는 같은 cycle/session/ender/압축 경계에서만 본문을 참조로 줄인다. v2 본문 전달 신원에서 head를 제외하되 기존 v1 영수증은 보존한다. 저장/hash 일치는 실제 읽기의 증거가 아니며 명시 `status --reread true`·변경 본문·새 session·압축 뒤 실제 재읽기를 보존한다. 문맥 재전달은 이미 끝난 문서 검토를 다시 수행하라는 뜻이 아니다. `release_terminal_cycle_after_stop`과 `project_documents::requests::{after_release,recover_output}`의 연결을 함께 대조한다. 실제 Stop→TerminalBound→정확한 연결 해제가 성공한 뒤에만 미처리 독립 요청을 호스트 문맥으로 전달한다. 전달 원문이 돌아오면 제어 표식 분류 전에 정확한 원문·원래 session으로 식별하며 인용된 표식을 새 사용자 명령으로 실행하지 않는다. 출력 실패는 원래 종료 이력·Unbound·root 신원·미전달 영수증으로만 복구하고 종료 효과를 반복하지 않는다. 전달은 업무 완료·종료된 싸이클 재개·새 제품 실행 권한이 아니다. 실제 보충 입력은 정식 인계를 거쳐 이전 turn 권한을 회수한다. 이전 세션의 사용자 종료 원문을 새 세션의 승인으로 바꾸지 않는다. 과거 정상→실패 전환을 읽을 때 실패 검토와 정상 완료 영수증을 구분한다. 새 장애 종료에 문서 검토를 추가하지 않는다. 문서 완료는 FinalClose가 아니다. 제공된 정확한 요약을 전달하고 실제 Stop이 head/hash를 재확인해 저장한다. 정상 종료의 보호 명령·성공 뒤 도구 금지는 유지한다. 실작업 없음의 생략·미설정·초기화된 파일 유실·실제 갱신·설치·실전 인수를 구분한다. 최초 세션 등록 순서로 재정렬하거나 이력을 숨기거나 화면을 정상처럼 만들려고 불변 근거를 다시 쓰지 않는다.

### 저장 결과와 선택적 읽기 재사용의 보호

`managed/execution.rs`의 ResultMetadata는 봉인 전에 원래 scope/limitations를 저장하고 ResultPublished는 봉인 뒤 원래 binding·엄격 matrix·원래 설명을 검증한다. 재전달은 같은 객체를 읽으며 재실행·재봉인·새 설명 합성을 금지한다. `validation_context::matrix`, Stage7 correction-source, report evidence의 공통 해석을 함께 유지한다. 짧은 참조는 원래 correlation·cycle/attempt/injection·record/hash/length가 모두 일치해야 한다.

`read_reuse::Delivery`는 성공 write+flush 뒤에만 전달을 기록한다. 원래 수신자·turn·압축 epoch와 버전이 다르면 새 조회다. 겹친 페이지와 서로 다른 조회의 동일 필드는 원래 전달 영수증의 본문·신원·해시를 다시 확인한다. 필드 의미는 정확한 JSON 키·값으로만 공유하고 별개 필드를 추정 결합하지 않는다. 6,144바이트 초과·전달 불명·cache 손상은 원문 읽기로 돌아가며 실행권/자동 종료를 만들지 않는다. 실제 token 절감은 따로 측정한다.

`terminal::close_failed_cycle`과 과거 failed 문서 pending은 독립 종료를 문서·History보다 먼저 처리한다. ControlBusy는 정상 경합으로 보존하며 필수 상태 읽기 실패를 반복 Deny로 감추지 않는다. 정상 FinalClose 문서 계약과 옛 저장 codec 검증은 유지한다.
