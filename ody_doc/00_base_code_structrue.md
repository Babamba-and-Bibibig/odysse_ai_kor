# Ody 구조와 소유 경계

**목적·사용:** 현재 Ody의 코드 구조·데이터 권위·호출/소비 관계와 변경 위치를 찾는 지도다. 시작에는 기본 구조만, 관련 수정 전에는 해당 상세를 읽고 실제 구조가 달라지면 갱신한다. 목표는01, 사건·실행 결과는02·03·이력, 보호 조건은05가 소유한다.

## 기본 구조

Ody는 개발 작업 절차를 지원하는 시스템이며 실행 명령은 `ody`다. Codex는 에이전트·도구를 실행하고 훅을 호출하는 외부 호스트다. 상위 소유 영역은 Ody, 근거 DB, Ody 문서, 제품, 제품 문서의 다섯 가지다. 일곱 Rust 패키지가 이 책임을 구현하며 문서 시스템을 추가 패키지로 계산하지 않는다.

| 영역 | 책임과 위치 |
| --- | --- |
| Ody | 작업 절차·훅 연동·위임/반환/판단 계약·복구·보고. `apps/ody-bootstrap/`, `systems/work-cycle/`, `systems/project-system/`, `systems/report-frontend/`. |
| DB | 정식 근거·프로젝트 이력·원본 관측의 영속 저장. `systems/evidence-db/`와 사용자 환경의 `.xavi/` DB. |
| Ody 문서 | 루트 시작·작업 절차·마감 지침과 `ody_doc/`. |
| 제품 | 독립적으로 빌드·유지보수할 수 있는 사용자 제품. 별도 Git 저장소인 `project/` 아래에 둔다. |
| 제품 문서 | 해당 제품의 목표·설계·변경·검증·유지보수·인계. 제품 폴더 안에 둔다. |

훅·작업싸이클·보고서 제공은 Ody 내부 구성이다. 제품에 관한 보고서·검사 실행 기록도 Ody가 소유한다. 접근 제한을 피하려고 Ody 자료를 `project/`에 복사하지 않는다. 일반 유지보수에서는 `project/`의 문서·소스·목록·메타정보를 읽을 수 있지만 제품 쓰기·실행·검사·빌드·설치와 하위 담당 사용은 금지한다. 제품 경로가 기록돼 있다는 사실은 쓰기·실행 권한을 만들지 않는다. Ody 조사에 필요한 루트 밖 자료는 읽을 수 있으며 외부 쓰기는 기존 호스트 권한 절차를 따른다. 작업싸이클에서는 승인된 제품 루트에서만 프로그램 작업을 하고 기존 Ody 제어·보고 명령을 사용한다.

의미·범위·채택은 AI가 판단한다. Ody는 정형 계약을 검사하고 실제 제출·관측 사실을 기록한다. 관측 저장이 실행 권한을 만들지 않는다. 원본 근거는 파생 설명·HTML보다 우선한다. 저장된 에이전트의 발언·판단은 제출 사실의 원문이며 실제 도구 관측·검사 결과·정식 수락과 구분한다. 원문·해시·계보 일치는 신원과 무결성을 확인할 뿐 판단 내용의 옳음을 보증하지 않는다.

| 패키지 | 책임 |
| --- | --- |
| `ody-domain` | 작업 상태·근거·이력·보고·불변 조건 |
| `ody-application` | 유스케이스·연결 경계·현재 동작·위임·복구·종료 |
| `ody-project-system` | Codex 입력/반환 해석·훅/연결 어댑터 |
| `ody-evidence-db` | 정식 기록·이력·원본 근거 저장 경계의 SQLite 구현 |
| `ody-report-frontend` | 정해진 보고 직렬화·표시와 고정 웹 자산 |
| `ody-report-runtime` | 작업 기록 읽기·발행 파일 저장·HTTP 제공 |
| `ody-bootstrap` | 명령·훅 진입점과 실제 구성요소 조립 |

의존 방향은 외부 어댑터 → 애플리케이션 연결 경계/유스케이스 → 도메인 규칙이다. SQL·파일 입출력·트랜잭션은 DB 어댑터가 소유한다. 루트 Cargo 작업 공간이 일곱 패키지를 빌드하며 실행 진입점이 실제 어댑터를 연결한다.

## 필요할 때 읽는 상세

시작에는 위 기본 구조만 읽는다. 아래는 해당 수정의 관련 절만 읽으며, 보호 목적·조건은 [05](05_read_before_path_that.md)가 소유한다.

### 데이터 권위와 실행

싸이클별 정식 DB는 원본·행동·전후 상태·해시를 추가만 가능한 기록으로 보존하고 재생으로 현재 상태를 만든다. 프로젝트 이력은 프로젝트·세션·싸이클·구간·발행·종료의 영속 순서와 정확한 연결을 보존한다. 원본 추적은 실제 관측과 원본/호출 관계를 저장하지만 단계 전이 권위가 아니다. 단기기억 파일은 보조 수단이며 정식 상태나 실제 반환을 대신하지 않는다.

한 세션은 여러 싸이클에 참여할 수 있고 한 싸이클은 여러 세션에 걸칠 수 있다. 구간은 실제 인계이며 새 사용자 과제가 아니다. 시각·폴더명 대신 영속 순서와 정확한 기록 연결을 사용한다. 재생의 원래 세션·턴과 늦은 반환의 원래 시도 소속을 보존한다.

정상 흐름은 사용자 입력 → 훅/접수와 실제 프로젝트 starter 소비 → 정식 요청·현재 동작 → root 계획/판단 → 보호 명령 → Stage4~9 위임·실제 반환 검토 → 발행 → 필요한 프로젝트 문서 마감 → Stage10 FinalClose·고정 최종 전달 → 실제 root Stop → History kind7/8 결속 → 자동 연결 해제다. 추가 종료 표식은 필요 없다. [치명적 오류 예외](01_full_implementation_plan.md)에 해당하면 실제 현재 formal root Stop의 실패 종료가 원래 미완료·실패 근거와 필요한 프로젝트 문서 마감·이력 결속·해제를 처리한다. 각각 별개 사건·영수증이며 정상 대기·복구 가능한 오류·단순 timeout은 임의 종료 권한이 아니다.

최초 설치는 사용자 환경의 `.xavi/` 상태와 `.codex/` 훅 설정을 생성한다. 이 자료는 소스 자산이 아니다. 기존 저장·실행 관문 이름은 호환 계약으로 유지한다. `start.command`는 필수 도구·소스·출력 경로를 확인하고 사용자 PC에서 `cargo build --release --locked`를 실행한 뒤 기존 설치 계획·적용·상태 조회 경로를 사용한다. Rust 1.88 이상과 C 컴파일러 등 필요한 OS 도구는 사용자가 준비한다. 사전 빌드 실행파일·도구체인을 공급하거나 자동 설치하지 않는다. 빌드 실패 시 설치 설정을 바꾸지 않으며 배포자의 신원·DB를 가져오지 않는다. 설치 영수증·고정 실행 관문·실행파일 갱신·실제 호스트 적재를 구분한다.

수신자용 루트 `ody`는 Python 표준 라이브러리 기반 업데이트 도구다. 기본 `./ody update`는 Ody 소스·패키지 설정만 갱신하고 프로젝트 전체와 Ody Markdown 문서를 보존한다. `-project_doc`·`-ody_doc`을 명시했을 때만 해당 기본 문서를 백업 후 베어본으로 초기화한다. `--force`는 `owned_sources`가 고른 이전 배포 소스의 로컬·staged 변경을 같은 선택/백업 흐름에서 교체한다. `check_working`은 기본 충돌 거절과 강제 범위를, `next_index`는 원래 index·staged patch 보존과 선택한 소스의 index 정리를, `apply_update/recover`는 실제 원문/권한 백업·적용·복구를 맡는다. `build_candidate`는 같은 공식 버전의 로컬 컴파일 입력을 복원할 때도 필요한 설치 후보를 다시 만든다. 공식 원격·manifest·경로·설치 무결성 검증을 유지하며 AI 호출·최초 설치·프로젝트 초기화는 하지 않는다. 선택 범위와 보호 규칙은 [05-16](05_read_before_path_that.md#guard-05-16-update)을 따른다. 공개 자료의 값 비공개 개인정보 검사와 게시 차단 규칙은 [배포 개인정보 검사](05_read_before_path_that.md#guard-05-16-privacy)를 따른다.

스킬·MCP는 Codex의 기본 확장을 사용한다. [skills/link.py](../skills/link.py)는 `skills/<name>/SKILL.md`가 있는 폴더를 표준 `.agents/skills/<name>`에 연결하며 기존 항목과 공유 디렉터리 연결을 보존한다. `start.command`는 빌드 성공 뒤 이를 실행한다. 개인 스킬·MCP 설정·인증은 공개 배포에 포함하지 않으며 갱신 때 보존한다. 표준 등록은 [스킬 안내](../skills/README.md), 작업싸이클 운용은 [ody-job-cycle](../skills/ody_skills/SKILL.md)을 따른다. 별도 로더·레지스트리는 두지 않는다.

[ody-shell-environment](../skills/ody-shell-environment/SKILL.md)는 환경에 의존하는 명령을 준비할 때 현재 절대 경로·기본 셸과 실제 실행 셸·zsh/bash 선택을 확인한다. 작업싸이클 운영 스킬에서 조건부로 연결하며, 이미 관측한 값은 환경이 바뀌거나 실패 근거가 있을 때 재확인한다. 공식 명령 형식·제품 접두부·기존 역할과 호스트 권한은 해당 지침을 따른다.

필수 Ody 시작·마감은 루트 [starter](../starter.md#문서와-시작)·[ender](../ender.md)가 직접 소유한다. `AGENTS.md`는 첫 읽기와 역할별 연결만 제공하며 읽기·출력·대기·한국어 보고는 [starter 공통 지침](../starter.md#shared-agent-guidance)이 소유한다. 최상위는 starter 전체를, 하위 담당은 공통 절과 전달된 역할 starter·현재 지시를 읽는다. [ody-maintenance-docs](../skills/ody-maintenance-docs/SKILL.md)는 Ody Case 정리·이관·계획 통합·참조 정비를 맡는다. Case의 코드/스킬·지침 수정 방향을 구분하고 한 세션에서 수정·검증·기록할 작업량으로 묶거나 나눠 선행 의존성과 우선순위대로 번호를 정하는 절차도 이 스킬이 소유한다. 제품 문서와 작업싸이클 운영은 소유하지 않는다. [ody-edit-guidelines](../skills/ody-edit-guidelines/SKILL.md)는 Ody 국소 수정/패턴 전수 조사·05 대조·충돌 보고를, [ody-orchestration](../skills/ody-orchestration/SKILL.md)은 승인된 작업싸이클의 문제 규정·해결 지시·반환 통합 판단을 맡는다. 후자의 정식 실행·기록·복구 절차는 기존 운영 스킬이 소유한다. 스킬 등록 자체는 실행 권한이나 공개 게시를 뜻하지 않는다. 신규 스킬의 소스·검토·문서 대응은 `distribution/source-policy.json`에 연결했으며 실제 한영 생성·검토·검사·게시와 구분한다.

작업싸이클에서 Ody 문서는 읽기 전용이다. 현재 root가 `ody_doc/03_defects_and_cases.md`의 기존 내용을 보존하며 문제점만 추가하는 patch만 예외다. 기존 Case 수정·삭제·상태 변경·다른 Ody 문서·이력·별도 계획·혼합 경로·alias는 예외가 아니다.

`apps/ody-bootstrap/src/codex_hook_entrypoint/project_documents/`는 제품의 아홉 문서를 연결한다. 시작 시 starter 전달과 cycle별 소비 영수증, 종료 시 원래 의도·담당·입력 계보에 연결된 ender 전달·갱신 확인을 맡는다. `requests`는 마감 pending의 trigger/continuation_prompt 계보에서 입력별 마감/후속 작업 판단을 모으고 `context_delivery`는 같은 읽기 경계의 전달 영수증을 관리한다. 마감 전 대화 전체의 요구·Case 본문·업무 완료를 코드가 의미 판별하지 않으며, 이 대조는 [운영 스킬의 요구 대조](../skills/ody_skills/SKILL.md#closeout-requests)에 따라 오케스트라가 맡는다. 검토한 전환 뒤 옛 정상 마감의 pending·intent는 재활성하지 않고 다음 정상 마감에 최초 비교 기준·supersedes 계보를 넘긴다. 사용자 종료·오류 종료 의도는 유지한다. 본문 판단·갱신은 오케스트라가 수행하며, 문서 마감 뒤 FinalClose·Stop·History·연결 해제와 후속 요청 전달은 별도 처리다. 소유권·현재 해시·재전달·유실·미처리 요청의 보호 조건은 [05-19](05_read_before_path_that.md#guard-05-19)가 소유한다.

일반모드·작업싸이클 모드 모두 원래 저장 위치의 Ody DB에서 현재·과거·종료된 싸이클의 저장 원문을 읽을 수 있다. 에이전트의 직접 DB·sidecar 쓰기는 금지하며 원장 변경은 Ody의 정식 저장·admission 경로가 소유한다. 조회는 종료된 싸이클의 재개나 현재 단계·담당의 실행 권한을 만들지 않는다.

`project_shell_command_prefix`는 프로젝트 프로그램 명령용이다. 공통 문서·지시·근거는 제공된 절대 경로로 읽고, 공식 Ody 제어·capture/seal은 제공된 실행파일·argv의 단독 명령으로 제출한다. actionable의 `argv`·`argv_bindings`를 직접 사용하며 full의 별도 `inline_input`과 혼동하지 않는다. prompt reference의 경로·hash·길이는 도구 결과 객체에서 그대로 재사용한다.

현재 actionable의 공식 실행파일이 제공하는 `assist`는 이미 관측한 JSON의 선택·분할·조립·형식 확인만 수행한다. [보조 도구 지침](../skills/ody_skills/references/assistance.md)과 [검사 선택 지침](../skills/ody_skills/references/verification-selection.md)을 필요할 때 읽는다. 의미 판단·실행 승인·원장 쓰기를 대신하지 않는다. 긴 훅 응답의 `output read`는 같은 호출의 Ody 원문을 작업공간·세션·에이전트와 해시에 결속해 복구하며 임의 임시 경로나 새 상태 조회를 대신하지 않는다.

반복 도구의 코드·지침·상태 위치는 [tools 안내](../systems/README.md)를 따른다. Codex 공용 리셋 보고는 명시적으로 켠 경우에만 실제 루트 활동에서 시간당 한 번 조회한다. 기존 제어·모델 문맥·표시를 보존하고 `systemMessage` 뒤에 한 줄을 추가한다. 미사용 중 조회·상주 감시·예약 모델 호출은 하지 않는다.

### 변경 지점과 직접 소비자

| 변경 영역 | 직접 관련 소스 |
| --- | --- |
| 현재 동작과 허용 선택 | `systems/work-cycle/application/src/services/next_operation_service.rs`와 같은 이름의 디렉터리, `apps/ody-bootstrap/src/next_operation_renderer.rs` |
| 검토한 단계 재진입 | domain의 `StageTransitionReviewed`가 기존 싸이클의 새 시도 전이를 정의하고 application의 `services/stage_transition.rs`가 실제 반환 검토·승인·산출물·의존성·철회의 공통 사전 검증/저장/재생 계약을 소유한다. Bootstrap의 `canonical_cycle_entrypoint/stage_transition.rs`가 `cycle transition` 준비/보호 쓰기와 History 후속 연결을 조립한다. next-operation의 선택 경로와 생성 cautions는 같은 계약을 사용하며 현재 실행·효과 불명 경계를 유지한다. 운용은 [10단계 §3.11](../JOB_CYCLE_FLOW.md#stage-reentry), 보호는 [05-03](05_read_before_path_that.md#guard-05-03)을 따른다. |
| 검사별 근거와 선택 실행 | `systems/work-cycle/application/src/services/selective_verification.rs`와 `selective_verification/managed.rs`. 전체 목록·현재 승인·직접 PASS·변경 검토·이후 FAIL·실행 순서를 검증하며 Adopt/Execute에 같은 재사용 조건을 적용한다. dispatch·현재 보기·판단/replay·Stage9/HTML이 같은 근거를 소비한다. ReturnProof는 재사용 차단 근거이지 PASS 채택 권위가 아니다. [선택 검증과 제품 검증기 적용](verification-reuse.md)을 따른다. |
| 좁은 검사 정의 개정·명시적 제외 | `selective_verification/managed/revision.rs`가 기존 승인 아래 정의 계보·전체 요구·적용 목록·실제 사용자 제외를 검증하고 `stage_transition.rs`가 새 시도와 원자 저장한다. request/plan/run v3가 정확한 개정을 소비하며 domain의 `canonical_delegation/revised_matrix.rs`는 별도 matrix v2를 해독한다. 전체 제외는 UNRUN, 적용 항목 충족은 별도 RequiredSetSatisfied다. lifecycle·보고 runtime/HTML·첨부 로그 reader가 같은 결과를 소비하고 옛 형식·직접 PASS·FAIL/UNRUN을 보존한다. [개정 계약](verification-reuse.md#definition-revision)을 따른다. |
| 실제 검증 입력·실행·반환 | `systems/project-system/src/execution_tools.rs`가 명시 환경의 실행파일과 실제 파일 신원을 해석하고 `verification_inputs.rs`가 의존 입력·실행 신원을 산출한다. 입력 읽기와 tree 제외 지정은 분리하며 수집 오류에는 소유 그룹/검사·의존성·필드·경로를 연결한다. runtime/생성 출력은 기존 argv 결속·출력 영수증 경로가 소유한다. 자동 도구체인 조회는 독립 호스트 Rustup의 고정 경로 조회로 한정하고 compiler 신원은 파일 읽기로 수집한다. `apps/ody-bootstrap/src/verification_entrypoint.rs`가 prepare/run/status/result/review-inputs를 조립하며 관리형 효과 분류에도 지시 환경을 전달한다. result는 미봉인 검토 대기와 봉인 결과의 읽기 전용 반환을 구분하고, root 판단 전 새 입력 검토는 lifecycle이 별도로 검사한다. 실행 판단과 기존 정식 DB의 `VerificationExecution` 영수증은 `selective_verification/managed/execution.rs`가 검증한다. Application/domain은 파일을 읽거나 프로세스를 실행하지 않는다. |
| 진행 중 입력 검토 | `selective_verification/managed/input_review.rs`가 현재 루트·원래 주입·정확한 UserBoundary를 `VerificationInputReview`에 결속한다. 현재 판단은 새 입력을 검토하고 과거 수락은 당시 판단 직전 prefix에서 검증한다. [입력 검토 계약](verification-reuse.md#input-review-and-confirmed-no-commit)을 따른다. |
| 준비 거부의 상태·복구 안내 | `selective_verification/managed/diagnostics.rs`가 기존 prefix의 선택·정의 고정·현재 담당·실행 영수증을 순수 투영한다. `apps/ody-bootstrap/src/verification_entrypoint/diagnostics.rs`는 prepare/dispatch 준비 실패에 원래 오류와 같은 상태의 next-operation·현재 조회 argv를 연결하며 같은 의미 경계의 보호 명령 실행 상태(Pending/Executing/PartialOrUnknown) 검사를 따른다. 성공 시 추가 진단·입력 수집·저장을 하지 않는다. Stop 안내는 `StopInspection.next_operation`을 재사용하며 대기·종료 판정은 바꾸지 않는다. |
| 입력 검토의 통지·담당 대기 | `verification_entrypoint::input_review_reply`가 저장된 검토의 사실 통지를 만들고 `followup::input_review_notice`가 현재 root·원래 미봉인/미반환 담당을 검사한다. 기존 `followup_task` 본문은 깨움 신호이며 실행권이 아니다. `product_effect::verification_review_wait`는 기존 현재 담당 판정과 `input_review::worker_wait_state`로 미검토 대기를 분리하고 검토 완료가 먼저면 즉시 조회하게 한다. 실제 실행권·예약·봉인은 runner가 별도로 검사한다. |
| 사용자 철회의 기록·효과 차단 | domain의 `canonical_delegation/restriction.rs`는 제한 종류를, application의 `delegated_restriction_service.rs`는 실제 사용자 입력·현재 root·담당/시도에 결속한 state-neutral `DelegatedRestriction`의 검증·저장·누적 조회를 소유한다. Bootstrap의 `delegated_restriction_entrypoint.rs`가 설치 권위와 공식 기록/조회 argv를 조립한다. `codex_hook_entrypoint/withdrawal.rs`와 project-system의 `codex_hook/withdrawal.rs`는 같은 snapshot에서 직접 효과·PermissionRequest를 검사하고 `followup.rs`·`delegation_control.rs`는 저장된 사실 통지·명시적 중단 요청만 연결한다. 관리형 실행은 `managed/execution.rs`의 예약 검증과 `verification_entrypoint::with_execution_boundary`의 시작 직전 검증을 함께 사용한다. 원래 결과·실제 반환·종료는 기존 소유 경계를 유지하며 보호 조건은 [05-18](05_read_before_path_that.md#guard-05-18)을 따른다. |
| 계획·미확정 실행·오류 종료 | `control_boundary_service`의 공통 plan 검증이 기존 전환·8→2의 정확한 위임 판단·검토한 전환에 의한 Stage2 활성 근거를 확인하고 `canonical_cycle_entrypoint::prepare_plan_append`가 시작 전에 같은 계약을 검사한다. `BashAdmissionStore::unresolved_operations_at_heads_except`와 `constrain_next_operation_from_snapshot`은 동일 의미 경계의 모든 보호 명령을 실행 전 대기·실행 중·결과 불명으로 구분한다. `terminal::close_unresolved_protected_effect`는 허용된 복구가 없는 결과 불명만 잠금·최신 근거 재확인 뒤 기존 문서 마감·실패 종료·History·해제로 연결한다. 저장 형식·원래 실패·정상 대기는 보존한다. |
| 훅 관측 공유 | `HookReadPhase`가 한 요청의 명시적 관측 구간에서 검증된 불변 snapshot을 공유한다. 제어 라우팅·root 연결·선택 변경 뒤에는 폐기하며 raw 마감·association·admission과 실행 직전 최신 head 검사는 별도로 유지한다. |
| 기존·선택 v1 반환 조립 | `verification result --input-json`과 `selective_verification/result.rs`가 저장된 주입·엄격한 관측·실제 선언 파일 바이트로 반환을 조립한다. 실행·정식 기록 추가·로그 수정은 하지 않으며 v2는 실제 실행 영수증을 사용한다. [입력과 한계](verification-reuse.md#result-assembly)를 따른다. |
| 부모 복구 턴의 정식 연결 | 공개 host 계보 관측, 실제 PreToolUse/Stop, 이전 formal root와 잠금 뒤 현재 head를 대조해 state-neutral `RootTurnRecovery`를 저장·재검증한다. 실제 사용자 입력과 cycle 전체 문서 마감 의도가 우선하며 연결은 실행 재개·반환 검토·완료가 아니다. [05-03](05_read_before_path_that.md#guard-05-03)을 따른다. |
| 정식 지시·반환·복구 | `systems/work-cycle/domain/src/canonical_delegation.rs`, `canonical_interruption.rs`, `canonical_recovery/`, 애플리케이션 위임/복구 서비스. 새 지시의 공통/역할 규칙 연결과 현재 argv는 `canonical_cycle_entrypoint.rs`가 조립한다. V4의 `key_information`은 cautions 삽입으로 전달되며 저장 필드만 남기면 누락된다. `selective_verification`은 root 준비 안내와 기존 검사 상태 안내를 구분한다. 기존 fields·known hash·references·원문 복원과 저장 codec은 유지한다. |
| 훅·권한·범위·실제 알림 | `systems/project-system/src/codex_hook.rs`, `codex_hook/`, `apps/ody-bootstrap/src/codex_hook_entrypoint.rs`와 같은 이름의 디렉터리. `codex_hook/shell_directory.rs`가 수신 workdir/host cwd와 명시 cd의 공통 해석을 제공하며 scope·효과·명시 쓰기·읽기·알림/과거 작업 관측이 소비한다. 수신 경로·현재 정규화 경로·실제 자식 프로세스 위치는 구별한다. 정적 도움말 분류는 `main.rs::is_help_request`를 CLI와 훅이 공유한다. `workspace_scope`의 명시적 거부 요약은 `CodexHookResponse::WithDenialSummary`와 `activity_trace`의 표시 경로가 소비하며 원래 제어 이유·추적 기록을 보존한다. |
| 진행 보고·정식 위임 대기 | `activity_trace/progress_report.rs::prepare_report_in_phase`가 기존 root 훅에서 단계 전환의 짧은 보고를 우선하고 새 근거가 있는 기존 주기 보고를 연결한다. `stage_notice::current_stage`가 단계 이름 표시와 같은 정식 상태를 제공한다. `delegation_control::wait_input`의 실제 Post 확인·새 정식 상태·미전달 결과를 구분하며 [05-09](05_read_before_path_that.md#guard-05-09)를 따른다. |
| 훅 오류 진단·원문 회수 | `codex_hook_entrypoint::case4_bash_post_diagnostic`가 효과 불명/Post 자체 오류의 상태·재실행 금지를 보존하고 큰 원래 응답만 일부와 호출 ID·참조로 전달한다. `retained_output::reference`는 token을 가린 전체 Ody 진단을 기존 actor/session/workspace에 결속해 원자적으로 보관한다. 기존 `output read`가 원문을 회수하며 보관 실패는 전체 직접 전달로 돌아간다. 일반 필수 문맥·원래 raw 관측·stdout 성공 영수증은 별도로 유지한다. |
| 로컬 설치·갱신 | `start.command`, 수신자용 `ody`, `distribution/preserve.py`, `systems/project-system/src/project_codex_hooks.rs` |
| 근거·영속 이력 | `systems/evidence-db/src/canonical_evidence/`, `project_history/`, `development_trace/`, `factory.rs` |
| 새 비공개 상태의 생성 권한 | canonical DB의 `SqliteCanonicalEvidenceStore::create_new`, history의 `schema::reserve_new_file`, report runtime의 `private_filesystem::{create_file, create_directory}`와 직접 소비자 `project_profile`·`content_addressed_report/filesystem_helpers`, 실제 훅의 `cycle_create_entrypoint::prepare_empty_cycle`. 보고서의 `stage9::materialize_reporter_handoff`·`code_supplement::{publish, create_supplement_directory}`·`server_lifecycle::{write_state, ensure_server_directory}`도 각각 새 파일·폴더 생성 옵션을 소유한다. 새 객체의 생성 권한과 기존 객체 보존은 [05-16](05_read_before_path_that.md#guard-05-16-private-state-files)을 따른다. |
| 보고 준비·원본 근거 접근 | `apps/ody-bootstrap/src/project_report_entrypoint/`, 실행 계층의 `project_cycle_catalog_reader/`와 `project_report_runtime.rs`. 재진입 V5는 선택한 검증 근거·전환·보고 시도를 결속하고 ReportClose/Presentation·토큰 귀속은 해당 발행의 정확한 기록을 선택한다. 과거 V1~V4와 원래 FAIL/UNRUN은 유지한다. |
| 보고 재발행 이력 | application의 `project_history_publication_service.rs`는 canonical prefix와 전환의 정확한 참조를 대조해 `ReportRevisionOpened`를 연결한다. evidence-db의 `project_history/schema.rs`·`sqlite_project_history_store.rs`는 첫 재진입 쓰기에서만 History v2를 한 트랜잭션으로 적용하고 같은 싸이클의 새 발행과 이전 발행/입력을 보존한다. 읽기만으로 스키마를 바꾸지 않으며 종료 준비·완료 이력은 다시 열지 않는다. |
| HTML 표시 | `systems/report-frontend/src/renderer/`, `systems/report-frontend/web/` |

정식 DB·이력·원본 추적·발행 파일·연결 상태는 별개의 영속 자원이다. 저장 순서·정확한 재조회·같은 입력의 재생을 보존한다. 숨은 단일 트랜잭션으로 취급하거나 뒤 영수증의 실패를 이유로 효과 불명 실행을 반복하지 않는다.

공통 문서·등록 스킬·도구 경로의 읽기/실행 분류는 `systems/project-system/src/codex_hook/workspace_scope.rs`와 `codex_hook/product_effect.rs`가 담당한다. 두 경로는 같은 실제 도구 식별·shell/env 해석을 사용하고 cwd·argv·명시 환경을 앱 계층의 현재 담당·Stage 권한과 결합한다. 입력 수집의 실행파일 보호와 현재 검증 담당의 선언 runtime 예외는 각각 `verification_executable`·`Scope::execution_tool`이 구분한다. 스킬 패키지·언어/설치 위치 독립적인 실행 도구·환경/인수·redirect의 구분과 거절 경계는 [05-05](05_read_before_path_that.md#guard-05-05)를 따른다.

코드 변경 근거는 `apps/ody-bootstrap/src/code_evidence_entrypoint.rs`의 capture/seal 진입점과 `systems/work-cycle/application/src/services/code_change_evidence.rs`를 거친다. 프로그램이 최초 before와 실제 after를 비교해 `CodeChangeEvidence`를 저장하고, 담당은 이유와 저장 참조를 반환한다. 수락·진단·재생·보고는 저장된 지시의 버전과 같은 근거를 소비한다. CLI `code-evidence read`는 `inspect`를 통해 원래 capture의 존재·크기·hash 또는 봉인된 diff를 구분해 조회하며, 프로그램 소비자의 기존 봉인 전용 `read`와 정형 반환 수락은 유지한다. 첫 원본·시도·반환 전 기준점·저장 표현·과거 보완의 보호 계약은 [05-11](05_read_before_path_that.md#guard-05-11)·[05-15](05_read_before_path_that.md#guard-05-15), 실제 담당 작업 순서는 [Code](sub_agent/code/starter.md)·[Correction](sub_agent/correction/starter.md)이 소유한다.

보고 담당은 파생 설명을 제공한다. 구조화된 파일 변경·검수 지적·검사 행렬·정확한 원본 참조와 실제 근거는 별도로 열람할 수 있어야 한다. 발행·서버 준비·HTTP 응답·브라우저의 정상 표시는 서로 다른 사실이다. 제공자가 관측한 토큰 합계는 별도의 읽기 전용 정보이며 발행·종료를 제어하지 않는다.

검증 지시 생성과 필수 [Test starter](sub_agent/test/starter.md)는 공통 실행 계약을 전달하고, 승인된 브라우저 검사에만 브라우저 참조 문서를 연결한다. 공통/조건부 입력과 저장 지시 호환의 보호는 [05-10](05_read_before_path_that.md#guard-05-10)이 소유한다.

배포 준비는 `distribution/source-policy.json`의 공개 범위·문서 대응, `review_release.py`의 입력 고정·검토·후보 보관, `review_ai.py`의 번역 요청, `editions.py`의 원문 대조·경로 변환·생성으로 이어진다. `release_documents.py`와 `document_units.py`는 선언된 원본 언어의 문서를 직접 생성하고, 승인된 원문·문맥·본문에 결속한 번역 단위를 원문 순서로 조립한다. `editions.canonical_document_text`는 현재 원문의 실제 개발 마커와 `exclude_development_blocks` 선언을 함께 대조한다. 선언이 있으면 해당 구역을 제거하고 없으면 대상 문서와 빠진 설정을 진단한다. `document_units.prepare/protected_text`는 이 공개 본문을 번역 단위와 보호 토큰으로 바꾸므로 제외·진단 책임은 토큰화 전 단계에 있다. 과거 번역 대응과 문서 소비 비교의 이전 원문만 당시 제외 선언으로 해석하며 현재 원문의 진단을 생략하지 않는다. `review_release.make_payload`는 파일별 문구 사용·실제 메시지 검사·문서 소비를 연결한다. `translation_packets.py`는 수정 생산자→소비자 순서와 실제 반환을 기준으로 요청을 나누며, 문서와 생산 문장의 실제 후보를 후속 기대값 검토에 제공한다. `review_ai.py`는 동일 요청의 반환과 독립 승인 단위의 재사용을 구분한다. `translation_approvals.py`가 원문·역할·의미 문맥·규칙·현재 번역·필수 의존값을 비교하고, `release_store.py`의 색인으로 실제 승인 이벤트를 찾은 뒤 현재 로컬 검증을 통과한 단위만 새 요청에서 제외한다. `review_wire.py`는 그 승인 의미와 별도로 반복 본문·경로·문서 단위 참조를 전송하고 원래 내부 응답으로 복원한다. `compilation_inputs.py`는 Rust include 의존 경로를 빌드 지문·검사 선택에 연결하고, `manifest_inputs`는 최종 공개 파일의 `compilation_inputs` 목록을 생성한다. 수신자 `ody.compilation_paths/build_candidate`는 이전·새 목록의 합집합으로 빌드 여부를 판단한다. 목록 없는 구 manifest와 해석되지 않은 의존·사용자 build script는 보수적으로 처리한다. `release_apply.py`는 표준 라이브러리 updater의 `file_plan/verify_file_plan/apply_file_plan`을 읽어 공개 폴더의 소유 전환·중단 재개에 재사용한다. 의존 방향은 개발 도구→updater이며 updater에 개발용 모듈을 요구하지 않는다. 공개 적용 기록은 개발 저장소의 `.xavi/distribution/apply/<locale>.json`, 수신자 복구 기록은 기존 `.xavi/updates`가 소유한다. `update_checks.py`는 이전 게시본에서 후보로 실제 갱신한 뒤 updater를 고정하고 다음 manifest의 파일 추가·이름 변경·삭제와 사용자 자료 보존을 검사한다. 수신자 `ody`는 파일별 목록 대신 manifest와 보호 경계로 갱신 대상을 결정한다. `hook_checks.py`는 설치된 wrapper→gate→payload의 실제 진입을 검사하며 `project_codex_hook_store/gate_upgrade.rs`는 기존 gate 계약 전환의 부분 저장과 재개를 관리한다. 실제 source/language 자료와 `render_source` 결과가 후보 검사·재개·게시 전 재조회에 연결된다. 공개 원본과 사용자 상태를 분리하며 원문 보존·번역·후보 재사용·자동 검사·게시의 상세 보호는 [05-16](05_read_before_path_that.md#guard-05-16), 배포 구성은 개발 저장소의 `distribution/README.md`, 명령·옵션·진단 절차는 개발용 `ody_doc/배포툴_사용법.md`가 소유한다.

배포 검토의 번역 모드는 `editions.validate_command_options`→`perform_review`→`complete_review`→`render_tree/validate_outputs`가 전달한다. 기본 on은 기존 번역 승인 경로를 사용한다. 명시적 off는 모델·인증·번역 요청 분석을 시작하지 않고 코드·내부 테스트·직접 원문 대응 문서를 같은 원문으로 생성한다. 공개용 재작성이 필요한 문서는 기존 공개 자산을 유지하며 `deferred_document_paths`로 다음 on 검토에 남긴다. 기존 언어 자산은 보존하고 `ReleaseStore.get/latest_success`의 on 기준과 코드 검사 기준을 분리해 누적 미번역 변경을 회수한다. 검토 details와 manifest의 `translation_mode`가 후보 재조회·재개·게시의 모드를 결속하며, 필드 없는 과거 기록은 on으로 읽는다.

`make_payload`의 `analysis_session`은 한 입력 처리 동안 최대 8,192개 분석 결과를 공유하고 종료·예외 때 해제한다. `MessageCandidates`는 부분 문자열 후보를 좁힌 뒤 기존 판정으로 확인하며 `editions.review_inputs`는 기존 Git 일괄 읽기를 사용한다. `source_text.string_marker_prefix/string_markers`는 원문에 없는 표식 접두부를 생성·선택·승인·교정에 전달한다. 문서 보호 토큰은 `translated_unit`에서 복원 전에 검사한다. 독립 승인의 `code_dependencies/approved`는 승인 인증과 실제 생산자 값 전달이 공유하고, 문서 교정·요청 선택은 해당 소유 문서의 단위만 남긴다.

`release_progress.py`는 실행 명령 내부의 한 스레드로 현재 단계·경과·로그 위치를 stderr에 표시한다. 공개 적용·감사·Git 단계도 이 표시기를 사용하며, 독립 updater는 같은 역할의 표준 라이브러리 `progress/reporting`을 자체 소유한다. 중첩 단계는 같은 표시기를 사용하며 완료·오류·중단 때 해제한다. 모델 사용량 계측과 표시 시계를 분리하고 실행 제한·별도 감시 프로세스를 만들지 않는다. 저장 파일 조회는 `ReleaseStore.files`가 목록에서 내용 존재·압축·해시를 확인하며 손상을 빈 입력으로 바꾸지 않는다. `Relations.closure`는 파일을 건넌 뒤 현재 호출 함수의 파일에서 지역 후보를 고른다. 확정할 수 없는 호출은 보수적인 참조로 남기며 상세 보호는 [05-16](05_read_before_path_that.md#guard-05-16)을 따른다.

코드 번역은 `source_text.literal_sites`의 정확한 문자열 사용 위치와 `translation_units.py`의 버전 있는 기록을 공통 계약으로 사용한다. Rust 코드 조각·JavaScript·셸·Python과 루트 `ody`의 원본 해시·구문 문맥·언어별 값·보존/응답 근거를 개발 전용 `distribution/languages/source-units.json`에 저장한다. 같은 철자도 사용 위치마다 독립 판정하며 본체에 문구 ID나 언어 자원을 추가하지 않는다. `literal_uses`·변경 수집, `make_payload`·`apply_ai_result`, `render_source`, 생산자 후속 참조·교정·재개·저장 후보 재조회가 같은 위치 기록을 소비한다. 기존 지도는 정확한 원본의 출력 동등성을 확인해 최초 정상 검토에서 가져오고 전환된 코드의 별도 overrides/patches/preserved 항목은 제거한다. HTML/CSS 등 분석하지 않는 본문 편집은 별도 허용 경로로 유지한다. manifest는 소스 번역 기록의 해시를 포함한다. `validated_record_basis`와 기존 `source_record_basis`는 검증 완료 후 자동 저장된 코드·문서 기록의 출처를 검토·교정·재개에 연결한다. 문서는 확인된 저장본의 원문·번역·규칙을 함께 비교하며 전체 코드 기준과 새 변경을 보존한다. 같은 원본·규칙의 분석과 기록 읽기는 제한된 캐시를 공유한다. 구문 대응은 번역 의미의 자동 증명이 아니며 재사용·최종 검사의 보호는 [05-16 번역](05_read_before_path_that.md#guard-05-16-translation)을 따른다. `decode_text`는 기존 UTF-8·NUL 없는 텍스트 입력 경계를 여러 진입점에서 같은 방식으로 진단한다.

사용 위치 기록과 모델에 보이는 문맥은 별도 단계다. `source_text._literal_analysis`는 기존5필드 위치 기록과 실제 상위 구문의 원문 범위를 한 번의 분석에서 함께 보관한다. `literal_sites`는 위치 기록을, 분석 모드를 받은 `string_contexts`는 주변 줄과 해당 소속을 제공한다. `review_ai.prompt_payload`는 내부 `_site`를 보내지 않으면서 반복 소속 선언을 공유한다. `review_release.translation_key`는 실제 요청·지침·응답 규격·모델 설정에 사용처의 문맥·분석 규칙·기계 역할과 `SOURCE_CONTEXT_RULE`을 결합한다. 전체 요청 승인·묶음 반환·재개는 현재 또는 구형 형식의 정확한 키를 소비한다. 일반 검토와 교정의 `approval_callbacks`는 별도의 의미 단위 계약으로 원본 승인·현재 사용처를 연결하고, `perform_repair`는 저장된 당시 규칙을 실행 없이 읽어 현재 규칙과 비교한 뒤 `rebase_repair_decisions`의 판정 대응을 선택한다. 기존 위치 기록·언어 자산과 구형 보존 문맥 해시는 그대로 유지한다. 적용 뒤 실행 구조·영어 누락 검사는 `review_release.validate_outputs`가 언어별로 수행하며 Python 서명은 `source_text.python_code_signature`, JavaScript 구문 서명·해석된 언어 정보는 `check_frontend.cjs`가, 위치별 보존 기록의 대조는 `translation_units.javascript_language_gaps`가 맡는다. 위치별 역할 기록, 모델 요청, 언어별 최종 검사는 서로 다른 소비 경계이며 어느 하나의 통과로 나머지 검사를 대신하지 않는다.

Python은 `source_text.python_code_signature`가 f-string 계산식·형식 지정·평가 순서와 사전/인덱스 키를 구조 비교에 남긴다. `python_literal_languages`는 기존 문자열 위치에서 해석된 표시 텍스트와 고정 식의 한글을 구별하고, `translation_units.python_language_gaps`는 같은 위치의 보존 이유를 소비한다. `review_release.make_payload`의 미변경 누락 수집, 응답 적용, 생성·생산자 참조, 최종 후보 검사가 이 계약을 사용한다. 기존 schema1 안에서 Python 파일의 분석 규칙은 `PYTHON_RULE`로 구분하며 교정에서도 당시 규칙을 읽어 옛 Python 판정의 재사용 여부를 결정한다. 보존의 범위와 정상 `null` 재사용은 [05 번역 보호](05_read_before_path_that.md#guard-05-16-translation)를 따른다.

Rust 키 위치는 기존 `rust_source_filter`의 `literal_keys`가 syn 구문 트리와 매크로 토큰에서 생산하고, `release_sources.analyze_sources`의 일괄 결과와 `rust_literal_keys`의 제한 캐시로 공유한다. `source_text.literal_sites`와 `code_signature`가 이 범위를 소비하므로 파일·코드 조각·공백·주석에 같은 역할을 적용한다. JavaScript는 `check_frontend.cjs`의 Acorn 분석이 키 역할·문자 위치·해석된 한글 여부·구조 서명을 함께 만들고 `javascript_analysis`가 재사용한다. `translation_units.javascript_language_gaps`는 정확한 원문 위치의 보존 이유를, `review_release`는 미변경 누락 수집·응답 적용·선택한 언어 후보 대조를 담당한다. `RUST_RULE`·`JAVASCRIPT_RULE`은 해당 언어의 옛 판정 재사용을 구분하며 schema1·기존5필드·Python/셸 계약은 유지한다. 보호 범위와 동적 호출 인수의 해석 한계는 [05 번역 보호](05_read_before_path_that.md#guard-05-16-translation)를 따른다.

기대값과 생산자의 연결은 `source_text.assertion_sites`가 반환하는 정확한 원문 위치를 공통 경계로 사용한다. Rust의 `rust_source_filter/src/uses.rs`는 값의 원문 위치·호출·고정 역할·연결된 경로 접두사/접미사를 분석하고 `release_sources`가 그 결과를 전달한다. Python은 `source_text`의 구문 분석, JavaScript는 `check_frontend.cjs`의 변수·로컬 함수 분석과 정규식 구간 분석을 사용한다. `source_relations.Relations`는 Rust의 실제 기대값·호출 근거로 생산자와 소비자를 연결하고 고정 계약과 불확실한 후보를 구분한다. `review_release.make_payload`는 원본·분석 규칙에 결속한 자동 보존 근거와 `contract_candidates`의 검토 범위를 구성한다. `translation_packets.producer_references`는 실제 승인값을 적용하고 최종 렌더러와 같은 경로 정규화·구조 비교를 거친 후보를 후속 소비자에게 제공한다. 값 추적·고정 역할·승인 갱신의 보호 조건은 [05 번역 보호](05_read_before_path_that.md#guard-05-16-translation)가 소유한다.

셸은 개발용 `rust_source_filter/src/shell.rs`의 `--shell-trees`가 Bash 구문과 UTF-8 문자 범위를 생산하고, `distribution/shell_source.py`가 번역 위치·구문 소속·실행 구조를 함께 분석한다. `review_release.make_payload`의 묶음 입력과 제한 캐시를 통해 같은 원문의 위치·문맥·구조 조회가 분석 결과를 공유한다. 출력 인수와 일반 출력 heredoc을 구분하고 실제 Python heredoc에는 기존 Python 분석을 사용한다. `source_text`의 기존5필드와 `translation_units`의 schema1·단일 적용/저장은 유지하며, 셸 구조 대조는 옛 번역 가져오기·응답 적용·생성·저장 후보 검사까지 연결한다. `SHELL_RULE`은 셸의 옛 판정만 구분하고 `review_ai.SHELL_RULES`도 셸 문구를 포함한 요청에만 붙는다. 개발용 분석 의존성은 수신자 배포에 포함하지 않으며 지원 구문·보존 경계는 [05 번역 보호](05_read_before_path_that.md#guard-05-16-translation)를 따른다.

`release_sources.analyze_sources`는 고정된 소스의 격리 사본에서 Cargo가 선언한 target을 조회하고 `distribution/rust_source_filter/src/main.rs`의 구문·모듈/include 분석과 연결한다. 전체 파일·포함 항목/식·원문 자료, 실행/테스트 공유와 의존 경로를 구별하며 같은 입력·규칙의 분석을 제한된 캐시에서 재사용한다. `compilation_inputs.dependencies`의 빌드 입력, `editions`의 코드 번역·언어 검사, `review_release`의 문구/문서 소비자와 후보 검사가 이 결과를 사용한다. `include!`로 읽는 다른 확장자의 코드도 같은 경로를 거치며 `translation_packets.producer_references`의 후속 생산 문구에도 같은 Rust 문자열 적용 규칙을 사용한다. 원문 자료는 코드로 변형하지 않는다. 필터는 테스트 본문의 제외와 컴파일에 필요한 파일의 존재를 구분한다. 파일 전체가 테스트 조건인 경우에도 남은 Cargo 대상·모듈 선언이 읽는 파일은 빈 소스로 유지하고 그 파일의 테스트 전용 의존은 제외한다.

수신자에게 전달할 소스는 `editions.render_tree`가 언어 적용·공개 경로 변환 뒤 `recipient_sources`→`release_sources.without_tests`로 테스트를 제외하고 manifest를 만든다. `recipient_sources`는 기존 `DOCUMENT_CORRESPONDENCE`에서 원본/공개 경로별 자료 소유를 전달하므로 테스트에서 읽는 공개 필수 문서와 실행 공유 자료가 보존된다.  이 필터는 개발용 배포 도구이며 본체의 일곱 패키지나 수신자 소스에 포함하지 않는다. 개발 원본·번역 입력에는 테스트가 남는다. `review_release.complete_review`는 테스트 없는 수신자용 자료와 `include_tests=True`인 내부 검사 자료를 함께 만들고 `check_changed_outputs`에 전달한다. 수신자용 자료로 release 빌드·업데이트·설치 훅을 검사하고 내부 자료로 Rust·웹·Python 테스트를 실행한다. 웹 검사는 내부 후보의 `systems/report-frontend/web/` 아래 지원되는 test/spec JavaScript 파일 목록을 명시 인수로 전달하며 고정 app 테스트 한 개에 종속되지 않는다. 검토 기록의 `test_source_files`는 내부 자료의 변경 판정에 쓰며 저장·게시 후보는 수신자용 자료뿐이다. `validate_outputs`·`saved_candidates`는 같은 원본의 테스트 전용 파일 소유와 생성 결과를 함께 대조한다.

배포툴 자체 기능 검사는 `distribution/release_test_support.py`의 `release_fixture_inputs`로 제품 입력을 구성하고 현재 생성기·경로 검사·런처·updater의 실제 구현을 실행한다. 현재 Ody 전체 소스의 번역 승인과 기능 검사의 준비를 분리하며, 실제 updater 교체 검사는 현재 원문을 정식 `translation off` 생성 경로에 넣어 양 언어 저장소의 구버전→현재 버전 동작을 확인한다. 해당 검사를 현재 updater의 영어 번역 승인으로 사용하지 않는다. `isolated_document_inputs`는 전달받은 코드·권한·코드 번역 자료를 보존하면서 문서 원본·양 언어 문서만 격리하는 역할을 유지한다. 이 시험 입력은 운영 번역 승인·게시 후보의 출처가 아니며, 실제 후보의 승인 및 언어·구조 검사는 별도로 유지한다.

게시 적용은 `perform_publish`와 로컬 prepare의 전체 선택 언어 `preflight_tree` → 직접 호출도 검사하는 `write_tree` → 기존 audit·Git·원격 검사의 순서다. 실행파일 검사는 `check_changed_outputs`의 컴파일 입력 지문 → Cargo의 실제 `compiler-artifact` 경로 선택 → 임시 복사본의 해시 대조 → `hook_checks.verify`로 이어진다. 언어별 빌드 폴더 안의 실제 출력 상대 경로·입력·해시·빌드 review는 기존 checks/details가 소유하며 재사용도 같은 근거를 소비한다. 설정된 빌드 대상의 출력을 기본 경로로 추측하지 않는다.

배포 이력은 `review_release.run`의 history 분기에서 `release_store.read_history`로 직접 읽는다. 읽기 전용 SQLite 연결의 한 트랜잭션이 검토·검사 이벤트·게시 상태를 함께 소비하며 review/publish의 작업 잠금과 구분한다. 상세 조회는 원본 기록을 유지하고 `ReleaseStore.summary`는 번역 본문·diff·blob 대신 필요한 상태·이슈·오류·로그·게시 커밋과 연결 정보를 선택한다. 단위 승인 색인은 압축 저장된 의미 계약과 원본 반환 이벤트를 연결하는 파생 조회 자료이며, 새 반환과 같은 트랜잭션에서 기록한다. 요약은 실제 새 요청·재사용 단위·입출력 크기·제공된 토큰을 구분한다. 저장된 사실의 조회이며 현재 입력 대조나 게시 승인 경로가 아니다. 내부 Rust 검사 명령은 `RUST_TEST_COMMAND`가 소유한다.

개발 검사의 공통 임시 폴더 할당은 `systems/test-support/temp_directory.rs`가 담당한다. 검사 모듈만 이를 연결하며 수신자 실행 코드에는 포함하지 않는다. 호출자는 새로 확보한 자식 폴더만 소유하고 기존 자료·공용 부모는 보존한다. `check_temporary_parent`는 개발 저장소와 상위 Cargo 작업공간 밖의 임시 경로를 고른다. `check_changed_outputs`는 그 아래 언어·검사별 `TMPDIR`·`TMP`·`TEMP`를 만들고 후보 작업 폴더와 함께 소유·정리한다. 원본 실패 로그·배포 DB와 언어별 Cargo 캐시는 그 임시 범위 밖에서 보존한다.

배포 명령·옵션 조합은 `editions.validate_command_options`가 동작 진입 전에 검증한다. `git_environment.py`는 원본·게시·감사·백업의 Git 호출에서 다른 저장소를 가리키는 상속 환경을 제거하며 접속 설정은 유지한다. `check_frontend.cjs`는 JavaScript 문구를 번역 가능 영역으로 비교하되 템플릿 보간식의 실행 순서를 보존하는지 검사한다.

현재 구조에는 모든 수동/자동 경로의 프로젝트 이름 권위 미통합, 제공자에 독립적인 연동 경계의 미완성, 일부 외부 어댑터의 구체 DB 생성, 표시 타입에 남은 기술·과거 명칭이 있다. 이 설명은 자동 개편 지시가 아니다. 변경 전에 [보호 동작](05_read_before_path_that.md)을 읽고 관련 Case를 등록한다.
