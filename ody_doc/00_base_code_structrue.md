# Ody 구조와 소유 경계

**목적·사용:** 현재 Ody의 코드 구조·데이터 권위·호출/소비 관계와 변경 위치를 찾는 지도다. 시작에는 기본 구조만, 관련 수정 전에는 해당 상세를 읽고 실제 구조가 달라지면 갱신한다. 목표는01, 사건·실행 결과는02·03·이력, 보호 조건은05가 소유한다. 

## 기본 구조

**현재 구현과 목표 구분:** 아래 지도는 현재 코드의 책임과 동작을 설명한다. Ody는 실제 운영 장애의 검토·실패 종료, Stage8 FAIL/UNRUN 보고와 승인 전·부분 수행의 보고 전용 경로를 제공한다. [01](01_full_implementation_plan.md#forward-cycle-policy)의 신규 역단계 금지·현재 역할 재지시·입력 영향 정책을 적용한다. 새 판단은 `canonical_cycle::validate_forward_decision`, 과거 action은 원래 재생 규칙을 사용하며 SQLite는 정확 재전달과 신규 append를 구분한다.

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

시작에는 위 기본 구조만 읽는다. 아래는 해당 수정의 책임·진입점·직접 소비자를 찾는 지도다. 확정 목표·인수 조건은 [01](01_full_implementation_plan.md), 보호 목적·조건은 [05](05_read_before_path_that.md), 실제 운영·명령 제출은 [10단계 지침](../JOB_CYCLE_FLOW.md)과 연결 스킬이 소유한다. 관련 부분만 읽고 상세 절차를 이 지도에 복제하지 않는다.

### 데이터 권위와 실행

싸이클별 정식 DB는 원본·행동·전후 상태·해시를 추가만 가능한 기록으로 보존하고 재생으로 현재 상태를 만든다. 프로젝트 이력은 프로젝트·세션·싸이클·구간·발행·종료의 영속 순서와 정확한 연결을 보존한다. 원본 추적은 실제 관측과 원본/호출 관계를 저장하지만 단계 전이 권위가 아니다. 단기기억 파일은 보조 수단이며 정식 상태나 실제 반환을 대신하지 않는다.

한 세션은 여러 싸이클에 참여할 수 있고 한 싸이클은 여러 세션에 걸칠 수 있다. 구간은 실제 인계이며 새 사용자 과제가 아니다. 시각·폴더명 대신 영속 순서와 정확한 기록 연결을 사용한다. 재생의 원래 세션·턴과 늦은 반환의 원래 시도 소속을 보존한다.

정상 흐름은 사용자 입력 → 훅/접수와 실제 프로젝트 starter 소비 → 정식 요청·현재 동작 → root 계획/판단 → 보호 명령 → Stage4~9 위임·실제 반환 검토 → 발행 → 필요한 프로젝트 문서 마감 → Stage10 FinalClose·고정 최종 전달 → 실제 root Stop → History kind7/8 결속 → 자동 연결 해제다. 추가 종료 표식은 필요 없다. [치명적 오류 예외](01_full_implementation_plan.md)에 해당하면 실제 현재 formal root Stop의 실패 종료가 원래 미완료·실패 근거와 필요한 프로젝트 문서 마감·이력 결속·해제를 처리한다. 각각 별개 사건·영수증이며 정상 대기·복구 가능한 오류·단순 timeout은 임의 종료 권한이 아니다.

최초 설치는 사용자 환경의 `.xavi/` 상태와 `.codex/` 훅 설정을 생성한다. 이 자료는 소스 자산이 아니며 기존 저장·실행 관문 이름은 호환 계약이다. `start.command`는 로컬 소스 빌드 성공 뒤 설치 계획·적용·상태 조회를 연결한다. 빌드 실패로 설정을 바꾸거나 배포자의 신원·DB를 가져오지 않는다. 지원 환경·도구체인 제공 범위는 [01의 인수 조건](01_full_implementation_plan.md), 실행 명령과 설치 영수증·실행파일·실제 호스트 적재의 확인 순서는 [훅 설치법](hook-installation.md#hook-install-quick-start)이 소유한다.

수신자용 루트 `ody`는 Python 표준 라이브러리 기반 업데이트 도구다. `owned_sources`·`check_working`은 선택 소유와 충돌·강제 범위, `next_index`는 원래 index·staged patch 보존, `apply_update/recover`는 원문·권한 백업과 적용·복구를 맡는다. `build_candidate`는 같은 공식 버전의 로컬 컴파일 입력을 복원할 때도 필요한 설치 후보를 만든다. 기본 갱신은 프로젝트 전체와 Ody 문서를 보존하며 AI 호출·최초 설치·프로젝트 초기화와 분리된다. 문서 선택·강제 갱신 사용법은 [README](../README.md#업데이트와-로컬-자료), 공식 원격·manifest·경로·설치 무결성과 백업 보호는 [05-16](05_read_before_path_that.md#guard-05-16-update)이 소유한다. 값 비공개 개인정보 검사는 [별도 보호 항목](05_read_before_path_that.md#guard-05-16-privacy)을 따른다.

스킬·MCP는 Codex의 기본 확장을 사용한다. [skills/link.py](../skills/link.py)는 `skills/<name>/SKILL.md`가 있는 폴더를 표준 `.agents/skills/<name>`에 연결하며 기존 항목과 공유 디렉터리 연결을 보존한다. `start.command`는 빌드 성공 뒤 이를 실행한다. 개인 스킬·MCP 설정·인증은 공개 배포에 포함하지 않으며 갱신 때 보존한다. 표준 등록은 [스킬 안내](../skills/README.md), 작업싸이클 운용은 [ody-job-cycle](../skills/ody_skills/SKILL.md)을 따른다. 별도 로더·레지스트리는 두지 않는다.

[ody-shell-environment](../skills/ody-shell-environment/SKILL.md)는 환경에 의존하는 명령을 준비할 때 현재 절대 경로·기본 셸과 실제 실행 셸·zsh/bash 선택을 확인한다. 작업싸이클 운영 스킬에서 조건부로 연결하며, 이미 관측한 값은 환경이 바뀌거나 실패 근거가 있을 때 재확인한다. 공식 명령 형식·제품 접두부·기존 역할과 호스트 권한은 해당 지침을 따른다.

필수 Ody 시작·마감과 문서 역할은 루트 [starter](../starter.md#documentation-and-startup)·[ender](../ender.md)가 직접 소유한다. `AGENTS.md`는 최상위의 starter 전체 읽기와 하위 담당의 [공통 지침](../starter.md#shared-agent-guidance)·역할 starter·현재 지시 읽기를 연결한다. [ody-maintenance-docs](../skills/ody-maintenance-docs/SKILL.md)는 Ody Case의 구성·이관·참조 정비, [ody-edit-guidelines](../skills/ody-edit-guidelines/SKILL.md)는 수정 범위·원인·보호 동작 판단, [ody-orchestration](../skills/ody-orchestration/SKILL.md)은 승인된 싸이클의 문제 규정·해결 지시·반환 통합을 맡는다. 정식 실행·기록·복구는 [운영 스킬](../skills/ody_skills/SKILL.md), 제품 문서는 별도 제품 체계가 소유한다. 등록 자체는 실행·공개 권한을 부여하지 않는다.

작업싸이클에서 Ody 문서는 읽기 전용이다. 현재 root가 `ody_doc/03_defects_and_cases.md`의 기존 내용을 보존하며 문제점만 추가하는 patch만 예외다. 기존 Case 수정·삭제·상태 변경·다른 Ody 문서·이력·별도 계획·혼합 경로·alias는 예외가 아니다.

`apps/ody-bootstrap/src/codex_hook_entrypoint/project_documents/`는 제품의 아홉 문서를 연결한다. 시작 시 starter 전달과 cycle별 소비 영수증, 종료 시 원래 의도·담당·입력 계보에 연결된 ender 전달·갱신 확인을 맡는다. `requests`는 마감 pending의 trigger/continuation_prompt 계보에서 입력별 마감/후속 작업 판단을 모으고 `context_delivery`는 같은 읽기 경계의 전달 영수증을 관리한다. `project_documents.rs`의 `closeout_context_for_input`은 Stop·FinalClose PreTool 거절에 짧은 상태·정확한 status 명령을 연결하고, UserPrompt와 명시적 status 조회는 전체 마감 지침을 전달한다. 짧은 안내만으로 본문 읽기·전달 영수증을 만들지 않는다. 마감 전 대화 전체의 요구·Case 본문·업무 완료를 코드가 의미 판별하지 않으며, 이 대조는 [운영 스킬의 요구 대조](../skills/ody_skills/SKILL.md#closeout-requests)에 따라 오케스트라가 맡는다. 검토한 전환 뒤 옛 정상 마감의 pending·intent는 재활성하지 않고 다음 정상 마감에 최초 비교 기준·supersedes 계보를 넘긴다. 사용자 종료·오류 종료 의도는 유지한다. `has_work`는 정식 계획/담당 반환 또는 권위에 연결된 실제 성공 Post의 프로젝트 접근을 사용한다. `workspace_scope::observed_project_access`가 셸 피연산자·파일 도구·patch 대상을 해석하며 메시지/출력 문자열만으로 마감을 요구하지 않는다. 읽기 실패를 무작업으로 바꾸지 않는다. 본문 판단·갱신은 오케스트라가 수행하며, 문서 마감 뒤 FinalClose·Stop·History·연결 해제와 후속 요청 전달은 별도 처리다. 소유권·현재 해시·재전달·유실·미처리 요청의 보호 조건은 [05-19](05_read_before_path_that.md#guard-05-19)가 소유한다.

일반모드·작업싸이클 모드 모두 원래 저장 위치의 Ody DB에서 현재·과거·종료된 싸이클의 저장 원문을 읽을 수 있다. 에이전트의 직접 DB·sidecar 쓰기는 금지하며 원장 변경은 Ody의 정식 저장·admission 경로가 소유한다. 조회는 종료된 싸이클의 재개나 현재 단계·담당의 실행 권한을 만들지 않는다.

현재 동작 안내(actionable)는 공식 `argv`·`argv_bindings`와 prompt reference의 경로·hash·길이를 제공한다. 프로젝트 프로그램용 `project_shell_command_prefix`, 공식 Ody 제어·capture/seal의 단독 argv, full 응답의 별도 `inline_input`은 서로 다른 계약이다. 절대 경로 읽기와 실제 명령 제출·원문 참조 재사용은 [운영 스킬](../skills/ody_skills/SKILL.md)에서 적용한다.

현재 actionable의 공식 실행파일이 제공하는 `assist`는 이미 관측한 JSON의 선택·분할·조립·형식 확인만 수행한다. [보조 도구 지침](../skills/ody_skills/references/assistance.md)과 [검사 선택 지침](../skills/ody_skills/references/verification-selection.md)을 필요할 때 읽는다. 의미 판단·실행 승인·원장 쓰기를 대신하지 않는다. 긴 훅 응답의 `output read`는 같은 호출의 Ody 원문을 작업공간·세션·에이전트와 해시에 결속해 복구하며 임의 임시 경로나 새 상태 조회를 대신하지 않는다.

반복 도구의 코드·지침·상태 위치는 [tools 안내](../systems/README.md)를 따른다. Codex 공용 리셋 보고는 명시적으로 켠 경우에만 실제 루트 활동에서 시간당 한 번 조회한다. 기존 제어·모델 문맥·표시를 보존하고 `systemMessage` 뒤에 한 줄을 추가한다. 미사용 중 조회·상주 감시·예약 모델 호출은 하지 않는다.

### 변경 지점과 직접 소비자

| 변경 영역 | 직접 관련 소스 |
| --- | --- |
| 현재 동작과 허용 선택 | `systems/work-cycle/application/src/services/next_operation_service.rs`와 같은 이름의 디렉터리, `apps/ody-bootstrap/src/next_operation_renderer.rs`. `codex_hook_entrypoint::case4_operation_intent`가 같은 주 작업 또는 명시 선택 작업을 실제 보호 실행에 연결한다. Stage3 정정의 주 작업 `ReviewPartialReport`와 선택 `partial_report`를 구별하고 먼저 적용한 실행 효과 제약을 유지한다. 일반 Blocked는 자동 다음 작업을 지정하지 않으며 정확한 상태/상세 조회와 적법한 부분 보고는 같은 계약에서 제공한다. |
| 검토한 단계 재진입 | domain의 `StageTransitionReviewed`가 기존 싸이클의 새 시도 전이를 정의하고 application의 `services/stage_transition.rs`가 실제 반환 검토·승인·산출물·의존성·철회의 공통 사전 검증/저장/재생 계약을 소유한다. Bootstrap의 `canonical_cycle_entrypoint/stage_transition.rs`가 `cycle transition` 준비/보호 쓰기와 History 후속 연결을 조립한다. next-operation의 선택 경로와 생성 cautions는 같은 계약을 사용하며 현재 실행·효과 불명 경계를 유지한다. 운용은 [10단계 §3.11](../JOB_CYCLE_FLOW.md#stage-reentry), 보호는 [05-03](05_read_before_path_that.md#guard-05-03)을 따른다. |
| 승인 전·부분 수행 보고 | `canonical_delegation.rs`의 `ReportOnly`/XDI2와 `PartialWorkForReport`(tag36)가 제품 승인 권위와 보고 권위를 분리한다. `services/partial_report.rs`는 실제 intake·현재 root/head·현재 반환 검토·미수행 이유를 검증하고 전용 commit/replay로 Stage9를 연다. `cycle partial-report`·next-operation·훅이 같은 검토를 소비하고, V7 동결 입력·catalog/manifest·close proof가 실제 부분 수행 기준점을 유지한다. Stage4~8 제품 실행권은 만들지 않는다. [보호 계약](05_read_before_path_that.md#guard-05-07)을 따른다. |
| 검사별 근거와 선택 실행 | `systems/work-cycle/application/src/services/selective_verification.rs`와 `selective_verification/managed.rs`. 전체 목록·현재 승인·직접 PASS·변경 검토·이후 FAIL·실행 순서를 검증하며 Adopt/Execute에 같은 재사용 조건을 적용한다. dispatch·현재 보기·판단/replay·Stage9/HTML이 같은 근거를 소비한다. ReturnProof는 재사용 차단 근거이지 PASS 채택 권위가 아니다. [선택 검증과 제품 검증기 적용](verification-reuse.md)을 따른다. |
| 성공 선행조건·검사별 준비 불가 | `selective_verification/managed/prerequisites.rs`가 새 definition3의 명시 관계·현재 상태·시작·봉인·채택을 순수 판정한다. `verification_inputs.rs`는 정상 입력과 국소 준비 불가 관측을 구분하며 공통 입력·권한 보호를 유지한다. 정의3의 `managed::Command::require_supported_input`은 명시 interactive 요구를 비대화형 runner의 준비 불가로 처리하며 capture·예약 전·process 구성에서 공유한다. 기존 `validation_context.rs`의 불변 기록 범위 안에서 관계 구성만 재사용하고 실제 권한·현재 결과는 다시 판단한다. 결과·저장 재생·현재 보기가 같은 계약을 소비하며 과거 정의1/2는 당시 정책을 유지한다. |
| 완료된 실행의 원문 읽기 | `selective_verification/managed/evidence.rs`가 원래 run·주입·선언 자료의 출처를, `systems/project-system/src/verification_evidence.rs`가 일반 파일·단일 tar member의 안전한 읽기·안정성·해시를 검사한다. `verification_entrypoint/evidence.rs`는 `verification read-evidence`의 바이트 한도·페이지·status argv를 조립하고 `codex_hook_entrypoint/verification_reads.rs`는 현재 root/Test의 공식 읽기 범위를 확인한다. 읽기 실패는 원래 검사 결과나 새 실행 권한을 변경하지 않는다. |
| 좁은 검사 정의 개정·명시적 제외 | `selective_verification/managed/revision.rs`가 기존 승인 아래 정의 계보·전체 요구·적용 목록·실제 사용자 제외를 검증하고 `stage_transition.rs`가 새 시도와 원자 저장한다. request/plan/run v3가 정확한 개정을 소비하며 domain의 `canonical_delegation/revised_matrix.rs`는 별도 matrix v2를 해독한다. 전체 제외는 UNRUN, 적용 항목 충족은 별도 RequiredSetSatisfied다. lifecycle·보고 runtime/HTML·첨부 로그 reader가 같은 결과를 소비하고 옛 형식·직접 PASS·FAIL/UNRUN을 보존한다. [개정 계약](verification-reuse.md#definition-revision)을 따른다. |
| 실제 검증 입력·실행·반환 | `systems/project-system/src/execution_tools.rs`가 명시 환경의 실행파일과 실제 파일 신원을 해석하고 `verification_inputs.rs`가 의존 입력·실행 신원을 산출한다. 입력 읽기와 tree 제외 지정은 분리하며 수집 오류에는 소유 그룹/검사·의존성·필드·경로를 연결한다. runtime/생성 출력은 기존 argv 결속·출력 영수증 경로가 소유한다. 자동 도구체인 조회는 독립 호스트 Rustup의 고정 경로 조회로 한정하고 compiler 신원은 파일 읽기로 수집한다. `apps/ody-bootstrap/src/verification_entrypoint.rs`가 prepare/run/status/result/review-inputs를 조립하며 관리형 효과 분류에도 지시 환경을 전달한다. result는 미봉인 검토 대기와 봉인 결과의 읽기 전용 반환을 구분하고, root 판단 전 새 입력 검토는 lifecycle이 별도로 검사한다. 실행 판단과 기존 정식 DB의 `VerificationExecution` 영수증은 `selective_verification/managed/execution.rs`가 검증한다. `verification_entrypoint/compact_wait.rs`는 압축 때문에 저장되지 않았음이 확인된 영수증만 잠금 없이 기다려 같은 실행의 사실을 이어 저장한다. 저장소 오류 분류·rollback 증명은 저장소 경계가, 최신 실제 Post·재개 권한·입력 재검증은 runner가 맡으며 보호 조건은 [05-13](05_read_before_path_that.md#guard-05-13)을 따른다. Application/domain은 파일을 읽거나 프로세스를 실행하지 않는다. |
| 진행 중 입력 검토 | `selective_verification/managed/input_review.rs`가 현재 루트·원래 주입·정확한 UserBoundary를 `VerificationInputReview`에 결속한다. 현재 판단은 새 입력을 검토하고 과거 수락은 당시 판단 직전 prefix에서 검증한다. v3 정정은 정확한 기존 검토·입력·배정의 대체 관계를 저장하며 다른 `changed`/미검토 입력과 원래 결과·봉인을 유지한다. `changed`는 새 작업 실행권 없이 실제 결과의 보고를 허용한다. [입력 검토 계약](verification-reuse.md#input-review-and-confirmed-no-commit)을 따른다. |
| 조회의 현재 실행 조건 | `selective_verification/managed/conditions.rs`가 기존 입력 검토·선행조건·철회·예약/봉인·현재 담당 판정을 같은 불변 기록에서 조합한다. 명시 `input_review::view_with_execution_conditions`와 실패 진단이 이를 소비하며 일반 run/result/current-view는 간단한 상태를 사용한다. `query_grants_execution:false`는 조회 자체의 비권한성을 뜻하며 실제 실행 직전의 최신 권한·입력/호스트 조건 검사를 대신하지 않는다. |
| 준비 거부의 상태·복구 안내 | `selective_verification/managed/diagnostics.rs`가 기존 prefix의 선택·정의 고정·현재 담당·실행 영수증을 순수 투영한다. `apps/ody-bootstrap/src/verification_entrypoint/diagnostics.rs`는 prepare/dispatch 준비 실패에 원래 오류와 같은 상태의 next-operation·현재 조회 argv를 연결하며 같은 의미 경계의 보호 명령 실행 상태(Pending/Executing/PartialOrUnknown) 검사를 따른다. 성공 시 추가 진단·입력 수집·저장을 하지 않는다. Stop 안내는 `StopInspection.next_operation`을 재사용하며 대기·종료 판정은 바꾸지 않는다. |
| 입력 검토의 통지·담당 대기 | `verification_entrypoint::input_review_reply`가 저장된 검토의 사실 통지를 만들고 `followup::input_review_notice`가 현재 root·원래 미봉인/미반환 담당을 검사한다. 기존 `followup_task` 본문은 깨움 신호이며 실행권이 아니다. `product_effect::verification_review_wait`는 기존 현재 담당 판정과 `input_review::worker_wait_state`로 미검토 대기를 분리하고 검토 완료가 먼저면 즉시 조회하게 한다. 실제 실행권·예약·봉인은 runner가 별도로 검사한다. |
| 사용자 철회의 기록·효과 차단 | domain의 `canonical_delegation/restriction.rs`는 제한 종류를, application의 `delegated_restriction_service.rs`는 실제 사용자 입력·현재 root·담당/시도에 결속한 state-neutral `DelegatedRestriction`의 검증·저장·누적 조회를 소유한다. Bootstrap의 `delegated_restriction_entrypoint.rs`가 설치 권위와 공식 기록/조회 argv를 조립한다. `codex_hook_entrypoint/withdrawal.rs`와 project-system의 `codex_hook/withdrawal.rs`는 같은 snapshot에서 직접 효과·PermissionRequest를 검사하고 `followup.rs`·`delegation_control.rs`는 저장된 사실 통지·명시적 중단 요청만 연결한다. 관리형 실행은 `managed/execution.rs`의 예약 검증과 `verification_entrypoint::with_prepared_execution_boundary`의 시작 직전 검증을 함께 사용한다. 파일 준비·압축 대기는 잠금 밖에서 수행하고 최신 담당·입력·종료·철회 확인과 단일 시작은 짧은 제어 잠금 안에서 수행한다. 원래 결과·실제 반환·종료는 기존 소유 경계를 유지하며 보호 조건은 [05-18](05_read_before_path_that.md#guard-05-18)을 따른다. |
| 계획·미확정 실행·오류 종료 | `control_boundary_service`의 공통 plan 검증이 정확한 Stage2 활성 근거·현재 root를 확인하고 `canonical_cycle_entrypoint::prepare_plan_append`가 시작 전에 같은 계약을 검사한다. 과거에 저장된 8→2·계획 재진입 근거의 판독은 보존하되 신규 역단계 쓰기는 domain의 `validate_forward_decision`과 commit의 `validate_new_progress`가 거절한다. `BashAdmissionStore::unresolved_operations_at_heads_except`와 `constrain_next_operation_from_snapshot`은 동일 의미 경계의 모든 보호 명령을 실행 전 대기·실행 중·결과 불명으로 구분한다. `terminal::close_unresolved_protected_effect`는 허용된 복구가 없는 결과 불명만 잠금·최신 근거 재확인 뒤 기존 문서 마감·실패 종료·History·해제로 연결한다. 저장 형식·원래 실패·정상 대기는 보존한다. 승인/정정은 `prepare_plan_decision`과 application snapshot 검증으로 실행 전에 준비한다. 별도 `operational_failure_service`의 raw 관측/control18 검토와 hook `operational_failure`의 실제 Stop이 XFT2/action34를 생성하며 domain/commit/close/History/catalog/manifest가 이를 판독한다. 원래 상태·실행·문서/부분 저장을 보존하고 기존 XFT1 의미는 유지한다. |
| 운영 장애의 검토 안내 | `apps/ody-bootstrap/src/operational_failure_entrypoint.rs`의 `review_context`가 같은 snapshot의 관측·현재 검토·pending boundary와 admission 제약을 받은 next-operation을 연결한다. `diagnostic`은 이미 읽은 결과로 활성/종료됨/읽기 불가를 구분하고 필요한 다음 행동을 설명한다. 조회·안내와 실제 append/Stop의 권한·효과·History/해제는 기존 소유 경계를 유지한다. |
| 운영상 오류 종료·설치 예약 | `apps/ody-bootstrap/src/codex_hook_entrypoint/operational_exit.rs`가 실제 root 장애·원래 입력/상태·raw 관측을 조립하고, `systems/project-system/src/project_codex_hooks/operational_exit.rs`가 독립 불변 journal과 association 읽기 장벽·잔여 영수증 정리를 소유한다. canonical/History 종료 증명과 운영 연결 해제를 분리한다. `project_codex_hooks/mutation_lock.rs`는 설치 변경의 프로세스 내 예약·OS lease·전용 표식을 관리하며 `end_idle_preparation`이 같은 잠금에서 중단된 Pending/TerminalPending을 확인한다. `project_codex_hooks/stop_request.rs`는 정확한 End를 DB·제어 잠금보다 먼저 독립 불변 파일로 접수한다. 각 새 효과 경계가 이 요청을 확인하고, `termination::bound_cycle_end_context`는 그 뒤 별도의 cycle control 잠금에서 종료 문맥을 재검증한다. 접수·실제 중단·정식 종료·History·해제를 구분한다. 새 Start의 원래 실행 충돌 검토·정확한 History 후처리·늦은 원래 관측과 정상 대기를 보존하는 조건은 [05-04](05_read_before_path_that.md#guard-05-04)가 소유한다. |
| 외부 호스트 기록 조회와 네 소비자 | `host_observation.rs`와 하위 `query/store/background/notice`가 한 실제 입력의 합산 전경 예산·부가 시도·불변 기록·변경 시 안내를 소유한다. `host_observation_process.rs`는 검증된 현재 실행파일의 읽기 helper를 직접 실행하고 기한/취소/pipe 회수만 맡는다. `host_observation_entrypoint.rs`와 `codex_app_server.rs`가 공개 Unix WebSocket의 전체 증명 또는 metadata+정확 turn의 페이지를 읽는다. `activity_trace/app_server`는 원래 사건 요청을 등록하고 관측 채널이 수집한다. `root_turn_recovery`·`recover_returns`·`followup`은 같은 `ObservationContext`를 공유하며 실제 native 반환을 먼저 소비한다. `recover_returns/prepared.rs`는 외부 조회를 제어 잠금 밖에서 준비하고 보호 실행 안에서 최신 head·입력·End·admission을 재검증한다. [05-09](05_read_before_path_that.md#guard-05-09)·[05-12](05_read_before_path_that.md#guard-05-12). |
| 훅 관측 공유 | `HookReadPhase`가 한 요청의 검증된 불변 snapshot과 `Rc<ObservationContext>`를 공유한다. 중첩 소비자도 같은 합산 조회 예산을 사용하며 native wait의 Pre/timeout과 Interrupt는 부가 IO를 시작하지 않는다. 제어 라우팅·root 연결·선택 변경 뒤에는 폐기하며 raw 마감·association·admission과 실행 직전 최신 head 검사는 별도로 유지한다. |
| 기존·선택 v1 반환 조립 | `verification result --input-json`과 `selective_verification/result.rs`가 저장된 주입·엄격한 관측·실제 선언 파일 바이트로 반환을 조립한다. 실행·정식 기록 추가·로그 수정은 하지 않으며 v2는 실제 실행 영수증을 사용한다. [입력과 한계](verification-reuse.md#result-assembly)를 따른다. |
| 부모 복구 턴의 정식 연결 | 공개 host 계보 관측, 실제 PreToolUse/Stop, 이전 formal root와 잠금 뒤 현재 head를 대조해 state-neutral `RootTurnRecovery`를 저장·재검증한다. 실제 사용자 입력과 cycle 전체 문서 마감 의도가 우선하며 연결은 실행 재개·반환 검토·완료가 아니다. [05-03](05_read_before_path_that.md#guard-05-03)을 따른다. |
| 정식 지시·반환·복구 | `systems/work-cycle/domain/src/canonical_delegation.rs`, `canonical_interruption.rs`, `canonical_recovery/`, 애플리케이션 위임/복구 서비스. 새 지시의 공통/역할 규칙 연결과 현재 argv는 `canonical_cycle_entrypoint.rs`가 조립한다. V4의 `key_information`은 cautions 삽입으로 전달되며 저장 필드만 남기면 누락된다. `selective_verification`은 root 준비 안내와 기존 검사 상태 안내를 구분한다. 기존 fields·known hash·references·원문 복원과 저장 codec은 유지한다. |
| 훅·권한·범위·실제 알림 | `systems/project-system/src/codex_hook.rs`, `codex_hook/`, `apps/ody-bootstrap/src/codex_hook_entrypoint.rs`와 같은 이름의 디렉터리. `codex_hook/shell_directory.rs`가 수신 workdir/host cwd와 명시 cd의 공통 해석을 제공하며 scope·효과·명시 쓰기·읽기·알림/과거 작업 관측이 소비한다. 수신 경로·현재 정규화 경로·실제 자식 프로세스 위치는 구별한다. 정적 도움말 분류는 `main.rs::is_help_request`를 CLI와 훅이 공유한다. `workspace_scope`의 명시적 거부 요약은 `CodexHookResponse::WithDenialSummary`와 `activity_trace`의 표시 경로가 소비하며 원래 제어 이유·추적 기록을 보존한다. `CodexHookNoticeKind`는 생산자가 표시 의미만 명시하며 `activity_trace::tool_notice_kind`가 실제 오류·거절을 우선한다. 위임/후속 위임의 정상 상태는 짧게 표시하고 원문은 기존 injection·상세 조회에 둔다. `document_sources`·`short_term_memory_entrypoint`의 문맥 보충은 표시 분류와 원래 제어를 유지한다. |
| 선택 원문의 단기기억 | `systems/project-system/src/short_term_memory.rs::MemoryStore`가 원문·content hash·entry/index와 소유 범위를, `short_term_memory/compaction.rs`가 미소비 목록·저장 순번·압축 묶음·검증된 페이지 읽기·출력 후 소비/정리와 부분 실패 복구를 소유한다. `apps/ody-bootstrap/src/short_term_memory_entrypoint.rs`는 실제 root/session/scope의 save 안내·CLI 영수증·작은 복원 argv·stdout write/flush 뒤 정리를 연결한다. 오케스트라는 작업 중 중요한 원문만 선별하고 PreCompact는 미소비 저장본들을 고정한다. 큰 본문은 현재 페이지 범위로 읽으며 새 저장 순번과 다른 소유자는 보존한다. 안내만으로 삭제하거나 새 모델 실행·압축 차단을 하지 않는다. |
| 진행 보고·정식 위임 대기 | `activity_trace/progress_report.rs::prepare_report_in_phase`가 기존 root 훅에서 첫 실제 거절→사건별 안내→단계 전환→새 근거가 있는 주기 보고를 연결한다. `progress_report/events.rs`는 승인·담당 대기 요청·명령 실행 중/결과·명시 오류와 같은 작업의 후속 결과를 구분한다. `RawEvidenceReadService::first_cycle_kind_matching`과 SQLite reader는 같은 호출의 첫 관측 한 행을 반환해 늦은 재전달을 새 재발로 세지 않게 한다. 정식 상태·실행권은 바꾸지 않는다. `prepare_blockage_report`의 성공 경로와 일반 콘텐츠의 사건 경로는 새 lock·DB 읽기를 하지 않는다. stdout 이후 안내 영수증과 기존 `app_server::collect_selected_items`의 실제 발언 수집을 구분한다. 단계 표시·마감 owner와 정식 위임 대기는 [05-09](05_read_before_path_that.md#guard-05-09)를 따른다. |
| 훅 오류 진단·원문 회수 | `codex_hook_entrypoint::case4_bash_post_diagnostic`가 효과 불명/Post 자체 오류의 상태·재실행 금지를 보존하고 큰 원래 응답만 일부와 호출 ID·참조로 전달한다. `retained_output::reference`는 token을 가린 전체 Ody 진단을 기존 actor/session/workspace에 결속해 원자적으로 보관한다. 기존 `output read`가 원문을 회수하며 보관 실패는 전체 직접 전달로 돌아간다. 일반 필수 문맥·원래 raw 관측·stdout 성공 영수증은 별도로 유지한다. |
| 로컬 설치·갱신 | `start.command`, 수신자용 `ody`, `systems/project-system/src/project_codex_hooks.rs` |
| 근거·영속 이력 | `systems/evidence-db/src/canonical_evidence/`, `project_history/`, `development_trace/`, `factory.rs` |
| 새 비공개 상태의 생성 권한 | canonical DB의 `SqliteCanonicalEvidenceStore::create_new`, history의 `schema::reserve_new_file`, report runtime의 `private_filesystem::{create_file, create_directory}`와 직접 소비자 `project_profile`·`content_addressed_report/filesystem_helpers`, 실제 훅의 `cycle_create_entrypoint::prepare_empty_cycle`. 보고서의 `stage9::materialize_reporter_handoff`·`code_supplement::{publish, create_supplement_directory}`·`server_lifecycle::{write_state, ensure_server_directory}`도 각각 새 파일·폴더 생성 옵션을 소유한다. 새 객체의 생성 권한과 기존 객체 보존은 [05-16](05_read_before_path_that.md#guard-05-16-private-state-files)을 따른다. |
| 보고 준비·원본 근거 접근 | `apps/ody-bootstrap/src/project_report_entrypoint/`, 실행 계층의 `project_cycle_catalog_reader/`와 `project_report_runtime.rs`. 재진입 V5는 검증 근거·전환·보고 시도를 결속한다. V6는 유효 FAIL/UNRUN의 `AcceptedIncompleteForReport` 판단과 정확한 Stage8 기준점을 사용한다. domain의 결과/판단 대응을 application의 실제 반환·권위 검증에 결합하고 close proof·catalog·계층·manifest·토큰이 같은 근거를 소비한다. 공통 `project_cycle_catalog_reader::stage8_check_matrix`는 정확한 재시도 전환으로 넘긴 과거 비정형 반환만 표 없음으로 소비하고 원문을 보존한다. 유효 표와 채택 결과의 영수증 검증은 유지하며 catalog·계층·보고 담당 주입이 같은 판정을 사용한다. V7은 Stage8이 없는 실제 부분 수행 근거와 `PARTIAL_REPORT_CUTOFF_PREFIX_SHA256`를 사용한다. 보고 완료와 개발 Failed/Incomplete를 구별하며 기존 V1~V6·원문·발행물은 유지한다. |
| 보고 재발행 이력 | application의 `project_history_publication_service.rs`는 canonical prefix와 전환의 정확한 참조를 대조해 `ReportRevisionOpened`를 연결한다. evidence-db의 `project_history/schema.rs`·`sqlite_project_history_store.rs`는 첫 재진입 쓰기에서만 History v2를 한 트랜잭션으로 적용하고 같은 싸이클의 새 발행과 이전 발행/입력을 보존한다. 읽기만으로 스키마를 바꾸지 않으며 종료 준비·완료 이력은 다시 열지 않는다. |
| 사용량과 실행 구간 설명 | `services/operational_token_usage_service.rs`의 `OperationalSelectedTokenScope::with_canonical_context`가 이미 검증된 prefix를 한 번 순회해 root별 근거 문맥을 파생한다. report runtime의 `project_cycle_catalog_reader/token_attribution`과 `operational_token_usage_json/scoped.rs`가 선택 범위/JSON을 연결하고 웹 `app.js::renderTokenPart`가 시작 원인·기록 범위·미확인을 표시한다. 표시 문맥은 선택 binding·토큰 합산과 분리되며 별도 DB/호스트 조회를 만들지 않는다. |
| HTML 표시 | `systems/report-frontend/src/renderer/`, `systems/report-frontend/web/` |

정식 DB·이력·원본 추적·발행 파일·연결 상태는 별개의 영속 자원이다. 저장 순서·정확한 재조회·같은 입력의 재생을 보존한다. 숨은 단일 트랜잭션으로 취급하거나 뒤 영수증의 실패를 이유로 효과 불명 실행을 반복하지 않는다.

공통 문서·등록 스킬·도구 경로의 읽기/실행 분류는 `systems/project-system/src/codex_hook/workspace_scope.rs`와 `codex_hook/product_effect.rs`가 담당한다. 두 경로는 같은 실제 도구 식별·shell/env 해석을 사용하고 cwd·argv·명시 환경을 앱 계층의 현재 담당·Stage 권한과 결합한다. 입력 수집의 실행파일 보호와 현재 검증 담당의 선언 runtime 예외는 각각 `verification_executable`·`Scope::execution_tool`이 구분한다. 스킬 패키지·언어/설치 위치 독립적인 실행 도구·환경/인수·redirect의 구분과 거절 경계는 [05-05](05_read_before_path_that.md#guard-05-05)를 따른다.

`workspace_scope::Scope::command`는 직접 shell 입력과 관리형 literal argv에 같은 경로 계약을 적용한다. 실제 interpreter의 프로그램 선택 위치와 그 뒤의 명시 JSON 데이터를 구분하며 Python stdin `-`도 처리한다. raw argv의 의미나 임의 프로그램 내부 파일 효과를 추론하는 sandbox는 아니다.

일반 파일 복사의 원본/실제 목적지 판정은 `workspace_scope/copy_paths.rs`가 맡는다. 제품 아홉 문서의 정확한 읽기 경로는 `product_effect::exact_project_document_read_path`가 정의하고 `management_git_read`와 공통 읽기 분류가 소비한다. 새 종료와 목록의 작업명은 domain `cycle_prompt::stored_task_description`을 공유하며, application `close_stream_validation`은 과거 종료의 원래 알고리즘·언어별 빈 설명을 별도로 대조한다. 표시·조회 함수가 신규 실행이나 저장 변경 권위를 부여하지 않는다.

코드 변경 근거는 `apps/ody-bootstrap/src/code_evidence_entrypoint.rs`의 capture/seal 진입점과 `systems/work-cycle/application/src/services/code_change_evidence.rs`를 거친다. 프로그램이 최초 before와 실제 after를 비교해 `CodeChangeEvidence`를 저장하고, 담당은 이유와 저장 참조를 반환한다. 수락·진단·재생·보고는 저장된 지시의 버전과 같은 근거를 소비한다. CLI `code-evidence read`는 `inspect`를 통해 원래 capture의 존재·크기·hash 또는 봉인된 diff를 구분해 조회하며, 프로그램 소비자의 기존 봉인 전용 `read`와 정형 반환 수락은 유지한다. 첫 원본·시도·반환 전 기준점·저장 표현·과거 보완의 보호 계약은 [05-11](05_read_before_path_that.md#guard-05-11)·[05-15](05_read_before_path_that.md#guard-05-15), 공통 capture/seal·실패 반환·읽기 순서는 [운영 스킬의 Code evidence](../skills/ody_skills/SKILL.md#code-evidence)가 소유한다. 역할별 범위·반환 버전은 [Code](sub_agent/code/starter.md)·[Correction](sub_agent/correction/starter.md)에 남는다.

보고 담당은 파생 설명을 제공한다. 구조화된 파일 변경·검수 지적·검사 행렬·정확한 원본 참조와 실제 근거는 별도로 열람할 수 있어야 한다. 발행·서버 준비·HTTP 응답·브라우저의 정상 표시는 서로 다른 사실이다. 제공자가 관측한 토큰 합계는 별도의 읽기 전용 정보이며 발행·종료를 제어하지 않는다.

검증 지시 생성과 필수 [Test starter](sub_agent/test/starter.md)는 공통 실행 계약을 전달하고, 승인된 브라우저 검사에만 브라우저 참조 문서를 연결한다. 공통/조건부 입력과 저장 지시 호환의 보호는 [05-10](05_read_before_path_that.md#guard-05-10)이 소유한다.



수신자 소스의 유지보수에서도 다음 경계를 구분한다. `project_profile::connect_project`는 전달받은 프로젝트 이름을 사용하고, `automatic_project_state_root`는 실제 제품 루트의 폴더 이름을 사용하므로 두 경로가 하나의 이름 권위를 공유한다고 가정하지 않는다. `systems/project-system/`의 연동 모듈은 Codex에 의존하며, `project_codex_hooks`는 `CanonicalEvidenceStoreFactory`로 근거 DB를 직접 연다. 보고 자료의 `xavi-project-report-data-v1` 등 기존 식별자는 표시 이름과 구분하고 저장 호환성을 보존한다. 이 설명은 해당 구조를 자동으로 개편하라는 지시가 아니다. 변경 전에 [보호 동작](05_read_before_path_that.md)을 읽고 관련 Case를 등록한다.
