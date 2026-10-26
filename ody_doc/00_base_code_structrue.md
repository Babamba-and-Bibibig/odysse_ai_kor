# Ody 구조와 소유 경계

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

### 데이터 권위와 실행

싸이클별 정식 DB는 원본·행동·전후 상태·해시를 추가만 가능한 기록으로 보존하고 재생으로 현재 상태를 만든다. 프로젝트 이력은 프로젝트·세션·싸이클·구간·발행·종료의 영속 순서와 정확한 연결을 보존한다. 원본 추적은 실제 관측과 원본/호출 관계를 저장하지만 단계 전이 권위가 아니다. 단기기억 파일은 보조 수단이며 정식 상태나 실제 반환을 대신하지 않는다.

한 세션은 여러 싸이클에 참여할 수 있고 한 싸이클은 여러 세션에 걸칠 수 있다. 구간은 실제 인계이며 새 사용자 과제가 아니다. 시각·폴더명 대신 영속 순서와 정확한 기록 연결을 사용한다. 재생의 원래 세션·턴과 늦은 반환의 원래 시도 소속을 보존한다.

정상 흐름은 사용자 입력 → 훅/접수와 실제 프로젝트 starter 소비 → 정식 요청·현재 동작 → root 계획/판단 → 보호 명령 → Stage4~9 위임·실제 반환 검토 → 발행 → 필요한 프로젝트 문서 마감 → Stage10 FinalClose·고정 최종 전달 → 실제 root Stop → History kind7/8 결속 → 자동 연결 해제다. 추가 종료 표식은 필요 없다. [치명적 오류 예외](01_full_implementation_plan.md)에 해당하면 실제 현재 formal root Stop의 실패 종료가 원래 미완료·실패 근거와 필요한 프로젝트 문서 마감·이력 결속·해제를 처리한다. 각각 별개 사건·영수증이며 정상 대기·복구 가능한 오류·단순 timeout은 임의 종료 권한이 아니다.

최초 설치는 사용자 환경의 `.xavi/` 상태와 `.codex/` 훅 설정을 생성한다. 이 자료는 소스 자산이 아니다. 기존 저장·실행 관문 이름은 호환 계약으로 유지한다. `start.command`는 필수 도구·소스·출력 경로를 확인하고 사용자 PC에서 `cargo build --release --locked`를 실행한 뒤 기존 설치 계획·적용·상태 조회 경로를 사용한다. Rust 1.88 이상과 C 컴파일러 등 필요한 OS 도구는 사용자가 준비한다. 사전 빌드 실행파일·도구체인을 공급하거나 자동 설치하지 않는다. 빌드 실패 시 설치 설정을 바꾸지 않으며 배포자의 신원·DB를 가져오지 않는다. 설치 영수증·고정 실행 관문·실행파일 갱신·실제 호스트 적재를 구분한다.

수신자용 루트 `ody`는 Python 표준 라이브러리 기반 업데이트 도구다. 기본 `./ody update`는 Ody 소스·패키지 설정만 갱신하고 프로젝트 전체와 Ody Markdown 문서를 보존한다. `-project_doc`·`-ody_doc`을 명시했을 때만 해당 기본 문서를 백업 후 베어본으로 초기화한다. 공식 같은 언어 원격·manifest 검증, 선택 파일 적용, 비공개 백업·중단 복구와 기존 설치의 정식 payload 갱신을 담당하며 AI 호출·최초 설치·프로젝트 초기화는 하지 않는다. 선택 범위와 보호 규칙은 [05-16](05_read_before_path_that.md#guard-05-16-update)을 따른다. 공개 자료의 값 비공개 개인정보 검사와 게시 차단 규칙은 [배포 개인정보 검사](05_read_before_path_that.md#guard-05-16-privacy)를 따른다.

스킬·MCP는 Codex의 기본 확장을 사용한다. [skills/link.py](../skills/link.py)는 `skills/<name>/SKILL.md`가 있는 폴더를 표준 `.agents/skills/<name>`에 연결하며 기존 항목과 공유 디렉터리 연결을 보존한다. `start.command`는 빌드 성공 뒤 이를 실행한다. 개인 스킬·MCP 설정·인증은 공개 배포에 포함하지 않으며 갱신 때 보존한다. 표준 등록은 [스킬 안내](../skills/README.md), 작업싸이클 운용은 [ody-job-cycle](../skills/ody_skills/SKILL.md)을 따른다. 별도 로더·레지스트리는 두지 않는다. 필수 Ody 시작·마감은 루트 [starter](../starter.md#문서와-시작)·[ender](../ender.md)가 직접 소유한다. [ody-maintenance-docs](../skills/ody-maintenance-docs/SKILL.md)는 Case 정리·이관·계획 통합·참조 정비의 상세 작업을 맡으며 제품 문서는 관리하지 않는다.

작업싸이클에서 Ody 문서는 읽기 전용이다. 현재 root가 `ody_doc/03_defects_and_cases.md`의 기존 내용을 보존하며 문제점만 추가하는 patch만 예외다. 기존 Case 수정·삭제·상태 변경·다른 Ody 문서·이력·별도 계획·혼합 경로·alias는 예외가 아니다.

`project_documents`는 정확한 `project/doc/` 아홉 문서를 다루고 본문 판단·갱신은 오케스트라가 수행한다. 시작 영수증은 cycle별이며 구형 영수증은 원래 cycle에서만 호환한다. 마감은 원래 종료 의도·owner·head를 보존하고 현재 ender 본문을 전달하며 아홉 파일의 판정·이유·해시와 02 실제 갱신을 확인한다. 새 입력이나 늦은 head만으로 최초 문서 비교 기준을 덮지 않으며 새 head/owner에는 새 검토가 필요하다. `requests`는 계보의 실제 입력을 순서대로 모아 원문별 마감 보충/종료 후 독립 요청 판단을 요구한다. `context_delivery`는 stdout 성공 영수증이 있는 같은 session/head/ender/압축 경계에서만 본문을 참조로 줄인다. 원문 저장이나 hash 일치는 모델의 실제 읽기 증거가 아니다. 명시 `project-docs status`는 전문을 다시 제공하며 본문/head 변경·새 session·압축 뒤에는 실제 재읽기가 필요하다. 이후 파일 변경은 완료를 무효화하고 문서 완료 자체는 FinalClose가 아니다. 저장된 pending이 있으면 문서 폴더 전체 유실도 미설정으로 취급하지 않는다. 마감 표시는 기존 prefix·owner/head·superseded·현재 파일 해시의 읽기 전용 투영이며 소유권을 인계하거나 영수증을 만들지 않는다. 수락·시작·도구·주기 알림은 제품 작업 중단, 마감 중·오류·재검토, 문서 완료 후 실제 Stop 대기를 구분하고 이전 Stage를 이력으로 표시한다. 별도 마감 턴의 관측·보고 자격은 정식 root 연결이나 제품 실행권이 아니다. 실제 Stop·History 결속·정확한 연결 해제 뒤에만 미처리 독립 요청을 호스트 후속 문맥으로 전달한다. 출력 실패는 원래 TerminalBound·root 신원·Unbound·미전달 영수증으로 복구하며 인용된 제어 표식은 새 사용자 승인이 아니다. 전달은 업무 완료·종료된 싸이클 재개·새 제품 실행 권한이 아니다. [05-19](05_read_before_path_that.md#guard-05-19)를 따른다.

일반모드·작업싸이클 모드 모두 원래 저장 위치의 Ody DB에서 현재·과거·종료된 싸이클의 저장 원문을 읽을 수 있다. 에이전트의 직접 DB·sidecar 쓰기는 금지하며 원장 변경은 Ody의 정식 저장·admission 경로가 소유한다. 조회는 종료된 싸이클의 재개나 현재 단계·담당의 실행 권한을 만들지 않는다.

`project_shell_command_prefix`는 프로젝트 프로그램 명령용이다. 공통 문서·지시·근거는 제공된 절대 경로로 읽고, 공식 Ody 제어·capture/seal은 제공된 실행파일·argv의 단독 명령으로 제출한다. actionable의 `argv`·`argv_bindings`를 직접 사용하며 full의 별도 `inline_input`과 혼동하지 않는다. prompt reference의 경로·hash·길이는 도구 결과 객체에서 그대로 재사용한다.

현재 actionable의 공식 실행파일이 제공하는 `assist`는 이미 관측한 JSON의 선택·분할·조립·형식 확인만 수행한다. [보조 도구 지침](../skills/ody_skills/references/assistance.md)과 [검사 선택 지침](../skills/ody_skills/references/verification-selection.md)을 필요할 때 읽는다. 의미 판단·실행 승인·원장 쓰기를 대신하지 않는다. 긴 훅 응답의 `output read`는 같은 호출의 Ody 원문을 작업공간·세션·에이전트와 해시에 결속해 복구하며 임의 임시 경로나 새 상태 조회를 대신하지 않는다.

반복 도구의 코드·지침·상태 위치는 [tools 안내](../systems/README.md)를 따른다. Codex 공용 리셋 보고는 명시적으로 켠 경우에만 실제 루트 활동에서 시간당 한 번 조회한다. 기존 제어·모델 문맥·표시를 보존하고 `systemMessage` 뒤에 한 줄을 추가한다. 미사용 중 조회·상주 감시·예약 모델 호출은 하지 않는다.

## 필요할 때 읽는 상세

| 변경 영역 | 직접 관련 소스 |
| --- | --- |
| 현재 동작과 허용 선택 | `systems/work-cycle/application/src/services/next_operation_service.rs`와 같은 이름의 디렉터리, `apps/ody-bootstrap/src/next_operation_renderer.rs` |
| 검사별 근거와 선택 실행 | `systems/work-cycle/application/src/services/selective_verification.rs`와 `selective_verification/managed.rs`. 전체 목록·현재 승인·직접 PASS·변경 검토·이후 FAIL·실행 순서를 검증하며 Adopt/Execute에 같은 재사용 조건을 적용한다. dispatch·현재 보기·판단/replay·Stage9/HTML이 같은 근거를 소비한다. ReturnProof는 재사용 차단 근거이지 PASS 채택 권위가 아니다. [선택 검증과 제품 검증기 적용](verification-reuse.md)을 따른다. |
| 실제 검증 입력·실행·반환 | `systems/project-system/src/verification_inputs.rs`가 실제 의존 입력을 산출하고 `apps/ody-bootstrap/src/verification_entrypoint.rs`가 prepare/run/status/result/review-inputs를 조립한다. 실행 판단과 기존 정식 DB의 `VerificationExecution` 영수증은 `selective_verification/managed/execution.rs`가 검증한다. Application/domain은 파일을 읽거나 프로세스를 실행하지 않는다. |
| 진행 중 입력 검토 | `selective_verification/managed/input_review.rs`가 현재 루트·원래 주입·정확한 UserBoundary를 `VerificationInputReview`에 결속한다. 현재 판단은 새 입력을 검토하고 과거 수락은 당시 판단 직전 prefix에서 검증한다. [입력 검토 계약](verification-reuse.md#input-review-and-confirmed-no-commit)을 따른다. |
| 훅 관측 공유 | `HookReadPhase`가 한 요청의 명시적 관측 구간에서 검증된 불변 snapshot을 공유한다. 제어 라우팅·root 연결·선택 변경 뒤에는 폐기하며 raw 마감·association·admission과 실행 직전 최신 head 검사는 별도로 유지한다. |
| 기존·선택 v1 반환 조립 | `verification result --input-json`과 `selective_verification/result.rs`가 저장된 주입·엄격한 관측·실제 선언 파일 바이트로 반환을 조립한다. 실행·정식 기록 추가·로그 수정은 하지 않으며 v2는 실제 실행 영수증을 사용한다. [입력과 한계](verification-reuse.md#result-assembly)를 따른다. |
| 부모 복구 턴의 정식 연결 | 공개 host 계보 관측, 실제 PreToolUse/Stop, 이전 formal root와 잠금 뒤 현재 head를 대조해 state-neutral `RootTurnRecovery`를 저장·재검증한다. 실제 사용자 입력과 cycle 전체 문서 마감 의도가 우선하며 연결은 실행 재개·반환 검토·완료가 아니다. [05-03](05_read_before_path_that.md#guard-05-03)을 따른다. |
| 정식 지시·반환·복구 | `systems/work-cycle/domain/src/canonical_delegation.rs`, `canonical_interruption.rs`, `canonical_recovery/`, 애플리케이션 위임/복구 서비스 |
| 훅·권한·범위·실제 알림 | `systems/project-system/src/codex_hook.rs`, `codex_hook/`, `apps/ody-bootstrap/src/codex_hook_entrypoint.rs`와 같은 이름의 디렉터리 |
| 진행 보고·정식 위임 대기 | `activity_trace/progress_report.rs`, `delegation_control::wait_input`; 새 정식 상태·미전달 실제 결과와 실제 Post 확인을 구분하며 [05-09](05_read_before_path_that.md#guard-05-09)를 따른다. |
| 로컬 설치·갱신 | `start.command`, 수신자용 `ody`, `distribution/preserve.py`, `systems/project-system/src/project_codex_hooks.rs` |
| 근거·영속 이력 | `systems/evidence-db/src/canonical_evidence/`, `project_history/`, `development_trace/`, `factory.rs` |
| 보고 준비·원본 근거 접근 | `apps/ody-bootstrap/src/project_report_entrypoint/`, 실행 계층의 `project_cycle_catalog_reader/`와 `project_report_runtime.rs` |
| HTML 표시 | `systems/report-frontend/src/renderer/`, `systems/report-frontend/web/` |

정식 DB·이력·원본 추적·발행 파일·연결 상태는 별개의 영속 자원이다. 저장 순서·정확한 재조회·같은 입력의 재생을 보존한다. 숨은 단일 트랜잭션으로 취급하거나 뒤 영수증의 실패를 이유로 효과 불명 실행을 반복하지 않는다.

설치된 Codex 스킬의 읽기 예외는 등록 위치의 실제 `SKILL.md`와 해석된 패키지 경계를 기준으로 같은 스킬의 문서·참조·메타정보에만 적용한다. 패키지 밖 symlink, 쓰기·실행·redirect와 외부 링크를 따라가는 검색 옵션은 포함하지 않는다. 등록 스킬 폴더 자체의 symlink와 제품 내부 일반 검색은 기존 경계를 따른다.

호스트 CARGO_HOME 또는 HOME/.cargo/bin의 정확한 cargo 진입점은 실행 도구로 구분하되 명령 이름·인수의 효과와 현재 담당·Stage 권한을 계속 검사한다. rustup 직접 호출·임의 alias·일반 파일 읽기/쓰기까지 예외를 넓히지 않는다. Python의 값 없는 선행 `-B` 뒤 `-c`는 같은 인라인 명령으로 식별하지만 모듈·스크립트·`--` 뒤의 `-c`는 데이터 예외를 열지 않는다. 실제 경로·cwd·실행파일 검사는 유지한다.

새 Stage 5/7 코드 변경 지시는 `XAVI_STAGE_CODE_CHANGE_SET_CONTRACT_V3`를 사용한다. 현재 담당은 실제 지시의 정확한 capture/seal argv를 사용한다. 첫 수정 전에 `{path,intent:modify|create|delete}`로 최초 존재 의도를 명시한다. modify/delete는 기존 파일을, create는 부재를 요구하며 구형 문자열 입력은 기존 파일 수정으로 처리한다. 경로는 `BootstrapRoot/project` 기준이고 `project/`를 다시 붙이지 않는다. 응답의 `resolved_path`·`exists`·최초 before의 `sha256`을 확인한다. 명시적 패치·파일 쓰기 대상은 편집 전에 같은 injection/binding의 첫 before와 대조한다. 프로그램은 실제 바이트 또는 부재를 보존하고 최초 before와 실제 after에서 해시·변경 종류·전체 diff를 계산하여 상태를 바꾸지 않는 `CodeChangeEvidence`로 저장한다. AI는 파일별 이유와 짧은 저장 참조를 반환하며 파일 본문이나 hunk를 전사하지 않는다. 반복 capture와 실행된 후속 수정도 최초 before를 교체하지 않는다. 임의 프로그램 내부 쓰기나 외부 동시 쓰기를 자동 추적하지 않으며 누락 원본을 현재 파일이나 HEAD로 복원하지 않는다. 최초 before와 과거 V3 지시 계약은 유지한다. 새 code-evidence.v2는 UTF-8 또는 표준 Base64로 원문을 저장하고 과거 v1 hex도 엄격히 읽는다. 부재와 빈 파일을 구분하고 표현 혼용·스키마 불일치를 거절하며 기존 DB를 재작성하지 않는다. raw 본문도 UTF-8·Base64·과거 json_bytes를 원래 바이트로 복원한 뒤 필터링한다. 같은 과거 이벤트의 표현만 바뀐 재전달은 복원 바이트와 인코딩 외 메타데이터 전체가 같을 때만 기존 표현으로 대조한다.

저장된 지시가 V1/V2/V3 해석 버전을 선택하며 수락·진단·재생·보고는 같은 근거를 해석한다. 최초 반환의 binding과 후속 반환의 실제 Pre 연결, 정확한 원본·해시·순서·싸이클·시도·반환 이전 seal을 검증한다. 나중의 seal은 과거 반환 기준점을 바꾸지 않는다. `code-evidence read`는 목록·이유·해시를 제공하고 `--path`는 실제 hunk를 제공한다. 참조 형식이나 해시 일치는 의미 검수를 대신하지 않는다. 누락 before나 외부 동시 편집의 작성자를 현재 작업 트리로 추정하지 않는다.

과거 V1/V2 지시·반환·해시·재생을 보존한다. 파일별 목록과 바이너리·줄 표현 한계를 유지하고 새 V3는 텍스트 분량 때문에 diff를 생략하지 않는다. Stage9 입력은 snapshot 바이트를 중복 전달하지 않고 기존 V4 요약 계약을 유지하며 최종 manifest와 진행 조회는 같은 저장 근거를 사용한다.

과거 누락은 연결 해제 상태의 Ody 유지보수에서 종료된 싸이클에 `report supplement-code`로 별도 보완할 수 있다. 정확한 원래 반환의 전후 해시에 맞는 바이트만 검증하여 완성 파일을 원자적으로 추가하고 다른 내용의 덮어쓰기는 거절한다. 조회 때 다시 검증하고 실제 삭제·추가 줄을 별도로 표시한다. 원래 누락 사유·반환·판정·불변 게시본은 보존하며 보완의 부재나 불일치를 재게시 또는 성공 근거로 바꾸지 않는다.

보고 담당은 파생 설명을 제공한다. 구조화된 파일 변경·검수 지적·검사 행렬·정확한 원본 참조와 실제 근거는 별도로 열람할 수 있어야 한다. 발행·서버 준비·HTTP 응답·브라우저의 정상 표시는 서로 다른 사실이다. 제공자가 관측한 토큰 합계는 별도의 읽기 전용 정보이며 발행·종료를 제어하지 않는다.

검증 공통 지시는 필수 실패 중단·FAIL/UNRUN·권한·근거·실시간 검수·EOF·시간 만료 금지를 유지한다. 승인된 작업에 브라우저 검증이 포함될 때만 BootstrapRoot의 `skills/ody_skills/references/browser-verification.md`를 읽어 준비·driver·target·캡처·연결 상세를 적용한다. 자동 지시와 필수 Test starter의 읽기 범위를 함께 맞추고 저장된 지시·해시·재생 자료는 변경하지 않는다.

배포 번역 입력은 변경된 문구뿐 아니라 영어 Rust 후보의 미변경·부분 번역 누락도 원문과 모든 사용 문맥에 연결한다. 파일별 override는 전체 문자열에 일치하지만 공통 사전 fallback은 부분 치환이므로 `preserved`·언어값 `null`도 최종 언어 검사를 통과해야 한다. 정확한 기계 계약·원문·fixture의 한국어 보존은 `literal_preservations`의 이유와 모든 사용 문맥을 `en.preserved.json`에 결속하고 원문 전체를 유지한다. 문구·문맥이 바뀌면 예외를 재검토하며 파일 전체나 test 선언 뒤를 면제하지 않는다. `render_source`를 누락 발견과 생성에 함께 사용하고 `validate_outputs`의 Rust 구조·최종 영어 리터럴 검사와 `check_frontend.cjs`의 JavaScript 구조·언어 검사를 응답 적용·review/resume·저장 후보의 게시 전 읽기에도 유지한다. `validate_outputs`는 실제 선택한 언어 목록을 `check_frontend.cjs`에 전달하며 단일 언어 게시·재시도에서도 해당 후보를 검사한다. 현재 `check_changed_outputs`는 Rust 빌드 입력이 바뀐 후보에 release 빌드와 `cargo test --locked --workspace`를 실행한다. 이는 현재 자동 검사 연결의 설명이며 새 수정 검증에 기존 테스트 코드를 재사용할 권한이 아니다. 새 수정은 [새 검증 코드 원칙](05_read_before_path_that.md#fresh-verification)에 따라 확인하며 자동 검사 연결 변경에는 별도 코드 수정·검증이 필요하다. `review_release.py`가 바뀌면 출력이 같은 후보도 새 Rust 검사를 거친다. 격리 후보의 명령별 결과를 저장하고 첫 실패에서 준비 완료를 차단하며, 재사용 조건을 충족한 미변경 후보만 재사용하고 실제 제품 `project/`는 workspace에서 제외한다. 검사 통과만으로 보존의 의미적 타당성이나 외부 PC의 실제 알림 인수를 증명하지 않는다.

현재 구조에는 모든 수동/자동 경로의 프로젝트 이름 권위 미통합, 제공자에 독립적인 연동 경계의 미완성, 일부 외부 어댑터의 구체 DB 생성, 표시 타입에 남은 기술·과거 명칭이 있다. 이 설명은 자동 개편 지시가 아니다. 변경 전에 [보호 동작](05_read_before_path_that.md)을 읽고 관련 Case를 등록한다.
