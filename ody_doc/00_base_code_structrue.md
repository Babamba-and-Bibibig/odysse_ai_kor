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

훅·작업싸이클·보고서 제공은 Ody 내부 구성이다. 제품에 관한 보고서·검사 실행 기록도 Ody가 소유한다. 접근 제한을 피하려고 Ody 자료를 `project/`에 복사하지 않는다. 유지보수에서는 진행 중 제품을 조사·실행·수정하거나 하위 담당을 사용하지 않는다. 작업싸이클에서는 승인된 제품 루트에서만 프로그램 작업을 하고 기존 Ody 제어·보고 명령을 사용한다.

의미·범위·채택은 AI가 판단한다. Ody는 정형 계약을 검사하고 실제 제출·관측 사실을 기록한다. 관측 저장이 실행 권한을 만들지 않는다. 원본 근거는 파생 설명·HTML보다 우선한다.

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

일반 흐름은 사용자 입력 → 입력 훅/접수 → 정식 요청과 현재 동작 → 루트의 명시적 계획/판단 → 보호 명령 → Stage 4~9 위임·실제 반환 검토 → 보고서 발행 → Stage 10 FinalClose → 실제 루트 Stop/이력 결속 → 사용자 종료와 연결 해제다. 각각은 별개의 사건과 영수증이다.

최초 설치는 사용자 환경의 `.xavi/` 상태와 `.codex/` 훅 설정을 생성한다. 이 자료는 소스 자산이 아니다. 기존 저장·실행 관문 이름은 호환 계약으로 유지한다. `start.command`는 필수 도구·소스·출력 경로를 확인하고 사용자 PC에서 `cargo build --release --locked`를 실행한 뒤 기존 설치 계획·적용·상태 조회 경로를 사용한다. Rust 1.88 이상과 C 컴파일러 등 필요한 OS 도구는 사용자가 준비한다. 사전 빌드 실행파일·도구체인을 공급하거나 자동 설치하지 않는다. 빌드 실패 시 설치 설정을 바꾸지 않으며 배포자의 신원·DB를 가져오지 않는다. 설치 영수증·고정 실행 관문·실행파일 갱신·실제 호스트 적재를 구분한다.

## 필요할 때 읽는 상세

| 변경 영역 | 직접 관련 소스 |
| --- | --- |
| 현재 동작과 허용 선택 | `systems/work-cycle/application/src/services/next_operation_service.rs`와 같은 이름의 디렉터리, `apps/ody-bootstrap/src/next_operation_renderer.rs` |
| 정식 지시·반환·복구 | `systems/work-cycle/domain/src/canonical_delegation.rs`, `canonical_interruption.rs`, `canonical_recovery/`, 애플리케이션 위임/복구 서비스 |
| 훅·권한·범위·실제 알림 | `systems/project-system/src/codex_hook.rs`, `codex_hook/`, `apps/ody-bootstrap/src/codex_hook_entrypoint.rs`와 같은 이름의 디렉터리 |
| 로컬 설치·갱신 | `start.command`, `distribution/preserve.py`, `systems/project-system/src/project_codex_hooks.rs` |
| 근거·영속 이력 | `systems/evidence-db/src/canonical_evidence/`, `project_history/`, `development_trace/`, `factory.rs` |
| 보고 준비·원본 근거 접근 | `apps/ody-bootstrap/src/project_report_entrypoint/`, 실행 계층의 `project_cycle_catalog_reader/`와 `project_report_runtime.rs` |
| HTML 표시 | `systems/report-frontend/src/renderer/`, `systems/report-frontend/web/` |

정식 DB·이력·원본 추적·발행 파일·연결 상태는 별개의 영속 자원이다. 저장 순서·정확한 재조회·같은 입력의 재생을 보존한다. 숨은 단일 트랜잭션으로 취급하거나 뒤 영수증의 실패를 이유로 효과 불명 실행을 반복하지 않는다.

보고 담당은 파생 설명을 제공한다. 구조화된 파일 변경·검수 지적·검사 행렬·정확한 원본 참조와 실제 근거는 별도로 열람할 수 있어야 한다. 발행·서버 준비·HTTP 응답·브라우저의 정상 표시는 서로 다른 사실이다. 제공자가 관측한 토큰 합계는 별도의 읽기 전용 정보이며 발행·종료를 제어하지 않는다.

현재 구조에는 모든 수동/자동 경로의 프로젝트 이름 권위 미통합, 제공자에 독립적인 연동 경계의 미완성, 일부 외부 어댑터의 구체 DB 생성, 표시 타입에 남은 기술·과거 명칭이 있다. 이 설명은 자동 개편 지시가 아니다. 변경 전에 [보호 동작](05_read_before_path_that.md)을 읽고 관련 Case를 등록한다.
