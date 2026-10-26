# Stage 8의 검사별 근거와 선택 실행

이 문서는 선택 검증과 별도 제품 검증기 적용을 설명한다. 종료 코드가 전체 검사 판정을 나타내는 로컬 검증에는 `ody.stage8-work-request.v2`를 사용한다. root가 정의·전체 필수 목록·선택을 제출하고 Ody가 실제 입력을 산출해 계획·실행 직전에 대조한다. 기존 v1/자유형 입력·과거 V1/V2 CHECK 반환은 보존하지만 **v2를 선택한 싸이클은 문자열/v1/다른 스키마로 보호를 해제할 수 없다.** 엔진 업데이트는 제품 검증기를 자동 수정하지 않는다. 운영 권한·단계·기본 완료와 치명적 오류 예외·마감은 [WORKFLOW.md](../WORKFLOW.md), 공통 보호는 [05-09](05_read_before_path_that.md#guard-05-09)·[05-10](05_read_before_path_that.md#guard-05-10)·[05-12](05_read_before_path_that.md#guard-05-12)를 따른다.

새 수정의 테스트·검증 코드는 매번 새로 작성하고 이전 테스트 코드의 복사·재사용·재실행이나 과거 PASS로 이번 검증을 대신하지 않는다. 기대 결과는 사용자 요구·승인된 수용 조건·이번 원본 사건에서 도출한다. 아래 Adopt/Execute와 과거 driver·제품 적용 설명은 저장 호환 기능을 설명하며 이 원칙을 덮지 않는다. [새 검증 코드 원칙](05_read_before_path_that.md#fresh-verification)을 따른다.

## v2 입력과 실제 실행

새 요청은 `schema`, `current_task`, `change_summary`, `definition`, `selections`, `execution_order`를 갖는다. `verification_evidence_files`와 기존 `runtime_paths`는 선택 사항이다. `definition.version`은 리터럴 argv만 쓰는 1 또는 [시도별 결속](#attempt-bound-argv)을 지원하는 2이며 `frozen`에는 `source`·`envelope`·`binary`가 모두 필요하다. 각 묶음과 검사별 `dependencies`는 `{id,source}` 목록이다.

- 파일은 `{"id":"config","source":{"kind":"file","path":"config.json","allow_missing":false}}` 형식이다. ProjectRoot 상대 경로이며 부재를 입력으로 사용할 의도일 때만 `allow_missing:true`를 쓴다.
- 구간은 `{"id":"check-a","source":{"kind":"section","path":"verify.rs","begin":"// CHECK A BEGIN","end":"// CHECK A END"}}` 형식이다. 정확한 두 구분선은 각각 한 번 나타나야 하며 두 줄을 포함한 바이트를 해시한다. 줄번호는 받지 않는다. 위치·공백이 의미에 영향을 주면 전체 파일을 사용한다.
- 트리는 `{"id":"whole-source","source":{"kind":"tree","path":".","exclude":["target"]}}` 형식이다. source에는 전체 ProjectRoot 트리가 필수다. 제외는 승인된 산출물 범위이며 입력 은폐 수단이 아니다. `.git`·`.xavi` 내부 자료는 제외하고 symlink·상위 경로 이동은 거절한다.

각 `definition.checks`는 `id`, `acceptance`, `dependencies`, `command`, `environment_sensitive`를 갖는다. `command`는 `{"program":"/exact/tool/path","args":["literal","arguments"],"cwd":".","environment":{}}` 형식이다. 프로그램은 절대 또는 ProjectRoot 상대 경로이고 PATH 검색은 하지 않는다. 지정 환경만 전달하므로 필요한 PATH·설정·도구체인 선택을 명시한다. root가 코드/helper/fixture/설정·위치·외부 상태의 실제 의존과 호출 관계를 검토하며 Ody가 의미 의존성을 자동 추론하지 않는다.

프로그램은 실제 파일/구간/트리·명령·환경·실행파일 바이트를 결속한다. 등록 Cargo가 Rustup 프록시이면 고정 `which`/컴파일러 버전 조회로 선택된 Cargo·rustc와 해당 fmt/clippy/rustdoc 신원도 포함한다. `+toolchain`·명시 환경·실제 cwd를 반영하며 자동 설치를 금지한다. 메타정보 조회는 검사/빌드 실행이나 임의 probe·외부 라이브러리 소스 읽기 권한이 아니다. wrapper·플러그인·공유 라이브러리·외부 상태를 검토하고 입증하지 못하면 `environment_sensitive:true` 또는 보류로 남긴다.

`selections`는 모든 필수 ID마다 `{id,action,reason,reviewed_changes}`를 한 번씩 갖는다. action은 `{"kind":"execute"}`, `{"kind":"adopt","source":<직접 원본 SourceRef>}`, `{"kind":"undetermined"}`다. 실행 ID만 `execution_order`에 넣는다. 임의 해시나 저장 계획을 새 요청으로 제출하지 않는다. 설치된 Ody의 절대 경로로 `verification prepare --repo-root <BootstrapRoot> --input-json <새 요청>`을 사용해 직접 PASS 후보·변경 검토 참조·미확인 실행 ID를 확인한다. prepare는 실제 dispatch와 같은 `dispatch_preflight.valid/error`와 `definition_locked_by`도 보여 준다. 개별 검사가 시작되지 않아도 위임 Pre로 정의가 고정될 수 있다. JSON 반환 성공은 실행 허가가 아니며 `execution_authorized:false`를 유지한다. 현재 새 입력을 정식 `cycle dispatch` stdin에 전달하면 dispatch가 현재 상태와 실제 입력을 다시 산출·검증한다.

root는 `current_task`에 준비 산출물·담당 역할/허용 단계·실제 완료 근거·알려진 호스트 조건을 명시한다. 제품 준비는 승인된 Implementation/Correction 또는 명시적으로 검토한 완전한 검사 adapter가 수행한다. v2 Test는 runner 밖 mkdir/redirect/Add File·제품 prep을 실행하지 않으며 증거 파일 선언도 이를 허용하지 않는다. 준비가 없으면 UNRUN과 정확한 원인을 반환하고 root는 유효한 matrix를 검토해 `verification-correction-required → Stage 7` 또는 필요한 새 Stage 8 시도를 선택한다. 수정 권한을 얻으려고 FAIL을 만들지 않는다. 필요한 호스트 승인은 정확한 `run_argv`의 첫 시작 전에 요청하며 `environment_sensitive`는 재사용 조건이지 호스트 권한이 아니다.

정의·필수 목록·의존·명령을 실제로 바꿔야 하면 유효한 FAIL/UNRUN 반환 검토 또는 전부 PASS 뒤 명시적 입력 변경 검토를 근거로 `verification-plan-revision-required → Stage 2`로 돌아가 Stage 3 새 사용자 승인을 받는다. 새 판단은 wire32이며 과거 값·저장 bytes를 재해석하지 않는다. 정의를 유지하는 준비 교정은 Stage 7을 따른다. 시작·완료·효과 불명 예약을 권한 변경이나 명령 수정으로 재시작하지 않는다.

유효한 재사용 PASS가 있으면 근거 없는 Execute를 거절한다. root가 변경을 검토해 Adopt 또는 필요한 새 실행으로 정리한다. 명시적 재실행은 selection의 `rerun_request`에 실제 UserBoundary SourceRef(`record_id`, `order`, `payload_sha256`, `envelope_sha256`)를 연결한다. 원문이 해당 검사 재실행 요청인지 root가 판단해야 하며 임의 사용자 메시지는 근거가 아니다. 요청은 원래 PASS 뒤에 있어야 하고 검사별 예약에서 한 번 소비된다. 실제 NotStarted이면 정식 새 시도에서 같은 요청을 이어 쓸 수 있지만 효과 불명/실제 시작 뒤에는 같은 요청으로 재실행하지 않는다. 실제 위임 Pre 뒤 같은 승인 아래 정의·명령·필수 목록을 임의 변경하지 않는다. 정상 파일 내용 변경은 새 스냅샷에 반영하고 실제 정의 변경은 위의 유효한 FAIL/UNRUN 또는 명시적 입력 변경 검토·Stage 2 계획 개정·Stage 3 새 승인을 따른다. 미실행 지시의 기존 Revise는 유지한다.

현재 Test 담당은 주입된 절대 `verification run --repo-root ... --injection-record-id ... --check-id ...`만 단독 호출한다. 내장 명령을 별도 실행하지 않는다. runner는 범위·담당/주입·실행 효과 권한·PASS 필요성·전체 입력·순서·앞선 FAIL을 확인하고 SQLite에 단일 예약을 먼저 저장한다. cycle/attempt/check는 도구 ID가 달라도 같은 실행이며 새 예약 커밋 성공자만 시작한다. 재전달은 기존 영수증을 조회한다. 기존 경로/호스트 권한을 넓히지 않고 선언된 tmp/runtime·새 출력 파일만 준비한다. 첫 FAIL 뒤 다음 검사를 시작하지 않는다.

`verification status --repo-root ... --run-id ...`는 마지막 실제 관측이다. `start-unconfirmed`는 예약 뒤 시작 불명, `completion-unobserved`는 spawn 뒤 종료 불명이며 재실행 근거가 아니다. `not-started`는 실제 setup/spawn 실패를 확인한 경우이며 같은 예약을 다시 시작하지 않고 정식 반환 검토·새 시도를 거친다. 호스트 승인 대기/거부는 호스트 근거로 판단한다. PID 부재·시간 만료·응답 유실로 종료/실패를 합성하거나 대기 시간을 실행 제한으로 쓰지 않는다.

`verification result --repo-root ... --injection-record-id ... --scope <실제 범위> --limitations <한계>`는 모두 Adopt인 경우도 최종 전체 입력과 실제 출력 해시를 확인하고 정확한 correlated 반환을 조립한다. AI는 설명만 제공한다. PASS는 **전체 수용 조건을 검사하는 프로그램의 exit 0**이며 준비·screenshot 생성·브라우저 기동 성공이 아니다. 필수 수동/live 판단까지 포함하는 adapter가 없거나 근거가 없으면 UNRUN/보류로 남긴다.

실행·최종 입력 영수증은 기존 정식 DB의 `VerificationExecution`(코드 14)에 원래 주입/binding/시도로 저장하고 늦은 관측도 원래 소유자에 귀속한다. 수락·현재 보기·판단 대안·next-operation·보고 replay는 같은 근거를 검증한다. 출력 일부가 없어도 실제 비정상 종료와 유효한 전후 입력이 확인되면 FAIL·잔여 UNRUN, `observation_error`와 남은 출력 해시를 보존한다. 관측 오류가 있는 exit 0을 PASS로 인증하거나 오류를 숨기지 않는다. 설명 정정은 FAIL/UNRUN을 유지하며 재실행 권한이 아니다. 불명 프로세스 자동 재시작·시간 만료는 제공하지 않는다. 전후 입력 대조는 파일 잠금이나 임의 프로그램 내부 sandbox가 아니다.

<a id="input-review-and-confirmed-no-commit"></a>

## 실행 중 입력 검토와 확정 미커밋

실제 새 대화 원문은 정식 UserBoundary로 보존한다. 현재 루트는 `verification review-inputs --repo-root <BootstrapRoot> --injection-record-id <현재 주입>`으로 미검토 입력과 정확한 참조를 읽고 `--input-json '{"through":"<마지막 입력 record_id>","decision":"continue-unchanged","reason":"<실제 영향 판단>"}'`으로 해당 입력까지 빠짐없이 검토한다. 실제 변경에는 `change-required`를 사용하며 키워드로 의미를 자동 판정하지 않는다. Test 담당은 읽기만 가능하다.

`VerificationInputReview`(wire16, `ody.verification-input-review.v1`)는 현재 루트·원래 주입·정확한 입력 원문에 결속된다. 기존 지시·채택 검토·승인·attempt를 바꾸지 않는다. 미검토 상태에서는 신규 예약·최종 결과를 기다리며 무영향 검토 뒤 같은 시도의 미예약 검사만 계속한다. 이미 실행한 결과·효과 불명 예약의 재실행 권한은 아니다. source/envelope/binary·수용 조건·선행 FAIL 검사는 유지한다.

루트는 `notify_current_worker`의 정확한 대상·본문만 `followup_task`로 원래 실행 중 담당에게 전달할 수 있다. Pre는 현재 정식 루트/turn·원래 담당·저장된 본문을 검증하고 늦은 Post는 실제 전달만 관측한다. 담당은 폴링 없이 이벤트를 기다린 뒤 같은 주입을 조회한다. 실제 반환 뒤에는 통지 경로를 닫으며 검토는 루트의 판단에만 사용한다. 일반 후속 작업 권한으로 확대하지 않는다.

검사 중·seal 전·seal 뒤 최종 판단 전 입력을 모두 검토한다. `change-required`이면 실행을 멈추고 원래 PASS/FAIL/UNRUN을 보존해 Stage 2 개정·Stage 3 새 승인으로 연결한다. 모두 PASS여도 명시적 변경 근거가 있으면 개정하며 FAIL을 만들지 않는다. 새 입력도 앞선 변경 판단을 지우지 않고 검토한다.

새 실행 영수증 `ody.verification-run.v2`는 실행/봉인에 검토 경계를 적용한다. 현재 managed 새 판단은 영수증 v1/v2 모두 새 입력을 검토한다. 과거 v1 원문·해시·당시 재생 규칙·수락은 유지하고 Stage9는 정확한 Stage8 판단 직전 prefix로 그 수락을 검증한다. 이후 질문이 과거 수락을 소급 취소하지 않는다.

검토 응답 유실은 같은 root/주입/입력 끝/판단/이유의 정확한 재전달만 기존 기록으로 답한다. 이후 입력은 미검토이며 다른 판단으로 덮지 않는다. `last_review_record_id`와 `notify_current_worker`로 사실을 복구하고 새 정식 루트도 현재 권위로 전달할 수 있다. 반환한 담당은 재시작하지 않는다.

저장 append는 typed `StaleHead + ConfirmedNoCommit`일 때만 최신 전체 검증 snapshot에서 같은 관측을 한 번 재검토한다. 현재 역할·주입·시도·입력·기존 결과를 다시 확인하고 이미 저장된 예약은 조회만 한다. 두 번째 충돌은 `reservation-not-committed`와 현재 상태로 반환한다. Unknown·다른 Storage 오류·실제 시작 뒤 관측 실패는 재실행 근거가 아니다. 새 예약 commit의 단일 승자만 spawn하며 관측 append 재처리는 spawn하지 않는다.

<a id="attempt-bound-argv"></a>

## 정의를 유지하는 시도별 argv

`definition.version:2`의 `command.argument_bindings`는 0부터 시작하는 argv 위치의 명시된 빈 문자열 슬롯에만 적용한다. 예: `args:["scripts/verify.sh","--attempt","","--output-root",""]`, `argument_bindings:{"2":{"kind":"attempt-id"},"4":{"kind":"runtime-directory","path":"adapter/output"}}`. 결속 규칙도 불변 정의에 포함된다.

- `attempt-id`: `<cycle-id>-stage8-attempt<sequence>`.
- `runtime-directory`: `<BootstrapRoot>/.xavi/validation/<cycle-id>/stage8-attempt<sequence>/runtime/<path>`. 상대 `path`는 빈 구성요소·`.`·`..`·절대 경로·역슬래시·제어문자를 포함하지 않는다. runner가 현재 시도의 해당 디렉터리를 준비하고 실제 argv에 기존 scope/effect 검사를 적용한다.

runner는 원래 주입의 cycle/attempt와 저장된 BootstrapRoot에서만 결속한다. 전체 슬롯만 바꾸며 부분 문자열·환경·실행파일·의존 경로를 치환하지 않는다. 결속 없는 리터럴 명령은 기존 argv·환경·cycle ID 계약을 그대로 유지하고 새 경로용 ID 제한을 추가하지 않는다. 제품 adapter는 새 시도의 독립 출력 위치를 사용할 수 있어야 하며 의미 입력을 출력 경로로 숨기거나 기존 FAIL을 덮지 않는다. 실제 영수증은 완성 명령/환경을 저장하고 원래 정의·시도에서 다시 계산해 대조하며 상태에는 명령 hash를 표시한다. version1 정의·영수증의 원래 직렬화/replay는 보존한다. 고정된 version1을 version2로 바꿀 때도 위 계획 개정·재승인을 따른다.

## 기존 v1 계약과 과거 기록

아래 v1 입력·반환과 별도 제품 적용은 과거 원문/해시/replay를 보존한다. 기존 자유형 경로는 v2를 선택하기 전에만 사용할 수 있으며 v1 해시나 무근거 과거 PASS를 v2 실측으로 승격하지 않는다.

## 현재 입력을 새로 작성한다

Stage4에서 승인한 전체 필수 검사를 안정된 ID로 유지한다. 검사별 수용 조건, 관련 제품/실행파일/검사 분기/공통 helper/fixture/설정, 외부 상태 의존성과 재검사 확대 조건을 정한다. AI는 실제 변경 hunk와 호출자를 읽고 영향을 판단한다. 프로그램의 출처·동일성·현재 권위 검증이나 해시 일치는 의미 검토를 대신하지 않는다.

root는 다음 필드로 새 객체를 작성한다. 이전 객체를 spread·append하지 않는다. 프로그램이 생성하는 `binding`을 caller가 옛 계획에서 가져오면 안 된다. 과거 지시·재사용 계약을 중첩한 추가 필드는 이 명시적 계약에서 거절하되 저장된 원문을 사후 필터링하지 않는다.

| 필드 | 내용 |
| --- | --- |
| `schema` | `ody.stage8-work-request.v1` |
| `current_task` | 현재 승인 목적·범위 안의 검사 작업 |
| `change_summary` | 실제 실패·정확한 수정·영향 검토·불명확한 점 |
| `frozen_inputs` | 시도 전체 입력의 `{key, sha256}` 배열. `source`는 제품 소스 전체 manifest, `envelope`는 검사기/설정 전체, `binary`는 사용할 실행파일 또는 명시적 부재를 포함한다. 추가 입력도 가능하며 실제 도구로 계산한다. |
| `checks` | 아래 검사 객체의 전체 필수 목록 |
| `execution_order` | `execute`로 선택한 ID만 실제 실행 순서대로 한 번씩 |
| `verification_evidence_files` | 선택 사항. 기존 계약의 현재 시도 증거 상대 파일명 배열 |
| `runtime_paths` | 선택 사항. 문자열 `TMPDIR`/`runtime_root`, 문자열 배열 `input_roots`/`output_roots`. 기존 현재 시도 경로 권한을 유지한다. |

실행 Pre 또는 실제 반환 이후에는 같은 승인 아래 전체 필수 목록의 누락·추가·중복을 허용하지 않는다. 실행 전 누락 지시는 기존 정식 Revise로 바로잡을 수 있으나 선택 검증 계약이 수정 권한을 부여하지는 않는다.

각 `checks` 객체에는 `id`, `acceptance`, `inputs`, `environment_sensitive`, `action`, `reason`, `reviewed_changes`가 있다.

- `inputs`는 해당 검사의 실제 관련 입력 `{key, sha256}` 배열이다. 한 검증기 파일의 독립 분기를 해시하면 범위를 `key`에 명시한다. 공통 helper는 이를 소비하는 모든 검사의 입력에 포함한다. 항목별 의존 목록과 별도로 파일 전체 envelope를 고정하며 일부 분기만 바뀌었다고 전체 보호를 축소하지 않는다.
- `action`은 `{"kind":"execute"}`, `{"kind":"adopt","source":{...}}`, `{"kind":"undetermined"}` 중 하나다. `reason`에는 실행/채택/보류의 의미 근거와 필요한 범위를 쓴다. 판정 보류는 PASS가 아니며 반환에서는 UNRUN이다.
- 채택 `source`는 원래 성공을 직접 실행한 정식 반환의 `record_id`, `order`, `payload_sha256`, `envelope_sha256`이다. 최초 AgentReturn과 명시적 DelegatedFollowup Returned의 RuntimeBoundary를 포함한다. 현재 `verification_view.checks[].origin`의 객체를 그대로 사용한다. 같은 ID의 원래 검사만 선택하고 다른 채택을 다시 출처로 연결하지 않는다.
- `reviewed_changes`는 원래 출처부터 현재 cutoff까지 실제 검토한 변경 근거 ID 배열이다. 현재 보기의 `changes_to_review`는 코드 근거·구현/정정 반환·사용자 입력·계획/승인 변경을 순서대로 제공한다. 새 hunk와 의미는 필요한 원문을 읽어 검토하며 ID 복사를 검토로 간주하지 않는다.
- 외부 서버·GUI·OS 상태 의존 검사는 `environment_sensitive: true`로 두고 현재 실행한다. 파일 해시로 외부 상태의 유효기간이나 현재 상태를 추정하거나 실제 의존을 숨겨 false로 바꾸지 않는다.

관련 입력이 같아도 원래 PASS 뒤 FAIL이 있으면 이전 성공을 채택하지 않는다. A→B→A도 실패 이후 실제 성공을 직접 출처로 선택해야 한다. 승인/계획 변경 뒤 이전 범위의 성공을 자동 채택하지 않는다. 항목별 입력 근거가 없는 과거 계약은 정확히 읽고 보존하되 근거를 합성하지 않는다. 필요한 현재 검사를 실행하거나 기존 자유 형식 경로에서 실제 근거를 검토한다.

현재 반환은 기존 명시적 후속·중단 관계로 선택한다. 복구 ReturnProof에 보존된 실제 FAIL도 오래된 PASS를 차단하며 현재 보기의 `reuse_blocked_by`에 직접 출처를 남긴다. 읽을 수 없는 최신 검증 근거도 임의로 무시하지 않는다. ReturnProof는 정식 PASS 출처나 현재 채택된 검사표가 아니므로 정식 반환을 대체하지 않는다.

선택은 실행 전에 검증하며 현재 cycle·attempt·owner·승인/계획·cutoff에 결속된 `ody.stage8-work-plan.v1`을 기존 InjectionBundle에 저장한다. 준비 함수와 현재 보기 조회는 읽기이며 새 상태·위임·진행 알림을 만들지 않는다. 실제 dispatch 저장·실행은 기존 권한·사건 경계를 따른다. 상태 변경 뒤에는 현재 명령을 다시 받는다. 과거 입력 전문을 보존하고 이미 검토한 내용에는 `--instruction-content references`, 기보유 반환 hash, 필요한 `full_context_argv`를 사용한다. Stage8→7 기억은 실제 전이당 한 번만 저장하며 현재 실패·수정·남은 검사·원문 참조를 담는다.

## 사용자 제품 검증기의 별도 적용

제품 검증기 수정은 해당 제품에 승인된 작업싸이클에서 수행한다. Ody 유지보수와 배포 업데이트는 `project/`를 바꾸지 않는다. 개인 검증기를 Ody 배포물에 포함하지 않는다. 제품의 기존 명령·저장 방식에 맞춰 다음을 적용한다.

1. `prep`은 새 시도 디렉터리와 전체 입력 snapshot을 고정하고 현재 계획을 읽는다. 이전 성공 전체를 UNRUN으로 바꾸거나 format/regression/release를 호출하지 않는다. 신규 실행 대상만 아직 실행하지 않은 상태로 둔다.
2. 기존 실행파일은 실제 hash·관련 소스·설정·빌드 근거와 현재 계획으로 사용 가능성을 판단한다. `binary_available`과 `release_ran_this_attempt`를 구분하고 이번 `release.status` PASS를 모든 검사의 선행조건으로 삼지 않는다. 실제 새 build가 필요할 때만 선택한다. 새 build는 이미 고정해 사용하는 binary를 덮어쓰지 않는 별도 산출 경로에 기록한다. 새 산출물을 후속 검사의 binary로 써야 하면 실제 hash를 고정한 새 시도를 준비한다. 기존 binary를 쓸 수 있는 재시도에는 이를 요구하지 않는다.
3. `static`의 format·regression·release를 개별 호출할 수 있게 분리한다. 하나의 필수 묶음으로 승인했다면 root가 그 요구를 유지하고 하위 검사 계획을 먼저 명시한다. 부분 실행을 전체 묶음의 신규 성공으로 표시하지 않는다.
4. 채택은 별도 `adopted` 항목으로 원래 반환/검사·입력·변경 검토에 연결한다. `.status`를 복사하거나 `executed`에 넣지 않는다. 전체 필수 검사표에 채택임을 남긴다.
5. 매 실제 실행 전후 같은 시도의 source·envelope·binary 전체 snapshot을 비교한다. 중간 변경은 거절하고 새 시도에서 영향을 다시 판단한다. 전체 해시 보호를 항목별 해시로 대체하지 않는다.
6. `execution_order`만 실행한다. 첫 필수 FAIL 뒤 후속 신규 실행은 중단하고 UNRUN으로 유지한다. 이미 검토한 유효한 채택 PASS·원래 FAIL·잔여 UNRUN을 구분하며 live checkpoint·승인·실제 결과 검토를 자동 통과시키지 않는다.

로그 준비/append 분기만 바뀌었다면 새 전체 envelope를 고정하고 그 분기와 남은 필수 검사만 선택할 수 있다. 공통 helper·제품/binary/fixture/config 변경은 관련 항목도 다시 검사한다. 범위가 불명확하면 이유와 필요한 검사를 명시한다. 자동 전체 재사용이나 자동 전체 재실행 규칙을 두지 않는다.

## 반환·복구·보고

<a id="result-assembly"></a>

최종 기계 반환은 주입된 `result_argv`를 그대로 호출해 조립하고 출력 원문을 제출한다. **v2는 실제 영수증과 `--scope/--limitations`를 사용하며 아래 수동 관측을 받지 않는다.** 기존 자유형·선택 v1은 `verification result --repo-root <BootstrapRoot> --injection-record-id <현재 주입> --input-json '<JSON>'`에 다음을 제공한다. 이 명령은 검사·새 시도·정식 기록 추가·파일 쓰기를 하지 않는다.

```json
{
  "schema": "ody.stage8-result-input.v1",
  "scope": "실제로 관측한 검사 범위",
  "limitations": "실제 한계와 미실행 범위",
  "checks": [
    {"id":"C01","state":"FAIL","name":"검사 이름","method":"실제 방법/대상","actual_result":"기대 대비 실제 실패"},
    {"id":"C02","state":"UNRUN","name":"잔여 검사","method":"예정된 방법, 미실행","actual_result":"첫 필수 실패로 실행하지 않음"}
  ],
  "artifacts": ["execution/terminal.stdout"]
}
```

`scope/limitations/name/method/actual_result`는 배열이 아닌 문자열이다. 전체 필수 ID와 실제 상태를 제공하고 자유형 목록은 원래 지시와 대조한다. `artifacts`는 실제 생성된 선언 파일 이름 또는 정확한 전체 BootstrapRoot 상대 경로만 받는다. 없으면 `[]`를 쓰되 누락 근거를 성공으로 바꾸지 않는다. 프로그램은 선언 경로와 일반 파일 바이트의 hash를 계산하고 미선언·중복·symlink·이전 반환 파일 변조를 거절한다. 선택 v1에는 `verification: {frozen_before, frozen_after, executed}`로 실제 측정한 전체 입력 신원·실행 순서를 추가한다. 아래 반환 예시와 같은 값 구조지만 `schema`는 조립기가 넣는다. 계획 해시를 관측으로 복사하지 않는다. basis·직접 채택 출처·correlation은 저장된 주입에서 가져오며 입력으로 받지 않는다.

조립기는 기존 반환 validator와 같은 시도 FAIL 보존을 출력 전에 검사한다. 오류는 관측 입력 형식만 정정하고 실행·로그를 다시 만들지 않는다. 이미 최종 반환했다면 현재 정식 후속 실행 권한이 있어야 조립할 수 있다. 조립은 최종 반환 저장·root 검토를 대신하지 않으며 과거 계약·원문 replay를 바꾸지 않는다.

기존 correlation과 모든 필수 검사에 대한 `CHECK id PASS|FAIL|UNRUN` 표를 유지한다. 상세 JSON은 `xavi.stage8-report-evidence.v1`이며 `scope`, `limitations`, `checks`, `artifacts`와 검사별 `id`, `name`, `method`, `actual_result`를 유지한다. 각 검사에 다음 `basis` 중 하나를 추가한다.

```json
{"kind":"executed"}
{"kind":"adopted","source":{"record_id":"original-return","order":42,"payload_sha256":"<actual hash>","envelope_sha256":"<actual hash>"}}
{"kind":"unrun"}
```

추가 `verification` 객체의 형식은 다음과 같다.

```json
{
  "schema": "ody.stage8-execution.v1",
  "frozen_before": [{"key":"source","sha256":"<actual hash>"},{"key":"envelope","sha256":"<actual hash>"},{"key":"binary","sha256":"<actual hash>"}],
  "frozen_after": [{"key":"source","sha256":"<actual hash>"},{"key":"envelope","sha256":"<actual hash>"},{"key":"binary","sha256":"<actual hash>"}],
  "executed": ["C17", "C18"]
}
```

해시는 예시 자리표시자다. 실제 입력/반환에는 도구로 계산한 64자리 값을 쓴다. `frozen_before/after`는 계획의 전체 목록과 일치해야 한다. `executed`는 계획 순서의 앞부분이며 첫 FAIL 뒤 신규 실행을 포함하지 않는다. 미실행 사유는 실제 결과 설명에 남긴다. 채택은 원래 직접 출처와 PASS를 유지하고 현재 실행으로 표시하지 않는다. 보존하는 각 artifact는 선언된 경로와 실제 SHA-256을 결속하며 빈 배열도 허용한다.

반환은 정식 저장과 root 검토를 거친다. 같은 시도의 후속 반환은 기존 개별 FAIL과 잔여 UNRUN을 유지해야 한다. 전체 FAIL을 남겨도 실패 항목만 PASS로 바꾸거나 잔여 검사를 실행하면 안 된다. 같은 결과의 설명·근거만 정정할 수 있다. 거절된 실제 최종 반환은 기존 복구 증거로 보존하고 원래 FAIL을 덮지 않는다. 필요한 재실행은 정식 판단을 거친 새 시도에서 수행한다.

정상 전이·미확정 효과 복구·실제 Stop/FinalClose는 바꾸지 않는다. 보고 입력과 HTML은 신규 실행/이전 PASS 채택/UNRUN 수를 구분하고 직접 출처와 모든 과거 실패를 보존한다. 구형 계약의 집계 부재는 0이나 전부 신규 실행이 아니며 과거 동결 입력에 null 필드를 소급 추가하지 않는다. 이 수치는 검사 항목 단위이지 제품 커버리지·모델 응답 수·토큰 절감량이 아니다. 단위 검사·입력 크기·설치 성공을 실전 절감이나 전체 원인 해결로 보고하지 않는다.
