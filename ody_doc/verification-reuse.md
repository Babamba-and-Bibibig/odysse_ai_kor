# Stage 8의 검사별 근거와 선택 실행

**목적·사용:** Stage 8의 검사 입력·실행 영수증·결과 조립과 과거 결과 판독 계약을 설명한다. 검증을 계획·준비·검토하거나 관련 코드를 바꿀 때 필요한 절을 읽는다. 정식 단계는 10단계 지침, 공통 보호와 새 검증 코드 원칙은 05가 소유하며 이 문서가 별도 실행 권한을 만들지 않는다.

현재 개발판은 종료 코드가 검사 판정을 나타내는 로컬 검증에 개정 전 `ody.stage8-work-request.v2`와 정식 개정 뒤 `ody.stage8-work-request.v3`를 제공한다. root가 의존 정의·전체 필수 목록·선택을 제출하고, Ody가 실제 입력을 산출해 계획과 실행 직전에 대조한다. 기존 v1/자유 입력·과거 반환은 그대로 읽고 지원하지만 **관리형 검증을 선택한 싸이클은 문자열/v1/다른 스키마로 보호를 해제할 수 없다.** 제품 검증기는 별도로 이 경로에 연결해야 한다. 엔진 업데이트만으로 제품 스크립트가 바뀌지 않는다.

이 문서의 채택·실행과 과거 검증기 적용 설명은 저장 호환과 같은 수정의 유효한 결과 판독 계약이다. 새 수정의 검증에는 [05의 새 검증 코드 원칙](05_read_before_path_that.md#fresh-verification)을 우선하며 과거 테스트·PASS로 대신하지 않는다.

## v2 입력과 실제 실행

관리형 runner의 stdin은 닫혀 있으며 프로그램 실행 중 입력을 보내는 기능은 없다. definition3 `command.input_mode`에 `noninteractive` 또는 `interactive`를 선택적으로 선언한다. 명시된 대화형 요구는 준비 불가로 보존하고 해당 검사와 성공 의존 검사만 UNRUN으로 두며 독립 검사는 기존 조건으로 처리한다. 생략한 과거 정의의 직렬화와 EOF/실패 결과는 바꾸지 않는다. 외부 PTY나 아래 root의 후속 입력 검토는 프로그램 stdin 통로가 아니다.

새 요청에는 `schema`, `current_task`, `change_summary`, `definition`, `selections`, `execution_order`를 넣는다. `verification_evidence_files`와 기존 `runtime_paths`는 선택 사항이다. 새 정의는 `definition.version:3`으로 성공 선행조건을 명시한다. 과거 1은 literal argv, 2는 시도별 argv 결속을 지원하며, 3도 그 결속을 유지한다. 이 번호는 request/plan v2 및 개정 request/plan v3와 별도다. 어느 버전도 `frozen`에는 `source`·`envelope`·`binary` 세 묶음이 모두 있어야 한다. 각 묶음과 검사의 `dependencies`는 `{id, source}` 목록이다.

- 파일: `{"id":"config","source":{"kind":"file","path":"config.json","allow_missing":false}}`. 경로는 ProjectRoot 기준이다. 없음을 입력으로 사용할 의도가 있을 때만 `allow_missing:true`를 사용한다.
- 구간: `{"id":"check-a","source":{"kind":"section","path":"verify.rs","begin":"// CHECK A BEGIN","end":"// CHECK A END"}}`. 시작·끝의 정확한 줄이 각각 한 번 있어야 하고 두 구분선을 포함한 실제 바이트를 해시한다. 줄번호는 받지 않는다. 위치·공백이 검사 의미에 영향을 주면 전체 파일을 입력으로 사용한다.
- 트리: `{"id":"whole-source","source":{"kind":"tree","path":".","exclude":["target"]}}`. `source` 동결에는 ProjectRoot 전체 트리가 필수다. 제외 목록은 승인 범위의 산출물이어야 하며 입력을 숨기는 수단이 아니다. `.git`·`.xavi` 내부 저장 자료는 트리에서 제외하고 symlink·상위 경로 이동은 거절한다.

`definition.checks`의 각 항목은 `id`, `acceptance`, `dependencies`, `command`, `environment_sensitive`를 모두 갖고, 새 definition3에는 `requires_success` 목록이 필수다. 독립 검사는 `[]`를 명시한다. `command`는 `{"program":"/exact/tool/path","args":["literal","arguments"],"cwd":".","environment":{}}` 형식이다. 프로그램은 절대 경로나 ProjectRoot 상대 경로다. `/` 없는 이름에 `environment.PATH`를 명시하면 그 PATH에서 찾으며 상대/빈 PATH 항목은 명령 cwd 기준이다. PATH가 없으면 기존 ProjectRoot 상대 의미를 유지한다. 프로젝트 파일을 명시하려면 `./프로그램`을 사용한다. 실제 호출 경로와 symlink 대상 신원을 함께 수집하고 실행 직전 수집한 호출 경로를 그대로 실행한다. 실행 시 지정 환경만 전달하므로 필요한 PATH·설정·도구체인 선택을 명시한다. 코드·helper·fixture·설정·위치 의존 여부는 root가 실제 호출 관계를 검토해 정의한다. Ody가 의미 의존성을 자동 추론하지 않는다.

도구는 정의와 실제 파일/구간/트리, 명령·환경·실행파일 바이트를 결속한다. 선택한 Cargo proxy가 호스트 PATH에서 독립적으로 발견한 Rustup과 같은 실제 파일/내용일 때만 호스트 Rustup의 고정 `which` 조회로 선택된 Cargo·rustc·해당 fmt/clippy/rustdoc 도구 신원을 수집한다. 명령의 PATH·파일 이름만으로 자동 실행을 허용하지 않고, 조회 환경은 HOME/CARGO_HOME/RUSTUP_HOME/RUSTUP_TOOLCHAIN 및 자동 설치 금지 값으로 한정한다. `+toolchain`과 실제 cwd를 반영한다. compiler 버전 조회를 위한 실행은 하지 않으며 선택된 compiler driver/LLVM 파일을 읽어 변경을 검출한다. 같은 pass의 파일 해시를 공유한다. 미확인 proxy도 일반 실행 도구로 선택할 수 있으나 자동 metadata 조회를 하지 않는다. 추가 wrapper·플러그인·공유 라이브러리·외부 상태 의존은 명시적으로 검토하며 현재 입력으로 입증할 수 없으면 `environment_sensitive:true` 또는 판정 보류로 남긴다. 후속 compiler runtime 신원 때문에 기존 snapshot과 달라지면 정식 입력 변경 검토로 처리하고 과거 정의·영수증·재생 자료를 재작성하지 않는다.

`selections`는 모든 필수 ID마다 `{id, action, reason, reviewed_changes}`를 갖는다. action은 `{"kind":"execute"}`, `{"kind":"adopt","source":<직접 원본 SourceRef>}`, `{"kind":"undetermined"}`다. 실행 ID만 `execution_order`에 넣고 임의 해시나 저장된 work-plan을 새 요청으로 제출하지 않는다. `verification prepare --repo-root <BootstrapRoot> --input-json <새 요청>`은 재사용 후보·변경 검토 참조·미확인 실행 ID와 실제 dispatch와 같은 `dispatch_preflight.valid/error`·`definition_locked_by`를 보여 준다. 체크가 한 번도 시작되지 않았어도 위임 Pre로 정의가 고정될 수 있다. prepare의 JSON 반환 성공과 실행 허가는 다르다. `query_grants_execution:false`는 이 조회가 새 실행권을 주지 않는다는 뜻이며 `execution_authorized:false`는 같은 뜻의 deprecated 호환 별칭이다. 현재 실행 조건과 실제 실행 직전의 판정을 이 별칭으로 대신하지 않는다. 실제 도구 경로는 설치된 Ody의 절대 경로를 사용한다. 현재 입력은 정식 `cycle dispatch` stdin에 전달하며 dispatch가 다시 산출·검증한다.

root는 `current_task`에 준비 산출물·준비 담당 역할/단계·실제 완료 근거·알려진 호스트 조건을 명시한다. 해당 check의 실제 명령·현재 호출에 적용 가능한 승인 근거 또는 미확인점·사용자 제외와 출처를 함께 연결한다. Ody 승인·OS 접근성/화면 기록 권한·호스트 sandbox 실행 허용·검사의 실제 환경 의존성을 구분하며, 구체적인 선택·전달 판단은 [운영 스킬](../skills/ody_skills/references/verification-selection.md#host-conditions-and-explicit-exclusions)을 따른다. 제품 준비는 승인된 Implementation/Correction 단계에서 완료하거나, 승인된 완전한 검사의 일부로 등록한 adapter가 수행한다. v2 Test 담당은 runner 밖에서 mkdir/redirect/Add File 또는 제품 prep을 실행하지 않는다. 증거 파일 선언은 runner 밖 쓰기 허가가 아니다. 준비가 없으면 실제 검사 미실행을 UNRUN과 구체적인 사유로 반환하고 root가 정상 matrix와 미수행 준비를 검토해 Stage9에 보고한다. 현재 Stage8에서 제품·fixture를 수정하거나 이전 단계로 돌아가지 않는다. 수정 권한을 얻으려고 FAIL을 만들지 않는다. 사용자 제외를 먼저 적용하며, 포함된 검사의 정확한 현재 `run_argv`에 필요한 호스트 승인이 이미 적용되지 않을 때 최초 시작 전에 요청한다. 이전 injection의 성공만으로 승인을 추정하거나 현재 호출을 포함하는 유효 승인에 재요청하지 않는다. `environment_sensitive`는 PASS 재사용 조건이며 호스트 권한이 아니다.

정의·명령의 좁은 보완이나 명시적 사용자 제외는 아래 v3 개정으로 기존 승인과 유효한 근거를 유지한다. 목표·구조·수용 조건을 다시 세우는 변경은 미수행 요구로 보고하고 현재 싸이클을 종료한다. 새 계획은 실제 사용자 Start 뒤 다음 싸이클에서 승인받는다. 문자열 변경만으로 전체 재계획을 결정하지 않는다. 현재 검증 역할 안의 준비 보완과 필요한 재검사는 정식 새 Stage8 시도로 처리하고, 제품 수정이 필요한 준비는 미수행으로 보고한다. 이미 시작/완료했거나 효과가 불명인 예약을 호스트 권한 변경·명령 수정으로 재시작하지 않는다.

<a id="success-prerequisites"></a>

### definition3: 순서와 성공 선행조건

`dependencies`는 실제 입력 바이트이고 `requires_success`는 성공해야 하는 검사 ID다. `execution_order`는 실행 순서일 뿐 성공 관계가 아니다. A·B·D는 `requires_success:[]`, C만 `["A"]`이면 A 실패 뒤 B와 D를 실행하고 C는 A 실패로 UNRUN이다. 필요한 이유는 기존 `current_task`와 검토 사유에 쓴다. 존재하지 않는 ID·중복·자기 참조·순환은 준비 오류다. 개정에서는 제외를 포함한 전체 요구로 ID를 검증하며, 실제 실행할 선행 항목은 채택을 통한 간접 관계까지 앞에 배치한다.

adapter는 준비한 검사만 `snapshot.checks`에 넣고 실제로 읽지 못한 검사에는 `unavailable_checks[id]:{field,target,error}`를 기록한다. 두 집합이 활성 검사를 정확히 나눠 덮으며 caller가 이 관측을 제출하거나 빈 정상 inputs·가짜 hash로 대체할 수 없다. 공통 source/envelope/binary 실패·경로/권한 손상은 전체 오류다. 원래 준비 불가였던 검사는 같은 시도에서 몰래 실행 가능으로 바꾸지 않고, 후속 capture는 그 관측을 보존하면서 공통 입력과 처음 준비된 검사를 확인한다. 준비됐던 입력이 나중에 사라지면 기존 전체 입력 보호를 적용한다.

`verification prepare`와 배정 전에는 준비된 실행 대상의 도구와 명령 인수도 이번 시도의 경로 규칙으로 확인한다. Python `-I -B -c` 바로 다음 본문과 그 뒤의 파일 인수는 따로 검사한다. 외부 실행 도구를 일반 파일 인수로 전달하면 경로 거절이 될 수 있다. 거절된 검사 ID와 경로를 확인하고, 고정 전에는 요청을 고치며 고정된 명령의 변경은 정식 개정으로 처리한다. 준비 조회와 저장된 실행 가능 표시가 현재 실행을 보장하지 않는다. 예약 전 거절은 해당 호출로 새 영수증을 만들지 않으므로 기존 결과를 보존하고, 실제로 예약된 실행은 다시 시작하지 않는다.

후보의 과거 PASS 유효성과 이번 성공 선행조건은 별개다. 아직 선행 검사가 진행 전이면 계획 준비를 거부하지 않고 기다리며, 선행 FAIL·제외·준비 불가로 막히면 이번 채택 행은 UNRUN이다. 기존 PASS 원문은 유지한다. Reserved/Started의 종료 불명은 다른 실행도 막고 NotStarted는 실제 미시작 사실로 보존하며 같은 예약을 재사용하지 않는다.

모든 실행 가능한 선택 항목을 처리한 뒤 `result`로 봉인한다. 진행 조회는 status/current_view를 사용한다. 실제 저장된 철회나 검토된 과제 변경이면 남은 실행을 강제하지 않고 실제 결과를 반환한다. 입력 손상·효과 불명도 보호하며 이를 가짜 결과로 봉합하지 않는다. 새 일반/개정 출력 선언은 각각 `ODY_STAGE8_INDEPENDENT_CHECK_MATRIX_CONTRACT_V1/V2`로 선택하며 matrix의 기존 V1/V2 행·출처 의미를 유지한다. 과거 정의1/2와 출력 선언은 원래 직렬화·첫 실패 정책으로 판독한다. 설치만으로 진행 중인 정의를 바꾸지 않는다.

새 요청의 최소 구조 예시다. 파일·도구·수용 조건은 실제 승인 작업에 맞춰 작성한다.

```json
{"schema":"ody.stage8-work-request.v2","current_task":"승인된 검사와 실제 성공 의존성 검토","change_summary":"현재 정의와 준비 근거",
 "definition":{"version":3,"frozen":{
   "source":[{"id":"source","source":{"kind":"tree","path":".","exclude":["target"]}}],
   "envelope":[{"id":"check","source":{"kind":"file","path":"verify.sh","allow_missing":false}}],
   "binary":[{"id":"candidate","source":{"kind":"file","path":"candidate","allow_missing":false}}]},
   "checks":[{"id":"A","acceptance":"승인된 실제 기대 동작","dependencies":[{"id":"check","source":{"kind":"file","path":"verify.sh","allow_missing":false}}],
     "command":{"program":"/bin/sh","args":["verify.sh"],"cwd":".","environment":{}},"environment_sensitive":false,"requires_success":[]}]},
 "selections":[{"id":"A","action":{"kind":"execute"},"reason":"현재 실행이 필요한 근거","reviewed_changes":[]}],"execution_order":["A"]}
```

<a id="definition-revision"></a>

## v3: 기존 승인 안의 좁은 정의 개정

`definition.version`(1/2/3)은 argv와 성공 의존성의 정책 버전이다. 별도의 `definition_revision`은 같은 승인 아래 정의가 바뀐 이력이며, 새 요청에서는 **저장된 개정 전환의 record_id**를 지정한다. Ody가 직전 유효 정의·고정 사건·단조 증가 순번·실제 사용자 참조를 산출한다. 기존 v1/v2 바이트·영수증·FAIL/UNRUN을 재작성하지 않는다.

`verification_view.definition_revision`은 표시된 배정의 개정이다. `assignment_current=false`이면 지금 준비할 배정과 구분한다. 새 배정이 가능할 때 `stage_work_input` 제약과 `verification_view.next_request`가 가리키는 스키마를 사용한다. 처음에는 조회할 배정이 없어 `verification_view`가 없을 수 있다. 개정 뒤에는 `next_request.definition_revision`의 전환 ID와 저장된 정의를 그대로 사용한다. `reference.number`는 이력 순번이며 요청의 ID 자리에 넣지 않는다.

1. 현재 담당의 실행·불명 효과를 정리하고 실제 반환 및 새 입력을 검토한다. 정의가 같고 현재 역할 안에서 새 실행이 필요하면 정식 같은 단계 재시도를 사용한다. 제품 파일/fixture 수정은 하지 않는다. 정의 변경이 필요하면 읽기 호출 `cycle transition`이 제공하는 실제 근거와 쓰기 argv를 사용한다.
2. 기존 전환 요청에 `verification_revision`을 추가한다. Stage8에서는 `target:8`, `change_kind:scoped-work|preparation`을 사용한다. `target:7` 역단계나 `target:2/full-replan`은 신규 실행 경로가 아니다. 기존 현재 반환·유지 산출물·의존성 검토는 그대로 필요하다. 추가 객체는 `{definition, changes:[{check_id,reason}], exclusions:[{check_id,selector,user_input_record_id,reason,limitation}], scope_reason}`다. `changes`는 유지·수정·추가·제외할 전체 요구를 정확히 한 번씩 검토한다. `scope_reason`에 목표·구조·수용 조건이 기존 승인 안인 이유를 설명한다.
3. 전환은 `ody.stage-transition.v2`로 개정과 새 시도를 원자적으로 저장한다. 전체 제외 항목은 새 `definition.checks`에서 빼되 기존 전체 요구와 제외 근거에 남긴다. `selector:null`은 전체 검사 제외, 문자열은 정확한 하위 검사 선택자다. 처음 하위 항목을 제외할 때는 그 명령을 실제로 수정해 새로 실행하며 aggregate PASS를 개별 하위 검사 PASS로 분해하지 않는다. 선택자의 앞뒤 공백·제어문자는 저장 전에 거절하고 자동 trim하지 않는다. 나중에 전체 검사 제외로 넓히면 기존 하위 제외 객체를 그대로 남기고 새 전체 제외와 실제 사용자 근거를 추가한다. 해당 검사는 실행하지 않으며 전체 행 하나를 UNRUN으로 유지한다. 제외는 같은 승인 뒤 실제 UserBoundary를 참조하고 기존 제외를 조용히 취소하지 않는다. 빈 적용 정의·수용 조건 완화·환경 민감성 해제는 좁은 개정으로 허용하지 않는다.
4. 새 Stage8 요청은 `schema:ody.stage8-work-request.v3`, `definition_revision:<저장한 전환 ID>`와 그 전환의 정확한 활성 `definition`을 사용한다. 나머지 선택·실제 capture·준비/위임은 기존 계약을 따른다. 저장 지시는 `ody.stage8-work-plan.v3`, 실제 영수증은 `ody.verification-run.v3`이며 같은 개정에 결속된다. 형식만 v3로 바꾸거나 과거 개정을 참조해 정의를 바꿀 수 없다.
5. 영향 없는 직접 원본 PASS만 현재 입력·모든 중간 변경과 개정 검토 후 채택한다. 바뀐 명령·이후 FAIL·A→B→A·환경 민감 결과와 다른 Adopt는 재사용하지 않는다. 새 입력 대기·단일 예약·버전별 실패 범위·원래 결과 반환·봉인 뒤 실행 금지·누적 사용자 철회를 유지한다. 검토된 1/2→3 전환에서 성공 선행조건이 없는 검사에 None→명시적 빈 목록만 추가된 경우는 기존 의미가 같다고 판정한다. 관계 추가/삭제·명령/입력 변경·제외·A→B→A는 계속 재사용을 막고 정책 버전 역행은 허용하지 않는다.

공식 `result`는 정확한 correlation line 뒤 `XAVI_STAGE8_CHECK_MATRIX_V2`와 `xavi.stage8-check-matrix.v2` JSON을 만든다. `definition_revision`, 전체 `rows`, `coverage.required/active/excluded`, `scope`, `limitations`, 검사별 상세·실제 영수증 근거가 함께 저장·검증된다. 전체 제외 행은 UNRUN이다. **RequiredSetSatisfied**는 현재 적용 검사가 충족됐다는 별도 판정이며 제외 항목의 PASS가 아니다. Stage9는 현재 적용 항목과 정확한 제외 근거를 함께 검증하고 보고서에 개정·전체/적용 수·제외 사유·미검증·신규/채택 수를 표시한다. 빈 적용 집합이나 미충족 항목을 성공으로 처리하지 않고 최종 완료 판단은 실제 남은 수용 조건에 따른다.

<a id="attempt-bound-argv"></a>

### 정의를 유지하는 시도별 argv

`definition.version:2/3`에서는 `command.argument_bindings`의 0부터 시작하는 argv 위치에 빈 문자열 슬롯을 명시한다. 예를 들어 `args:["scripts/verify.sh","--attempt","","--output-root",""]`, `argument_bindings:{"2":{"kind":"attempt-id"},"4":{"kind":"runtime-directory","path":"adapter/output"}}`를 사용한다. 등록된 결속 규칙도 불변 정의에 포함된다. runner는 원래 주입의 cycle/attempt와 저장된 BootstrapRoot에서만 다음 값을 계산한다.

- `attempt-id`: `<cycle-id>-stage8-attempt<sequence>`.
- `runtime-directory`: `<BootstrapRoot>/.xavi/validation/<cycle-id>/stage8-attempt<sequence>/runtime/<path>`. `path`는 빈 구성요소·`.`·`..`·절대 경로·역슬래시·제어문자가 없는 상대 경로다. runner가 현재 시도의 이 디렉터리를 준비하고 기존 scope/effect 검사를 실제 argv에 적용한다.

전체 argv 슬롯만 결속하며 임의 부분 문자열·환경·실행파일·의존 경로를 치환하지 않는다. 결속 없는 literal 명령은 기존 cycle ID 계약과 argv/환경을 그대로 유지하며 새 경로용 ID 제한을 적용하지 않는다. 제품 adapter는 이 값들을 독립된 새 시도의 위치로 사용하도록 준비돼 있어야 한다. 의미 있는 입력을 출력 경로로 숨기거나 기존 FAIL 자료를 덮어쓰는 권한이 아니다. 실제 실행 영수증에 완성된 명령/환경을 저장하고 원래 정의·시도로 재계산해 대조한다. 상태 응답에는 명령 hash를 표시한다. 기존 version1 정의와 영수증은 원래 직렬화와 재생을 유지한다. 이미 고정된 version1을 version2로 바꿀 때도 의미·범위를 검토하여 아래 정의 개정 또는 전체 재계획을 사용한다. argv 표현 버전 변경만으로 기존 정의 고정을 해제하지 않는다.

유효한 원래 PASS가 있으면 근거 없는 Execute를 거절한다. root가 실제 변경을 검토한 Adopt 또는 필요한 새 실행으로 정리한다. 명시적 재실행에는 해당 selection의 `rerun_request`로 실제 UserBoundary의 SourceRef(`record_id`, `order`, `payload_sha256`, `envelope_sha256`)를 연결한다. root는 원문이 그 검사의 재실행 요청인지 해석해야 하며 임의 사용자 메시지를 근거로 삼지 않는다. 요청은 원래 PASS 뒤에 있어야 하고 검사별 실행 예약 때 한 번 소비된다. producer의 실제 NotStarted가 확인되면 정식 새 시도에서 원래 요청을 이어 사용할 수 있지만, 효과 불명·실제 시작 이후에는 같은 요청으로 재실행하지 않는다. 정의·명령·필수 목록은 실제 위임 Pre 이후 같은 승인 아래 임의 변경할 수 없다. 정상 파일 내용 변경은 정의를 바꾸지 않고 새 스냅샷으로 반영한다. 실제 정의 변경은 아래 좁은 정의 개정 또는 전체 재계획으로 검토하며 미실행 지시의 기존 Revise 경로는 유지한다.

현재 Test 담당은 주입된 절대 `verification run --repo-root ... --injection-record-id ... --check-id ...`를 단독 명령으로 호출한다. embedded command를 따로 실행하지 않는다. runner가 기존 범위 검사·담당/주입·PASS 필요성·전체 입력·순서·버전별 성공 선행조건을 확인하고 SQLite에 단일 실행 예약을 먼저 저장한다. 같은 cycle/attempt/check는 도구 ID가 달라도 하나의 실행이다. 동시 요청의 승자만 시작하며 재전달은 기존 영수증 요약을 반환한다. 기존 경로 정책·host 권한을 넓히지 않고 현재 지시의 tmp/runtime과 새 출력 파일만 준비한다. definition3은 종료가 확인되고 입력이 보존된 실패 뒤 독립 검사를 계속하며 성공 선행조건을 충족하지 못한 검사만 UNRUN으로 남긴다. 과거 definition1/2는 첫 FAIL 뒤 신규 실행을 중단한다.

`verification status --repo-root ... --run-id ...`는 실제 마지막 관측을 반환한다. `start-unconfirmed`는 예약 후 시작 여부 불명, `completion-unobserved`는 spawn 관측 후 종료 불명이며 둘 다 재실행 근거가 아니다. `not-started`는 producer가 실제 setup/spawn 실패를 확인한 경우다. 같은 예약을 다시 시작하지 않으며 정식 반환 검토·새 시도를 거친다. host 승인 대기/거부는 기존 host 증거로 판단한다. PID 부재·시간 만료·응답 유실로 종료/실패를 합성하거나 대기 시간을 실행 제한으로 사용하지 않는다.

`verification result --repo-root ... --injection-record-id ... --scope <실제 범위> --limitations <한계>`가 최종 전체 입력과 실제 출력 파일 해시를 확인하고 CHECK 표·타입·경로·해시·실행/채택 근거를 조립한다. 모두 Adopt인 경우도 최종 입력 관측이 필요하다. AI는 설명만 제공하고 도구의 정확한 correlated 반환을 사용한다. PASS는 이 계약에서 **완전한 검사 프로그램의 exit 0**을 뜻한다. 단순 준비·screenshot 생성·브라우저 기동 성공을 품질 판정으로 등록하지 않는다. 수동/live 판단이 필수이면 그 판정까지 포함하는 검증 adapter가 필요하며 근거가 없으면 UNRUN/보류로 남긴다.

실행 영수증은 기존 canonical DB의 typed control(`VerificationExecution`, 코드 14)에 원래 주입·binding과 결속된다. 원문/해시는 보존하고 현재 관측·반환 수락·판단 대안·보고 재생이 같은 검증을 사용한다. 출력 일부가 유실돼도 실제 비정상 종료와 유효한 전후 입력이 확인되면 그 FAIL과 실제 후속 PASS/FAIL/UNRUN을 반환하며, 관측 오류(`observation_error`)와 남아 있는 출력 해시를 그대로 포함한다. 관측 오류가 있는 exit 0을 PASS로 인증하거나 오류를 반환에서 숨기는 것은 거절한다. 설명 정정은 기존 FAIL/UNRUN을 유지하며 재실행 권한이 아니다. 시작/종료가 불명인 프로세스를 자동 복구·재시작하는 기능은 제공하지 않는다. source/envelope/binary의 전후 대조는 파일 잠금이나 등록 스크립트 내부의 임의 실행 sandbox를 뜻하지 않는다.

<a id="read-verification-evidence"></a>

### 완료된 실행의 로그 읽기

`verification read-evidence --repo-root <BootstrapRoot> --run-id <원래 실행> --path <정확한 BootstrapRoot 상대 파일>`은 저장된 완료 실행에 연결된 기존 자료만 읽는다. status의 `artifact_read_argv`는 원래 stdout/stderr와 run을 채운 명령이고, 주입의 `read_evidence_argv`는 정확한 선언 파일을 지정할 형식이다. 임의 `tar`나 인터프리터 실행 권한을 넓히지 않는다. 현재 root는 같은 활성 cycle의 이전 실행도, 현재 Test는 자기 원래 지시의 실행만 읽는다. FAIL·입력 검토 대기·봉인은 읽기를 막지 않으며 FinalClose 뒤 새 요청이나 과거 Test의 실행권은 허용하지 않는다.

자료 범위는 원영수증의 artifact, 원래 시도의 정확한 `verification_evidence_files`, 또는 `runtime_paths.output_roots` 중 해당 검사 명령에만 결속된 출력 디렉터리의 정확한 파일이다. 여러 검사 명령이 같은/겹치는 runtime을 사용하면 그것만으로 파일 소유를 확정하지 않는다. 필요한 archive를 정확히 선언하는 기존 준비 계약을 사용한다. `original_sha256`은 완료 당시 실제로 저장된 해시이며, 최초 해시가 없는 archive에서는 null이다. `observed_sha256`과 `member_sha256`은 이번 조회의 관측이며 소급 실행 영수증·검사 PASS가 아니다.

plain tar의 한 일반 파일은 `--member './process/example.stderr'`로 읽는다. 선행 `./`만 비교 시 허용하며 원래 member 이름도 반환한다. 링크·중복 member·절대/상위 이탈·파일 변조는 거부하고 디스크로 추출하지 않는다. `--max-bytes`는 JSON·연속 읽기 명령·개행을 포함한 총 응답 바이트 예산이다(기본8192). UTF-8 로그의 `content`와 범위를 확인하고 다음 페이지는 `next_argv`의 `--offset`·관측 `--sha256`을 그대로 사용한다. 출력 예산이 신원과 원문을 담기에 부족하거나 로그가 UTF-8이 아니면 해당 읽기의 오류로 알린다. 경로/member/해시 오류는 원래 DB·파일·FAIL/UNRUN·봉인·권한을 변경하지 않으며 독립 실행의 중단 사유가 아니다.

<a id="input-review-and-confirmed-no-commit"></a>

## 실행 중 입력 검토와 확정 미커밋의 재처리

`query_grants_execution:false`는 조회가 새 권한을 발급하지 않는다는 뜻이다. `execution_authorized:false`는 호환용 deprecated 별칭이며 현재 배정의 금지 판정이 아니다. 명시적인 `review-inputs`의 `current_execution`은 현재 담당·검토 상태·제한·미확정 예약·시작/봉인 조건을 기존 실행 판정으로 설명한다. 호스트 승인은 미확인으로 두고 실제 시작 때 재확인한다. 일반 run/result와 현재 상태 보기는 간단한 배정 상태만 사용하며 상세 설명을 매번 다시 계산하지 않는다. 조회 뒤 새 입력·철회가 오면 실제 최신 판정이 우선하고, 봉인·반환을 재개하지 않는다.

새 대화 원문은 계속 정식 UserBoundary로 저장한다. 현재 root는 `verification review-inputs --repo-root <BootstrapRoot> --injection-record-id <현재 주입>`으로 아직 검토하지 않은 원문과 정확한 참조를 읽는다. 같은 명령에 `--input-json '{"through":"<마지막 입력 record_id>","decision":"continue-unchanged","reason":"<범위·수용 조건·입력에 미치는 실제 영향 판단>"}'`를 넣으면 해당 입력까지 빠짐없이 검토를 저장한다. 실제 변경이면 `change-required`를 쓴다. 문구·키워드로 의미를 자동 판정하지 않는다. Test 담당은 읽기만 가능하다.

새 검토는 별도 canonical control `VerificationInputReview`(wire16, `ody.verification-input-review.v2`)이며 현재 root·원래 주입·정확한 입력 원문 참조에 묶인다. 작성자 신원은 정식 `RecoveryAuthority`와 현재 root 경계의 실제 session/turn으로 구성하고, `root`·`inputs`에는 원래 사용자 출처의 정확한 참조를 보존한다. 기존 지시·채택 검토·승인·attempt를 수정하지 않는다. 미검토 상태에서는 신규 예약과 최초 결과 봉인을 기다리고, 무영향 검토 뒤 같은 시도의 미예약 검사만 계속한다. 이미 봉인된 결과는 새 입력 검토가 남아 있어도 원래 result 명령으로 읽기 전용 조립·반환한다. root는 새 입력을 검토하기 전에는 그 반환을 판단할 수 없다. 이미 실행한 PASS/FAIL·효과 불명 예약을 재실행할 권한이 아니다. source/envelope/binary·수용 조건·버전별 성공 선행조건 검사는 그대로 적용한다.

과거 `ody.verification-input-review.v1`은 당시의 runtime 복사·참조 계약으로 읽는다. 사용자 신원을 작성자로 복사한 v1을 올바른 root 신원으로 보정하지 않으며, 공통 복구는 계속 `Ambiguous`로 판정한다. 정상 root 신원을 갖춘 v1은 `Exact`를 유지한다. 기존 기록 바이트·해시·종료 상태는 변경하지 않는다.

저장/조회 응답의 `notify_current_worker`가 있으면 root는 그 대상·본문을 기존 `followup_task`로 전달한다. Pre는 현재 root/session/turn·같은 Stage8의 원래 담당·저장된 검토·미봉인/미반환 상태를 확인한다. 호스트의 암호화된 본문은 문장 일치나 지시 권한의 증거로 사용하지 않는다. 담당은 메시지를 깨움 신호로만 받고 같은 주입의 저장된 검토를 다시 읽는다. `send_message`는 금지한다. 저장 후 응답은 새 snapshot을 읽어 더 새 미검토 입력이나 봉인이 생겼으면 통지를 제공하지 않으며, Pre에서도 당시 상태를 재검사한다.

미검토 상태이며 미봉인/미반환인 현재 담당만 native 이벤트를 기다린다. 이미 봉인됐으면 통지를 기다리지 않고 기존 결과를 반환한다. 검토가 대기보다 먼저 끝났으면 훅이 대기 호출을 실행하지 않고 원래 `review-inputs`를 바로 읽도록 안내한다. `assignment_sealed:false`, `assignment_returned:false`이며 무영향 검토일 때만 기존 실행권 안에서 미예약 검사를 계속한다. 대기 거절 안내는 FAIL·봉인·최종 반환을 만들라는 뜻이 아니다. 중복 통지는 읽기만 반복할 수 있고 예약·실행권을 만들지 않는다. 늦은 통지 Post는 과거 검토/담당과 연결된 raw 관측만 남기며 전달 성공이나 재개를 증명하지 않는다. 실제 일반 followup의 Pre가 있는 Post는 그 원래 계약으로 처리한다. 실제 호스트에서의 전달·깨움 확인은 코드 검사와 별도다.

검사 중·seal 직전·seal 뒤/최종 판단 전 입력을 모두 검토한다. 실제 반환 뒤의 입력 검토는 원래 담당을 재시작하지 않는다. `change-required`이면 남은 실행을 멈추고 원래 검사표와 미수행 요구를 반환한다. root는 현재 역할 안의 좁은 정의 개정이면 검토한 `target:8` 전환과 새 v3 시도를 사용하고, 제품 수정·목표/수용 조건 변경이면 원래 결과와 미수행 요구를 Stage9에 보고한다. 별도 작업은 실제 사용자 Start 뒤 새 계획·승인을 받는다. PASS를 FAIL로 바꾸거나 8→2/7로 돌아가지 않는다. 새 입력이 추가되면 기존 유효한 변경 판단을 보존한 채 그 입력도 검토한다.

새 실행 영수증은 기존 정의에서 `ody.verification-run.v2`, 저장된 개정 정의에서 `ody.verification-run.v3`를 사용하며 둘 다 실행/봉인 시 검토 경계를 적용한다. 현재 managed 작업의 새 판단은 영수증 v1/v2/v3 모두 미검토 입력을 먼저 검토한다. 기존 `ody.verification-run.v1`의 원문·해시·당시 재생 규칙과 이미 수락된 판단은 유지한다. Stage9의 과거 PASS 소비는 정확한 Stage8 판단 직전 prefix에서만 검증하므로 이후 단계의 질문이 그 수락을 소급 취소하지 않는다. 이미 저장된 동일 관측의 재전달은 원래 영수증을 조회하고 실행권을 주지 않는다.

검토 저장 응답이 유실되면 정확히 같은 root/주입/입력 끝/판단/이유의 요청만 기존 검토 기록으로 응답한다. 다른 판단·이유로 덮어쓰지 않으며 이후 새 입력은 계속 미검토다. 읽기 응답의 `last_review_record_id`와 `notify_current_worker`로 저장된 사실을 다시 확인·전달할 수 있다. 새 정식 root도 그 사실을 전달할 수 있으나 이전 작성자의 권위를 빌리지 않고 현재 root/turn과 원래 실행 중 담당을 검사한다. 미검토 입력이 남거나 이미 봉인/반환했으면 통지 대상으로 제공하지 않는다.

저장 오류는 typed `StaleHead + ConfirmedNoCommit`일 때만 최신 전체 검증 snapshot을 읽고 동일 관측의 append를 한 번 더 검토한다. 매번 현재 역할·주입·시도·입력·앞선 결과가 유효해야 한다. 같은 예약이 먼저 저장됐다면 새 실행 없이 그 결과를 조회한다. 새 사용자 입력이 있으면 검토 대기이며 새 attempt가 필요하지 않다. 두 번째 충돌은 `reservation-not-committed`와 현재 상태를 반환하고 무한 재시도하지 않는다. Unknown·다른 Storage 오류·실제 시작 뒤 관측 실패는 제품 재실행 근거가 아니다. 예약 commit의 새 단일 승자만 spawn하며 관측 append 재처리는 spawn을 호출하지 않는다.

## 기존 v1 계약과 과거 기록

아래는 `ody.stage8-work-request.v1`의 입력·반환과 제품 적용 지침이다. 과거 원문/해시/재생을 유지하며, v2 선택 전에만 기존 자유 입력 경로를 사용할 수 있다. v1 해시나 무근거 과거 PASS를 v2의 실제 산출 근거로 자동 승격하지 않는다.

## 현재 입력을 새로 작성한다

Stage4의 승인된 전체 필수 검사를 안정된 ID로 유지한다. 검사마다 수용 조건, 관련 제품/실행파일/검사 분기/공통 helper/fixture/설정 입력과 재검사 확대 조건을 정한다. AI가 실제 변경 hunk·호출자를 검토하여 영향을 판단하고 Ody는 그 판단의 출처와 동일성·현재 권위를 검증한다. 해시가 같다는 사실만으로 의미 검토가 끝나지 않는다.

root가 보내는 새 객체의 필드는 다음과 같다. 이전 객체를 spread·append하지 않는다. 프로그램이 아래 `binding`을 만들어 저장하므로 caller가 옛 binding을 보내면 거절한다. 과거 지시문·재사용 계약을 중첩한 추가 필드는 이 명시적 계약 안에서 거절하며, 이미 저장한 원문을 필터로 삭제하지 않는다.

| 필드 | 내용 |
| --- | --- |
| `schema` | `ody.stage8-work-request.v1` |
| `current_task` | 이번 승인 목적·범위 안의 현재 검사 작업 |
| `change_summary` | 이번 실패·정확한 수정·영향 검토·불명확한 점 |
| `frozen_inputs` | 시도 전체 입력의 `{key, sha256}` 배열. `source`·`envelope`·`binary` 키로 제품 소스 전체 manifest, 검사기/설정 전체 envelope, 사용할 binary 또는 부재 표현을 포함한다. 추가 입력도 가능하다. 실제 도구로 산출한다. |
| `checks` | 아래 항목 객체의 **전체 필수 목록**. 실행 Pre 또는 실제 반환이 생긴 목록은 같은 승인 아래서 누락·추가·중복을 허용하지 않는다. 아직 실행하지 않은 지시의 누락은 기존 정식 Revise로 바로잡을 수 있으며, 이 계약이 수정 권한을 부여하지는 않는다. |
| `execution_order` | `execute`로 선택한 ID만, 실제 실행 순서대로 한 번씩 |
| `verification_evidence_files` | 선택 사항. 기존 계약과 같은 현재 시도 증거 상대 파일명 배열 |
| `runtime_paths` | 선택 사항. 기존 계약의 문자열 `TMPDIR`/`runtime_root`, 문자열 배열 `input_roots`/`output_roots`. 기존 현재 시도 경로 권한 검사를 그대로 사용한다. |

각 `checks` 객체는 `id`, `acceptance`, `inputs`, `environment_sensitive`, `action`, `reason`, `reviewed_changes`를 가진다.

- `inputs`는 그 검사의 실제 관련 입력 `{key, sha256}` 배열이다. 예를 들어 검증기 한 파일 안의 독립된 분기 hash는 범위를 `key`에 명시한다. 공통 helper는 소비하는 검사 모두의 입력에 포함한다. 파일 전체의 frozen envelope는 이 항목별 의존 목록과 별도로 유지한다. 일부 분기만 고쳤다는 이유로 전체 envelope hash를 줄이지 않는다.
- `action`은 `{"kind":"execute"}`, `{"kind":"adopt","source":{...}}`, `{"kind":"undetermined"}` 중 하나다. `reason`에 이번 실행/채택/보류의 의미 근거와 필요한 범위를 쓴다. 판정 보류는 PASS가 아니며 반환에서 UNRUN이다.
- 채택 `source`는 원래 성공을 **직접 실행한** 정식 반환의 `record_id`, `order`, `payload_sha256`, `envelope_sha256`이다. 최초 AgentReturn과 명시적 DelegatedFollowup Returned의 RuntimeBoundary를 모두 처리한다. 현재 상태의 `verification_view.checks[].origin`에서 객체를 그대로 가져온다. 같은 ID의 원래 항목을 선택하므로 다른 검사의 PASS를 가져올 수 없다. 채택을 다시 채택하는 참조 사슬은 허용하지 않는다.
- `reviewed_changes`는 origin 이후 현재 cutoff까지 실제로 검토한 변경 근거 ID 배열이다. 현재 보기의 `changes_to_review`가 코드 근거·구현/정정 반환·사용자 입력·계획/승인 변경을 순서대로 제공한다. 실제 새 hunk·의미는 필요한 원문 조회로 읽고 ID만 복사해 검토했다고 주장하지 않는다.
- `environment_sensitive: true`인 외부 서버·GUI·OS 상태 검사는 현재 실행한다. 이 버전은 파일 hash만으로 외부 상태의 유효기간이나 현재 상태를 추정하지 않는다. 실제 환경 의존을 숨겨 false로 바꾸지 않는다.

같은 `inputs`라도 원래 PASS 뒤 FAIL이 있으면 이전 성공을 채택할 수 없다. 입력 A→B→A도 같으며, 그 실패 이후의 실제 성공을 직접 출처로 선택해야 한다. 승인/계획이 바뀌었으면 이전 범위의 성공을 자동 채택하지 않는다. 원래 반환에 항목별 입력 근거가 없는 과거 계약은 정확히 읽고 보존하지만 새 계약이 그 근거를 합성하지 않는다. 이 경우 필요한 현재 검사를 실행하거나 기존 자유 형식 경로에서 실제 근거를 검토한다.

현재 반환은 기존 후속·중단 관계의 선택 규칙으로 결정한다. 복구용 ReturnProof에 보존한 실제 FAIL도 오래된 PASS 채택을 차단하며, 현재 보기의 `reuse_blocked_by`에 직접 출처를 남긴다. 읽을 수 없는 최신 검증 근거도 임의로 무시하지 않는다. ReturnProof 자체는 정식 PASS 출처나 현재 채택된 검사표가 아니므로 그 내용으로 정식 반환을 교체하지 않는다.

dispatch는 선택을 실행 전 검증하고 현재 cycle·attempt·owner·승인/계획·cutoff에 묶은 `ody.stage8-work-plan.v1`을 기존 InjectionBundle에 저장한다. 순수 준비 함수와 현재 보기 조회는 새 상태·위임·진행 알림을 만들지 않는다. 실제 dispatch 저장·실행은 기존 권한과 사건 경계를 따른다. 상태가 변한 후에는 현재 명령을 다시 받아야 한다. 과거 입력 전문은 보존하고 `--instruction-content references`, 기보유 반환 hash, 필요한 `full_context_argv`를 사용한다. 과거 Stage8→7 기억은 원래 실패·미수행·원문 참조와 함께 판독하며 신규 역단계 실행권으로 사용하지 않는다.

## 사용자 제품 검증기에 별도로 적용할 변경

검증기 코드의 수정은 해당 제품을 대상으로 승인된 작업싸이클에서 수행한다. Ody 유지보수나 배포 업데이트는 `project/`를 바꾸지 않는다. 다음을 제품의 기존 명령/저장 방식에 맞춰 적용하며 개인 검증기를 Ody 배포물에 포함하지 않는다.

1. `prep`은 새 시도 디렉터리와 전체 입력 snapshot을 고정하고 현재 계획을 읽는다. 모든 이전 성공을 UNRUN으로 바꾸거나 format/regression/release를 호출하지 않는다. 신규 실행 대상만 아직 실행하지 않은 상태로 둔다.
2. 기존 실행파일 사용 가능성은 그 파일의 실제 hash·관련 소스·설정·빌드 근거와 현재 계획으로 확인한다. `binary_available`을 `release_ran_this_attempt`와 분리한다. 이번 시도의 release.status PASS를 모든 다른 검사의 선행조건으로 사용하지 않는다. 실제 새 build가 필요한 경우만 build를 실행 대상으로 지정한다.
   빌드 산출물과 이미 고정해 검사에 사용하는 binary를 구분한다. 새 build는 고정 입력을 덮어쓰지 않는 별도 산출 경로에 기록한다. 새 산출물을 다음 검사의 binary로 사용해야 한다면 그 실제 hash를 고정한 새 시도를 준비한다. 기존 실행파일을 그대로 쓸 수 있는 재시도에는 이 과정이나 새 release 성공을 요구하지 않는다.
3. 기존 `static` 묶음의 format·regression·release를 각각 호출할 수 있게 분리한다. 이들을 하나의 필수 검사로 승인했다면 root가 요구를 유지하며 하위 검사 계획을 먼저 명시해야 한다. 부분 실행을 전체 묶음의 신규 실행 성공으로 기록하지 않는다.
4. 채택 근거는 별도 `adopted` 항목으로 원래 반환/검사·입력·변경 검토에 연결한다. `.status` 파일을 복사하지 않고 `executed` 목록에도 넣지 않는다. 전체 필수 검사표에는 해당 성공이 채택임을 남긴다.
5. 매 실제 실행 전후에 같은 시도의 source·envelope·binary 전체 snapshot을 대조한다. 중간 수정은 거절하고 새 시도에서 영향을 다시 판단한다. 전체 hash 보호를 항목별 hash로 대체하지 않는다.
6. 제품 검증기에도 순서와 성공 선행조건을 구분한다. 새 definition3은 `execution_order` 안의 독립 검사를 계속하고 `requires_success`가 충족되지 않은 검사만 UNRUN으로 둔다. 자동 테스트 성공을 별도 빌드와 모든 기능 검사의 일괄 선행조건으로 삼지 않는다. 모델을 실제로 쓰는 검사만 모델 가용성에 연결하고, 기존 binary를 사용하면 새 빌드 성공의 산출물로 꾸미지 않는다. 과거 v1/definition1·2 결과는 당시 첫 실패 중단 계약으로 읽는다. 이미 검토한 유효한 채택 PASS·원래 FAIL·남은 UNRUN을 서로 구분한다. live checkpoint·승인·실제 결과 검토를 자동 통과시키지 않는다.

로그 준비/append 분기만 수정했다면 새 전체 envelope를 고정하고 그 분기와 남은 필수 검사만 선택할 수 있다. 공통 helper·제품/binary/fixture/config가 바뀌었다면 관련 항목을 함께 다시 검사한다. 범위가 불명확하면 이유와 필요한 검사를 명시한다. 자동 전체 재사용/자동 전체 재실행 규칙을 두지 않는다.

제품의 최종 정리 확인에서는 원래 관측 읽기와 성공 요구를 분리한다. `prior` 같은 조회가 PASS만 제공하면 PASS/FAIL/UNRUN/기록 없음과 실제 정리 사실을 읽도록 별도 제품 과제에서 보완한다. Ody 수정만으로 wrapper 내부의 독립 하위 검사나 수신자 제품 소스가 수정됐다고 하지 않는다.

## 반환·복구·보고

<a id="result-assembly"></a>

최종 기계 반환은 주입의 `result_argv`를 그대로 호출해 조립하고 출력 원문을 제출한다. **v2는 `--scope/--limitations`와 실제 receipt를 사용하며 아래 수동 관측 입력을 받지 않는다.** 기존 자유형·선택 v1은 `verification result --repo-root <BootstrapRoot> --injection-record-id <현재 주입> --input-json '<JSON>'`에 다음 관측을 제공한다. 이 명령은 검사·새 시도·기록 append·파일 쓰기를 하지 않는다.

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

`scope/limitations/name/method/actual_result`는 배열이 아닌 문자열이다. 전체 필수 검사 ID와 실제 상태를 넣으며, 자유형의 필수 목록 일치 여부는 원래 지시와 대조한다. `artifacts`는 **실제로 생성된** 선언 파일 이름 또는 정확한 전체 BootstrapRoot 상대 경로만 받는다. 없으면 `[]`를 사용하되 증거 누락을 성공으로 만들지 않는다. program이 정확한 선언 경로와 regular file bytes의 hash를 계산하며 미선언·중복·symlink·이전에 반환한 파일의 변조는 거절한다. 선택 v1에는 추가로 `verification: {frozen_before, frozen_after, executed}`를 넣어 **실제 측정한** 전체 입력 신원과 실행 순서를 제공한다. 아래 반환 예시의 세 필드와 같은 값 구조지만 `schema`는 조립기가 넣는다. 계획 hash를 관측값으로 복사하지 않는다. 직접 채택 출처와 basis도 저장된 주입에서 가져오며 입력으로 받지 않는다.

조립기는 기존 반환 validator와 같은 시도 FAIL 보존 검사를 출력 전에 적용한다. 오류가 나면 관측 입력의 형식만 정정하며 원래 실행·로그를 다시 만들지 않는다. 이미 최종 반환했다면 현재 정식 후속 실행 권한이 있어야 조립할 수 있다. 조립은 최종 반환의 저장·root 검토를 대신하지 않으며 과거 계약·원문 replay는 바꾸지 않는다.

기존 correlation과 `CHECK id PASS|FAIL|UNRUN` 전체 표를 유지한다. 새 expected_output은 상세 JSON의 각 검사에 `basis`를 추가한다.

```json
{"kind":"executed"}
{"kind":"adopted","source":{"record_id":"original-return","order":42,"payload_sha256":"<actual hash>","envelope_sha256":"<actual hash>"}}
{"kind":"unrun"}
```

상세 JSON의 schema는 기존 `xavi.stage8-report-evidence.v1`이며 검사별 이름·실제 방법·결과·범위/한계·artifact는 유지한다. 추가 `verification` 객체는 다음 형식이다.

```json
{
  "schema": "ody.stage8-execution.v1",
  "frozen_before": [{"key":"source","sha256":"<actual hash>"},{"key":"envelope","sha256":"<actual hash>"},{"key":"binary","sha256":"<actual hash>"}],
  "frozen_after": [{"key":"source","sha256":"<actual hash>"},{"key":"envelope","sha256":"<actual hash>"},{"key":"binary","sha256":"<actual hash>"}],
  "executed": ["C17", "C18"]
}
```

위 hash는 예시 자리표시자이며 실제 입력/반환에는 도구가 계산한64자리 값을 사용한다. `frozen_before/after`는 계획의 전체 목록과 일치해야 한다. 기존 v1/definition1·2에서 `executed`는 계획 순서의 앞부분이며 첫 FAIL 뒤 새 실행을 포함할 수 없다. 새 definition3은 실제 영수증 순서와 일치하는 중복 없는 부분열이고, 건너뛴 항목에는 실제 준비 불가·선행 실패/제외/미결정의 근거가 있어야 한다. 채택 후보도 현재 선행조건이 막히면 이번 행은 UNRUN이며 원래 PASS를 수정하지 않는다. 채택 수는 이번 실제 PASS 채택 행만 센다. 미실행 사유는 각 검사의 실제 결과 설명에 남긴다. 채택 항목은 원래 출처와 PASS를 유지하고 실행했다고 표시하지 않는다.

반환은 정식 저장·root 검토를 거친다. 선택 검증의 같은 시도에서는 후속 반환도 기존 FAIL 항목과 잔여 UNRUN을 유지해야 한다. 전체 결과를 FAIL로 남긴 채 실패 항목만 PASS로 바꾸거나 잔여 검사를 실행하는 것도 거절한다. 같은 검사 결과의 설명·근거만 정정하는 후속 반환은 가능하다. 거절된 실제 최종 반환은 기존 복구 증거로 보존하며 원래 FAIL을 덮지 않는다. 필요한 재실행은 정식 판단을 거친 새 시도에서 수행한다. 정상 전이, 미확정 효과의 복구, 실제 Stop/FinalClose는 바꾸지 않는다. 보고 입력·HTML은 신규 실행/이전 PASS 채택/UNRUN 수를 분리하며 모든 과거 실패를 보존한다. 단위 검사·입력 크기·설치 성공을 실전 토큰 절감이나 전체 원인 해결로 보고하지 않는다.

입력 검토의 실제 오분류는 `verification review-inputs` JSON에 `supersedes:<현재 유효한 검토 record_id>`를 추가하고 그 검토와 같은 `through`, 새 `decision`, 구체적인 `reason`으로 정정한다. v3 정정은 원래 입력 묶음·배정·현재 root에 결속하며 다른 입력의 changed·미검토 입력·봉인·반환을 지우지 않는다. 원래 v1/v2 원문은 유지한다. 변경된 입력도 원래 결과와 추가 요구를 보고할 수 있으며, 정정이나 새 사용자 입력으로 완료된 실행을 재개하지 않는다.

## 불변 상세 결과와 짧은 반환

새 관리형 `verification result`는 범위·한계 설명 저장 → 실행 봉인 → 전체 결과 객체 공개 → 짧은 참조 전달을 구분한다. `ody.verification-result.v1` 객체는 원래 cycle/attempt/instruction/runtime binding과 canonical hash에 결속한다. 공개 전에는 참조를 반환하지 않는다. 공개 뒤 출력이 실패해도 같은 객체를 재전달하며 검사·입력 capture·봉인을 반복하지 않는다. 과거 봉인에 원래 설명이 없으면 누락 사실을 표시한다.

반환은 `ODY_STAGE8_RESULT_REFERENCE_V1`이며 옛 inline matrix도 계속 읽는다. judgment·후속 반환의 FAIL 보존·Stage9/HTML은 application의 같은 해석 경로를 사용한다. 상세 읽기 명령은 `verification read-result --repo-root <BootstrapRoot> --cycle-id <cycle> --injection-record-id <instruction> --offset 0 --max-bytes 4096`이다. 전체 hash와 길이·`next_offset`·`done`·`next_argv`를 확인하고, 검사별 원문은 `--check-id <ID>`로 고른다. 이 조회는 파일 생성·검사 실행·결과 재구성을 하지 않는다. 같은 cycle의 root, 현재 Report, 원래 Test가 읽을 수 있으며 종료 뒤 읽기도 실행권을 부활시키지 않는다.

저장 결과의 `read-result --format checks`는 검사 ID와 실제 PASS/FAIL/UNRUN 목록을, `--format full`은 해시·바이트 길이와 전체 저장 원문을 JSON으로 stdout에 내보낸다. 두 형식은 offset/max-bytes/check-id와 함께 쓰지 않는다. 전체 내보내기는 모델 화면 잘림을 해결했다는 뜻이 아니며, 모델 검토에는 기본 페이지와 next_argv를 사용한다.
