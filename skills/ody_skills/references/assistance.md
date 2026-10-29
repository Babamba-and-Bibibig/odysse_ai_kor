# 실행 가능한 입력 보조 도구

현재 actionable의 `assistance.argv_prefix`가 제공한 설치 실행파일을 단독 명령으로 사용한다. 구현은 `systems/ody-assist/`에서 컴파일되므로 Python 래퍼는 필요 없다. 현재 루트와 배정된 담당은 managed Stage8을 포함해 이미 관측한 JSON을 변환할 수 있다. 다른 actor·임의 파일 입력·redirect·추가 명령의 권한은 생기지 않는다.

`<installed-ody> assist <operation> --input-json <JSON> --max-bytes <budget>`

입력이 호스트 명령줄 용량을 넘으면 `--input-json` 대신 `--input-stdin true`를 사용하고 이미 확보한 JSON을 현재 actor에게 허용된 native 표준입력으로 보낸 뒤 EOF로 닫는다. 완료까지 같은 명령 세션을 사용한다. 셸 redirect·파일 읽기·다른 인터프리터를 허용하지 않는다.

분할 전에 필요한 필드를 선택하고 도구 안에서 실제 직렬화된 선택 결과의 분량을 측정한다. 남은 **합산** 전달 용량 안에서 budget을 정한다. 개별 응답이 한도 안에 들어가도 JSON escape·metadata·래퍼 문구와 함께 반환하면 넘칠 수 있다. 응답은 `text`, `sha256`, `byte_length`, `offset`, `next_offset`을 포함한다. `--max-bytes`는 이 응답의 직렬화된 JSON 전체와 마지막 LF를 포함하지만 바깥 도구의 다른 결과는 포함하지 않는다. 바이트 수는 토큰 수가 아니므로 실제 내부·최종 토큰 한도도 지키고 용량이 불확실하면 선택 결과를 나눈다. 필요한 값·미독 본문만 반환하고 원문과 계산한 비교 결과는 도구 변수에 보관한다.

`next_offset`이 null이 아닌 동안 같은 출처를 `--offset <next_offset> --sha256 <sha256>`으로 이어 읽는다. 출처·hash와 실제 검토한 구간을 추적한다. hash만으로 읽기 영수증이 되지는 않는다. 출처가 바뀌면 이전 근거를 보존하면서 새 hash와 그 출처의 구간을 사용하며 옛 cursor를 새 본문에 적용하지 않는다. 없거나 거절된 원문을 이미 검토한 것으로 보지 않는다. 긴 한 줄이나 예상하지 못한 추가 줄을 포함해 필수 본문을 실제 끝까지 읽고 추측한 행 수로 완독을 판단하지 않는다. 분할 JSON은 도구 안에서 재조립한 뒤 해석한다. 전달만 잘렸다면 전체 응답을 반복하지 말고 확보한 같은 출처의 결과나 제공된 정확한 `output read` 참조에서 누락된 필수 구간만 회수한다. 보조 도구는 거절된 원문의 읽기 권한을 만들지 않는다.

| 동작 | 실제 입력과 사용 |
| --- | --- |
| `page` | `{"text":<이미 확보한 정확한 UTF-8>}`. 긴 한 줄도 겹치지 않는 바이트 구간으로 필요한 전체를 읽는다. |
| `select` | `{"documents":[{"id":<출처>,"value":<관측 JSON>}],"pointers":["/metadata/actor", ...]}`. 명시적 JSON 포인터를 쓰고 부재와 null을 구분한다. 선택하지 않은 중첩 본문은 제외한다. |
| `commands` | 현재 actionable JSON. 원래 argv/bindings·상태·cwd prefix·실행 조건을 소비한다. 추가 help/version/Git/interpreter 권한을 추정하지 않는다. |
| `delegation` | 정확한 `cycle prompt --format fields` 결과. Stage6/7은 `evidence:[{source:<실제 참조>,text:<실제 지적 또는 구현 반환>}]`와 제공된 `code_evidence_read_argv`를 전달한다. 새 Stage7의 `cautions`에 있는 정확한 정정 반환·read argv는 명시 값이 없으면 추출한다. `missing`을 확인하고 실제 근거를 읽어 보존된 필드와 근거를 한 번 전달한다. ID만으로 충분하지 않으며 기존 `correction_source` 대신 정의되지 않은 `correction_bases`를 만들지 않는다. |
| `definition` | `{"definition":<제안한 실제 managed 정의>}`. 환경 민감도를 판단하기 전에 검증된 고정 묶음·검사별 의존성·명령·수용 조건을 읽는다. 파일 산출·제품 준비·잠긴 정의 변경은 하지 않는다. |
| `verification` | 현재 actionable 또는 실제 `verification prepare` 검토와 자신의 `selections`. `missing_reviewed_changes`·전체 검사·`input_review`를 읽고 실제 영향 이유를 작성한다. 검토 누락은 Execute가 아니다. 실제 `rerun_request`와 엔진 후보·차단 근거를 보존한다. 이후 입력은 공식 `verification review-inputs`를 사용한다. |
| `diagnostic` | `{"facts":[{source,actor,stage,attempt,command,proposal,outcome,error,return,execution_receipt,limitations}]}`. 실제 확보한 사실만 제공한다. 도구는 원인을 미판정으로 남긴다. 제안/거절·프로세스 결과·수락된 반환을 구분한다. |
| `case-append` | `{"existing":<정확한 현재 Case 파일>,"addition":<새 문제 본문>}`. `before_sha256`을 다시 확인하고 현재 루트에게 허용된 patch 도구로 추가 patch를 한 번 적용한 뒤 기존 바이트 보존과 `after_sha256`을 확인한다. 도구는 쓰지 않으며 원본이 바뀌면 재준비한다. 기존 내용을 삭제·정리하지 않는다. |

호스트가 긴 훅 문맥을 자르면 첫 줄의 정확한 `output read` argv를 사용한다. 이는 해당 호출에서 **Ody가 만든 원래 응답**만 자체 해시 저장소에서 원래 작업공간·세션·에이전트와 연결해 읽는다. 반환된 해시/cursor로 이어 읽고 원래 제어·출처·버전 의미를 유지한다. 새 `cycle status`는 옛 호출이 아니다. 임의 `hook_outputs` 경로나 임시 디렉터리 전체를 읽지 않는다. 캐시 오류는 정확한 복구 참조가 없다는 뜻이지 원문 손상 증거가 아니다.

<a id="usage-and-cost"></a>

## 사용량과 비용

기존 관측으로 사용량·비용을 설명할 때 이 절을 적용하며 새 수집·회계 절차를 추가하지 않는다. 정상 과제 작업, Ody 차질, 조작·보조 도구 오류, 미관측 부분을 구분한다. 공식 합계에는 제공자·출처, 포함된 담당 범위, 기간·기준점과 집계 기준을 함께 보고한다. 누적 snapshot이나 합계에 이미 포함된 소계를 더하지 않는다. `cached_input`과 `cache_write_input`은 `input`에, `reasoning_output`은 `output`에 포함되며 `total = input + output`이다. 이 구성 요소를 다시 더하지 않는다. 이 관계만으로 청구 금액·고유 호출 포함 범위·원인별 귀속을 입증할 수는 없다.

사건별 측정이 없으면 범주를 보고하고 해당 토큰·시간·절감량은 미측정으로 표시한다. 제안·거절 횟수는 실행한 검사 수나 독립 결함 수가 아니다. 요청한 대기 timeout·출력 바이트·호출 감소만으로 실제 경과 시간·토큰·금전 절감을 입증할 수 없다. 누락된 값은 0이나 추정 비율이 아니라 미확인으로 남기며 사용량을 확인할 수 없어도 전달·종료를 막지 않는다.
