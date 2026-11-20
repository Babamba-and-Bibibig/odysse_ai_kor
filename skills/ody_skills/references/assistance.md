# 실행 파일 입력 보조

현재 실행 가능한 `assistance.argv_prefix`에 제공된 설치 실행 파일을 사용하고, 하나의 독립된 명령으로 호출한다. 구현은 `systems/ody-assist/`에서 컴파일되므로 Python 래퍼는 필요하지 않다. 현재 root와 배정된 worker는 관리형 Stage 8을 포함해 이미 관측한 JSON을 변환할 수 있다. 다른 행위자, 임의의 파일 입력, 리다이렉트와 추가 명령에는 새 권한이 부여되지 않는다.

`<installed-ody> assist <operation> --input-json <JSON> --max-bytes <budget>`

입력이 호스트의 명령줄 용량보다 크면 `--input-json` 대신 `--input-stdin true`을 사용하고, 이미 관측한 JSON을 네이티브 명령의 표준 입력으로 보낸 뒤 EOF로 입력을 닫는다. 완료될 때까지 같은 명령 세션을 유지한다. 이는 셸 리다이렉트, 파일 읽기 또는 다른 인터프리터를 허용하지 않는다. 현재 행위자에게 이미 허용된 표준 입력 인터페이스만 사용한다.

페이징 전에 필요한 필드를 선택한 뒤, 도구 안에서 실제 직렬화된 선택 결과의 크기를 측정한다. 남은 **합산** 전달 용량 안에서 예산을 설정한다. 개별적으로는 들어맞는 응답도 JSON 이스케이프, 메타데이터와 래퍼 텍스트를 포함해 함께 반환되면 용량을 초과할 수 있다. 응답에는 `text`, `sha256`, `byte_length`, `offset`, `next_offset`가 포함된다. `--max-bytes`는 이 응답의 전체 직렬화된 JSON과 마지막 줄바꿈까지 포함하며, 바깥 도구의 다른 결과는 포함하지 않는다. 바이트는 토큰 수가 아니다. 실제 내부 및 최종 토큰 제한도 지키고, 용량이 불확실하면 선택 결과를 나눈다. 필요한 값이나 아직 읽지 않은 텍스트만 반환하고, 원본과 계산한 비교 결과는 도구 변수에 보관한다.

`next_offset`가 null이 아닌 동안 `--offset <next_offset> --sha256 <sha256>`로 같은 소스를 이어서 읽는다. 소스/해시와 실제 검토한 범위를 추적한다. 해시만으로는 읽었다는 증거가 되지 않는다. 소스가 바뀌면 이전 근거를 보존하면서 새 해시와 그 소스의 범위를 사용한다. 새 텍스트에 이전 커서를 적용하지 않는다. 없거나 접근이 거부된 소스를 이미 검토한 것으로 취급하지 않는다. 긴 한 줄이나 예상 밖의 추가 줄도 포함해 필요한 텍스트를 실제 끝까지 읽는다. 추정한 줄 수로 완전성을 판단하지 않는다. 나뉜 JSON은 해석하기 전에 도구 안에서 재조립한다. 전달만 잘렸다면 전체 응답을 반복하는 대신 캡처된 동일 소스 결과나 제공된 정확한 `output read` 참조에서 누락된 필수 범위를 복구한다. 보조 도구가 이전에 거부된 소스를 읽을 수 있게 해 주지는 않는다.

| 작업 | 실제 입력과 사용 방법 |
| --- | --- |
| `page` | `{"text":<already obtained exact UTF-8>}`. 긴 단일 행을 포함해 필요한 본문 전체를 겹치지 않는 바이트 범위로 읽는다. |
| `select` | `{"documents":[{"id":<source>,"value":<observed JSON>}],"pointers":["/metadata/actor", ...]}`. 명시적인 JSON 포인터를 사용한다. 부재와 null은 구별한다. 선택하지 않은 중첩 본문은 생략된다. |
| `commands` | 내부의 실행 가능한 `status.next_operation`. 원래 argv·바인딩, 상태, cwd 접두사, 실행 조건을 확인해 사용한다. 추가적인 `--help`, `--version`, Git 또는 인터프리터 권한을 추론하지 않는다. |
| `delegation` | 정확한 `cycle prompt --format fields` 결과. Stage 6/7에는 `evidence:[{source:<actual source reference>,text:<actual findings or implementation return>}]`와 제공된 `code_evidence_read_argv`를 제공한다. 새 Stage 7 프롬프트는 이미 `cautions`에 정확한 수정 반환을 담고 있다. 명시적 값이 없으면 도우미가 해당 반환과 제공된 읽기 argv를 추출한다. `missing`을 검토하고 실제 근거를 읽은 뒤 보존된 필드·증거를 한 번 전달한다. ID만으로는 충분하지 않다. 기존 Stage7 `correction_source`가 계속 권위 있는 기준이다. 해당 작업 입력 봉투에 `correction_bases`를 만들어 넣지 않는다. |
| `definition` | `{"definition":<proposed actual managed definition>}`. 준비 시 실제 스키마·예시를 확인하고 필요하면 제안된 정의를 한 번 검증한다. `definition.frozen`는 `source`, `envelope`, `binary` 배열을 포함하는 객체이며, 세 배열 모두에 바이너리를 포함한 실제 필수 입력이 있어야 한다. 각 검사의 `dependencies`도 배열이다. 환경에 대한 의미적 판단을 하기 전에 이 그룹, 명령, 수락 기준을 읽는다. 거부 후에는 지적된 필드를 수정한다. 변경하지 않은 입력을 다시 제출하거나 매 단계마다 검증을 반복하지 않는다. 이 작업은 파일을 캡처하거나 제품을 준비하거나 잠긴 정의를 변경하지 않는다. |
| `verification` | 최상위 `checks`가 있는 실제 준비 객체에 대해 `{verification_view: prep, selections}`를 전달하거나, 해당 필드에 `status.next_operation.verification_view`를 사용한다. `review` 래퍼는 유효하지 않다. `missing_reviewed_changes`, 관찰된 검사 전체, `input_review`를 확인한다. 영향 이유는 직접 작성한다. 검토가 없다고 Execute를 뜻하지는 않는다. 실제 `rerun_request`와 엔진 후보·차단 요인을 보존한다. 이후 입력에는 제공된 공식 `verification review-inputs` 작업을 사용한다. |
| `diagnostic` | `{"facts":[{source,actor,stage,attempt,command,proposal,outcome,error,return,execution_receipt,limitations}]}`. 실제로 확보된 사실만 포함한다. 도우미는 원인을 평가하지 않은 상태로 둔다. 보고서에서 제안·거부된 호출, 프로세스 결과, 채택된 반환을 구분한다. |
| `case-append` | `{"existing":<exact current Case file>,"addition":<new problem block>}`. `before_sha256`을 다시 확인하고, 현재 루트의 기존 허용 패치 도구로 준비된 추가 전용 `patch`를 한 번 적용한 다음, 기존 바이트가 바뀌지 않았는지와 `after_sha256`를 검증한다. 도우미는 쓰기를 수행하지 않는다. 원본이 바뀌었으면 다시 준비해야 하며, 이전 본문을 삭제·정리하지 않는다. |

호스트가 큰 훅 맥락을 잘랐다면 첫 줄에 `output read` argv가 제공된다. 이는 원래 워크스페이스/세션/에이전트 귀속 정보를 유지한 채, 자체 해시 결합 저장소에서 정확히 **그 호출에 대해 Ody가 생성한 응답**을 읽는다. 반환된 해시/커서로 이어서 읽는다. 원래 응답의 제어, 소스와 버전 의미를 유지한다. 더 최신인 `cycle status`는 이전 호출이 아니다. 임의의 `hook_outputs` 경로를 읽거나 임시 디렉터리 접근 범위를 넓히지 않는다. 캐시 오류는 정확히 그 대체 경로를 사용할 수 없다는 뜻이지, 원래 소스가 손상되었다는 뜻이 아니다.

<a id="displaying-a-current-status"></a>

### 현재 상태 표시

완전한 상태를 받아 성공적으로 파싱한 바로 그 도구 호출에서 해당 상태를 도구 변수에 보관하고 아래 판단 뷰를 반환한다. 명령에는 현재 객체를 사용한다. 반환·입력·전이 후에는 새 head와 그 argv를 사용한다. 문서 차이를 확인할 때는 먼저 `git -C <root> ls-files --error-unmatch -- <exact path>`를 사용해 어느 저장소가 해당 파일을 추적하는지 확인한다.

```js
function decisionView(status, reviewed) {
    const op = status.next_operation;
    if (op?.view !== "actionable") return status;
    const view = { ...op };
    for (const key of ["refresh_argv", "refresh_argv_bindings", "details_argv", "details_argv_bindings"]) {
        delete view[key]; // Available from the retained current status.
    }
    if (op.guidance_sha256 && reviewed?.guidance_sha256 === op.guidance_sha256 &&
        typeof reviewed.project_shell_command_usage === "string" &&
        op.project_shell_command_usage === reviewed.project_shell_command_usage &&
        op.assistance && JSON.stringify(op.assistance) === JSON.stringify(reviewed.assistance)) {
        delete view.project_shell_command_usage;
        delete view.assistance;
    }
    return { ...status, next_operation: view };
}
```

이 수신자의 현재 맥락에서 실제로 끝까지 읽은 원래 두 지침 필드로부터 `reviewed`를 전달한다. 크기가 제한된 외부 전달이 완전하게 끝났음을 확인한 뒤에만 해당 필드를 검토 완료로 처리한다. 데이터 누락·잘림·압축이 있으면 검토 완료 필드가 없는 상태에서 시작한다. 지침 다이제스트는 두 값을 사이클, 수신자, 턴, 압축 세대에 연결한다. 다이제스트만으로는 충분하지 않다. 합산 출력 예산에 맞게 판단 뷰를 선택하거나 페이지로 나누기 전에 현재 상태 전체를 별도로 저장한다. 실패, 부분 결과, 필드 재사용 수신 확인 또는 종료 제어는 원래 의미를 유지한다. 필요할 때는 보관한 현재 객체에서 정확한 명령 필드를 확인해 사용한다.

<a id="usage-and-cost"></a>

## 사용량과 비용

기존 관측을 바탕으로 사용량이나 비용을 설명할 때 이 절을 사용한다. 이 절은 수집 또는 회계 절차를 추가하지 않는다. 정상 작업, Ody 장애, 운영자/보조 도구 오류와 관측하지 못한 부분을 구분한다. 공식 합계는 제공자/출처, 포함된 행위자 범위, 기간/마감 시점과 집계 기준을 함께 보고한다. 누적 스냅샷이나 합계에 이미 포함된 소계를 더하지 않는다. `cached_input`과 `cache_write_input`는 `input`에 포함되고, `reasoning_output`는 `output`에 포함되며, `total = input + output`이다. 이 구성요소들을 다시 더하지 않는다. 이러한 관계만으로 청구, 중복 없는 호출 포함 범위 또는 원인 귀속이 입증되지는 않는다.

이벤트 단위 측정이 없으면 범주를 보고하고 각 범주의 토큰, 시간과 절감량은 미측정으로 표시한다. 제안/거부 횟수는 실행된 테스트 수나 독립된 버그 수가 아니다. 요청한 대기 타임아웃, 출력 바이트와 호출 수 감소만으로 경과 시간, 토큰 또는 금전적 절감이 입증되지는 않는다. 누락된 값은 0이나 추정 비중이 아니라 미확인으로 남긴다. 사용량을 확인할 수 없어도 결과 전달이나 종료를 막지는 않는다.

제공된 총량에 대한 조사를 요청받으면 먼저 원래 사이클, 설치된 개정판, 포함된 세션, 기간과 서로 다른 응답 ID를 결속한다. 해당 원본을 필요한 부분만 한 번 읽고, 각 응답의 input/cached/output/total을 실제 도구 이벤트와 연결한다. 준비, 검토, 실행 또는 자체 명령 대기는 근거로 구분되는 경우에만 분류한다. 경계가 겹치거나 누락된 부분은 미분류로 남긴다. 응답별 값과 누적 snapshot을 섞거나, 같은 응답을 여러 역할의 총량에 중복 산입하거나, 수신자의 실행을 현재 유지보수 비용으로 대체하지 않는다. 원본이 없으면 보고된 총량은 보고된 값으로 유지하고 대조·정합화는 미수행으로 남긴다. 그 공백을 채우려고 수집기, 관측자, 사용량 집계 API 또는 추정 절감량을 추가하지 않는다.
