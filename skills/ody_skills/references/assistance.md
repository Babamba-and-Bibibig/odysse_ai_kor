# 실행 파일 입력 보조

현재 실행 가능한 `assistance.argv_prefix`에 제공된 설치 실행 파일을 사용하고, 하나의 독립된 명령으로 호출한다. 구현은 `systems/ody-assist/`에서 컴파일되므로 Python 래퍼는 필요하지 않다. 현재 root와 배정된 worker는 관리형 Stage 8을 포함해 이미 관측한 JSON을 변환할 수 있다. 다른 행위자, 임의의 파일 입력, 리다이렉트와 추가 명령에는 새 권한이 부여되지 않는다.

`<installed-ody> assist <operation> --input-json <JSON> --max-bytes <budget>`

입력이 호스트의 명령줄 용량보다 크면 `--input-json` 대신 `--input-stdin true`을 사용하고, 이미 관측한 JSON을 네이티브 명령의 표준 입력으로 보낸 뒤 EOF로 입력을 닫는다. 완료될 때까지 같은 명령 세션을 유지한다. 이는 셸 리다이렉트, 파일 읽기 또는 다른 인터프리터를 허용하지 않는다. 현재 행위자에게 이미 허용된 표준 입력 인터페이스만 사용한다.

페이징 전에 필요한 필드를 선택한 뒤, 도구 안에서 실제 직렬화된 선택 결과의 크기를 측정한다. 남은 **합산** 전달 용량 안에서 예산을 설정한다. 개별적으로는 들어맞는 응답도 JSON 이스케이프, 메타데이터와 래퍼 텍스트를 포함해 함께 반환되면 용량을 초과할 수 있다. 응답에는 `text`, `sha256`, `byte_length`, `offset`, `next_offset`가 포함된다. `--max-bytes`는 이 응답의 전체 직렬화된 JSON과 마지막 줄바꿈까지 포함하며, 바깥 도구의 다른 결과는 포함하지 않는다. 바이트는 토큰 수가 아니다. 실제 내부 및 최종 토큰 제한도 지키고, 용량이 불확실하면 선택 결과를 나눈다. 필요한 값이나 아직 읽지 않은 텍스트만 반환하고, 원본과 계산한 비교 결과는 도구 변수에 보관한다.

`next_offset`가 null이 아닌 동안 `--offset <next_offset> --sha256 <sha256>`로 같은 소스를 이어서 읽는다. 소스/해시와 실제 검토한 범위를 추적한다. 해시만으로는 읽었다는 증거가 되지 않는다. 소스가 바뀌면 이전 근거를 보존하면서 새 해시와 그 소스의 범위를 사용한다. 새 텍스트에 이전 커서를 적용하지 않는다. 없거나 접근이 거부된 소스를 이미 검토한 것으로 취급하지 않는다. 긴 한 줄이나 예상 밖의 추가 줄도 포함해 필요한 텍스트를 실제 끝까지 읽는다. 추정한 줄 수로 완전성을 판단하지 않는다. 나뉜 JSON은 해석하기 전에 도구 안에서 재조립한다. 전달만 잘렸다면 전체 응답을 반복하는 대신 캡처된 동일 소스 결과나 제공된 정확한 `output read` 참조에서 누락된 필수 범위를 복구한다. 보조 도구가 이전에 거부된 소스를 읽을 수 있게 해 주지는 않는다.

| 작업 | 실제 입력과 용도 |
| --- | --- |
| `page` | `{"text":<already obtained exact UTF-8>}`. 긴 한 줄도 포함해 필요한 모든 텍스트를 겹치지 않는 바이트 범위로 읽는다. |
| `select` | `{"documents":[{"id":<source>,"value":<observed JSON>}],"pointers":["/metadata/actor", ...]}`. 명시적인 JSON 포인터를 사용한다. 부재와 null은 서로 다르다. 선택하지 않은 중첩 본문은 생략된다. |
| `commands` | 현재 실행 가능한 JSON. 원래 argv/바인딩, 상태, cwd 접두사와 실행 조건을 읽고 반영한다. 추가 `--help`, `--version`, Git 또는 인터프리터 권한을 추론하지 않는다. |
| `delegation` | 정확한 `cycle prompt --format fields` 결과. Stage 6/7에는 `evidence:[{source:<actual source reference>,text:<actual findings or implementation return>}]`과 제공된 `code_evidence_read_argv`를 전달한다. 새 Stage 7 프롬프트는 이미 `cautions`에 정확한 수정 반환을 담고 있다. 명시적 값이 없으면 보조 도구가 그 반환과 제공된 읽기 argv를 추출한다. `missing`을 검토하고 실제 근거를 읽은 뒤 보존된 필드/근거를 한 번 전달한다. ID만으로는 충분하지 않다. 기존 Stage7 `correction_source`가 여전히 기준이다. 해당 작업 입력 봉투에 `correction_bases`를 만들어 넣지 않는다. |
| `definition` | `{"definition":<proposed actual managed definition>}`. 환경에 대한 의미 판단을 내리기 전에 검증된 정의의 고정된 그룹, 검사별 의존성, 명령과 수용 조건을 읽는다. 이는 파일을 캡처하거나 제품을 준비하거나 잠긴 정의를 변경하지 않는다. |
| `verification` | 현재 실행 가능한 JSON 또는 실제 `verification prepare` 검토에 직접 작성한 `selections` 배열을 함께 전달한다. `missing_reviewed_changes`, 관측된 검사 전체와 `input_review`를 살핀다. 영향 이유는 직접 작성한다. 검토가 없다고 Execute를 뜻하지는 않는다. 실제 `rerun_request`와 엔진 후보/차단 요인을 보존한다. 나중에 들어온 입력에는 제공된 공식 `verification review-inputs` 작업을 사용한다. |
| `diagnostic` | `{"facts":[{source,actor,stage,attempt,command,proposal,outcome,error,return,execution_receipt,limitations}]}`. 실제로 확보된 사실만 포함한다. 보조 도구는 원인을 평가하지 않는다. 보고에서 제안/거부된 호출, 프로세스 결과와 채택된 반환을 구분한다. |
| `case-append` | `{"existing":<exact current Case file>,"addition":<new problem block>}`. `before_sha256`를 다시 확인하고, 준비된 추가 전용 `patch`를 현재 root에게 이미 허용된 패치 도구로 한 번 적용한 뒤, 기존 바이트가 바뀌지 않았는지와 `after_sha256`를 검증한다. 보조 도구는 쓰지 않는다. 원본이 바뀌었다면 이전 텍스트를 삭제/정리하지 말고 다시 준비해야 한다. |

호스트가 큰 훅 맥락을 잘랐다면 첫 줄에 `output read` argv가 제공된다. 이는 원래 워크스페이스/세션/에이전트 귀속 정보를 유지한 채, 자체 해시 결합 저장소에서 정확히 **그 호출에 대해 Ody가 생성한 응답**을 읽는다. 반환된 해시/커서로 이어서 읽는다. 원래 응답의 제어, 소스와 버전 의미를 유지한다. 더 최신인 `cycle status`는 이전 호출이 아니다. 임의의 `hook_outputs` 경로를 읽거나 임시 디렉터리 접근 범위를 넓히지 않는다. 캐시 오류는 정확히 그 대체 경로를 사용할 수 없다는 뜻이지, 원래 소스가 손상되었다는 뜻이 아니다.

<a id="usage-and-cost"></a>

## 사용량과 비용

기존 관측을 바탕으로 사용량이나 비용을 설명할 때 이 절을 사용한다. 이 절은 수집 또는 회계 절차를 추가하지 않는다. 정상 작업, Ody 장애, 운영자/보조 도구 오류와 관측하지 못한 부분을 구분한다. 공식 합계는 제공자/출처, 포함된 행위자 범위, 기간/마감 시점과 집계 기준을 함께 보고한다. 누적 스냅샷이나 합계에 이미 포함된 소계를 더하지 않는다. `cached_input`과 `cache_write_input`는 `input`에 포함되고, `reasoning_output`는 `output`에 포함되며, `total = input + output`이다. 이 구성요소들을 다시 더하지 않는다. 이러한 관계만으로 청구, 중복 없는 호출 포함 범위 또는 원인 귀속이 입증되지는 않는다.

이벤트 단위 측정이 없으면 범주를 보고하고 각 범주의 토큰, 시간과 절감량은 미측정으로 표시한다. 제안/거부 횟수는 실행된 테스트 수나 독립된 버그 수가 아니다. 요청한 대기 타임아웃, 출력 바이트와 호출 수 감소만으로 경과 시간, 토큰 또는 금전적 절감이 입증되지는 않는다. 누락된 값은 0이나 추정 비중이 아니라 미확인으로 남긴다. 사용량을 확인할 수 없어도 결과 전달이나 종료를 막지는 않는다.
