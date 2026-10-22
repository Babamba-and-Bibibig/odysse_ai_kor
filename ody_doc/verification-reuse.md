# Stage 8의 검사별 근거와 선택 실행

이 문서는 Ody의 선택 검증 입력·반환 계약과 사용자 제품 검증기에 별도로 적용할 사항을 설명한다. 엔진 업데이트는 제품 스크립트를 수정하지 않는다. 기존 자유 형식 입력과 V1/V2 CHECK 반환은 유지한다. 새 계약은 root가 `cycle dispatch`의 현재 업무 입력에 `schema: "ody.stage8-work-request.v1"`를 명시할 때만 적용한다. 운영 권한·단계·마감은 [WORKFLOW.md](../WORKFLOW.md), 공통 보호는 [05-09](05_read_before_path_that.md#guard-05-09)·[05-10](05_read_before_path_that.md#guard-05-10)·[05-12](05_read_before_path_that.md#guard-05-12)를 따른다.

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
