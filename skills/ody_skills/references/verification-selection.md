# 검사 선택

새 정의를 고정하기 전에 [실제 보조 명령](assistance.md)의 `definition`을 사용하고 현재 `verification_view`/`verification prepare` 자료와 명시적 선택으로 `verification`을 사용한다. 각 검사의 원래 근거·누락 검토 참조·환경 민감도·엔진 차단 근거를 읽는다. 출력은 준비 자료이지 검증·실행 권한이 아니다. 새 수정에는 [새 검증 코드 원칙](../../../ody_doc/05_read_before_path_that.md#fresh-verification)을 적용하며 기존 채택·재생 계약이 과거 테스트나 PASS로 새 검증을 대신할 권한은 아니다.

- 정의를 잠그기 전에 각 검사의 수용 조건·실제 호출자/입력·외부 상태·출력을 확인한다. 이름이나 재사용 희망이 아니라 실제 의존성으로 환경 민감도를 판단하고 이유를 기록한다. 래퍼는 결정적인 assertion에도 도구체인·파일시스템·GUI·서비스 의존성을 추가할 수 있다. 더 작은 검사를 제안할 때 필요한 검증 범위를 유지한다.
- 제품 생산 입력과 검증 입력을 구분한다. 제외 전에 실제 빌드 명령·manifest·build script·생성/include 입력·조건부 코드를 추적한다. 통합 테스트·test-only fixture는 배포 바이트를 만들지 않아도 검증 결과에 영향을 줄 수 있으며 같은 binary hash만으로 충분하지 않다. 실제 source·build/package 영수증·도구 신원·실패를 보존한다. 제품 파이프라인 변경은 승인된 제품 작업싸이클에서 하고 고정 정의 변경은 계획 개정·승인을 거친다.
- 새 요청 준비 때 [검증 계약](../../../ody_doc/verification-reuse.md)을 읽는다. 각 필수 검사의 현재 고정 정의·수용 조건·실제 의존성과 직접 PASS 출처를 사용한다. `environment_sensitive:true`는 현재 실행이 필요하며 같은 binary hash로 GUI·OS·외부 서비스 상태를 증명하지 못한다. 채택을 통과시키려고 플래그를 바꾸지 않는다.
- 실제 보충 입력 뒤 현재 actionable head/argv와 `verification_view.checks[].changes_to_review`를 함께 읽는다. 필요한 원문을 검토하고 `reason`과 정확한 `reviewed_changes`로 영향을 설명한다. 새 head나 복사한 ID 목록만으로 의미 검토가 되지 않으며 변화 없는 주기 조회를 추가하지 않는다.
- 지시가 등록됐다면 이후 입력에는 계약의 현재 입력 검토 동작을 사용한다. 일반 질문도 실제 입력으로 보존하고 의미를 판단한다. 실제 변경은 무영향 판단을 꾸미지 않고 기존 계획·승인 경로를 따른다.
- `retry-test` 또는 Execute 전에 이전 PASS가 왜 유효하지 않은지 확인한다. 유효한 직접 PASS가 남아 있으면 필드를 피하려고 실행하지 말고 채택 검토를 바로잡는다. 명시적 재실행은 실제 이후 사용자 요청의 SourceRef·범위를 `rerun_request`에 사용한다. 요청을 만들거나 무관한 질문을 재실행 요청으로 바꾸지 않는다. 무효 PASS는 채택할 수 없다. prepare 성공은 dispatch 승인이나 검사 실행이 아니다.
