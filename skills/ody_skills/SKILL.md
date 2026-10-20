---
name: ody-job-cycle
description: 승인된 Ody 작업싸이클의 위임·반환 검토·후속 실행·수정·검증·최종 전달을 운용할 때 사용한다. 반복되는 명령·기록·대기 실수를 방지하며 자체로 싸이클 제어 권한을 부여하지 않는다.
---

Ody 작업싸이클은 사용자 과제 하나의 계획·위임·실제 반환 검토·DB 지시/판단/결과·최종 전달을 연결하는 유한한 단위다. 정상 Stage10 완료나 허용된 예외 실패 종료는 실제 root Stop·History 결속·자동 해제로 끝나며 추가 종료 표식은 필요 없다. 종료는 성공이 아니며 실패·남은 일을 보존하고 terminal 싸이클을 다시 열지 않는다. `작업_계속)`은 Stage3 계획 전용이고 복구·종료는 문제 발생 시 수동 개입이다. 승인·질문·담당 대기는 진행 중 상태다. 치명적 오류 예외를 포함한 상세 계약은 [WORKFLOW](../../WORKFLOW.md)를 따른다.

1. 범위·명령: 현재 모드를 지킨다. 제품 shell·stdin 처리기는 `cd -- '<ProjectRoot>' && <command>`를 사용하며 `workdir`만으로 불충분할 수 있다. 문서는 목록의 실제 절대 경로를 읽는다. Ody executable/argv는 래퍼·redirect 없이 단독 제출한다. `ls/stat/wc/git diff`도 actor·Stage·실제 cwd·모든 대상을 확인한다. 옛 dispatch 경로는 현재 권한이 아니다. 제품 manifest·관측 도구로 계획하고 `/Applications` 같은 미선언 호스트 경로를 미리 탐색하지 않는다. 브라우저 접근은 Stage8 계약으로 준비한다. 조회 거절은 소프트웨어 부재·제품 실패 증거가 아니며 다른 경로/도구/actor/권한 요청으로 우회하지 않는다.
2. 권위: 미종료 싸이클의 실제 보충 입력·반환·전이 뒤 actionable `cycle status`를 갱신한다. `final-close` 실행 중이면 그 결과를 먼저 소비하고 성공 시 추가 조회 없이 규칙10을 따른다. 보충 접수 보류는 호출 취소·새 권한이 아니다. 무변경 결과를 재사용하고 ID/hash 생성·stale 권위·완료 mutation 재실행을 하지 않는다.
3. 텍스트: 지원되는 `--stdin-text`와 길이/hash의 `auto`를 우선한다. 수동 hash·PTY는 필요할 때만 사용한다. `JSON.stringify`는 shell quote가 아니며 원문·줄바꿈을 보존한다. patch는 정확한 현재 줄에 맞추고 불일치 뒤 실제 변경을 확인해 고친다. 긴 문단을 기억으로 재작성하지 않는다.
4. `omission-report` JSON의 `missing_information`, `discovery_basis`, `impact`, `required_correction`은 모두 객체가 아니라 문자열이다. 제출 전에 검증한다.
5. `memory save --repo-root ... --session-id ... --task ... --input-json ...`: JSON에는 `title`, `summary`, `sections`가 필요하다. 필수 문자열 section은 `objective, scope, changes, decisions, verification, remaining, next_action, references`다. 확정된 Stage 8→7 뒤 재위임 전을 포함한 필수 경계에서 저장하되 매 단계 저장하지 않는다. 제공된 기억을 재사용하고 빠진 section만 읽는다.
6. 출력: 먼저 `wc -l -c`로 분량을 확인하고 제한된 비중복 `sed -n 'a,bp'` 또는 표적 `rg -n -e`를 사용한다. 합산 출력 한도를 지킨다. 해시·비교·복사는 도구 안에서 처리하고 필요한 결과만 반환한다. 마지막 읽기 위치를 기록하고 누락된 텍스트만 보충한다. agent 목록은 현재 task path로 좁힌다. 도구 코드의 V8은 Node가 아니므로 `structuredClone`·`TextEncoder`·파일 접근을 가정하지 말고 문서화된 전역값을 사용한다.
7. 실패: `PreEffectRejected`는 미실행이므로 현재 권위 안에서 바로잡는다. `PartialOrUnknownEffect`는 효과가 있을 수 있으므로 재시도 전에 확인한다. 첫 필수 검사 FAIL에서 해당 시도를 멈추고 나머지는 UNRUN으로 남긴다. 수정·재검사는 정해진 새 시도 경로로만 처리한다. 실제 결과로 제품 결함과 준비·측정·근거 처리 오류를 구분하고 원출처·범위·입력 동일성이 유효한 PASS는 재사용한다.
8. 위임: dispatch·반환 검토·후속 실행 전에 [Delegation](#delegation)을 적용한다. 세부 운용 규칙은 그 절이 소유한다.
9. Stage 8: 최상위 `verification_evidence_files`에 정확한 새 파일을 선언한다. `runtime_paths` 키는 `TMPDIR, runtime_root, input_roots, output_roots`다. 설명 속 경로는 접근 권한이 아니다. 필요한 호스트 승인을 받고 승인된 driver 호출을 고정한다. prefix는 interpreter 단독이 아니라 `[interpreter, exact-driver]`로 한정한다. prefix 저장 알림은 승인 UI가 표시됐다는 증거가 아니다. 브라우저 준비·반환 검토에는 [브라우저 검증](references/browser-verification.md)을 읽고 무관한 작업에는 주입하지 않는다.
10. 전달: live 검수 PTY는 판단까지 열어 두고 상세는 근거에, 제한된 출력만 터미널에 둔다. `final-close` 전에 요약을 준비하고 성공 시 추가 도구·commentary 없이 `frozen_user_response`를 정확히 반환한다. 보충 입력 뒤 일반 갱신보다 우선한다. 실제 root Stop이 History 결속·완료 싸이클 해제를 자동 수행하며 추가 종료 표식은 필요 없다. 새 turn·자연어 ‘계속’은 재개 권한이 아니다. 해제 뒤 승인된 Ody 유지보수는 현재 범위에서, 새 제품 변경은 정식 Start로 처리한다. 미반영 요청을 보존하고 옛 완료를 그 결과로 출력하지 않는다.

## 복구와 진단

- 제공된 제한적 공식 조회를 우선한다. 직접 DB 조회는 `sqlite3 -readonly -safe -init /dev/null '<DB>' '<SELECT>'`의 세 보호 옵션을 모두 사용한다. 모르는 schema는 한 번 확인하고 필요한 행·필드만 읽는다. 옵션 누락 거절은 명령 형식 오류이지 전역 장애·DB 쓰기 증거가 아니다. 전체 이력·무관 runtime을 덤프하지 않는다.
- 실제 중단·admission/읽기 거절·보이지 않는 승인·모순되는 Stop을 받으면 WORKFLOW §5.2.1을 즉시 적용한다. 조사 완료 전에 단계/시도·마지막 성공·관측한 차단·다음 확인을 알린다. 시간만으로 장애를 만들지 않고 외부 서비스·Ody 복구·호스트 권한·AI 명령/대기 오류를 구분한다.
- 내부 `daemon_recovery`·Stop·InterruptedTurn은 실제 사용자 입력이나 현재 root admission이 아니다. 원래 child·Stage·attempt·효과 불명을 보존하며 정상 미종료 인계는 일반 사용자 입력으로 복원될 수 있다. 기본은 Stage10 완료다. 치명적 오류로 진행·허용된 복구가 불가능하고 완료 원칙 때문에 무익한 실패/거절 반복에 갇히면 WORKFLOW §3.10/§5.2에 따라 오류·복구 결과·보존 결과·남은 일을 보고하고 현재 root가 Case에 문제·근거를 추가한다. 반복·대기 시간을 채우지 않는다. 실제 Stop·실패 저장·History·해제를 각각 확인한다. 기록/종료도 막히면 가능한 근거·미완료를 알리고 반복하지 않는다. 종료 표식 합성·효과 불명 재실행·대체 싸이클 시작은 금지하며 정상 대기는 연결을 유지한다.
- `running`은 도구/검사 진행 증거가 아니다. 관측한 지연은 정확한 child의 마지막 실제 사건을 제한적으로 확인한다. 후속 결과 없는 PermissionRequest는 미확정이다. 표시 이름을 runtime ID에 연결하고 전역 안내·상세 화면·결정 control을 구분한다. 화면 부재 확인 뒤 같은 승인 요구·사용 불가 경로의 무기한 대기·UI 원인 추정을 하지 않는다.
- 읽기 거절은 actor·Stage/attempt·정확한 경로·동작·이유와 복구 binding/scope를 확인한다. 유실·손상 증거로 삼거나 우회·자동 승인·효과 불명 재실행·무권한 담당 교체를 하지 않는다. 연결 해제는 호스트 요청·프로세스 취소 증거가 아니며 늦은/미해결 사건을 보존한다.
- 작업싸이클의 Ody 문서는 읽기 전용이며 현재 root가 `ody_doc/03_defects_and_cases.md`의 기존 내용을 보존해 문제·근거만 추가할 수 있다. 기존 Case 수정/삭제/상태 변경·이력·다른 Ody 문서 쓰기는 금지한다. 정리/이관은 정식 해제 뒤 유지보수에서 [ody-maintenance-docs](../ody-maintenance-docs/SKILL.md)를 적용한다. 완료한 일·차단·확정/불명 효과·다음 허용 동작을 답하고 문서/스킬 교정과 복구·제품 검증·설치 runtime 수정을 구분한다. 요청 대기 시간은 실제 경과·절감 측정이 아니다. 전체 문서를 shell 인수로 넘기지 말고 확보 결과·정확한 허용 읽기를 재사용한다.

## Delegation

- 계약: [WORKFLOW.md](../../WORKFLOW.md) §3~4가 Stage 4~9의 역할·순서·최초 지시·반환·후속 실행·역할 starter 경로 표를 소유한다. 지시를 검증하고 현재 승인된 역할만 실행하며 무관한 과제나 임의 역할을 만들지 않는다. 루트는 전체 역할 starter를 시작 입력으로 다시 읽지 않는다. 역할 starter는 최소 책임·철학을 담고 현재 상태·이력·cycle ID·과제 지시는 별도 작업 입력으로 전달한다.
- 모델: Stage 6 독립 검수와 Stage 8 검증은 실제 인자에 `model="gpt-6-astra"`, `reasoning_effort="high"`, `fork_turns="none"`을 명시한다. 다른 담당은 `model="gpt-6.1-sol"`, `reasoning_effort="high"`, `fork_turns="none"`을 사용한다. 다른 역할을 위한 프로젝트 `[agents]` 기본값은 sol/high로 유지한다. Stage 6/8은 부모·기본값 상속이나 최상위 모델 자동 선택을 사용하지 않는다. 사용할 수 없으면 대체하지 않고 알린다. 설정 문구만으로 실제 생성·반환 검토·검증 품질이 증명되지 않는다.
- 입력: 역할 starter 전체와 현재 지시·Stage/목적·최소 문맥·허용 파일/도구/검사·정확한 반환/완료/중단 계약을 준다. AGENTS.md의 루트 시작은 root 전용이며 담당은 00~05를 반복하지 않는다. 공식 입력 생략·원문 중복·옛 지시/재사용 계약의 재귀 중첩은 금지한다. 재시도에는 필요한 driver 한 번·채택 결과 출처/범위/입력 동일성·새 실패/최소 교정을 준다. 전이 뒤 경로 권한이 사라지면 필요한 현재 자료를 전이 전에 읽는다. 요청하지 않은 제품 문서 동기화는 붙이지 않으며 필수 Ody 근거는 유지한다.
- 자체 명령: 짧은 명령은 완료까지 받고 실행 중 명령은 같은 native session을 기다린다. outer `functions.exec` yield는 내부 대기보다 길게 둔다(현재 예: 60000ms, exec_command 30000ms 또는 빈 write_stdin 50000ms). 실행 중 native 대기 주위에 1초 미만 yield와 functions.wait 반복을 중첩하지 않는다. 실제 출력·live 검수·실패·사용자 입력에서 판단하고 checkpoint를 자동 통과하지 않는다. 짧은 비어 있지 않은 stdin 전송에는 짧은 대기가 가능하다. 이 시간은 수신 길이지 권한 만료·실행 상한이 아니다.
- 위임 대기: 식별된 담당의 결과가 남고 독립 작업이 없을 때 이를 알린 뒤 `collaboration.wait_agent`를 사용하고 도구/상위 한도 안에서 분 단위를 우선한다. 실제 사용자 입력 부재·담당 부재/중단·응답 경로 없는 승인 장애에 agent wait를 쓰지 않는다. 알림 요약 아닌 실제 반환/입력을 확인한다. timeout은 실패·마감·재시도·권위 만료가 아니다. 시간만으로 agent/프로세스/파일/DB poll·감시·중단/재위임을 하지 않는다. 실제 판단·상태 질문·관측 문제에만 조회하고 상위 보고/대기 지침을 따른다. 지침 변경은 절감 실측이 아니다.
- 통신: Ody 유지보수와 작업싸이클에서는 `send_message`를 사용하지 않는다. 허용된 추가 통신은 루트가 아닌 대상의 `followup_task`를 사용한다. 부모 입력이 필요한 자식은 실제 반환으로 알리고 루트가 허용된 후속 실행으로 답변·정정을 전달한다. 입력 부족으로 마치면 실제 최종 반환에 상관관계 첫 줄·필요 입력·막힌 이유·수행 범위를 담는다. 정형 계약으로 사실을 표현할 수 없으면 사실 설명 원문을 반환하고 성공으로 채택하지 않는다. 루트는 누락·영향·필요 보완을 알리고 정식 누락 기록 절차 뒤 최초 지시·누락·최신 실제 반환을 검토한다.
- 후속 실행: 저장된 최신 반환을 검토하고 `followup-review`로 이유·평문 지시를 등록한 뒤 허용된 `followup_task`를 실행한다. 정확한 호출·저장 순서는 실행 시 WORKFLOW §4를 읽는다. 실행 중인 자식에게 후속 작업을 미리 보내거나 원래 실수·실패·반환을 마지막 성공으로 덮지 않는다. 같은 시도의 코드 보완은 앞선 실제 변경과 추가 변경을 함께 설명한다. Stage 8 FAIL/UNRUN 원인 해소 뒤에는 새 검증 시도를 사용한다(규칙 7).
- 경계: 역할·지시가 충돌하면 범위를 넓히지 않고 원인을 반환한다. 실행 자원의 자동 해제는 Codex가 소유한다. 별도 오케스트라를 실행하거나 위임으로 모드·승인·단계 경계를 우회하지 않는다.
