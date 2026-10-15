---
name: ody-job-cycle
description: 승인된 Ody 작업싸이클의 위임·반환 검토·후속 실행·수정·검증·최종 전달을 운용할 때 사용한다. 반복되는 명령·기록·대기 실수를 방지하며 싸이클을 시작하거나 종료하지 않는다.
---

1. 범위·명령: 종료 대기를 포함한 현재 모드를 지킨다. 제품 shell은 `cd -- '<ProjectRoot>' && <command>`를 사용하며 `workdir`만으로 훅 조건을 충족하지 못할 수 있다. 문서는 절대 경로로 읽는다. Ody는 제공된 executable과 argv를 래퍼·redirect 없이 단독 제출한다. 거절을 우회하지 않는다.
2. 권위: 사용자 보충·담당 반환·전이 뒤에는 현재 actionable `cycle status`를 받아 그 argv를 사용한다. 변경 없는 결과를 재사용하고 ID·해시를 만들거나 오래된 권위를 사용하거나 완료된 mutation을 재실행하지 않는다.
3. 텍스트: 지원되는 `--stdin-text`와 길이·해시의 `auto`를 우선한다. 수동 해시·PTY는 필요할 때만 사용한다. `JSON.stringify`는 shell quoting이 아니며 원문·줄바꿈을 보존한다.
4. `omission-report` JSON의 `missing_information`, `discovery_basis`, `impact`, `required_correction`은 모두 객체가 아니라 문자열이다. 제출 전에 검증한다.
5. `memory save --repo-root ... --session-id ... --task ... --input-json ...`: JSON에는 `title`, `summary`, `sections`가 필요하다. 필수 문자열 section은 `objective, scope, changes, decisions, verification, remaining, next_action, references`다. 확정된 Stage 8→7 뒤 재위임 전을 포함한 필수 경계에서 저장하되 매 단계 저장하지 않는다. 제공된 기억을 재사용하고 빠진 section만 읽는다.
6. 출력: 먼저 `wc -l -c`로 분량을 확인하고 제한된 비중복 `sed -n 'a,bp'` 또는 표적 `rg -n -e`를 사용한다. 합산 출력 한도를 지킨다. 해시·비교·복사는 도구 안에서 처리하고 필요한 결과만 반환한다. 마지막 읽기 위치를 기록하고 누락된 텍스트만 보충한다.
7. 실패: `PreEffectRejected`는 미실행이므로 현재 권위 안에서 바로잡는다. `PartialOrUnknownEffect`는 효과가 있을 수 있으므로 재시도 전에 확인한다. 첫 필수 검사 FAIL에서 해당 시도를 멈추고 나머지는 UNRUN으로 남긴다. 수정·재검사는 정해진 새 시도 경로로만 처리한다.
8. 위임: dispatch·반환 검토·후속 실행 전에 [Delegation](#delegation)을 적용한다. 세부 운용 규칙은 그 절이 소유한다.
9. Stage 8: 최상위 `verification_evidence_files`에 정확한 새 파일을 선언한다. `runtime_paths` 키는 `TMPDIR, runtime_root, input_roots, output_roots`다. 설명 속 경로는 접근 권한이 아니다. 필요한 호스트 승인을 받고 승인된 driver 호출을 고정한다. prefix는 interpreter 단독이 아니라 `[interpreter, exact-driver]`로 한정한다. prefix 저장 알림은 승인 UI가 표시됐다는 증거가 아니다.
10. 전달: 실시간 검수 PTY는 판단까지 열린 상태로 유지한다. 상세는 근거에 보존하고 터미널 출력은 제한한다. `final-close` 전에 요약을 준비하고 성공하면 추가 도구·commentary 없이 `frozen_user_response`를 바이트 그대로 반환한다. 완료 뒤에도 사용자의 명시적 종료 표식 전까지 싸이클 제한을 유지한다.

## Delegation

- 계약: [WORKFLOW.md](../../WORKFLOW.md) §3~4가 Stage 4~9의 역할·순서·최초 지시·반환·후속 실행·역할 starter 경로 표를 소유한다. 지시를 검증하고 현재 승인된 역할만 실행하며 무관한 과제나 임의 역할을 만들지 않는다. 루트는 전체 역할 starter를 시작 입력으로 다시 읽지 않는다. 역할 starter는 최소 책임·철학을 담고 현재 상태·이력·cycle ID·과제 지시는 별도 작업 입력으로 전달한다.
- 모델: Stage 6 독립 검수와 Stage 8 검증은 실제 인자에 `model="gpt-6-astra"`, `reasoning_effort="high"`, `fork_turns="none"`을 명시한다. 다른 담당은 `model="gpt-6.1-sol"`, `reasoning_effort="high"`, `fork_turns="none"`을 사용한다. 다른 역할을 위한 프로젝트 `[agents]` 기본값은 sol/high로 유지한다. Stage 6/8은 부모·기본값 상속이나 최상위 모델 자동 선택을 사용하지 않는다. 사용할 수 없으면 대체하지 않고 알린다. 설정 문구만으로 실제 생성·반환 검토·검증 품질이 증명되지 않는다.
- 입력: 지정 역할 starter 하나, 현재 단계·목적, 필요한 최소 문맥, 허용 파일·도구·검사, 정확한 반환 계약·완료·중단 조건을 전달한다. 공식 입력을 생략하거나 이미 제공된 원문을 중복 주입하지 않는다.
- 대기: 독립 작업이 없으면 기다리는 결과를 알리고 `collaboration.wait_agent`를 사용한다. 현재 도구·상위 지침의 한도 안에서 분 단위를 우선하며 관행적인 45~50초 대기를 반복하지 않는다. 담당 알림·사용자 입력으로 일찍 깨어날 수 있으므로 알림 요약뿐 아니라 실제 반환·입력을 확인한다. 만료는 담당 실패·작업 마감·권위 만료가 아니다. 시간 경과만으로 `list_agents`·프로세스·파일·DB 조회, 감시기 추가, 동일 보고 반복, 중단·재위임을 하지 않는다. 구체적인 판단·관측된 문제에 필요한 경우에만 조회한다. 상위 지침이 짧은 대기·보고를 요구하면 따르고 그 제약을 알린다. 저장소 지침 수정만으로 상위 제약 변경이나 실제 사용량 절감이 증명되지 않는다.
- 통신: Ody 유지보수와 작업싸이클에서는 `send_message`를 사용하지 않는다. 허용된 추가 통신은 루트가 아닌 대상의 `followup_task`를 사용한다. 부모 입력이 필요한 자식은 실제 반환으로 알리고 루트가 허용된 후속 실행으로 답변·정정을 전달한다. 입력 부족으로 마치면 실제 최종 반환에 상관관계 첫 줄·필요 입력·막힌 이유·수행 범위를 담는다. 정형 계약으로 사실을 표현할 수 없으면 사실 설명 원문을 반환하고 성공으로 채택하지 않는다. 루트는 누락·영향·필요 보완을 알리고 정식 누락 기록 절차 뒤 최초 지시·누락·최신 실제 반환을 검토한다.
- 후속 실행: 저장된 최신 반환을 검토하고 `followup-review`로 이유·평문 지시를 등록한 뒤 허용된 `followup_task`를 실행한다. 정확한 호출·저장 순서는 실행 시 WORKFLOW §4를 읽는다. 실행 중인 자식에게 후속 작업을 미리 보내거나 원래 실수·실패·반환을 마지막 성공으로 덮지 않는다. 같은 시도의 코드 보완은 앞선 실제 변경과 추가 변경을 함께 설명한다. Stage 8 FAIL/UNRUN 원인 해소 뒤에는 새 검증 시도를 사용한다(규칙 7).
- 경계: 역할·지시가 충돌하면 범위를 넓히지 않고 원인을 반환한다. 실행 자원의 자동 해제는 Codex가 소유한다. 별도 오케스트라를 실행하거나 위임으로 모드·승인·단계 경계를 우회하지 않는다.
