# Ody 재사용 도구

반복 실행 코드는 `systems/<이름>/`, 짧은 사용 지침은 `skills/<이름>/SKILL.md`에 둔다. 도구별 실행 상태는 `.xavi/tools/<이름>/`에 보관하며 제품 `project/`와 분리한다.

| 도구 | 실행 | 지침 |
| --- | --- | --- |
| Codex 공용 리셋 보고 | `python3 systems/codex-reset-report/report.py` | 아래 사용법 |
| Ody 입력 준비·출력 분할 | 현재 공식 실행파일의 `assist` 명령 | [보조 도구 사용법](../skills/ody_skills/references/assistance.md) |

리셋 보고 도구의 `enable`/`disable`은 현재 Ody 설치에서 활동 시 시간별 표시를 켜고 끈다. `status`는 로컬 상태만 읽는다. 별도 감시 프로세스·예약 모델 호출을 만들지 않고 같은 시간의 반복 활동에서는 네트워크/하위 프로세스를 실행하지 않는다. 예고·사이트 전망·낮은 신뢰의 평균 추정·실제 완료를 구분하며 조회 실패를 완료로 표시하지 않는다. 공용 리셋은 개인 계정 한도가 아니다.

사이트 자료: [Codex Resets API](https://codex-resets.com/api/docs).
