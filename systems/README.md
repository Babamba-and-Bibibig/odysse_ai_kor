# Ody 재사용 도구

반복 실행 코드는 `systems/<이름>/`, 제공하는 스킬의 사용 지침은 `skills/<이름>/SKILL.md`에 둔다. 스킬이 없는 도구는 아래 직접 명령을 사용한다.
도구별 실행 상태는 `.xavi/tools/<이름>/`에 보관한다. 제품 `project/`와 분리한다.

| 도구 | 실행 | 사용 안내 |
| --- | --- | --- |
| Codex 공용 리셋 보고 | `python3 systems/codex-reset-report/report.py` | `report`는 공용 전망 조회, `enable`·`disable`·`status`는 로컬 표시 설정/상태 |
| Ody 입력 준비·출력 분할 | 현재 공식 실행파일의 `assist` 명령 | [ody-job-cycle 사용법](../skills/ody_skills/references/assistance.md) |

이 도구의 `enable`/`disable`은 현재 Ody 설치에서 활동 시 시간별 표시를 켜고 끈다.
`status`는 로컬 상태만 읽는다. 별도 감시 프로세스·예약 모델 호출은 만들지 않는다.
한 시간 내 반복 활동에서는 네트워크/하위 프로세스를 실행하지 않는다.
사이트 자료: [Codex Resets API](https://codex-resets.com/api/docs).
