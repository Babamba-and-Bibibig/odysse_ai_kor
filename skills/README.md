# Codex 스킬과 MCP

기존 Codex 스킬·플러그인·MCP 서버를 계속 사용한다. Ody는 사용자 설정을 교체하거나
`CODEX_HOME`을 변경하거나 인증정보를 복사하거나 추가 서버를 설치하지 않는다.

## 스킬

Codex는 `~/.agents/skills`에서 사용자 스킬을, `.agents/skills`에서 저장소 스킬을 찾는다.
이미 설치된 스킬을 이 폴더에 복사할 필요는 없다.

여기에 스킬을 추가하려면 YAML `name`·`description`이 있는 `SKILL.md`를 포함한
전체 폴더를 `skills/<name>/`에 두거나 연결한다. 그런 다음 Ody 루트에서 실행한다.

```sh
python3 skills/link.py
```

이 명령은 `.agents/skills/<name>`에 상대 링크를 만든다. Ody의 `start.command`도
빌드 성공 뒤 이를 실행한다. 기존 항목은 보존하고 충돌은 덮어쓰지 않고 알린다.
필요하면 Codex의 스킬 목록을 새로 고치거나 새 세션을 연다. `$ody-job-cycle`처럼
선언된 이름으로 스킬을 사용한다. Codex가 설명을 보고 관련 스킬을 선택할 수도 있다.

Ody의 소스 정책에는 다음 스킬이 포함된다.

- `ody_skills/`은 승인된 작업싸이클 운영을 위한 `$ody-job-cycle`을 선언한다.
- `$ody-maintenance-docs`는 Ody Case 기록과 이관을 관리한다.
- `$ody-edit-guidelines`는 결함 조사와 승인 범위의 수정을 안내한다.
- `$ody-orchestration`은 승인된 싸이클에서 근거에 따른 문제 해결을 안내한다.
- `$ody-shell-environment`는 현재 절대 경로와 zsh/bash 호출 방식을 확인한다.

필수 세션 시작·마감 절차는 `starter.md`와 `ender.md`에 둔다. 이 스킬들은 기존 유지보수·제품·싸이클의 권한 경계를 유지한다.

 다른 스킬 폴더는 로컬에 남고 공개 배포에서 제외된다. 연결 도구는 `SKILL.md`가 있는 폴더만 등록하며 스크립트를
실행하거나 별도 스킬 로더를 추가하지 않는다. `.agents`나 `.agents/skills`가 이미
다른 디렉터리에 연결돼 있으면 그 구성을 보존하고 설정된 디렉터리에 빠진 링크만 추가한다.

## MCP

Codex 사용자 설정에 이미 등록된 MCP 서버는 Codex의 기존 인증·신뢰·권한 규칙에
따라 계속 사용할 수 있다. `codex mcp list`나 Codex의 MCP 설정에서 확인한다.
Ody 훅은 별도 `.codex/hooks.json`에 저장되며 설치는 `config.toml`을 덮어쓰지 않는다.

다른 클라이언트의 서버는 해당 command/arguments 또는 HTTP URL을 Codex의 표준 설정에
재사용한다. 파일 복사만으로 서버가 등록되지는 않는다. 로컬 서버 파일은
`skills/mcp/<server>/`에 둘 수 있다.

```sh
codex mcp add <name> -- <command> <arguments...>
codex mcp add <name> --url <server-url>
codex mcp login <name>
```

꺾쇠 안의 값은 자리표시자이며 등록 형식 중 하나를 선택한다. 로그인은 OAuth를 사용하는
서버에만 필요하다. 이 Ody 프로젝트에서만 사용할 서버는 `.codex/config.toml`에
`[mcp_servers.<name>]` 표를 추가하고 실제 `command`/`args` 또는 `url`을 사용한다.
기존 개인 등록은 `~/.codex/config.toml` 또는 설정한 `CODEX_HOME`을 사용한다.
인증정보는 기존 로컬 인증·환경 설정에 보관한다. Ody는 다른 클라이언트의 설정을 자동
이관하지 않는다. 스킬과 MCP는 작업싸이클 범위나 호스트 권한을 우회하지 않는다.

공식 참고: [스킬](https://learn.chatgpt.com/docs/build-skills#where-codex-loads-local-skills),
[MCP](https://learn.chatgpt.com/docs/extend/mcp#configure-with-configtoml).
