# Codex 스킬과 MCP

기존 Codex 스킬·플러그인·MCP 서버를 계속 사용하세요. Ody는 사용자 설정을 교체하거나
`CODEX_HOME`을 변경하거나 인증정보를 복사하거나 추가 서버를 설치하지 않습니다.

## 스킬

Codex는 `~/.agents/skills`에서 사용자 스킬을, `.agents/skills`에서 저장소 스킬을 찾습니다.
이미 설치된 스킬을 이 폴더에 복사할 필요는 없습니다.

여기에 스킬을 추가하려면 전체 폴더를 `skills/<name>/`에 두거나 심볼릭 링크로 연결하세요.
폴더에는 YAML `name`과 `description`이 있는 `SKILL.md`가 포함되어야 합니다. 그런 다음 Ody 루트에서 실행하세요.

```sh
python3 skills/link.py
```

이 명령은 `.agents/skills/<name>`에 상대 링크를 만듭니다. Ody 시작 명령도
빌드에 성공한 뒤 이를 실행합니다. 기존 항목은 보존하며, 충돌은 덮어쓰지 않고 알립니다.
필요하면 Codex의 스킬 목록을 새로 고치거나 새 세션을 여세요.
`$ody-job-cycle`처럼 선언된 이름으로 스킬을 사용하세요.
Codex가 설명을 보고 관련 스킬을 선택할 수도 있습니다.

Ody의 소스 정책에는 다음 스킬이 포함됩니다.

- `ody_skills/`은 승인된 작업싸이클 운영을 위한 `$ody-job-cycle`을 선언합니다.
- `$ody-maintenance-docs`는 Ody Case 기록과 보관을 관리합니다.
- `$ody-edit-guidelines`는 결함 조사와 정해진 범위의 수정을 안내합니다.
- `$ody-orchestration`은 승인된 싸이클에서 근거에 따른 문제 해결을 안내합니다.
- `$ody-shell-environment`는 현재 절대 경로와 zsh/bash 호출 방식을 확인합니다.

필수 세션 시작·마감 절차는 `starter.md`와
`ender.md`에 둡니다. 이 스킬들은 기존 유지보수·제품·싸이클의
권한 경계를 유지합니다.
다른 스킬 폴더는 로컬에 남으며 Ody의 공개 배포에서 제외됩니다.
연결 도구는 `SKILL.md`가 있는 폴더만 등록하며,
해당 폴더의 스크립트를 실행하거나 별도 스킬 로더를 추가하지 않습니다.
`.agents`나 `.agents/skills`가 이미 다른 디렉터리에 연결되어 있으면,
기존 구성을 보존하고 설정된 디렉터리에 빠진 링크만 추가합니다.

<a id="mcp"></a>

## MCP

Codex 사용자 설정에 이미 등록된 MCP 서버는 Codex의 기존 인증·신뢰·권한 규칙에
따라 계속 사용할 수 있습니다. `codex mcp list`나 Codex의 MCP 설정에서 확인하세요.
Ody 훅은 별도 `.codex/hooks.json`에 저장되며,
설치는 `config.toml`을 덮어쓰지 않습니다.

다른 클라이언트의 서버는 해당 명령/인수 또는 HTTP URL을 Codex의 표준 설정에
재사용하세요. 서버 등록이 필요하며, 파일 복사만으로 서버가 등록되지는 않습니다.
로컬 서버 파일은 `skills/mcp/<server>/`에 둘 수 있습니다.

```sh
codex mcp add <name> -- <command> <arguments...>
codex mcp add <name> --url <server-url>
codex mcp login <name>
```

꺾쇠 안의 값은 자리표시자이며, 등록 형식 중 하나를 선택하세요. 로그인은
OAuth를 사용하는 서버에만 필요합니다. 이 Ody 프로젝트에서만 사용할 서버는
`.codex/config.toml`에 `[mcp_servers.<name>]` 표를 추가하고 서버의 실제
`command`/`args` 또는 `url`을 사용하세요. 기존 개인 등록은
`~/.codex/config.toml` 또는 설정한 `CODEX_HOME`을 사용합니다. 인증정보는
기존 로컬 인증·환경 설정에 보관하세요. Ody는 다른 클라이언트의 설정을 자동으로
이관하지 않습니다. 스킬과 MCP는 작업싸이클 범위나 호스트 권한을 우회하지 않습니다.

공식 참고: [스킬](https://learn.chatgpt.com/docs/build-skills#where-codex-loads-local-skills),
[MCP](https://learn.chatgpt.com/docs/extend/mcp#configure-with-configtoml).
