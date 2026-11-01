# Ody — 한국어판

이 문서는 한국어판 Ody의 준비·설치·과제 시작·업데이트·사용 조건을 안내합니다. 처음 사용할 때나 환경을 갱신할 때 읽고, AI의 작업 절차는 [starter.md](starter.md)에서 시작합니다.

**소스 공개 · 비상업적 사용 전용**

Ody는 Codex 개발 과제의 계획, 역할별 작업, 검수, 검사, 근거와 HTML 보고서를 연결하는 도구입니다. 이 저장소는 한국어 소스 배포판입니다. 개발자의 제품·DB·인증정보·PC 설정·설치 상태를 포함하지 않습니다.

## 필요한 환경

- macOS 또는 Linux, Git, Rust 1.88 이상의 Rust/Cargo, C 컴파일러, Bash, Python 3, `shasum`.
- [JOB_CYCLE_FLOW.md](JOB_CYCLE_FLOW.md)에 명시한 훅 이벤트와 기본 다중 에이전트 도구를 지원하는 Codex의 신뢰된 작업 폴더. Rust 빌드 성공만으로 다른 Codex 호스트의 지원 여부가 확인되는 것은 아닙니다.
- [Delegation](skills/ody_skills/SKILL.md#delegation)에 지정된 역할별 모델·추론 수준을 사용할 수 있는 권한. 실제 생성 인자도 해당 계약을 따라야 하며, 사용할 수 없는 설정은 임의로 대체하지 말고 알리세요.

소스만 배포합니다. `start.command`가 사용자 PC에서 빌드하며, 컴파일된 실행파일·Rust 도구체인·DB·개발자 설정은 포함하지 않습니다. Unix 파일·프로세스 기능을 사용하므로 Windows 네이티브 실행은 현재 지원하지 않습니다. WSL은 Linux 환경이지만 전체 Codex 작업 흐름을 실전 검증하지는 않았습니다.

Rust 1.88로 macOS ARM64와 Debian 12 ARM64의 실행파일 빌드를 확인했습니다. 두 언어판 모두 Linux의 보고서 HTTP·브라우저 인수/권한·훅 명령 집중 검사를 통과했습니다. 다른 CPU 아키텍처, 실제 데스크톱 브라우저 표시와 새 사용자 Codex 호스트의 전체 작업싸이클은 아직 검증하지 않았습니다.

### Linux 최초 준비

Debian/Ubuntu에서는 기본 도구를 한 번 설치합니다.

```sh
sudo apt update
sudo apt install -y build-essential pkg-config git curl ca-certificates python3 ripgrep libdigest-sha-perl
```

Rust가 없다면 [공식 Rust 설치기](https://rust-lang.org/tools/install/)를 사용하고 새 터미널을 열거나 환경을 적용합니다.

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
```

필요하면 [Codex CLI](https://developers.openai.com/codex/cli)를 설치하고 로그인합니다. Ody의 빌드·보고서 제공에는 별도 웹 서버·Node.js·브라우저 설치가 필요하지 않습니다. 다른 Linux 배포판은 같은 기능의 패키지를 설치하면 됩니다. macOS에서는 Apple 명령줄 개발 도구(`xcode-select --install`)를 설치하고 위 필수 명령을 준비합니다.

## 빌드와 설치

앞으로 Ody 작업 폴더로 사용할 위치에 이 저장소를 복제한 뒤 실행합니다.

```sh
bash start.command
```

이 명령은 필수 도구를 확인하고 잠긴 의존성으로 `target/release/ody`를 빌드한 뒤, 필요한 경우 독립 `project/` Git 저장소와 Ody 훅을 준비합니다. 프로젝트 폴더가 비어 있거나 배포 manifest의 해시와 정확히 일치하는 기본 `doc/` 9문서만 있으면 문서를 보존하며 저장소를 초기화합니다. 빌드 실패 시 설치 설정을 바꾸기 전에 멈춥니다. 사용자 환경의 `.xavi/`·`.codex/` 상태는 설치 과정에서 생성되며 배포자가 제공하지 않습니다. Codex에서 이 폴더를 신뢰하고 [공식 훅 안내](https://learn.chatgpt.com/docs/hooks)에 따라 `/hooks`에서 설치된 훅을 검토하세요. 새 세션 안내를 따른 뒤 `starter.md 읽어`라고 요청하세요. 설치 성공만으로 호스트의 훅·하위 에이전트 도구 적재가 검증되는 것은 아닙니다.

설치 없이 빌드만 하려면 `cargo build --release --locked -p ody-bootstrap`을 사용합니다.

훅 코드를 수정한 뒤의 수동 설치, 설치 결과 확인, 새 세션 조건과 문제 해결은
[훅 수정시 설치법](ody_doc/hook-installation.md)을 순서대로 따라 하세요.

배포 기본 문서가 수정·누락되었거나 추가 파일·연결 파일이 있는 `project/`에 자체 Git 저장소가 없으면 자동으로 인계받지 않습니다. 자료를 보존한 채 저장소를 준비하세요. 기존 독립 Git과 사용자 문서는 재실행 때 유지하며 기본 틀로 덮어쓰지 않습니다. 다른 사용자의 `.xavi/`, `.codex/`, 설치 영수증이나 DB를 이 폴더에 복사하지 마세요.

### HTML 보고서 열기

작업싸이클에서 보고서를 발행하면 최종 응답에 로컬 주소가 나옵니다. 이 주소를 브라우저에서 열면 되며 추가 웹 서버 설정은 필요하지 않습니다. 화면 없는 환경에서도 다음 명령으로 서버를 시작하고 `project_report_url` 주소를 받을 수 있습니다.

```sh
./target/release/ody report start --repo-root .
```

데스크톱에서는 `./target/release/ody report open --repo-root .`로 Chrome/Chromium의 시크릿 창을 열 수 있습니다. Linux는 `/usr/bin/google-chrome`, `/usr/bin/google-chrome-stable`, `/usr/bin/chromium`, `/usr/bin/chromium-browser`의 표준 설치 위치를 찾습니다. 해당 브라우저가 없으면 기존 브라우저에서 주소를 직접 여세요. 새 브라우저 설치는 선택 사항입니다. macOS는 Google Chrome의 표준 앱 경로를 사용합니다. 보고서는 작업싸이클에서 생성하며 위 명령이 빈 작업 폴더에 보고서를 만들어 주지는 않습니다.

원격 Linux라면 양쪽에서 같은 빈 포트를 사용합니다. Linux 서버에서 실행하세요.

```sh
./target/release/ody report start --repo-root . --port 43123
```

자신의 PC에서 `ssh -N -L 127.0.0.1:43123:127.0.0.1:43123 user@server`를 실행한 뒤 반환된 `http://127.0.0.1:43123/index.html` 주소를 엽니다. `user@server`는 실제 SSH 접속 대상으로 바꾸세요. 서버가 이미 다른 포트에서 실행 중이면 반환 주소의 포트를 터널 양쪽에 사용합니다. 보고서 서버는 루프백에만 열리며 같은 포트를 써야 Host·Origin 검증도 통과합니다. 사용을 마치면 `./target/release/ody report stop --repo-root .`로 중지합니다.

## 작업 시작

먼저 `starter.md`를 읽도록 요청합니다. 문서를 읽는 것만으로 작업싸이클은 시작되지 않습니다. 준비가 되면 정확한 시작 표식을 포함해 실제 과제를 전달하세요.

```text
작업_시작) 만들 제품과 과제, 제약, 필요한 검사를 설명하세요.
```

전체 계획을 검토한 뒤 사용하는 계속 표식은 `작업_계속)`이며 Stage 3 계획 승인·정정에만 적용됩니다. 승인한 과제는 보고서와 최종 전달까지 이어집니다. 중지된 싸이클의 수동 인계가 필요하면 안내에 따라 `작업_복구)`를 사용합니다. 종료를 요청하려면 정확히 이어진 표식 `작업_종료)`를 포함합니다. 함께 적은 설명과 후속 요청도 실제 입력으로 보존됩니다.

권한·역할·복구·최종 전달 규칙은 [JOB_CYCLE_FLOW.md](JOB_CYCLE_FLOW.md)에 있습니다. 개발하는 제품은 `project/`에, Ody 코드·보고서·실행 기록은 Ody 작업 폴더에 둡니다.

`JOB_CYCLE_FLOW.md`는 원래10단계 지침의 공개 대응 문서다. 한·영판은 같은 규칙을 전달하고 개발자의 이력·개인 작업 현황은 제외한다. 기존 WORKFLOW.md의 이름을 대체했으며 `starter.md`도 새 지침으로 직접 연결한다.

## 업데이트와 로컬 자료

원본 근거와 기존 설치 상태는 같은 언어판 안에서 유지합니다. 언어판 사이의 데이터 이관은 제공하지 않습니다.

배포 폴더의 일반 터미널에서 실행하세요. AI 호출 없이 같은 언어의 공식 배포판을 업데이트합니다.

```sh
./ody update
./ody update -project_doc
./ody update -ody_doc
./ody update -project_doc -ody_doc
```

기본 명령은 **Ody 소스·패키지 설정만 갱신**하며 프로젝트 전체와 Ody 문서를 그대로 보존합니다. `-project_doc`은 프로젝트 기본9문서만, `-ody_doc`은 배포 소유 Ody 문서(README·루트 시작/종료·작업 지침·역할·스킬 문서 포함)만 **베어본으로 초기화**합니다. 필요한 옵션만 선택하세요. 두 옵션 모두 추가 사용자 문서·프로젝트 코드·프로젝트 Git은 보존합니다. 변경 전 파일은 `.xavi/updates/<id>/before/`에, 원래 루트 Git index는 그 디렉터리와 나란히 있는 `.xavi/updates/<id>/index.before`에 백업합니다.

작업싸이클을 종료하지 않아도 업데이트할 수 있습니다. 연결된 싸이클·연결 대기 상태·DB·개인 설정·기록을 보존합니다. 기본 명령은 로컬 Ody 소스 수정이 있으면 자동 덮어쓰기 없이 중단합니다. 충돌·설치 변조·다른 갱신의 잠금·다른 언어 원격도 중단 사유입니다. 기존 설치가 있으면 필요한 빌드를 먼저 마친 뒤 설치 신원을 유지해 갱신하며, 최초 설치나 프로젝트 초기화는 하지 않습니다. 중단되면 같은 명령으로 재개하세요. 백업·기존 잠금을 임의로 삭제하지 마세요. `/ody`는 OS 최상위 경로이므로 여기서는 `./ody`를 사용합니다.

배포판 루트에서 `./ody update --force`를 실행하면 기존 배포가 관리하는 소스의 로컬 변경을 백업하고 공식 소스로 교체한다. Ody 기본 문서도 함께 갱신하려면 다음과 같이 실행한다.

```sh
./ody update -ody_doc --force
```

`--force`는 기존 배포 소스의 내용·삭제·권한과 커밋 대상으로 선택한(staged) 변경만 교체한다. 프로젝트 전체·추가 사용자 파일은 보존하며, 프로젝트 기본9문서 교체는 별도 `-project_doc` 선택이 필요하다. 새 공개 경로와 사용자 파일의 충돌·링크·설치 변조·진행 중인 잠금·갈라진 Git 이력은 강제 옵션으로 우회하지 않는다. 변경 전 파일은 `.xavi/updates/<id>/before/`, 원래 Git index는 `index.before`, 교체한 staged 소스 차이는 `staged.patch`에 보관한다. 같은 공식 버전의 수정 소스를 복원하더라도 기존 설치가 있으면 필요한 공식 실행파일을 먼저 빌드한다.

이미 설치된 updater가 `--force`를 모르면 공식 updater를 임시 파일로 받아 한 번 실행한다. **사용 중인 한국어 또는 영어 배포판 루트**에서 `git remote get-url origin`으로 해당 언어의 공식 저장소인지 먼저 확인한다. 한국어는 `Babamba-and-Bibibig/odysse_ai_kor`, 영어는 `Babamba-and-Bibibig/odysse_ai_eng`이며 아래 명령은 기존 `origin`의 SSH 또는 HTTPS 주소와 인증 방식을 그대로 사용한다. 파일을 수동으로 덮거나 프로젝트를 초기화하지 않으며, 성공 후부터 일반 `./ody update` 명령에서 `--force`를 사용할 수 있다.

```sh
(
  set -e
  git fetch --no-tags --no-recurse-submodules origin main
  ody_updater=$(mktemp ./.ody-update.XXXXXX)
  trap 'rm -f -- "$ody_updater"' EXIT
  git show FETCH_HEAD:ody > "$ody_updater"
  python3 "$ody_updater" update -ody_doc --force
)
```

공식 배포 목록인 `distribution/source-manifest.json`에 포함된 안전한 새 파일·폴더는 자동으로 갱신 대상이 됩니다. 파일 추가·이름 변경·삭제마다 updater를 수정하거나 별도 명령을 실행할 필요가 없습니다. 사용자 파일과 같은 경로가 충돌하면 덮어쓰지 않고 중단하며, 문서 선택 옵션과 백업 규칙은 그대로 적용됩니다.

고정 훅의 구버전 계약을 전환한 경우에는 열려 있던 Codex를 종료하고 이 폴더에서 다시 실행하세요. 설치 도구는 실제 gate→payload 진입을 읽기 전용으로 확인하지만, 이미 실행 중인 Codex가 캐시한 옛 훅 명령까지 바꾸지는 못합니다. 설치 신원·원래 사용자 훅·연결·DB는 보존합니다.

이 도구가 없거나 구버전이 새 배포 경로(예: `JOB_CYCLE_FLOW.md`)를 거절하거나 “연결된 작업싸이클을 정식 종료한 뒤 업데이트하세요”라고 중단하면, **같은 공식 언어판의 origin**을 확인하고 아래 명령으로 최신 공식 도구를 한 번 실행하세요. 구버전은 새 코드를 받기 전에 중단하므로 이 진입이 필요합니다. 기존 파일을 편집하거나 싸이클을 종료하지 않습니다. 아래 명령은 배포 폴더에서 실행합니다.

```sh
git fetch --no-tags origin main &&
ody_bootstrap_file=$(mktemp ./.ody-update.XXXXXX) &&
git show FETCH_HEAD:ody > "$ody_bootstrap_file" &&
python3 "$ody_bootstrap_file" update
```

Ody 문서도 갱신하려면 마지막 명령을 `python3 "$ody_bootstrap_file" update -ody_doc`으로 실행하세요. 성공 후부터 `./ody update`를 사용합니다. 일회용 `.ody-update.*` 파일은 확인 후 지워도 됩니다. Git fetch는 배포 커밋을 받지만 업데이트 도구는 선택하지 않은 문서를 작업 폴더에 적용하지 않습니다.

`distribution/source-manifest.json`은 엔진 원본과 생성 파일을 식별합니다. 독립 유지보수에는 [구조](ody_doc/00_base_code_structrue.md), [보호 동작](ody_doc/05_read_before_path_that.md), [현재 Case](ody_doc/03_defects_and_cases.md)를 참고하세요.

## 사용 조건

Ody 원저작물에는 [OdysseAI Non-Commercial License 1.0](LICENSE)이 적용됩니다. 조건에 따른 비상업적 학습·사용·수정·재배포를 허용합니다. 상업적 제품·서비스, 유료 고객 업무와 영리 사업의 내부 운영에는 사용할 수 없습니다. 한국어 전문을 제공하며, [영문 권위 전문](https://github.com/Babamba-and-Bibibig/odysse_ai_eng/blob/main/LICENSE)과 동일한 이용 조건을 따릅니다. 제3자 구성요소에는 각각의 조건이 적용되며 [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)에 출처를 남겼습니다. 이전에 다른 조건으로 배포한 사본의 기존 권리는 유지됩니다.

이 프로그램은 비상업 제한이 있는 소스 공개 소프트웨어이며, 제한 없는 오픈소스 라이선스로 제공하지 않습니다.
