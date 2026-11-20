# Ody

**Codex의 개발 작업을 계획·승인·구현·검증·보고까지 연결하는 개발 작업 관리 도구입니다.**

[한국어 배포판](https://github.com/Babamba-and-Bibibig/odysse_ai_kor) · [English edition](https://github.com/Babamba-and-Bibibig/odysse_ai_eng)

**소스 공개 · 비상업적 사용 전용.** 개인의 비상업적 프로젝트·학습·연구에 사용할 수 있습니다. 회사 내부 업무·유료 고객 업무 등 상업적 사용은 허용되지 않습니다. 정확한 조건은 [LICENSE](LICENSE)를 따릅니다.

## Ody로 할 수 있는 일

- **구현 전에 계획을 검토합니다.** 요청을 정리하고 전체 계획을 제시한 뒤, 사용자가 승인한 범위에서 작업합니다.
- **역할을 나누어 진행합니다.** 계획·구현·코드 검토·수정·검증·보고 담당을 구분하고, 총괄 담당인 오케스트라가 실제 반환을 검토합니다.
- **결과의 근거를 확인합니다.** 지시·담당 반환·판단·코드 변경·검사 결과를 연결해 기록하고 HTML 보고서로 제공합니다. 실패와 미실행도 구분해 남깁니다.
- **긴 작업의 중요한 원문을 이어갑니다.** Ody가 제공하는 **Ody단기기억**은 중요한 지시·판단·결과를 선별 저장하고 대화 문맥 압축 뒤 복원합니다.
- **제품을 독립적으로 관리합니다.** 제품 코드와 문서는 `project/`의 별도 Git 저장소에 둡니다. 제품은 Ody 없이도 빌드·실행·유지보수할 수 있어야 합니다.

Ody는 Codex와 함께 사용하는 도구입니다. AI 판단이나 제품의 무결함을 보장하지 않으며, 보고까지 완료된 작업싸이클과 제품 검사 성공은 별도로 표시합니다. 모델 사용에는 이용 중인 Codex 계정의 사용량·요금·접근 조건이 적용됩니다.

## 핵심 구조

```text
사용자 요청 → 총괄 담당의 계획 → 사용자 승인
           → 역할별 구현·검토·수정·검증 → HTML 보고서 → 종료
```

**훅(hook)**은 Codex에서 세션 시작·사용자 입력·도구 실행 같은 사건이 발생할 때 Ody를 호출하는 연결입니다. Codex가 AI와 도구를 실행하고, Ody는 정해진 단계·권한·기록의 연결을 관리합니다.

| 구성 | 역할 |
| --- | --- |
| Codex와 오케스트라 | 사용자 요청 해석, 전체 계획, 역할 위임, 실제 결과 검토와 전달 |
| Ody 엔진 | 작업 단계·승인·역할·실행 경계와 보고 연결 |
| `.xavi/` | 로컬 작업 기록·DB·설치 상태·업데이트 백업. 임의 삭제하지 않습니다. |
| `project/` | 사용자가 개발할 제품과 독립 Git 저장소 |
| `project/doc/` | 제품 전용 시작·마감 지침, 목표·문제·변경·다음 작업 문서 |
| `starter.md`·`ody_doc/` | Ody 자체 운영·구조·유지보수 문서 |

**Ody 폴더 하나에서 제품 하나를 관리합니다.** 제품 작업은 `project/` 안에서 진행하고, Ody 엔진 수정과 제품 수정을 구분합니다.

## 설치 전에 준비할 것

### 1. 환경과 도구

| 항목 | 준비 사항 |
| --- | --- |
| 운영체제·셸 | macOS 또는 Linux, Bash. Windows 네이티브 실행은 지원 범위 밖입니다. |
| Rust/Cargo | Rust **1.88 이상**. 소스를 이 컴퓨터에서 빌드합니다. |
| Python | **3.9 이상**. 설치·업데이트 도구에 사용합니다. |
| 기본 개발 도구 | Git, C 컴파일러(`cc`), `shasum`, `sed`, `od`, `tr`. Linux는 `sha256sum`도 필요합니다. |
| Codex | 로그인한 로컬 앱 또는 CLI. 프로젝트 훅과 하위 에이전트를 지원하는 환경이어야 합니다. |
| 네트워크 | 최초 의존성 다운로드, GitHub 다운로드·업데이트, Codex 이용에 필요합니다. |

필요한 도구는 [Rust 설치 안내](https://www.rust-lang.org/tools/install), [Python 다운로드](https://www.python.org/downloads/), [Codex 안내](https://developers.openai.com/codex/)와 운영체제의 개발 도구 설치 방법을 따르세요. macOS에서는 Xcode Command Line Tools, Linux에서는 배포판의 C 빌드 도구가 필요합니다. Ody 설치기는 도구체인 자체를 자동 설치하지 않습니다.

설치에 사용할 터미널에서 확인합니다.

```sh
git --version
rustc --version
cargo --version
python3 --version
cc --version
command -v bash shasum sed od tr
```

Linux에서는 `command -v sha256sum`도 확인하세요. CLI를 사용하면 `codex --version`과 로그인 상태를 확인합니다. 버전 번호만으로 Ody의 실제 훅 적재와 전체 작업 성공이 확인되는 것은 아닙니다.

### 2. Codex 설정과 모델 접근

Codex에서 **Ody 저장소 루트**를 작업 폴더로 열어야 합니다. 프로젝트가 미신뢰 상태이면 프로젝트의 설정·훅을 읽지 않으므로, 내용을 확인한 뒤 해당 폴더를 신뢰하도록 설정하세요. [공식 설정 안내](https://learn.chatgpt.com/docs/config-file/config-basic#configuration-precedence)

아래 항목이 꺼져 있으면 사용자 설정 `~/.codex/config.toml` 또는 이 저장소의 `.codex/config.toml`에 반영합니다. **기존 같은 절에 항목을 합치고 설정 파일 전체를 교체하지 마세요.** 이미 활성화됐다면 중복 추가할 필요가 없습니다.

```toml
[features]
hooks = true
multi_agent = true
```

`hooks`는 Ody 사건 연결을, `multi_agent`는 역할별 하위 에이전트 실행을 켭니다. [공식 설정 항목](https://learn.chatgpt.com/docs/config-file/config-reference)

Ody 폴더에서 `./ody models`를 실행하면 현재 설정 파일과 역할별 모델을 볼 수 있습니다. `./ody models --set ASTRA_MODEL SOL_MODEL`에서 두 인수를 실제 모델 이름으로 바꾸면 이 폴더의 다음 하위 에이전트 생성부터 적용됩니다. `./ody models --reset`으로 배포 기본값을 다시 사용합니다. 개인 선택은 `.xavi/subagent-models.json`에 저장돼 업데이트 후에도 유지됩니다. 처음 이 기능을 받는 기존 설치에서 Ody 문서를 보존했다면, 운영 스킬의 Delegation 절도 새 버전과 병합해야 합니다.

계획·검수·검사는 첫 번째 모델을, 구현·정정·보고는 두 번째 모델을 사용합니다. 추론 수준은 모델이 답을 내기 전에 들이는 추론의 정도입니다. 두 그룹의 기본값은 `high`입니다. `./ody models --effort high medium`은 첫 그룹에 high, 둘째 그룹에 medium을 지정합니다. 현재 값은 `./ody models`, 지원 수준은 `./ody models --help`에서 확인합니다. 사용할 모델은 Codex 호스트와 계정에서 지원해야 합니다. [역할별 생성 지침](skills/ody_skills/SKILL.md#delegation)

조직 정책이 프로젝트 훅·하위 에이전트·필요한 파일 접근을 막는 환경에서는 해당 권한을 먼저 확인하세요. Ody를 설치하기 위해 승인 절차나 샌드박스를 일괄 해제할 필요는 없습니다. 개인 인증·MCP·플러그인 설정은 그대로 유지합니다.

### 3. 작업 폴더와 기존 자료

- 새 제품을 시작한다면 다운로드한 Ody 폴더를 그대로 사용합니다. 설치기가 기본 제품 문서를 보존하며 `project/`의 Git을 준비합니다.
- 기존 제품을 가져온다면 먼저 백업하고, `project/`가 그 제품의 **독립 Git 저장소**인지 확인하세요. 기존 파일만 들어 있고 Git이 없는 폴더는 설치기가 임의로 초기화하지 않습니다.
- 다른 Ody 설치본의 `.xavi/`, `.codex/hooks.json`, 설치 영수증이나 인증 파일을 복사하지 마세요. 설치할 폴더에서 새로 설치합니다.
- 기본 설치에 별도 MCP 서버 설정은 필요하지 않습니다. 외부 서비스를 사용하는 제품 작업에는 해당 서비스의 도구·권한이 별도로 필요할 수 있습니다.

## 다운로드와 설치

### 1. 사용할 언어판 받기

다음 중 **하나만** 실행합니다. 두 배포판은 같은 기능을 제공하며 문서·사용자 안내 언어가 다릅니다.

한국어판:

```sh
git clone https://github.com/Babamba-and-Bibibig/odysse_ai_kor.git
cd odysse_ai_kor
```

영어판:

```sh
git clone https://github.com/Babamba-and-Bibibig/odysse_ai_eng.git
cd odysse_ai_eng
```

### 2. 빌드와 설치

다운로드한 저장소 루트에서 실행합니다.

```sh
bash ./start.command
```

이 명령 하나가 **소스 빌드 → 번들 스킬 연결 → 저장소 확인 → Ody 실행파일·훅 설치**를 수행합니다. 별도로 먼저 `cargo build`를 실행할 필요는 없습니다. 최초 빌드는 의존성 다운로드와 컴파일 때문에 시간이 걸릴 수 있습니다.

설치 완료 안내가 나오는지 확인합니다. 실패했다면 처음 실패한 단계와 오류를 확인하고, `.xavi/`나 개인 설정을 지워서 다시 시도하지 마세요. 상세 절차는 [설치·문제 해결 안내](ody_doc/hook-installation.md#hook-install-quick-start)를 따릅니다.

### 3. Codex에서 훅을 확인하고 새 세션 열기

설치한 **동일한 Ody 루트 폴더**를 Codex에서 엽니다. 처음 설치했거나 훅 설정이 바뀌었다면 새 세션에서 설정을 다시 읽어야 합니다.

Codex가 새 훅의 검토·신뢰를 요구하면 내용을 확인하고 승인하세요. CLI에서는 `/hooks`로 설치된 프로젝트 훅을 확인하고 신뢰할 수 있습니다. 훅 신뢰를 완료한 뒤 새 세션에서 시작 안내를 확인합니다. 설치 성공과 실제 Codex의 훅 실행은 별도 확인 사항입니다. [공식 훅 신뢰 안내](https://learn.chatgpt.com/docs/hooks#review-and-trust-hooks)

CLI를 사용하는 경우 저장소 루트에서 `codex`를 실행합니다. 설치 상태를 직접 조회하려면 같은 폴더의 터미널에서 다음을 실행합니다.

```sh
./target/release/ody hook status --repo-root "$PWD"
```

`configured=true`와 설치 대상 폴더를 확인하세요. 이는 설치 설정 확인이며 모든 기능의 실전 검증은 아닙니다. 빌드 경로를 별도로 설정했다면 [설치 검증](ody_doc/hook-installation.md#hook-install-verification)의 실제 실행파일 경로를 사용합니다.

## 첫 작업 시작하기

다음 문장은 **터미널 명령이 아니라 Codex 대화창에 입력하는 요청**입니다.

먼저 Ody 운영 지침을 읽힙니다.

```text
starter.md 읽어
```

그다음 만들고 싶은 제품·완료 조건을 적습니다. 아래는 작은 첫 작업의 예입니다.

```text
job_cycle start) project/에 개인용 할 일 목록 웹앱을 만들어줘.
할 일 추가·완료 표시·삭제와 새로고침 후 목록 유지가 필요해.
먼저 구현 계획과 검사 방법을 설명하고 내 승인을 기다려.
```

계획을 검토한 뒤, Ody가 **계획 승인 단계**에서 기다릴 때 승인합니다.

```text
job_cycle continue) 제시한 계획대로 진행해.
```

이후 역할별 작업·검사·보고가 이어집니다. 질문이나 실제 실행 권한 요청이 오면 확인해 답하세요. `계속` 표식은 계획 승인용이며 매 단계마다 입력하는 명령이 아닙니다. 정상 완료에는 별도 종료 표식이 필요하지 않습니다. 복구·수동 종료는 [작업싸이클 지침](JOB_CYCLE_FLOW.md#cycle-flow-1-1)을 따릅니다.

작업 결과와 HTML 보고서 링크에서 **변경 내용·검사 결과·실패·미실행·남은 일**을 확인합니다. 제품 문서는 `project/doc/`에 관리됩니다.

보고서 서버를 직접 시작하려면 Ody 루트에서 다음을 실행하고, 출력된 로컬 URL을 브라우저에서 엽니다.

```sh
./target/release/ody report start --repo-root "$PWD"
```

GUI 없는 원격 Linux 환경에서는 출력된 포트를 SSH 터널로 로컬 컴퓨터에 연결해 확인하세요. 보고서에는 작업 원문이나 제품 정보가 들어갈 수 있으므로 공개 서버에 그대로 올리지 마세요.

<a id="업데이트와-로컬-자료"></a>

## 업데이트와 기존 README 교체

사용 중인 **배포판 루트**에서 실행합니다.

```sh
./ody update -ody_doc
```

이 명령은 최신 Ody 소스와 함께 **이 README·루트 지침·Ody 기본 문서·번들 스킬 문서**를 공식 배포본으로 갱신합니다. README만 교체하는 옵션은 아닙니다. 기존 문서에 작성한 내용을 먼저 확인하세요. 변경 전 파일은 `.xavi/updates/<id>/before/`에 백업됩니다.

| 명령 | 갱신 범위 |
| --- | --- |
| `./ody update` | Ody 소스·패키지 정보. 기존 README와 Markdown 문서는 보존 |
| `./ody update -ody_doc` | 소스와 README를 포함한 Ody 기본 문서 |
| `./ody update -project_doc` | 소스와 제품 기본 9문서. 제품 문서도 초기화할 의도가 있을 때만 선택 |

`-ody_doc`만으로는 `project/`의 제품 코드·문서를 초기화하지 않습니다. 추가 사용자 파일·제품 Git·개인 설정·작업 기록은 보존합니다. 로컬 Ody 소스 변경으로 업데이트가 거절되면 변경 내용을 먼저 확인하세요. 그 변경도 백업 후 공식 소스로 교체하려는 경우에만 `./ody update -ody_doc --force`를 사용합니다.

구버전 업데이트 도구가 새 옵션을 인식하지 못하면 다음 명령으로 공식 도구를 한 번 실행할 수 있습니다. 먼저 `git remote get-url origin`이 위의 **현재 언어판 공식 저장소**인지 확인하세요. 기존 SSH/HTTPS 주소와 인증 방식을 유지합니다.

```sh
(
  set -e
  git fetch --no-tags --no-recurse-submodules origin main
  ody_updater=$(mktemp ./.ody-update.XXXXXX)
  trap 'rm -f -- "$ody_updater"' EXIT
  git show FETCH_HEAD:ody > "$ody_updater"
  python3 "$ody_updater" update -ody_doc
)
```

필요한 빌드·기존 설치 갱신·백업·복구의 자세한 범위는 아래 [수신자 업데이트 도구](#수신자-업데이트-도구)를 참고하세요.

## 기록과 개인정보

Ody는 사용자 요청·담당 반환·도구 실행·변경·검사 결과를 로컬 기록으로 보관합니다. 작업 원문과 제품 코드에는 민감정보가 포함될 수 있습니다. **로컬 기록이라는 말은 AI에 전달되는 작업 내용까지 외부로 나가지 않는다는 뜻이 아닙니다.** Codex와 연결된 외부 도구의 데이터 처리 조건도 함께 확인하세요.

- 비밀번호·API 키·인증 파일을 대화·보고서·공개 저장소에 넣지 마세요.
- `.xavi/`·개인 `.codex/` 설정·제품 비밀값은 다른 사람에게 배포하지 마세요.
- 오류를 문의할 때는 OS·도구 버전·실행 명령·처음 발생한 오류를 정리하고 개인 경로·인증값·고객 자료는 가리세요.
- 설치나 업데이트가 멈추면 [문제 해결 안내](ody_doc/hook-installation.md#hook-install-troubleshooting)를 확인하세요. 기존 기록·설정 전체 삭제는 복구 방법이 아닙니다.

## 문서 찾아보기

| 알고 싶은 내용 | 문서 |
| --- | --- |
| Ody 운영 시작과 권한 범위 | [starter.md](starter.md) |
| 10단계 진행·승인·복구·종료 | [JOB_CYCLE_FLOW.md](JOB_CYCLE_FLOW.md) |
| 구성요소·소유 경계 | [00 기본 구조](ody_doc/00_base_code_structrue.md) |
| 목표·지원 범위·작업 원칙 | [01 목표와 기준](ody_doc/01_full_implementation_plan.md) |
| 내 설치본의 최근 변경·현재 문제·다음 작업 | [02 최근 변경](ody_doc/02_recent_changes.md) · [03 현재 Case](ody_doc/03_defects_and_cases.md) · [04 다음 작업](ody_doc/04_next_session_work.md) |
| 수정·업데이트 때 보존할 핵심 동작 | [05 보호 기준](ody_doc/05_read_before_path_that.md) |
| 제품 문서 시작 | [project/doc/starter.md](project/doc/starter.md) |

## 사용 조건

원저작물에는 [OdysseAI Non-Commercial License 1.0](LICENSE)이 적용됩니다. 비상업적 열람·학습·실행·복사·수정·재배포를 허용하며, 상업적 제품·서비스·유료 호스팅·유료 고객 업무·영리 사업 내부 운영에는 사용할 수 없습니다. 무료 제공이라도 상업적 목적이면 허용되지 않습니다.

재배포에는 라이선스와 기존 고지를 유지하고 수정 사항을 밝혀야 합니다. 제3자 구성요소는 [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)의 각 조건을 따릅니다. 이전에 다른 라이선스로 배포된 사본의 기존 권리는 바뀌지 않습니다. 정확한 조건은 영문 라이선스 전문을 따르며, 제한 없는 오픈소스 라이선스로 제공하는 것은 아닙니다.

<a id="수신자-업데이트-도구"></a>

## 수신자 업데이트 도구

배포판 루트의 `./ody update`는 프로그램으로 실행되며 모델을 호출하지 않습니다. 기본 명령은 Ody 소스·패키지 설정/메타데이터만 갱신하고 `project/` 전체와 배포 소유 Markdown 문서를 보존합니다. `-project_doc`은 정확히 프로젝트 기본 9문서를, `-ody_doc`은 배포 소유 Ody 기본 문서(README·루트 지침·역할·스킬 포함)를 베어본으로 갱신합니다. 두 옵션은 함께 사용할 수 있습니다. 추가 사용자 문서·제품 코드·프로젝트 Git은 갱신 대상이 아닙니다.

같은 언어의 공식 원격 저장소·manifest·경로/해시/권한을 검사하며, 기본 명령은 로컬 소스 변경이 있으면 중단합니다. `./ody update --force`는 이전 공식 배포가 관리한 비문서 소스의 내용 변경·삭제·권한 변경과 같은 경로의 staged 변경을 백업한 뒤 교체합니다. Ody 문서도 갱신하려면 `./ody update -ody_doc --force`를 사용하세요. 문서 선택과 프로젝트/추가 파일 보존 규칙은 별도로 적용되며, 새 경로의 사용자 파일 충돌·갈라진 Git 이력·설치 변조·다른 갱신의 잠금·링크 보호는 해제하지 않습니다.

작업싸이클 종료는 업데이트 조건이 아닙니다. 연결·예약·DB·기록은 보존하며, 싸이클 자료 오류만 있는 `context_invalid` 상태도 설치 무결성이 확인되면 갱신합니다. 빌드 전후에 설치 ID·실행파일·훅·stable gate를 비교하고, 정상적인 싸이클 진행이나 연결 변경은 정식 설치기가 잠금 아래 최신 값으로 보존합니다. Git fetch 후 선택한 파일만 적용하며, pull/reset/clean/stash로 작업 트리를 교체하지 않습니다. 실제 변경 전 파일과 권한은 `.xavi/updates/<id>/before/`, 루트 Git index는 `index.before`, 강제로 교체한 staged 소스 차이는 `staged.patch`에 보관합니다. 작업 파일이 이미 공식 본문과 같더라도 staged 소스만 다르면 백업과 index 정리를 수행합니다. 파일 적용이 중단되면 재실행 시 검증 후 복구하며, 설치가 중단되면 새 소스를 유지한 채 같은 후보로 정식 설치기를 재개합니다. 기존 설치가 있으면 필요한 Rust 빌드를 먼저 완료합니다. 같은 공식 버전의 로컬 컴파일 입력을 강제로 복원할 때도 공식 후보를 다시 빌드해 payload와 소스를 일치시킵니다. 최초 설치나 프로젝트 초기화는 수행하지 않습니다. 이 도구의 적용 범위는 수신자 배포판 업데이트입니다.

새 manifest의 `compilation_inputs`는 최종 공개 소스에서 분석한 빌드 입력입니다. updater는 이전 목록과 새 목록을 함께 비교하므로 실행파일에 포함된 문서만 바뀌어도 필요한 빌드를 수행합니다. 일반적인 비의존 문서 변경에는 기존 빌드를 재사용하며, 목록이 없는 구 manifest·불명확한 의존성·사용자 build script는 보수적으로 판단합니다. 선택한 배포 소유 경로의 파일↔폴더 전환도 백업·복구 대상으로 처리합니다. 사용자 하위 파일·빈 폴더·보존 문서·staged 경로와 충돌하면 거절합니다. 조회·빌드 판정·백업·적용·복구의 실제 진행 단계와 대기는 stderr에서 확인할 수 있습니다.

구버전이 fetch 전에 싸이클 종료를 요구하거나 `--force`·새 경로 전환/컴파일 입력 계약을 인식하지 못하면, 새 버전을 게시하는 것만으로는 실행 중인 구버전 코드가 바뀌지 않습니다. [README의 공식 임시 updater](#%EC%97%85%EB%8D%B0%EC%9D%B4%ED%8A%B8%EC%99%80-%EB%A1%9C%EC%BB%AC-%EC%9E%90%EB%A3%8C)를 한 번 실행하고 필요한 문서 옵션과 `--force`를 그 명령에 붙이세요. 해당 언어의 공식 `origin`인지 확인한 뒤 `git fetch --no-tags --no-recurse-submodules origin main`으로 기존 SSH/HTTPS 인증 방식을 유지하세요. SSH를 사용하는 설치본에는 HTTPS 주소를 고정한 명령을 사용하지 마세요. 기존 `ody`를 수동으로 편집하거나 연결을 지우지 않아도 정상 업데이트가 도구 자체를 교체합니다. 이후에는 일반 `./ody update`에서 같은 옵션을 사용할 수 있습니다.

설치된 훅의 receipt v1→v2 전환은 정식 setup-plan/setup이 journal과 잠금 아래 수행합니다. 설치 신원·원래 사용자 훅·연결·DB를 유지하면서 새 gate 경로와 wrapper로 한 번 전환하며, 이후 payload 갱신에서도 이를 유지합니다. 설치 완료 전 읽기 전용 gate→payload 검사와 각 후보의 `installed_hooks` 검사로 실제 wrapper·격리된 SessionStart/UserPromptSubmit·문서/소스 이름 변경·변조 거절을 확인합니다. 기존 Codex가 캐시한 wrapper는 새 세션에서 다시 읽어야 합니다. 실제 사용자 설치의 진입 검사는 이벤트를 합성하지 않습니다.
