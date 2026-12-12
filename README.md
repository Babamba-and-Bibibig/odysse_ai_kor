# OdysseAI

<img align="right" src="https://odysse-ai.win/brand_img.png" alt="OdysseAI" width="108">

**Codex가 무엇을 왜 바꿨고, 어디까지 검사했을까요?**

**Ody는 Codex와 함께 쓰는 개발 하네스입니다.** 프로젝트마다 작업 지침과 도구를 조정할 수 있도록 소스 코드를 공개합니다. 코드를 바꾸기 전에 계획을 승인하고, 작업 후에는 **HTML 보고서**에서 파일별 변경 이유와 검사 결과, 남은 문제를 확인하세요.

[한국어](https://github.com/Babamba-and-Bibibig/odysse_ai_kor) · [English](https://github.com/Babamba-and-Bibibig/odysse_ai_eng) · [공식 사이트](https://odysse-ai.win/) · [시작 안내](https://odysse-ai.win/?page=start&lang=ko) · [시작 안내(영어)](https://odysse-ai.win/?page=start&lang=en)

**[설치](#install) · [단기기억](#memory) · [첫 요청](#first-task) · [보고서](#report) · [업데이트](#업데이트와-로컬-자료)**

## 요청부터 결과 확인까지

| 단계 | 어떤 일이 일어나나요? |
| --- | --- |
| **1–3** | **계획 승인** · 원하는 동작과 검사 기준을 알려 주면 Codex가 계획을 제안하고 승인을 기다립니다. |
| **4–8** | **구현과 검사** · 에이전트들이 세부 계획과 구현을 맡습니다. 별도 에이전트의 검토를 거쳐 코드를 수정하고 검사합니다. |
| **9–10** | **보고서와 전달** · 9단계에서 HTML 보고서를 발행하고 서버를 시작합니다. 10단계에서 결과와 보고서 주소를 받습니다. |

제품 개발은 **작업싸이클**에서 진행합니다. Ody 자체의 도구나 지침을 고칠 때는 **일반 모드**에서 따로 요청하세요. [AGENTS.md](AGENTS.md)에 프로젝트별 규칙을 추가하거나 쓰던 파일로 교체할 수 있습니다.

[10단계 안내](JOB_CYCLE_FLOW.md#cycle-flow-3) · [기능 소개](https://odysse-ai.win/?page=features&lang=ko) · [기능 소개(영어)](https://odysse-ai.win/?page=features&lang=en)

<a id="install"></a>

## 소스 배포판 설치하기

**현재는 macOS만 지원합니다.** Codex를 설치하고 로그인하세요. 소스 빌드에는 Bash, Git, Rust 1.88 이상과 Cargo, Python 3, C 컴파일러(`cc`)가 필요합니다. 처음 빌드할 때는 라이브러리를 내려받을 수 있습니다.

<details>
<summary>시작 전 확인할 Codex 설정과 권장 사용 환경</summary>

- 여러 차례 수정하고 검사할 프로젝트에 적합합니다. 짧은 일회성 작업에는 절차와 사용량이 부담될 수 있습니다. Codex Pro 200 이상을 권장합니다.
- 프로젝트별 기록이 섞이지 않도록 Codex의 전역 기억을 끄고 `MEMORY.md`를 사용하지 마세요.
- 작업을 조율하는 메인 에이전트(오케스트라)는 `gpt-6-Astra / High` 이상을 권장합니다. 오케스트라와 하위 에이전트 모두 Ultra를 사용하지 마세요.
- 설치 후 Ody 폴더에서 `./ody models`로 하위 에이전트 설정을 확인하거나 바꿀 수 있습니다. 기본값은 4·6·8단계가 `gpt-6.3-astra / high`, 5·7·9단계가 `gpt-6.1-sol / high`입니다.

</details>

**1. 프로젝트 전용 폴더에 설치합니다.** 아래에서 언어 하나를 고르세요. 이미 복제했다면 `start.command`와 `starter.md`가 있는 Ody 루트에서 `bash start.command`를 실행하세요. 설치가 실패하면 오류를 먼저 해결하세요.

<details>
<summary><strong>한국어판</strong> · 설치 명령 보기</summary>

```bash
git clone https://github.com/Babamba-and-Bibibig/odysse_ai_kor.git &&
  cd odysse_ai_kor &&
  bash start.command
```

</details>

<details>
<summary><strong>영어판</strong> · 설치 명령 보기</summary>

```bash
git clone https://github.com/Babamba-and-Bibibig/odysse_ai_eng.git &&
  cd odysse_ai_eng &&
  bash start.command
```

</details>

**2. Codex에서 Ody 폴더를 엽니다.** 폴더 신뢰 설정을 확인하고, 설치기가 안내하면 같은 폴더에서 새 세션을 여세요. [설치 확인과 문제 해결](ody_doc/hook-installation.md#hook-install-quick-start)

> **Codex에서 여는 폴더는 Ody, 제품 파일을 두는 곳은 그 안의 `project/`입니다.** 다른 프로젝트의 `.xavi`나 `.codex`는 복사하지 마세요.

**3. 세션을 시작할 때** Codex 채팅에 **“starter.md 읽어”**를 보내세요. [시작 지침](starter.md)을 읽으면 현재 상태를 확인할 수 있습니다. 제품 작업은 아래의 첫 요청을 보내야 시작합니다.

**세션을 마칠 때**는 **“ender.md 읽어”**로 [Ody 문서 갱신](ender.md)을 요청하세요. 프로젝트 문서는 작업싸이클이 시작될 때 자동으로 읽고, 실제 작업이 있었다면 종료 전에 필요한 문서를 갱신합니다.

<details>
<summary>기존 프로젝트 파일이 있다면</summary>

처음 설치할 때 `project/`가 비어 있거나 [기본 문서 9개](project/doc/starter.md)만 원래 상태로 있으면 설치기가 별도 Git 저장소를 만듭니다. 기존 파일이 있고 독립 저장소가 없어 설치가 멈추면 파일을 보존하고 Git 연결을 확인하세요.

</details>

<a id="memory"></a>

## Ody단기기억

대화가 길어지면 Codex가 이전 내용을 압축합니다. **Ody단기기억**은 중요한 요청과 결정, 수정 내용, 검사 결과를 선별해 이 설치 폴더에 저장합니다. 압축 뒤 같은 세션에서 작업을 이어갈 때 필요한 기록을 복원합니다. Codex의 전역 기억을 꺼 두어도 사용할 수 있습니다.

기본값은 **켜짐**입니다. Ody 루트에서 원하는 명령 하나를 실행하세요.

| 명령 | 동작 |
| --- | --- |
| `./ody memory status` | 현재 설치의 설정을 확인합니다. |
| `./ody memory off` | 새 저장과 복원, 관련 안내를 중지합니다. 기존 기록은 보존합니다. |
| `./ody memory on` | 단기기억을 다시 켭니다. 다음 요청부터 저장 안내가 나옵니다. |

설정은 이 설치에만 적용되며 다음 세션에도 유지됩니다. 작업싸이클의 공식 기록과 HTML 보고서는 계속 생성됩니다.

<a id="first-task"></a>

## 첫 작업은 작게 시작하세요

새 프로젝트에서 아래 예시를 **Codex 채팅에 한 번에** 보내세요. 첫 줄에 명령을, 다음 줄부터 원하는 동작과 검사 기준을 적습니다.

```text
job_cycle start)
브라우저에서 열 수 있는 할 일 목록을 만들어 주세요.
완료한 항목을 숨기거나 다시 표시할 수 있게 해 주세요.
A, B, C를 추가하고 B를 완료한 뒤 숨기면 A, C만 보이고,
다시 표시하면 A, B, C 순서로 돌아오는지 검사해 주세요.
```

**3단계**에서 계획에 **숨기기와 순서 복원** 검사가 모두 있는지 확인하세요. 계획을 승인하려면 아래 한 줄을 새 메시지로 보내세요. 4단계부터는 10단계까지 순서대로 진행하며 매 단계마다 승인을 반복할 필요가 없습니다.

```text
job_cycle continue)
```

<details>
<summary>계획 정정, 연결 복구, 수동 종료가 필요할 때</summary>

- **계획 정정** · 3단계에서 `job_cycle continue)` 다음 줄에 바꿀 내용을 적고 이어지는 안내를 따르세요.
- **연결 복구** · 진행 중인 싸이클에 자동으로 다시 연결되지 않을 때만 `job_cycle restart)`를 사용하세요. 이전 단계로 돌아가거나 끝난 싸이클을 다시 열 수는 없습니다.
- **수동 종료** · 10단계의 최종 응답이 끝나거나 싸이클 자체가 더 진행될 수 없으면 자동으로 종료됩니다. 자동 종료가 처리되지 않으면 `job_cycle end)`로 현재 싸이클을 직접 종료할 수 있습니다. 프로젝트 검사 실패만으로 종료할 필요는 없습니다.

[제어 명령과 사용 조건](JOB_CYCLE_FLOW.md#cycle-flow-1-1)

</details>

<a id="report"></a>

## 보고서 읽기

**싸이클이 끝나도 검사에 실패한 항목이 있을 수 있습니다.** 프로젝트 문제는 보고서에 남기고 10단계까지 전달합니다. 검사 실패만으로 복구하거나 종료할 필요는 없습니다. 싸이클 자체에 문제가 생겨 일찍 종료되면 보고서가 발행되지 않을 수 있습니다.

| 검사 결과 예시 | 확인한 내용 |
| --- | --- |
| ✅ **통과** | B를 숨기면 A, C만 보였습니다. |
| ❌ **실패** | 다시 표시하면 A, B, C 대신 A, C, B가 보였습니다. |
| ⏸ **미실행** | Safari에서 같은 동작을 확인하지 못했습니다. |

이 예시에서 다음에 고칠 부분은 **B를 다시 표시할 때의 순서**입니다. 보고서에서 해당 파일과 변경 이유, 검사 근거를 확인한 뒤 새 작업싸이클로 수정을 요청하세요.

<details>
<summary>터미널에서 보고서 다시 열기</summary>

Ody 폴더에서 아래 명령을 실행하고 출력의 `project_report_url` 주소를 브라우저에서 여세요.

```bash
./target/release/ody report start --repo-root "$PWD"
```

</details>

<a id="license-terms"></a>

## 제삼자 고지

Ody에서 사용하는 라이브러리와 각 라이선스는 [제삼자 구성요소 안내](THIRD_PARTY_NOTICES)에서 확인하세요.

<a id="업데이트와-로컬-자료"></a>

## 수신자 업데이트 도구

사용 중인 언어판의 Ody 루트에서 실행하세요. 세 명령 모두 프로그램과 패키지 정보를 갱신합니다.

- `./ody update`는 README를 비롯한 기존 Markdown 문서와 `project/` 전체를 보존합니다.
- `./ody update -ody_doc`은 README, 루트 지침, Ody 기본 문서와 번들 스킬 문서도 공식 배포본으로 교체합니다. `project/`는 그대로 둡니다.
- `./ody update -project_doc`은 `project/doc/`의 **기본 문서 9개를 초기화합니다.** 제품의 목표와 변경 기록, 문제 내역을 초기화하려는 경우에만 사용하세요. 제품 코드, 프로젝트 Git, 직접 추가한 문서는 보존합니다.

두 문서 옵션은 함께 쓸 수 있습니다. 교체 전 파일은 `.xavi/updates/<id>/before/`에 백업됩니다. 로컬 변경이나 구버전 도구 때문에 멈추면 [업데이트와 복구 안내](ody_doc/hook-installation.md#recipient-update-recovery)를 확인하세요.
