# OdysseAI

<img align="right" src="https://odysse-ai.win/brand_img.png" alt="OdysseAI" width="140">

Codex로 만든 기능을 나중에 고치려면 어느 파일을 왜 바꿨고 어디까지 검사했는지 알아야 합니다. **Ody**는 한 번의 개발 요청을 계획 승인부터 구현·검사·보고까지 연결하는 하네스입니다. 프로젝트에 맞게 작업 지침을 조정할 수 있습니다.

**공식 시작 가이드**　[한국어](https://odysse-ai.win/?page=start&lang=ko) · [English](https://odysse-ai.win/?page=start&lang=en)

## 첫 작업은 작게 시작하세요

1. **검토할 기능을 하나 고릅니다.** 설치한 Ody 폴더를 Codex에서 열고, `job_cycle start)` 다음 줄에 원하는 동작과 확인할 조건을 적습니다.
2. **계획을 읽고 범위를 정합니다.** 바꿀 내용과 검사 방법에 동의하면 `job_cycle continue)`를 보냅니다. Ody는 승인한 범위에서 구현, 독립 검토, 수정과 검사를 진행합니다.
3. **HTML 보고서에서 결과를 확인합니다.** 어떤 파일이 왜 바뀌었는지, 어떤 검사가 통과하거나 실패했는지, 무엇을 검사하지 못했는지 살펴보고 다음 작업을 정합니다.

[공식 사이트](https://odysse-ai.win/) · [한국어 배포판](https://github.com/Babamba-and-Bibibig/odysse_ai_kor) · [English edition](https://github.com/Babamba-and-Bibibig/odysse_ai_eng)

<a id="업데이트와-로컬-자료"></a>

## 수신자 업데이트 도구

기존 설치에서 소스만 갱신하려면 `./ody update`, README를 포함한 Ody 기본 문서까지 갱신하려면 `./ody update -ody_doc`을 실행하세요. 로컬 변경이나 구버전 도구 때문에 중단됐다면 [업데이트와 복구 안내](ody_doc/hook-installation.md#recipient-update-recovery)를 확인하세요.
