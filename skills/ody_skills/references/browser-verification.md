# 승인된 Ody 작업싸이클의 브라우저 검증

Stage8 브라우저 검사 준비·검토·교정 때 읽는다. 현재 dispatch와 WORKFLOW §3.8을 보완하며 새 검사·제품 수정·패키지·일반 테스트 프레임워크를 승인하지 않는다.

## 실제 환경에 맞게 준비

- 여러 viewport나 언어의 검사가 승인됐다면 현재 선언 runtime에 고정 경로의 범위가 한정된 검증 driver 하나를 준비한다. 자식 cwd·TMPDIR·원문 capture·소유 서버/브라우저 정리는 내부에서 처리한다. 필수 ProjectRoot `cd`를 유지하고 외부 환경 대입·redirect 없이 interpreter와 정확한 driver 경로로 직접 실행한다. 실제 필요한 호스트 권한을 요청하고 `prefix_rule`은 interpreter와 정확한 driver 경로로 한정한다. 승인 범위 안에서는 같은 호출을 재사용하고 범위 확대에는 별도 권한을 받는다. 첫 필수 실패 중단·실시간 검수 확인점을 유지한다. 일반 E2E 하네스나 단순 명령용 wrapper를 만들라는 지시가 아니다.

- 제공된 driver와 유효한 결과를 재사용한다. 실행 전 문법·실제 selector/storage 키·이동 준비·출력 슬롯·수명 처리를 확인한다. 새 승인 시도에서 근거 있는 준비/측정 오류만 고친다. 소스 변경·미해결 우려는 재사용을 무효화할 수 있지만 경과 시간만으로는 그렇지 않다.
- Node와 페이지 문맥을 구분한다. 필요한 문서 token은 Node에서 만들어 페이지에 전달하고 `about:blank`의 `crypto.randomUUID()`를 가정하지 않는다. 관측한 이동·목적지 준비로 새 문서/동일 문서 전환을 구분한다. 옛 제목·고정 sleep은 불충분하다.
- 의도한 제품 URL과 검증 세션에 검사를 결속한다. CDP를 사용하면 명시적으로 만든 target을 선택하고 반환된 첫 page를 임의 선택하지 않는다. 다른 프로토콜은 해당 세션·페이지 식별자를 사용한다. URL·언어·목적 DOM을 검증한다. 필요하면 이동 전이나 이미지 검수 뒤 소유 target을 준비하되 측정 중 키 입력 사이 강제 focus·전면 이동을 하지 않는다.
- 플랫폼에 맞는 키 입력을 사용한다. CDP DOM `key/code`·Windows virtual code·선택 native virtual code는 다르다. 검증한 매핑 없이 Windows 코드를 native 필드에 복사하지 않는다. dispatch 완료 뒤 focus를 읽고 hidden 페이지의 무기한 `requestAnimationFrame`에 묶지 않는다.
- 제한된 기술 준비와 사람의 승인/검수를 구분한다. 실제 렌더·이동 준비 실패와 근거를 기록한다. 호스트 승인·이미지 검수 입력·위임 실행권에는 만료를 추가하지 않는다.

## 실제 대상으로 native modal focus 판단

- native modal focus는 브라우저 UI로 이동할 수 있다. 요소 focus가 없으면 `document.activeElement`가 BODY/HTML을 반환할 수 있으며 `document.hasFocus()`만으로 기본값과 배경 control 이탈을 구분하지 못한다.
- 방향·키 순번·active 대상/tag/id/href/tabIndex·`:focus`·문서 focus/visibility·dialog open/`:modal`·포함 관계·실제 `focusin` 대상을 기록한다. 순회 전에 modal이 열린 동안 배경 control이 focus를 받지 못함을 확인한다.
- focus 불가 BODY/HTML 기본값이면 modal 유지·실제 배경 control focus 부재·다음 정상 키의 내부 복귀를 확인한다. `focus()`·`bringToFront`로 복귀를 만들지 않는다. 실제 배경 접근·복귀 실패·필수 근거 누락은 현재 중단 계약의 실패다.
- close/Escape와 호출 control 복귀를 확인한다. 승인 viewport에 내용이 모두 들어가면 그대로 보고하고 내부 overflow scroll을 검사했다고 하거나 검사량을 늘리려 viewport를 추가하지 않는다.

참고: [W3C native dialog 기법](https://www.w3.org/WAI/WCAG22/Techniques/html/H102), [MDN activeElement](https://developer.mozilla.org/en-US/docs/Web/API/Document/activeElement), [CDP 키 입력](https://chromedevtools.github.io/devtools-protocol/tot/Input/#method-dispatchKeyEvent).

## 한 번 캡처하고 마무리

- 고정 viewport에서 필수 첫 제목부터 마지막 문장/caption까지 빈 padding을 제외하고 캡처 슬롯을 계획한다. 이미 보인 viewport·실제 clamp scroll을 반영해 중복 하단 이미지를 빼고 안정 뒤 좌표를 다시 계산한다. 애니메이션 중 정확한 스크롤 좌표를 승인되지 않은 인수 조건으로 추가하지 않는다.
- live checkpoint에서 필요한 새 이미지를 직접 검수한다. 이미 검수한 무변경 이미지는 재사용한다. DOM 경계·파일명만으로 시각 범위를 입증하지 않는다. 원문 로그·실제 표본은 선언 파일에 보존하고 판단에 필요한 측정만 반환한다.
- 검수 stdin을 열어 두고 연결·소유 프로세스 실패를 전파한다. 연결 시작 때뿐 아니라 수명 전체에서 예기치 않은 disconnect·연결 close/error·소유 브라우저 종료를 처리하여 대기 중 및 후속 프로토콜 요청과 진행 중·후속 검수 대기를 실패 처리한다. 소유 자원 정리 전에 부분 결과를 보존하고 정상 정리와 검증 실패를 구분한다. 첫 필수 실패 뒤 중단한다. 자식 `close`와 stdout/stderr 소비가 끝난 뒤 capture descriptor를 닫는다. `exit`만으로 쓰기 완료를 가정하지 않는다.
- helper 오류·제품 실패·승인 대기·이미지 검수 대기·최종 반환 준비를 구분한다. helper의 nonzero는 자동 제품 실패가 아니다. 호스트 updater 경로를 조사하거나 driver 성공만으로 환경 전체 무변경을 주장하지 않는다.
