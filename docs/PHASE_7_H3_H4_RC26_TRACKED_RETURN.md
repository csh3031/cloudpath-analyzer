# Phase 7 H3/H4 RC26 중간장비 응답 연결 추적 가정

RC25 사용자 WSL 적용 PASS 및 원복 NOT_NEEDED. H3-B와 CP-DEBT-002·003·007·016을 추적한다.

중간장비 JSON의 새 `cloudpath-middlebox-evidence-v4`는 기존 원본 지문, 흐름 및 장비 검사 행에 `port_translations`와 `return_tracking`을 사용한다. 변환 배열은 요청 순서대로 1~4개 ENI와 변환 후 포트를 갖는다. `return_tracking`은 변환 배열에 포함된 ENI를 키로 하고 불리언을 값으로 갖는다. 생략한 ENI에는 추적 진단을 추가하지 않는다. v1~v3 입력을 지원한다.

같은 VPC·ENI에서 결합된 포트 변환과 요청 SG 양쪽의 허용 후보를 함께 확인했을 때에만 `true`를 조건부 응답 연결 추적 근거로 표시한다. `false`는 가정 없음, 요청 근거 부족은 미확정이다. 기존의 응답 새 흐름 SG와 NACL 결과를 그대로 제공한다. 실제 conntrack, 패킷 통과, 종단 간 도달은 별도 증거가 필요하다.

## 오프라인 재현 및 Phase 8 준비

기존 환경에서 `python -m pytest -q tests/test_h3_h4_rc26_tracked_return.py`를 실행한다. 합성 요청 443→8443과 응답 51000→50000을 이용한다. 기대 결과는 추적 가정의 조건부 표시, 가정 없음, 요청 SG 차단의 미확정, 지문 불일치의 미확정, 비불리언 입력 오류다. 응답 SG의 새 흐름 차단 및 ACL 미확정과 최초 경로 중단을 유지한다. 실패 시 nodeid·로그·입력 지문을 보존한다.

Phase 8에서는 승인된 관측의 ENI·시각·정책·변환 전후 흐름을 대조한다. 주소 변환, 실제 연결 추적 증거의 결합, H4 통합은 잔여다.
