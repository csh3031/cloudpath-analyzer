# Phase 7 H3/H4 RC27 장비 출발지 주소 변환 응답 라우트

RC26 사용자 WSL 적용 PASS 및 원복 NOT_NEEDED. H3-B와 CP-DEBT-002·003·007·016을 추적한다.

`cloudpath-middlebox-evidence-v5`는 v1의 원본 지문·요청 흐름·검사 행에 `source_translation`을 추가한다. 객체는 `eni_id`와 변환 후 `source_ip`로 구성한다. 지원 범위는 출발 VPC에서 최초 라우트가 선택한 단일 EC2 장비의 기본 IPv4로 변환하는 경우다. 장비의 후속 라우트가 예정 TGW를 선택하고 TGW가 도착 부착을 선택해야 변환 응답 검사를 계산한다.

독립 검사는 두 구간을 표시한다. 역변환 전에는 도착 VPC에서 변환 주소까지의 TGW 응답 라우트를, 역변환 후에는 장비 서브넷에서 원래 출발지까지의 VPC 로컬 라우트를 평가한다. 구간별 차단과 미확정을 표시하며 기존 최초 중단점 및 세션 판정을 유지한다. 포트 변환과 동시 적용, 주소 변환의 SG/NACL 반영, 다중 주소 변환과 연결 추적 관측 결합은 후속 범위다.

기존 환경에서 `python -m pytest -q tests/test_h3_h4_rc27_source_translation.py`를 실행한다. 기본 변환 IP 10.0.9.10의 후보, 역변환 전후 각각의 blackhole, 주소 및 지문 불일치의 미확정을 확인한다. 실패 시 nodeid·입력 지문·원시 로그를 기록한다. Phase 8에서 승인된 ENI·라우트·부착과 변환 전후 관측을 대조한다.
