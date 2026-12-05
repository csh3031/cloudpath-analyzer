# H3/H4 통합 13차 — TGW 방향별 독립 근거 및 화면 통합

## 범위와 계약
RC12 사용자 WSL PASS 기준. PROJECT_VISION, V1 release scope, AGENTS, CP-DEBT 002/003/007/016 및 CP-PRED 계약을 유지한다. V1 대표 다중 VPC 경로에서 요청·응답 각각의 출발 VPC 선택, TGW 표 선택, 목적지 부착 서브넷 선택을 별도로 보존한다. 기존 TGW/Peering/Private NAT 및 공통 경로 표시 엔진을 재사용한다. 미확정 중간장비·다른 부착·미수집 전파 경로를 실제 전달로 확정하지 않는다. 외부 호출, 실제 패킷 송신, 자격 증명 접근 없음.

## 구현
- 단일 TGW 및 TGW peering chain에서 각 방향의 세 라우트 층을 독립적으로 평가한다. 이전 층에서 차단·미확정 시 뒤쪽 근거는 독립 검사로 유지하며 실제 통과를 의미하지 않는다. 각 층의 이유를 섞지 않고 보존한다. 목적지 attachment의 local 경로가 미확정이면 같은 서브넷 NACL 비적용도 미확정으로 유지한다.
- 명시 TGW 선택, 목적지 attachment 선택 및 직접 local 경로는 각 층에서 검증한다. 전파 라우트 근거가 없는 표는 UNKNOWN. 앞선 UNKNOWN을 뒤쪽 독립 blackhole로 덮지 않는다. 기존 사설 NAT 가정과 Prefix List 관련 제한 유지.
- Workspace의 TGW 단계·중간장비 제한을 한국어로 표시하고 단일 TGW/VPC route table ID를 표시한다. 원본 근거 및 독립 검사 표시를 유지한다.

## 개발 검수와 인수 기준
신규 39/39 PASS(단일·다중 TGW, 왕복, ENI/Instance/Endpoint 예외, blackhole, 불완전 표/연결, 전파, NACL, 모의 DOM). 관련 기존 집중 검수 260 PASS/2 ERROR, 적용 후 299 PASS/2 ERROR. 기존 262개 ID 및 실행 단계 결과 일치. 두 오류는 python-hcl2 미설치에 따른 기존 setup 오류. JS 237 PASS. 기존 테스트 변경 없음. 전체 회귀 및 실제 HCL O는 사용자 WSL에서 검수. 기대 Python 10,004 / 단계 30,012 / JS 237 / O 9 / 고정식 14 / 기존 ID 전량 보존. 실제 HCL O 및 Terraform 신규 생성은 제작 환경에서 미수행. 승인 고정 증거 재사용. 실제 AWS·Windows Native·Docker·독립 호스트·보안 실측 미수행.

## 잔여 및 후속 검수
중간장비의 실제 전달·다른 부착을 경유하는 완전한 연속 경로, 추가 TGW/서비스 조합, 실환경 대조는 미완료. Phase 8에는 단일/다중 TGW의 각 방향에서 중간장비·미수집 전파·독립 blackhole·정상 local 조건을 같은 대표 AWS 구성과 대조하고 사용자 Windows Native에서 독립 검사와 표 ID를 확인한다. H4 서버 계산 취소/자원 제한, 전체 화면 및 운영 보안 통합은 잔여다. 단일 스레드 HTTP 서버를 변경하는 취소 기능은 별도 transport-v3/격리/수명 계약 검수 필요. Phase 8 착수 및 출시 승인은 PENDING. CP-ENH-OBS-001은 V1 이후 별도.
