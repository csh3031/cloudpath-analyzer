# H3/H4 통합 12차 — 방향별 경로 근거 및 Workspace 경계

기준: RC11 사용자 WSL PASS. 설계 원본 PROJECT_VISION.md, CLOUDPATH_V1_RELEASE_SCOPE.md, CLOUDPATH_V1_DEVELOPMENT_GATES.md, CLOUDPATH_SECURITY_ARCHITECTURE.md 및 AGENTS.md를 유지한다. 기존 공통 분석 엔진을 재사용하며 CP-DEBT 17개 전량 관리, CP-PRED-02/04 및 기존 H2E-R05 계약 유지. 실제 중간장비 통과·실환경 관측을 추정하지 않는다.

## 변경
- 동일 Subnet의 한 방향에 비표준 Route target 또는 blackhole 등으로 직접 전달 근거가 없으면 해당 방향만 제한한다. 반대 방향의 확인된 정책 근거는 유지한다. EC2, ECS, EKS, RDS 및 Interface Endpoint 공통 경로에 적용. 방향별 전제와 독립 근거를 표기한다. 중간장비 내부 동작을 확정하지 않는다.
- Workspace 분석 결과 대기 취소: FileReader 및 fetch 요청을 중단하고 기존 입력 문맥에 속한 결과만 허용한다. 취소는 서버 계산의 완료/중단을 보장하지 않는다. 파일 총합 5 MiB 및 JSON 직렬화 UTF-8 요청 8 MiB 경계는 기존 서버 제한과 일치시킨다. 파일 읽기 전 총합을 검증하며, 원격 통신은 추가하지 않는다.
- 방향별 제한 및 독립 근거의 한국어 설명을 기존 화면 계약에 연계한다.

## 제작 환경 검수
신규 39 PASS, JS 237 PASS. 관련 집중 회귀: 기존 393 PASS/16 FAIL/18 setup ERROR(427개), 후보 432 PASS/16 FAIL/18 setup ERROR(466개). 기존 427개 ID 및 단계 결과 동일. 실패/오류는 제작 환경의 python-hcl2 미설치 때문이다. 신규 UI 검수는 Node 모의 브라우저 API로 수행했다. 전체 회귀·실제 HCL O·고정 표현식 재검수는 사용자 WSL에서 수행한다. 공식 Terraform 신규 생성, AWS, Windows Native, 독립 호스트 및 보안 실측은 미수행.

## 적용 기준
Python 9,965 PASS, 단계 29,895, JS 237 PASS, O 9 PASS, 고정식 14 MATCH, 기존 ID 전량 보존, 목표 매니페스트 일치. 실패 시 기준선 승격 금지 및 원복. 기존 승인 고정 표현식 증거를 재사용한다.

## 다음 작업 및 Phase 8 준비
H3: 중간장비 연속 경로 및 필수 TGW/서비스 조합의 공통 경로 보완. H4: 서버 계산 취소, 대형 구성 자원 제한, 전 화면 진단/운영 보안 통합. 실제 환경에서는 중간장비 양방향 구성·실제 훅·Windows Native의 취소 후 재실행·동시 요청 및 대형 구성 시간/메모리·보안 실측을 별도 검수한다. H단계 종료 사용자 승인 전 Phase 8 착수 금지. CP-ENH-OBS-001은 V1 이후 별도.
