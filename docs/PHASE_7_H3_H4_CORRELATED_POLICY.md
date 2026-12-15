# Phase 7 H3/H4 2차 개발 작업 — 요청·응답 IPv4 후보 쌍

기준은 사용자 WSL에서 통과한 H3/H4 통합 1차 관리 소스 963개다. 결정 원문은 PROJECT_VISION §3~7·§10~13, V1 범위·개발 게이트, H2E-R04/R05, CP-PRED-01~04 및 SEC/S8이다. 관련 부채는 CP-DEBT-002·007·009·016이다.

출발지와 목적지의 IPv4 주소가 아직 정해지지 않았을 때 같은 후보 쌍의 요청과 조건부 응답을 함께 검사한다. 기존 `prediction_domain.py`의 HCL/Plan 소속·주소 제약과 `prediction_policy.py`의 SG 합집합, NACL 우선순위, 라우트 최장 접두사 판정을 재사용한다. /workspace에서 정책 파일을 넣으면 집계 및 근거를 확인하고 동일 원본과 증거의 지문으로 재현할 수 있다.

이 작업의 검사 범위는 한 VPC에서 선언된 두 미할당 EC2 엔드포인트와 평가 방향별로 명시된 IPv4 정책이다. 한 서브넷의 후보 풀에서 양쪽이 같은 IP를 쓰는 조합은 제외한다. 서로 다른 서브넷의 CIDR이 겹치거나 소속이 불명확하면 미확정이다. 주소 전체를 나열하지 않고 CIDR·제외 범위 경계를 사용한다. 불완전 규칙, 같은 접두사 우선순위 동률, 연결 추적 미확정과 계산량 한계는 결과에 남긴다. 정책 위반은 별도로 지적하고, 검증하지 않은 실제 할당·전달·인가에는 판정을 부여하지 않는다.

검수는 실제 HCL과 공급된 Plan, 모든 후보 일치/불일치/혼합/미확정, 동일 IP 제외, 역방향 포트·규칙 순서, 요청 실패 후 응답 유보, 중첩 서브넷, 민감 Plan 값, 원본·증거 지문 및 브라우저 재현을 포함한다. 패치 원복 경계는 1차 매니페스트와 동일한 관리 파일이다. 기존 분석 모드·SEC/S8·기술부채·출시 조건은 계속 적용한다.

## 입력과 판정

1. 로컬 `/workspace`에서 HCL 또는 Plan을 등록하고 **IPv4 후보 쌍의 요청·응답 정책**을 선택한다.
2. 미할당 출발지와 목적지, TCP/UDP, 양쪽 포트를 선택한다. 표준 AWS 예약 주소와 응답 연결 추적은 각 전제가 맞을 때 선택한다.
3. **방향별 정책 JSON 양식 저장**으로 다음 입력 형식을 준비한다. 이 파일에 적은 규칙은 사용자가 제출한 제약이며 선언에 연결된 모든 정책의 자동 추출 결과와 구분한다.

| JSON 위치 | 의미 |
|---|---|
| `source_excluded_ipv4`, `destination_excluded_ipv4` | 각 서브넷 범위의 제외 IPv4 목록 |
| `request_layers` | `source_sg_egress`, `source_nacl_egress`, `source_route`, `destination_nacl_ingress`, `destination_sg_ingress` |
| `response_layers` | `destination_nacl_egress`, `destination_route`, `source_nacl_ingress` |

각 검사에 `complete_assertion` 불리언과 `rules` 배열이 필요하다. SG 규칙은 `cidr`, `protocol`(TCP/UDP/ALL), `ports`(시작/끝 범위 또는 ALL의 경우 null)를 받는다. NACL은 같은 필드와 `number`, `action`(ALLOW/DENY)을 받는다. 라우트는 `cidr`와 `state`(ACTIVE/BLACKHOLE/UNKNOWN)를 받는다. 기본 양식은 모든 방향의 완전성을 미확인으로 둔다. PC에 저장한 시나리오에는 선언·매개변수·증거 지문이 담긴다. 재현 시 같은 정책 파일을 직접 선택한다. 정책 파일 상한은 512 KiB, 방향별 규칙 상한은 256개다.

요청은 목적 포트, 응답은 원래 출발 포트로 검사한다. 응답 표에는 요청 정책을 모두 만족한 **동일한 쌍**만 포함한다. 전체 쌍에서 하나라도 미확정이면 집계 상태도 미확정이고, 일치/불일치/미확정의 수를 함께 표시한다. 조건부 범위의 혼합은 실제로 양쪽 결과를 낼 배정 가능 주소가 존재한다는 증거로 쓰지 않는다.

CLI에서는 `python -m scripts.predict_ipv4_domain --input main.tf --request request.json --joint-policy`로 같은 평가기를 사용한다. CLI 요청의 `source_domain` 및 `destination_domain`은 기존 단일 도메인 입력 형식으로 작성한다. 각각 동일 원본 지문을 사용하고 `cidrs`는 빈 배열, `hypothesis`는 null을 지정한다. 그 외 `protocol`, `source_port`, `destination_port`, `assume_tracked_response`, `request_layers`, `response_layers`를 지정한다.

## Peering 및 Transit Gateway 추가 증거

`/workspace`의 기존 Peering 및 Transit Gateway 분석에 출발·도착 VPC의 Prefix List와 교차 VPC 보안 그룹 참조 근거를 추가할 수 있다. 두 분석은 `cross_vpc_web.py`에서 파일 형식, 최대 합계 5 MiB, 명시 TCP 포트, 입력 지문을 검사하며 각 기존 경로 엔진에 전달한다. 엔진은 인벤토리 지문·수집 시간 및 해당 연결, 양쪽 VPC 소속을 대조한다. TGW의 보안 그룹 참조는 기존 인바운드·지원 Attachment 범위에서 평가한다. 결과는 직접 Peering과 단일 TGW 경로의 정적 증거다. 범용 다중 홉, TGW 자체 Prefix List와 실환경 검증은 계속 남는다.

## 후속 연구 순서

| 남은 작업 | 재사용 경로 및 다음 검수 |
|---|---|
| 선언에 연결된 실제 정책과 후보 쌍 결합, Plan 가상 주소 | `session_projection.py`와 기존 Plan 입장 게이트를 재사용한다. 미지 주소만 가정할 수 있도록 별도 투영 입장을 검증하고 민감 주소, 누락 정책, 소속 모순은 계속 차단한다. |
| 다중 VPC 및 다중 홉 | Peering/TGW 기존 세션 엔진의 양쪽 관측 근거와 경계별 요청·응답 상태를 결합한다. 중복 CIDR·중간장비·역경로 모순을 우선 검수한다. |
| EKS 동일 노드와 hairpin/SNAT | 기존 Service DNAT 분기에서 트래픽 정책·엔드포인트·SNAT/역변환의 독립 증거를 확장한다. CNI/conntrack 실환경 대조는 별도 Phase 8 검수다. |
| H4 작업 흐름과 보안 | 기존 토폴로지 편집과 재현, 한국어 근거, Chromium transport-v3를 함께 회귀 검수한다. Windows Native 및 Phase 8 독립 검수는 기존 게이트에서 수행한다. |
