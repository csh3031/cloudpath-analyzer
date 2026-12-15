# Phase 7 H3/H4 통합 7차

## 구현 계약

사용자 WSL 6차 보고서와 기준 매니페스트의 파일, Python ID 및 setup/call/teardown, JS, 실제 HCL, 고정식을 검증한 사본에서 작업한다. PROJECT_VISION 3.6, 3.10, 3.11, 5, 7.1, 7.3, 13절과 V1 출시 범위 2~5, 7, 9절을 적용한다.

- 경로 통합은 기존 AWS Inventory의 끝점·VPC route·TGW longest prefix·SG·NACL 평가를 사용한다. 명시적 피어링 부착의 양면 연결·수신 라우트 테이블 연결·완전한 테이블 사본·선택된 정적 피어링 route로 여러 TGW를 연결한다. 왕복의 검색을 독립적으로 수행하고 blackhole, 불완전 자료, 순환, 한도, 잘못된 최종 부착을 검수한다. 구조도의 참조 관계에서 패킷 경로를 추론하지 않는다. CP-DEBT-002·003·007 및 CP-PRED-04.
- Terraform Plan 프로파일과 EKS·관리형 서비스의 독립 증거를 기존 엔진에 연결한다. 분석 출처와 가정, 네트워크 경로와 런타임·인가 결과는 기존 계약에 따라 보존한다. CP-PRED-02~04, H2E-R04·05, CP-DEBT-004·005·007·011·013.
- H4는 구조도 좌표와 객체 관계를 분리한다. 원본 지문을 사용한 동일 구성 복원, 입력 교체 시 오래된 결과 제거, 한국어 경로 근거와 기존 브라우저 계약을 검수한다. CP-DEBT-009·016.
- 제품에는 AWS 호출, 실제 트래픽, 외부 송수신, 자격 증명 입력을 추가하지 않는다. 적용은 바뀐 관리 파일만 단위 복원하며 보고·원시 증거를 보존한다. 실환경, 독립 Collector와 보안 승인, 출시 및 main 병합은 기존 게이트를 따른다.

작업 소유 범위는 TGW 경로·통합 화면, Plan 투영·후보 정책, EKS Service 증거, 관리형 서비스, 구조도 편집으로 분리한다. 통합은 각 엔진의 계약과 회귀를 먼저 확인한 뒤 소비하는 화면과 패키지 전체 검수를 수행한다.

## 사용 방법

| 기능 | 제품 진입점 | 이번에 확인한 모델 |
|---|---|---|
| TGW 피어링 | `/workspace`의 Transit Gateway TCP 또는 `/tgw` | 동일 리전, 기본 IPv4 대역 및 단일 ENI EC2 사이 정적 경로. 두 끝에서 같은 AZ 부착 서브넷을 확인하고 방향마다 최대 8개 TGW 검사 |
| Plan | `/workspace`의 Terraform Plan 후보 쌍 또는 가상 IPv4 | 정적 공급자 정보와 확인된 조회 근거, 루트 반복 주소, 중첩·반복 로컬 모듈의 새 EC2. 해당 원본 Plan과 검증된 동일 VPC 경로를 사용 |
| EKS Service | `/workspace`의 EKS Service DNAT와 백엔드 | 같은 노드의 서로 다른 Pod. 변환 증거 `profile`에 `same_node_source_ip_and_port_preserved: true`와 `same_node_veth_path_assumed: true`를 명시하고 기존 연결 추적 및 NetworkPolicy 조건 적용 |
| ALB | `/iac-services`의 ALB → 여러 EC2/ECS 후보 | 루트 HCL과 명시적 EC2/ECS 배치 후보 최대 16개. 리스너가 참조하는 가중 대상 그룹마다 요청·반환 차단과 미제출 선언 확인 |
| 배치 편집 | 기본 구조도·Packet Trace | Plan v2의 지문과 화면 모드별 배치 저장·복원, 방향키/Shift+방향키, 입력 교체가 감지된 탭에서 이전 분석·저장 차단 |

TGW 증거의 형식은 `cloudpath-tgw-peering-chain-evidence-v1`이다. 단일 TGW 형식의 필드에 `TransitGatewayPeeringAttachments`를 추가한다. 행마다 활성 `State`, `TransitGatewayAttachmentId`와 서로 다른 두 TGW의 `Endpoints`를 담는다. 각 끝점에는 `TransitGatewayId`, `Region`, 수신 부착의 `Association`이 필요하다. 테이블과 전체 route export를 같은 묶음에 담는다. 합성 세 파일은 설치 ZIP의 `examples/tgw`에 있으며 출발 `10.0.1.10:50000`, 목적지 `10.1.2.10:443`으로 확인한다. [AWS TGW 피어링과 정적 라우트](https://docs.aws.amazon.com/vpc/latest/tgw/tgw-peering.html)와 [AWS TGW 라우팅 동작](https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html)을 근거로 적용했다. 복수 피어링의 실제 전달은 Phase 8에서 대조한다.

## 여전히 필요한 작업

- 다중 홉 NAT의 알려진 변환·반환 근거, 교차 리전 및 중간장비 조합, 근거가 제한된 SG 참조와 관리형 Prefix List.
- 같은 Pod로 되돌아오는 Service hairpin/SNAT, 실제 CNI·conntrack, 노드 변환의 독립 근거.
- AWS ELB에서 실제 선택되는 백엔드와 헬스, ECS revision·NLB·RDS 전체 조합, Endpoint/S3/IAM 상관, DNS·TLS·호스트·애플리케이션 근거.
- 전 화면의 한국어 진단과 후속 입력 안내, Collector 승인·증거 보관, Phase 8 실행 지침 및 GPT 인계.
- Phase 8은 실제 AWS·Windows Native·컨테이너/독립 호스트 및 서비스 구성 후 보안·성능 실측을 맡는다.
