# Phase 7 H3/H4 RC36 양쪽 VPC의 중간장비 주소·포트 변환

RC35 사용자 WSL 검수를 통과한 관리 파일 1,069개를 기준으로 한다. PROJECT_VISION 5절·6.1절, V1 출시 범위 6절·9절, H3-B 및 CP-DEBT-002·003·007·016을 추적한다.

## 근거와 적용 프로파일

Workspace의 TGW 분석에서 두 VPC 인벤토리, TGW 증거, 선택한 흐름과 결합한 중간장비 JSON을 사용한다. `cloudpath-middlebox-evidence-v7`은 기존 v6 양식에 아래 객체를 추가한다. `source_translations`는 출발 VPC의 실제 선택 순서대로 EC2 장비 1~4개다.

```json
{
  "destination_translation": {
    "eni_id": "eni-dddddddd",
    "source_ip": "10.1.9.10",
    "source_port": 53000,
    "destination_port": 10443
  }
}
```

도착 VPC는 부착 서브넷에서 선택한 EC2 장비 한 대다. 출발지 IPv4 및 TCP 포트 변환의 결과를 제출하며 목적지 IPv4는 유지한다. 변환 주소는 각 장비의 기본 IPv4와 일치해야 한다. 두 VPC의 장비·IPv4 주소는 서로 고유해야 한다. `checks`의 `direction/layer`는 출발 장비가 `request/source`, `response/destination`이며 도착 장비가 `request/destination`, `response/source`다.

순방향은 출발 장비들을 거쳐 TGW와 도착 장비를 통과하는 후보를 검토한다. 조건부 응답은 대상에서 도착 장비의 변환 주소로 먼저 돌아가고, 도착 장비가 이전 주소·포트로 복원했다고 가정한 뒤 TGW를 거쳐 출발측 역순 반환을 검토한다. 단일 TGW와 명시적 동일 리전 TGW 피어링을 사용하며 도착 장비와 대상이 동일한 부착 서브넷 선택 조건을 충족해야 한다. 라우트, 전달 가정 및 각 구간 SG/NACL은 독립 근거다. 최초 중단·세션 판정은 기존 계약으로 제공한다. 실제 연결 추적이나 실제 통신은 미확정이다. EC2 변환과 사설 NAT Gateway를 한 시나리오에서 결합하면 미확정으로 표시한다. 기존 별도 사설 NAT 경로와 v1~v6은 각각 기존 계약을 따른다.

## 대표 합성 검수

| V1 대표 흐름 | 기존 엔진 및 재현 | 검수 범위 |
|---|---|---|
| 다중 VPC·TGW | RC32와 RC36 변환 테스트, 기존 사설 NAT 및 port tracking 테스트 | 양측 변환 구간의 요청·조건부 응답, 동일 장비·AZ·근거 결합, blackhole, 최초 중단, 재현 지문 |
| ALB/NLB→ECS→RDS | `test_h3_h4_ecs_rds_targets.py` | 등록 ECS 대상별 요청·응답과 독립 헬스체크, RDS 역할·시각 불일치, 누락 및 미등록 |
| EKS Service·CNI | `test_h3_h4_eks_service_cni_evidence.py` | 방향별 훅, 입력 불일치, 후보 및 미확정 |
| Interface/Gateway Endpoint→S3·IAM | `test_h3_h4_endpoint_s3_iam_e2e.py` | 지원 소스의 제공 증거, 네트워크·인가 분리, 요청 차단 이후 독립 정책 검사 |
| 제출 DNS·TLS·호스트·애플리케이션 근거 | `test_h3_h4_runtime_path_evidence.py` | 기존 정적 판정, 시각·주소 바인딩, 정상·음성·미확정 |
| 선언 기반 서비스 | `test_h3_h4_managed_service_backends.py` | HCL과 정규화 fixture의 결과 일치, 다중 대상의 독립 조건부 판정 |

입력 원본과 기존 결과를 보존한다. 신규 11건에서 양쪽 변환과 서로 다른 세 종류의 반환·도착측 라우트 차단, 잘못된 결합, 구간별 정책과 Workspace 재현을 검증한다. 개발 환경은 합성 자료를 사용한다.

H단계 종료 점검의 개발 근거는 대표 양측 변환까지 포함해 7개 충족, 1개 잔여다. 관리형 서비스의 필수 조합과 실제 데이터 대조의 경계를 확정하는 작업이 남았다. 실제 AWS·Windows Native·운영 실측을 포함하는 Phase 8 및 H단계 종료에는 별도 승인이 필요하다.
