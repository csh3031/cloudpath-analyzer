# CloudPath Analyzer 예제 입력 카탈로그

**대상: v1.0.0-rc.6 · 모든 파일은 합성 연습 자료입니다.**

처음에는 사용 설명서의 기본 구조도, Peering, EKS Pod 통신 중 하나만 따라 하세요. 이 문서는 필요한 기능을 선택한 다음 정확한 파일 칸과 입력값을 찾는 참고표입니다.

아래의 `A/`는 압축을 푼 예제 묶음의 `examples/aws/phase7_demo/`입니다. 저장소에서는 같은 원본 파일이 `samples/aws/phase7_demo/`에 있습니다.

“선택”은 파일을 생략한 요청도 받을 수 있다는 뜻입니다. DNS·ENI·Prefix List 등 판정 근거가 없으면 결과가 `UNKNOWN`일 수 있습니다. 서로 원본 입력 식별자를 참조하는 예제 파일을 임의로 섞거나 재작성하지 마세요.

## 1. ECS / EKS — `/workloads`

### ECS · Task 구성

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/ecs_task_inventory.json` |
| ECS Task 근거 | 필수 | `A/ecs_task_evidence.json` |

| 입력 칸 | 예제 값 |
|---|---|
| Task ID | `11111111111111111111111111111111` |

### ECS · Task TCP 통신

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/ecs_task_inventory.json` |
| ECS Task 근거 | 필수 | `A/ecs_task_evidence.json` |
| Prefix List | 선택 | 이 기본 예제에서는 비워 둠. 자신의 분석에 필요하면 해당 원본 입력에 맞는 자료 사용. |

| 입력 칸 | 예제 값 |
|---|---|
| 출발 Task ID | `11111111111111111111111111111111` |
| 목적 Task ID | `22222222222222222222222222222222` |
| 출발 TCP 포트 | `50000` |
| 목적 TCP 포트 | `443` |

### EKS · Pod 구성

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/eks_pod_inventory.json` |
| EKS Pod 근거 | 필수 | `A/eks_pod_evidence.json` |

| 입력 칸 | 예제 값 |
|---|---|
| Namespace | `demo` |
| Pod 이름 | `app-1` |

### EKS · Service 구성 관계

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/eks_pod_inventory.json` |
| EKS Pod 근거 | 필수 | `A/eks_service_pods.json` |
| Service / EndpointSlice 근거 | 필수 | `A/eks_service_evidence.json` |

| 입력 칸 | 예제 값 |
|---|---|
| Namespace | `demo` |
| Service 이름 | `demo-web` |
| Service 포트 | `80` |

### EKS · Pod TCP 통신

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/eks_pod_inventory.json` |
| EKS Pod 근거 | 필수 | `A/eks_policy_pods.json` |
| NetworkPolicy 근거 | 필수 | `A/eks_network_policy_evidence.json` |
| Prefix List | 선택 | 이 기본 예제에서는 비워 둠. 자신의 분석에 필요하면 해당 원본 입력에 맞는 자료 사용. |

| 입력 칸 | 예제 값 |
|---|---|
| 출발 Namespace | `demo` |
| 출발 Pod | `app-1` |
| 목적 Namespace | `demo` |
| 목적 Pod | `app-2` |
| 출발 TCP 포트 | `50000` |
| 목적 TCP 포트 | `443` |

### EKS · Service DNAT / Backend

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/eks_pod_inventory.json` |
| EKS Pod 근거 | 필수 | `A/eks_service_session_pods.json` |
| Service / EndpointSlice 근거 | 필수 | `A/eks_service_session_services.json` |
| NetworkPolicy 근거 | 필수 | `A/eks_service_session_policy.json` |
| Service 변환 가정 | 필수 | `A/eks_service_translation_evidence.json` |

| 입력 칸 | 예제 값 |
|---|---|
| 출발 Namespace | `demo` |
| 출발 Pod | `app-1` |
| Service Namespace | `demo` |
| Service 이름 | `demo-tls-443` |
| 출발 TCP 포트 | `50000` |
| Service 포트 | `443` |

### EKS · 과거 CNI 증거 비교

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/eks_pod_inventory.json` |
| EKS Pod 근거 | 필수 | `A/eks_policy_pods.json` |
| NetworkPolicy 근거 | 필수 | `A/eks_network_policy_evidence.json` |
| DNS/ENI 또는 CNI 관측 | 필수 | `A/eks_cni_observation.json` |

| 입력 칸 | 예제 값 |
|---|---|
| 출발 Namespace | `demo` |
| 출발 Pod | `app-1` |
| 목적 Namespace | `demo` |
| 목적 Pod | `app-2` |
| 출발 TCP 포트 | `50000` |
| 목적 TCP 포트 | `443` |

관측 자료는 이미 기록한 CNI 상태를 비교하기 위한 합성 파일입니다. 앱이 EKS에 접속하거나 새 관측을 수집하지 않습니다.

### ECS · ALB 구성 관계

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/ecs_task_inventory.json` |
| ECS Task 근거 | 필수 | `A/ecs_service_tasks.json` |
| Service / EndpointSlice 근거 | 필수 | `A/ecs_service_evidence.json` |
| ELBv2 설정 | 필수 | `A/ecs_service_elbv2.json` |
| Target Health | 필수 | `A/ecs_service_target_health.json` |
| ALB Listener Rules | 필수 | `A/alb_rules.json` |

| 입력 칸 | 예제 값 |
|---|---|
| ECS Service ARN | `arn:aws:ecs:ap-northeast-2:000000000000:service/demo/demo-api` |
| LB ID | `1111111111111111` |
| Listener 포트 | `443` |
| Client IPv4 | `10.0.1.10` |
| Host | `api.example.com` |
| Path | `/api/items` |

### ECS · ALB 통신 경로

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/ecs_elb_path_inventory.json` |
| ECS Task 근거 | 필수 | `A/ecs_service_tasks.json` |
| Service / EndpointSlice 근거 | 필수 | `A/ecs_service_evidence.json` |
| ELBv2 설정 | 필수 | `A/ecs_elb_path_elbv2.json` |
| Target Health | 필수 | `A/ecs_elb_path_health.json` |
| LB 노드 ENI 근거 | 필수 | `A/ecs_elb_path_alb_nodes.json` |
| ALB Listener Rules | 필수 | `A/alb_rules.json` |
| Prefix List | 선택 | 이 기본 예제에서는 비워 둠. 자신의 분석에 필요하면 해당 원본 입력에 맞는 자료 사용. |

| 입력 칸 | 예제 값 |
|---|---|
| ECS Service ARN | `arn:aws:ecs:ap-northeast-2:000000000000:service/demo/demo-api` |
| LB ID | `1111111111111111` |
| Listener 포트 | `443` |
| Client IPv4 | `10.0.1.10` |
| LB 노드 ENI ID | `eni-55555555` |
| Client 소스 포트 | `50000` |
| Backend 소스 포트 | `51000` |
| Health 소스 포트 | `52000` |
| Host | `api.example.com` |
| Path | `/api/items` |

### ECS · NLB 구성 관계

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/ecs_task_inventory.json` |
| ECS Task 근거 | 필수 | `A/ecs_service_tasks.json` |
| Service / EndpointSlice 근거 | 필수 | `A/ecs_service_evidence.json` |
| ELBv2 설정 | 필수 | `A/ecs_service_elbv2.json` |
| Target Health | 필수 | `A/ecs_service_target_health.json` |
| NLB Attributes | 필수 | `A/ecs_service_nlb_attributes.json` |

| 입력 칸 | 예제 값 |
|---|---|
| ECS Service ARN | `arn:aws:ecs:ap-northeast-2:000000000000:service/demo/demo-tcp` |
| LB ID | `2222222222222222` |
| Listener 포트 | `443` |
| Client IPv4 | `10.0.1.10` |

### ECS · NLB 통신 경로

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/ecs_elb_path_inventory.json` |
| ECS Task 근거 | 필수 | `A/ecs_service_tasks.json` |
| Service / EndpointSlice 근거 | 필수 | `A/ecs_service_evidence.json` |
| ELBv2 설정 | 필수 | `A/ecs_elb_path_elbv2.json` |
| Target Health | 필수 | `A/ecs_elb_path_health.json` |
| LB 노드 ENI 근거 | 필수 | `A/ecs_elb_path_nlb_nodes.json` |
| NLB Attributes | 필수 | `A/ecs_elb_path_nlb_translate.json` |
| Prefix List | 선택 | 이 기본 예제에서는 비워 둠. 자신의 분석에 필요하면 해당 원본 입력에 맞는 자료 사용. |

| 입력 칸 | 예제 값 |
|---|---|
| ECS Service ARN | `arn:aws:ecs:ap-northeast-2:000000000000:service/demo/demo-tcp` |
| LB ID | `2222222222222222` |
| Listener 포트 | `443` |
| Client IPv4 | `10.0.1.10` |
| LB 노드 ENI ID | `eni-55555556` |
| Client 소스 포트 | `50000` |
| Backend 소스 포트 | `51000` |
| Health 소스 포트 | `52000` |

## 2. RDS — `/rds`

### RDS · instance 구성

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/ecs_task_inventory.json` |
| RDS 설정 | 필수 | `A/rds_configuration.json` |

| 입력 칸 | 예제 값 |
|---|---|
| RDS 식별자 | `demo-mysql` |

### RDS · cluster 구성

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/ecs_task_inventory.json` |
| RDS 설정 | 필수 | `A/rds_configuration.json` |

| 입력 칸 | 예제 값 |
|---|---|
| RDS 식별자 | `demo-aurora` |

### EC2 → RDS · TCP

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/rds_path_ecs_inventory.json` |
| RDS 설정 | 필수 | `A/rds_path_ecs_configuration.json` |
| DNS/ENI 또는 CNI 관측 | 선택 | `A/rds_path_ec2_observation.json` |
| Prefix List | 선택 | 이 기본 예제에서는 비워 둠. 자신의 분석에 필요하면 해당 원본 입력에 맞는 자료 사용. |

| 입력 칸 | 예제 값 |
|---|---|
| RDS 식별자 | `demo-mysql` |
| 출발 TCP 포트 | `50000` |
| RDS Endpoint 종류 | `INSTANCE` |
| Client IPv4 | `10.0.1.10` |

관측 파일이 없으면 RDS Endpoint의 DNS 답과 목적 ENI를 확인하지 못할 수 있습니다. 목적 포트는 RDS 설정에서 읽습니다.

### ECS → RDS · TCP

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/rds_path_ecs_inventory.json` |
| RDS 설정 | 필수 | `A/rds_path_ecs_configuration.json` |
| ECS Task 근거 | 필수 | `A/ecs_task_evidence.json` |
| DNS/ENI 또는 CNI 관측 | 선택 | `A/rds_path_ecs_observation.json` |
| Prefix List | 선택 | 이 기본 예제에서는 비워 둠. 자신의 분석에 필요하면 해당 원본 입력에 맞는 자료 사용. |

| 입력 칸 | 예제 값 |
|---|---|
| RDS 식별자 | `demo-mysql` |
| 출발 TCP 포트 | `50000` |
| RDS Endpoint 종류 | `INSTANCE` |
| Task ID | `22222222222222222222222222222222` |

관측 파일이 없으면 RDS Endpoint의 DNS 답과 목적 ENI를 확인하지 못할 수 있습니다. 목적 포트는 RDS 설정에서 읽습니다.

### EKS → RDS · TCP

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/rds_path_eks_inventory.json` |
| RDS 설정 | 필수 | `A/rds_path_eks_configuration.json` |
| EKS Pod 근거 | 필수 | `A/rds_path_eks_pods.json` |
| NetworkPolicy 근거 | 필수 | `A/rds_path_eks_policy.json` |
| DNS/ENI 또는 CNI 관측 | 선택 | `A/rds_path_eks_observation.json` |
| Prefix List | 선택 | 이 기본 예제에서는 비워 둠. 자신의 분석에 필요하면 해당 원본 입력에 맞는 자료 사용. |

| 입력 칸 | 예제 값 |
|---|---|
| RDS 식별자 | `demo-mysql` |
| 출발 TCP 포트 | `50000` |
| RDS Endpoint 종류 | `INSTANCE` |
| Namespace | `demo` |
| Pod 이름 | `app-2` |

관측 파일이 없으면 RDS Endpoint의 DNS 답과 목적 ENI를 확인하지 못할 수 있습니다. 목적 포트는 RDS 설정에서 읽습니다.

### RDS · instance 전후 비교

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| 변경 전 AWS Inventory | 필수 | `A/rds_transition_before_inventory.json` |
| 변경 전 RDS 설정 | 필수 | `A/rds_transition_before_configuration.json` |
| 변경 전 DNS/ENI 관측 | 필수 | `A/rds_transition_before_instance.json` |
| 변경 후 AWS Inventory | 필수 | `A/rds_transition_after_inventory.json` |
| 변경 후 RDS 설정 | 필수 | `A/rds_transition_after_configuration.json` |
| 변경 후 DNS/ENI 관측 | 필수 | `A/rds_transition_after_instance.json` |

| 입력 칸 | 예제 값 |
|---|---|
| RDS 식별자 | `demo-mysql` |
| Client IPv4 | `10.0.1.10` |
| 출발 TCP 포트 | `50000` |

### RDS · cluster 전후 비교

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| 변경 전 AWS Inventory | 필수 | `A/rds_transition_before_inventory.json` |
| 변경 전 RDS 설정 | 필수 | `A/rds_transition_before_configuration.json` |
| 변경 전 DNS/ENI 관측 | 필수 | `A/rds_transition_before_writer.json` |
| 변경 후 AWS Inventory | 필수 | `A/rds_transition_after_inventory.json` |
| 변경 후 RDS 설정 | 필수 | `A/rds_transition_after_configuration.json` |
| 변경 후 DNS/ENI 관측 | 필수 | `A/rds_transition_after_writer.json` |

| 입력 칸 | 예제 값 |
|---|---|
| RDS 식별자 | `demo-aurora` |
| Client IPv4 | `10.0.1.10` |
| 출발 TCP 포트 | `50000` |

## 3. VPC Endpoint — `/endpoints`

### Interface · 구성 조회

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/vpc_endpoint_inventory.json` |
| Endpoint 설정 | 필수 | `A/vpc_endpoint_configuration.json` |

| 입력 칸 | 예제 값 |
|---|---|
| VPC Endpoint ID | `vpce-11111111` |

### EC2 → Interface · TCP 443

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/interface_path_ecs_inventory.json` |
| Endpoint 설정 | 필수 | `A/interface_path_ecs_configuration.json` |
| DNS/ENI 또는 CNI 관측 | 선택 | `A/interface_path_ec2_observation.json` |
| Prefix List | 선택 | 이 기본 예제에서는 비워 둠. 자신의 분석에 필요하면 해당 원본 입력에 맞는 자료 사용. |

| 입력 칸 | 예제 값 |
|---|---|
| VPC Endpoint ID | `vpce-11111111` |
| 출발 TCP 포트 | `50000` |
| Client IPv4 | `10.0.1.10` |

### ECS → Interface · TCP 443

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/interface_path_ecs_inventory.json` |
| Endpoint 설정 | 필수 | `A/interface_path_ecs_configuration.json` |
| ECS Task 근거 | 필수 | `A/ecs_task_evidence.json` |
| DNS/ENI 또는 CNI 관측 | 선택 | `A/interface_path_ecs_observation.json` |
| Prefix List | 선택 | 이 기본 예제에서는 비워 둠. 자신의 분석에 필요하면 해당 원본 입력에 맞는 자료 사용. |

| 입력 칸 | 예제 값 |
|---|---|
| VPC Endpoint ID | `vpce-11111111` |
| 출발 TCP 포트 | `50000` |
| Task ID | `22222222222222222222222222222222` |

### EKS → Interface · TCP 443

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/interface_path_eks_inventory.json` |
| Endpoint 설정 | 필수 | `A/interface_path_eks_configuration.json` |
| EKS Pod 근거 | 필수 | `A/interface_path_eks_pods.json` |
| NetworkPolicy 근거 | 필수 | `A/interface_path_eks_policy.json` |
| DNS/ENI 또는 CNI 관측 | 선택 | `A/interface_path_eks_observation.json` |
| Prefix List | 선택 | 이 기본 예제에서는 비워 둠. 자신의 분석에 필요하면 해당 원본 입력에 맞는 자료 사용. |

| 입력 칸 | 예제 값 |
|---|---|
| VPC Endpoint ID | `vpce-11111111` |
| 출발 TCP 포트 | `50000` |
| Namespace | `demo` |
| Pod 이름 | `app-2` |

### Gateway · 구성 조회

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/vpc_endpoint_inventory.json` |
| Endpoint 설정 | 필수 | `A/vpc_endpoint_configuration.json` |

| 입력 칸 | 예제 값 |
|---|---|
| VPC Endpoint ID | `vpce-22222222` |

### EC2 → Gateway · TCP 443

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/gateway_path_ecs_inventory.json` |
| Endpoint 설정 | 필수 | `A/gateway_path_ecs_configuration.json` |
| DNS/ENI 또는 CNI 관측 | 선택 | `A/gateway_path_ec2_observation.json` |
| Prefix List | 선택 | `A/gateway_path_ecs_prefix_lists.json` |

| 입력 칸 | 예제 값 |
|---|---|
| VPC Endpoint ID | `vpce-22222222` |
| 출발 TCP 포트 | `50000` |
| Client IPv4 | `10.0.1.10` |

Prefix List를 생략하면 목적 서비스 주소 범위가 미확정으로 남을 수 있습니다. 이 경로의 목적 포트는 TCP 443입니다.

### ECS → Gateway · TCP 443

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/gateway_path_ecs_inventory.json` |
| Endpoint 설정 | 필수 | `A/gateway_path_ecs_configuration.json` |
| ECS Task 근거 | 필수 | `A/ecs_task_evidence.json` |
| DNS/ENI 또는 CNI 관측 | 선택 | `A/gateway_path_ecs_observation.json` |
| Prefix List | 선택 | `A/gateway_path_ecs_prefix_lists.json` |

| 입력 칸 | 예제 값 |
|---|---|
| VPC Endpoint ID | `vpce-22222222` |
| 출발 TCP 포트 | `50000` |
| Task ID | `22222222222222222222222222222222` |

Prefix List를 생략하면 목적 서비스 주소 범위가 미확정으로 남을 수 있습니다. 이 경로의 목적 포트는 TCP 443입니다.

### EKS → Gateway · TCP 443

| 화면의 자료 역할 | 필수/선택 | 파일 |
|---|---|---|
| AWS Inventory | 필수 | `A/gateway_path_eks_inventory.json` |
| Endpoint 설정 | 필수 | `A/gateway_path_eks_configuration.json` |
| EKS Pod 근거 | 필수 | `A/gateway_path_eks_pods.json` |
| NetworkPolicy 근거 | 필수 | `A/gateway_path_eks_policy.json` |
| DNS/ENI 또는 CNI 관측 | 선택 | `A/gateway_path_eks_observation.json` |
| Prefix List | 선택 | `A/gateway_path_eks_prefix_lists.json` |

| 입력 칸 | 예제 값 |
|---|---|
| VPC Endpoint ID | `vpce-22222222` |
| 출발 TCP 포트 | `50000` |
| Namespace | `demo` |
| Pod 이름 | `app-2` |

Prefix List를 생략하면 목적 서비스 주소 범위가 미확정으로 남을 수 있습니다. 이 경로의 목적 포트는 TCP 443입니다.

## 4. Peering·TGW·ALB/NLB·S3·IAM

다음 기능의 첫 예제는 `USER_GUIDE_KO.md`에 순서와 결과 해석을 함께 설명했습니다.

| 기능 | 최소 또는 권장 입력 조합 | 주요 값 |
|---|---|---|
| Peering 조건부 후보 | `peering_source_policy_candidate.json`, `peering_destination_policy_candidate.json`, `peering_connections.json` | `10.0.1.10:50000 → 10.1.2.10:443` |
| Peering 차단 | `peering_source.json`, `peering_destination.json`, `peering_connections.json` | 같은 주소·포트 |
| TGW 조건부 후보 | `tgw_source_policy_candidate.json`, `tgw_destination_policy_candidate.json`, `tgw_evidence.json` | 같은 주소·포트 |
| TGW 차단 | `tgw_source.json`, `tgw_destination.json`, `tgw_evidence.json` | 같은 주소·포트 |
| ALB | `elbv2_inventory.json`, `elbv2_rule_evidence.json`, `alb_target_health.json`, `alb_path_evidence.json`, `alb_rules.json` | LB `1111111111111111`, Listener `443`, Host `api.example.com`, Path `/api/items` |
| NLB | `elbv2_inventory.json`, `elbv2_evidence.json`, `nlb_target_health.json`, `nlb_path_evidence.json`, `nlb_attributes_translate.json` | LB `2222222222222222`, Listener `443` |
| IAM 구성 | `iam_inventory_observed.json` | Layer `OBSERVED` |
| IAM 가상 연결 해제 | 위 파일 + `iam_overlay_detach.json` | 원본 연결과 가상 변경을 비교 |
| S3 정책만 | `s3_authz_allow.json` | 클라이언트 종류는 선택하지 않음 |
| S3 + Gateway 경로 | 사용 설명서 12.2의 12개 파일 세트 | EC2, Gateway, `vpce-22222222`, `10.0.1.10:50000` |

위 표의 파일은 모두 `A/` 폴더입니다. ALB/NLB의 추가 주소·소스 포트는 사용 설명서 8장에 적힌 값을 사용합니다.

## 5. Terraform 선언·비교·IAM

| 화면 | 파일 | 넣는 위치 |
|---|---|---|
| `/iac-services` ALB 여러 Backend | `examples/iac-services/weighted-nested.zip` | HCL 프로젝트 ZIP; root `.`, tfvars `check.tfvars` |
| 같은 예제의 요청 | `weighted-nested-request.json` | 내용을 가상 요청 텍스트 칸에 붙여넣기 |
| `/iac-services` EKS NetworkPolicy | `examples/iac-services/dynamic-eks.zip` | HCL 프로젝트 ZIP; root `.`, tfvars 비움 |
| 같은 예제의 요청 | `dynamic-eks-request.json` | 내용을 가상 요청 텍스트 칸에 붙여넣기 |
| `/iac-compare` | `examples/iac-compare/main.tf`, `plan.json`, `provider-resource-schema.json` | HCL, Plan, Terraform Provider 리소스 스키마 각각 |
| 비교 불일치 예제 | `provider-resource-schema-gap.json` | 리소스 스키마 칸의 파일만 교체 |
| `/iac-iam` | `examples/iac-iam/plan-allow.json` 또는 `plan-deny.json` | PLAN 업로드 |
| IAM 요청 | `request.json` | 가상 요청 텍스트 칸 |
| IAM 선택값 | `selection.json` | 업로드하지 않고 주체·정책·연결 입력값을 참고 |

새 비교·IAM Plan과 리소스 스키마는 교육용 합성 파일입니다. 실제 Terraform/Provider 실행 결과로 표시하지 않습니다.

## 6. JSON 형식을 확인하는 방법

AWS 구성 정보와 서비스 보조 파일은 서로 다른 형식입니다. 다음 표는 자주 쓰는 예제의 최상위 형식과 키를 보여 줍니다. 모든 키의 값과 연결된 입력 식별자까지 맞아야 하므로, 이 표만 보고 빈 파일에 필드 이름만 채우는 방식으로 만들지 마세요.

| 예제 | 형식 표시 | 주요 최상위 키 |
|---|---|---|
| `peering_source_policy_candidate.json` | `cloudpath-aws-inventory-v1` | `format`, `region`, `vpc_id`, `collected_at`, `inventory` |
| `peering_connections.json` | `별도 format/schema 없음; 아래 키 구조 사용` | `collected_at`, `VpcPeeringConnections` |
| `tgw_evidence.json` | `cloudpath-tgw-evidence-v1` | `format`, `collected_at`, `region`, `TransitGateways`, `TransitGatewayVpcAttachments`, `TransitGatewayRouteTables`, `route_exports` |
| `elbv2_rule_evidence.json` | `cloudpath-elbv2-evidence-v1` | `format`, `collected_at`, `LoadBalancers`, `Listeners`, `TargetGroups` |
| `alb_target_health.json` | `cloudpath-elb-target-health-v1` | `format`, `collected_at`, `elbv2_input_identity`, `complete`, `target_groups` |
| `alb_path_evidence.json` | `cloudpath-elb-path-v1` | `format`, `collected_at`, `elbv2_input_identity`, `complete`, `load_balancer_arn`, `security_group_ids`, `health_checks` |
| `ecs_task_evidence.json` | `cloudpath-ecs-task-evidence-v1` | `format`, `collected_at`, `tasks`, `taskDefinitions` |
| `eks_policy_pods.json` | `cloudpath-eks-pod-evidence-v1` | `format`, `collected_at`, `inventory_identity`, `complete`, `cluster`, `cni`, `namespaces`, `nodes`, `pods` |
| `eks_network_policy_evidence.json` | `cloudpath-eks-network-policy-v1` | `format`, `collected_at`, `eks_input_identity`, `complete`, `profile`, `networkPolicies` |
| `eks_service_session_services.json` | `cloudpath-eks-service-evidence-v1` | `format`, `collected_at`, `eks_input_identity`, `complete`, `services`, `endpointSlices` |
| `eks_service_translation_evidence.json` | `cloudpath-eks-service-translation-v1` | `format`, `collected_at`, `eks_input_identity`, `service_input_identity`, `policy_input_identity`, `source_pod_uid`, `complete`, `profile` |
| `rds_path_ecs_configuration.json` | `cloudpath-rds-config-v1` | `format`, `inventory_identity`, `region`, `account_id`, `collected_at`, `complete`, `DBInstances`, `DBClusters`, `DBSubnetGroups` |
| `rds_path_ec2_observation.json` | `cloudpath-rds-instance-path-v1` | `format`, `inventory_identity`, `rds_input_identity`, `collected_at`, `complete`, `identifier`, `hostname`, `source_ip`, `source_eni_id`, `resolver_scope`, `resolved_at`, `ttl_seconds`, `answers`, `eni_id`, `direct_private_ipv4_no_translation` |
| `vpc_endpoint_configuration.json` | `cloudpath-vpc-endpoints-v1` | `format`, `inventory_identity`, `region`, `collected_at`, `complete`, `VpcEndpoints` |
| `gateway_path_ecs_prefix_lists.json` | `cloudpath-aws-prefix-lists-v2` | `format`, `inventory_identity`, `region`, `collected_at`, `prefix_lists` |
| `s3_authz_allow.json` | `cloudpath-s3-authz-v1` | `schema`, `request`, `policies`, `complete`, `assertions` |
| `s3_unified_manifest.json` | `cloudpath-s3-unified-v1` | `schema`, `digests`, `observed_at`, `request_at`, `same_hypothetical_request`, `network_result_identity` |
| `s3_access_allow_binding.json` | `cloudpath-s3-access-binding-v1` | `schema`, `network_result_identity`, `authorization_input_identity`, `collected_at`, `same_hypothetical_request` |
| `iam_inventory_observed.json` | `cloudpath-iam-inventory-v1` | `schema`, `account_id`, `layer`, `source`, `registered_at`, `complete`, `identities`, `policies`, `attachments` |
| `iam_overlay_detach.json` | `cloudpath-iam-overlay-v1` | `schema`, `account_id`, `base_identity`, `registered_at`, `operations` |

원본 예제의 `complete`, `inventory_identity`, `eks_input_identity` 같은 값은 예제 세트의 일관성과 범위를 설명합니다. 실제 자료를 작성할 때는 그 범위를 확인하고 관련 식별자를 일관되게 생성한 자료를 사용해야 합니다. “전체 수집” 여부를 모르는 상태에서 임의로 `true`로 바꾸면 결과의 전제가 달라집니다.
