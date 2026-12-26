# Workspace 입력 안내

Terraform으로 배포 전에 분석할 수 있습니다. 사용자 지정 파일만 선택하고 분석이 끝나면 서버를 종료합니다. 이 안내의 명령은 화면에서 실행되지 않습니다. 로컬 시스템 검색이나 자동 수집이 필요하지 않습니다.

1. 기존 .tf 및 선택한 .tfvars, 저장된 Plan 내보내기 또는 지원하는 AWS 인벤토리를 선택합니다. 소스에 따라 표시되는 모드가 다릅니다.
2. 분석 목적을 고르고 직접 입력할 조건을 지정합니다. 조건부 정책에서는 CIDR과 SG·ACL·경로 규칙을 행으로 추가합니다. ALL은 포트 제한이 없고 ACL 번호는 중복될 수 없습니다. 완전성은 기본적으로 가정하지 않습니다. 규칙이 없는 경우와 자료가 없는 경우를 구분하세요.
3. 기존 증거가 있다면 해당 역할에 첨부하세요. **기존 파일 대신 공식 JSON 원본 선택**에서는 역할별로 원본을 묶습니다. 서비스를 변환할 때 같은 쪽 EC2 9종이 필요합니다. 같은 역할의 원본과 변환 파일을 동시에 넣을 수 없습니다. 요청당 파일 합계는 5 MiB입니다. 입력 하단의 **어디에서 자료를 구하나요?**에서 모드별 명령과 필요 이유를 확인하세요.
4. 결과에서 출처·제약·미확정 사유를 확인합니다. 사용자 가정 및 원본의 범위와 시점은 독립 검증되지 않습니다. UNKNOWN은 자료 부족, NOT_EVALUATED는 해당 평가 미수행입니다. 제출 정책의 명시적 거부는 실제 서비스 호출 관측이 아닙니다. 저장 시나리오는 기존 정규화 지문을 재검사하므로 같은 자료를 다시 선택해야 합니다.

## 직접 입력과 자료의 경계

- 가정용 폼은 필수 증거를 만들어 내지 않습니다. 공인·사설 NAT 변환 포트와 반환 조건은 기존 인벤토리·시나리오에 결합됩니다. 실제 매핑이나 응답 수신을 입증하지 않습니다.
- IAM 부분 목록 메뉴의 가정 입력은 같은 계정의 사용자·그룹·역할 ARN을 한 줄에 하나씩 입력합니다. 등록 시간은 가정을 기록한 시각입니다. 주체의 존재나 권한은 검증되지 않습니다.
- S3는 IAM 사용자·역할 ARN, 버킷 소유 계정, 읽기 동작, 리소스 ARN, Endpoint ID·유형, VPC, 선택적 TLS 가정을 받습니다. ListBucket은 버킷 ARN, GetObject는 키를 포함하는 ARN입니다. 정책 원문은 선택입니다. 세션·조직·암호화 등의 제약 부재와 정책 완전성을 선언으로 채우지 않습니다.
- EKS ClusterIP 변환 가정은 기존 EKS·Service·NetworkPolicy 파일과 출발 Pod UID를 참조합니다. 기준 시각과 프록시·주소 보존·응답 추적 조건은 가정입니다. 미선택 조건이 있으면 프로필이 미확정입니다. 헤어핀과 CNI 관측은 가정으로 대체하지 않습니다.
- 전용 증거만 받는 역할은 공식 응답을 파일명만 바꿔 넣어도 분석할 수 없습니다. 확보된 호환 자료가 없으면 해당 결론을 보류하세요. 사용자가 JSON을 직접 조립할 필요가 없습니다.

## 원본 확보 방법

이미 승인된 자료를 우선 사용하세요. 추가 조회는 대상과 읽기 권한, 조직 정책 및 비용을 확인한 뒤 별도로 수행합니다. Bash 예시는 새 비공개 폴더에서 umask 077과 set -C를 사용하고 변수에 실제 대상 식별자를 지정한 뒤 필요한 명령만 선택하세요. 오류 출력, 불완전한 페이지, 서로 다른 시간과 계정의 기록을 합치지 않습니다. 전체 목록이 필요하면 각 페이지 종료와 실패 항목을 확인하세요. 출력 파일이 존재해도 명령 성공을 뜻하지 않습니다. 비밀값·토큰·환경변수·민감한 Plan과 원시 로그는 공유하지 마세요. API의 요청 필터가 IAM의 리소스 제한과 동일하지 않습니다. 특히 DescribeVpcEndpoints는 리전 전체 조회가 가능하므로 권한 범위를 따로 검토하세요.

```bash
terraform show -json "$SAVED_PLAN" > plan.json
aws ec2 describe-vpcs --region "$REGION" --vpc-ids "$VPC" --output json > vpcs.json
aws ec2 describe-vpc-endpoints --region "$REGION" --vpc-endpoint-ids "$VPCE" --output json > endpoints.json
aws iam get-policy-version --policy-arn "$POLICY" --version-id "$VERSION" --query PolicyVersion.Document --output json > policy.json
aws s3api get-bucket-policy --bucket "$BUCKET" --expected-bucket-owner "$OWNER" --output json > bucket.json
```

### 자료 영역별 취득 범위

|영역|원본 및 사용자 입력|별도 근거와 제한|
|---|---|---|
|VPC·EC2|Vpcs, Subnets, RouteTables, InternetGateways, NatGateways, SecurityGroups, NetworkAcls, Reservations, NetworkInterfaces 각각 한 파일|단일 VPC·리전으로 한정. 실제 통신은 별도|
|Prefix List·SG 참조|DescribeManagedPrefixLists, GetManagedPrefixListEntries|소유자·버전 및 양쪽 참조 전용 근거|
|Peering|양쪽 EC2와 DescribeVpcPeeringConnections|같은 리전, 반대편도 승인 필요|
|TGW·TGW 피어링|양쪽 EC2 원본. TGW 연결·경로표 조회는 참고|필터·테이블별 검색과 추가 결과 여부, 전파·소유 증거|
|NAT·중간 장비|공인·사설 NAT 가정 폼|장비 내부 정책·실제 포트 매핑은 미확정|
|ELB|기본 전달 메뉴에서 LoadBalancers, Listeners, TargetGroups|기본 동작과 실제 선택 구분|
|ALB 규칙·NLB 속성|DescribeRules, DescribeLoadBalancerAttributes|리스너·대상 연결 전용 자료|
|ELB 대상·노드|DescribeTargetHealth|노드 ENI와 요청 시각의 선택은 별도|
|ECS|tasks와 failures, 참조한 리비전별 taskDefinition|복합 경로에는 서비스·실행 컨테이너·포트 매핑 추가 필요|
|EKS Pod|DescribeCluster, Namespace·Node·Pod|클러스터와 UID, providerID, ENI 보조 주소를 대조한 전용 자료|
|EKS Service|Service·EndpointSlice|소유 UID·대상 UID·Ready와 포트, 모든 조각|
|EKS 정책·CNI|NetworkPolicy, ClusterIP 변환 가정 폼|실제 정책 적용·CNI 훅·헤어핀은 관측 필요|
|RDS|DBInstances, DBClusters, DBSubnetGroups|DNS 응답·ENI·전환 시점은 별도|
|ELB→ECS→RDS|EC2 및 해당 DB 구성 원본|서비스·대상별 경로와 관측 자료 필요|
|VPC Endpoint|VpcEndpoints와 EC2|서비스·VPC·경로표 또는 ENI 대조|
|Interface·Gateway 세션|클라이언트와 포트 입력|DNS·prefix·경로 선택 실측 미확정|
|IAM 등록·관계|Users, Roles, Groups 또는 단건 User, Role. ARN 가정 가능|회원 관계·연결 정책은 별도|
|IAM 조직·세션|권한 경계와 관련 버전, 상위 조직별 정책 근거|세션 제약·태그·MFA는 역할 목록으로 확인 불가|
|S3 요청·정책|가상 요청 및 선택한 정책 문서|동일 요청의 실제 권한 미검증|
|S3 ACL·암호화|소유권·공개 차단·ACL·객체 메타데이터·키 정책|기본 암호화로 객체별 권한을 판정하지 않음|
|S3 통합|네트워크와 정책 증거|요청·주체·시각·지문 일치와 전용 결합 자료|
|Reachability·Flow Logs|기존 경로·분석 응답 쌍 또는 기본 14열 로그 텍스트|전용 비교 도구 사용. 새 분석이나 로그 작업 불필요|

Kubernetes는 해당 namespace의 필요한 Pod·Service·EndpointSlice·NetworkPolicy에 한한 get 또는 list가 필요합니다. Node와 Namespace는 클러스터 범위이므로 대상별 get을 우선합니다. 목록별 resourceVersion과 continue를 확인합니다. DescribeCluster는 Kubernetes 권한을 부여하지 않습니다. AWS·Kubernetes 권한 변경, 실제 관측 및 독립 수집기는 이 화면의 기능이 아닙니다.

## 모드별 사용표

조건 열은 기존 매개변수 이름입니다. 원본 열은 변환 가능한 역할입니다. 전용 열에는 직접 입력을 선택할 경우에도 필요한 파일만 표시합니다. 선택 열의 근거는 해당 결론을 내리려면 추가로 필요할 수 있습니다.

|모드|직접 입력 조건|공식 원본 대체|필수 전용 또는 Plan|선택 증거|
|---|---|---|---|---|
|iac_direct|assume_direct_private, assume_tracked_response, assume_unmodified_default_nacl, complete_config, complete_nacl_config, complete_routing_config, destination, destination_port, protocol, source, source_port|—|—|—|
|iac_egress|assume_tracked_response, assume_unmodified_default_nacl, complete_config, complete_nacl_config, complete_routing_config, destination_ip, destination_port, protocol, source, source_port|—|—|—|
|aws_direct|destination, destination_port, protocol, source, source_port|—|—|runtime_evidence|
|aws_egress|destination_ip, destination_port, protocol, source, source_port, 공인 NAT 가정(선택)|—|—|—|
|domain|cidrs, excluded_ipv4, resource, standard_aws_reservations|—|—|—|
|policy|cidrs, excluded_ipv4, nacl, port, protocol, resource, route, sg, standard_aws_reservations|—|—|—|
|joint_policy|assume_tracked_response, destination_port, destination_resource, protocol, source_port, source_resource, standard_aws_reservations, 방향별 규칙|—|—|—|
|joint_plan_policy|approved, assume_tracked_response, destination_excluded_ipv4, destination_port, destination_resource, protocol, source_excluded_ipv4, source_port, source_resource, standard_aws_reservations|—|plan_file|—|
|joint_hcl_policy|approved, assume_tracked_response, destination_excluded_ipv4, destination_port, destination_resource, protocol, source_excluded_ipv4, source_port, source_resource, standard_aws_reservations|—|—|—|
|hypothetical|approved, assume_direct_private, assume_tracked_response, assume_unmodified_default_nacl, complete_config, complete_nacl_config, complete_routing_config, destination_ipv4, destination_port, destination_resource, protocol, source_ipv4, source_port, source_resource, standard_aws_reservations|—|—|—|
|hypothetical_plan|approved, assume_direct_private, assume_tracked_response, assume_unmodified_default_nacl, complete_config, complete_nacl_config, complete_routing_config, destination_ipv4, destination_port, destination_resource, protocol, source_ipv4, source_port, source_resource, standard_aws_reservations|—|plan_file|—|
|peering|destination_ip, destination_port, protocol, source_ip, source_port|destination_file, peering_file, source_file|—|destination_prefix_list, sg_reference, source_prefix_list|
|tgw|destination_ip, destination_port, protocol, source_ip, source_port, 사설 NAT 가정(선택)|destination_file, source_file|tgw_file|destination_prefix_list, middlebox, sg_reference, source_prefix_list|
|ecs_session|destination_port, destination_task_id, source_port, source_task_id|ecs, inventory|—|prefix_list|
|eks_session|destination_namespace, destination_pod, destination_port, source_namespace, source_pod, source_port|inventory|eks, policy|prefix_list|
|eks_service_session|ClusterIP 가정, service_name, service_namespace, service_port, source_namespace, source_pod, source_port|inventory|eks, policy, service|—|
|ecs_path_alb|backend_source_port, client_ip, client_port, external_client, health_source_port, host, listener_port, load_balancer_id, node_eni_id, path, service_arn|inventory|ecs, elbv2, health, node, rules, service|prefix_list|
|ecs_path_nlb|backend_source_port, client_ip, client_port, external_client, health_source_port, listener_port, load_balancer_id, node_eni_id, service_arn|inventory|attributes, ecs, elbv2, health, node, service|prefix_list|
|ecs_rds_alb|backend_source_port, client_ip, client_port, endpoint_kind, external_client, health_source_port, host, identifier, listener_port, load_balancer_id, node_eni_id, path, rds_source_port, service_arn, task_id|inventory, rds|ecs, elbv2, health, node, observation, rules, service|prefix_list|
|ecs_rds_targets_alb|backend_source_port, client_ip, client_port, endpoint_kind, external_client, health_source_port, host, identifier, listener_port, load_balancer_id, node_eni_id, path, service_arn|inventory, rds|database_targets, ecs, elbv2, health, node, rules, service|prefix_list|
|ecs_rds_nlb|backend_source_port, client_ip, client_port, endpoint_kind, external_client, health_source_port, identifier, listener_port, load_balancer_id, node_eni_id, rds_source_port, service_arn, task_id|inventory, rds|attributes, ecs, elbv2, health, node, observation, service|prefix_list|
|ecs_rds_targets_nlb|backend_source_port, client_ip, client_port, endpoint_kind, external_client, health_source_port, identifier, listener_port, load_balancer_id, node_eni_id, service_arn|inventory, rds|attributes, database_targets, ecs, elbv2, health, node, service|prefix_list|
|rds_session_ec2|client_ip, endpoint_kind, identifier, source_port|inventory, rds|—|observation, prefix_list|
|interface_session_ec2|client_ip, endpoint_id, source_port|endpoints, inventory|—|observation, prefix_list|
|gateway_session_ec2|client_ip, endpoint_id, source_port|endpoints, inventory|—|observation, prefix_list|
|s3_ec2|S3 요청 가정, client_ip, endpoint_id, endpoint_type, source_port|endpoints, inventory|—|acl, binding, encryption, identity, limits, manifest, observation, organization, prefix_lists, resource_organization|
|rds_session_ecs|endpoint_kind, identifier, source_port, task_id|ecs, inventory, rds|—|observation, prefix_list|
|interface_session_ecs|endpoint_id, source_port, task_id|ecs, endpoints, inventory|—|observation, prefix_list|
|gateway_session_ecs|endpoint_id, source_port, task_id|ecs, endpoints, inventory|—|observation, prefix_list|
|s3_ecs|S3 요청 가정, endpoint_id, endpoint_type, source_port, task_id|ecs, endpoints, inventory|—|acl, binding, encryption, identity, limits, manifest, observation, organization, prefix_lists, resource_organization|
|rds_session_eks|endpoint_kind, identifier, namespace, pod_name, source_port|inventory, rds|eks, policy|observation, prefix_list|
|interface_session_eks|endpoint_id, namespace, pod_name, source_port|endpoints, inventory|eks, policy|observation, prefix_list|
|gateway_session_eks|endpoint_id, namespace, pod_name, source_port|endpoints, inventory|eks, policy|observation, prefix_list|
|s3_eks|S3 요청 가정, endpoint_id, endpoint_type, namespace, pod_name, source_port|endpoints, inventory|eks, policy|acl, binding, encryption, identity, limits, manifest, observation, organization, prefix_lists, resource_organization|
|s3_policy|S3 요청 가정|—|—|acl, encryption, identity, limits, manifest, organization, resource_organization|
|collector_mock_audit|—|—|audit_archive|—|
