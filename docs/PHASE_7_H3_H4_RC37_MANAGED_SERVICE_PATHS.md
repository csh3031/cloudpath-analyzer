# Phase 7 H3/H4 RC37 관리형 서비스 경로와 종료 심사

RC36 사용자 WSL 검수를 통과한 관리 파일 1,071개를 기준으로 한다. PROJECT_VISION 5절·6.1절, V1 출시 범위 2절·7절·9절·12절 및 CP-DEBT-004·005·007·012·013·016을 대조했다.

## ALB/NLB에서 ECS와 RDS를 연결하는 시간 경계

Workspace에서 ECS 태스크 하나를 고르는 모드와 등록 대상을 함께 비교하는 모드가 동일한 시간 근거를 사용한다. 로드밸런서·ECS·RDS 원본의 전체 수집 차이와 RDS DNS 응답의 TTL을 확인한다. 클러스터면 writer 또는 reader DNS와 해당 멤버 DNS를 함께 확인하고, 최초 만료 시점부터 통합 경로를 미확정으로 표시한다. 등록 대상별로 각 답변을 검사한다. 한 대상의 만료와 다른 대상의 상태를 독립적으로 보존한다.

한 구간의 증거만으로 해당 구간 자체의 조건부 분석을 재현할 수 있다. 통합 근거가 만료된 경우 요청 첫 중단에 시간 근거를 표시하고, 개별 구간은 독립 검사로 남기며 통합 응답은 미평가로 표시한다. 실제 대상 선택, 애플리케이션 처리·인증·TLS는 기존 별도 검증 대상이다.

## 제출 AWS Inventory 및 부속 근거 지원표

| V1 대표 흐름 | 적용 근거 | 추가 확인 |
|---|---|---|
| ALB/NLB→ECS→RDS | 리스너·노드·대상 그룹·등록 태스크와 개인 IPv4 RDS 인스턴스 또는 한 개의 제출된 writer/reader 구성원. 요청/응답·독립 헬스체크, TTL·등록 오류. `test_h3_h4_rc37_managed_service_paths.py`, `test_h3_h4_ecs_rds_targets.py` | 실제 대상 선택·변경·장애 조치 및 실제 증거 시각 |
| ECS와 EC2/EKS의 서비스→DB | 공급된 EC2 기본 IPv4, ECS 태스크 ENI, 지원 EKS VPC CNI·NetworkPolicy를 RDS DNS·ENI와 결합. `test_aws_rds_session_evidence.py`, `test_aws_rds_cluster_paths.py` | 실제 DNS·정책·가용 영역과 역할 대조. TLS·인증 독립 확인 |
| EKS Pod→Service | 동일 노드·hairpin, 지원 변환과 방향별 CNI 근거. `test_h3_h4_eks_same_node_service.py`, `test_h3_h4_eks_service_cni_evidence.py` | 실제 훅 및 정책 비교. 별도 서비스 메시나 미지원 정책은 제출 근거에 따라 범위를 명시 |
| EC2/ECS/EKS→Endpoint→S3/IAM | 제출 Interface DNS/ENI, Gateway Prefix List와 서비스 증거. 네트워크·버킷 요청·인가 및 실제 API 결과 분리. `test_aws_interface_endpoint_session_evidence.py`, `test_aws_gateway_endpoint_session_evidence.py`, `test_h3_h4_endpoint_s3_iam_e2e.py` | 승인 구성의 실제 DNS·목록·정책 대조. 계정·지원 IAM 조건 및 S3 호출 근거 경계 |
| 런타임 제출 근거 | 독립된 DNS·TLS·호스트 방화벽·리스너·HTTP 근거와 지정 요청·시각 검증. `test_h3_h4_runtime_path_evidence.py` | 실환경 관측·재현 |

## HCL·Plan 지원표

| 대표 흐름 | 적용 근거 | 사전 배포 시 근거 한계 |
|---|---|---|
| 리스너·대상과 서비스 연결 | 지원 HCL·Plan의 ALB/NLB 전달 분기, 대상 그룹, ECS 연결 및 배열·중첩 관계. `test_iac_managed_service_paths.py`, `test_iac_managed_service_relation_coverage.py`, `test_h3_h4_managed_service_backends.py` | 배포 후 대상 선택, 헬스, ENI 값은 제출 근거 필요 |
| ECS→RDS 및 Endpoint 정책 구간 | 직접 경로 전제 정책과 관리 서비스 설정의 **조건부** 구간 판정. `test_iac_managed_service_segment.py`, `test_iac_managed_service_web.py` | DNS·정책 미확정 값은 유지하며 관측 ID를 추론하지 않음 |
| EKS 서비스·워크로드 조건 | 명시적 매니페스트의 Service, Pod 선택, 이름 포트와 조건부 바인딩. `test_iac_managed_service_eks.py` | Kubernetes 실제 배치와 CNI 훅은 별도 근거 |
| 같은 TCP 요청의 출처 비교 | RC35의 대응표·동일 IPv4·VPC·서브넷 근거와 독립 정적 엔진. `test_h3_h4_rc35_source_session_comparison.py` | 승인 환경의 실제 Inventory 및 정책 차이 확인 |

## 종료 심사 자료

| 계약 | 대표 개발 근거 |
|---|---|
| H3-A 공통 입력 | RC35 출처별 경로 판정 |
| H3-B 다중 VPC | RC36 두 VPC 장비 변환, 반환 및 독립 검사 |
| H3-B 관리형 서비스 | RC37 동일 시간 경계, V1 대표 지원표와 정상·차단·미확정 회귀 |
| H4-A 대표 웹 흐름 | RC33 구조도·Workspace·원본 근거 연결 |
| H4-A 입력 교체 | 이전 결과와 재현 상태 폐기 |
| H4-B 비동기 작업 | 취소·만료 및 작업 회수 |
| H4-B 모의 Collector | RC34 보관·만료·명시 폐기 |
| H4 인계 | 확정 적용 ZIP·보고서·관리 소스 대조 |

대표 개발 근거는 RC37 후보에서 8개다. 실제 AWS·Windows Native·보안·성능·Docker 및 독립 호스트 실측, 지원 범위의 미확인 조합은 별도 출시 검수 원문에 따라 추적한다. 이번 검수는 대표 경로와 기존 소스·테스트의 대조다. RC37 사용자 WSL 보고서를 회수한 후 H단계 종료 심사 증거를 최종 확인한다. H단계 종료와 Phase 8 진입은 별도 승인 대상이다.
