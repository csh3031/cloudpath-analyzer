# 개발자 스크립트 안내

일반 사용자는 [README의 Docker 실행](../README.md#docker로-시작하기) 또는 [Windows 포터블 실행](../README.md#windows-포터블로-실행하기)을 이용합니다. 이 문서는 **R6 소스의 Python 진입점과 개발·검수 도구**를 분류합니다.

## 목적별 진입점

| 목적 | 진입점 | 전제와 결과 |
| --- | --- | --- |
| 로컬 웹 분석기 | [`scripts/serve_cloudpath.py`](../scripts/serve_cloudpath.py) | 준비된 Python 3.12와 고정 의존성. 기본 합성 예제를 열고 `127.0.0.1`에서 서비스 |
| HCL 구조도 HTML 내보내기 | [`scripts/export_topology.py`](../scripts/export_topology.py) | 명시한 HCL 파일을 읽고 지정한 HTML 파일 생성 |
| 기본 통신·세션 분석 | [`scripts/analyze_communication.py`](../scripts/analyze_communication.py) | 명시한 HCL·주소·포트·완전성 가정으로 오프라인 분석 |
| IPv4 영역·가상 정책 평가 | [`scripts/predict_ipv4_domain.py`](../scripts/predict_ipv4_domain.py) | 명시한 입력과 요청 JSON, 독립 분석 사본 사용 |
| HCL·Plan·Schema 대조 | [`scripts/compare_terraform_inputs.py`](../scripts/compare_terraform_inputs.py) | 사용자가 제공한 로컬 파일 비교. Terraform·Provider를 실행하지 않음 |
| 기존 브라우저 근거 확인 | [`scripts/browser_transport_gate.py`](../scripts/browser_transport_gate.py) | `validate_transport` 등 검수 함수. 사용자 앱 실행 명령이 아님 |
| 성능·인계 자료 검수 | `scripts/phase8_*.py` | 아래 검수 도구 구분과 각 입력 계약 참조 |
| 오프라인 Docker 컨텍스트 준비 | [`scripts/stage_docker_context.py`](../scripts/stage_docker_context.py) | 파일 매니페스트와 고정 wheel의 일치를 검사한 후 새 출력 디렉터리 생성 |
| 실행 중인 오프라인 Docker의 루프백 중계 | [`scripts/docker_loopback.py`](../scripts/docker_loopback.py) | 이미 검토한 이미지·Compose·실행 중 컨테이너 필요 |

## 로컬 소스에서 웹 실행

Python 3.12와 `requirements.txt`에 고정된 의존성이 준비된 개발 환경에서 저장소 루트를 기준으로 실행합니다.

```bash
python -B scripts/serve_cloudpath.py --port 8001
```

브라우저에서 `http://127.0.0.1:8001/`을 엽니다. 종료는 실행 콘솔의 `Ctrl+C`입니다. 기본 포트는 8001이며 다른 명시적 포트를 사용할 수 있습니다.

입력 옵션은 `--terraform`(반복 가능), `--project-root`, `--project-tfvars`입니다. 개별 루트 HCL·명시한 tfvars, 프로젝트 ZIP 한 개, 지원 Plan 또는 Inventory JSON 한 개를 입력 방식에 맞게 선택합니다. 서로 다른 입력 방식을 임의로 혼합하지 않습니다.

이 명령은 제품 실행 진입점입니다. 환경의 자격증명 격리나 OS 외부 통신 차단을 새로 구성하는 설치 프로그램은 아닙니다.

## 구조도 HTML 내보내기

```bash
python -B scripts/export_topology.py \
  --terraform samples/terraform/session_demo.tf \
  --output outputs/topology.html
```

이 도구는 지정된 HCL을 읽어 독립 HTML을 생성합니다. 웹 분석기의 전체 ZIP·Plan 업로드 흐름과 구분합니다. `--trace`로 결과 JSON을 함께 넣을 수 있으므로 내보내는 자료의 입력·근거 범위를 확인합니다.

## 오프라인 분석 CLI

각 도구는 입력 계약이 다릅니다. CLI 옵션은 해당 도구의 `--help`로 확인하고, 알고 있는 완전성·연결 추적 가정만 명시합니다. `PASS`, 조건부 결과, `UNKNOWN`과 실제 애플리케이션 응답은 구분합니다.

| 영역 | 파일 |
| --- | --- |
| 인터넷 방향 | `trace_internet_egress.py`, `trace_internet_session.py` |
| VPC Peering | `trace_vpc_peering.py`, `trace_vpc_peering_session.py` |
| Transit Gateway | `trace_transit_gateway.py`, `trace_transit_gateway_session.py` |
| ELB | `inspect_load_balancer.py`, `inspect_alb_rule.py`, `inspect_nlb_forwarding.py`, `inspect_elb_targets.py`, `inspect_elb_paths.py` |
| ECS | `inspect_ecs_task.py`, `inspect_ecs_service.py`, `inspect_ecs_elb_paths.py`, `trace_ecs_task_session.py` |
| EKS | `inspect_eks_pod.py`, `inspect_eks_service.py`, `inspect_eks_cni.py`, `trace_eks_pod_session.py`, `trace_eks_service_session.py` |
| RDS | `inspect_rds_configuration.py`, `trace_rds_session.py`, `compare_rds_snapshots.py` |
| VPC Endpoint | `inspect_vpc_endpoint.py`, `trace_interface_endpoint.py`, `trace_gateway_endpoint.py` |
| S3 | `inspect_s3_access.py`, `inspect_s3_authorization.py`, `inspect_s3_identity.py`, `inspect_s3_cross_account.py`, `inspect_s3_kms.py`, `inspect_s3_acl.py`, `inspect_s3_unified.py` |
| IAM | `inspect_iam_inventory.py`, `inspect_iam_relationships.py`, `inspect_iam_permission_limits.py`, `inspect_iam_organization_limits.py` |
| 기존 관측 근거 대조 | `compare_reachability.py`, `compare_flow_logs.py` |
| Terraform 선언·Provider 자료 대조 | `audit_terraform_hcl_dynamic.py`, `audit_terraform_module_providers.py`, `audit_terraform_provider_bindings.py`, `audit_terraform_provider_schema.py`, `compare_terraform_inputs.py` |

위 파일은 모두 `scripts/` 아래에 있습니다. `inspect_*`와 `trace_*`라는 이름은 로컬 구성 검사와 정적 경로 분석을 뜻합니다. 이 도구 목록을 실제 서비스 호출 또는 네트워크 패킷 송신 안내로 사용하지 않습니다.

## 검수 도구

| 파일 | 역할 | 실행·해석 범위 |
| --- | --- | --- |
| `browser_transport_gate.py` | transport-v3 메타데이터 일관성 확인 | 검수 모듈. 기능 검수·독립 실패 관측 근거와 결합 |
| `phase8_handoff_preflight.py` | 인계 ZIP·메타데이터·지문 대조 | 검수 자료의 일치 확인. Phase 8 제품 검사를 대신 실행하지 않음 |
| `phase8_local_performance.py` | 합성 입력의 등록·구조도·Packet Trace 측정 | `output`과 명시적 `--scope` 필요. R6 런타임 선택 목록에도 포함 |
| `phase8_mixed_load.py` | 로컬 HTTP에서 등록과 분석을 교차 실행 | `output`과 명시적 `--scope` 필요. 환경·표본 범위를 결과와 함께 보관 |
| `phase8_browser_render.py` | 고정 입력의 브라우저 시간 근거 검증 | 검수 함수 모듈. 브라우저를 실행하는 범용 CLI가 아님 |

`tests/`는 오프라인 회귀와 경계 조건의 검수 소스입니다. 기존 R6 통과 결과는 보관 증거이며 새 변경의 실행 결과로 바꾸어 기록하지 않습니다. 코드·입력·환경·실행 결과를 연결하고, 실패나 제외 항목을 남깁니다.

## Collector 관련 모듈

`collector_*.py` 61개는 승인·모의 실행·권한 경계·수명·회수·자료 전달 등의 계약과 합성 검수 도구입니다. 고정 worker, 로컬 소켓, Linux namespace, systemd, Landlock 등의 전제가 필요한 모듈이 함께 있으므로 일괄 실행 대상으로 취급하지 않습니다.

| 묶음 | 예시 | 용도 |
| --- | --- | --- |
| 입력·승인·요청 계약 | `collector_plan.py`, `collector_authorization_contract.py`, `collector_request_contract.py`, `collector_approval_authority.py` | 명시한 합성 자료와 승인 경계의 계약 검사 |
| 모의 실행과 수명 | `collector_mock_*.py` | 합성 실행, 취소·잠금·보존·복구·한계 검수 |
| 독립 OS 관측 | `collector_os_boundary.py`, `collector_namespace_probe.py`, `collector_file_boundary_probe.py`, `collector_combined_boundary_probe.py` | 독립 환경에서 고정 시험과 관측 |
| 로컬 승인·전송 fixture | `collector_local_session.py`, `collector_signed_fixture.py`, `collector_sdk_fixture.py`, `collector_tls_fixture.py` | 로컬로 전달된 합성 자료와 사전 연결된 검수 경계 |
| Analyzer 통합 | `collector_analyzer_integration.py`, `collector_analyzer_integration_worker.py` | 고정된 오프라인 자료 전달과 분석 통합 검수 |

`collect_aws_inventory.py`는 과거 fixture 어댑터입니다. 기본 실제 실행은 `LEGACY_LIVE_COLLECTION_DISABLED`로 거부하도록 되어 있습니다. 현재 운영 Collector의 실행 명령으로 안내하지 않습니다.

실제 AWS 조회는 별도 승인된 독립 Collector와 해당 실행 범위·권한·감사 절차를 따릅니다. 이 저장소의 오프라인 시험 성공은 실제 조회 승인을 부여하지 않습니다.

## 패키징과 Docker

`stage_docker_context.py`는 지정한 매니페스트·소스·고정 wheel을 대조하고 별도 빌드 디렉터리를 만듭니다. R6의 선택 런타임은 173개 파일이며 `backend/`, `frontend/static/`, 합성 예제, `serve_cloudpath.py`, `phase8_local_performance.py`가 포함됩니다.

`docker_loopback.py`는 실행 중인 오프라인 컨테이너의 루프백과 로컬 브라우저를 연결하는 도구입니다. 원본 `compose.yaml`의 `rc72-trixie-qa`·256 MiB 설정은 R6의 300 MiB 검수 프로필과 다릅니다. 정확한 R6 이미지·설치·원복 근거를 결합하기 전에는 이를 최신 R6 설치 안내로 사용하지 않습니다.


### 공개 Docker 배포 파일과 사용자 ZIP

새 배포 도구는 `tools/`에 있고, 원래 분석·개발 진입점은 `scripts/`에 유지합니다. 저장소의 실행 파일은 배포 패키지를 만드는 소스입니다. 일반 사용자는 공개 릴리스의 Docker 실행 도구 ZIP을 사용합니다. 그 ZIP에는 게시 후 확정하는 `tools/docker-image.lock.json`과 전용 `SHA256SUMS`가 포함되며, 저장소 checkout에서는 잠금 파일이 없어 시작 명령이 실행을 거부합니다.

| 경로 | 역할 |
| --- | --- |
| `START_DOCKER.sh`, `STOP_DOCKER.sh` | Linux·WSL의 패키지 실행·종료 진입점 |
| `START_DOCKER.cmd`, `STOP_DOCKER.cmd` | Windows에서 같은 명령을 WSL로 전달 |
| `compose.release.yaml` | 새 배포용 네트워크 없는 300 MiB 실행 프로필; 게시 ZIP에서는 이미지 digest 고정 |
| `DOCKER_README_KO.md` | 배포 ZIP의 준비·실행·오류 안내 |
| `tools/docker-release-source.lock.json` | 원본 runtime·빌드·중계기 파일의 고정 지문 |
| `tools/prepare_docker_release.py` | 고정 소스와 공개 의존성을 검사하고 별도 build context 준비 |
| `tools/smoke_docker_release.py` | 새 이미지의 실행 설정·원본 파일·입력 처리·재시작 확인 |
| `tools/publish_docker_release.py` | 이미 검사한 고정 태그 게시와 익명 digest 확인; 별도 게시 권한 필요 |
| `tools/create_docker_bundle.py` | 성공한 게시 영수증의 digest를 고정한 사용자 ZIP 생성 |
| `tools/run_docker_release.py` | 사용자 ZIP 무결성·이미지 잠금 확인 후 원본 루프백 중계 실행 |
| `tools/test_docker_distribution.py` | 배포 도구의 실패 처리와 무결성 경계 집중 테스트 |
| `.github/workflows/docker-release.yml` | 전용 배포 브랜치의 준비·빌드·검수·게시 작업 |

원본 `Dockerfile`과 lock 파일은 새 배포 준비에도 바이트를 그대로 사용합니다. 과거 `compose.yaml`은 검수 이력용 설정이며, 공개 실행 도구는 `compose.release.yaml`을 사용합니다. Docker 이미지·실행 ZIP의 실제 공개 상태는 README의 안내를 기준으로 확인합니다.

## 과거 적용 스크립트와 문서

루트에 누적됐던 `cloudpath_*_apply.sh`, `*_handoff*.sh`, `*_closeout.sh` 등은 과거 단계의 파일 생성·적용·검수 묶음입니다. 현재 사용자 실행에 필요한 Bash 진입점으로 분류하지 않습니다. 정리 후의 위치와 원본 지문은 [보관 자료 안내](../archive/README.md)를 참조합니다.

`cloudpath_run_logged.py`는 검토한 과거 `.sh`의 전체 콘솔을 보존하는 wrapper였으며 제품 서버가 아닙니다. 기존 로그 재현이 필요할 때는 보관된 단계·대상 기준선을 먼저 확인합니다.

루트에 남아 있던 이전 `routing_analyzer.py`·`topology_analyzer.py` 사본과 사용하지 않는 `.bak`은 `archive/legacy-source/`에서 추적합니다. 현재 분석기 구현은 `backend/`의 정규화된 패키지 경로를 사용합니다.

`docs/CLOUDPATH_USER_MANUAL.md`와 `PHASE_*` 문서에는 초기 초안과 후속 변경이 누적되어 있습니다. 입력 지원과 설계의 **변경 이력**으로 읽고, 현재 RC6의 실행·배포 상태는 [릴리스 설명](https://github.com/csh3031/cloudpath-analyzer/releases/tag/v1.0.0-rc.6)과 구분합니다. 보안·검수의 필수 계약은 해당 원문을 함께 확인합니다.

## R6 스크립트 분류 요약

| 분류 | 파일 수 |
| --- | ---: |
| 웹 실행 | 1 |
| 기본 분석·내보내기 CLI | 3 |
| 서비스·정책 검사 CLI | 24 |
| 경로·세션 CLI | 12 |
| 비교·선언 감사 CLI | 8 |
| 브라우저·Phase 8 검수 | 5 |
| 패키징·Docker 중계 | 2 |
| Collector 모의·경계·fixture | 61 |
| 레거시 Inventory fixture 어댑터 | 1 |
| **합계** | **117** |
