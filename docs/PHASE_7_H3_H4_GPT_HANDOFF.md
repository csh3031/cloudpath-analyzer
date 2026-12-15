# CloudPath Analyzer GPT 인수인계 대장

사용자가 H3/H4 진행 중에도 다음 GPT에서 개발을 계속하기 위해 요청한 인계 자료다. 10차 사용자 WSL 보고서와 11차 개발 작업을 기준으로 작성했다. 설계·보안·출시 원문 및 승인 절차는 `AGENTS.md`와 `PROJECT_VISION.md`를 따른다.

## 기준선과 승인 상태

| 구분 | 확인한 값 |
|---|---|
| 사용자 적용 기준 | Phase 7 H3/H4 10차, `APPLY_AND_H3_H4_SERVICE_AND_RUNTIME_PASS` |
| 10차 적용 후 관리 매니페스트 SHA-256 | `339facb2fc5477abd47184fe3851f17b2ee5c827a52ac20241886e2a95394969` |
| 사용자 10차 WSL 보고서 SHA-256 | `57d82e991e8776a4da7048ff6ebe2cf8cea65abcf13e74c41de3880eca8e02ac` |
| 사용자 10차 적용 시작 Git HEAD | `68d8c405722bcc585edac187b6bc4f71d18d2d7b` |
| 별도 확인된 1ax Git 기준 ref | `refs/heads/h2/1ax-verified` → `0d5bfe474a1f822089f8f9b4b3f4d8a92c84c247` |
| 인계용 10차 소스 사본 Git 커밋 | `e420496ca39e12187be03a0f263a2b6cabe5bbfa`. 10차 관리 소스 1,008개를 독립 커밋으로 보존했다. |
| 기준 회귀 | Python 9,824 PASS 및 단계 29,472건, JavaScript 237 PASS, 실제 HCL O 9/9, Terraform 고정식 14/14 |
| 11차 적용 | 개발 사본. 11차 사용자 WSL 적용 보고서 미접수 |
| 승인 | H3/H4 종료 및 Phase 8 착수·출시 승인 대기. 실제 AWS 접근 DENIED. 8-A~E, S8-01~09, SEC-UV-01~04 실제 검수 미수행 |

사용자 WSL HEAD, 1ax 검증 ref, 인계용 Git 소스 사본은 각각의 위치와 목적을 위 표에서 확인한다. 사용자 10차 적용 결과는 관리 파일 매니페스트로 재대조한다. [10차 검수 및 기술부채 17개](PHASE_7_H3_H4_RC10_ACCEPTANCE_AND_REMAINING.md)

## 11차 개발 상태

| 작업 | 변경 위치·검수 | 다음 확인 |
|---|---|---|
| AWS 관리형 S3·DynamoDB IPv4 Prefix List | `tests/test_h3_h4_aws_managed_prefix_list.py`. 기존 SG·라우트 선택의 허용 후보·차단·미확정 사례 14개를 추가했다. | TGW 테이블의 고객 관리형 목록과 근거 범위를 따로 다룬다. |
| TGW 테이블의 Prefix List | TGW `route_exports`에 테이블별 `prefix_list_export`를 연결했다. 고객 관리형 IPv4 목록의 버전·리전·표·VPC 부착·수집 범위를 대조하고 왕복 경로 및 blackhole을 평가한다. 신규 36건, 관련 Python 287건 통과. | 추가 중간장비·전파·TGW 피어링 조합의 근거를 확인한다. 동순위·상충 근거는 미확정으로 유지한다. |
| EKS Service와 제출 CNI 훅 | 기존 EKS 변환 JSON에 `cloudpath-eks-service-translation-v3` 프로파일을 추가했다. 작업 화면에서 변환 전 Pod 송신과 변환 후 Pod 수신의 과거 기록을 방향별로 표시한다. 신규 29건, 관련 Python 290건, 합성 Chromium 5개 시나리오 통과. | 현재 CNI 훅 적용, 실제 전달 및 conntrack은 8-A에서 검수한다. 다른 CNI·프록시와 왕복 근거는 지원 범위와 비교한다. |
| Endpoint→S3→IAM | 해당 리전·Interface Endpoint의 버킷용 DNS만 GetObject/ListBucket 인가의 네트워크 근거에 결합한다. TCP 결과와 인가는 독립 결과로 표시한다. 신규 15건, 관련 Python 903건, 합성 Chromium 3개 시나리오 통과. | Private DNS, 여러 DNS 응답·지원 정책 조합과 실제 AWS 수집 결과를 대조한다. |
| H4 Workspace 입력 수명 | 다른 탭의 입력·세션 교체 및 뒤늦은 응답을 검증하고 이전 원본·재현·내보내기를 폐기한다. 실패한 입력 교체에서 이전 결과 보존을 확인했다. 신규 8건, 관련 Python 32건, 합성 Chromium 3개 시나리오 통과. | Windows Native transport-v3 및 주요 화면 전체 한국어 원인·근거, 큰 입력의 취소와 제한을 추적한다. |

개발 테스트는 `tests/test_h3_h4_aws_managed_prefix_list.py`, `tests/test_h3_h4_tgw_table_prefix_list.py`, `tests/test_h3_h4_eks_service_cni_evidence.py`, `tests/test_h3_h4_endpoint_s3_iam_e2e.py`, `tests/test_h3_h4_workspace_input_lifecycle.py`에 있다. 로컬 브라우저 재현 코드와 transport-v3 기록은 인계 ZIP의 `references/` 및 `evidence/rc11/`에 있다. 합성 브라우저 확인은 Windows Native 실측과 별도다.

## 후속 GPT의 첫 작업

1. 인계 ZIP의 `SHA256SUMS`와 `evidence/development-state.json`을 확인한다. `START_HERE.md`의 명령을 이용해 새 디렉터리에 Git 사본을 복원하고 현재 11차 변경 목록과 사용자 적용 기준을 각각 대조한다.
2. `AGENTS.md`, `PROJECT_VISION.md` 3·4·7·12·13절, `docs/CLOUDPATH_V1_RELEASE_SCOPE.md` 2~5·7·9·11·12절, `docs/CLOUDPATH_V1_DEVELOPMENT_GATES.md`, `docs/CLOUDPATH_TECHNICAL_DEBT.md`의 최신 표를 읽는다. 과거 역사적 기준선과 10차 사용자 보고서로 확인된 현재 상태의 날짜·증거를 확인한다.
3. 11차 WSL 적용 결과가 공유되면 적용 ZIP의 외부·내부 해시, 기존·목표 관리 매니페스트, Python 테스트 ID와 실행 단계, JavaScript 실제 ID, 실제 HCL O와 14개 고정식을 먼저 대조한다. 사용자 적용 증거 전에는 10차를 현재 기준선으로 사용한다.
4. 남은 공통 경로→웹 통합→오프라인 인수 검수 순서로 진행한다. 필수 범위인 중간장비 예외, 대표 복합 시나리오와 한국어 근거, 큰 입력에 대한 제한·취소, Collector 및 플랫폼 재현 준비를 확인한다. 이미 구현된 단위는 새 엔진을 만들기 전에 기존 정상·차단·미확정 검수 증거를 재사용한다.
5. 기술부채 17개의 공식 상태 OPEN 10, PARTIAL 7, VERIFIED 0을 유지한다. CP-DEBT-014 진행/잔여는 `페이즈8 검수 대기`로 기록한다. 다른 항목의 최종 청산과 Phase 8 착수는 증거 및 사용자 승인으로 결정한다. CP-ENH-OBS-001은 V1 이후 별도 과제다.

## 재현 및 적용 환경

- 사용자 Windows 다운로드 `C:\Users\soldesk\Downloads`, WSL 마운트 `/mnt/c/Users/soldesk/Downloads/`, 프로젝트 `$HOME/cloudpath-analyzer`, 기존 `.venv`, 승인 고정 Plan `$HOME/cloudpath-qa-evidence/terraform/h2g1j/fixture-plan.json`을 사용한다.
- 11차 사용자 적용은 승인된 적용 ZIP 및 외부 SHA-256과 함께 제공한 명령 묶음으로 실행한다. 적용 전후 검수와 실패 원복, 원시 결과 보관, 보고서 회수를 단일 적용 절차로 유지한다.
- GPT 인계 ZIP의 `evidence/`에는 사용자 적용 기준을 검증할 수 있는 해시와 정제한 회귀 자료를 제공한다. 사용자 작업 트리, 원시 AWS/Plan 입력, 자격 증명은 공유 계약에 따른다.
- Analyzer는 로컬 오프라인 분석과 제출 근거를 사용한다. 실제 연결, 패킷 전송, 자격 증명 접근은 금지한다. 독립 Collector의 실제 최소 권한 읽기 전용 검수는 사전 모의 검수와 사용자 승인 이후 수행한다. [Phase 8 인계 및 실측 조건](PHASE_8_GPT_HANDOFF.md)

## RC11 검수 확정 및 RC12 후보

RC11 사용자 WSL 9,926 Python / 237 JS / O 9 / 고정식 14 / 관리 파일 1,016 확인. RC12 방향별 공통 경로 전제 및 Workspace 취소/입력 경계는 [12차 상세](PHASE_7_H3_H4_RC12_DIRECTIONAL_GUARDS_AND_WORKSPACE.md)에서 추적한다. 후보는 사용자 검수 전 미승격. H3/H4 종료와 Phase 8 승인 보류.

## RC12 검수 확정 및 RC13 후보

RC12 사용자 WSL 검수 PASS, 보고서 SHA-256 `057fb9c115e2672e7ff886653bf0f62f31324e3b7c5dfbb10cd4e0f71930c8c8`, 기준 매니페스트 `f8da77608a0ec4a2929ba39f9bd3810de3369c102e9d73f4997e421b35018a68`, 관리 소스 1,019개, Python 9,965/29,895 단계, JS 237, O 9, 고정식 14. [13차 상세](PHASE_7_H3_H4_RC13_TGW_INDEPENDENT_LAYERS.md) 참조. RC13 후보는 사용자 적용 검수 대기. 기존 Git 1ax ref와 Phase 8 승인 계약 유지.

## RC13 확정 및 RC14 적용 후보

RC13 사용자 WSL 검수 PASS. 관리 파일 1,021개, Python 10,004건과 단계 30,012개. [RC14 장비 제출 근거와 잔여 구현](PHASE_7_H3_H4_RC14_MIDDLEBOX_EVIDENCE.md). RC14 사용자 적용 검수 이후 RC15에 착수한다.
