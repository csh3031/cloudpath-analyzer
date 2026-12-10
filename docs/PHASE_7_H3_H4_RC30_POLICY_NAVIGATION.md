# Phase 7 H3/H4 RC30 요청 정책과 입력 지문

RC29 사용자 WSL 적용 PASS 및 원복 NOT_NEEDED. PROJECT_VISION 6.1, 7.1, 7.3, 12, 13절 및 CP-DEBT-002·003·007·009·016과 관련된다.

- 단일 EC2 중간장비의 출발지 IPv4 변환 가정에서 요청 정책도 변환 전후를 독립 검사한다. 수신 워크로드 SG는 변환 주소를 상대 주소로 사용한다. 도착 로컬 경로가 확인되지 않으면 도착 워크로드 검사를 생략한다. SG는 새 흐름 규칙이며 기존 최초 중단·세션 판정과 응답 검사를 보존한다.
- 구조도의 Workspace 링크가 입력 지문을 URL 프래그먼트로 전달한다. Workspace는 현재 입력과 일치 또는 불일치 여부를 표시한다. 구조도 배치 및 분석 결과는 그대로 유지한다.

## 대표 오프라인 검수

| 영역 | 프로젝트 루트의 pytest 입력 | 합격 기준 |
|---|---|---|
| 중간장비 요청·응답 정책 | `tests/test_h3_h4_rc30_policy_navigation.py`, `tests/test_h3_h4_rc28_source_translation_policy.py` | 변환 주소 SG 허용, 원래 주소 전용 규칙 차단, 도착 라우트 차단 시 워크로드 검사 없음. 최초 중단점 유지 |
| 출처·서비스 | `tests/test_h3_h4_inventory_relationship_comparison.py`, `tests/test_h3_h4_managed_service_backends.py`, `tests/test_h3_h4_ecs_rds_targets.py`, `tests/test_h3_h4_eks_service_cni_evidence.py`, `tests/test_h3_h4_endpoint_s3_iam_e2e.py`, `tests/test_h3_h4_runtime_path_evidence.py` | 제공 지문과 지원 프로파일의 정책 근거 일치. 연결·인가·런타임 결과 분리 |
| 화면·작업 수명 | `tests/test_h3_h4_topology_plan_layout.py`, `tests/test_h3_h4_workspace_input_lifecycle.py`, `tests/test_h3_h4_trace_korean_summary.py`, `tests/test_h3_h4_rc15_workspace_jobs.py`, `tests/test_h3_h4_rc16_workspace_expiry.py` | 저장 배치 입력 확인, 오래된 결과 폐기, 한국어 근거 표시, 로컬 작업 취소 및 만료 |
| Collector·인계 | `tests/test_h3_h4_collector_mock_preflight.py`, `tests/test_h3_h4_rc29_handoff_delta.py` | 모의 Collector 사전 검수와 적용 파일 인계 지문 일치. 실제 승인 상태 PENDING/DENIED 유지 |

기존 가상환경에서 표의 테스트를 `python -m pytest -q`로 실행해 결과와 nodeid를 보존한다. 이번 오프라인 검증의 원시 로그는 적용 ZIP의 `development-evidence/representative-offline.log`에 있다. 실패 시 소스·입력 지문과 로그를 보존해 같은 fixture로 재실행한다.

여러 장비의 주소 변환 및 실제 추적 근거 결합, 미검증 관리형 서비스 조합, 전체 브라우저 흐름과 Collector 보관·폐기 통합은 잔여다. 기존 구현의 회귀 통과를 새 구현이나 실제 AWS·Windows Native 실측으로 집계하지 않는다. 최신 대장의 011·014는 Phase 8 검수만 남아 있다.
