# CloudPath Analyzer H3/H4 10차 검수 및 잔여 작업

## 10차 사용자 WSL 결과

`cloudpath-h3h4-rc10-report-mrkbv650.zip`의 적용 결과 `APPLY_AND_H3_H4_SERVICE_AND_RUNTIME_PASS`를 확인했다. 패키지와 보고서의 내부 SHA-256, 적용 전후 매니페스트, 9차 보고서의 기존 회귀 결과를 원시 기록과 대조했다.

| 항목 | 확인 결과 |
|---|---|
| Python | 기존 9,747개 테스트 ID와 각 setup/call/teardown 결과 보존. 신규 77개 포함 9,824 PASS, 전체 실행 단계 29,472건 PASS |
| JavaScript | 237개 테스트 ID 및 결과 일치 |
| 실제 HCL 파서 및 Terraform 고정식 | 실제 HCL O 9/9 PASS, 고정 표현식 14/14 MATCH |
| 관리 소스 및 롤백 | 적용 전 1,000개, 적용 후 목표 1,008개 일치. 사용자 실행에서 롤백 불필요 |
| 독립 인계 지문 대조 | `SOURCE_AND_ARTIFACTS_MATCH` |

- 적용 ZIP SHA-256 `583742bee1b53253a61675ffbae22cef1ffa1ce3423733fe3accbf65d08d0acd`
- 사용자 보고서 SHA-256 `57d82e991e8776a4da7048ff6ebe2cf8cea65abcf13e74c41de3880eca8e02ac`
- 적용 후 관리 매니페스트 SHA-256 `339facb2fc5477abd47184fe3851f17b2ee5c827a52ac20241886e2a95394969`
- 사용자 보고서의 적용 시작 Git HEAD `68d8c405722bcc585edac187b6bc4f71d18d2d7b`, 검증된 1ax Git ref `0d5bfe474a1f822089f8f9b4b3f4d8a92c84c247`. 적용 후 상태는 관리 매니페스트로 식별한다.

별도 개발 환경에서 대표 회귀 356개를 재실행했다. H3/H4 11차 작업 사본에는 S3·DynamoDB의 AWS 관리형 목록 근거를 공통 SG·라우트에 함께 적용하는 14개 검사를 추가했다. 신규 검사를 포함한 Prefix List 회귀 120개, 11차 작업 사본의 Python 전체 9,838개와 JavaScript 전체 237개를 실행해 통과했다. 수집 결과의 테스트 ID 해시를 10차 WSL 보고서와 대조해 기존 9,824개 ID를 모두 확인했다. 11차 작업 사본은 10차 매니페스트의 파일 1,008개를 기준으로 분리했다. 이번 변경 범위는 검수 코드와 개발 문서다. 11차 사용자 WSL 적용은 미수행이다.

## H3/H4 종료 전 확인할 작업

| 순서 | 묶음 | 산출물과 합격 기준 |
|---|---|---|
| 1 | H3 공통 전달과 정책 | 사설 NAT·TGW 및 Peering은 기존 재현 경로를 유지한다. TGW 라우트 테이블 목록, 중간장비 경유가 명시된 다중 VPC와 같은 서브넷 예외를 V1 대표 입력에서 확인한다. 필요한 근거가 연결되는 지원 프로파일을 기존 순·역경로 평가에 통합한다. S3·DynamoDB AWS 관리형 IPv4 목록의 오프라인 v2 처리는 이미 있어 적용 가능한 진입점 및 인벤토리 근거 연결부터 점검한다. 응답 경로·우선순위·blackhole·부분 입력과 최초 차단 후 독립 검사 확인. |
| 2 | H3 서비스와 증거 | 선택된 NetworkPolicy의 EKS Service DNAT/SNAT를 확인하는 데 필요한 방향별 CNI 훅과 tuple 근거를 정의하고, 제출 증거의 결합·누락·충돌을 검수한다. ALB/NLB 대상별 ECS→RDS는 기존 구현을 사용하고 V1 대표 Listener/Rule·가중치·반환 조합의 회귀를 고정한다. Endpoint→S3→IAM의 선언·제출 근거 연결과 DNS·TLS·호스트·HTTP 적용 범위를 공통 경로에서 점검한다. 네트워크·인가·런타임 결과를 각각 확인한다. |
| 3 | H4 사용자 작업 흐름 | 주요 화면에서 업로드→구조도→Packet Trace→한국어 최초 차단·미확정 및 독립 점검→원본 결과→저장·복원·입력 교체를 합성 브라우저로 재현한다. 누락된 한국어 설명, 실패 후 복구, 입력 교체 때 오래된 응답과 큰 작업의 제한·취소 동작을 확인하고 필수 결함을 처리한다. |
| 4 | H4 및 Phase 8 인수 준비 | Collector의 승인·수신·감사와 로컬 운영 통제를 합성 자료로 재현한다. Windows·운영 보안과 성능·Docker·독립 호스트별 입력, 기대값, 실패/중단 조건, 증거 위치를 갱신한다. Docker 기본 패키지 산출물은 8-D 준비 요구와 대조한다. |

H3/H4 합격 판정에는 필수 구현과 오프라인 재현 증거가 필요하다. 실환경 근거, 출시 범위 변경 및 페이즈 종료에는 기존 승인 절차를 적용한다. IPv6, 교차 계정·리전 및 범용 하이브리드 조합은 기존 V1 지원 매트릭스를 기준으로 처리한다.

## 기술부채 17개

공식 상태는 OPEN 10개, PARTIAL 7개, VERIFIED 0개이며 아래 항목은 모두 미청산이다. 각 항목의 준비 책임과 후속 검수를 원본 출시 범위 및 매니페스트와 대조했다.

| ID | 책임 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| CP-DEBT-001 | H2/8-A | HCL·Plan·인벤토리 관계 비교 확보. 지원 IaC 프로파일의 복합 대표 구성 및 실환경 대조 | OPEN | 미청산 |
| CP-DEBT-002 | H3/H4 | 고객 관리형 및 제한된 AWS 관리형 IPv4 목록 동작 확인. TGW 테이블 목록·중간장비와 연결 점검 | PARTIAL | 미청산 |
| CP-DEBT-003 | H3/H4/8-A | 공용·사설 NAT와 반환 확보. 중간장비 예외의 요청·응답 및 화면 연결, 실환경 비교 | PARTIAL | 미청산 |
| CP-DEBT-004 | H3/H4 | 동일 Pod hairpin/SNAT 및 변환 화면 확보. 선택 정책이 적용되는 훅의 제출 근거 처리 | PARTIAL | 미청산 |
| CP-DEBT-005 | H3/H4/8-A | 다중 등록 대상의 ECS→RDS와 독립 상태 점검 확보. 대표 Listener/Rule·가중치·반환 범위 확인 및 실제 비교 | PARTIAL | 미청산 |
| CP-DEBT-006 | H4/8-A | 모의 승인·원장·감사 ZIP 확보. Collector 원본·정규화·매니페스트 흐름과 승인 후 실제 읽기 전용 수집 비교 | OPEN | 미청산 |
| CP-DEBT-007 | H3/H4 | HCL·Plan·인벤토리 관계 비교와 연속 세션 확보. 동일 논리 구성의 웹 대표 복합 재현 | OPEN | 미청산 |
| CP-DEBT-008 | H4/8-C | 로컬 기동·종료·오류 복구, 입력·세션 격리 및 보관/삭제 통제 검수 준비 | OPEN | 미청산 |
| CP-DEBT-009 | H4/8-B | 배치·편집 및 Packet Trace 확보. 합성 입력 교체·복원 회귀와 Windows Native 인수 검수 | OPEN | 미청산 |
| CP-DEBT-010 | H4/8-C | 대형 입력 한도·취소·오류 표시 검수와 실제 운영 시간·메모리 측정 | OPEN | 미청산 |
| CP-DEBT-011 | H3/H4/8-A | EKS 변환·역변환과 독립 검사 확보. 제출 훅 근거 통합 및 실제 CNI·conntrack 대조 | PARTIAL | 미청산 |
| CP-DEBT-012 | H3/H4/8-A | 직접 IPv4 TCP의 제출 DNS·TLS·호스트·HTTP 근거 결합. 미지원 조합 및 CORS 범위를 요구사항과 대조하고 실환경 검수 | OPEN | 미청산 |
| CP-DEBT-013 | H3/H4/8-A | RDS 대상 근거와 기존 S3 분석 확보. Endpoint·S3·IAM의 계획 및 관측 근거 결합 범위와 실제 비교 | PARTIAL | 미청산 |
| CP-DEBT-014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| CP-DEBT-015 | 8-D~E | Dockerfile·Compose·빌드 제외 목록·고정 의존성·비관리자·SBOM 준비, 독립 호스트 검수 | OPEN | 미청산 |
| CP-DEBT-016 | H4/8-B | 워크스페이스와 워크로드 진단 확보. 화면 전반 한국어 원인·근거·후속 검사 연결과 Native 검수 | PARTIAL | 미청산 |
| CP-DEBT-017 | H4/8 | 모의 Collector의 승인·감사·수신 검증 확보. 실제 격리 및 SEC/S8·SEC-UV 독립 검수 | OPEN | 미청산 |

## Phase 8 상태

실제 AWS 및 CNI·런타임 교차검증, Windows Native, 운영 보안·성능, Docker, 독립 설치 검수 `NOT_PERFORMED`. S8-01~09 및 SEC-UV-01~04 `NOT_PERFORMED`. Phase 8 착수 및 출시 승인 `PENDING`, 실제 AWS 접근 `DENIED`. Analyzer는 오프라인 입력을 사용한다. 실제 조회는 독립 Collector의 명시 승인·최소 권한·읽기 전용 계약을 따른다.

근거 문서는 `PROJECT_VISION.md` 3·4·7·12·13절, `CLOUDPATH_V1_RELEASE_SCOPE.md` 2~5·7·9·11·12절, `project_manifest.json`의 `debt_readiness`, `CLOUDPATH_TECHNICAL_DEBT.md`의 최신 대장, `PHASE_7_H3_H4_SERVICE_AND_RUNTIME.md`, `PHASE_8_GPT_HANDOFF.md`다.
