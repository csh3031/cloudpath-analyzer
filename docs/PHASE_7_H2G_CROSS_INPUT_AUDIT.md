# Phase 7-H2g.1a — Terraform 입력 교차 비교 도구

2026-12-03. 기존 사용자 검수 H2f.5aw Python 7030 / JS 237 / snapshot 882. 보고서 SHA-256 및 전후 단계별 테스트 증거 확인, 복원 소스 882/882 대조. 출시 승인 및 live admission 변경 없음.

## 이번 구현
- 기존 HCL/로컬 Module ZIP 및 Plan JSON 로더를 재사용하여 주소 집합, 정확한 관계, SG 선언의 비교 결과, 기존 인라인 NACL/RT 정규화 비교를 출력한다.
- SG의 기존 인라인/legacy standalone/modern standalone 표현을 명시적 TCP/UDP/all, IPv4/IPv6 CIDR 및 정확한 SG 참조에 대해 동일 원자 구조로 비교한다. 미확정/민감/잘못된 값, prefix list, 혼합 소유 및 기본값 추론은 NOT_COMPARABLE. CIDR 합집합의 의미론적 동등성이나 실효 정책 동등성은 판정하지 않는다.
- 입력 누락과 빈 정책을 구분한다. 대상 주소 및 필드와 판정만 출력하며 원본 정책 값/native ID를 출력하지 않는다. 주소 이름 자체가 민감할 수 있으므로 보고서 외부 공유 전 확인한다.
- Terraform CLI/Provider 실행, 원격 Module 다운로드, AWS 조회, 외부 통신 및 실제 패킷 송신 없음. 기존 세션 제한 및 런타임 판정 로직 변경 없음.

## 실행 예시 (사용자가 별도로 마련한 비민감 로컬 증거)

`python -m scripts.compare_terraform_inputs --hcl path/to/main.tf --plan path/to/plan.json`

로컬 프로젝트 ZIP 입력에는 기존 로더의 `--root`, `--tfvars` 선택 옵션을 사용할 수 있다. 실제 운영 Plan에는 민감정보가 포함될 수 있으므로 원본을 외부에 업로드하지 않는다. 결과는 원본 산출물의 진위나 같은 프로젝트에서 생성되었는지 검증하지 않는다. `SAME_DECLARED_ATOMS`는 선언 원자의 동일성이지 실제 정책 효과의 동등성/통신 성공이 아니다. `NOT_COMPARABLE`은 미검증이며 청산이 아니다.

## 잔여 및 사용자 결정
- 2026-12-03 사용자 결정: CP-DEBT-001~017 모두 기존 V1 범위 내 출시 전 청산. H2D-R01~05, H2E-R01~05, CP-PRED-01~05 및 기존 보안/출시 조건 유지. 이전 검토의 V1.1 이관 제안은 채택하지 않음. 원격 Module 등 이미 확정된 기존 V1 제외는 변경하지 않음.
- H2E-R01 부분 구현 후보: 독립 SG 선언 비교. 독립 NACL/RT 의미론, Prefix List, 기본값 및 실효 정책 비교는 잔여. H2D-R01~05 및 H2E-R02~05 청산은 미완료.
- 공식 Terraform 교차 검증에 필요한 독립 생성 실제 HCL/Plan/스키마 버전 및 재현 증거는 미확보. 이번 제작 환경에는 Terraform 및 python-hcl2가 없어 실제 공식 비교와 전체 Python 재실행은 미수행. 합성/로더 통합 시험은 공식 증거를 대신하지 않는다.
- Collector 운영 통합, 실제 AWS SDK/통신 및 자격 증명, 전체 프로세스 트리, 운영 UI 검수는 별도 미완료. H2/H3/Phase 8 완료 처리 금지.
- 신규 21개, 집중 73 PASS / 실제 HCL 1개 선택 제외, JS 237 PASS. 사용자 적용 목표 7051/237. CP-DEBT 상태 변경 없음.

- 로컬 수집 7051개. 사용자와 로컬 기존 ID 52개 차이(원인 미확정, 로컬 pytest 9.0.2 vs 고정 9.2.0); 동일 로컬 환경에서 신규 파일 제외/포함 수집 7030→7051, 기존 ID 유실 0. 사용자 적용 시 원래 사용자 ID 대조를 유지한다.

## H2g.1b — 복합 symbolic 인덱스 및 중첩 projection

- H2g.1a 사용자 검수: 7030→7051 Python / JS 237, 886 snapshot, 기존 ID 유실 0, 42243/42243 단계별 통과, ZIP 7/7. 복원 소스 886/886 대조. 사용자 보고서는 실제 Terraform/실효 정책/출시 승인 증거가 아니다.
- H2D-R02/R03 및 H2E-R02 연결 기반: 로컬 Module의 비어 있지 않은 tuple/object for 안에서 반복 변수의 제한된 정수 산술(+,-,*) 및 복합 bracket 인덱스, 내부부터 해석되는 bracket, 중첩 tuple/object for와 외부 lexical binding을 처리한다. 기존 범위/깊이/작업 제한과 exact symbolic ID, 타입 검증을 유지. 인덱스에 실제 ID 문자열 사용, 미확정 값, 음수/범위 초과, 이름 shadowing 및 잘못된 필터는 제한. 중첩 결과를 통한 SG 정확 연결 및 정상/차단 세션 검증. 기존 테스트 변경 없음.
- 신규 38 PASS, 집중 332 PASS (기존 실제 HCL 8개 선택 제외), JS237 PASS, 동일 로컬 수집 7051→7089 기존 ID 유실 0. 사용자 전체 회귀 7089/237 및 기존 ID 정확 대조 대기. 로컬 python-hcl2/공식 Terraform 없음; 공식 교차 검수 및 전체 Python 재실행 미수행. 전체 HCL/Plan 의미론, 빈 for, 이름 shadowing 및 이름 충돌, legacy/nested splat, optional/type conversion, provider/schema/data source, 반복 Plan 관계 등 잔여. H2D/R 및 H2E/R 완료 처리 없음.
- 실제 AWS 접근 DENIED, 출시 PENDING. 기존 CP-DEBT-001~017 전량 청산 및 CP-PRED-01~05 유지. Collector 운영 통합 미완료. 기존 V1 제외 변경 없음.

## H2g.1c — 리터럴 복합 타입과 명시적 optional 기본값

- H2g.1b 사용자 검수 7051→7089 Python, JS237, 기존 ID 유실 0, 42420/42420 단계별 통과, ZIP 7/7, snapshot 887.
- H2D-R03/R04 연결: bounded tuple([types])와 object의 optional(type, 명시적 non-null literal) 기본값을 처리한다. 루트/child 입력 및 중첩 object/list/map/tuple 기본값, 기존 dynamic SG 규칙의 허용/차단 회귀를 포함한다. 원본 변경 없음. 타입/길이 불일치, 미확정/민감, null, implicit coercion, optional 단일 인자, symbolic optional 및 미지원 Provider/데이터 소스는 제한 유지. 기본값 문법 근거: https://developer.hashicorp.com/terraform/language/expressions/type-constraints (공식 Terraform 실행 증거 아님).
- 신규 43개 중 로컬 합성 42 PASS, 실제 HCL 신규 1개 미실행. 확대 회귀 첫 시도 530 PASS/24 FAIL (hcl2 부재)/3 deselected; HCL 선택 제외 재실행 530 PASS/28 deselected. JS237 PASS. 동일 로컬 수집 7089→7132 기존 ID 유실 0. 전체 회귀와 신규 실제 HCL 검수는 사용자 환경 대기. 공식 Terraform 비교 미수행.
- H2D-R03/R04 부분 보강, 전체 청산 없음. 중첩/빈 dynamic, provider alias/data source, null/일반 coercion, symbolic optional 및 기타 필수 요구사항 유지. CP-DEBT-001~017 전체 청산 방침, 실제 AWS DENIED, 출시 PENDING 유지.


## H2g.1d — Provider/Schema declaration evidence audit

- H2g.1c 사용자 검수: 7089→7132 Python, JS237, snapshot 888, 42663/42663 단계별 PASS, ZIP 7/7, 기존 ID 유실 0. 복원 기준선 888/888 대조.
- H2D-R01/R04 및 H2E-R05 기반: 명시적 Plan JSON의 configuration 트리를 순회하여 선언 단위 주소, opaque provider_config_key의 동일성, AWS provider source, alias/module-scope 존재 여부와 제공된 provider schema의 resource/data 구분 및 schema_version을 대조한다. count=0 및 빈 object for_each 상수 증거를 구별하되 인스턴스를 생성하지 않는다. 부재나 미확정 count를 비활성으로 추정하지 않는다. 상위 필드명·required/computed-only 및 증거 형태만 비교하며 nested block, 타입·표현식·provider validation 및 계정/Region은 미검증이다. data 선언은 관측값으로 사용하지 않는다. 기존 세션 admission 및 HCL 비활성 제한 변경 없음.
- 사용자가 별도로 마련한 비민감 증거: `python -m scripts.audit_terraform_provider_schema --plan plan.json --schema schema.json`. SHA-256 입력 식별은 진위/동일 프로젝트/동일 Provider 패키지 버전 증명이 아니다. schema_version은 Provider 패키지 버전이 아니다. 입력 값 및 opaque key 원문 출력 없음; 선언 주소는 포함하므로 외부 공유 전 검토. Terraform/provider 실행, 원격 조회, AWS 호출 없음.
- 공식 형식 참조: https://developer.hashicorp.com/terraform/internals/json-format 및 https://developer.hashicorp.com/terraform/cli/commands/providers/schema . 실제 Terraform CLI/Provider 산출물 미확보; 합성 형식 테스트 35 PASS, Plan 집중 회귀 포함 128 PASS, JS237 PASS. 전체 Python 사용자 환경 검수 목표 7167. HCL 파서 및 Terraform CLI 로컬 부재. 공식 교차 검수·HCL 실제 선언 검증·provider alias의 실효 정책 연결 및 데이터 출처 증거는 잔여; 부채 완료 처리 없음. 기존 V1 전량 청산 및 보안 계약 유지.


## H2g.1e — Common direct-session projection and parity diagnostic

- H2g.1d 사용자 보고서: Python 7132→7167, JS237, snapshot 891, 42897/42897 phase records PASS, ZIP 7/7, 기존 ID 유실 0. 복원된 기준선 891/891 해시 확인. 실제 AWS/운영 검증 아님.
- H2D-R05/H2E-R03/R05: `backend/iac/session_projection.py`의 단일 local 계약을 Plan admission 및 분석용 projection에서 공유한다. 기존 web `AnalysisApp.analyze`에서 사용하던 Plan route 전체 제거를 엄격한 단일 IPv4 local 표현에 한정한다. 다른 경로, 중복, blackhole, 대체 target, propagation 등은 제거하지 않고 거부한다. 원본/표시 모델 불변, 기존 admission 완화 없음. HCL 명시 local과 implicit local 중복 UNKNOWN은 공식 증거 확보 전 유지한다.
- 기존 `python -m scripts.compare_terraform_inputs --hcl main.tf --plan plan.json`에 선택적 `--session request.json` 지원. request JSON은 source_resource, destination_resource (정확한 선언 주소), protocol (tcp/udp), source_port, destination_port 및 complete_config, complete_nacl_config, complete_routing_config, assume_direct_private, assume_tracked_response, assume_unmodified_default_nacl (명시 boolean) 필수. 하나의 동일한 확정 IPv4 및 subnet/VPC 주소가 양쪽에 있는 경우만 공통 정적 세션 비교. 미확정/민감/다중 주소/상이한 소속/입력 제한은 비교하지 않는다. 출력은 단계별 status, request/response forwarding, first blocker 비교이며 실제 패킷/정책 동등성/출처 진위 증명이 아니다. 양쪽 UNKNOWN 일치는 INCONCLUSIVE. 명시 HCL local의 UNKNOWN vs Plan REACHABLE은 DIFFERENT_PREDICTIONS로 드러낸다. 출력에 원시 IP/port/정책 값을 포함하지 않는다(기존 선언 비교에는 주소 포함). Terraform/provider 실행 및 외부 통신 없음.
- 신규 26 PASS, 확대 회귀 268 PASS / 26 HCL 파서 부재 실패 / 1 제외. 의존 테스트 제외 집중 재실행 268 PASS(5 deselected); JS237 PASS. 전체 7193 수집, 전체 실행 및 실제 Terraform/AWS/브라우저 미수행. 사용자 전체 회귀 목표 7193. H2E-R03 공식 local 의미론 및 R05 공식 비교, 기타 청산 모두 잔여. V1 기술부채 전량 청산 및 보안 계약 유지.
