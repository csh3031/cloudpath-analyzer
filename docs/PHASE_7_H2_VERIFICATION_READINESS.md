# H2 요구사항 구현·검수 준비 연결표 (H2g.1ad)

2026-12-03 / 개발 적용 후보. 기준 H2g.1ac: 사용자 Python 8,010 / JS 237 / 고정 표현식 14 MATCH, 보고서 해시 8/8, 회귀 단계 24,030/24,030, 복원 소스 929/929. 이번 변경 목표 8,139 / JS 237 / 931 스냅샷.

## 1. 종료 기준 및 판정

`PROJECT_VISION.md` 3.1~3.8, 5, 6.1, 8, 12, 13절 및 2026-12-03 추가 결정 기준. H2 필수 구현과 검수 진입점 확보를 완료해야 H2를 종료할 수 있다. Phase 8 실측 완료는 요구하지 않지만, 미구현 영역은 그대로 남긴다. H3/H4 책임 범위의 구현은 기존 로드맵에 따라 추적하며 V1 출시 전에 완료한다. 실제 AWS DENIED, 출시 PENDING.

## 2. 요구사항별 구현·검수 추적

아래 테스트 경로는 개발 회귀 및 검수 설계의 출발점이며, 파일 존재나 합성 시험 통과만으로 전체 요구사항을 완료 처리하지 않는다. Phase 8 검수 계획에서는 독립 원본 증거, 재현 입력, 기대 결과 및 결과 차이의 근거를 마련한다.

| ID | 구현되어 검수 가능한 범위 / 진입점 | 잔여 구현 또는 기존 책임 범위 | Phase 8에서 확인할 사항 |
|---|---|---|---|
| H2D-R01 | 비활성 선언과 스키마 필드 검사 (`tests/test_h2g_dynamic_declaration.py`, `tests/test_h2g_nested_schema_evidence.py`) | 전체 표현식·Provider 유효성 의미론 및 선언 제한의 잔여 | 정상/비정상 비활성 선언, 활성 인스턴스 불변, 독립 Provider 증거 |
| H2D-R02 | 반복 인덱스·리터럴 계산 및 exact symbolic 구조 변환 (`tests/test_h2g_generation_contract.py`, `tests/test_h2g_symbolic_projection.py`) | 런타임 ID 의존 연산, 일반 symbolic 표현식 지원 계약의 잔여 | 반복 키/주소/정책 연결, 순환·민감·미확정 및 계산 제한 |
| H2D-R03 | 중첩 for/splat, optional, 제한 타입 변환 및 컬렉션 (`tests/test_h2g_composite_defaults.py`, `tests/test_h2g_nested_splat.py`, `tests/test_h2g_explicit_conversions.py`, `tests/test_h2g_generation_contract.py`) | 일반 타입 통합, null 및 빈/legacy 표현식의 잔여 의미론 | 실제 HCL 및 독립 Terraform 산출물 비교, 정상·오류 분리 |
| H2D-R04 | nested/empty dynamic, provider alias/remap 및 선언 검사 (`tests/test_h2g_dynamic_declaration.py`, `tests/test_h2g_module_provider_evidence.py`) | Provider 소속·data source의 실효 분석 연계 | 동일 선언의 공식 schema/validate/Plan, 미확정·비활성 차단 |
| H2D-R05 | HCL/Plan/schema 선언 비교, 웹·CLI 진입점 (`tests/test_h2g_integrated_declaration_evidence.py`, `tests/test_h2g_declaration_comparison_web.py`) | H3 공통 모델 및 H4 통합 UI, 지원 범위별 실효 정책 비교 | 같은 프로젝트의 입력별 주소·관계·판정 및 출처·불일치 |
| H2E-R01 | IPv4/IPv6 NACL/Route, SG, ICMP, Prefix List, 전파·일부 기본값 (`tests/test_h2g_standalone_policy_comparison.py`, `tests/test_h2g_extended_policy_comparison.py`, `tests/test_h2g_icmp_route_comparison.py`, `tests/test_h2g_route_target_propagation.py`, `tests/test_h2g_prefix_list_entries.py`, `tests/test_h2g_policy_defaults.py`) | 잔여 기본값 및 실효 정책·경로 연계 | 독립/인라인 선언 동등성과 정책 효과 구분, 미확정 및 전파 차이 |
| H2E-R02 | 반복 주소와 Plan 관계/마스킹 (`tests/test_plan_common_address.py`, `tests/test_plan_relationship_evidence.py`, `tests/test_h2g_module_provider_evidence.py`) | 반복 Plan의 공통 분석 통합 | 동일 반복 인스턴스·nested policy·민감 값의 정확한 소속 |
| H2E-R03 | 단일 local projection 및 비교 진단 (`tests/test_h2g_session_projection.py`) | H3 공통 local 경로 의미론; 명시/대체 local 차이는 미해결 | implicit/explicit/replaced/blackhole, 요청·응답 및 차단 |
| H2E-R04 | IPv4 후보 도메인, 정책 분할 및 단일/양쪽 가정 분석 (`tests/test_h2g_prediction_domain.py`, `tests/test_h2g_prediction_policy.py`, `tests/test_h2g_prediction_session.py`, `tests/test_h2g_dual_prediction.py`) | H3 상호 제약 및 실효 정책 연계 | ALL/NONE/MIXED/UNKNOWN, 후보와 실제 할당 분리, 상관 관계 및 반환 |
| H2E-R05 | CLI/웹 선언 증거 비교 (`tests/test_h2g_declaration_comparison_web.py`, `tests/test_h2g_integrated_declaration_evidence.py`) | H4 다중 입력/가정/출처 통합 | 독립 Terraform 결과, 실제 AWS 읽기 전용 증거, 사용자·보안 검수 |
| CP-PRED-01 | HCL/Plan 후보·관계 증거 (`tests/test_h2g_prediction_domain.py`, `tests/test_plan_relationship_evidence.py`) | H2/H3 잔여 제약·공통 모델 | 출처·소속·충돌·누락·민감 |
| CP-PRED-02 | 후보 분할·조건부 평가 (`tests/test_h2g_prediction_policy.py`) | H3 완전한 상관 도메인·정책·반환 일관성 | 경계값, 혼합·미확정·공집합 및 계산 한계 |
| CP-PRED-03 | 명시 승인 가정 및 원본 불변 (`tests/test_h2g_prediction_session.py`, `tests/test_h2g_dual_prediction.py`) | H3/H4 전체 후보 검증 및 UI | 소속·예약·중복·stale fingerprint·민감 제한 |
| CP-PRED-04 | 부분 CLI 증거 및 UI 기반 | H4 단일 통합 작업 흐름 구현 | declared/planned/hypothetical/observed 구분, import/export/replay |
| CP-PRED-05 | 비교 도구 기반 (`scripts/compare_reachability.py`, `scripts/compare_flow_logs.py`) | 기존 Phase 8 전담 독립 검수; 준비·연계는 기존 요구사항 유지 | 승인된 read-only inventory와 관측 비교, drift 및 불일치 |

모든 항목의 공식 청산 상태는 기존 OPEN 유지. 위 표는 완료된 세부 기능과 잔여 구현을 구분하는 작업용 연결표이다. Phase 8 최종 계획서 작성 시 제품 기능 경로와 재현 명령·입력·기대 결과를 영역별 확정하며, 보안 검수는 `docs/CLOUDPATH_PHASE8_SECURITY_ACCEPTANCE.md`의 기존 승인 조건을 준수한다.

## 3. 이번 통합 구현

- `backend/iac/terraform_parser.py`: 순수 리터럴 함수 16종(range, contains, index, element, setunion, setintersection, setsubtract, alltrue, anytrue, join, split, lower, upper, min, max, sum). 정수·ASCII·명시 타입 및 기존 128개 컬렉션/트리·작업 제한 범위. 임의 provider ID 해석, 파일·환경·외부 통신 없음.
- `backend/iac/local_modules.py`: flatten/slice/chunklist/element/zipmap의 구조 변환에 opaque symbolic 주소 유지. unknown/민감 값, ID 비교·문자열 변환·ID 기반 인덱스/키 거부.
- 기존 단일 함수 검수에 더해 합성 Module의 중첩 반복과 실제 정적 분석 엔진의 허용/차단·반환 결과를 조합하여 검사. 공식 Terraform 실행 결과가 아닌 개발 회귀 증거.
- 기존 비지원 문법(소수/암묵 변환, 일부 혼합 타입, null, 빈 separator, 음수 element index, 일반 symbolic 연산)과 세션 admission을 완화하지 않는다. 실제 Provider/HCL parser 실측 및 전체 사용자 회귀는 별도.
- HashiCorp 함수 문서 근거: https://developer.hashicorp.com/terraform/language/functions . 공식 실행 교차 검증은 이번 신규 기능에 대해 미수행.

## 4. 검수 결과 및 제한

신규 129 PASS, 관련 집중 1,209 PASS(신규 포함), 기존 실제 HCL 의존 11개 선택 제외, JS 237 PASS. 동일 제작 환경 수집 8,010→8,139, 기존 ID 유실 0. 전체 Python 사용자 회귀·기존 14식 고정 비교 및 target 해시 확인 대기. 신규 통합 기능의 공식 Terraform 결과 비교 및 Phase 8 검수 미수행.

개발 패치 적용 성공은 위 표 전체의 구현 종료 또는 제품 출시 승인과 다르다. 현재 H2 종료 판정은 아직 미충족.


## H2g.1ae — 주소 생성·반복 조합·정확한 참조 선택 통합

- H2g.1ad 사용자 검수: Python 8010→8139, JS237, 고정 provider-free 표현식 14/14 MATCH, 기존 원시 ID 유실 0, 24417/24417 단계별 PASS, 보고서 SHA 8/8, 복원 소스 931/931 SHA 일치. 회귀 59.44→63.37초.
- H2D-R02/R03: canonical CIDR 주소 생성(cidrhost, cidrnetmask, cidrsubnets), ASCII 문자열 선택 및 접두/접미 처리 6종, 목록 기반 setproduct 및 matchkeys. matchkeys는 알려진 키만 비교하고 symbolic 참조의 원래 ID와 목록 순서를 유지. 실제 ID·미확정·민감 값의 비교 및 변환 금지.
- 생성된 주소 및 논리 참조를 로컬/중첩 Module의 EC2 정적 요청·반환 분석에 연결한 합성 테스트 4개 포함. 실제 IP 할당, AWS 접속 또는 패킷 송신 없음. 주소 계산 결과는 AWS 예약 IP 및 실제 할당 가능성에 대한 보증이 아니다. 기존 session admission 변경 없음.
- 기존 지원 계약 유지: strict network prefix, CIDR host offset 범위, cidrsubnets 양의 newbits 1~32 및 기존 작업 제한, 목록 product(집합 결과·암묵 변환 미지원), homogeneous primitive keys, ASCII 문자열, 외부 및 Provider 함수 금지. IPv6 주소 계산은 실제 IPv6 통신 엔진 지원과 다름.
- 공식 함수 명세 근거: https://developer.hashicorp.com/terraform/language/functions/cidrhost ; https://developer.hashicorp.com/terraform/language/functions/cidrnetmask ; https://developer.hashicorp.com/terraform/language/functions/cidrsubnets ; https://developer.hashicorp.com/terraform/language/functions/setproduct ; https://developer.hashicorp.com/terraform/language/functions/matchkeys ; https://developer.hashicorp.com/terraform/language/functions . 신규 공식 실행 비교 미수행.
- 신규 99/99 PASS, 확대 집중 1825 PASS (신규 포함, 기존 actual_hcl/real_hcl/real_parser 이름 기반 33개 선택 제외; 첫 확대 실행에서 parser 부재 실패 8건 확인), JS237 PASS. 동일 로컬 수집 8139→8238, 기존 ID 유실 0. 사용자 전체 회귀 및 적용 전후 무결성 검수 대기.
- H2 필수 종료: 아직 미충족. H2D/H2E 및 CP-PRED 기존 필수 요구사항, H3/H4 기존 연계 책임, Phase8 실측 및 최종 청산 유지. 실제 AWS DENIED, 출시 PENDING.

### 추가 Phase 8 검수 진입점 (H2D-R02/R03, CP-PRED-01 연계 입력)

`tests/test_h2g_address_generation.py`: 정상/경계/오류 주소 계산, 반복 조합, literal key selection, symbolic selection, 민감 입력 및 합성 Module 통신 결과. Phase 8 검수 계획에는 동일 HCL fixture에서 Terraform 독립 output과 주소·조합·선택 결과 비교, 선택된 리소스 주소·정적 요청 및 반환 검수, 미지원/미확정 처리 및 실제 할당과의 구분을 포함한다. 현재 파일은 합성 개발 시험이며 독립 공식 실행 또는 실제 AWS 증거가 아니다.


## H2g.1af — 확정 리터럴 조건 및 반복 필터 통합

- H2g.1ae 사용자 검수: Python 8139→8238, JS237, 보고서 SHA 8/8, 기존 ID 유실 0, 24714/24714 단계별 PASS, 복원 소스 932/932 SHA 일치. 고정 provider-free 표현식 14/14 MATCH. 보고서 SHA-256 `13d714216f47c83dcf8c37260325ab4bb1987e1c44c6c4ccb71edd9040d91df0`.
- H2D-R02/R03 및 CP-DEBT-001: bool 논리, 동종 primitive equality, 정수 비교, 양의 divisor 및 음이 아닌 dividend의 remainder, 동일 primitive 타입의 양쪽 확정 조건식. Terraform 공식 연산자 우선순위 반영. 반복 필터 및 값 생성 합성 root scope 검수.
- 신규 68 PASS. 확대 집중 1366 PASS / 기존 실제 HCL 의존 17 FAIL(ModuleNotFoundError hcl2). JS237 PASS. 동일 환경 전체 수집 8238→8306, 기존 ID 유실 0. 전체 사용자 회귀 및 기존 공식 14식 검수 대기.
- 검수 진입점: `tests/test_h2g_literal_predicates.py`. Phase 8 독립 Terraform 실행 비교에는 우선순위, 동종/이종 타입, 조건부 count/for, 오류·미확정·민감 입력, 생성 결과 비교를 포함. 신규 공식 실행 비교 미수행.
- 일반 symbolic 조건식, lazy/unknown 처리, division, 음수 remainder, 복합/암묵 타입 통합, 실제 HCL 파서 검수 및 공통 모델은 잔여. 미확정/민감·실제 리소스 ID 비교 및 세션 admission 완화 없음.
- 공식 문서: https://developer.hashicorp.com/terraform/language/expressions/operators ; https://developer.hashicorp.com/terraform/language/expressions/conditionals .
- 부채: 001의 주소 생성·참조 선택은 1ae 사용자 회귀 완료, 1af 조건/필터는 적용 대기. 007 입력 증거 기반 보강은 기존 유지, 공통 모델 구현 완료 아님. 003/013 핵심 엔진 구현 완료·통합 잔여, 014 Phase8 중심. 공식 OPEN10/PARTIAL7/VERIFIED0/DEFERRED0, 전체 부채 구현 완료0. H2 종료 미충족, 실제 AWS DENIED, 출시 PENDING.


## H2g.1ag — H2 잔여 통합 패치 A (구조적 조건·참조 선택 및 명시 null)

- H2g.1af 사용자 검수 확정: Python 8306, JS237, 고정 Terraform 표현식 14/14 MATCH, 보고서 SHA 8/8, 기존 ID 유실 0, 24918/24918 단계별 PASS. 복원 관리 소스 933/933 SHA 일치. 보고서 SHA-256 `b0c824a589e93656de5e23165ff99b417e317c2d08c868b5b583d0b0cb99037c`. 실제 사용자 PC에서 새로 export한 소스가 아닌 검증된 복원본이며 Git 원격 미검증.
- H2D-R02/R03, CP-DEBT-001: 확정 bool 조건의 양쪽 분기를 독립 평가하고 exact primitive/tuple/object 형태가 같은 경우 선택. 로컬 Module의 opaque ID 참조, 동일 형태 복합 출력, 그룹화된 선택 후 속성/인덱스/splat, 반복 필터의 확정 loop key/index와 scalar predicate, 반복 결과 후속 traversal. 리터럴 root 조건식의 exact composite 선택, 명시적으로 제공된 Python null과 nullable=false인 유효 기본값(루트 override 및 자식 입력)만 연결. 실제 HCL null 직렬화 형태 전수 검증 아님.
- 합성 모듈의 정책 소속 선택을 정적 SG 요청 허용/차단과 응답 PASS, 민감/미확정/잘못된 분기 및 ID 비교 시 세션 제한, NACL 포트 기본값으로 연결. 원본 비변경. Terraform 전체 엔진 재구현, 실제 ID 값 연산, 미확정 분기 은폐, 외부 함수/통신/Provider 호출 및 admission 완화 없음.
- 제작 환경 신규 84/84 PASS, JS237/237 PASS. 전체 실행 전 7767 PASS / 474 FAIL / 17 SKIP / 48 ERROR, 후 7851 PASS / 474 FAIL / 17 SKIP / 48 ERROR. 동일 제작 환경 기존 8306개 수집 ID 및 관측 단계 결과 변동 0; 신규 84개 setup/call/teardown 252/252 PASS. 기존 실패는 hcl2 부재 및 권한/역할 등 환경 차이가 포함되어 전체 무실패는 아님. 사용자와 제작 환경 사이 hashed node ID 52개씩 상이(원인 미확정); 동일 환경 전후 비교만 인증. 실제 사용자 ID 8306개는 적용 전후 별도 exact gate로 유지. 기존 `true ? [1] : [2]` 테스트 ID와 검증을 보존하면서, 기존 미지원 단언 1건을 새 지원 결과 단언으로 명시 변경.
- 사용자 WSL 적용 목표 Python 8390 / JS237 / 934개 관리 해시 / 기존 고정 14식 MATCH. 전체 전후 회귀와 기존 ID 보존/신규 ID 84개/원본 plan 해시 및 실패 롤백 유지. 신규 표현식 공식 Terraform 실행 비교, 실제 HCL parser, 실제 AWS 및 Phase8 검수 미수행.
- 잔여: 런타임 미확정/민감 참조 처리, 분기 타입 암묵 통합/복합 변환, 일반 null/optional 및 legacy/잔여 반복 표현식, Provider/data source/비활성 선언의 의미론 및 실제 정책 연계 중 필수 범위는 후속 통합 검토. 지원하지 않는 기능을 구현 완료/제외로 바꾸지 않음. H3/H4 책임, H2D/H2E/CP-PRED 및 보안 계약 유지. H2 종료 미충족, 실제 AWS DENIED, 출시 PENDING.

### Phase 8 검수 진입점

`tests/test_h2g_integrated_a.py`와 보존된 `tests/test_h2g_literal_predicates.py`의 조건식·반복·명시 null fixture를 원본 Terraform HCL/Plan으로 독립 실행 비교할 수 있도록 Phase8 계획에 연결한다. 정확한 선택 주소, SG 소속, 요청/응답 차단 및 NACL 포트 기대값을 검수한다. 실제 HCL parser 및 새 공식 output 증거는 미수행이며, 합성 test만으로 완료 승인하지 않는다.
