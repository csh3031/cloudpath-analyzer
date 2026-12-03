# Phase 7-H2d.6 — 로컬 Module 통합 청산 검수

2026-11-30 / 검수 후보. H2d.5c.2 사용자 보고서: Python 3533, JS 171, topology 5, focus 800, SHA 535, exit 0. 보고서 2/2 및 적용 패키지 11/11 해시, 보고서 내 콘솔 해시 및 스크립트 전후 SHA, 보유 소스 535/535 대조 완료. 사용자 로그는 독립 출시 승인 또는 실제 AWS 증명이 아니다.

## 검수 범위

제품 실행 코드 변경 없이 H2d의 기존 기능을 조합한 회귀 계약을 추가한다. `tests/test_module_integration_clearance.py`: 20개 parser-shaped 합성 사례(실제 HCL 파서를 대신하지 않음).

| 영역 | 현재 구현 증거 | 통합 검수 / 제한 |
|---|---|---|
| 로컬/중첩 Module, 주소 및 참조 | test_local_modules.py, test_module_session.py | 동일 이름의 인스턴스 분리, 요청/반환 경로, 설정 그래프는 패킷 경로 아님 |
| count/for_each, 복합 I/O, 변수 | test_repeated_modules.py, test_composite_modules.py, test_module_residual.py | count/Map 및 중첩 인스턴스 조합, 정확한 참조; 타입 자동 변환 등 잔여 |
| Splat, for, locals, 구조 함수 | test_module_splat.py, test_symbolic_module_for.py, test_symbolic_module_functions.py | count full splat 또는 Map의 복합 output, 단일 for, concat, locals, 인덱스의 연쇄 처리 |
| 비활성 선언 | test_empty_module_declaration.py, test_empty_module_tree.py | 정적 무리소스 트리 공존, 인스턴스/출력 미생성; 리소스 포함 선언 제한 |
| 통합 정상·차단 | test_combined_active_inactive_and_policy (8개) | SG 허용/차단, 정확한 RT, 조건부 반환, 원본 불변 및 endpoint 주소 |
| 통합 제한 | test_combined_restriction (12개) | 범위 초과 인덱스, 비활성 인스턴스 참조, 리소스 포함 선언, 원격 소스, 순환 및 누락 locals에 대한 분석 제한 |

## 남은 필수 청산 대장

다음은 기존 V1 범위를 변경하지 않는 개발/검증 의존 관계다. 구현 미완료를 UNKNOWN이나 지원 제외로 대체하지 않는다. 아래 모든 항목 OPEN이며 해당 항목의 대표 지원 프로파일/정확한 경계/합성 및 실제 파서 증거를 검수한 후 상태를 변경한다. 원격 Module만 기존 사용자 승인에 따라 V1 미지원이다.

| ID | 잔여 항목 | 후속 작업 및 청산 증거 |
|---|---|---|
| H2D-R01 | 리소스 포함 비활성 Module의 Provider 스키마와 표현식 유효성 | H2d 후속 구현: 오프라인 지원 스키마 및 선언 검증 계약 설계, 정확한 스키마 버전/출처 및 미지원 진단; 유효/무효 선언과 활성 정책 공존 회귀. H2g 공식 결과 교차 검증 필요. |
| H2D-R02 | 일반 symbolic 연산, 복합 반복 인덱스와 함수 인자 | H2d 후속 구현: 참조 ID의 의미를 보존할 수 있는 표현식과 실제 ID 의존 연산 구분, 순환/미확정/민감/잘못된 스코프 및 자료형 시험. |
| H2D-R03 | 중첩/빈 for, 중첩/legacy splat, 복합 타입 변환 및 optional | H2d 후속 구현: 대표 로컬 IaC와 공식 의미론 기준으로 지원 범위 구현 및 사용자 승인 없이 필수 항목 제외 금지. 실제 HCL과 합성 교차 회귀. |
| H2D-R04 | 중첩/빈 dynamic 및 provider alias/data source | H2 후속 구현: provider별 출처 및 미확정 값, 정책 블록 전개, 잘못된 소속의 분석 제한. H2e/H2g 증거 연계 필요. |
| H2D-R05 | HCL/Plan/CLI 공통 주소·정규화 및 교차 검증 | H2e~g/H3/H4 기존 필수 범위 유지. 동일 대표 IaC의 입력별 주소/정책/미확정 결과 일치, CLI 없이 웹에서 통합 검수. |

H2e의 Plan JSON 입력 정규화는 R01/R04/R05에 필요한 증거 경로를 마련하는 후속 개발이지 위 항목의 청산이 아니다. H2d 전체 청산은 OPEN으로 유지하고, 기능 구현 후 공식 Terraform 결과와 비교할 때도 Analyzer 내 Terraform/provider 실행·원격 조회를 허용하지 않는다. 기존 보안 계약과 별도의 사용자 승인 아래 준비된 오프라인 증거만 사용한다. 실제 AWS/브라우저/OS/보안 실측 및 Phase 8 승인 미완료.

## 검수 및 승인 상태

- 사용자 H2d.5c.2 검수 정상(보고서 기록).
- 신규 통합 합성 20 PASS; 집중 761 PASS / 59 실패(모두 hcl2 미설치); 전체 3553 수집, 전체 실행 미수행. JS 171 PASS, topology 5 PASS.
- 사용자 목표: Python 3553, 집중 820, JS 171, topology 5. 사용자 전체 회귀와 변경 후 manifest 검증 대기.
- CP-DEBT-001 OPEN, 기존 10 OPEN/7 PARTIAL, 파일럿 RTM 129 OPEN 유지. 기존 G5e.3 증거 보존, Phase 8 및 출시 승인 PENDING.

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

## H2g.1k — bounded corrections after official expression comparison

H2g.1j user report (Terraform 1.17.1, fixed provider-free fixture, 901 source hashes matched) recorded 7 MATCH / 0 DIFFERENT / 7 ANALYZER_UNRESOLVED. The official artifact provenance was not independently verified. H2g.1k adds literal object arguments for bounded lookup/merge, empty identity-list comprehensions, bounded nested comprehensions, canonical integer-string conversion to number, dropping validated extra literal object fields and explicit null substitution only for declared non-null optional defaults. Existing unsupported expressions, sensitive values, unverified defaults, unsafe functions and invalid types remain restricted. Five historical rejection cases now assert their supported values with unchanged parameter IDs; the invalid-default override case retains its negative contract with an actually invalid typed default.

User acceptance requires the original fixed plan SHA-256, all 14 expression results exactly matching, full pre/post regression with unchanged prior IDs, and snapshot verification. This is not full Terraform language support, provider validation or debt clearance.

H2g.1k V2: user V1 evidence 14/14 official expression matches; target Python 7360 passed / 1 failed (historical test_module_residual.py::test_restricted_composite[extra]); rollback PASS. Updated the existing test to assert exact projection and input immutability, retaining ID. Other negative cases unchanged. No runtime change from V1; user acceptance still requires full prior/target and official comparison gates.


## H2g.1l — bounded nested full-splat projections

H2g.1k V2 user report: 7322 to 7361 Python, JS237, 44049/44049 phase records, prior IDs retained, ZIP 8/8, snapshot 902 reported; fixed provider-free Terraform 1.17.1 expression comparison 14/14, independently unverified provenance. Reconstructed baseline 902/902. H2D-R03 and H2E-R02 partial: up to three full splat steps over known nonempty lists, preserve shape and exact symbolic identity, no implicit flattening or scalar wrapping; old unknown, legacy dot-splat, empty module declaration, map/set and sensitive restrictions remain. Existing tree and work bounds retained; recursive selection depth explicitly bounded. New synthetic 17 passed; focused 327 passed, 8 actual-HCL-dependent cases deselected (first run 327 passed/1 dependency failure/6 deselected); JS237. New actual HCL nested-splat case awaits user environment. Full collection 7379. No complete debt clearance; official 14-case gate retained for regression, not new nested-splat official evidence. No AWS or provider invocation; release PENDING; live DENIED.


## H2g.1m — static nested declaration evidence

- H2g.1l user evidence: Python 7361 -> 7379, JS 237, original official expression fixture 14/14, ZIP 8/8, 44220/44220 phase records, no lost test IDs; 903 source hashes independently matched against the reconstructed baseline.
- H2D-R01/R04: inspect visible nested block expressions against supplied schema, respecting single/group/list/set/map shape, required/unknown/computed-only fields and bounded recursion. Do not disclose values, evaluate expressions or change session admission. Configuration JSON omits dynamic block expressions: absence or empty visible block list cannot establish completeness, provider cardinality, or validity. Existing nested semantics warning retained. Source: https://developer.hashicorp.com/terraform/internals/json-format ; https://developer.hashicorp.com/terraform/cli/commands/providers/schema .
- Local schema audit 54 PASS including 19 new synthetic cases, JS237 PASS, full collection 7398. No HCL parser; full Python and original 14-case comparison require user execution. Actual provider schema/plan provenance, inactive HCL admission, dynamic expansion, provider/account identity and provider validators remain unverified. No debt closed. Actual AWS DENIED; release PENDING.


## H2g.1n — bounded nested and empty HCL Dynamic declaration evidence

- H2g.1m user report: 7398 Python, 237 JS, 14/14 fixed provider-free expression comparison, 904 hashes reconstructed. H2g.1n adds shared dynamic syntax parsing, schema-guided nested occurrence counts, iterator scoping and structural inspection of inactive local resource declarations. Does not create inactive instances or expand general repeated resources; no change to admission for unsupported policy semantics. Empty templates are structurally checked, not provider-validated. Offline HCL evidence CLI requires explicitly supplied HCL and schema, never calls Terraform or AWS. Schema provenance, alias binding, value validation, labeled/map blocks and general dynamic semantics remain unverified.
- 47 new IDs, 44 local synthetic passes, 3 actual-HCL tests pending; focused 481 PASS, 29 deselected, JS237 PASS. Local collection 7398 to 7445, no prior local ID loss; 52 prior IDs differ from user environment. Full local run incomplete with failures; privileged storage denial reproduced on both baseline and target; HCL dependency absent. Exact user prior IDs, full before/after regression, original official expression comparison, and 907 target hashes required. No debt closed; actual AWS DENIED; release PENDING.


## H2g.1o — root HCL/Plan provider binding declaration evidence

- H2g.1n user regression verified: 7445 Python / 237 JS / 14 fixed provider-free comparisons / 907 managed snapshot hashes reconstructed. H2g.1o adds separate root HCL/Plan/schema evidence comparison of explicitly declared canonical AWS source, default or aliased bindings, data-source declaration addresses, ambiguity/missing evidence and module scope gaps. HCL resource and data declaration identities are distinct. Plan schema findings are separate from binding comparison. Alias match is not account/region, provider configuration, provider version, value or validity verification. Data source values never observed or used; no policy or admission changes. Root HCL scope only, no module provider inheritance/remapping, no automatic source discovery, no arbitrary provider local names, no actual provider validation. No cross-input completeness assertion. CLI accepts explicit same-directory HCL and JSON Plan/schema, rejects override files and duplicate input paths; output omits expression values and opaque keys.
- Local new 28 PASS, focused 126 PASS / 4 deselected (actual HCL), JS237 PASS. Local collection 7445 to 7474 with 29 added and zero prior ID loss. One new actual HCL test and full user regression pending; local parser dependency absent. No full local regression rerun. Official 14 expression fixture remains unrelated to provider binding semantics. H2D-R01/R04/R05 and all debt remain open; actual AWS DENIED; release PENDING.


## H2g.1p — local Module provider binding and visible instance evidence

- H2g.1o user report 7474 Python / 237 JS / 14 fixed provider-free expressions / 910 reconstructed target hashes. Separate project HCL/Plan/schema audit traverses only explicitly supplied local module directories, compares canonical AWS default inheritance and alias remapping across scopes; no alias auto-inheritance, no remote source discovery or legacy child provider support. Missing/recursive/unsupported sources or differing supplied Plan source remain not comparable. Plan provider keys remain opaque; only unambiguous root provider identity is compared. No account, region, version, provider validity, data source value or policy admission verification.
- Separately counts visible supported planned instance addresses grouped by declaration; no key values emitted, no expression evaluation, no inference of inactivity from missing instances. A literal-zero Plan declaration with visible instances is not comparable. Unsupported address grammar (including arbitrary escaped or punctuation-containing keys) is partial evidence, not guessed. HCL completeness, source authenticity, and instance coverage remain unverified. Explicit .tf inputs only, no override or symlink paths; no AWS calls or Terraform execution.
- References: https://developer.hashicorp.com/terraform/language/modules/develop/providers ; https://developer.hashicorp.com/terraform/language/meta-arguments/providers ; https://developer.hashicorp.com/terraform/internals/json-format .
- Local new 42 PASS, focused 168 PASS / 5 deselected actual HCL tests, JS237 PASS. Collection 7474 to 7517 with 43 new IDs and zero lost. One actual HCL new test and full user regression pending. Full local regression not rerun. Official 14 expression fixture is unrelated to provider binding semantics. All debt stays open; actual AWS DENIED; release PENDING.


## H2g.1q — optional integrated declaration / projection diagnostic

- H2g.1p user report: 7517 Python, JS237, 14 fixed provider-free expressions, 913 reconstructed hashes; 43 added IDs, none lost. Existing CLI `compare_terraform_inputs` accepts optional `--schema`, derives provider declaration evidence from the same supplied HCL and Plan bytes as the static loaders, preserves selected ZIP root and explicitly supplied local sources. Compares visible instance counts per declaration and exact HCL/Plan projected instance identity sets independently; counts alone do not establish identity. Unsupported addresses, schema/declaration gaps, unobserved data, inactive declarations, missing visible instances and Module source gaps retain a diagnostic restriction. Nested schema warning is retained; not a validation claim. If optional integrated session comparison is requested, gaps return NOT_COMPARABLE without invoking the existing comparison. Matching evidence merely permits the existing static comparison to apply its unchanged restrictions. Existing CLI behavior without schema and regular Packet Trace admission are unchanged.
- No complete input coverage, Terraform validation, provider package provenance, effective policy equivalence, account/region verification, or actual AWS evidence. Declaration addresses and existing comparison addresses are emitted; no provider keys, expression values or credentials. CLI only; web integration is still required. Synthetic parser-shaped tests include existing engine invocation; actual HCL parsing and full user regression still required. First expanded test run 171 PASS / one existing HCL dependency failure / one deselected; rerun 171 PASS / two existing HCL deselected. New 19 PASS, JS237, same-environment collection 7517 to 7536, zero lost. No debt closed, release PENDING, live DENIED.


## H2g.1r — local web declaration comparison

- H2g.1q user report: 7536 Python, JS237, 14 fixed provider-free expressions, 915 reconstructed hashes; 19 added IDs, none lost; 22608 exact phase records. H2g.1r exposes HCL/Plan/Schema diagnostics on `/iac-compare`, separate from current topology and regular Packet Trace. Explicit user-selected HCL or ZIP, Plan and schema; existing 8 MiB request limit, bounded aggregate base64 (approximately 5 MiB raw), existing per-file/ZIP validators and strict JSON, existing local Host/Origin/token guard. Plan is parsed as Plan, not AWS inventory. Invalid input gets generic error; no file write, Terraform/provider invocation or network request outside local app. No session verdict or admission change. Frontend renders text only and invalidates results after input changes, verifies local context/token before displaying, clears file inputs and result on request. This does not guarantee erasure from browser memory.
- Tests: local 15 new PASS, one new actual HCL case unrun due to missing parser; focused 139 PASS / 4 HCL-dependent cases deselected (first attempt 139 PASS / 1 existing missing dependency failure / 3 deselected); existing JS237 PASS, new JS syntax check PASS; collection 7536 to 7552, no prior local ID loss. HTTP guard, input-role rejection, status limitations and unchanged app context checked. Full user regression and Windows Native browser interaction remain pending; real Terraform Provider artifact comparison and provenance are not established. No debt closed, release PENDING, live DENIED.


## H2g.1aa — 확정 컬렉션 함수 및 구조적 symbolic 순서 변환

- H2g.1z 사용자 보고서: Python 7764→7813, JS237, 14/14 고정 provider-free 비교, 원시 ID 유실 0, 23439/23439 phase records, ZIP SHA 8/8, 복원 소스 926/926 해시 일치.
- H2D-R02/R03: literal keys/values/sort/reverse/distinct/concat 추가. 정확한 자료형의 확정 값 및 제한된 컬렉션 크기만 지원. keys/values의 ASCII 키 정렬, ASCII 문자열 sort, homogeneous primitive values/reverse/distinct/concat; 자료형 암묵 변환, 중첩 컬렉션 연산 및 Unicode 정규화는 미지원. 구조적 symbolic reverse는 알려진 목록 순서만 변경하고 ID 값은 해석하거나 비교하지 않는다. symbolic sort/distinct 및 미확정·민감·외부 함수는 기존 제한 유지. 원본 변경 및 session admission 변경 없음.
- 참고: https://developer.hashicorp.com/terraform/language/functions/keys ; https://developer.hashicorp.com/terraform/language/functions/values ; https://developer.hashicorp.com/terraform/language/functions/sort ; https://developer.hashicorp.com/terraform/language/functions/reverse ; https://developer.hashicorp.com/terraform/language/functions . 공식 실행 비교는 아직 미수행.
- 신규 56 PASS, 집중 383 PASS (기존 실제 HCL 의존 8개는 hcl2 부재로 실패 후 정확히 제외), JS237 PASS, 수집 7813→7869 기존 로컬 ID 유실 0. 사용자 전체 회귀 및 기존 14식 고정 증거 비교 대기.
- 일반 symbolic 연산/함수 의미론, legacy splat, Provider 의미론, H2D/H2E 필수 잔여 및 H3/H4 연계 유지. Phase8 실측 및 최종 청산 분리. 실제 AWS DENIED, 출시 PENDING, 기술부채 전체 최종 청산 0/17.


## H2g.1ab — 명시적 타입 변환 지원 범위 확대

- H2g.1aa 사용자 검수: Python 7813→7869, JS237, 14/14 기존 고정 provider-free 표현식, 원시 ID 유실 0, 23607/23607 target phase records, ZIP SHA 8/8, 복원 소스 927/927.
- H2D-R02/R03: 확정 리터럴 tostring/tonumber/tobool/tolist/tomap 추가. 정수 범위 및 canonical decimal 문자열, 정확한 bool 문자열, primitive homogeneous list/map 및 명시 문자열이 있는 경우에만 혼합 primitive string 통일. null, float, exponent, noncanonical number, unordered set-to-list, nested type inference, 미확정·민감·실제 ID 연산은 제한 유지. 기존 선언 지원 범위 외 session admission 정책 변경 없음.
- 공식 문서: https://developer.hashicorp.com/terraform/language/functions/tostring ; https://developer.hashicorp.com/terraform/language/functions/tonumber ; https://developer.hashicorp.com/terraform/language/functions/tobool ; https://developer.hashicorp.com/terraform/language/functions/tolist ; https://developer.hashicorp.com/terraform/language/functions/tomap . 신규 공식 Terraform 실행 비교는 미수행.
- 신규71 PASS, 집중454 PASS (기존 실제 HCL 의존 8개는 hcl2 부재로 실패 후 정확히 제외), JS237 PASS, 수집7869→7940, 이전 로컬 ID 유실0. 로컬과 사용자 기존 ID 52개씩 차이; 정확한 사용자 ID 및 전체 전후 회귀는 적용 시 검증.
- 일반 symbolic, 복합 타입·legacy splat 및 H2D/H2E/H3/H4 잔여 유지. Phase8 실측 및 최종 청산 분리. 실제 AWS DENIED, 출시 PENDING, 기술부채 최종 청산0/17.


## H2g.1ac — 제한된 컬렉션 전개·재구성

- H2g.1ab 사용자 보고서: Python 7869→7940, JS237, 기존 고정 provider-free 14 MATCH, ZIP SHA 8/8, setup/call/teardown 23820/23820, 기존 원시 ID 유실 0, 복원본 928/928 SHA 일치. 보고서 SHA-256: 03566ae3a88e90215d3613e07ba64621150dca7f641b4aae6bac60b8a2ff3c36.
- H2D-R02/R03: 확정 리터럴 flatten(직접 중첩 list만 전개, map 내부 list 유지, 직접 Set leaf 제한), zipmap(문자열 key, 동일 길이, homogeneous primitive values, 중복 key 마지막 값), compact(문자열의 빈 값만 제거; null 미지원), slice(범위 검증된 양의/0 정수 index), chunklist(양의 정수 size와 동종 primitive). 기존 최대 collection/tree/정수 제한 및 전체 operand 검증 유지. 외부 함수, 미확정·민감·실제 ID 연산, 자료형 암묵 변환은 계속 제한. Session admission 변경 없음.
- 공식 문서: https://developer.hashicorp.com/terraform/language/functions/flatten ; https://developer.hashicorp.com/terraform/language/functions/zipmap ; https://developer.hashicorp.com/terraform/language/functions/compact ; https://developer.hashicorp.com/terraform/language/functions/slice ; https://developer.hashicorp.com/terraform/language/functions/chunklist . 신규 함수 공식 Terraform 실행 비교 미수행.
- 제작 환경 신규 70 PASS(집중 524 PASS에 포함), JS237 PASS, 기존 HCL 의존 8개 제외, 전체 수집 7940→8010 기존 로컬 ID 유실 0. 전체 사용자 회귀 및 기존 14식 비교 대기. 기존 17개 부채와 H2D-R01~05/H2E-R01~05, CP-PRED-01~05 완료 조건 유지. 실제 AWS DENIED, 출시 PENDING.


## H2g.1ad — 통합 개발 및 Phase 8 검수 준비

- H2g.1ac 사용자 검수: Python 8010, JS237, 14식 MATCH, 929 해시 복원 확인, 원시 단계 24030/24030 및 기존 ID 유실 0.
- 연관 기능 통합 패치: 리터럴 생성/조건/집합/문자열/정수 함수 16종, opaque symbolic 구조 함수 5종 및 Module 정적 세션 연계 시험. 신규129, 집중1209, JS237, 기존 HCL 의존11 제외, 로컬 수집8010→8139, 기존 ID 유실0. 전체 사용자 회귀 대기.
- `PROJECT_VISION.md` 사용자 결정 및 `docs/PHASE_7_H2_VERIFICATION_READINESS.md`에 H2D/H2E/CP-PRED의 구현 증거·잔여 구현·Phase8 검수 항목 연결. 구현 완료와 최종 청산을 구분하며 실측을 H2 종료 선행조건으로 강제하지 않음. 미구현 필수 기능은 계속 추적. H2 종료 및 모든 부채 청산 미선언. 실제 AWS DENIED, 출시 PENDING.


## H2g.1ae — 주소 생성·반복 조합·정확한 참조 선택 통합

- H2g.1ad 사용자 검수: Python 8010→8139, JS237, 고정 provider-free 표현식 14/14 MATCH, 기존 원시 ID 유실 0, 24417/24417 단계별 PASS, 보고서 SHA 8/8, 복원 소스 931/931 SHA 일치. 회귀 59.44→63.37초.
- H2D-R02/R03: canonical CIDR 주소 생성(cidrhost, cidrnetmask, cidrsubnets), ASCII 문자열 선택 및 접두/접미 처리 6종, 목록 기반 setproduct 및 matchkeys. matchkeys는 알려진 키만 비교하고 symbolic 참조의 원래 ID와 목록 순서를 유지. 실제 ID·미확정·민감 값의 비교 및 변환 금지.
- 생성된 주소 및 논리 참조를 로컬/중첩 Module의 EC2 정적 요청·반환 분석에 연결한 합성 테스트 4개 포함. 실제 IP 할당, AWS 접속 또는 패킷 송신 없음. 주소 계산 결과는 AWS 예약 IP 및 실제 할당 가능성에 대한 보증이 아니다. 기존 session admission 변경 없음.
- 기존 지원 계약 유지: strict network prefix, CIDR host offset 범위, cidrsubnets 양의 newbits 1~32 및 기존 작업 제한, 목록 product(집합 결과·암묵 변환 미지원), homogeneous primitive keys, ASCII 문자열, 외부 및 Provider 함수 금지. IPv6 주소 계산은 실제 IPv6 통신 엔진 지원과 다름.
- 공식 함수 명세 근거: https://developer.hashicorp.com/terraform/language/functions/cidrhost ; https://developer.hashicorp.com/terraform/language/functions/cidrnetmask ; https://developer.hashicorp.com/terraform/language/functions/cidrsubnets ; https://developer.hashicorp.com/terraform/language/functions/setproduct ; https://developer.hashicorp.com/terraform/language/functions/matchkeys ; https://developer.hashicorp.com/terraform/language/functions . 신규 공식 실행 비교 미수행.
- 신규 99/99 PASS, 확대 집중 1825 PASS (신규 포함, 기존 actual_hcl/real_hcl/real_parser 이름 기반 33개 선택 제외; 첫 확대 실행에서 parser 부재 실패 8건 확인), JS237 PASS. 동일 로컬 수집 8139→8238, 기존 ID 유실 0. 사용자 전체 회귀 및 적용 전후 무결성 검수 대기.
- H2 필수 종료: 아직 미충족. H2D/H2E 및 CP-PRED 기존 필수 요구사항, H3/H4 기존 연계 책임, Phase8 실측 및 최종 청산 유지. 실제 AWS DENIED, 출시 PENDING.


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
