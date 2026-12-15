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


## H2g.1ah — H2 통합 패치 B (비활성 선언·Provider/Data Source·정책 투영 증거 보강)

- H2g.1ag 사용자 검수 확정: Python 8390 / JS237 / 고정 Terraform 표현식 14/14 MATCH / 관리 소스 934개. 보고서 SHA 8/8, 25170/25170 phase PASS, Git push 로그 main=origin/main=68d8c40. 보고서 SHA-256 `ad1859717c8a09b592dee540a9a5251c9afbc0b408cb92b5305928f1f3083500`. 제작 환경에서 934개 소스 해시를 재검증한 복원본이며 원격 저장소 자체에 접근하거나 사용자 PC 원본을 새로 export한 것은 아니다.
- H2D-R01/R04/R05: HCL 비활성 Module/Resource/Data Source의 literal zero를 Plan과 독립적으로 추적하고, 공급된 schema에 대해 static template 필드(필수, 알 수 없는 필드, computed-only, dynamic 선언 구조)를 검사한다. 비활성 인스턴스를 생성하거나 데이터 조회하지 않는다. HCL zero와 실제 visible 인스턴스 모순, 제공된 Plan 인스턴스의 mode/type/name/provider 일관성 및 관리 인스턴스 주소 집합과 Plan 투영 집합 차이를 탐지한다. 기존 provider alias 비교 결과와 template 검증 결과를 분리하며, 통합 비교의 직접 세션 비교 진입점에서 증거 부족을 제한한다. 실제 계정/리전·provider package·표현식·schema 출처 인증은 미검증이다.
- Root/활성 Module에서 0개로 확장된 관리 리소스의 구조 결함 및 명시 Provider 미모델링 진단을 보존한다. 비활성 Module의 data 선언 중복/모양/비 AWS/Provider 참조/반복·dynamic 구조 오류를 검사하며 schema가 제공되지 않은 입력의 기존 제한은 유지한다. 활성 data source 값 해석이나 Provider 실행/네트워크/파일/자격 증명 접근 없음.
- H2E-R01/R05: Plan inline SG/NACL/Route의 미모델링 non-null 필드 및 비지원 중첩 구조를 무시하여 허위 일치를 만드는 대신 전체 정책 필드를 UNRESOLVED_REFERENCE_OR_VALUE로 보존·제한한다. description은 비정책 메타데이터, 미모델링 null은 값 부재로 처리. 정책 효과 동등성·실제 통신 판정과 선언 증거 비교는 구분한다. 신규 필드 이름/값을 보고서에 추가 노출하지 않는다.
- 제작환경 신규 55/55 PASS (165/165 phase), JS237/237 PASS. 전체 전 7851 PASS / 474 FAIL / 17 SKIP / 48 ERROR, 후 7906 PASS / 474 FAIL / 17 SKIP / 48 ERROR. 기존 8390개 수집 ID 및 관측 phase 결과 변동 0, 신규 55개. 기존 환경 실패(hcl2 부재 및 root/권한/역할 차이 포함) 유지, 로컬/사용자 hashed ID 각 53개 차이 원인 미확정. 사용자 실제 기존 8390개 exact gate 별도 유지. 기존 합성 integrated comparison fixture 하나의 필수 HCL cidr_block 누락을 바로잡음(기존 test ID 유지). 신규 실제 HCL/Provider/AWS 실행 및 Native 브라우저 검수 미수행.
- 적용 목표 Python 8445 / JS237 / 관리 소스 935 / 원본 고정 14식 MATCH. 사용자 WSL 적용 전후 전체 회귀/기존 ID exact 보존/신규 55개/target 해시 및 실패 롤백을 강제. 신규 Provider·정책 의미론을 독립 Terraform 실행과 비교한 결과는 아니다.
- 잔여: 활성 Provider alias/remap 및 Data Source의 실효 분석 연계(명시적으로 제공된 검증 가능한 값/관계만), 일반 미확정/복합 변환/null 등 필수 표현식, 정책 선언의 잔여 지원 범위와 실제 공통 모델 연계는 아직 종료 판정하지 않는다. H2 통합 C에서 요구사항별 구현 누락 전수 점검 및 보완 범위를 확정한다. H2 필수 종료 NOT_READY, 실제 AWS DENIED, 출시 PENDING. H3/H4 책임, Phase 8 실측 및 모든 기존 출시 조건 유지.


## H2g.1ai — H2 통합 C (Provider 범위 및 Data Source 값 증거 보강)

- 기준 H2g.1ah 사용자 검수 확정: Python 8445 / JS237 / 고정 Terraform 표현식 14/14 MATCH / 관리 소스 935개. 보고서 SHA 8/8, 기존 ID 유실 0, 25335/25335 phase PASS, 롤백 불필요. 보고서 SHA-256 `fe2f61fe60746c84535c8f79631831c553213abed02410a2faef936fb0786f91`. 원본 인계 933개와 A/B 패치를 순차 재생한 복원본 935/935 SHA 일치. B에 대한 Git push 확인은 아직 미수행; 마지막 제공 Git 로그는 1ag `68d8c40`.
- H2D-R04/R05, CP-DEBT-001: 활성 선언의 Provider 일치와 별칭/기본 선언 범위, 보고서 내부 ordinal partition을 구분. 동일 alias라도 계정/region 실효 소속이 확정되었다고 주장하지 않으며 비교 세션 제한을 유지. Root HCL에서 여러 파일의 provider/required_providers 선언을 검사; 별칭, 비표준 공급자, 중복, profile/assume_role 등 미모델링 context, 비확정 region은 제한. Plan 단일 기본 provider의 명시 literal region 및 계획 리소스 region 간 모순/미모델링 설정을 제한. 구성에 나타나지 않는 data 인스턴스/변경 증거도 Plan 직접 세션 제한에 반영.
- 명시적으로 입력한 Plan의 VPC/Subnet/SG/관리형 Prefix List/Prefix List data source에 대해 기존 정확한 선언/인스턴스 walker와 schema를 재사용. `id`, `vpc_id`, `cidr_block`, `address_family` 등 고정 허용 필드의 제공값/조회 대기/unknown/민감/누락/불일치/메타데이터 부족/비지원 값 상태를 선언별 집계. no-op, 명시 change/after, 마스크 및 형식 일치 조건의 제공된 값만 SUPPLIED_PLAN_VALUE이며 실제 관측값 아님. 원본 값·반복 instance key·provider opaque key를 추가 출력하지 않고 data lookup, 외부 통신, 파일/자격증명 조회 및 관리 리소스 ID 대체 없음. 활성 data source의 실효 정책 관계 및 실제 계정/region 확인은 미구현. 직접 세션 허용 범위 확대 없음.
- 검수 진입점 `tests/test_h2g_integrated_c.py` 및 기존 선언 통합 CLI/웹(`scripts/compare_terraform_inputs.py`, `frontend/static/iac_comparison_viewer.html`). Phase 8 독립 검수: 동일 HCL/Plan/schema의 기본/별칭/다중 소속, 정적 선언 일치와 region 모순, data no-op/read/missing/mask/변경 모순, 원본 불변 및 민감 필드 비출력, 데이터 조회 없이 제한 판정. 실제 Provider/HCL parser/Windows Native/실제 AWS 실측은 아직 미수행.
- 제작환경 신규 56/56 PASS (168/168 phase), 집중 187 PASS(기존 실제 HCL 의존 1개 선택 제외), JS237/237 PASS. 동일 제작환경 전 7906 PASS / 474 FAIL / 17 SKIP / 48 ERROR, 후 7962 PASS / 474 FAIL / 17 SKIP / 48 ERROR. 기존 8445개 수집 ID 및 관측 phase 결과 변동 0, 신규 56. 로컬/사용자 hashed ID 각 53개 차이 원인 미확정; 사용자 환경 exact gate 유지. 기존 테스트 코드 변경 없음. 사용자 적용 목표 8501 / JS237 / 관리 소스 937개 / 고정 14식 MATCH, 전후 회귀 및 실패 롤백 유지.
- H2 종료 미충족: 활성 Provider alias/remap 및 data source 값의 검증 가능한 공통 관계/실효 분석 연계, 필수 복합 타입/null 및 일반 미확정 참조 처리, 필수 정책 입력 의미론의 잔여가 있음. 기존 H3/H4 책임·Phase 8 실제 검수·출시 게이트는 유지. 모든 Terraform 함수 지원, 임의 Provider 실행, 실제 계정·region 추정은 목표 아님. 이번 패치는 통합 C의 범위 중 증거·입력 검증 보강이며 H2 종료 선언 아님.


## H2g.1aj — H2 통합 D 수정 (자식 Module typed argument의 명시 null 처리)

- 확정 기준 1ai: 사용자 Python 8501 / JS237 / 고정 Terraform 비교 14/14 MATCH / 복원 소스 937/937 SHA 일치. 보고서 SHA-256 `15dad725697f92dedef65cf7cb354c32435cc6363c879f2b93162e08ac7bffd9`; 보고서 내부 8/8, Python 25503/25503 단계 PASS. 사용자 PC 새 export 및 원격 Git 독립 검증은 아님.
- 최초 D 후보의 암묵 primitive/composite 형 변환 확대로 비활성 Module 1, IAM 2, 기본값/override 2 등 기존 5건 충돌이 발견되어 배포하지 않음. 공통 `_var_value`/`_convert_composite_type` 변경과 기존 테스트 변경을 원복. 이전 후보의 신규 시험 수치는 현재 후보 검수에 가산하지 않음.
- 수정 구현: 기존 `direct`가 해결하지 못한 typed child Module dict/list 인자에서 실제 null leaf를 보존한 bounded tree를 구성한다. 다른 leaf는 기존 resolver에서 확정된 literal이어야 하며 기존 schema validator가 전체 입력을 검증한다. 지원된 명시 optional 기본값 및 기존 정규화 규칙만 사용하며, 기존 명시 tostring/tonumber 등과 조합할 수 있다. 미확정/민감/심볼릭 실제 ID/외부 함수의 null 대체, 일반 암묵 변환 확대, 일반 null 전파, optional 단일 인자, Provider/Data Source 실효 관계는 지원 완료로 처리하지 않는다. 기존 선언 default 검증, work/depth/collection 제한 유지.
- 검수: 신규 합성 41/41 PASS, 신규 단계 123/123 PASS, 결함 재현 포함 집중 50/50 PASS, JS237/237 PASS, 기존 테스트 소스 변경 0. 일반 사용자 제작 환경 12개 분할 회귀 8542 수집 / 8385 PASS / 157 FAIL / SKIP·ERROR 0. 이전 전체 기준 기록 8501 수집 / 8332 PASS / 169 FAIL 대비 기존 ID 유실 0, PASS→FAIL 0, FAIL→PASS 12; 그 12건은 기준선에서 현재 일반 사용자 조건으로 별도 재실행하여 12/12 PASS 확인. 이전 단일 전체 실행과 동일 조건의 전후 무실패 검수라고 주장하지 않는다. 기존 local/user hashed ID 각 53개 차이 원인 미확정.
- Phase 8 검수 진입점 `tests/test_h2g_integrated_d.py`: 명시 null과 문자열/미확정 값 구별, typed composite와 명시 변환, 허용/차단 및 응답 정책, 잘못된 선언·민감 값·심볼릭 참조 제한, 원본 비변경. 실제 HCL parser의 null 직렬화 및 신규 공식 Terraform 실행 대조는 미수행. 사용자 WSL 적용 전후 전체 무실패 회귀 및 8501개 prior exact hashed ID, 신규 41개, 원본 14식 및 해시 검증/실패 롤백 필수.
- H2D-R02/R03, H2E-R01과 CP-DEBT-001 구현 일부 진척; 002/007 연계 지원, 013 IAM 기존 계약 보존. H2 종료 NOT_READY, 실제 AWS DENIED, 출시 PENDING, 기존 H2D/H2E/CP-PRED 및 H3/H4/Phase 8 의무 유지.


## H2g.1ak — 통합 E (Plan 명시 변경값 일관성 및 typed 관계 투영)

- 확정 기준 1aj: 사용자 Python 8542 / JS237 / 고정 Terraform 비교 14/14 MATCH / 복원 관리 소스 938/938 SHA 일치. 보고서 SHA-256 `dc72ccf57db79704b5ca23e9372b27493f65582da3cb427d8c58c32808a6f7e4`, 내부 SHA 8/8, 이전 8501개 exact ID 보존, 25626/25626 실행 단계 PASS. 롤백 불필요. 사용자 PC에서 새로 export한 원본 또는 Git 원격 독립 검증은 아님.
- H2D-R05/H2E-R01/R02 및 CP-DEBT-001: `planned_values`와 명시적으로 제공된 `change.after`의 관리 리소스 ID 및 네트워크 허용 목록 필드가 충돌하면 해당 값을 미확정으로 보존한다. 형식/누락/타입/중첩 값 불일치를 포함하며 민감/unknown 마스크가 우선한다. 기존 legacy change.after 부재 입력의 계약은 유지하며, 부재를 검증된 일치라고 주장하지 않는다. 일치 확인은 JSON 값의 엄격한 구조적 비교(객체 키 순서 무관, 리스트 순서 유지, bool과 숫자 구별)로 보수적으로 제한한다.
- 실제 Plan 정규화에서 불일치 native ID를 관계 후보에서 제거하고 동일 ID 충돌을 제한하며, 공통 모델의 typed 직접 참조 및 제한된 prefix-list/ENI/NAT/instance 참조에서 대상 리소스 종류가 맞지 않을 경우 UNKNOWN으로 투영한다. 이후 topology/common relationship/정책 및 기존 static session gate에 반영한다. 정상 입력의 정적 요청/응답 판정과 원본 비변경을 검수했다. 외부 데이터 조회, 계정/region 실효 소속 추정, admission 완화, 실제 AWS 변경/패킷 송신 없음. provider alias 및 Data Source 실효 분석 연계 전체는 잔여.
- 개발 검수: 신규 37/37 PASS (111/111 phase), 확대 관련 회귀 전 3515 PASS/75 FAIL → 후 3552 PASS/75 FAIL, 실패 ID 변화 없음. 동일 일반 사용자 12개 그룹 분할 전체 회귀 전 8385 PASS/157 FAIL/0 SKIP/0 ERROR, 후 8422 PASS/157 FAIL/0 SKIP/0 ERROR. 기존 8542개 ID/phase 결과 변동 0. JS237/237 및 이름 동일. 제작 환경 HCL/YAML 버전 등 기존 실패 유지; 사용자 WSL 전후 전체 무실패 및 exact prior ID gate 필수. 실제 신규 Terraform 독립 실행/실측은 미수행.
- Phase 8 검수 진입점 `tests/test_h2g_integrated_e.py`: 완전 명시 after/legacy 부재/구조 불일치/마스크/중복 ID/대상 종류·중첩 정책/정상 요청 및 응답/공통 관계. 독립 Terraform 원본 Plan의 actual after, 필드 순서·provider 표현 차이, 데이터 민감도 및 그래프/정책/경로 연계 검수 필요. H2 필수 종료 NOT_READY; CP-DEBT-001~017 전량 청산 방침, H3/H4/Phase 8 의무 유지. 실제 AWS DENIED, 출시 PENDING.


## H2g.1al — 통합 F (실제 정적 정책 경로, 명시 Provider/Data Source 문맥 및 Plan 의미론 통합)

- 확정 기준 1ak: 사용자 Python 8579 / JS237 / 고정 Terraform 표현식 14/14 MATCH / 복원 관리 소스 939/939 SHA 일치. 보고서 SHA-256 `2c6e6437de7f7ce07d72087352c483563b4d43bd301c8f563db895512c0a9c81`, 내부 SHA 8/8, 이전 8542개 ID exact 보존, 25737/25737 실행 단계 PASS, 롤백 불필요. 사용자 PC에서 새 export 또는 원격 Git 독립 검증 아님. 이전 인수인계 원본과 A~E 패치 복원.
- 설계 비전 2026-12-03의 연관 기능 단위 통합, 최초 차단 이후 조건부 진단 유지, Analyzer 외부 통신/패킷/자격 증명/Provider 실행 금지, H2 구현과 Phase 8 최종 검수 분리를 유지한다. 기존 사용자 테스트 수정 0. 이번에는 기존 직접 TCP/UDP 세션 엔진으로 명시적인 standalone Legacy/Modern SG, inline SG reference/self, standalone NACL 규칙 및 NACL association을 연결한다. 단일 VPC IPv4, 기존 명시 local route 및 provider 제한, 완전한 change.after와 mask 구조, 정확 typed ownership 및 전체 정책 조건을 추가 요구. 혼합 inline/standalone·legacy/modern 소유, 미확정/민감/불명확 필드, 잘못된 포트/프로토콜·참조, 누락된 독립 정책 방향은 제한. 완전성/직접 통신/응답 추적에 대한 사용자 가정 유지. 신규 `DIRECT_KNOWN_IPV4_EXPLICIT_POLICIES` 프로파일은 기존 엔진을 재사용하며 실제 AWS 허용 증거 아님.
- 단일 명시 AWS provider key, root unindexed 관리 선언, literal region 및 모든 관리 리소스의 동일 region/after/masks/선언 증거로 한정한 alias 문맥을 정적 분석에 연결한다. VPC/Subnet/SG data source의 root unindexed 선언·instance·no-op change 집합을 정확히 대조하고, 명시된 region·id·허용 필드·마스크와 동일 관리 대상의 계획값, typed field의 configuration dependency 및 실제 정규화된 관계가 일치할 때만 보강 증거로 사용한다. 새 관리 identity를 생성하거나 외부 data source ID로 대체하지 않는다. 원본 raw ID/alias/data 주소는 이 증거에 추가 출력하지 않고 상태와 건수만 기록한다. `DIRECT_KNOWN_IPV4_EXPLICIT_CONTEXT` 정적 프로파일 및 `plan_context_evidence`를 추가한다. 계정/region 실제 소속, provider package/schema 진위, HCL alias/remap, 외부 data source, 여러 provider 및 중첩 문맥은 완료 처리하지 않는다. 기존 통합 HCL/Plan 선언 증거의 보수적 비교 제한도 유지한다.
- H2D-R04/R05, H2E-R01/R02, CP-DEBT-001/002/007 및 CP-PRED-01 지원: 명시된 SG/NACL/RT/Prefix List 및 소속 목록의 비교에서 의미상 순서 무관인 허용 구조만 비교 순서를 정규화하고 중복/타입/필드/설명은 그대로 보존한다. 미지원 구조는 기존 엄격 비교·제한 유지. 변경 row metadata 모순 차단, 양쪽 모순 native ID 후보 격리, 지원되는 route gateway/ENI/instance/VPN/Prefix List target kind 확인, region/인터페이스 after 모순 차단. 일반 Terraform 타입 변환, 원격 Module, 새로운 실제 path 모델을 구현했다고 주장하지 않는다.
- 제작 검수: 신규 96/96 PASS (288/288 phase), 기존 test 파일 변경 0, JS237/237 및 이름 동일. 일반 사용자 12개 그룹 분할 전체 적용 전 8422 PASS/157 FAIL/0 SKIP/0 ERROR, 후 8518 PASS/157 FAIL/0 SKIP/0 ERROR. IAM 기존 오류 진단 1건의 회귀를 수정하고 최종 후보 전체 12개 그룹 재실행. 기존 8579개 ID 및 phase 결과 변동 0. HCL parser 부재/PyYAML 6.0.3(요구 6.0.4) 등 환경 실패는 남아 있음. 사용자 전체 전후 무실패 및 8579 exact prior ID, 신규 96, target hash 및 원본 14식 gate 유지. 실제 HCL/Provider/Terraform 신규 독립 실행, Native 브라우저 및 AWS 미수행. 적용 목표 Python 8675/JS237/942 관리 해시/14 고정식. 실패 시 롤백.
- Phase 8 진입점 `tests/test_h2g_integrated_f.py`: legacy/modern/inline 및 NACL 단독/복합·요청/응답·차단, alias literal region·동일 binding·no-op data 관계·비교와 sensitive/unknown/오류 거부·원본 불변. 실제 Provider 산출물의 computed inline/standalone 표현, data 값·mask의 출처, 다중/중첩 provider, 공식 Terraform Plan 및 실제 AWS read-only 별도 검수. 신규 profile의 schema-less supplied values는 관측 사실이 아니다. H2 잔여: HCL-side active alias/remap 및 data 연계, 필수 복합/미확정 의미론, 반복 Plan 관계와 남은 정책 입력 의미론. H3/H4 책임 유지. H2 EXIT NOT_READY, 실제 AWS DENIED, 출시 PENDING. 기존 부채/CP-PRED 요구사항 삭제 없음.


## H2g.1am — 통합 G (반복 Plan 정적 분석 + HCL 단일 명시 Provider 별칭)

- 확정 기준 1al: 사용자 Python 8675 / JS237 / 고정 Terraform 표현식 14/14 MATCH / 복원 관리 소스 942/942 SHA 일치. 보고서 SHA-256 `a5e3fe7ce479a22338527fccd2dc5a7f02c77dd19511d5e4799e9e6bcc2b1788`, 내부 SHA 8/8, 26025/26025 phase PASS, 롤백 불필요. 사용자 PC 새 export 또는 Git 원격 독립 검증은 아님. 인계 원본과 A~F 패치 복원.
- H2D-R02/R04/R05, H2E-R01/R02, CP-DEBT-001/002/007, CP-PRED-01: 루트 관리 리소스의 제공된 literal count 또는 map for_each 선언을 정확한 인스턴스 주소 집합으로 대조. index 메타데이터 타입과 값, 공통 provider binding, change.after 및 mask, 대상 종류 및 기존 단일 VPC IPv4 local 경로/SG/NACL/endpoint 조건을 함께 적용. `DIRECT_KNOWN_IPV4_EXPLICIT_REPETITION` 정적 프로파일로 기존 요청/응답 엔진에 연결. 기존 독립 정책 및 제한된 alias/data context와 조합 가능. declaration/index/actual set 불일치, 미확정 표현식, 비활성 template, 비지원 key, nested module/다중 provider 등 제한. 기존 declaration reference hint를 실제 ID로 추정하지 않으며 address set match가 Provider 실행 또는 값의 진위 증명이 아님.
- HCL 루트의 단일 AWS alias/명시 literal region, 모든 선언의 동일 직접 alias 선택, 기존 엄격한 endpoint/typed reference/정책 소속 검사 및 단일 VPC 조건에 한정하여 복사된 선언에서 provider 선택을 정규화하고 실제 정적 요청/응답 엔진을 재사용. 원본 HCL과 digest 유지, alias/region 원시값 추가 출력 없음. provider profile/region override, 다중 provider, Module remap, Data Source, lifecycle 등은 기존 제한 유지. 실제 계정/리전 소속 또는 source authenticity 미검증. 신규 HCL 증거는 선언 바인딩이며 실측 아님.
- 제작 검수: 신규 70/70 PASS (210/210 phase), 기존 test 파일 변경 0, 일반 사용자 12개 그룹 분할 전체 전 8518 PASS/157 FAIL/0 SKIP/0 ERROR, 후 8588 PASS/157 FAIL/0 SKIP/0 ERROR. 기존 8675개 ID/phase 결과 변동 0. JS237/237 및 이름 동일. 제작 환경 HCL parser/승인 YAML 버전 부재 등 환경 실패는 남아 있음. 사용자 환경 전체 전후 무실패/8675 exact prior ID/신규 70/target hash/원본 14식 gate 유지. 실제 HCL parser 및 신규 공식 Terraform 실행 비교, 실제 AWS, Windows Native 검수 미수행.
- Phase 8 진입점 `tests/test_h2g_integrated_g.py`: count/map exact instance set/index, inline/standalone/alias/data 조합, 요청/응답 및 차단, 누락/모순/마스킹/비활성 template, HCL 동일 alias root/repeated/typed 관계, 원본 비변경. 실제 Terraform JSON의 표현식 상수/index 형태와 실제 HCL parse, Provider 배포/region/identity 진위, 다중/중첩 문맥 및 입력별 제한 재현 필요. H2 잔여: HCL local Module Provider remap, HCL Data Source 검증 가능한 관계(외부 조회 없이), 필수 복합/미확정/반복 의미론 및 잔여 정책 입력. H2 EXIT NOT_READY, 실제 AWS DENIED, 출시 PENDING. H3/H4/Phase 8 기존 책임 및 모든 기술부채 유지.


## H2g.1an — 통합 H (단일 선언 Provider의 로컬 Module remap 및 중첩 alias 연결)

- 확정 기준 1am: 사용자 Python 8745 / JS237 / 고정 Terraform 표현식 14/14 MATCH / 복원 관리 소스 945/945 SHA 일치. 보고서 SHA-256 `a7cc4aeba2f18794080e9da6bf7c316c9bb9a6d73c19293f6faec53456f06cc1`, 내부 SHA 8/8, 26235/26235 실행 단계 PASS, 기존 8675 ID 보존, 롤백 불필요. 사용자 PC 새 export와 Git 원격 독립 확인은 아님.
- H2D-R04/R05, H2E-R02, CP-DEBT-001/002/007: 단일 명시 루트 AWS 설정 및 literal region을 전제로 각 로컬 Module 호출의 default/`configuration_aliases` mapping을 전수 대조한다. 중첩 및 반복 호출 포함. 모든 참조가 하나의 선언 context로 귀결될 때만 복제된 HCL 문서의 Provider token과 remap을 정규화하여 기존 bounded Module 및 정적 SG/NACL 요청·응답 분석 경로에 연결한다. 모든 호출에서 child alias slot 및 default mapping을 요구(하위 alias 없는 기본 상속은 기존 명시 context에 한해 허용). 원본 ZIP 내용·path-bound identity 불변; 실제 계정/region 소속, schema, Provider package, source authenticity 미검증. 다중 root Provider, child Provider 구성, remote source, data block, 누락/잘못된 mapping, per-resource region override 등 제한. 미확정/민감/잘못된 정책 참조 및 기존 제한 보존. AWS 호출·자격증명 접근·파일 탐색·실제 패킷 송신 없음.
- 개발 회귀: 신규 52/52 PASS (156/156 phase); 기존 시험 소스 수정 0. 동일 일반 사용자 전체 Python 전 8588 PASS/157 FAIL, 후 8640 PASS/157 FAIL, 수집 8745→8797; 기존 ID 유실 및 phase 결과 변동 0, JS237/237 및 이름 동일. 기존 실패는 HCL parser 및 승인된 YAML 등 환경 차이를 포함; 사용자 환경과 로컬 hashed ID 각 53개 차이 원인 미확정. 사용자 전체 전후 무실패/8745 exact prior ID/신규 52/target hash/기존 14식 gate 유지. 사용자 적용 목표 Python 8797 / JS237 / 관리 소스 946 / 고정 14식 MATCH. 실패 롤백. 신규 공식 Terraform 실행 대조 및 실제 HCL parser/실제 AWS/Native 브라우저 검수 미수행.
- Phase 8 검수 진입점 `tests/test_h2g_integrated_h.py`: 기본/별칭 루트 및 자식 default/alias, nested·count·map, SG/NACL 허용/차단 및 응답, 잘못된 mapping/선언/소속/민감도, 원본 불변. 독립 실제 HCL parser 및 공식 Terraform의 Provider remap 표현·source/region/identity evidence 대조 필요. HCL Data Source는 조회 없이 값을 확정할 수 없음; 검증 가능한 공급 증거와 연계하는 필수 범위는 미완료. 다중 Provider context 및 nested Plan 실효 연계, 필수 복합 타입/미확정 의미론과 비활성 선언 검증 잔여. Terraform 전체 엔진 구현은 목표 아님. H2 EXIT NOT_READY, live DENIED, release PENDING.


## H2g.1ao — 통합 I (중첩·반복 로컬 Plan 및 범위별 공급 Data Source 연계)

- 확정 기준 1an: 사용자 Python 8797 / JS237 / 재생성 고정 Terraform 14/14 MATCH / 복원 관리 소스 946/946 SHA 일치. 보고서 SHA-256 `1fe0383b91c4211fc3fc85a31597d9584312b7eebeef4f377eb2db35ee8fc08b`, 내부 SHA 9/9, 26391/26391 실행 단계 PASS, 기존 8745 ID exact 보존, 롤백 불필요. 사용자 PC 새 export 또는 Git 원격 독립 검증은 아님. 원본 Plan 바이트 미복구; 기존 14개 값과 타입에 일치한 재생성 증거 `1d5dd64f57c4a434b7fa16083503840ef4ca7fb1ee5aaee73eea1f8cffc8fab2` 및 1an 승인 비교 기록 유지. 영구 증거 경로 `~/cloudpath-qa-evidence/terraform/h2g1j/fixture-plan.json` 및 패키지 내 사본; 실제 출처 진위 독립 검증은 미수행.
- H2D-R04/R05, H2E-R01/R02, CP-DEBT-001/002/007, CP-PRED-01: 하나의 명시 루트 AWS Provider 및 literal region을 전제로 로컬 Module의 선언 트리, literal 양수 count/map for_each, 전체 중첩 scope/instance/index/변경 집합을 전수 대조한다. 관리 리소스는 기존 허용 타입 및 complete after/mask, 일치 region, 정확 typed ID 관계, 단일 IPv4 VPC/route/SG/NACL 기존 조건을 유지. 최대 8계층, 300 scope/instance, local path root 내부 정규화 및 순환/동일 경로 선언 모순 제한. 실제 파일 로드/Provider 실행/외부 조회/실제 패킷 없음. `DIRECT_KNOWN_IPV4_EXPLICIT_MODULES` 프로파일과 `plan_module_evidence` 집계 상태를 추가하고 기존 요청/응답 엔진 재사용. 외부/미확정/비활성/다중 Provider/deposed/삭제/지원하지 않는 주소·타입·변경은 제한. 단순 선언 일치가 실제 AWS 관측/진위 증명 아님.
- VPC/Subnet/SG Data Source의 module-local 직접 dependency 및 동일 관리 리소스의 known ID/필드/region/no-op/마스크를 동일 scope에서 대조. 반복 Module의 각각의 data instance를 독립 검증; 서로 다른 instance의 값 대체 및 scope 밖 참조·외부 관리 identity 생성 금지. data 선언 자체의 count/for_each와 HCL data 공급 증거는 아직 미지원. 기존 독립 정책과 root/child 혼합, 요청·응답 허용/차단 결합 검수.
- 제작 검수: 신규 84/84 PASS (252/252 phase), 집중 277 PASS, 동일 일반 사용자 전체 전 8640 PASS/157 FAIL, 후 8724 PASS/157 FAIL, 수집 8797→8881, 기존 ID 유실/phase 결과 변화/기존 시험 수정 0. JS237/237 및 이름 동일. 제작 환경 HCL parser/승인 YAML 부재 등 환경 실패 유지; 사용자/로컬 해시 ID 각각 53/53개 차이 원인 미확정. 사용자 WSL 전체 전후 무실패, 8797 exact prior ID, 신규 84개, target 948 hashes 및 재생성 고정 14식 gate 유지. 실패 롤백. 실제 HCL, 신규 공식 Terraform 실행, AWS, 브라우저 미수행.
- Phase 8 진입점 `tests/test_h2g_integrated_i.py`: 중첩/반복 Module과 리소스, 단일 provider region/binding, local source/주소/변경 증거 모순, same-scope data와 반복 scope 교차 대체, inline/standalone SG/NACL 및 요청·응답, 원본 불변. 실제 공식 Terraform Plan 구조/Provider 공급 값 및 독립 실측은 Phase 8에서 검수 필요. H2 잔여 구현: HCL data 공급 증거 연계, 필수 복합/미확정 표현식·비활성 선언 및 남은 정책 입력/예측 제약조건. 다중 Provider context는 구현 완료 아님. H2 EXIT NOT_READY; live DENIED, release PENDING; H3/H4/Phase8 및 부채 17개 전량 청산 유지.


## H2g.1ap — 통합 J (반복 Data Source 공급 증거의 실제 분석 연계)

- 확정 기준 1ao: 사용자 8881 Python / 237 JS / 14 고정 표현식 / 복원 948 SHA 일치. 보고서 SHA `97c4156d5e46f103e8c47c872a0f71be5400dddb398f697fbbfe78aa6b77dca3`, 내부 10/10, 기존 8797 ID 보존, 26643/26643 실행 단계 PASS. 원격 Git 및 사용자 PC 직접 export 미확인.
- H2D-R04/R05, H2E-R02, CP-DEBT-001/002/007 연계: 루트 및 로컬 중첩 Module의 VPC/Subnet/SG data 선언 자체에 대한 literal 양수 count/map for_each를 정확한 인스턴스 집합, index 타입·값, 동일 provider, no-op change, 마스크, typed 공급값 및 정확한 indexed configuration reference와 대조한다. 기존 정적 요청·응답 엔진 재사용. 루트 반복 data는 기존 엄격한 Module 선언 트리 검증 경로를 재사용하므로 module_instances=0 가능. 미확정/민감/잘못된 key/누락/중복/다른 scope/실제 ID 불일치 거부. data source가 새 관리 identity를 생성하지 않으며 reference hint가 표현식 평가 증명은 아님. 단일 선언 Provider 및 기존 단일 IPv4 VPC 조건 유지. AWS 조회/실제 패킷/자격 증명 접근 없음.
- 제작 검수: 신규 70/70 PASS (210/210 phase), 집중 372 PASS, 최종 후보 전체 8794 PASS/157 기존 환경 FAIL, 기존 1ao의 전체 제작 회귀 8724 PASS/157 FAIL 기록을 동일 관리 소스 948 SHA로 재확인하여 비교(기준선 전체를 이번 응답에서 다시 실행하지 않음). 기존 8881 ID/phase 변화 0, 기존 테스트 파일 변경 0, JS237 및 이름 동일. 실제 HCL 파서 및 승인 YAML 등 기존 환경 실패는 유지. 사용자 전체 전후 무실패, 8881 exact ID, 신규 70, 949 hashes, 고정 14식 비교, 실패 롤백 유지. 신규 공식 Terraform 및 AWS/Windows Native 검수 미수행.
- Phase 8 진입점 `tests/test_h2g_integrated_j.py`: root/nested count/map, 단일 및 다중 인스턴스, indexed 참조, swapped/unknown/masked/missing/extra/invalid 증거 및 요청·응답. 공급 Plan의 진위와 실제 Provider 의미론은 독립 검수 필요. HCL Data Source 공급 증거 연계, 필수 복합/미확정 표현식·비활성 선언과 잔여 정책 입력/예측 제약조건은 미완료. H2 EXIT NOT_READY. 후속 H3/H4/Phase8 의무 및 17개 전량 청산 유지.


## H2g.1aq — 통합 K (HCL Data Source의 명시 공급 증거 연계)

- 확정 기준 1ap: 사용자 Python 8951 / JS237 / 기존 14식 MATCH / 복원 관리 소스 949/949 SHA 일치. 보고서 SHA `c981a4415c60f0f51cea53ce4ca53a0e590a5aa3a7b4b182f4d070b9b0421c00`, 내부 10/10, 26853/26853 실행 단계 PASS, 8881 prior ID exact 보존. 사용자 PC 새 export 및 Git 원격 독립 확인은 아님.
- H2D-R02/R04/R05, H2E-R02/R05, CP-DEBT-001/002/007, CP-PRED-01 연계: 기존 HCL/Plan/Provider Schema 명시 입력 비교 CLI/웹에서, 루트 파일 및 선택한 ZIP root의 VPC/Subnet/SG Data Source를 별도 임시 투영으로 검증한다. 단일 명시 AWS default/alias 및 literal region, 동일 선언/관리 주소 집합, 정확한 selector와 schema 상태, no-op/unknown/sensitive/after 등 기존 Plan의 독립 입장 게이트 및 인스턴스 집합을 모두 대조한다. literal count/map, 직접 managed .id 및 literal ID 선택, literal map의 each.value를 지원한다. 소비자별 typed .id 참조·실제 Plan 정규화 관계를 정확히 대조한 후 복사본에서만 관계를 치환하고 기존 HCL gate/공통 모델/정적 요청·응답 엔진을 재사용한다. `supplied_hcl_data_projection`을 원래 비교 결과와 분리하며 원래 HCL 입력의 restriction/identity, 현재 등록 inventory, 세션 admission은 변경하지 않는다. 실제 조회나 관리 identity 신규 생성 없음. 계정/리전 실효 소속과 증거 진위는 미검증.
- 불일치, 다른 selector/alias/region, scope 밖/미등록 data, unknown/sensitive, 미지원 field/selector/반복·자동 tfvars 누락, module 선언, 미지원 정책 입력은 제한. nested HCL Module Data Source, 명시 tfvars·일반 expression selector 및 비활성/복합 미확정 표현식은 잔여이며 기존 H3/H4/8 책임을 당겨오지 않는다.
- 개발 회귀: 신규 80/80 PASS (240/240 phase), 기존 test 파일 변경 0. 일반 사용자 동일 환경 전체 전 8794 PASS/157 FAIL, 후 8874 PASS/157 FAIL, 수집 8951→9031, 기존 8951 ID/phase 결과 변화 0, JS237/237 이름 동일. 제작 환경 hcl2/승인 YAML 등 기존 환경 실패 157건 유지(원인 전체 독립 재분류 아님), 사용자/제작 hashed ID 각각 53개 차이 원인 미확정. 실제 HCL 파서 및 신규 공식 Terraform 비교, AWS/Native 브라우저 미수행. 사용자 전체 전후 무실패/8951 exact prior ID/신규 80/target 951 hashes/기존 승인 14식 gate 유지. 실패 롤백.
- Phase 8 진입점 `tests/test_h2g_integrated_k.py`: 단일/반복 data, root/선택 ZIP, alias/default, selector ID/managed ref/each.value, 교차 key·mask·schema·누락·잘못된 참조, 임시 비교와 원본 불변, 요청/응답·차단·UNKNOWN. 독립 실제 HCL parser 및 Terraform Plan/Schema의 동일 입력 증거, 실제 AWS 읽기 전용 검수는 Phase 8 책임. 웹은 기존 선언 비교의 JSON 결과에 임시 비교를 추가하며 별도 UI·브라우저 실측은 H4/Phase8 잔여. H2 EXIT NOT_READY, live DENIED, release PENDING.


## H2g.1ar — 통합 L (명시 변수 Data Source selector)

1aq 사용자 보고서 9031 Python/237 JS/951 복원 SHA/14 고정식 MATCH, 27093 phase PASS 및 기존 8951 ID 보존. 1ar 후보: 명시 문자열 Data Source selector 변수의 선언·기본값 또는 선택 tfvars·Plan 변수값·참조를 대조. root 및 선택 ZIP, single/count/map, 기존 임시 투영에 한정. 원본·admission 불변. 신규 41 PASS, 집중 301 PASS, JS237 PASS. 제작 환경 전체 회귀는 시간 제한으로 미완료; 사용자 전후 전체 무실패와 exact ID/target SHA/14식 비교 필수. 신규 공식 Terraform 및 실제 HCL 파서, AWS, Native 브라우저 미수행. 중첩 HCL data·복합 및 미확정 표현식·비활성 선언·잔여 정책 입력 및 예측 제약조건 잔여. H2 EXIT NOT_READY, live DENIED, release PENDING.

- 사용자 1aq 보고서 SHA-256 `97a0573f0e4c3b996e77b24255d92b84ced2abc517bfebd63d799f47c5b8f3a6`, 내부 10/10, 복원 951/951. 1ar는 적용 후보이며 승인 아님.
- Phase 8 검수 진입점 `tests/test_h2g_integrated_l.py`: 변수 기본값/명시 tfvars·Plan 일치, 타입·민감도·누락·자동 파일·참조 불일치 및 실제 정적 요청/응답 비교, 입력 불변.


## H2g.1as — 통합 M (선언·공급 증거 통합)

1ar 사용자 9072 Python/237 JS/952 복원 SHA/14 고정식 MATCH, 27216 phase PASS 및 기존 9031 ID 보존. 1as 통합 M 후보: HCL Data Source와 일반 명시 변수(기존 bounded literal type evaluator), literal count/map 관리 인스턴스 및 동일 scope Data Source, local nested Module과 literal count/map Module instance, 기존 단일 root Provider default/alias remap을 통합. 각 scope의 정확한 선언·Plan instance·schema·source·typed consumer field를 대조하고, 복사된 선언만 치환하여 기존 Module 확장기/정적 세션 비교를 재사용. 동일 source 재사용 시 치환 결과 모순 제한. 외부 data lookup, 새 native identity, 원본/admission 변경 없음. 신규 89/89 PASS; 집중 전 720 PASS/10 FAIL, 후 809 PASS/10 FAIL(같은 10개 hcl2 부재), JS237 PASS. 제작 환경 전체 회귀 및 실제 HCL parser/공식 Terraform 신규 검증 미수행. 사용자 전후 전체 회귀·exact prior IDs·목표 해시·기존 14식 비교 필수. 동일 scope managed ID 대응과 직접 typed field에 한정; child variable selector, cross-module data 참조, 외부 data identity, 복수 실제 Provider 문맥 및 미확정/비활성 선언은 완료 아님. 반복 Module count/map 검수는 단일 instance, 중첩 1~2단 synthetic parser shape 기준. H2 EXIT NOT_READY, live DENIED, release PENDING. M~O 3회 종료 목표 및 부채 17개 전량 청산 유지; 필수 결함은 다음 통합 N 범위에서 보완, H3/H4/8 책임 중복 구현 금지.

- 사용자 1ar 보고서 SHA-256 `9bb3d6b8a129392c4b6cc476743774c8ba39faec51a3706434b43e7d3e6c107f`, 내부 10/10, 복원 952/952. 1as는 적용 후보이며 승인 아님.
- Phase 8 검수 진입점 `tests/test_h2g_integrated_m.py`: 일반 변수 및 명시 override, 실제 네트워크 필드, 반복 관리 consumer, nested Module default/alias 및 data 반복, 잘못된 scope/selector/source/mapping/mask/instance/consumer 차단, 원본 불변. 실제 Terraform/HCL 및 다중 반복 scope 실증은 별도 검수.
- 승인된 종료 계획: M 선언·공급 증거, N 필수 표현식·정책 입력·비활성 선언·M 필수 결함 잔여, O 대표 복합 IaC 및 H2 종료 gate. 3회는 목표이지 보장 아님. Terraform 범용 실행 엔진 재구현 금지.


## H2g.1at — 통합 N (필수 정책 입력·비활성 선언·자식 변수 보완)

1as 사용자 9161 Python/237 JS/953 복원 SHA/14 고정식 MATCH, 27483 phase PASS, 기존 9072 ID exact 보존. 1at 통합 N 후보: HCL 로컬 자식 Module의 Data Source ID selector를 명시 문자열 기본값/직접 literal 호출 인수/검증된 부모 변수 전달로 한정하고, 제공된 configuration variable 및 argument expression과 값·타입·민감도·동일 scope Plan 관리 ID를 대조. 1~2계층 테스트 및 기존 원본/admission 불변. HCL 정책 선언에 기존 bounded evaluator를 재사용하여 IPv6 CIDR/ICMP type·code/관리 Prefix List 주소군·용량·CIDR의 명시 표현식 입력 보완. IPv6 endpoint/실효 통신 및 prefix membership 조회를 추가하지 않음. 비활성 root/Module resource 및 data declaration에서 정확한 whole var/local 참조의 미선언 여부 및 literal null 반복 조건을 값 평가 없이 탐지. 비활성 인스턴스 생성 없음; schema/복합 표현식 전체 유효성 추정 금지. 신규 66/66 PASS (198/198 phase); 집중 전 2595 PASS/38 FAIL, 후 2661 PASS/38 FAIL, 2633 기존 ID/phase 결과 완전 동일; JS237 PASS. 제작 환경 전체 회귀 미수행, 실제 HCL parser 미설치로 38개 실패. 신규 테스트는 synthetic parser shape 기반. 사용자 전후 전체 PASS/9161 exact prior IDs/954 target hashes/기존 14식 비교 필수; 실패 롤백. H2 EXIT NOT_READY; live DENIED, release PENDING. 다음 O에서 대표 복합 입력, 기존 복합/null 및 CP-PRED-01 입력부, 비활성 참조·미확정·외부 ID·교차 scope·복수 Provider·다중 HCL 반복 Module의 제한과 필수 요구사항을 대조하며 종료 판정. 기존 지원되지 않은 optional(T) 무기본값 null, 복수 Provider 문맥 및 cross-scope/외부 data ID는 구현 완료 아님. 필수 요구사항이면 해결 전 승격/종료 금지; H3/H4/8 기존 책임은 유지. 모든 부채 17개 유지.

- 사용자 1as 보고서 SHA-256 `80957c3807e0351b9dde6b7998aeb4f3a811b96307ce830c0ca8bda006449eb9`, 내부 10/10, 복원 953/953. 1at는 적용 후보이며 승인 아님.
- Phase 8 검수 진입점 `tests/test_h2g_integrated_n.py`: 자식 기본값/literal/parent forwarding, 중첩 1~2단, wrong config/ID/sensitive/missing, IPv6·ICMP 유효값 및 잘못된 값, IPv4/IPv6 prefix inline/standalone comparison, 비활성 root/Module의 선언 참조·null 진단, 원본 및 입장 상태 불변.
- O의 필수 gate는 실제 복합 입력 증거와 요구사항별 완료/제한/후속 담당 책임을 확인할 것. 기한 자체는 종료 근거가 아님.


## H2g.1av — O 실제 파서 검수 결함 수정 후보

H2 종료 O 실제 HCL 9 probe 중 정상 3개 실패, 부정 6개 PASS; 기존 9227 Python/237 JS/954 SHA 및 14 고정식 PASS, 원본 불변. 진단 추적 재현: DECLARED_PROVIDER_AND_ADDRESSES, provider 요구 객체 키 `"source"` (따옴표 포함)와 기존 `source` 기대 차이로 정상 선언이 NOT_COMPARABLE. 1av O 복구 후보: Terraform required_providers 내부의 정확한 literal source/version/configuration_aliases 키만 정규화하고 충돌 시 차단. 업로드 root/child 및 통합 선언 비교 파싱 경계에서 동일 helper 사용, 일반 맵/값/외부 조회/미확정 처리 및 보안 계약 불변. 신규 25/25 PASS (75 phase): 진단 형태 재구성 9개 포함. 집중 1529 PASS/25 FAIL -> 1554 PASS/25 FAIL, 기존 1554 ID/실행 단계 결과 동일; JS 237 PASS. 제작 환경 승인 hcl2 미설치; 실제 O 9개 재실행 미수행, 전체 회귀 미수행. 사용자 전후 전체 PASS 및 동일 기존 JS 결과, 14 고정식, 변경하지 않은 실제 O 9/9 PASS 필수; 실패 시 롤백. H2 EXIT PENDING_REQUIREMENT_REVIEW, AWS DENIED, 출시 PENDING; 공식 Terraform 신규 생성·실제 AWS 실측 아님. CP-DEBT 17개 유지; H2 종료 후 GitHub 동기화와 Codex H3/H4 이관.

- N 보고서 SHA-256 `506c35e1919bf1a32254326aacf817b484ea3f3e5a4070c707bd02e91b2b805f`
- O 실패 보고서 SHA-256 `dafe9c70af700212b57a9e00abe71c652c786f608d78f1a1e97f121ad62b8bc1`
- O 진단 보고서 SHA-256 `e523e9a6f51a9bce3beacb9994847f5ab26bf11b308231e40d866dd8e6a4a52b`


## H2g.1aw — 필수 선언 및 typed optional 종료 보완 후보

1av 사용자 전체 9252 Python / JS237, 27756 phase, O 실제 HCL 9/9, 955 해시 복원, 기존 고정 14식 MATCH. 1aw 후보: object optional(T) 및 optional(T,null)의 미입력/명시 null을 typed null로 보존하고 확정된 sibling 선택 허용. 미확정·민감 값의 null 치환 금지, 필수 필드 null/정책 필드 미확정 제한 유지. 기존 historical 4 case는 동일 ID와 새 정확값 단언으로 갱신. 기존 inactive syntax audit를 공급 schema 비교에 재사용하여 literal zero Module/Resource의 미선언 var/local과 필수 필드 gap 함께 표기; 비활성 인스턴스 생성/Provider 실행 없음. 기존 alias/partition 선언 비교와 원본 불변성 유지. 신규 32개(합성30 PASS, 실제 HCL2 미실행: hcl2 부재 실패), 집중 기존 605 PASS/10 FAIL -> 전체 635 PASS/12 FAIL, 기존 615 ID/phase 결과 동일. JS237 PASS, 전체 수집9284, 전체 실행 미수행. 사용자 전체 전후 회귀 및 실제 O 9개, 신규 실제 HCL2 필수. R01/R03 대표 범위 보강이며 전 언어/Provider validate 재현 아님. R04 다중 provider 및 외부·교차 scope 공급 관계 실효 분석은 현재 제한; 필수 여부/연계 책임 최종 심사 전 H2 종료 미승인. 기존 H3/H4 책임, SEC/S8 및 모든 17 부채 전량 청산 유지. 상세 운영 로깅 CP-ENH-OBS-001은 V1 이후 별도 과제이며 필수 오류 진단 및 보안 증거 의무 유지. AWS DENIED, 출시 PENDING.

- 1av 사용자 보고서 SHA-256 `2eb188aeb0d06ffba48c266b86464b9504e11ffe3e5fdecd50620e11abb4acd2`
- Phase 8 진입점: `tests/test_h2g_exit_w.py`, 기존 O 검수, `compare_module_providers`, 기존 통합 비교 UI/CLI. 독립 Terraform 공식 schema/Plan 및 실제 AWS 비교는 별도. 정상/오류/미확정/민감/비활성/Provider 문맥의 차이를 검증.
