# H2e.5 — HCL/Plan 통합 검수 및 잔여 청산 대장

2026-11-30. H2e.4b 사용자 보고서: Python 3672, 집중 172, JS 171, topology 5 (Python에 포함), SHA 547, exit 0. 보고서 2/2, 기존 패키지 11/11, 콘솔 바이트/해시 및 스크립트 전후 해시, 보유 소스 547/547 직접 확인. 실제 AWS 또는 독립 출시 승인 증거가 아니다.

## 통합 검수

`tests/test_iac_integration_clearance.py`: 동일한 합성 Plan fixture와 이에 대응하는 parser-shaped HCL 선언을 두 어댑터에 각각 입력한다. 실제 Terraform CLI/Provider 결과가 아니라 내부 회귀 계약이다. 신규 21/21 PASS: 관계 5, 인라인 정규화 5, 일반적인 implicit local HCL/Plan 왕복 판정 4, 정책 마스크 3, IP 범위 후보 1, 미확정 소속 제한 1, native ID 노출 방지 1, 명시적 local 중복 제한 1. 원본 불변성 검사. 제품 실행 코드 변경 없음.

명시적 local 경로를 HCL fixture에 그대로 넣으면 HCL은 선언 local + VPC implicit local의 중복으로 UNKNOWN, Plan은 어댑터가 인정하는 provider-generated local을 정리하므로 REACHABLE이다. 이는 기존 H2c.2b에서 보존한 보수적 제한이 두 입력 사이에도 존재함을 확인한 것이며 실제 Terraform 유효성에 대한 판정은 아니다. 일반 세션 동등성 시험에서는 HCL의 implicit local과 Plan의 명시 local을 비교하고, 명시 HCL local의 제한은 별도 시험으로 유지한다. 후속 공식 증거와 의미론 검토 전 단순 중복 제거 또는 제한 해제 금지.

## 잔여 필수 청산

| ID | OPEN 요구사항 | 후속 구현 및 청산 증거 |
|---|---|---|
| H2E-R01 | 인라인 이외의 정책 및 의미론적 비교 | 독립 SG/NACL/RT 규칙, SG 참조, IPv6, Prefix List, 전파/기본값 포함 지원 계약; 정책 구조 일치와 실제 효과 동등성 분리; H2g/H3 교차 검수 |
| H2E-R02 | 반복/중첩 Plan 참조 및 미확정 표현식 | Module output, nested policy, provider scope, data source, 다중 후보와 정확한 인스턴스 구분; H2D-R02~05 연계; 후보 임의 확정 금지 |
| H2E-R03 | local 경로 HCL/Plan 판정 차이 | H2g 공식 검증에서 생성/명시/대체 local 및 중복/blackhole 의미 확인 후 H3 공통 경로 의미론 구현; 기존 UNKNOWN 보호와 정상/차단/반환 회귀 |
| H2E-R04 | 제약조건 후보 및 불확실성 전파 | CP-PRED-01~03의 정확한 소속, 예약/가용 주소, 상호 제약, ALL/NONE/MIXED/UNKNOWN 및 일관된 요청/반환 평가; 후보 범위는 실제 할당 집합이 아님 |
| H2E-R05 | 공통 근거의 공식 검증 및 통합 UI | H2D-R05, CP-PRED-04~05와 연계; H2g 독립 제공 공식 증거, H4 다중 입력/출처/가정 비교, Phase 8 실제 AWS/브라우저 보안 검수 |

모든 항목 OPEN. H2e.5 적용 완료는 잔여 청산 완료가 아니다. H2f로 진행할 수 있지만 H2g/H3/H4 및 V1 필수 청산에서 위 항목별 구현과 회귀 증거가 필요하다. 신규 V1 제외 없음. Analyzer 내 Terraform/Provider 실행, 외부 통신, 실제 패킷 전송 및 자격 증명 접근 금지 유지. 원격 Module V1 미지원 유지. 기존 G5e.3 QA 증거 및 기술부채 10 OPEN/7 PARTIAL, RTM 129 OPEN 유지.

## 검수 상태

신규 합성 21 PASS, 집중 191 PASS / 2 실패(둘 다 hcl2 미설치), JS 171 PASS, topology 5 PASS. 전체 3693 수집, 전체 실행 미수행. 사용자 적용 목표 3693/171/5, 집중 193. 실제 HCL 신규 테스트는 없음; 기존 2개 집중 HCL 테스트는 사용자 검수 필요. Git/실제 AWS/S8 미검증, 출시 PENDING.


## H2g.1e — Common direct-session projection and parity diagnostic

- H2g.1d 사용자 보고서: Python 7132→7167, JS237, snapshot 891, 42897/42897 phase records PASS, ZIP 7/7, 기존 ID 유실 0. 복원된 기준선 891/891 해시 확인. 실제 AWS/운영 검증 아님.
- H2D-R05/H2E-R03/R05: `backend/iac/session_projection.py`의 단일 local 계약을 Plan admission 및 분석용 projection에서 공유한다. 기존 web `AnalysisApp.analyze`에서 사용하던 Plan route 전체 제거를 엄격한 단일 IPv4 local 표현에 한정한다. 다른 경로, 중복, blackhole, 대체 target, propagation 등은 제거하지 않고 거부한다. 원본/표시 모델 불변, 기존 admission 완화 없음. HCL 명시 local과 implicit local 중복 UNKNOWN은 공식 증거 확보 전 유지한다.
- 기존 `python -m scripts.compare_terraform_inputs --hcl main.tf --plan plan.json`에 선택적 `--session request.json` 지원. request JSON은 source_resource, destination_resource (정확한 선언 주소), protocol (tcp/udp), source_port, destination_port 및 complete_config, complete_nacl_config, complete_routing_config, assume_direct_private, assume_tracked_response, assume_unmodified_default_nacl (명시 boolean) 필수. 하나의 동일한 확정 IPv4 및 subnet/VPC 주소가 양쪽에 있는 경우만 공통 정적 세션 비교. 미확정/민감/다중 주소/상이한 소속/입력 제한은 비교하지 않는다. 출력은 단계별 status, request/response forwarding, first blocker 비교이며 실제 패킷/정책 동등성/출처 진위 증명이 아니다. 양쪽 UNKNOWN 일치는 INCONCLUSIVE. 명시 HCL local의 UNKNOWN vs Plan REACHABLE은 DIFFERENT_PREDICTIONS로 드러낸다. 출력에 원시 IP/port/정책 값을 포함하지 않는다(기존 선언 비교에는 주소 포함). Terraform/provider 실행 및 외부 통신 없음.
- 신규 26 PASS, 확대 회귀 268 PASS / 26 HCL 파서 부재 실패 / 1 제외. 의존 테스트 제외 집중 재실행 268 PASS(5 deselected); JS237 PASS. 전체 7193 수집, 전체 실행 및 실제 Terraform/AWS/브라우저 미수행. 사용자 전체 회귀 목표 7193. H2E-R03 공식 local 의미론 및 R05 공식 비교, 기타 청산 모두 잔여. V1 기술부채 전량 청산 및 보안 계약 유지.


## H2g.1f — Conditional IPv4 candidate domain and hypothesis validation

- H2g.1e user evidence: Python 7167→7193, JS237, 893 snapshot files reported, all 43080 phase records PASS, ZIP 7/7 and zero prior ID loss. Restored baseline 893/893 hashes independently checked.
- CP-PRED-01..03/H2E-R04 partial: `backend.iac.prediction_domain.evaluate_domain` recomputes the existing exact-subnet constraint from a loader tuple and matches the existing projection. Only unresolved primary IPv4 on a supported EC2 declaration, /16–/28, explicit user assertion of standard AWS subnet reservations (first four and last IPv4 excluded). BYOIP/other reservation semantics not inferred. AWS reference: https://docs.aws.amazon.com/vpc/latest/userguide/subnet-sizing.html . Other exclusions are user assertions and visible same-subnet literal conflicts, not observed occupancy. Scope/account and occupancy completeness remain unproven; Plan mask checks prevent use of masked IP fields. Never assume a nonempty outer envelope establishes a nonempty feasible set. `conditional_cidr_coverage` ALL/NONE/SPLIT_ENVELOPE concerns only this conditional outer domain, never feasible MIXED; `feasible_predicate` UNKNOWN, allocation NOT_VERIFIED, connectivity NOT_EVALUATED. Bounded union arithmetic on intervals, no IP enumeration. Optional approved hypothetical candidate is checked against envelope and exclusions, but uniqueness NOT_ESTABLISHED and applied false. No actual overlay, no session admission change. Input tuple unchanged; no raw hypothetical IP or CIDR list in the new report. Request digest binds supplied request content, not authenticity or approval authority.
- CLI: `python -m scripts.predict_ipv4_domain --input plan.json --request request.json` (or local .tf files / supported project ZIP; optional --root/--tfvars). Request fields exactly: base_identity (existing loader fingerprint), resource (exact declaration address), standard_aws_reservations (explicit boolean), excluded_ipv4 (list of asserted same-subnet IPv4 addresses), cidrs (list of canonical IPv4 CIDRs to compare as a union), hypothesis (null or {"ipv4":"10.0.1.4","approved":true}). Example only; actual values from user's own input. No SDK, Terraform execution, external I/O, packet emission or credential access.
- Local 36 new PASS; focused 160 PASS, 1 real HCL deselected; JS237 PASS; total 7229 collected, full execution not performed (HCL parser unavailable). Still open: complete reservation/occupancy and provider provenance, correlated endpoint domains, ordered NACL and longest-prefix routing, SG union/ports/reply, actual hypothetical overlay and UI, official Terraform and Phase8 cross-check. No mandatory debt cleared. Live DENIED, release PENDING.


## H2g.1g — Conditional IPv4 policy partitions

- H2g.1f user evidence: Python 7193→7229, JS237, 896 snapshot files reported; 43266 setup/call/teardown records passed with exact coverage and no prior ID loss, ZIP 7/7. Restored baseline 896/896 verified before code edits.
- H2E-R04 and CP-PRED-02 partial: `evaluate_policy` reuses the internal conditional outer domain and partitions the address operand by normalized CIDR rule boundaries. It evaluates asserted SG allow union, NACL lowest matching rule number (implicit deny), and longest-prefix route state (tie UNKNOWN, no match NO_ROUTE). Rule ports are inclusive TCP/UDP 0..65535; ALL requires null ports. Each layer requires a separate explicit completeness assertion; incomplete layers return UNKNOWN even with matching rules. This is intentionally conservative. Same candidate address operand for all layers, not a packet path. No actual policy extraction, attachment, direction, stateful reply or next-hop resolution. Route ACTIVE is not evidence of forwarding. Joint counts preserve address correlation; no combined reachability verdict. Empty domains never produce vacuous allow. Feasible set and occupancy remain unproven. No resource mutation, overlay or session admission.
- CLI: existing `python -m scripts.predict_ipv4_domain --input plan.json --request request.json --policy`. Request exactly `{domain: <existing domain request>, protocol: "TCP" or "UDP", port: 443, sg: {complete_assertion: true, rules: [...]}, nacl: {complete_assertion: true, rules: [...]}, route: {complete_assertion: true, rules: [...]}}`. SG rules: `{cidr: "10.0.1.0/24", protocol: "TCP", ports: [443,443]}`; NACL same fields plus `number` (1–32766, unique) and `action` ALLOW/DENY; route rules: `{cidr: "10.0.1.0/24", state: "ACTIVE"}` with state ACTIVE/BLACKHOLE/UNKNOWN. Examples only, not observed AWS config. Maximum 256 rules per layer; request file limit 256 KiB. No raw rule list returned. Domain request retains its own existing CIDR union and hypothesis fields. Each layer assertion describes only the supplied directional normalized IPv4 rules; do not assert completeness for omitted/unsupported references, prefix lists, directions or route origins. Policy digest binds input content, not authenticity or trusted approval. SG references, NACL association, actual route target selection and both endpoint/port domains remain open. No Terraform/SDK calls or packet emission.
- Local focused 129 PASS including 32 new, one real HCL test deselected after confirmed missing hcl2 failure, JS237 PASS, total 7261 collected; full Python run and official Terraform cross-check not performed. 40 fixed-seed small-domain comparisons with independent address enumeration inside one test. All debt remains open; live DENIED; release PENDING.


## H2g.1h — Hypothetical direct-session projection

- H2g.1g user evidence: Python 7229→7261, JS237, 898 snapshot files reported; exact coverage of 43470 setup/call/teardown records, no prior ID loss, ZIP 7/7. Restored 898/898 snapshot hashes verified before code edits.
- H2E-R04 and CP-PRED-02/03 partial: one explicitly approved hypothetical EC2 private IPv4 address in a non-restricted HCL input, one already resolved peer, direct same-VPC TCP/UDP session only. Reuse existing session engine to follow linked SG, NACL and routing policies for request/response, rather than supplying asserted normalized rule lists. The existing completeness and tracking assumptions remain explicit. Validate candidate membership/reservation/exclusion and visible conflicts; reject overriding assigned or symbolic IP, ambiguous interface state, explicitly scoped provider/region endpoints and missing/ambiguous peer. Does not bypass Plan admission or modify ordinary web endpoints. Deep-copy resources and snapshot, do not return the overlay, and report only hypothetical session status/stages, separate from ordinary connectivity, which remains NOT_EVALUATED. The domain's hypothesis.applied remains False for the original; hypothesis_applied_to_copy marks the independent overlay. Address feasibility and uniqueness are not established. No live packets, Terraform execution, AWS operations or actual authorization.
- CLI: `python -m scripts.predict_ipv4_domain --input main.tf --request request.json --session`. Request exactly `{domain: <existing domain request including explicitly approved hypothesis>, session: <existing direct-session request>}`. Session fields: `source_resource`, `destination_resource`, `protocol` (tcp/udp), `source_port`, `destination_port`, `complete_config`, `complete_nacl_config`, `complete_routing_config`, `assume_direct_private`, `assume_tracked_response`, `assume_unmodified_default_nacl`. All flags must be booleans; ports 1..65535. Hypothesis names exactly one of the endpoints. This is conditional static evidence, not proof that the IP can be allocated or that the application responds. Actual UI, automatic full-domain extraction and joint range propagation, both-endpoint hypotheses, restricted Plan support, explicit local parity, official Terraform and AWS cross-validation remain open.
- Local 30 new tests passed within 234 focused tests; initial broad run had 16 missing-hcl2 failures (existing actual parser cases), exactly those 16 deselected for focused rerun. New tests use parser-shaped synthetic fixtures, not actual HCL parsing. JS237 passed; 7291 tests collected; full Python and official Terraform cross-check not performed. One new test initially expected UNKNOWN for unassigned web endpoint; corrected to assert the existing endpoint-selection rejection both before/after the hypothetical run. No existing tests or admission gates weakened. All debts remain open; live DENIED; release PENDING.


## H2g.1i — Joint hypothetical direct-session projection

- H2g.1h user evidence: Python 7261→7291, JS237, 900 snapshot files reported, ZIP 7/7 and 43656 setup/call/teardown records with exact coverage, no existing ID loss. Reconstructed 900/900 snapshot hashes match the preceding package target.
- H2E-R04 and CP-PRED-02/03 partial: the existing offline session request accepts either the previous single `domain` or exactly two `domains`, never both. Each independently approved IPv4 hypothesis must refer to a different exact session endpoint, with a matching original input fingerprint. Both are validated on the original HCL model before a single deep-copy projection; refuse duplicate candidates, visible conflicts, cross-VPC pairs, existing/ambiguous addresses, invalid reservations, restricted inputs and unsupported sources. Reuse the same static request/response evaluator and keep both original and ordinary connectivity results unchanged. Dual result uses schema `cloudpath-hypothetical-session-v2` and `domains`; single result remains v1. No IP allocation, feasible set, or live packet delivery is established. Existing CLI `--session` works with either form. No actual AWS, Terraform or network operations introduced.
- Local focused regression 176 passed, including 31 new tests. JS237 passed, 7322 tests collected. Full Python and official Terraform cross-validation not performed locally; hcl2 unavailable. Dual hypotheses still specify concrete assumed addresses; whole joint-domain propagation, restricted Plan admission, UI, official Terraform and actual AWS validation remain open. All debts remain open; live DENIED; release PENDING.


## H2g.1u — 독립 NACL/Route 선언 비교 (H2E-R01 부분 구현)

- 인라인과 독립 선언을 정확한 소유자 참조 및 명시적 IPv4 규칙으로 정규화한다. NACL 방향·규칙 번호·행위·포트와 route 목적지 및 지원 대상(기존 local/IGW/NAT subset)을 기존 normalizer에 전달한다. 기존 `other_inline_declarations`는 보존하고 `other_policy_declarations` 필드를 추가한다. CLI 및 기존 웹 JSON 결과에 포함되며, 값 또는 native ID는 새 필드에 출력하지 않는다.
- 혼합 소유, 미확정/민감 Plan 값, 미확정 소유자, 중복 규칙/목적지, IPv6, Prefix List, 전파, 기본값 추론 및 미지원 대상은 NOT_COMPARABLE. Plan의 provider-managed inline 표현과 독립 선언이 함께 있을 때도 추론하지 않는다. 선언 일치는 실효 정책 일치 또는 통신 성공을 의미하지 않는다. 세션 판정, admission, AWS/Provider 실행 및 외부 통신 정책 변경 없음.
- 신규 40 PASS(합성 및 parser-shaped HCL/Plan adapter 포함); 집중 136 PASS / 기존 실제 HCL 2개 제외(최초 136 PASS/2 FAIL, hcl2 미설치); JS237 PASS; 동일 제작 환경 collection 7552→7592, 유실 0. 전체 사용자 검수 및 원본 14식 비교 대기. 실제 Provider 비교 0/6, Phase 8 검수대기; H2E-R01 전체 구현 완료 아님.


## H2g.1v — IPv6 및 Prefix List 선언 비교 (H2E-R01 부분 구현)

- H2g.1u 사용자 전체 회귀 7592 Python / 237 JS / 고정 표현식 14 MATCH / 920 스냅샷 확인 기록, 제작 복원본 920 해시 일치.
- NACL 및 Route의 명시 IPv6 CIDR 정규화와 인라인/독립 표현 비교. IPv4/IPv6/Prefix List 목적지 혼합, 중복 규칙/목적지, 미확정/민감 값은 비교 불가. 기존 route target subset 유지. ICMP, 전파, 기본값 추론 및 미지원 target 미해결.
- SG/Route에서 양 입력의 관리형 Prefix List 리소스 주소 참조만 비교. Plan의 유일하고 비마스킹된 native ID 링크를 논리 주소로 정규화. 외부 ID/미확정/누락/잘못된 타입은 비교 불가. 목록 내용, 실제 배포 정체성, 실효 정책 및 통신 판정 아님. Prefix List 리소스의 기존 session 지원 제한 유지.
- 신규 36 PASS, 집중 211 PASS (기존 실제 HCL 3개 hcl2 부재로 제외), JS237 PASS; 동일 제작 환경 전체 수집 7592→7628, ID 유실 없음. 사용자 전체 회귀 및 14식 비교 대기. 보안 계약 및 최종 청산 조건 변경 없음.


## H2g.1w — ICMP 및 ENI 선언 비교 (H2E-R01 부분 구현)

- H2g.1v 사용자 전체 회귀 7628 Python / 237 JS / 고정 표현식 14 MATCH / 921 스냅샷 확인 기록, 제작 복원본 921 해시 일치.
- NACL 인라인/독립 명시 ICMP type/code 정규화, IPv4/IPv6 CIDR 주소족 대조, wildcard 제약 확인. NACL 포트 둘 다 미기재 또는 명시적 0만 지원. SG 교차 입력 선언 비교는 명시적인 from_port/to_port type/code 및 기존 논리 참조/주소족 지원 범위. Provider의 모든 타입/코드 유효성 및 기본값은 판단하지 않음. 기존 공통 모델 SG inline subset 제한 유지.
- ENI route의 정확한 리소스 .id 참조 비교. Plan의 기존 유일하고 비마스킹된 native ID 링크를 재사용. 실제 ENI 전달이나 중간장비 판정은 하지 않음. 전파 및 다른 미지원 대상, 전체 기본값 의미론, Prefix List 실제 목록 비교는 잔여.
- 공식 문서 검토: https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/network_acl_rule ; https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/network_acl ; https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule ; https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/route . 실제 설치 Provider 비교는 Phase 8 대기.
- 신규 42 PASS, 집중 170 PASS (기존 실제 HCL 1개 hcl2 부재로 제외), JS237 PASS; 전체 수집 7628→7670, 기존 로컬 ID 유실 없음. 전체 사용자 회귀 대기. 기존 session, admission, 보안 및 최종 청산 조건 유지.


## H2g.1x — Route 대상 및 VGW 전파 선언 (H2E-R01 부분 구현)

- H2g.1w 사용자 전체 회귀 7670 Python / 237 JS / 고정 표현식 14 MATCH / 922 스냅샷 확인 기록, 원본 복원본 922 해시 일치.
- VGW, TGW, VPC peering, VPC endpoint, IPv6 egress-only gateway의 정확한 리소스 .id 논리 참조 비교. 대상 타입 불일치, 누락, 미확정 및 민감한 참조는 비교 불가. 외부 ID 또는 실제 배포 동일성 추정 없음.
- 명시적 propagating_vgws 및 독립 VGW 전파 선언 비교, 혼합 소유/중복/불명확한 소유/미확정 Plan 값 거부. Plan의 기존 유일 ID 정규화 재사용, 명시 빈 Plan 목록의 기존 누락 처리 유지. 독립 전파 리소스 존재 시 정적 정책 종합 비교 보류. 실제 전파된 경로·전달은 판정하지 않음. 기존 direct-session 및 미지원 리소스 제한 유지.
- 공식 문서: https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/route ; https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/route_table . Provider 종합 실측은 Phase 8 대기.
- 신규 53 PASS, 집중 224 PASS (기존 HCL 파서 의존 1개 제외), JS237 PASS, 수집 7670→7723 기존 로컬 ID 유실 없음. 전체 사용자 회귀 대기. 기본값, 실제 Prefix List 목록, 미지원 Route 대상 및 복합 경로는 잔여.


## H2g.1y — 관리형 Prefix List 목록 비교 (H2E-R01 부분 구현)

- H2g.1x 사용자 전체 회귀 7723 Python / 237 JS / 고정 표현식 14 MATCH / 923 스냅샷 확인 기록, 제작 복원본 923 해시 일치.
- 명시 IPv4/IPv6 address_family, max_entries, 정규 CIDR 집합 비교. 인라인 entry 또는 정확한 단독 소유자 참조의 독립 entry만 지원. 비교 결과는 선언 주소와 상태만 출력. 설명·태그 및 배포 정체성, 실제 membership, 계정/region, 용량 정책의 AWS 유효성은 비교하지 않음.
- 혼합/누락 소유, 미확정/민감 Plan 값, 주소족 불일치, 중복/비정규 CIDR, 512개 초과 및 명시 용량 초과는 비교 불가. 미기재와 명시 빈 목록 구분. 독립 entry와 Plan에서 자동 표시된 inline entry 혼재 시 소유권 추정 금지. Plan metadata 부족 시 비교 불가. 기존 지원 제한 및 세션 admission 유지.
- 공식 문서 검토: https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ec2_managed_prefix_list ; https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ec2_managed_prefix_list_entry . 설치 Provider 실측은 Phase 8 대기.
- 신규 41 PASS, 집중 294 PASS (기존 실제 HCL 1개 hcl2 부재로 제외), JS237 PASS; 동일 제작 환경 collection 7723→7764, ID 유실 0. 신규 HCL은 parser-shaped 합성으로 검수, 전체 사용자 회귀 대기.

### H2 종료 조건 재대조 (구현 단계 기록)

- H2D-R01/R04: 비활성/중첩 Dynamic/Provider alias/Data Source 선언 및 Schema 검사와 웹 연결의 지원 계약 구현, 미지원 의미론/데이터 관측 및 소속 통합 잔여. 공식 Provider 증거 P8-QA-PROVIDER-01 대기.
- H2D-R02/R03: bounded symbolic/중첩 for/splat/복합 타입 및 14식 비교 구현, 일반 symbolic 연산/전체 함수 의미론 지원 계약 잔여.
- H2D-R05 및 H2E-R02/R05: 공통 주소/선언·인스턴스 비교 및 웹 진입 구현, 공통 모델/출처/가정 및 반복 Plan 정책 통합 잔여.
- H2E-R01: 독립/inline SG/NACL/Route, IPv6, ICMP, 논리 Prefix List 참조, Route 대상/VGW 전파 선언, Prefix List 목록 비교 구현(목록 비교는 사용자 회귀 대기). Provider별 기본값 및 잔여 대상/실효 정책 연계 잔여.
- H2E-R03: bounded direct-session projection 구현, 실제 local 생성/대체/blackhole 의미론 및 H3 공통 경로 잔여.
- H2E-R04: 가상 IPv4 후보/조건부 분할/양쪽 endpoint 가정 구현, 전체 도메인 및 상관 제약·정책 통합 잔여.
- H2 전체 종료 또는 부채 청산을 선언하지 않는다. Phase 8 영역별 실측 계획 및 최종 승인 분리, 실제 AWS DENIED, 출시 PENDING, CP-DEBT-001~017 기존 완료 조건 유지.

## H2g.1z — NACL 선언 기본값과 전체 프로토콜 (H2E-R01 부분 구현)

- 독립 HCL NACL egress 생략 시 문서화된 false 사용. Plan 생략은 비교 불가. 독립 전체 프로토콜(-1/all)에서 문서상 무시되는 포트는 생략 HCL 또는 명시 정수 범위 값만 정규화, 미확정/민감/null 및 누락 Plan은 비교 불가. 인라인 all은 명시 0/0만 지원. 실제 정책 효과나 세션 admission 변경 없음.
- 문서: https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/network_acl_rule ; https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/network_acl . 설치 Provider 버전별 실측은 Phase 8 대기.
- 신규 49 PASS (집중 347 PASS에 포함), 실제 HCL 의존 기존 2 제외, JS237 PASS, 수집 7764→7813 기존 ID 유실 0. 전체 사용자 회귀 대기.
- H2 종료 아님: H2D-R01~05 및 H2E-R01~05 잔여 의미론·공통 모델·예측 제약 통합 유지. 기본값 전반 또는 Route 대상 전체 지원 선언 금지.


## H2g.1ad — 통합 개발 및 Phase 8 검수 준비

- H2g.1ac 사용자 검수: Python 8010, JS237, 14식 MATCH, 929 해시 복원 확인, 원시 단계 24030/24030 및 기존 ID 유실 0.
- 연관 기능 통합 패치: 리터럴 생성/조건/집합/문자열/정수 함수 16종, opaque symbolic 구조 함수 5종 및 Module 정적 세션 연계 시험. 신규129, 집중1209, JS237, 기존 HCL 의존11 제외, 로컬 수집8010→8139, 기존 ID 유실0. 전체 사용자 회귀 대기.
- `PROJECT_VISION.md` 사용자 결정 및 `docs/PHASE_7_H2_VERIFICATION_READINESS.md`에 H2D/H2E/CP-PRED의 구현 증거·잔여 구현·Phase8 검수 항목 연결. 구현 완료와 최종 청산을 구분하며 실측을 H2 종료 선행조건으로 강제하지 않음. 미구현 필수 기능은 계속 추적. H2 종료 및 모든 부채 청산 미선언. 실제 AWS DENIED, 출시 PENDING.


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
