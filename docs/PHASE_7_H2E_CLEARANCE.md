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
