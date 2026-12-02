# CloudPath Analyzer — 기술 부채 및 출시 게이트

- 기준: Phase 7-G1 사용자 환경 1,869 Python PASS 및 CLI 7/7 (2026-11-28). 7-F4 사용자 Python 1,813 PASS, JavaScript 27 PASS 및 TEST A/B/C 브라우저·JSON 검수 완료. 7-G2 목표 1,912 Python PASS 사용자 검수 대기.
- 목적: 실제 인프라 배포 전 검증 및 배포 후 운영 진단에 활용 가능한 로컬 웹 분석기.
- 운영 결정: V1은 사용자가 필요할 때 로컬에서 시작·종료하는 단일 사용자 도구. 공개/다중 사용자 운영은 별도 승인 및 보안 게이트가 필요하다.
- 상태: OPEN / PARTIAL / IMPLEMENTED (합성 테스트 완료, 사용자 검수 대기) / VERIFIED (명시된 완료 증거 확보) / DEFERRED (별도 범위 결정). 합성 테스트만으로 실제 AWS 검증을 대체하지 않는다.

## V1 필수 및 범위 결정 대장

| ID | 문제와 영향 | 상태 | 완료 조건 | 단계 |
|---|---|---|---|---|
| CP-DEBT-001 | HCL 변수, locals, tfvars, 로컬 module, count/for_each, dynamic, provider alias, data source 및 Plan 해석 부족 | OPEN | 대표 복합 IaC를 배포 없이 해석; 값/관계가 불명확하면 근거와 추가 입력을 표시; 외부 코드 자동 실행 금지 | 7-H |
| CP-DEBT-002 | SG 참조 및 self-reference, prefix list, 계정/연결 유형별 정책 | PARTIAL | 직접 동일 VPC의 확인된 ENI 참조 단위 검수; prefix list 실제 목록/버전 및 누락 처리; AWS-managed 목록과 실제 수집·통합 검수; 교차 VPC/중간장비/변환 경로에 대한 지원 범위와 실환경 교차 검증 | 7-D5e 이전/7-H |
| CP-DEBT-003 | 동일 subnet의 EC2/ECS/서로 다른 EKS node 통신 및 실환경 검증 | PARTIAL | 직접 ENI 경로, NACL 비적용 조건 및 중간장비 예외를 구별하고 정상/차단/미확정 검수 | 7-D5f |
| CP-DEBT-004 | 동일 node 및 동일 Pod 통신, Service hairpin/SNAT 등 | PARTIAL | node 내부 경로와 VPC 정책을 구별; 최소 지원 조건 및 미지원 판정 명시 | 7-D5f |
| CP-DEBT-005 | ELB-to-task, 외부 client, 다중 target/가중치, ECS revision, NLB source IP 처리 | PARTIAL | 대표 외부 client→ELB→ECS→DB 경로 및 독립 backend/health checks 검수; 미지원 listener/rule/rollout 조건 표시 | 7-D5e/7-H |
| CP-DEBT-006 | 실제 AWS/Kubernetes/CNI 원본 수집 및 스냅샷 정규화 부족 | OPEN | 읽기 전용 수집, 권한·페이지네이션·수집 시각·누락·변경 검증, 실제 원본 및 결과 대조; CNI 로그와 raw PolicyEndpoint/agent/eBPF 증거 범위 기록 | 8-A |
| CP-DEBT-007 | Terraform/Plan/AWS 공통 모델 및 다중 VPC·서비스 연속 경로 미통합 | OPEN | 입력 출처/가정/미확정 보존; 업로드→통합 구조도→가상 Packet Trace를 CLI 없이 검수; AWS 관측과 비교 | 7-H/8-B |
| CP-DEBT-008 | 로컬 웹 운영 보안 및 민감정보 | OPEN | 기본 loopback, 명시적 기동/종료, origin/token 및 파일 검증, 안전한 출력, 민감정보 보관/삭제, 실행 시간/메모리 제한, 동시 요청/입력 교체 격리, read-only 검수; 외부 바인딩 금지 기본값 | 8-C |
| CP-DEBT-009 | CP-6.2-UI-001 및 브라우저 통합 검수 미완료 | OPEN | 재현/수정/회귀 및 실제 브라우저 검수; 배치 편집·복원·입력 교체·차단 표시 검증 | 8-B |
| CP-DEBT-010 | 대규모 입력 분석·렌더링·성능 | OPEN | 합의된 규모 및 시간 목표, 측정 환경·결과 기록; 초과 시 취소/부분 분석/명확한 오류 | 8-C |
| CP-DEBT-011 | Service DNAT 및 CNI 실제 적용 증거, proxy/conntrack 미검증 | PARTIAL | D5c/D5d 합성 시나리오 유지; 실제 원본 수집과 비교; 동일 node/포트 변환 등의 지원 범위 명시 | 7-D5f/8-A |
| CP-DEBT-012 | DNS/TLS/OS firewall/runtime listener·application 상태 | OPEN | 지원/미지원 매트릭스에 명시, 별도 증거 없으면 실제 서비스 성공 확정 금지 | 7-H/8-A |
| CP-DEBT-013 | 관리형 서비스 RDS/S3/Endpoint 및 IAM | PARTIAL | V1 지원 경로 및 정책 평가, 네트워크와 인증·인가 결과 구분 | 7-E~G |
| CP-DEBT-014 | 실제 AWS 비교 검증 및 출시 증거 | OPEN | 대표 HCL/Plan/Inventory 시나리오의 일치 또는 차이 설명, 실제 구성과 관측 비교, 전체 회귀·E2E 증거, Git 태그 | 8-A~E |
| CP-DEBT-016 | 사용자 친화적 자연어 진단 및 증거 연결 | PARTIAL | 모든 V1 분석 화면에서 최초 차단/미확정과 독립 검사, 조건부 응답, 관련 리소스 및 근거, 미지원 사유를 설명; 판정 코드·원본 JSON 보존; 외부 AI 없이 재현 가능; 미등록 사유는 명시하고 출시 전 범위 검수 | 7-D6r/7-H/8-B |
| CP-DEBT-015 | Docker 기반 로컬 설치·배포 | OPEN | Dockerfile/Compose/ignore, non-root, localhost port, 최소 권한, 자원 제한, 의존성 고정 및 이미지 스캔, 데이터 보호, clean-host pull/start/stop/restart, 브라우저 E2E, 버전 태그와 digest 검수 | 8-D~E |

| CP-DEBT-017 | Analyzer 외부 통신 차단 및 독립 Collector 최소 권한·자동 수집 보안 미검증 | OPEN | SEC-001~016, 승인된 읽기 전용 예외, 계정 격리, 원본/Manifest 자동 생성, 오프라인/native/Docker egress 및 권한 검수, 실제 AWS 검증 전 모의 보안 게이트 | G5-S0/H2~H4/8-A~E |

## 공개 운영 확장 게이트 (V1 로컬 출시와 분리)

CP-DEBT-PUBLIC-001 — DEFERRED: 인증·인가, TLS, 테넌트 격리, 운영 서버, 안전한 자격증명 관리, 업로드 보관/삭제 정책, 운영 모니터링 및 동시 사용자 부하. 공개 또는 다중 사용자 운영을 시작하기 전 별도 승인 및 검수. 로컬 서버를 그대로 외부에 공개하지 않는다.

## 관리 규칙

- 기존 V1 필수 범위는 유지한다. V1에서 제외하려면 사용자 동의 및 영향/대안/후속 시점을 기록한다.
- 매 단계에서 변경된 ID, 지원 프로파일, 남은 제한, 회귀 테스트와 CLI/브라우저/실환경 증거를 기록한다.
- OPEN/PARTIAL인 필수 과제는 출시 전에 해결하거나 사용자가 승인한 범위 제한과 안전한 UNKNOWN 처리 및 검증 증거를 남긴다. 필수 E2E 및 실제 AWS 검증 자체는 생략하지 않는다.
- 정책 규칙이 확인되지 않으면 허용/차단을 추측하지 않는다. 최초 차단 후 검사는 독립 근거이며 실제 도달을 의미하지 않는다.

## 변경 이력

- 2026-11-28 / 7-D5d-SG: 공통 정책 평가에 직접 동일 VPC private ENI SG 참조 후보를 추가. EC2/ECS/EKS의 기존 cross-subnet 검증에서만 opt-in. 동일 SG 소속만으로 허용하지 않으며 명시적 self-reference 필요. CIDR 규칙의 기존 합집합 및 조건부 응답 의미 유지. Prefix List, 교차 VPC 참조, 동일 subnet, ELB 경로, 실제 AWS 검증은 미완료. CP-DEBT-002는 PARTIAL 유지.

- 2026-11-28 / 7-D5d-PL: customer-managed IPv4 SG Prefix List 정규화 보조 증거 및 EC2/ECS/EKS 직접 통신 분석 opt-in. 동일 inventory digest, region, 300초 전체 수집 창, 안정 상태, metadata before/after 및 entries version 일치, 완전한 페이지 수집 주장, CIDR 검증 필요. 누락/불일치/미지원은 UNKNOWN; 명확한 다른 허용 규칙은 유지. 실제 수집·AWS-managed 목록·prefix-list route·ELB/peering/TGW/Service/CNI 웹 통합은 후속. CP-DEBT-002 PARTIAL 유지. Docker Hub 이미지 배포 및 로컬 컨테이너 실행을 V1 게이트 CP-DEBT-015로 추가.

- 2026-11-28 / 7-D5e: CP-DEBT-005 PARTIAL (internal same-VPC cross-subnet node-specific ALB and non-preserving NLB conditional frontend/backend/health legs implemented; SG reference and optional customer-managed prefix list reuse). Preserve-client NLB forwarding/SG semantics and return tuple, external ingress, same-subnet, full multi-target/rollout and actual node mapping/collection remain open; target health and live session not inferred. CP-DEBT-002 remains PARTIAL. Synthetic tests are not real AWS validation.

- 2026-11-28 / 7-D5f: CP-DEBT-003/004 PARTIAL. EC2, ECS, cross-node EKS and correlated ELB-to-task direct same-subnet IPv4 TCP legs use distinct ENI evidence and a normal local configuration guard, not a route-table traversal. No NACL boundary on the conditional direct path; SG checks remain. Unusual/missing local configuration is UNKNOWN. Ordinary secondary-IP VPC CNI same-node distinct Pod direct path checks NetworkPolicy, with conditional host-local delivery and no VPC boundary; actual host routes, hooks and listeners unverified. Same Pod container listener, same-node Service/hairpin/SNAT, same-node historical CNI event direction, and legacy hypothetical ELB node path remain unresolved. Cross-node same-subnet Service translation reuses the direct leg; no target or conntrack attestation. EC2 viewer contract skips NACL and Route Table anchors and checks local configuration against graph. Actual browser and AWS validation pending. CP-DEBT-005/011 remain PARTIAL.

- 2026-11-28 / 7-D6: Added separate workload snapshot viewer and bounded stateless web adapter for existing ECS/EKS engines, with configuration relationship cards, independent trace legs and historical CNI comparisons. Existing CP-DEBT-002/003/004/005/011 limitations remain; no new runtime semantics claimed. CP-DEBT-007/009 remain OPEN: unified Terraform/Plan/AWS topology, full browser acceptance, upload/layout defects and real-world scenarios are not closed by this viewer. CP-DEBT-008/014/015 remain open for local operations, real evidence and Docker release checks.

- 2026-11-28 / 7-D6r: workload viewer rule-based Korean diagnostics, first stop and independent checks separated; request/conditional response and historical CNI evidence distinct. Engine verdict and raw JSON unchanged. Other viewers and full reason coverage remain CP-DEBT-016 PARTIAL. No actual AWS or browser HTTP acceptance claimed by this change.

- 2026-11-28 / 7-E1: CP-DEBT-013 PARTIAL — RDS logical configuration and provisioned private IPv4 instance/cluster endpoint candidates, subnet group and SG correlation, writer/reader member roles. No inferred IP/ENI or runtime target. Classic Multi-AZ standby, actual DNS/ENI association, EC2/ECS/EKS network legs, failover, other endpoint profiles, DB authentication, raw collection, web diagnostics and real AWS validation remain open. CP-DEBT-012/016 remain open/partial respectively.

- 2026-11-28 / 7-E2: CP-DEBT-013 remains PARTIAL. Private same-VPC RDS instance TCP conditional path for EC2/ECS/EKS with source-specific normalized DNS/ENI assertions, TTL/collection window and exact configuration correlation; SG references, optional customer-managed prefix lists, same-subnet/NACL and conditional return checks reused. EKS standard non-Pod external IPv4 egress ipBlock/except supported only under direct untranslated profile; Pod-to-Pod ipBlock remains unresolved. DNS/ENI assertions not authenticated; no raw DNS or AWS collection, current ownership, actual traffic, DNS transport, failover, writer/reader routing, proxy, TLS or DB authentication proof. 7-E3/E4 and 8-A acceptance remain required; CP-DEBT-012/016 unchanged.

- 2026-11-28 / 7-E3: CP-DEBT-013 PARTIAL. Private IPv4 provisioned cluster writer/reader DNS/member/ENI correlation reuses instance network checks (EC2/ECS/EKS); one source-specific DNS candidate, no reader selection guarantee; Aurora reader fallback only with no configured readers. Non-Aurora cluster requires three members in three AZs. Historical EC2 comparison validates both snapshots independently, stable resource/member identity, time order and same logical endpoint/source. Writer role or classic Multi-AZ primary AZ change candidate is not proof of failover, recovery or downtime. Raw collection, real AWS, reader distribution, transient DNS behavior, other profiles, web diagnostics remain pending.

## V1 기술 부채 집중 상환 순서 (2026-11-28 합의)

- 7-E3~E4, 7-F, 7-G: 관리형 서비스와 IAM 분석 완료.
- 7-H1: 공통 SG/Prefix List/전달 예외, 외부 ELB, NLB source preservation, 대표 다중 target/revision, 기존 엔진 연계 보완.
- 7-H2: HCL 변수/locals/tfvars/module/count/for_each 및 Plan 해석 고도화.
- 7-H3: 공통 모델 및 연속 경로 통합.
- 7-H4: 통합 웹 및 자연어 진단.
- 8-A~E: 실제 읽기 전용 수집·AWS 교차 검증, 브라우저 E2E/UI 결함, 보안·성능, Docker 패키징과 독립 호스트 검수.
- 기존 필수 조건을 제거하지 않는다. V1.x 이관은 별도 사용자 동의와 UNKNOWN 처리 및 검수 증거 필요.

- 2026-11-28 / 7-E4: RDS snapshot web adapter and Korean diagnostics added; configuration, source-specific session, historical comparison, raw export. CP-DEBT-013/016 remain PARTIAL. Existing engine semantics and all V1 requirements preserved. Actual browser HTTP acceptance, real AWS collection and unified analysis remain open.

- 2026-11-28 / 7-F1: CP-DEBT-013 PARTIAL. Same-region IPv4 Interface ENI/subnet/SG and declared DNS configuration, S3/DynamoDB Gateway active prefix-list route-table correlation. No service prefix-list identity/entries/route selection, actual DNS, network policy verdict or authorization. CP-DEBT-002 remains PARTIAL (AWS-managed prefix lists and route selection pending); CP-DEBT-006/014 raw collection and real validation remain OPEN. CP-DEBT-016 Korean diagnostics required in 7-F4. No existing release requirement removed.

- 2026-11-28 / 7-F2: CP-DEBT-013 PARTIAL. Source-bound explicit Interface Endpoint DNS/ENI observation (single IPv4 answer, declared endpoint-specific name), same-VPC EC2/ECS/EKS conditional TCP/443 network legs, shared RDS direct policy evaluator, SG reference and optional customer-managed prefix list, ordinary EKS non-Pod egress policy, same-subnet and conditional reply. Private DNS service-name selection including S3 inbound-only mode, multiple answers, DNS transport, coexisting gateway prefix-list route resolution, service-side forwarding, endpoint policy/IAM/TLS/API success and raw/actual AWS evidence remain unresolved. CP-DEBT-002/006/012/014/016 unchanged; 7-F3/F4, 7-G, 7-H and actual acceptance remain mandatory. No release requirement removed. User-confirmed baseline: 1676 Python + 17 JS; F2 expected 1721 Python pending user regression.

- 2026-11-28 / 7-F3: CP-DEBT-002/013 PARTIAL. Versionless AWS-managed S3/DynamoDB IPv4 prefix lists (asserted AWS identity, complete matching reads, v2 envelope); opt-in prefix expansion and route priority with ambiguous overlap UNKNOWN; Gateway TCP/443 conditional source-bound DNS/route and EC2/ECS/EKS source policies, no invented endpoint ENI or SG, conditional source return only. RDS/Interface direct evaluator opt-in prefix selection; other callers, broader managed-list profiles, inter-VPC SG, collection and actual AWS validation remain open. Alternate NAT/IGW route selected but not composed. Private DNS, all answers, S3 bucket-specific hostnames, source translation, endpoint policy/IAM/API and web diagnostics remain pending. CP-DEBT-006/012/014/016 unchanged; no existing V1 requirement removed.

- 2026-11-28 / 7-F4: CP-DEBT-013/016 remain PARTIAL. Separate local Endpoint web viewer for configuration and EC2/ECS/EKS Interface/Gateway TCP constraints; Korean first-stop/independent/conditional response diagnostics, DNS/prefix-list and selected route evidence, alternate route UNKNOWN, unchanged result JSON. Existing engine verdicts and topology input preserved. HTTP API and offline Chromium checks independently passed; user HTTP browser and real AWS verification pending. Private DNS, multi-answer selection, alternate route composition, broader caller integration, IAM and resource policy still required. No V1 requirement removed.

- 2026-11-28 / 7-G1: CP-DEBT-013 PARTIAL. Offline same-account S3 GetObject/ListBucket policy candidates, hypothetical IAM role/user ARN, complete asserted identity/bucket/endpoint documents, bounded Action/Resource/Principal and selected scalar Condition operators. Explicit deny precedence; identity or bucket grant plus endpoint allow within asserted profile only. Missing/unsupported evidence remains UNKNOWN, not inferred default endpoint policy. No authenticated policy attachment or network correlation, actual identity, session/boundary/SCP/RCP, cross-account, KMS/ACL/access points, API or live AWS validation. 7-G2+ network binding, scope extensions and Korean web diagnostics still required. No V1 requirement removed; F4 user TEST B/C and regression logs pending.

- 2026-11-28 / 7-G2: CP-DEBT-013 PARTIAL. Recompute existing Interface/Gateway network and S3 policy results independently; explicit hypothetical request binding over network result and authorization evidence identities, same endpoint/VPC/service, HTTPS assertion, snapshot/TTL window and exact submitted Endpoint Policy content. Separate network request/conditional return, authorization and overall access candidates; later policy denial is independent if network blocked, alternative NAT route cannot establish Endpoint Policy applicability. Actual principal attachment, identity/bucket policy provenance, context authentication, additional policy layers, KMS/ACL, cross-account, API success, web diagnostics and real validation remain pending. No V1 requirement removed. G1 corrected deployment script verified by user.

- 2026-11-28 / 7-G3a: CP-DEBT-013 PARTIAL. Separate offline IAM role/user direct attachment evidence linked to exact G1 input digest; stable principal ID, repeated complete attachment lists, inline owner/content and managed policy default version/ID, exact identity document multiset. User groups, boundary/session, actual source role/STS, bucket provenance, organizations, cross-account, KMS/ACL, G2 network binding, web diagnostics and real AWS validation remain open. No existing engine or release requirement changed. 50 new focused tests; user full regression pending (1962 expected). CP-DEBT-016 unchanged.

- 2026-11-28 / 7-G3a.1: CP-DEBT-013 remains PARTIAL. Normalized IAM registration accepts three asserted provenance layers and account-bound identity/policy/attachment references, with explicit isolated what-if operations tied to the base digest. No permission verdict, no effective completeness attestation, no AWS API or source changes. Raw AWS/Terraform adapters, membership, workload binding, boundary/session and broader authorization, unified evaluation, manual web management and live validation remain required. CP-DEBT-007/008/014/016 unchanged. 7-G5 local IAM management and 7-H2/8-A adapter scope added without removing any V1 requirement. User-confirmed G3a baseline 1962 Python tests.

- 2026-11-28 / 7-G3a.2: CP-DEBT-013 PARTIAL. Exact-scenario normalized relationship assertions; User-to-Group membership, separate EC2/ECS/EKS application and auxiliary role candidates, direct/group policy references and separate boundary references. No trust, actual service record correlation, runtime identity or authorization evaluation; missing/ambiguous references remain UNKNOWN. Raw adapters, membership/binding overlay editing, G1/G2/G3a integration, remaining authorization layers, UI and live validation remain required. User-confirmed G3a.1 baseline 2004 Python tests; 40 new focused tests, full regression target 2044 pending. No V1 requirement removed.

- 2026-11-28 / 7-G3b: CP-DEBT-013 PARTIAL. Independent identity-grant restriction analysis with exact G1/G3a input binding, asserted boundary attachment/version correlation, explicit absent/present/unknown completeness, hypothetical role-session inline/managed policy set and separate layer results. No final resource authorization, actual STS session or source binding, G3a.1/.2 effective policy composition, SCP/RCP, cross-account, KMS/ACL, G2 integration, raw collection, web UI or live validation. Resource-policy implicit-denial exceptions remain mandatory for G3e. User-confirmed G3a.2 baseline 2044 Python; 40 new focused tests, full regression target 2084 pending. No V1 requirement removed.

- 2026-11-28 / 7-G3c: CP-DEBT-013 PARTIAL. Independent same-account asserted Organizations SCP/RCP controls, exact G1 digest, root/OU/account path, per-level attachment completeness, explicit scope and enablement, SCP level allow and deny precedence, RCP default and custom deny checks. No actual organization collection or authenticated policy provenance, broader Organizations policy grammar/context, cross-account principal/resource account separation, STS binding, IAM inventory and G2/G3 unified composition, web UI or live validation. User-confirmed G3b baseline 2084 Python; 52 new focused tests; target 2136 pending user regression. No existing V1 requirement removed.

- 2026-11-28 / 7-G3d.1: CP-DEBT-013 remains PARTIAL. Separate direct cross-account S3 policy-path candidate diagnostic using G1 request validation and supported policy grammar, distinct principal and bucket accounts, identity + bucket + endpoint allow requirement, explicit deny precedence, asserted ownership scope and UNKNOWN for incomplete/unsupported evidence. No account delegation, AssumeRole, STS session, cross-account SCP/RCP or boundary/session integration, attachment/ownership provenance, public access controls, KMS/ACL, network integration, web or actual validation. Final authorization/API remain UNKNOWN. User-confirmed G3c baseline 2136 Python; 38 new focused tests; full regression target 2174 pending. No V1 requirement removed.

- 2026-11-28 / 7-G3d.2: CP-DEBT-013 remains PARTIAL. Independent S3 object encryption and KMS decrypt policy-path candidates bound to exact authorization digest and object/key ARN. SSE-S3/no KMS, ListBucket, symmetric customer-managed SSE-KMS, asserted key state, direct/delegated key policy grants, key-account distinction and bounded ViaService/CallerAccount/encryption context conditions. Unsupported modes, KMS grants, custom context, AWS-managed same-account policy, Bucket Key caching, live provenance/runtime identity, guardrails, ACL/ownership, public access, unified evaluation, adapters, web and real AWS validation remain open. No final authorization or API success claim. User-confirmed G3d.1 baseline 2174; 42 focused tests; full regression target 2216 pending user verification. No V1 requirement removed.

- 2026-11-28 / 7-G3d.3: CP-DEBT-013 remains PARTIAL. Independent asserted ownership, account ACL grant and public access block candidates for S3 read requests, exact G1 digest and resource binding, canonical-account mapping, public ACL suppression and cross-account public bucket restriction. No actual public policy classification or source provenance, no public grant applicability or third-party object policy integration, organization collection, unified authorization, adapters, UI or live validation. User-confirmed G3d.2 baseline 2216; 56 focused tests; full regression target 2272 pending user verification. No V1 requirement removed.

- 2026-11-28 / 7-G3e.1: CP-DEBT-013 remains PARTIAL. Bound unified report recomputes G1/G2/G3 independent evidence; exact sidecar digest/time and network result correlation, narrow direct identity/no-KMS/ACL-disabled same-account candidate, network and endpoint policy block candidates. Group/workload and STS binding, resource-grant exceptions, cross-account, KMS and ACL composition, authenticated evidence, raw adapters, UI and real AWS validation remain mandatory. User-confirmed G3d.3 baseline 2272; 40 focused new tests and 499 related tests passed locally; full regression target 2312 pending user verification. No V1 requirement removed.

- 2026-11-28 / 7-G3e.2: CP-DEBT-013 remains PARTIAL. Extend the bound unified report with exact same-account IAM User/Role resource grant candidates, known implicit-denial exceptions for User, mandatory boundary/session constraints for Role and independent explicit-denial findings. Preserve all existing evidence correlation, network, ownership, public access, organization and no-KMS scope gates. STS/wildcard/delegation, service-linked resource grants, group/workload/runtime binding, cross-account and KMS/ACL composition, raw adapters, UI and real AWS validation remain open. No final authorization/API claim. User-confirmed G3e.1 baseline 2312; 42 new focused tests and 541 related tests passed locally; full regression target 2354 pending user verification. One existing test expectation intentionally updated for the newly supported role-only bucket grant. No V1 requirement removed.

- 2026-11-28 / 7-G3e.3: CP-DEBT-013 remains PARTIAL. Narrow cross-account direct IAM user/role policy-path composition with manifest v2 and separately bound subject SCP and resource RCP hierarchies. Reuse identity/limit validators with explicit cross-account opt-in, preserving default contracts; validate both account scopes and shared-organization conflicts, require exact resource grant and existing network, ownership, public access and no-KMS gates. No global authorization/API or runtime identity proof. STS/delegation/wildcard grants, group/workload binding, KMS/ACL composition, broader grammar, raw adapters, UI and actual AWS validation remain open. User-confirmed G3e.2 baseline 2354 Python; 48 new focused tests, 589 related tests passed locally; full regression target 2402 pending user verification. No V1 requirement removed.

- 2026-11-29 / 7-G3e.4: CP-DEBT-013 remains PARTIAL. Bounded SSE-KMS decrypt composition re-evaluates correlated boundary/session and subject SCP/key-owner RCP for the separate action/key; require direct IAM decrypt allow, bucket-owner key account, endpoint region, no grants and no Bucket Key cache. Bucket-owned ACL-enabled resources supported, including a narrow cross-account account ACL alternative with independent direct IAM grant and complete policies, no matching deny, and public-access guardrails. Unsupported resource-only KMS, third-account key/objects, public ACL grants, cache, KMS grants, group/workload/runtime binding, raw adapters, UI and actual AWS validation remain open. User-confirmed G3e.3 baseline 2402; 46 focused new tests and 635 related tests passed locally; full regression target 2448 pending user verification. No V1 requirement removed.

- 2026-11-29 / 7-G3e.5: CP-DEBT-013 remains PARTIAL. Opt-in embedded normalized inventory/relationship/overlay identity evidence correlated to exact request, time window, effective document multiset and registered boundary metadata; IAM group grants, EC2/ECS/EKS application role selection with recomputed network selector matching, and isolated What-if evaluation. No proof of actual source credentials, workload role attachment or trust; normalized completeness and role links are assertions. Missing IDs, unsupported policies, conflicting documents, stale overlays and missing evidence remain unresolved. Raw collection/adapters, group/workload relation editing, wider IAM/STS/delegation, third-party keys/objects, KMS grants/cache, public policy classification, UI and actual AWS validation remain required. User-confirmed G3e.4 baseline 2448; 45 new focused tests, target 2493 pending user verification. No V1 requirement removed.

- 2026-11-29 / 7-G4a (pending user acceptance): CP-DEBT-013 and CP-DEBT-016 remain PARTIAL. Add stateless S3 upload adapter and Korean presentation foundation with unchanged engine result and explicit fallback. G3e.5 user-confirmed baseline 2493; 25 new focused tests, 705 related tests passed in assistant environment. Full regression, HTTP/UI integration, broader Korean coverage, browser E2E and actual AWS validation remain pending. No V1 requirement removed.


### Phase 7-G4b — S3 HTTP/UI

Local `/s3` and `/api/aws-s3` reuse G4a and the existing Host/Origin/token/body gates. Original bytes, stateless analysis, input-generation invalidation, explicit JSON export. No AWS calls. CP-DEBT-013 remains PARTIAL; browser E2E and AWS validation pending; user regression pending.


### Phase 7-G4c.1 — Clear prediction presentation

G4b user regression confirmed 2529 Python, 33 JS diagnostics and 5 topology tests; normal browser upload, result and export confirmed. Display input-based prediction directly, keep conditions and scope, UNKNOWN and original codes; one limitation notice outside verdict rows. Bilingual role labels and input help, natural text instead of JSON wrappers. No analysis engine/schema/security changes, CP-DEBT-013 and CP-DEBT-016 remain PARTIAL; detailed evidence, negative browser cases, E2E and actual AWS validation pending. No V1 scope reduction.


### Phase 7-G4c.2 — Scoped detail presentation

User-confirmed G4c.1 regression: 2536 Python, 39 JS diagnostics, 5 topology tests. Add presentation-only structured details derived from existing result, separated request/response and independent checks, account scope and IAM grant path, policy layers, KMS and its independent limits, ACL/ownership/public access, original evidence paths with on-demand expansion. No result/engine or HTTP security contract changes. Missing results remain unassessed; unknown codes use fallback. Analysis notice remains separate. G4c.2 local focused 58 Python, related 738 Python, 43 JS diagnostics, 5 topology tests; full target 2551 pending user environment (python-hcl2 unavailable locally). Normal browser case from G4b confirmed; G4c.1/2 visual validation, negative browser cases and actual AWS remain pending. CP-DEBT-013 and CP-DEBT-016 remain PARTIAL. No V1 requirement removed.

### G4c.3 시각적 보완 기록
- CP-DEBT-013/016 PARTIAL 유지. 2551 PASS 사용자 기준선 유지; S3 UI 강조 및 JS 테스트 추가, 브라우저 시각적 재검수/실제 AWS 검증 미완료. 다른 진단 화면의 일관성 확대는 H4에서 검수한다.

- 2026-11-29 / 7-G5a (pending user acceptance): CP-DEBT-013/016 remain PARTIAL; CP-DEBT-015 remains OPEN. Local IAM workspace adapter reuses existing registration and relationship validators, retains before/after and exact input hashes, separates configuration diff from authorization, and adds Korean unresolved reason mapping. No HTTP/UI, interactive editor/export, group/workload overlay edit, actual AWS validation or release completion claimed. G4c.3 remaining browser checks retained: scenario 03 red, scenario 04 yellow, input replacement and delayed response, invalid JSON, required-file absence, topology preservation. User baseline 2551 Python / 50 JS / 5 topology; 35 focused tests; full regression target 2586 pending user environment. Existing release gates unchanged.
- 2026-11-29 / 7-G5b (pending user acceptance): G5a user full regression 2586 Python / 50 JS / 5 topology confirmed. Local stateless IAM HTTP and read-only upload/inspection screen added; G5c editing and G5d diff/export/S3 linkage remain. CP-DEBT-013/016 PARTIAL, CP-DEBT-015 OPEN unchanged. G4 residual browser checks remain separate (03 red, 04 yellow, replacement/delayed response, invalid JSON, required file absence, topology state); G5b browser manual checks and actual AWS validation pending. No release completion or AWS authorization inferred.

- 2026-11-29 / 7-G5-S0: CP-DEBT-017 OPEN 신규 등록. 설계 문서 및 project_manifest.json 보강만 수행. CP-DEBT-006/008/014/015 OPEN, 013/016 PARTIAL 유지. G5b 사용자 회귀 2613 Python / 70 JS / 5 topology 및 합성 브라우저 4/4 확인. 실제 AWS 미실시. G4 잔여 검수(03 붉은 표시, 04 황색 표시, 입력 교체/지연 응답, 잘못된 JSON, 필수 파일 누락, 토폴로지 보존) 및 G5b 잔여 검수(PLANNED, 메인 진입, 잘못된 JSON, 원본 유형 불일치, 입력 교체/지연 응답, 토폴로지 보존) 유지. SEC-001~016 구현/검증 미완료; 기존 V1 요구사항 축소 없음.

### G5c 추적 메모

CP-DEBT-013/016 PARTIAL, 015/017 OPEN 유지. 가상 IAM 주체·관리형 정책 등록과 Attachment 편집 초안 구현은 실제 권한/런타임/수집 증명이나 보안 격리 구현 완료가 아님. Phase 8 보안 실측 설계 S8-01~09 (`docs/CLOUDPATH_PHASE8_SECURITY_ACCEPTANCE.md`) 추가; 실제 검수 NOT_PERFORMED. G4/G5b 잔여 브라우저 검수 및 G5c 신규 수동 검수 유지.

### G5d.1 추적 메모

CP-DEBT-013/016 PARTIAL, 015/017 OPEN 유지. 구성 변경 전후 비교, 관계 방향 목록, 검증된 입력 원본 바이트 및 결과의 명시적 로컬 다운로드를 추가한다. 실제 권한 변화 및 런타임 증명 아님. G5d.2 S3 가상 권한 영향 비교, G5e 자연어 진단 개선, G4/G5b 잔여 브라우저, G5d.1 브라우저 및 Phase 8 보안 실측/실제 AWS 검증 미완료. 기존 출시 요구사항 유지.

### G5d.2a 추적 메모

CP-DEBT-013/016 PARTIAL, 015/017 OPEN 유지. 기존 S3 원본 통합 증거와 동일한 요청에 대한 로컬 IAM Identity Policy 계층 비교만 추가. 가상 변경 후 전체 S3 권한 영향 통합 판정은 미완료(G5d.2b), 경계·교차 계정·조직·KMS 등 가상 변경 연계 미지원. 원본 수집 증거를 가상 상태로 재작성하지 않는다. G5d.2a 브라우저 검수, G5e, 이전 잔여 검수, Phase 8 보안 및 실제 AWS 검증 유지. 기존 보안 계약 및 출시 조건 변경 없음.

### G5d.2b 추적 메모

CP-DEBT-013/016 PARTIAL, 015/017 OPEN 유지. 같은 계정 기존 IAM 정책 문서/Attachment Overlay의 가상 통합 접근 후보 비교 추가. 원본 증거 및 네트워크 유지, 지원 범위 외 판정 UNKNOWN 또는 NOT_EVALUATED. 가상 거부·허용 경로 부재·고정 경로 차단 구분. 실제 AWS, 교차 계정 가상 비교, Boundary 변경, 런타임 Session 버전 추정, 기존 잔여 브라우저 검수 및 Phase 8 보안 실측 미완료. G5e 편집 UX 개선(문서 변경 없을 때 경고, 덮어쓰기 확인, 변경된 값 및 저장 전 요약 강조) 및 원본/가상 자연어 구분 강화 유지.

- 2026-11-30 / 7-H1a: CP-DEBT-002 PARTIAL 유지. 기존 inventory-bound IPv4 Prefix List 검증을 EC2/ECS/cross-node EKS/내부 ELB-ECS direct 경로의 route selector 및 same-subnet guard와 연결. SG/route 근거 공유, 불명확한 목록/우선순위/전파/비-local 경로 UNKNOWN 및 blackhole 처리 유지. 신규 합성 26; 사용자 전체 회귀 대기. 교차 VPC SG reference, middlebox/translation, Peering/TGW/egress 및 Service route 통합, 외부 ELB, NLB preserve-client, 다중 target/revision, 실제 수집 및 AWS 검증은 미완료. 관련 기술부채와 필수 출시 게이트 유지.

- 2026-11-30 / 7-H1b: CP-DEBT-002 PARTIAL 유지. 기존 공통 prefix list 검증과 route selector를 Peering/TGW VPC-side route 및 양측 SG, Egress NAT/IGW route·SG·조건부 NAT return에 연결. 각 inventory binding과 전체 수집 시간 창 확인, 잘못된 scope/누락 및 opt-in propagation UNKNOWN. TGW table prefix lists, cross-VPC SG 및 middlebox/translation, EKS Service route, legacy 전파, 외부 ELB/NLB preserve-client, 다중 target/revision, 실제 AWS 검증과 H4 web 입력 미완료. 신규 합성 36; 사용자 전체 회귀 대기. 기존 출시 게이트 유지.

- 2026-11-30 / 7-H1c: CP-DEBT-002/003/004/005 PARTIAL 유지. EKS Service DNAT 후보 backend/return에 기존 공통 prefix list route/SG 검증 연결, 전체 6종 증거 시간 창 확인. ECS/EKS direct 및 ECS-ELB cross-subnet legacy propagation guard 통일(UNKNOWN). 실제 CNI/translation, cross-VPC SG/중간장비, TGW 자체 route table, 외부 ELB/NLB, 다중 target/revision, H4 입력, AWS 검증은 미완료. 합성 22, 사용자 전체 회귀 대기. 출시 게이트 유지.

- 2026-11-30 / 7-H1d: CP-DEBT-005 PARTIAL 유지. single IP target group의 대표 다중 등록 및 동일 family ECS rolling PRIMARY/ACTIVE revision을 명시적 deployment/task startedBy/definition 및 기존 ENI/port 증거로 상관 확인. 각 target backend/health 독립 분석, 실제 선택/rollout/health 미확정. weighted/multi-group, 기타 배포 전략, 외부 ELB/NLB preserve-client, cross-VPC SG/중간장비, TGW table, H4 입력 및 실제 AWS 검증 미완료. 합성25, 사용자 전체 회귀 대기. 출시 게이트 유지.

- 2026-11-30 / 7-H1e: CP-DEBT-005 PARTIAL 유지. explicit external IPv4 internet-facing ALB node frontend, public association/IGW/local ingress rules/conditional return route, independent backend/health constraints. 외부 NLB/preserve-client, edge routing, 외부 runtime/DNS/Block Public Access, cross-VPC SG, TGW 자체 table, H4 입력 및 실제 AWS 검증 미완료. 신규 합성32, 사용자 전체 회귀 대기. 출시 게이트 유지.

### H1e 중간 감사 및 V1 필수 기능 청산 게이트 (2026-11-30)

사용자 결정: V1.0 최종 배포 검수를 시작할 때 분석기 필수 기능의 미구현을 남기지 않는다. 기존 V1 범위, Vision 1.4, SEC-001~016, S8-01~09 및 모든 완료 판정은 유지한다. 새로운 필수 범위 제외는 사용자 별도 승인과 영향/대안/지원 매트릭스 기록 없이는 금지한다. UNKNOWN/NOT_EVALUATED는 근거 부족·지원 밖의 정상적 표현이지, 구현되지 않은 필수 기능의 대체물이 아니다. 기능 구현 및 사전 합성·통합 회귀의 완료와 실제 AWS·OS·브라우저·배포 최종 검수 VERIFIED를 분리한다. 8-A~E에 배정된 구현 준비는 각 공식 최종 검수 이전에 완료하고, 모의 보안 검수 이전 실제 AWS 호출 금지. 발견된 필수 결함은 수정 후 관련 검수와 회귀를 재실행하며, 정식 배포/태그는 전 게이트 통과 이후만 허용한다.

V1 기본 흐름: 복수 Terraform 문서 또는 지원 Plan 업로드 → 가상 Topology 자동 생성(설정 관계) → 독립 Packet Trace에서 출발지·목적지·프로토콜·포트 선택 → 내/외부 가상 요청·조건부 응답, 최초 차단, 독립/조건부 후속 검사 및 근거 확인. AWS 추가 증거는 사용자가 요청/승인한 독립 Collector가 필요한 최소 읽기 전용 API로 자동 수집하며, 로컬 원본/정규화/Manifest를 Analyzer로 전달한다. Analyzer 외부 요청, 자격 증명 접근, 실제 패킷, AWS 변경 금지. 자격 증명 없이 핵심 오프라인 흐름 정상 사용 가능. AWS 조회 결과는 OBSERVED, IaC는 PLANNED, 가상 변경은 HYPOTHETICAL/EFFECTIVE로 구별하며 미배포 리소스를 실제 관측으로 꾸미지 않는다. 기존 UI 편집, IAM 가상 편집, 관측 비교, Docker, 보안 및 실제 AWS 검수는 유지한다.

#### 기존 17개 부채별 구현 준비 및 최종 검증 연결

| ID | 기존 상태 (변경 없음) | 구현 준비 / 검수 단계 | 필수 청산 기준 |
|---|---|---|---|
| CP-DEBT-001 | OPEN | H2 | 변수·locals·tfvars·로컬 module·반복·dynamic·provider alias 및 data source/Plan의 지원 범위 명시와 구현. 복합 대표 IaC의 관계·주소가 근거대로 풀리고 미확정만 제한. |
| CP-DEBT-002 | PARTIAL | H1/H2/H3/H4 | 교차 VPC SG 참조·중간장비 조건·TGW table 목록·기존 prefix list 증거 입력 연결. 실제 지원 프로파일의 명시적 허용/차단/UNKNOWN 검증. |
| CP-DEBT-003 | PARTIAL | H1/H3/H4 | 직접 동일 subnet과 중간장비 예외를 요청/응답 및 화면에 일관되게 반영. 실제 비교는 8-A. |
| CP-DEBT-004 | PARTIAL | H1/H3/H4 | 동일 node/Pod와 Service hairpin/SNAT 지원 범위 및 필요한 증거를 구현. 런타임 미확정은 별도. |
| CP-DEBT-005 | PARTIAL | H1/H3/H4 | 외부 NLB·preserve client IP·return tuple, 대표 외부 client→ELB→ECS→DB, 다중 target/revision 및 선언된 listener/rule/가중치 지원 범위. 독립 backend/health 유지. |
| CP-DEBT-006 | OPEN | H2/H4 및 8-A 준비 | 승인 기반 독립 Collector 및 실제 수집 원본/정규화/Manifest 자동 생성 구현. 실제 수집·교차검증은 모의 보안 게이트 후 8-A. |
| CP-DEBT-007 | OPEN | H2/H3/H4 | HCL/Plan/Inventory 공통 식별자·출처·가정·연속 경로와 단일 웹 작업 흐름 구현. 대표 IaC 단독/추가 증거 시나리오를 CLI 없이 사전 통과. |
| CP-DEBT-008 | OPEN | H4/8-C 준비 | 로컬 기동/종료, 입력·세션 격리·보관/삭제·제한·출력 안전·권한 및 외부 송수신 차단 구현. 8-C 실측은 별도. |
| CP-DEBT-009 | OPEN | H4/8-B 준비 | CP-6.2-UI-001 업로드/갱신 재현 및 수정·회귀, 필수 편집 기능 통합. 8-B 최종 브라우저 실측. |
| CP-DEBT-010 | OPEN | H4/8-C 준비 | 지원 규모/시간 목표 확정, 제한·취소·명확한 오류 구현. 8-C 측정. |
| CP-DEBT-011 | PARTIAL | H1/H3/H4 및 8-A 준비 | Service DNAT/CNI 근거·정규화·지원 범위 명시 및 연결. 실제 CNI/conntrack 교차검증은 8-A. |
| CP-DEBT-012 | OPEN | H2/H3/H4 | DNS/TLS/OS firewall/runtime/application 및 CORS 지원 범위 문서화, 지원 정책 실제 구현. 증거 없으면 성공 확정 금지. 지원 범위 밖은 명시; 필수 범위 축소 승인 필요. |
| CP-DEBT-013 | PARTIAL | H2/H3/H4 | RDS/S3/Endpoint/IAM 계획·관측 증거의 자동 연결 및 공통 경로/권한 분석. 단독 진단 페이지로 끝내지 않음. |
| CP-DEBT-014 | OPEN | 8-A~E | 실제 AWS 비교, 최종 E2E·지원 매트릭스·회귀·Git release 태그. 이는 최종 검증/출시 기록 자체로 구현 완료와 구분. |
| CP-DEBT-015 | OPEN | 8-D 준비, 8-E 검증 | Dockerfile/Compose/ignore, non-root·제한·격리·의존성·SBOM/스캔 준비. 최종 clean-host 검수 및 이미지 배포는 8-E 게이트. |
| CP-DEBT-016 | PARTIAL | H4/8-B | 모든 V1 화면 자연어/근거 연결 구현 및 사전 확인. G5E3-UI-ACCEPTANCE 최종 정확성/표시 검수는 승인대로 8-B. |
| CP-DEBT-017 | OPEN | H2/H4 및 8-A/C/D 준비 | SEC-001~016 구현, 모의 격리/권한/감사 검수 선행. 실제 AWS 및 S8-01~09 실측은 8-A~E에서 별도. 외부 송신은 독립 Collector 승인 최소 조회만. |

CP-DEBT-PUBLIC-001 DEFERRED 유지. QA 파일의 129 OPEN은 G5e.2 파일럿 RTM 범위의 미연결 요구이며 전체 제품 RTM으로 간주하지 않는다. H 이후 지원 매트릭스와 함께 전체 요구-검수 추적을 갱신한다.

- 2026-11-30 / 7-H1f: CP-DEBT-005 PARTIAL 유지. 외부 NLB IPv4 및 preserve-client 조건부 경로 구현 후보, client/node 주소 분리, target NACL/SG/prefix 및 독립 health, reverse configuration guard. 실제 source port/return mapping, same subnet/hairpin, cross-VPC/middlebox, web external input 및 실제 AWS 미완료. 필수 청산 게이트 유지.

- 2026-11-30 / 7-H1g.1: CP-DEBT-002 PARTIAL 유지. same-region direct Peering SG 참조는 별도 지문 결합 owner/규칙/pair/link 증거와 상대 ENI membership으로 조건부 분석 후보 구현. TGW 참조 옵션 및 ingress-only, 중간장비 경로, 기타 workload 및 SG VPC association, Collector/H4 입력 연결, AWS 실측 잔여. 필수 기능 청산 게이트 유지.

- 2026-11-30 / 7-H1g.2: CP-DEBT-002 PARTIAL 유지. direct single-TGW inbound SG 참조는 gateway/양쪽 attachment enable, owner/규칙/zone/원문 지문 및 직접 경로 근거로 조건부 분석 후보 구현. middlebox, SG VPC association, 다른 workload, TGW 자체 Prefix List 확장, Collector/H4 연결 및 AWS 실측 미완료. 필수 기능 청산 게이트 유지.

- 2026-11-30 / 7-H2a: CP-DEBT-001 OPEN 유지(부분 구현 후보). 다중 root .tf의 직접 scalar var.NAME 및 명시적 .tfvars 한 개에 한정하여 검증 가능한 네트워크 필드 해석; 민감/미지원 변수 및 표현식은 제한 유지. 복합 타입·locals·함수·반복·dynamic·module·Plan·IAM 추출·CLI 통합·실제 Terraform 비교 및 웹 실측 미완료. H1의 CP-DEBT-002/003/004/005/011 잔여 중간장비/전파/변환, TGW table prefix-list, same-Pod/hairpin/SNAT, NLB tuple/multi-group 및 기타 workload/수집/웹은 H3/H4와 최종 검수 전 필수 청산 대장에 유지(범위 제외 아님). 사용자 H1g.2 2883/171/5 확인. H2a 신규 31개(28 parsed, 3 실제 HCL 연동), 전체2914 사용자 실행 대기. 기존 출시 게이트 유지.

- 2026-11-30 / 7-H2a.1: CP-DEBT-001 OPEN 유지. 프로젝트 ZIP을 V1 기본 입력으로 확정(사용자 승인); 원격 Module Registry/Git/HTTP/기타 외부 source 지원 및 자동 다운로드 제외, 영향/대안/후속 승인 기록은 V1 범위 문서 참조. 로컬/중첩 Module과 복합 IaC 해석 필수, H2d 전개·H4 UI·공통 CLI/Plan 및 최종 검수 미완료. ZIP 경로 기반 입력 검증, 선택 Root, 명시 tfvars, 지문 및 미지원 경고 구현 후보. CP-DEBT-008/009/010/017 및 필수 기능 청산 게이트 유지. 사용자 매뉴얼 초안 신규. H2a 사용자2914/171/5 확인. H2a.1 신규38(35 로컬 계약, 3 실제 HCL 연동 실행 대기), 전체2952 사용자 실행 대기.

- 2026-11-30 / 7-H2b: CP-DEBT-001 OPEN 유지. H2a.1 사용자 2952/171/5, 집중152, SHA523 검증. Root locals, 제한 타입/인덱스/정수 연산/순수 함수 IPv4 cidrsubnet/lookup/merge/length 구현 후보; 미확정·민감·순환 값 보존, 허용 필드 외 전개 금지. 반복/로컬 Module, 전체 타입·표현식 의미론, CLI/Plan 공통화 및 공식 Terraform 교차 검증 미완료. 원격 Module V1 제외 결정 유지. 신규57(54 로컬 PASS, 실제 HCL3 대기), 집중196/209 (13 의존성 누락), 전체3009 수집만 확인. 필수 기능 청산 게이트 및 보안 계약 유지.

- 2026-11-30 / 7-H2c.1: CP-DEBT-001 OPEN 유지. H2b 사용자 3009/171/5 집중209 SHA523 검증. 제한 count/Map for_each 인스턴스 전개 및 구조/참조 그래프 연결 후보. 반복 Root의 Packet Trace는 여전히 제한; dynamic/Set/for, 인덱스 정책·세션, 로컬 Module, CLI/Plan 통합 및 공식 Terraform 교차 검증은 필수 청산 대상으로 유지. 신규29(27 로컬 PASS, 실제 HCL2 미검증), 집중223/238 (15 hcl2 누락 실패), 전체3038 수집만 확인. 원격 Module V1 미지원 및 보안 계약 유지.

- 2026-11-30 / 7-H2c.2a: CP-DEBT-001 OPEN 유지. H2c.1 사용자 전체3038/171/5 집중238 SHA523 확인. 공통 Root 주소 해석 및 제한 count/Map for_each의 직접 IPv4 세션을 기존 Route/SG/NACL/Forwarding/Session과 연결하는 후보. 인덱스별 정책·왕복 경로 시험, 잘못된 참조/주소 소유/미지원 입력 제한 유지. 신규36(35 로컬 PASS/실제 HCL1 미검증), 전체3010 PASS/64 hcl2 누락 실패, 집중371 PASS/42 hcl2 누락 실패. H2c.2b dynamic 및 Set/for, H2d 계층 Module 주소/세션, H2e Plan/CLI 통합 및 H2g 공식 Terraform 교차 검증은 필수 청산 조건. 원격 Module V1 미지원 및 보안 계약 유지.

- 2026-11-30 / 7-H2c.2b: CP-DEBT-001 OPEN 유지. H2c.2a 사용자 전체3074/171/5 집중413 SHA524 확인. 확정 list/map 기반 제한 dynamic SG/NACL/route 정책 블록 전개, 기본/명시 iterator, 외부 count/each, 정적 규칙 병합, 인스턴스별 정책 및 왕복 시험. 미확정·빈 단독·중첩·labels·미지원 dynamic은 기존 제한 유지. 기존 implicit local 중복 UNKNOWN 유지. 신규36(35 계약 PASS/실제 HCL1 미검증), 전체3045 PASS/65 hcl2 누락 실패, 집중406 PASS/43 hcl2 누락 실패. Set/일반 for, 로컬 Module 계층 주소/세션, Plan/CLI, 공식 Terraform 비교 및 통합 검수 필수 청산 잔여. 보안·원격 Module 제외 결정 유지.

- 2026-11-30 / 7-H2c.3: CP-DEBT-001 OPEN. H2c.2b 사용자 전체3110/171/5 집중449 SHA524 확인. 문자열 Set(toset, set(string)) 및 제한 단일 for List/Map 표현식, Boolean 필터, 반복 리소스·dynamic 연결. 중복 제거 및 Set 인덱스 금지, 중복 Map key와 미확정 표현식 제한. 신규33(32 계약 PASS/실제 HCL1 미검증), 전체3077 PASS/66 hcl2 누락 실패, 집중438 PASS/44 hcl2 누락 실패. H2d 로컬 Module 및 계층 주소/세션, 중첩/빈 dynamic, 중첩·그룹핑·빈 입력 for, 일반 표현식, Plan/CLI, 공식 Terraform 비교 및 통합 검수 잔여. 보안·원격 Module 제외 결정 유지.

- 2026-11-30 / 7-H2d.1: CP-DEBT-001 OPEN. H2c.3 user 3143/171/5 focus482 SHA524 verified. Fixed local Module topology candidate and direct symbolic ID input/output links, separate scopes, nested relative paths, no external reads. Module Packet Trace restriction remains until hierarchical SG/NACL/route and request/response qualification, repeated Module and complex output support. H2e~H2g, H4 and mandatory readiness unchanged. Full regression pending.

- 2026-11-30 / 7-H2d.4a: CP-DEBT-001 OPEN 유지. H2d.3b 사용자3302/171/5 집중569 SHA529 확인. 복합 Root/Child 변수 기본값 및 명시 입력의 exact list/map/object 타입 검사 공통화, 반복 리소스의 확정 Module 첫 인덱스 선택 후보. 신규31 합성 PASS/실제 HCL1 미검증, 집중547 PASS/54 hcl2 누락 실패, 전체3334 수집/실행 제한 시간 초과로 미검증. 동적 후속 인덱스·symbolic splat·빈 Module 선언 검증 및 기타 필수 기능, H2e-g와 H3/H4, Phase8 보안/실제 AWS 검수 등 청산 게이트 유지. 새 V1 제외 없음.

- 2026-11-30 / 7-H2d.4b: CP-DEBT-001 OPEN 유지. H2d.4a 사용자3334/171/5 집중601 SHA530 확인. 비어 있지 않은 count 기반 resource/Module full splat 및 symbolic List 투영, 반복 스코프의 후속 중첩 literal index 해석 후보. 신규34 합성 PASS/실제 HCL1 미검증, 전체3291 PASS/78 hcl2 누락 실패, 집중581 PASS/55 hcl2 누락 실패. 일반 symbolic 연산·for, 빈 선언 적격성, 중첩 splat 및 기타 필수 표현식, H2e-g/H3/H4와 Phase8 검수 미완료. 새 V1 제외 없음.

- 2026-11-30 / 7-H2d.5a: CP-DEBT-001 OPEN 유지. H2d.4b 사용자3369/171/5 집중636 SHA531 확인. Symbolic Collection 단일 for 및 정확한 속성 선택/Boolean 필터 후보. 신규38 합성 PASS/실제 HCL1 미검증, 전체3329 PASS/79 hcl2 누락 실패, 집중619 PASS/56 hcl2 누락 실패. 일반 symbolic 연산/locals, loop-dependent 인덱스, 빈 선언 적격성, 중첩 splat/for 및 기타 필수 표현식, H2e-g/H3/H4와 Phase8 검수 미완료. 새 V1 제외 없음.

- 2026-11-30 / 7-H2d.5b: CP-DEBT-001 OPEN 유지. H2d.5a 사용자3408/171/5 집중675 SHA532 확인. 선언 스코프 symbolic locals, 제한 구조 함수 concat/merge/lookup/keys/values/length 및 확정 단순 loop 인덱스 후보. 신규42 합성 PASS/실제 HCL1 미검증, 전체3371 PASS/80 hcl2 누락 실패, 집중661 PASS/57 hcl2 누락 실패. 일반 연산 및 복합 타입 변환, 임의 symbolic 함수/중첩 표현식, 빈 선언 적격성 및 기타 필수 의미론은 미청산. H2e-g/H3/H4, Phase8 보안 실측 및 실제 AWS 검수 유지. 새 V1 제외 없음.

- 2026-11-30 / 7-H2d.5c.1: CP-DEBT-001 OPEN 유지. H2d.5b 사용자3451/171/5 집중718 SHA533 확인. 빈 Module의 정적 literal 입력/출력만 있는 무리소스 선언 적격성 후보. 누락/미선언/예약 입력 및 중복 선언 진단, 인스턴스/출력 위조 금지. 리소스 포함/중첩/표현식 의존 선언은 제한 유지. 신규39 합성 PASS/실제 HCL1 미검증, 전체3410 PASS/81 hcl2 누락 실패, 집중700 PASS/58 hcl2 누락 실패. 빈 선언 잔여 및 일반 symbolic/중첩 표현식, H2e-g/H3/H4, Phase8 보안 실측 및 실제 AWS 검수 유지. 새 V1 제외 없음.

- 2026-11-30 / 7-H2d.5c.2: CP-DEBT-001 OPEN 유지. H2d.5c.1 사용자3491/171/5 집중758 SHA534 확인. 비활성 로컬 Module 트리의 제한 정적 선언 검사, 중첩 소스 및 순환/입력/반복 진단, 리소스 구조 및 중복 진단 후보. 리소스 포함 선언의 Provider 스키마/표현식 유효성 미검증으로 적격성 제한 유지. 일반 symbolic 및 중첩 표현식과 나머지 필수 의미론, H2e-g/H3/H4, Phase8 보안 실측 및 실제 AWS 검수 미완료. 새 V1 제외 없음.

- 2026-11-30 / 7-H2d.6: CP-DEBT-001 OPEN 유지. H2d.5c.2 사용자3533/171/5 집중800 SHA535 확인. 제품 실행 코드 변경 없이 통합 합성20 PASS, 집중761 PASS/59 hcl2 미설치, 전체3553 수집만 완료, JS171/topology5 PASS. `docs/PHASE_7_H2D_CLEARANCE.md` H2D-R01~R05 OPEN으로 잔여 구현 및 교차 검증을 명시. H2e는 증거 정규화 의존 작업이며 H2d의 청산 아님. 기존 필수 청산·보안·출시 게이트 및 원격 Module V1 제외 결정 유지.

- 2026-11-30 / 7-H2e.1: CP-DEBT-001 OPEN 유지. H2d.6 사용자3553/171/5 집중820 SHA537 확인. Plan 공통 주소 및 값 없는 상태 메타데이터 후보, 기존 Packet Trace 적격성 제한 유지. 신규15/집중68/JS171/topology5 로컬 PASS, 전체3568 수집만 수행. H2D-R01-R05, 상세 마스크 및 공통 모델/CLI/교차검증, H2f-g/H3/H4, 보안 실측 및 실제 AWS 검수 미완료. 미확정 주소의 명시 가정 및 범위 분석 구체화는 후속 설계 제안, 신규 V1 제외 없음.

- 2026-11-30 / 7-H2e.2: H2e.1 user 3568/171/5 focus68 SHA538 verified. CP-DEBT-007 remains OPEN; user approved CP-PRED-01..05 mandatory V1 constraint-based prediction and explicit hypothetical overlay (see `docs/CLOUDPATH_PREDICTION_REQUIREMENTS.md`). H2e.2 only introduces bounded Plan mask detail and subnet envelope candidates; no domain/policy verdict or eligibility expansion. Existing OPEN/PARTIAL and 129 RTM residuals unchanged; additional CP-PRED requirements tracked separately, not counted as closed. H2D-R01-R05 OPEN.

- 2026-11-30 / 7-H2e.3: H2e.2 user 3593/171/5 focus93 SHA541 verified. Scope-aware direct Plan reference evidence candidate, resolved-ID targets separate from dependency candidates; no instance guessing, no policy/constraint promotion. New26/focus119/JS171/topology5 local PASS; full3619 collected only. CP-DEBT-001/007, H2D-R01-R05 and CP-PRED-01-05 remain OPEN; H4 presentation, H2g official evidence comparison, actual AWS/Phase8 acceptance pending. Existing security and V1 exclusion unchanged.

- 2026-11-30 / 7-H2e.4a: H2e.3 user 3619/171/5 focus119 SHA543 verified. Common IaC direct relationship/policy-field evidence candidate; source distinctions and existing gates preserved. New synthetic20 and focused139 PASS, actual HCL1 not run (hcl2 unavailable); full3640 collected only. CP-DEBT-001/007, H2D-R01-R05 and CP-PRED-01-05 remain OPEN. Policy semantics, HCL constraint parity, H4 presentation and Phase8 live/security acceptance pending.


- 2026-11-30 / 7-H2e.4b: H2e.4a user 3640/171/5 focus140 SHA545 verified. Bounded inline rule projection comparison and common subnet envelope candidates. No complete policy equivalence, prediction verdict, UI comparison or eligibility expansion. CP-DEBT-001/007, H2D-R01-R05 and CP-PRED-01-05 remain OPEN. New31 PASS/1 actual HCL pending; focus170 PASS/2 missing hcl2; full3672 collected only. Existing QA and security gates unchanged.

- 2026-11-30 / 7-H2e.5: CP-DEBT-001/007 OPEN 유지. H2e.4b 사용자3672/171/5 집중172 SHA547 확인. 통합 합성21 PASS, 집중191 PASS/2 hcl2 미설치, 전체3693 수집만, JS171/topology5 PASS. `docs/PHASE_7_H2E_CLEARANCE.md` H2E-R01~05 OPEN. 기존 HCL 명시 local + implicit local 중복 UNKNOWN과 Plan의 인정된 local 정리 결과 차이를 H2E-R03에 등록; 실제 Terraform 공식 비교 및 공통 경로 의미론 구현 전 제한 해제 금지. 기존 H2D-R01~05, CP-PRED-01~05, RTM129, 보안 및 필수 청산 게이트 유지. 제품 실행 코드 변경 없음. 신규 V1 제외 없음.

- 2026-12-01 / 7-H2f.4c14: CP-INC-20261201-01 OPEN_NOT_REPRODUCED_MONITORED; CP-DEBT-008/010 remain OPEN. 4 consecutive transport-v3 browser passes permit development resume per user decision, not root-cause closure. See incident record. Persistent browser transport evidence gate, fail on recurrence or incomplete evidence. H4/8-C stability and performance preparation and measured verification remain required.
