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

- 2026-12-03 / 7-H2f.5aw candidate: H2f.5av user 7017/237, snapshot 881, offline integration regression only. CP-DEBT-017 and release security contract remain OPEN. Fixed offline child capture/cancellation candidate; production authentication, real SDK/transport/credentials, active durable revocation, complete process-tree observation, reboot/backup durability, real data/UI and native/Docker acceptance remain unverified. No release scope reduction.

### H2g 준비 및 H2 종료 검수 순서 (청산 아님)
- H2D-R01~05 및 H2E-R01~05: 기존 청산 문서의 각 요구사항별 미완료 조건 유지. 먼저 대표 로컬 Module/반복/표현식 및 정책의 공식 Terraform 오프라인 증거를 준비하고, 지원 프로파일 및 버전을 고정한 후 주소·관계·정책·미확정 값·local 경로 의미를 비교한다. 실제 공식 증거 미제공 시 미검증으로 기록한다. Analyzer 내부 Terraform/Provider 실행 또는 네트워크 금지.
- CP-PRED-01~05: 제약조건 전파, 명시 가정/범위 및 UI 검수 잔여를 기존 요구사항과 연결. 가정 결과를 관측 결과로 승격 금지.
- Collector: 기존 오프라인 모듈 및 실측을 재사용하되 실제 운영 경계 및 SDK 통신, 수명주기 및 UI 실측과 별도 증거를 요구한다. H2g의 Terraform 비교는 운영 수집 활성화와 독립적으로 진행 가능하다.
- H2 완료 여부는 기존 청산 대장, 필수 요구사항 및 검수 증거를 대조하여 결정한다. H3 선행 개발 가능 여부와 H2 청산 승인 여부를 분리한다. 위 목록은 새 제외 범위나 요구사항 완료 판정이 아니다.

- 2026-12-03 / 7-H2g.1a 후보: H2f.5aw 사용자 7030/237 snapshot 882 확인. 사용자 결정으로 CP-DEBT-001~017 전량 기존 V1 범위 내 출시 전 청산, H2D/H2E/CP-PRED 및 보안 게이트 유지. 인라인/독립 SG 선언 비교와 주소/관계/기존 NACL·RT 인라인 비교 CLI 후보. 실제 공식 Terraform 및 HCL 파서 증거 미확보. 어떤 부채도 CLOSED 처리하지 않음. 상세 `docs/PHASE_7_H2G_CROSS_INPUT_AUDIT.md`.


## 2026-12-03 / H2g.1u — 구현 진척과 최종 청산 분리

기존 대장의 17개 ID, 원래 완료 조건, H2D-R01~05/H2E-R01~05/CP-PRED-01~05 및 기존 보안 계약을 변경하지 않는다. 기존 OPEN/PARTIAL/VERIFIED는 최종 청산 관점으로 유지한다. V1.1 이관 없음. 신규 관리는 개별 기능의 구현, 개발 회귀, Phase 8 검수, 최종 청산을 별도 기록한다. 전체 실측/사용자 종합 검수는 Phase 8 영역별 계획서에 따라 진행하며 결함 발견 시 해당 구현을 재개한다. 기능 자체의 정확성 판단에 필요한 공식 증거는 미룬 것으로 완료 인정하지 않는다.

### 확인된 개별 기능 구현 (H2g.1r 기준, 지원 계약 한정)

| 부채/요구 | 구현 완료된 하위 기능 | 남은 구현 또는 검수 |
|---|---|---|
| 001 / H2D-R01,R04 | 정적 schema 선언 검사, 중첩/빈 dynamic, 비활성 module 선언 검사, provider alias 상속·재매핑 진단 | provider 의미론/데이터값, 제한된 표현식 잔여, 실제 공식 증거 |
| 001 / H2D-R05, H2E-R05 | HCL/Plan/Schema 비교 CLI 및 웹 화면 | H3/H4 공통 모델, 실제 산출물 비교 |
| 001 / H2D-R02,R03 | bounded nested for/splat 및 명시적 optional 기본값 등 기존 지원 범위 | 일반 coercion, legacy splat, 표현식 미지원 잔여 |
| 002 / H2E-R01 | 기존 명시 SG 선언 원자 비교 | prefix list 및 실효 의미론 잔여 |
| 003 | 기존 지원 직접 동일 subnet 세션 엔진 | 공통 모델 통합 및 최종 검수 |
| 013 | 기존 RDS/S3/IAM 지원 프로파일 핵심 평가 | 전체 경로 및 공통 모델 통합, 실제 증거 |
| 009 | IaC 비교 화면, Windows Native 12/12 사용자 보고 | 전체 사용자 워크플로우/Phase 8 E2E |
| 001,007 / H2E-R04 | 기존 단일/양쪽 가상 IP 가정 평가 | 후보 제약/증거 통합 잔여 |
| 001 / H2E-R01 | H2g.1u 후보: 독립 NACL/Route의 제한된 IPv4 선언 비교 | 사용자 적용 검수 대기; IPv6/Prefix List/전파/기본값 및 실효 의미론 잔여 |

나머지 부채 004~008,010~012,015~017 및 위 항목의 통합 잔여 구현은 기존 대장 기준으로 계속 추적한다. 014는 실측/출시 증거 중심으로 Phase 8에서 관리하되 필요한 구현 및 준비는 기존 완료 조건을 유지한다. 위 표는 부채 전체의 구현 완료 또는 최종 청산을 선언하지 않는다.

### Phase 8 검수 대기 등록

- P8-QA-PROVIDER-01: H2g.1t 별도 오프라인 Terraform/Provider 6개 사례. 사용자 보고서 NOT_VERIFIED, 0/6, 증거 디렉터리 없음(사용자 화면), 오류 class ValueError. 제품 변경 없음. 신뢰할 수 있는 로컬 실행본 및 승인된 격리 환경, 자격 증명 없음, 19개 증거 파일 및 출처 대조, 누락 원인과 실패 단계 기록, 한국어 절차와 자동 수집/배치 도구 개발을 검수 준비 항목으로 등록한다. Analyzer 내부 Terraform/Provider 실행 또는 AWS 연결은 금지한다. 기존 고정 provider-free 표현식 14건 회귀와 별개다.
- P8-QA-UI-01: H2g.1s 사용자 Windows 브라우저 12/12 PASS (합성 입력, 외부 페이지 요청 시도/오류 0). 전체 UI E2E, OS-level 네트워크 및 자격증명 격리, 실제 Provider 비교는 대체하지 않는다.

현재 최종 청산 0/17, 출시 PENDING, live DENIED. H2g.1u 후보의 전체 회귀는 사용자 환경 검수 후 승격한다.


### H2g.1v 구현 진척 업데이트

- CP-DEBT-001/002, H2E-R01: H2g.1u 독립/인라인 IPv4 NACL 및 Route 비교 하위 기능 사용자 회귀 검증 완료. H2g.1v 후보에서 명시적 IPv6 CIDR 및 관리형 Prefix List 논리 참조 비교 추가 구현, 사용자 회귀 대기. Prefix List 목록 내용/실효 정책, 경로 통합 및 미지원 대상/전파 의미론은 완료 아님.
- Phase 8: P8-QA-PROVIDER-01 실측 대기 유지, H2g.1t 자동 수집/배치 도구 준비 항목 유지. 제품과 별도이며 신규 evidence 디렉터리 불필요.
- 기존 부채 17개 완료 조건 유지, 전체 최종 청산 0/17, 출시 PENDING, live DENIED.


### H2g.1w 구현 진척 업데이트

- CP-DEBT-001/002, H2E-R01: H2g.1v 명시 IPv6 NACL/Route 및 Prefix List 논리 참조 하위 기능 사용자 회귀 완료. H2g.1w 후보에서 명시 ICMP/ICMPv6 및 ENI Route 논리 참조 비교 추가 구현, 사용자 회귀 대기. 미지원 기본값/전파/실효 정책/다른 대상/경로 통합 잔여.
- Phase 8 P8-QA-PROVIDER-01 검수대기 유지, 기존 evidence 디렉터리 불필요. 기존 부채 17개 완료 조건 유지, 전체 최종 청산 0/17, 출시 PENDING, live DENIED.


### H2g.1x 구현 진척 업데이트

- CP-DEBT-001/002, H2E-R01: H2g.1w ICMP/ICMPv6 및 ENI Route 선언 비교 사용자 회귀 완료. H2g.1x 후보: VGW/TGW/peering/endpoint/IPv6 egress-only Route 논리 참조와 명시 VGW 전파 선언 비교 구현, 사용자 회귀 대기. 실제 전파·실효 정책/복합 경로/기본값/기타 미지원 대상은 잔여.
- Phase 8 P8-QA-PROVIDER-01 대기, 기존 완료 조건 및 17개 전량 청산 방침 유지. 출시 PENDING, live DENIED.


### H2g.1y 구현 진척 업데이트

- CP-DEBT-001/002, H2E-R01: H2g.1x Route/VGW 전파 선언 지원 범위 사용자 회귀 완료. H2g.1y 후보에서 명시 관리형 Prefix List IPv4/IPv6 목록/주소족/용량 비교 추가 구현, 사용자 회귀 대기. 참조/목록의 선언 일치와 실효 정책 구분. 잔여 기본값·미지원 대상·공통 경로 연계 유지.
- H2D/R01~05 및 H2E/R01~05 구현 상태 재대조는 PHASE_7_H2E_CLEARANCE.md H2g.1y 항목에 기록. 구현 완료와 Phase 8 검수 대기를 분리하되 부채 전체 최종 완료 조건 변경 없음. P8-QA-PROVIDER-01 검수대기 유지. 기존 evidence 디렉터리 불필요. 최종 청산 0/17, 출시 PENDING, live DENIED.

### H2g.1z 구현 진척 업데이트

- H2g.1y 사용자 회귀 7764 Python / 237 JS / 고정 표현식 14 MATCH / 복원 해시 925 일치. Prefix List 목록 비교의 지원 범위 개발 검수 완료.
- CP-DEBT-001/002, H2E-R01: 독립 NACL HCL의 egress 생략 및 전체 프로토콜 포트 정규화 구현. 누락 Plan 값, null, symbolic, 민감값은 추정하지 않음. 전체 프로토콜 인라인 포트는 명시 0 유지. 사용자 전체 회귀 대기.
- H2D/H2E 잔여 및 H3/H4 연계 조건 유지. Phase 8 실측과 최종 청산 분리. 실제 AWS DENIED, 출시 PENDING, 부채 완료 조건 변경 없음.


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

### 기준선 H2g.1ab — 구현 진척 요약 (최종 청산과 분리)

| ID | 구현 진척 (전체 부채 구현 완료 아님) | 잔여 구현 중심 |
|---|---|---|
| 001 | 변수/반복/로컬 module, Dynamic, Provider 선언 비교, 제한된 표현식 기능 구현 및 회귀 | 일반 symbolic/복합 타입/Provider 및 공통 모델 |
| 002 | SG 및 Prefix List의 제한된 평가와 선언 비교 | 교차 VPC/중간장비/증거 연결 |
| 003 | 직접 동일 subnet 경로 핵심 분석 | 공통 경로/화면 연계 |
| 004 | 조건부 동일 node Pod 경로 | Hairpin/SNAT 등 |
| 005 | 제한된 ELB/ECS 경로 | 연속 경로/복합 전달 |
| 006 | Collector 기반 | 운영/수집 통합 |
| 007 | 공통 모델의 기반/선언 비교 | H3/H4 통합 |
| 008 | 로컬 보안 기능 일부 | 운영/격리 통합 |
| 009 | 개별 UI 기능/브라우저 검수 | 전체 작업 흐름 및 결함 |
| 010 | 잔여 개발 | 규모/시간/취소 등 |
| 011 | DNAT/CNI 제한된 분석 | 증거 정규화/연계 |
| 012 | 런타임 제한 및 증거 관리 일부 | 지원 정책과 공통 경로 |
| 013 | RDS/S3/IAM 핵심 지원 프로파일 | 공통 경로/증거 연결 |
| 014 | 실측/출시 증거 중심 | Phase 8 검수 준비 및 실행 |
| 015 | 잔여 개발 | Docker 패키징/격리 |
| 016 | 일부 자연어 진단 | 전체 화면 통합 |
| 017 | 보안 계약/Collector 기반 구현 | 운영/격리 및 검수 준비 |

기존 상태 OPEN 10, PARTIAL 7, VERIFIED 0. 전체 부채 구현 완료로 승인된 항목 0; 개별 기능 구현 성과와 분리. 014의 검수 책임은 별도. 위 분류는 개발 기록 요약이며 원래 완료 조건을 대체하지 않는다. H2g.1ac 신규 구현은 사용자 전체 회귀 전 후보. Phase 8 Provider 비교(P8-QA-PROVIDER-01)는 검수 대기 유지.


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

### H2g.1ad 검증 기준선 / H2g.1ae 적용 후보 — 구현·검수 분리 현황

아래는 기존 대장과 최근 구현 증거를 기준으로 한 개발 분류. 기존 공식 상태와 완료 조건은 변경하지 않으며, 전체 부채 구현 완료로 승인된 항목은 아직 0개. 014는 Phase 8 검수 중심이다.

| ID | 검증된 주요 구현 또는 진척 | 잔여 구현 / 별도 검수 |
|---|---|---|
| 001 | HCL/Plan, Module/반복/Dynamic, Provider 선언 교차 비교, bounded literal 및 symbolic 함수, 웹 비교. 1ad 생성·조건·집합 함수 사용자 회귀 완료 | 1ae 주소·조합·참조 선택 적용 검수 대기. 잔여 symbolic/복합 타입 및 Provider 유효성, 공통 모델 연계; 공식 표현식 비교 확대 Phase8 |
| 002 | 직접 SG 및 조건부 Prefix List 분석·선언 비교 | 교차 VPC·중간장비·목록 실효 증거 연계 |
| 003 | 직접 동일 Subnet 경로 핵심 엔진 | 공통 경로·화면 연계 및 실측 |
| 004 | 조건부 동일 node Pod 경로 | Hairpin/SNAT 및 동일 Pod 등 |
| 005 | 제한된 ELB/ECS 경로 | 연속 경로·복합 전달 |
| 006 | Collector 모의 운영·보안 기반 | 운영 수집 통합·원본 정규화 및 실측 |
| 007 | 공통 주소·선언 및 정책 증거 비교 | H3/H4 공통 분석·연속 경로 통합 |
| 008 | 로컬 운영 보안 기반 | 운영/격리 통합 및 독립 실측 |
| 009 | 개별 UI 및 IaC 선언 비교 브라우저 검수 | 전체 작업 흐름·결함 및 E2E |
| 010 | 일부 입력/연산 제한 | 규모·시간·취소 구현 및 성능 측정 |
| 011 | 제한된 DNAT/CNI 분석 | 증거 정규화·연계 |
| 012 | 일부 런타임 제한 및 증거 관리 | 지원 정책 및 공통 경로 |
| 013 | RDS/S3/IAM 핵심 지원 프로파일 | 공통 경로·증거 연계 |
| 014 | 비교 도구 및 검수 기반 | Phase8 독립 실측·출시 증거 |
| 015 | 출시 요구사항 명시 | Docker 패키징·격리 및 독립 호스트 검수 |
| 016 | 일부 자연어 진단 | H4 전체 화면 통합 |
| 017 | 보안 계약 및 Collector 기반 | 운영/격리 통합 및 실측 검수 |

공식 OPEN 10 / PARTIAL 7 / VERIFIED 0 / DEFERRED 0. H2g.1ae에서 직접 변경된 구현 영역: 001. 007의 입력 생성 증거 기반 보강(공통 모델 자체 변경 없음). 003·013의 기존 핵심 엔진 상태 변경 없음. 14개 고정 공식 표현식 비교는 신규 함수 비교 증거가 아니다. 17개 V1 전량 청산 유지.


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

### 기술부채 갱신 — 17개 유지

| ID | 공식 상태 | 이번 변경 / 잔여 |
|---|---|---|
| 001 | OPEN | 1af 사용자 검수 완료; 1ag 구조적 조건·참조·반복 및 명시 null 구현 후보; WSL 검수 대기. 잔여 복합 변환/Provider/공통 모델 |
| 002 | PARTIAL | 실효 SG/Prefix List 교차 관계 유지 |
| 003 | PARTIAL | 동일 subnet 핵심 엔진 상태 유지; 공통 경로 연계 |
| 004 | PARTIAL | 동일 Node/Pod, Hairpin/SNAT 잔여 |
| 005 | PARTIAL | ELB/ECS 연속 경로 잔여 |
| 006 | OPEN | Collector 운영·수집 통합 잔여 |
| 007 | OPEN | 정확한 입력 참조 선택 증거 보강; 공통 분석 모델 자체 미변경 |
| 008 | OPEN | 로컬 운영·격리 잔여 |
| 009 | OPEN | 통합 UI 작업 흐름 잔여 |
| 010 | OPEN | 대규모 입력·성능·취소 잔여 |
| 011 | PARTIAL | DNAT/CNI 증거 연계 잔여 |
| 012 | OPEN | 런타임 분석 잔여 |
| 013 | PARTIAL | 관리형 서비스/IAM 핵심 엔진 상태 유지; 공통 연계 |
| 014 | OPEN | Phase8 실측 및 출시 증거 |
| 015 | OPEN | Docker 배포/격리 잔여 |
| 016 | PARTIAL | 자연어 진단 통합 잔여 |
| 017 | OPEN | Analyzer/Collector 운영 보안 통합 및 검수 잔여 |

OPEN 10 / PARTIAL 7 / VERIFIED 0 / DEFERRED 0. 전체 부채 구현 완료 0, 최종 청산 0/17, 이번 공식 상태 변경 0. 001 직접 진척, 007 입력 증거 보강; 타 부채 상태 및 필수 청산 조건 유지.


## H2g.1ah — H2 통합 패치 B (비활성 선언·Provider/Data Source·정책 투영 증거 보강)

- H2g.1ag 사용자 검수 확정: Python 8390 / JS237 / 고정 Terraform 표현식 14/14 MATCH / 관리 소스 934개. 보고서 SHA 8/8, 25170/25170 phase PASS, Git push 로그 main=origin/main=68d8c40. 보고서 SHA-256 `ad1859717c8a09b592dee540a9a5251c9afbc0b408cb92b5305928f1f3083500`. 제작 환경에서 934개 소스 해시를 재검증한 복원본이며 원격 저장소 자체에 접근하거나 사용자 PC 원본을 새로 export한 것은 아니다.
- H2D-R01/R04/R05: HCL 비활성 Module/Resource/Data Source의 literal zero를 Plan과 독립적으로 추적하고, 공급된 schema에 대해 static template 필드(필수, 알 수 없는 필드, computed-only, dynamic 선언 구조)를 검사한다. 비활성 인스턴스를 생성하거나 데이터 조회하지 않는다. HCL zero와 실제 visible 인스턴스 모순, 제공된 Plan 인스턴스의 mode/type/name/provider 일관성 및 관리 인스턴스 주소 집합과 Plan 투영 집합 차이를 탐지한다. 기존 provider alias 비교 결과와 template 검증 결과를 분리하며, 통합 비교의 직접 세션 비교 진입점에서 증거 부족을 제한한다. 실제 계정/리전·provider package·표현식·schema 출처 인증은 미검증이다.
- Root/활성 Module에서 0개로 확장된 관리 리소스의 구조 결함 및 명시 Provider 미모델링 진단을 보존한다. 비활성 Module의 data 선언 중복/모양/비 AWS/Provider 참조/반복·dynamic 구조 오류를 검사하며 schema가 제공되지 않은 입력의 기존 제한은 유지한다. 활성 data source 값 해석이나 Provider 실행/네트워크/파일/자격 증명 접근 없음.
- H2E-R01/R05: Plan inline SG/NACL/Route의 미모델링 non-null 필드 및 비지원 중첩 구조를 무시하여 허위 일치를 만드는 대신 전체 정책 필드를 UNRESOLVED_REFERENCE_OR_VALUE로 보존·제한한다. description은 비정책 메타데이터, 미모델링 null은 값 부재로 처리. 정책 효과 동등성·실제 통신 판정과 선언 증거 비교는 구분한다. 신규 필드 이름/값을 보고서에 추가 노출하지 않는다.
- 제작환경 신규 55/55 PASS (165/165 phase), JS237/237 PASS. 전체 전 7851 PASS / 474 FAIL / 17 SKIP / 48 ERROR, 후 7906 PASS / 474 FAIL / 17 SKIP / 48 ERROR. 기존 8390개 수집 ID 및 관측 phase 결과 변동 0, 신규 55개. 기존 환경 실패(hcl2 부재 및 root/권한/역할 차이 포함) 유지, 로컬/사용자 hashed ID 각 53개 차이 원인 미확정. 사용자 실제 기존 8390개 exact gate 별도 유지. 기존 합성 integrated comparison fixture 하나의 필수 HCL cidr_block 누락을 바로잡음(기존 test ID 유지). 신규 실제 HCL/Provider/AWS 실행 및 Native 브라우저 검수 미수행.
- 적용 목표 Python 8445 / JS237 / 관리 소스 935 / 원본 고정 14식 MATCH. 사용자 WSL 적용 전후 전체 회귀/기존 ID exact 보존/신규 55개/target 해시 및 실패 롤백을 강제. 신규 Provider·정책 의미론을 독립 Terraform 실행과 비교한 결과는 아니다.
- 잔여: 활성 Provider alias/remap 및 Data Source의 실효 분석 연계(명시적으로 제공된 검증 가능한 값/관계만), 일반 미확정/복합 변환/null 등 필수 표현식, 정책 선언의 잔여 지원 범위와 실제 공통 모델 연계는 아직 종료 판정하지 않는다. H2 통합 C에서 요구사항별 구현 누락 전수 점검 및 보완 범위를 확정한다. H2 필수 종료 NOT_READY, 실제 AWS DENIED, 출시 PENDING. H3/H4 책임, Phase 8 실측 및 모든 기존 출시 조건 유지.


### 기술부채 갱신 — 17개 유지

| ID | 공식 상태 | 이번 변경 / 잔여 |
|---|---|---|
| 001 | OPEN | 1ag 사용자 검수 완료; 1ah 비활성 선언/Provider/Data Source 구조 증거 보강 후보, 활성 실효 연계 등 잔여 |
| 002 | PARTIAL | Plan 미모델링 SG/정책 필드 허위 일치 방지; 실효 정책/Prefix List 관계 잔여 |
| 003 | PARTIAL | 동일 subnet 핵심 엔진 상태 유지; 공통 경로 연계 |
| 004 | PARTIAL | 동일 Node/Pod, Hairpin/SNAT 잔여 |
| 005 | PARTIAL | ELB/ECS 연속 경로 잔여 |
| 006 | OPEN | Collector 운영·수집 통합 잔여 |
| 007 | OPEN | 주소 집합 및 선언 투영 일관성 증거 보강; 공통 분석 모델 미완료 |
| 008 | OPEN | 로컬 운영·격리 잔여 |
| 009 | OPEN | 통합 UI 작업 흐름 잔여 |
| 010 | OPEN | 대규모 입력·성능·취소 잔여 |
| 011 | PARTIAL | DNAT/CNI 증거 연계 잔여 |
| 012 | OPEN | 런타임 분석 잔여 |
| 013 | PARTIAL | 관리형 서비스/IAM 핵심 엔진 상태 유지; 공통 연계 |
| 014 | OPEN | Phase 8 실측 및 출시 증거 |
| 015 | OPEN | Docker 배포/격리 잔여 |
| 016 | PARTIAL | 자연어 진단 통합 잔여 |
| 017 | OPEN | Analyzer/Collector 운영 보안 통합 및 검수 잔여 |

OPEN 10 / PARTIAL 7 / VERIFIED 0 / DEFERRED 0. 전체 부채 구현 완료 0, 최종 청산 0/17, 공식 상태 변경 0. 001 직접 진척, 002/007 보강. CP-PRED-01~05 및 H2D/H2E 필수 요구사항 유지.


## H2g.1ai — H2 통합 C (Provider 범위 및 Data Source 값 증거 보강)

- 기준 H2g.1ah 사용자 검수 확정: Python 8445 / JS237 / 고정 Terraform 표현식 14/14 MATCH / 관리 소스 935개. 보고서 SHA 8/8, 기존 ID 유실 0, 25335/25335 phase PASS, 롤백 불필요. 보고서 SHA-256 `fe2f61fe60746c84535c8f79631831c553213abed02410a2faef936fb0786f91`. 원본 인계 933개와 A/B 패치를 순차 재생한 복원본 935/935 SHA 일치. B에 대한 Git push 확인은 아직 미수행; 마지막 제공 Git 로그는 1ag `68d8c40`.
- H2D-R04/R05, CP-DEBT-001: 활성 선언의 Provider 일치와 별칭/기본 선언 범위, 보고서 내부 ordinal partition을 구분. 동일 alias라도 계정/region 실효 소속이 확정되었다고 주장하지 않으며 비교 세션 제한을 유지. Root HCL에서 여러 파일의 provider/required_providers 선언을 검사; 별칭, 비표준 공급자, 중복, profile/assume_role 등 미모델링 context, 비확정 region은 제한. Plan 단일 기본 provider의 명시 literal region 및 계획 리소스 region 간 모순/미모델링 설정을 제한. 구성에 나타나지 않는 data 인스턴스/변경 증거도 Plan 직접 세션 제한에 반영.
- 명시적으로 입력한 Plan의 VPC/Subnet/SG/관리형 Prefix List/Prefix List data source에 대해 기존 정확한 선언/인스턴스 walker와 schema를 재사용. `id`, `vpc_id`, `cidr_block`, `address_family` 등 고정 허용 필드의 제공값/조회 대기/unknown/민감/누락/불일치/메타데이터 부족/비지원 값 상태를 선언별 집계. no-op, 명시 change/after, 마스크 및 형식 일치 조건의 제공된 값만 SUPPLIED_PLAN_VALUE이며 실제 관측값 아님. 원본 값·반복 instance key·provider opaque key를 추가 출력하지 않고 data lookup, 외부 통신, 파일/자격증명 조회 및 관리 리소스 ID 대체 없음. 활성 data source의 실효 정책 관계 및 실제 계정/region 확인은 미구현. 직접 세션 허용 범위 확대 없음.
- 검수 진입점 `tests/test_h2g_integrated_c.py` 및 기존 선언 통합 CLI/웹(`scripts/compare_terraform_inputs.py`, `frontend/static/iac_comparison_viewer.html`). Phase 8 독립 검수: 동일 HCL/Plan/schema의 기본/별칭/다중 소속, 정적 선언 일치와 region 모순, data no-op/read/missing/mask/변경 모순, 원본 불변 및 민감 필드 비출력, 데이터 조회 없이 제한 판정. 실제 Provider/HCL parser/Windows Native/실제 AWS 실측은 아직 미수행.
- 제작환경 신규 56/56 PASS (168/168 phase), 집중 187 PASS(기존 실제 HCL 의존 1개 선택 제외), JS237/237 PASS. 동일 제작환경 전 7906 PASS / 474 FAIL / 17 SKIP / 48 ERROR, 후 7962 PASS / 474 FAIL / 17 SKIP / 48 ERROR. 기존 8445개 수집 ID 및 관측 phase 결과 변동 0, 신규 56. 로컬/사용자 hashed ID 각 53개 차이 원인 미확정; 사용자 환경 exact gate 유지. 기존 테스트 코드 변경 없음. 사용자 적용 목표 8501 / JS237 / 관리 소스 937개 / 고정 14식 MATCH, 전후 회귀 및 실패 롤백 유지.
- H2 종료 미충족: 활성 Provider alias/remap 및 data source 값의 검증 가능한 공통 관계/실효 분석 연계, 필수 복합 타입/null 및 일반 미확정 참조 처리, 필수 정책 입력 의미론의 잔여가 있음. 기존 H3/H4 책임·Phase 8 실제 검수·출시 게이트는 유지. 모든 Terraform 함수 지원, 임의 Provider 실행, 실제 계정·region 추정은 목표 아님. 이번 패치는 통합 C의 범위 중 증거·입력 검증 보강이며 H2 종료 선언 아님.

### 기술부채 갱신 — 17개 유지

| ID | 공식 상태 | 이번 변경 / 잔여 |
|---|---|---|
| 001 | OPEN | 1ah 사용자 검수 완료; 1ai provider scope/data 값 상태 증거 보강; 실제 분석 연계 잔여 |
| 002 | PARTIAL | 기존 정책 비교·실효 SG/Prefix List 관계 잔여 |
| 003 | PARTIAL | 동일 subnet 핵심 엔진 상태 유지; 공통 경로 연계 |
| 004 | PARTIAL | 동일 Node/Pod, Hairpin/SNAT 잔여 |
| 005 | PARTIAL | ELB/ECS 연속 경로 잔여 |
| 006 | OPEN | Collector 운영·수집 통합 잔여 |
| 007 | OPEN | provider partition 및 data 증거 보강; 공통 모델 미완료 |
| 008 | OPEN | 로컬 운영·격리 잔여 |
| 009 | OPEN | 통합 UI 작업 흐름 잔여 |
| 010 | OPEN | 대규모 입력·성능·취소 잔여 |
| 011 | PARTIAL | DNAT/CNI 증거 연계 잔여 |
| 012 | OPEN | 런타임 분석 잔여 |
| 013 | PARTIAL | 관리형 서비스/IAM 핵심 엔진 상태 유지; 공통 연계 |
| 014 | OPEN | Phase 8 실측 및 출시 증거 |
| 015 | OPEN | Docker 배포/격리 잔여 |
| 016 | PARTIAL | 자연어 진단 통합 잔여 |
| 017 | OPEN | 제공 자료만 검사하며 기존 보안 계약 유지; 운영 보안 통합·실측 잔여 |

OPEN 10 / PARTIAL 7 / VERIFIED 0 / DEFERRED 0. 전체 부채 구현 완료 0, 최종 청산 0/17, 공식 상태 변경 0. CP-DEBT-001 직접 진척, 007 입력 증거 보강, 017 보안 계약 유지. CP-PRED-01~05 및 H2D/H2E 필수 요구사항 유지.


## H2g.1aj — H2 통합 D 수정 (자식 Module typed argument의 명시 null 처리)

- 확정 기준 1ai: 사용자 Python 8501 / JS237 / 고정 Terraform 비교 14/14 MATCH / 복원 소스 937/937 SHA 일치. 보고서 SHA-256 `15dad725697f92dedef65cf7cb354c32435cc6363c879f2b93162e08ac7bffd9`; 보고서 내부 8/8, Python 25503/25503 단계 PASS. 사용자 PC 새 export 및 원격 Git 독립 검증은 아님.
- 최초 D 후보의 암묵 primitive/composite 형 변환 확대로 비활성 Module 1, IAM 2, 기본값/override 2 등 기존 5건 충돌이 발견되어 배포하지 않음. 공통 `_var_value`/`_convert_composite_type` 변경과 기존 테스트 변경을 원복. 이전 후보의 신규 시험 수치는 현재 후보 검수에 가산하지 않음.
- 수정 구현: 기존 `direct`가 해결하지 못한 typed child Module dict/list 인자에서 실제 null leaf를 보존한 bounded tree를 구성한다. 다른 leaf는 기존 resolver에서 확정된 literal이어야 하며 기존 schema validator가 전체 입력을 검증한다. 지원된 명시 optional 기본값 및 기존 정규화 규칙만 사용하며, 기존 명시 tostring/tonumber 등과 조합할 수 있다. 미확정/민감/심볼릭 실제 ID/외부 함수의 null 대체, 일반 암묵 변환 확대, 일반 null 전파, optional 단일 인자, Provider/Data Source 실효 관계는 지원 완료로 처리하지 않는다. 기존 선언 default 검증, work/depth/collection 제한 유지.
- 검수: 신규 합성 41/41 PASS, 신규 단계 123/123 PASS, 결함 재현 포함 집중 50/50 PASS, JS237/237 PASS, 기존 테스트 소스 변경 0. 일반 사용자 제작 환경 12개 분할 회귀 8542 수집 / 8385 PASS / 157 FAIL / SKIP·ERROR 0. 이전 전체 기준 기록 8501 수집 / 8332 PASS / 169 FAIL 대비 기존 ID 유실 0, PASS→FAIL 0, FAIL→PASS 12; 그 12건은 기준선에서 현재 일반 사용자 조건으로 별도 재실행하여 12/12 PASS 확인. 이전 단일 전체 실행과 동일 조건의 전후 무실패 검수라고 주장하지 않는다. 기존 local/user hashed ID 각 53개 차이 원인 미확정.
- Phase 8 검수 진입점 `tests/test_h2g_integrated_d.py`: 명시 null과 문자열/미확정 값 구별, typed composite와 명시 변환, 허용/차단 및 응답 정책, 잘못된 선언·민감 값·심볼릭 참조 제한, 원본 비변경. 실제 HCL parser의 null 직렬화 및 신규 공식 Terraform 실행 대조는 미수행. 사용자 WSL 적용 전후 전체 무실패 회귀 및 8501개 prior exact hashed ID, 신규 41개, 원본 14식 및 해시 검증/실패 롤백 필수.
- H2D-R02/R03, H2E-R01과 CP-DEBT-001 구현 일부 진척; 002/007 연계 지원, 013 IAM 기존 계약 보존. H2 종료 NOT_READY, 실제 AWS DENIED, 출시 PENDING, 기존 H2D/H2E/CP-PRED 및 H3/H4/Phase 8 의무 유지.

### 기술부채 상태 — 17개 유지

| ID | 공식 상태 | 이번 변경 / 잔여 |
|---|---|---|
| 001 | OPEN | 1ai 검수 완료; typed Module null 처리 후보, 일반 변환/Provider/Data Source 실효 연계 잔여 |
| 002 | PARTIAL | 제한된 NACL 입력 판정 시험; SG/Prefix List 실효 연계 잔여 |
| 003 | PARTIAL | 동일 Subnet 공통 경로 연계 잔여 |
| 004 | PARTIAL | 동일 Node/Pod, Hairpin/SNAT |
| 005 | PARTIAL | ELB/ECS 연속 경로 |
| 006 | OPEN | Collector 운영/수집 통합 |
| 007 | OPEN | typed 입력 정규화 일부 진척; 공통 모델 미완료 |
| 008 | OPEN | 로컬 운영/격리 |
| 009 | OPEN | 통합 UI |
| 010 | OPEN | 성능/대규모 입력/취소 |
| 011 | PARTIAL | DNAT/CNI 증거 연계 |
| 012 | OPEN | 런타임 분석 |
| 013 | PARTIAL | 이전 IAM 회귀 충돌 해결, 기존 계약/공통 연계 잔여 |
| 014 | OPEN | Phase 8 실측/출시 증거 |
| 015 | OPEN | Docker 배포/격리 |
| 016 | PARTIAL | 자연어 진단 통합 |
| 017 | OPEN | 기존 보안 계약 유지 |

OPEN 10 / PARTIAL 7 / VERIFIED 0 / DEFERRED 0. 최종 청산 0/17, 전체 부채 구현 완료 0, 공식 상태 변경 0.


## H2g.1ak — 통합 E (Plan 명시 변경값 일관성 및 typed 관계 투영)

- 확정 기준 1aj: 사용자 Python 8542 / JS237 / 고정 Terraform 비교 14/14 MATCH / 복원 관리 소스 938/938 SHA 일치. 보고서 SHA-256 `dc72ccf57db79704b5ca23e9372b27493f65582da3cb427d8c58c32808a6f7e4`, 내부 SHA 8/8, 이전 8501개 exact ID 보존, 25626/25626 실행 단계 PASS. 롤백 불필요. 사용자 PC에서 새로 export한 원본 또는 Git 원격 독립 검증은 아님.
- H2D-R05/H2E-R01/R02 및 CP-DEBT-001: `planned_values`와 명시적으로 제공된 `change.after`의 관리 리소스 ID 및 네트워크 허용 목록 필드가 충돌하면 해당 값을 미확정으로 보존한다. 형식/누락/타입/중첩 값 불일치를 포함하며 민감/unknown 마스크가 우선한다. 기존 legacy change.after 부재 입력의 계약은 유지하며, 부재를 검증된 일치라고 주장하지 않는다. 일치 확인은 JSON 값의 엄격한 구조적 비교(객체 키 순서 무관, 리스트 순서 유지, bool과 숫자 구별)로 보수적으로 제한한다.
- 실제 Plan 정규화에서 불일치 native ID를 관계 후보에서 제거하고 동일 ID 충돌을 제한하며, 공통 모델의 typed 직접 참조 및 제한된 prefix-list/ENI/NAT/instance 참조에서 대상 리소스 종류가 맞지 않을 경우 UNKNOWN으로 투영한다. 이후 topology/common relationship/정책 및 기존 static session gate에 반영한다. 정상 입력의 정적 요청/응답 판정과 원본 비변경을 검수했다. 외부 데이터 조회, 계정/region 실효 소속 추정, admission 완화, 실제 AWS 변경/패킷 송신 없음. provider alias 및 Data Source 실효 분석 연계 전체는 잔여.
- 개발 검수: 신규 37/37 PASS (111/111 phase), 확대 관련 회귀 전 3515 PASS/75 FAIL → 후 3552 PASS/75 FAIL, 실패 ID 변화 없음. 동일 일반 사용자 12개 그룹 분할 전체 회귀 전 8385 PASS/157 FAIL/0 SKIP/0 ERROR, 후 8422 PASS/157 FAIL/0 SKIP/0 ERROR. 기존 8542개 ID/phase 결과 변동 0. JS237/237 및 이름 동일. 제작 환경 HCL/YAML 버전 등 기존 실패 유지; 사용자 WSL 전후 전체 무실패 및 exact prior ID gate 필수. 실제 신규 Terraform 독립 실행/실측은 미수행.
- Phase 8 검수 진입점 `tests/test_h2g_integrated_e.py`: 완전 명시 after/legacy 부재/구조 불일치/마스크/중복 ID/대상 종류·중첩 정책/정상 요청 및 응답/공통 관계. 독립 Terraform 원본 Plan의 actual after, 필드 순서·provider 표현 차이, 데이터 민감도 및 그래프/정책/경로 연계 검수 필요. H2 필수 종료 NOT_READY; CP-DEBT-001~017 전량 청산 방침, H3/H4/Phase 8 의무 유지. 실제 AWS DENIED, 출시 PENDING.

| ID | 공식 상태 | 진척/잔여 |
|---|---|---|
| 001 | OPEN | 1aj 사용자 검수 완료; 1ak 명시 Plan 일관성 및 typed 참조 보강 후보; Provider/Data Source 실효 연계 및 잔여 필수 의미론 |
| 002 | PARTIAL | SG/NACL/RT 정책 입력 모순과 잘못된 참조 방지; Prefix List 실효 정책 잔여 |
| 003 | PARTIAL | 동일 Subnet 공통 경로 연계 잔여 |
| 004 | PARTIAL | 동일 Node/Pod, Hairpin/SNAT |
| 005 | PARTIAL | ELB/ECS 연속 경로 |
| 006 | OPEN | Collector 운영/수집 통합 |
| 007 | OPEN | typed 입력/Plan 관계 정규화 보강; 공통 모델 미완료 |
| 008 | OPEN | 로컬 운영/격리 |
| 009 | OPEN | 통합 UI |
| 010 | OPEN | 성능/대규모 입력/취소 |
| 011 | PARTIAL | DNAT/CNI 증거 연계 |
| 012 | OPEN | 런타임 분석 |
| 013 | PARTIAL | 기존 IAM 계약 유지, 공통 연계 잔여 |
| 014 | OPEN | Phase 8 실측/출시 증거 |
| 015 | OPEN | Docker 배포/격리 |
| 016 | PARTIAL | 자연어 진단 통합 |
| 017 | OPEN | 기존 보안 계약 유지 |

OPEN 10 / PARTIAL 7 / VERIFIED 0 / DEFERRED 0. 최종 청산 0/17, 전체 부채 구현 완료 0, 공식 상태 변경 0.


## H2g.1al — 통합 F (실제 정적 정책 경로, 명시 Provider/Data Source 문맥 및 Plan 의미론 통합)

- 확정 기준 1ak: 사용자 Python 8579 / JS237 / 고정 Terraform 표현식 14/14 MATCH / 복원 관리 소스 939/939 SHA 일치. 보고서 SHA-256 `2c6e6437de7f7ce07d72087352c483563b4d43bd301c8f563db895512c0a9c81`, 내부 SHA 8/8, 이전 8542개 ID exact 보존, 25737/25737 실행 단계 PASS, 롤백 불필요. 사용자 PC에서 새 export 또는 원격 Git 독립 검증 아님. 이전 인수인계 원본과 A~E 패치 복원.
- 설계 비전 2026-12-03의 연관 기능 단위 통합, 최초 차단 이후 조건부 진단 유지, Analyzer 외부 통신/패킷/자격 증명/Provider 실행 금지, H2 구현과 Phase 8 최종 검수 분리를 유지한다. 기존 사용자 테스트 수정 0. 이번에는 기존 직접 TCP/UDP 세션 엔진으로 명시적인 standalone Legacy/Modern SG, inline SG reference/self, standalone NACL 규칙 및 NACL association을 연결한다. 단일 VPC IPv4, 기존 명시 local route 및 provider 제한, 완전한 change.after와 mask 구조, 정확 typed ownership 및 전체 정책 조건을 추가 요구. 혼합 inline/standalone·legacy/modern 소유, 미확정/민감/불명확 필드, 잘못된 포트/프로토콜·참조, 누락된 독립 정책 방향은 제한. 완전성/직접 통신/응답 추적에 대한 사용자 가정 유지. 신규 `DIRECT_KNOWN_IPV4_EXPLICIT_POLICIES` 프로파일은 기존 엔진을 재사용하며 실제 AWS 허용 증거 아님.
- 단일 명시 AWS provider key, root unindexed 관리 선언, literal region 및 모든 관리 리소스의 동일 region/after/masks/선언 증거로 한정한 alias 문맥을 정적 분석에 연결한다. VPC/Subnet/SG data source의 root unindexed 선언·instance·no-op change 집합을 정확히 대조하고, 명시된 region·id·허용 필드·마스크와 동일 관리 대상의 계획값, typed field의 configuration dependency 및 실제 정규화된 관계가 일치할 때만 보강 증거로 사용한다. 새 관리 identity를 생성하거나 외부 data source ID로 대체하지 않는다. 원본 raw ID/alias/data 주소는 이 증거에 추가 출력하지 않고 상태와 건수만 기록한다. `DIRECT_KNOWN_IPV4_EXPLICIT_CONTEXT` 정적 프로파일 및 `plan_context_evidence`를 추가한다. 계정/region 실제 소속, provider package/schema 진위, HCL alias/remap, 외부 data source, 여러 provider 및 중첩 문맥은 완료 처리하지 않는다. 기존 통합 HCL/Plan 선언 증거의 보수적 비교 제한도 유지한다.
- H2D-R04/R05, H2E-R01/R02, CP-DEBT-001/002/007 및 CP-PRED-01 지원: 명시된 SG/NACL/RT/Prefix List 및 소속 목록의 비교에서 의미상 순서 무관인 허용 구조만 비교 순서를 정규화하고 중복/타입/필드/설명은 그대로 보존한다. 미지원 구조는 기존 엄격 비교·제한 유지. 변경 row metadata 모순 차단, 양쪽 모순 native ID 후보 격리, 지원되는 route gateway/ENI/instance/VPN/Prefix List target kind 확인, region/인터페이스 after 모순 차단. 일반 Terraform 타입 변환, 원격 Module, 새로운 실제 path 모델을 구현했다고 주장하지 않는다.
- 제작 검수: 신규 96/96 PASS (288/288 phase), 기존 test 파일 변경 0, JS237/237 및 이름 동일. 일반 사용자 12개 그룹 분할 전체 적용 전 8422 PASS/157 FAIL/0 SKIP/0 ERROR, 후 8518 PASS/157 FAIL/0 SKIP/0 ERROR. IAM 기존 오류 진단 1건의 회귀를 수정하고 최종 후보 전체 12개 그룹 재실행. 기존 8579개 ID 및 phase 결과 변동 0. HCL parser 부재/PyYAML 6.0.3(요구 6.0.4) 등 환경 실패는 남아 있음. 사용자 전체 전후 무실패 및 8579 exact prior ID, 신규 96, target hash 및 원본 14식 gate 유지. 실제 HCL/Provider/Terraform 신규 독립 실행, Native 브라우저 및 AWS 미수행. 적용 목표 Python 8675/JS237/942 관리 해시/14 고정식. 실패 시 롤백.
- Phase 8 진입점 `tests/test_h2g_integrated_f.py`: legacy/modern/inline 및 NACL 단독/복합·요청/응답·차단, alias literal region·동일 binding·no-op data 관계·비교와 sensitive/unknown/오류 거부·원본 불변. 실제 Provider 산출물의 computed inline/standalone 표현, data 값·mask의 출처, 다중/중첩 provider, 공식 Terraform Plan 및 실제 AWS read-only 별도 검수. 신규 profile의 schema-less supplied values는 관측 사실이 아니다. H2 잔여: HCL-side active alias/remap 및 data 연계, 필수 복합/미확정 의미론, 반복 Plan 관계와 남은 정책 입력 의미론. H3/H4 책임 유지. H2 EXIT NOT_READY, 실제 AWS DENIED, 출시 PENDING. 기존 부채/CP-PRED 요구사항 삭제 없음.

| ID | 공식 상태 | 진척/잔여 |
|---|---|---|
| 001 | OPEN | 1ak 사용자 검수 완료; 1al 단일 alias와 일치 data의 제한된 Plan 실효 관계 및 독립 정책 연계 후보; HCL/중첩/반복 의미론 잔여 |
| 002 | PARTIAL | Plan 직접 SG 참조/self 및 독립 정책 요청/응답 연계 후보; Prefix List 실효 정책/교차 경로 잔여 |
| 003 | PARTIAL | 동일 Subnet 공통 경로 연계 잔여 |
| 004 | PARTIAL | 동일 Node/Pod, Hairpin/SNAT |
| 005 | PARTIAL | ELB/ECS 연속 경로 |
| 006 | OPEN | Collector 운영/수집 통합 |
| 007 | OPEN | Plan typed context/정책 입력 관계 보강; 공통 모델/연속 경로 미완료 |
| 008 | OPEN | 로컬 운영/격리 |
| 009 | OPEN | 통합 UI |
| 010 | OPEN | 성능/대규모 입력/취소 |
| 011 | PARTIAL | DNAT/CNI 증거 연계 |
| 012 | OPEN | 런타임 분석 |
| 013 | PARTIAL | 기존 IAM 계약 유지, 공통 연계 잔여 |
| 014 | OPEN | Phase 8 실측/출시 증거 |
| 015 | OPEN | Docker 배포/격리 |
| 016 | PARTIAL | 자연어 진단 통합 |
| 017 | OPEN | 기존 보안 계약 유지 |

OPEN 10 / PARTIAL 7 / VERIFIED 0 / DEFERRED 0. 최종 청산 0/17, 전체 부채 구현 완료 0, 공식 상태 변경 0.


## H2g.1am — 통합 G (반복 Plan 정적 분석 + HCL 단일 명시 Provider 별칭)

- 확정 기준 1al: 사용자 Python 8675 / JS237 / 고정 Terraform 표현식 14/14 MATCH / 복원 관리 소스 942/942 SHA 일치. 보고서 SHA-256 `a5e3fe7ce479a22338527fccd2dc5a7f02c77dd19511d5e4799e9e6bcc2b1788`, 내부 SHA 8/8, 26025/26025 phase PASS, 롤백 불필요. 사용자 PC 새 export 또는 Git 원격 독립 검증은 아님. 인계 원본과 A~F 패치 복원.
- H2D-R02/R04/R05, H2E-R01/R02, CP-DEBT-001/002/007, CP-PRED-01: 루트 관리 리소스의 제공된 literal count 또는 map for_each 선언을 정확한 인스턴스 주소 집합으로 대조. index 메타데이터 타입과 값, 공통 provider binding, change.after 및 mask, 대상 종류 및 기존 단일 VPC IPv4 local 경로/SG/NACL/endpoint 조건을 함께 적용. `DIRECT_KNOWN_IPV4_EXPLICIT_REPETITION` 정적 프로파일로 기존 요청/응답 엔진에 연결. 기존 독립 정책 및 제한된 alias/data context와 조합 가능. declaration/index/actual set 불일치, 미확정 표현식, 비활성 template, 비지원 key, nested module/다중 provider 등 제한. 기존 declaration reference hint를 실제 ID로 추정하지 않으며 address set match가 Provider 실행 또는 값의 진위 증명이 아님.
- HCL 루트의 단일 AWS alias/명시 literal region, 모든 선언의 동일 직접 alias 선택, 기존 엄격한 endpoint/typed reference/정책 소속 검사 및 단일 VPC 조건에 한정하여 복사된 선언에서 provider 선택을 정규화하고 실제 정적 요청/응답 엔진을 재사용. 원본 HCL과 digest 유지, alias/region 원시값 추가 출력 없음. provider profile/region override, 다중 provider, Module remap, Data Source, lifecycle 등은 기존 제한 유지. 실제 계정/리전 소속 또는 source authenticity 미검증. 신규 HCL 증거는 선언 바인딩이며 실측 아님.
- 제작 검수: 신규 70/70 PASS (210/210 phase), 기존 test 파일 변경 0, 일반 사용자 12개 그룹 분할 전체 전 8518 PASS/157 FAIL/0 SKIP/0 ERROR, 후 8588 PASS/157 FAIL/0 SKIP/0 ERROR. 기존 8675개 ID/phase 결과 변동 0. JS237/237 및 이름 동일. 제작 환경 HCL parser/승인 YAML 버전 부재 등 환경 실패는 남아 있음. 사용자 환경 전체 전후 무실패/8675 exact prior ID/신규 70/target hash/원본 14식 gate 유지. 실제 HCL parser 및 신규 공식 Terraform 실행 비교, 실제 AWS, Windows Native 검수 미수행.
- Phase 8 진입점 `tests/test_h2g_integrated_g.py`: count/map exact instance set/index, inline/standalone/alias/data 조합, 요청/응답 및 차단, 누락/모순/마스킹/비활성 template, HCL 동일 alias root/repeated/typed 관계, 원본 비변경. 실제 Terraform JSON의 표현식 상수/index 형태와 실제 HCL parse, Provider 배포/region/identity 진위, 다중/중첩 문맥 및 입력별 제한 재현 필요. H2 잔여: HCL local Module Provider remap, HCL Data Source 검증 가능한 관계(외부 조회 없이), 필수 복합/미확정/반복 의미론 및 잔여 정책 입력. H2 EXIT NOT_READY, 실제 AWS DENIED, 출시 PENDING. H3/H4/Phase 8 기존 책임 및 모든 기술부채 유지.

| ID | 영역 | 잔여 작업 |
|---|---|---|
| 001 | Terraform·IaC | HCL Module remap·Data Source·복합/미확정 의미론 |
| 002 | SG·Prefix List | 실효 정책 통합 |
| 003 | 동일 Subnet | 공통 경로 통합 |
| 004 | 동일 Node·Pod | Hairpin·SNAT |
| 005 | ELB·ECS | 연속 전달 경로 |
| 006 | Collector | 운영·수집 통합 |
| 007 | 공통 분석 모델 | 다중 입력·연속 경로 |
| 008 | 로컬 보안 | 운영·격리 |
| 009 | 사용자 인터페이스 | 통합 작업 흐름 |
| 010 | 성능 | 대규모 입력·취소 |
| 011 | DNAT·CNI | 실효 증거 연계 |
| 012 | 런타임 | 상태 분석 |
| 013 | 관리형 서비스·IAM | 공통 분석 연계 |
| 014 | 출시 검증 | 페이즈8 검수 대기 |
| 015 | Docker | 배포·격리 |
| 016 | 자연어 진단 | 전체 화면 통합 |
| 017 | 보안 계약 | 운영 보안 통합 |

사용자 보고 양식만 간소화. 공식 OPEN10/PARTIAL7/VERIFIED0/DEFERRED0 유지, 개발 잔여 16/17, Phase8 전담 014 (1/17), 최종 청산 0/17. 1am 신규 구현은 사용자 적용 대기.


## H2g.1an — 통합 H (단일 선언 Provider의 로컬 Module remap 및 중첩 alias 연결)

- 확정 기준 1am: 사용자 Python 8745 / JS237 / 고정 Terraform 표현식 14/14 MATCH / 복원 관리 소스 945/945 SHA 일치. 보고서 SHA-256 `a7cc4aeba2f18794080e9da6bf7c316c9bb9a6d73c19293f6faec53456f06cc1`, 내부 SHA 8/8, 26235/26235 실행 단계 PASS, 기존 8675 ID 보존, 롤백 불필요. 사용자 PC 새 export와 Git 원격 독립 확인은 아님.
- H2D-R04/R05, H2E-R02, CP-DEBT-001/002/007: 단일 명시 루트 AWS 설정 및 literal region을 전제로 각 로컬 Module 호출의 default/`configuration_aliases` mapping을 전수 대조한다. 중첩 및 반복 호출 포함. 모든 참조가 하나의 선언 context로 귀결될 때만 복제된 HCL 문서의 Provider token과 remap을 정규화하여 기존 bounded Module 및 정적 SG/NACL 요청·응답 분석 경로에 연결한다. 모든 호출에서 child alias slot 및 default mapping을 요구(하위 alias 없는 기본 상속은 기존 명시 context에 한해 허용). 원본 ZIP 내용·path-bound identity 불변; 실제 계정/region 소속, schema, Provider package, source authenticity 미검증. 다중 root Provider, child Provider 구성, remote source, data block, 누락/잘못된 mapping, per-resource region override 등 제한. 미확정/민감/잘못된 정책 참조 및 기존 제한 보존. AWS 호출·자격증명 접근·파일 탐색·실제 패킷 송신 없음.
- 개발 회귀: 신규 52/52 PASS (156/156 phase); 기존 시험 소스 수정 0. 동일 일반 사용자 전체 Python 전 8588 PASS/157 FAIL, 후 8640 PASS/157 FAIL, 수집 8745→8797; 기존 ID 유실 및 phase 결과 변동 0, JS237/237 및 이름 동일. 기존 실패는 HCL parser 및 승인된 YAML 등 환경 차이를 포함; 사용자 환경과 로컬 hashed ID 각 53개 차이 원인 미확정. 사용자 전체 전후 무실패/8745 exact prior ID/신규 52/target hash/기존 14식 gate 유지. 사용자 적용 목표 Python 8797 / JS237 / 관리 소스 946 / 고정 14식 MATCH. 실패 롤백. 신규 공식 Terraform 실행 대조 및 실제 HCL parser/실제 AWS/Native 브라우저 검수 미수행.
- Phase 8 검수 진입점 `tests/test_h2g_integrated_h.py`: 기본/별칭 루트 및 자식 default/alias, nested·count·map, SG/NACL 허용/차단 및 응답, 잘못된 mapping/선언/소속/민감도, 원본 불변. 독립 실제 HCL parser 및 공식 Terraform의 Provider remap 표현·source/region/identity evidence 대조 필요. HCL Data Source는 조회 없이 값을 확정할 수 없음; 검증 가능한 공급 증거와 연계하는 필수 범위는 미완료. 다중 Provider context 및 nested Plan 실효 연계, 필수 복합 타입/미확정 의미론과 비활성 선언 검증 잔여. Terraform 전체 엔진 구현은 목표 아님. H2 EXIT NOT_READY, live DENIED, release PENDING.

### 담당 단계별 개발 잔여 관리표 (1an; 공식 부채 상태/출시 조건 변경 없음)

| ID | 잔여 작업 | 담당 단계 |
|---|---|---|
| 001 | HCL Data Source 공급 증거, nested Plan 및 필수 표현식/비활성 선언 | H2 |
| 002 | 잔여 정책 입력 및 실효 정책 통합 | H2~H3 |
| 003 | 동일 Subnet 공통 경로 | H3 |
| 004 | 동일 Node·Pod, Hairpin/SNAT | H3 |
| 005 | ELB·ECS 연속 경로 | H3 |
| 006 | 실제 수집 구현 및 검수 | 8-A |
| 007 | 공통 모델·연속 경로 | H3 |
| 008 | 운영 안정성·격리 | 8-C |
| 009 | 통합 작업 흐름 | H4 |
| 010 | 대규모 입력·취소 | 8-C |
| 011 | DNAT·CNI 실효 증거 연계 | H3·8-A |
| 012 | 런타임 상태 분석·증거 연계 | H3·8-A |
| 013 | 관리형 서비스·IAM 공통 연계 | H3 |
| 014 | 페이즈8 검수 대기 | 8 |
| 015 | 페이즈8 패키징 대기 | 8-D~E |
| 016 | 자연어 진단 전체 화면 통합 | H4 |
| 017 | 운영 보안 통합 및 실측 | H4·8 |

H2 종료는 H2 책임 범위 구현 및 검수 진입점 준비 기준이며 후속 단계 구현을 선행하지 않는다. 개발 잔여 16 / 페이즈8 검수 대기 1 / 최종 청산 0. 014는 검수 전담 업무이므로 분류한 것이며 청산이 아니다. 015의 패키징은 미구현으로 검수 대기와 구분한다. 모든 기존 출시 조건과 실제 AWS 전 모의 보안 게이트 유지.


## H2g.1ao — 통합 I (중첩·반복 로컬 Plan 및 범위별 공급 Data Source 연계)

- 확정 기준 1an: 사용자 Python 8797 / JS237 / 재생성 고정 Terraform 14/14 MATCH / 복원 관리 소스 946/946 SHA 일치. 보고서 SHA-256 `1fe0383b91c4211fc3fc85a31597d9584312b7eebeef4f377eb2db35ee8fc08b`, 내부 SHA 9/9, 26391/26391 실행 단계 PASS, 기존 8745 ID exact 보존, 롤백 불필요. 사용자 PC 새 export 또는 Git 원격 독립 검증은 아님. 원본 Plan 바이트 미복구; 기존 14개 값과 타입에 일치한 재생성 증거 `1d5dd64f57c4a434b7fa16083503840ef4ca7fb1ee5aaee73eea1f8cffc8fab2` 및 1an 승인 비교 기록 유지. 영구 증거 경로 `~/cloudpath-qa-evidence/terraform/h2g1j/fixture-plan.json` 및 패키지 내 사본; 실제 출처 진위 독립 검증은 미수행.
- H2D-R04/R05, H2E-R01/R02, CP-DEBT-001/002/007, CP-PRED-01: 하나의 명시 루트 AWS Provider 및 literal region을 전제로 로컬 Module의 선언 트리, literal 양수 count/map for_each, 전체 중첩 scope/instance/index/변경 집합을 전수 대조한다. 관리 리소스는 기존 허용 타입 및 complete after/mask, 일치 region, 정확 typed ID 관계, 단일 IPv4 VPC/route/SG/NACL 기존 조건을 유지. 최대 8계층, 300 scope/instance, local path root 내부 정규화 및 순환/동일 경로 선언 모순 제한. 실제 파일 로드/Provider 실행/외부 조회/실제 패킷 없음. `DIRECT_KNOWN_IPV4_EXPLICIT_MODULES` 프로파일과 `plan_module_evidence` 집계 상태를 추가하고 기존 요청/응답 엔진 재사용. 외부/미확정/비활성/다중 Provider/deposed/삭제/지원하지 않는 주소·타입·변경은 제한. 단순 선언 일치가 실제 AWS 관측/진위 증명 아님.
- VPC/Subnet/SG Data Source의 module-local 직접 dependency 및 동일 관리 리소스의 known ID/필드/region/no-op/마스크를 동일 scope에서 대조. 반복 Module의 각각의 data instance를 독립 검증; 서로 다른 instance의 값 대체 및 scope 밖 참조·외부 관리 identity 생성 금지. data 선언 자체의 count/for_each와 HCL data 공급 증거는 아직 미지원. 기존 독립 정책과 root/child 혼합, 요청·응답 허용/차단 결합 검수.
- 제작 검수: 신규 84/84 PASS (252/252 phase), 집중 277 PASS, 동일 일반 사용자 전체 전 8640 PASS/157 FAIL, 후 8724 PASS/157 FAIL, 수집 8797→8881, 기존 ID 유실/phase 결과 변화/기존 시험 수정 0. JS237/237 및 이름 동일. 제작 환경 HCL parser/승인 YAML 부재 등 환경 실패 유지; 사용자/로컬 해시 ID 각각 53/53개 차이 원인 미확정. 사용자 WSL 전체 전후 무실패, 8797 exact prior ID, 신규 84개, target 948 hashes 및 재생성 고정 14식 gate 유지. 실패 롤백. 실제 HCL, 신규 공식 Terraform 실행, AWS, 브라우저 미수행.
- Phase 8 진입점 `tests/test_h2g_integrated_i.py`: 중첩/반복 Module과 리소스, 단일 provider region/binding, local source/주소/변경 증거 모순, same-scope data와 반복 scope 교차 대체, inline/standalone SG/NACL 및 요청·응답, 원본 불변. 실제 공식 Terraform Plan 구조/Provider 공급 값 및 독립 실측은 Phase 8에서 검수 필요. H2 잔여 구현: HCL data 공급 증거 연계, 필수 복합/미확정 표현식·비활성 선언 및 남은 정책 입력/예측 제약조건. 다중 Provider context는 구현 완료 아님. H2 EXIT NOT_READY; live DENIED, release PENDING; H3/H4/Phase8 및 부채 17개 전량 청산 유지.

### 담당 단계별 개발 잔여 관리표 (1ao)

| ID | 잔여 작업 | 담당 단계 |
|---|---|---|
| 001 | HCL Data Source 공급 증거·필수 표현식·비활성 선언 | H2 |
| 002 | 잔여 정책 입력·실효 정책 통합 | H2~H3 |
| 003 | 동일 Subnet 공통 경로 | H3 |
| 004 | 동일 Node·Pod, Hairpin/SNAT | H3 |
| 005 | ELB·ECS 연속 경로 | H3 |
| 006 | 실제 수집 구현 | 8-A |
| 007 | 공통 모델·연속 경로 | H3 |
| 008 | 운영 안정성·격리 | 8-C |
| 009 | 통합 작업 흐름 | H4 |
| 010 | 대규모 입력·취소 | 8-C |
| 011 | DNAT·CNI 실효 증거 연계 | H3·8-A |
| 012 | 런타임 상태 분석·증거 연계 | H3·8-A |
| 013 | 관리형 서비스·IAM 공통 연계 | H3 |
| 014 | 페이즈8 검수 대기 | 8 |
| 015 | 페이즈8 패키징 대기 | 8-D~E |
| 016 | 자연어 진단 전체 화면 통합 | H4 |
| 017 | 운영 보안 통합 및 실측 | H4·8 |

공식 상태 변경 없음: OPEN10/PARTIAL7/VERIFIED0/DEFERRED0. 개발 잔여16, 페이즈8 검수 대기1, 최종 청산0. 신규 1ao 사용자 적용 대기. 후속 페이즈 작업을 불필요하게 선행하지 않는다.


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

### 담당 단계별 개발 잔여 관리표 (1aq 사용자 적용 대기)

| ID | 잔여 작업 | 담당 단계 |
|---|---|---|
| 001 | 중첩 HCL Data Source·필수 표현식/비활성 선언 | H2 |
| 002 | 잔여 정책 입력·실효 정책 통합 | H2~H3 |
| 003 | 동일 Subnet 공통 경로 | H3 |
| 004 | 동일 Node·Pod, Hairpin/SNAT | H3 |
| 005 | ELB·ECS 연속 경로 | H3 |
| 006 | 실제 수집 구현 | 8-A |
| 007 | 공통 모델·연속 경로 | H3 |
| 008 | 운영 안정성·격리 | 8-C |
| 009 | 통합 작업 흐름 | H4 |
| 010 | 대규모 입력·취소 | 8-C |
| 011 | DNAT·CNI 실효 증거 연계 | H3·8-A |
| 012 | 런타임 상태 분석·증거 연계 | H3·8-A |
| 013 | 관리형 서비스·IAM 공통 연계 | H3 |
| 014 | 페이즈8 검수 대기 | 8 |
| 015 | Docker 패키징·설치 | 8-D~E |
| 016 | 자연어 진단 전체 화면 통합 | H4 |
| 017 | 운영 보안 통합 및 실측 | H4·8 |

공식 OPEN10/PARTIAL7/VERIFIED0/DEFERRED0 유지. 개발 잔여16, 페이즈8 검수 대기1, 최종 청산0. 1aq는 사용자 적용 대기이며 확정 기준은 1ap.


## H2g.1ar — 통합 L (명시 변수 Data Source selector)

1aq 사용자 보고서 9031 Python/237 JS/951 복원 SHA/14 고정식 MATCH, 27093 phase PASS 및 기존 8951 ID 보존. 1ar 후보: 명시 문자열 Data Source selector 변수의 선언·기본값 또는 선택 tfvars·Plan 변수값·참조를 대조. root 및 선택 ZIP, single/count/map, 기존 임시 투영에 한정. 원본·admission 불변. 신규 41 PASS, 집중 301 PASS, JS237 PASS. 제작 환경 전체 회귀는 시간 제한으로 미완료; 사용자 전후 전체 무실패와 exact ID/target SHA/14식 비교 필수. 신규 공식 Terraform 및 실제 HCL 파서, AWS, Native 브라우저 미수행. 중첩 HCL data·복합 및 미확정 표현식·비활성 선언·잔여 정책 입력 및 예측 제약조건 잔여. H2 EXIT NOT_READY, live DENIED, release PENDING.

- 사용자 1aq 보고서 SHA-256 `97a0573f0e4c3b996e77b24255d92b84ced2abc517bfebd63d799f47c5b8f3a6`, 내부 10/10, 복원 951/951. 1ar는 적용 후보이며 승인 아님.
- Phase 8 검수 진입점 `tests/test_h2g_integrated_l.py`: 변수 기본값/명시 tfvars·Plan 일치, 타입·민감도·누락·자동 파일·참조 불일치 및 실제 정적 요청/응답 비교, 입력 불변.

### 담당 단계별 개발 잔여 관리표 (1ar 후보)

| ID | 잔여 작업 | 담당 단계 |
|---|---|---|
| 001 | 중첩 HCL Data Source·필수 표현식/비활성 선언 | H2 |
| 002 | 잔여 정책 입력·실효 정책 통합 | H2~H3 |
| 003 | 동일 Subnet 공통 경로 | H3 |
| 004 | 동일 Node·Pod, Hairpin/SNAT | H3 |
| 005 | ELB·ECS 연속 경로 | H3 |
| 006 | 실제 수집 구현 | 8-A |
| 007 | 공통 모델·연속 경로 | H3 |
| 008 | 운영 안정성·격리 | 8-C |
| 009 | 통합 작업 흐름 | H4 |
| 010 | 대규모 입력·취소 | 8-C |
| 011 | DNAT·CNI 실효 증거 연계 | H3·8-A |
| 012 | 런타임 상태 분석·증거 연계 | H3·8-A |
| 013 | 관리형 서비스·IAM 공통 연계 | H3 |
| 014 | 페이즈8 검수 대기 | 8 |
| 015 | Docker 패키징·설치 | 8-D~E |
| 016 | 자연어 진단 전체 화면 통합 | H4 |
| 017 | 운영 보안 통합 및 실측 | H4·8 |

공식 OPEN10/PARTIAL7/VERIFIED0/DEFERRED0 유지. 개발 잔여16, 페이즈8 검수 대기1, 최종 청산0.


## H2g.1as — 통합 M (선언·공급 증거 통합)

1ar 사용자 9072 Python/237 JS/952 복원 SHA/14 고정식 MATCH, 27216 phase PASS 및 기존 9031 ID 보존. 1as 통합 M 후보: HCL Data Source와 일반 명시 변수(기존 bounded literal type evaluator), literal count/map 관리 인스턴스 및 동일 scope Data Source, local nested Module과 literal count/map Module instance, 기존 단일 root Provider default/alias remap을 통합. 각 scope의 정확한 선언·Plan instance·schema·source·typed consumer field를 대조하고, 복사된 선언만 치환하여 기존 Module 확장기/정적 세션 비교를 재사용. 동일 source 재사용 시 치환 결과 모순 제한. 외부 data lookup, 새 native identity, 원본/admission 변경 없음. 신규 89/89 PASS; 집중 전 720 PASS/10 FAIL, 후 809 PASS/10 FAIL(같은 10개 hcl2 부재), JS237 PASS. 제작 환경 전체 회귀 및 실제 HCL parser/공식 Terraform 신규 검증 미수행. 사용자 전후 전체 회귀·exact prior IDs·목표 해시·기존 14식 비교 필수. 동일 scope managed ID 대응과 직접 typed field에 한정; child variable selector, cross-module data 참조, 외부 data identity, 복수 실제 Provider 문맥 및 미확정/비활성 선언은 완료 아님. 반복 Module count/map 검수는 단일 instance, 중첩 1~2단 synthetic parser shape 기준. H2 EXIT NOT_READY, live DENIED, release PENDING. M~O 3회 종료 목표 및 부채 17개 전량 청산 유지; 필수 결함은 다음 통합 N 범위에서 보완, H3/H4/8 책임 중복 구현 금지.

- 사용자 1ar 보고서 SHA-256 `9bb3d6b8a129392c4b6cc476743774c8ba39faec51a3706434b43e7d3e6c107f`, 내부 10/10, 복원 952/952. 1as는 적용 후보이며 승인 아님.
- Phase 8 검수 진입점 `tests/test_h2g_integrated_m.py`: 일반 변수 및 명시 override, 실제 네트워크 필드, 반복 관리 consumer, nested Module default/alias 및 data 반복, 잘못된 scope/selector/source/mapping/mask/instance/consumer 차단, 원본 불변. 실제 Terraform/HCL 및 다중 반복 scope 실증은 별도 검수.
- 승인된 종료 계획: M 선언·공급 증거, N 필수 표현식·정책 입력·비활성 선언·M 필수 결함 잔여, O 대표 복합 IaC 및 H2 종료 gate. 3회는 목표이지 보장 아님. Terraform 범용 실행 엔진 재구현 금지.

### 담당 단계별 개발 잔여 관리표 (1as 후보)

| ID | 잔여 작업 | 담당 단계 |
|---|---|---|
| 001 | 필수 Data Source 조합 잔여·필수 표현식/미확정·비활성 선언 | H2 |
| 002 | 잔여 정책 입력·실효 정책 통합 | H2~H3 |
| 003 | 동일 Subnet 공통 경로 | H3 |
| 004 | 동일 Node·Pod, Hairpin/SNAT | H3 |
| 005 | ELB·ECS 연속 경로 | H3 |
| 006 | 실제 수집 구현 | 8-A |
| 007 | 공통 모델·연속 경로 | H3 |
| 008 | 운영 안정성·격리 | 8-C |
| 009 | 통합 작업 흐름 | H4 |
| 010 | 대규모 입력·취소 | 8-C |
| 011 | DNAT·CNI 실효 증거 연계 | H3·8-A |
| 012 | 런타임 상태 분석·증거 연계 | H3·8-A |
| 013 | 관리형 서비스·IAM 공통 연계 | H3 |
| 014 | 페이즈8 검수 대기 | 8 |
| 015 | Docker 패키징·설치 | 8-D~E |
| 016 | 자연어 진단 전체 화면 통합 | H4 |
| 017 | 운영 보안 통합 및 실측 | H4·8 |

공식 OPEN10/PARTIAL7/VERIFIED0/DEFERRED0 유지. 개발 잔여16, 페이즈8 검수 대기1, 최종 청산0.


## H2g.1at — 통합 N (필수 정책 입력·비활성 선언·자식 변수 보완)

1as 사용자 9161 Python/237 JS/953 복원 SHA/14 고정식 MATCH, 27483 phase PASS, 기존 9072 ID exact 보존. 1at 통합 N 후보: HCL 로컬 자식 Module의 Data Source ID selector를 명시 문자열 기본값/직접 literal 호출 인수/검증된 부모 변수 전달로 한정하고, 제공된 configuration variable 및 argument expression과 값·타입·민감도·동일 scope Plan 관리 ID를 대조. 1~2계층 테스트 및 기존 원본/admission 불변. HCL 정책 선언에 기존 bounded evaluator를 재사용하여 IPv6 CIDR/ICMP type·code/관리 Prefix List 주소군·용량·CIDR의 명시 표현식 입력 보완. IPv6 endpoint/실효 통신 및 prefix membership 조회를 추가하지 않음. 비활성 root/Module resource 및 data declaration에서 정확한 whole var/local 참조의 미선언 여부 및 literal null 반복 조건을 값 평가 없이 탐지. 비활성 인스턴스 생성 없음; schema/복합 표현식 전체 유효성 추정 금지. 신규 66/66 PASS (198/198 phase); 집중 전 2595 PASS/38 FAIL, 후 2661 PASS/38 FAIL, 2633 기존 ID/phase 결과 완전 동일; JS237 PASS. 제작 환경 전체 회귀 미수행, 실제 HCL parser 미설치로 38개 실패. 신규 테스트는 synthetic parser shape 기반. 사용자 전후 전체 PASS/9161 exact prior IDs/954 target hashes/기존 14식 비교 필수; 실패 롤백. H2 EXIT NOT_READY; live DENIED, release PENDING. 다음 O에서 대표 복합 입력, 기존 복합/null 및 CP-PRED-01 입력부, 비활성 참조·미확정·외부 ID·교차 scope·복수 Provider·다중 HCL 반복 Module의 제한과 필수 요구사항을 대조하며 종료 판정. 기존 지원되지 않은 optional(T) 무기본값 null, 복수 Provider 문맥 및 cross-scope/외부 data ID는 구현 완료 아님. 필수 요구사항이면 해결 전 승격/종료 금지; H3/H4/8 기존 책임은 유지. 모든 부채 17개 유지.

- 사용자 1as 보고서 SHA-256 `80957c3807e0351b9dde6b7998aeb4f3a811b96307ce830c0ca8bda006449eb9`, 내부 10/10, 복원 953/953. 1at는 적용 후보이며 승인 아님.
- Phase 8 검수 진입점 `tests/test_h2g_integrated_n.py`: 자식 기본값/literal/parent forwarding, 중첩 1~2단, wrong config/ID/sensitive/missing, IPv6·ICMP 유효값 및 잘못된 값, IPv4/IPv6 prefix inline/standalone comparison, 비활성 root/Module의 선언 참조·null 진단, 원본 및 입장 상태 불변.
- O의 필수 gate는 실제 복합 입력 증거와 요구사항별 완료/제한/후속 담당 책임을 확인할 것. 기한 자체는 종료 근거가 아님.

### 담당 단계별 개발 잔여 관리표 (1at 후보)

| ID | 잔여 작업 | 담당 단계 |
|---|---|---|
| 001 | O 복합 입력 종료 검수 및 필수 미지원 조합·비활성/미확정 제한 재판정 | H2 |
| 002 | O 필수 정책 입력 검수·H3 실효 정책 통합 | H2~H3 |
| 003 | 동일 Subnet 공통 경로 | H3 |
| 004 | 동일 Node·Pod, Hairpin/SNAT | H3 |
| 005 | ELB·ECS 연속 경로 | H3 |
| 006 | 실제 수집 구현 | 8-A |
| 007 | 공통 모델·연속 경로 | H3 |
| 008 | 운영 안정성·격리 | 8-C |
| 009 | 통합 작업 흐름 | H4 |
| 010 | 대규모 입력·취소 | 8-C |
| 011 | DNAT·CNI 실효 증거 연계 | H3·8-A |
| 012 | 런타임 상태 분석·증거 연계 | H3·8-A |
| 013 | 관리형 서비스·IAM 공통 연계 | H3 |
| 014 | 페이즈8 검수 대기 | 8 |
| 015 | Docker 패키징·설치 | 8-D~E |
| 016 | 자연어 진단 전체 화면 통합 | H4 |
| 017 | 운영 보안 통합 및 실측 | H4·8 |

공식 OPEN10/PARTIAL7/VERIFIED0/DEFERRED0 유지. 개발 잔여16, 페이즈8 검수 대기1, 최종 청산0.


## H2g.1av — O 실제 파서 검수 결함 수정 후보

H2 종료 O 실제 HCL 9 probe 중 정상 3개 실패, 부정 6개 PASS; 기존 9227 Python/237 JS/954 SHA 및 14 고정식 PASS, 원본 불변. 진단 추적 재현: DECLARED_PROVIDER_AND_ADDRESSES, provider 요구 객체 키 `"source"` (따옴표 포함)와 기존 `source` 기대 차이로 정상 선언이 NOT_COMPARABLE. 1av O 복구 후보: Terraform required_providers 내부의 정확한 literal source/version/configuration_aliases 키만 정규화하고 충돌 시 차단. 업로드 root/child 및 통합 선언 비교 파싱 경계에서 동일 helper 사용, 일반 맵/값/외부 조회/미확정 처리 및 보안 계약 불변. 신규 25/25 PASS (75 phase): 진단 형태 재구성 9개 포함. 집중 1529 PASS/25 FAIL -> 1554 PASS/25 FAIL, 기존 1554 ID/실행 단계 결과 동일; JS 237 PASS. 제작 환경 승인 hcl2 미설치; 실제 O 9개 재실행 미수행, 전체 회귀 미수행. 사용자 전후 전체 PASS 및 동일 기존 JS 결과, 14 고정식, 변경하지 않은 실제 O 9/9 PASS 필수; 실패 시 롤백. H2 EXIT PENDING_REQUIREMENT_REVIEW, AWS DENIED, 출시 PENDING; 공식 Terraform 신규 생성·실제 AWS 실측 아님. CP-DEBT 17개 유지; H2 종료 후 GitHub 동기화와 Codex H3/H4 이관.

- N 보고서 SHA-256 `506c35e1919bf1a32254326aacf817b484ea3f3e5a4070c707bd02e91b2b805f`
- O 실패 보고서 SHA-256 `dafe9c70af700212b57a9e00abe71c652c786f608d78f1a1e97f121ad62b8bc1`
- O 진단 보고서 SHA-256 `e523e9a6f51a9bce3beacb9994847f5ab26bf11b308231e40d866dd8e6a4a52b`

### 담당 단계별 개발 잔여 관리표 (1av 후보)

| ID | 잔여 작업 | 담당 단계 |
|---|---|---|
| 001 | 실제 HCL O 재검수 및 필수 요구사항 종료 심사 | H2 |
| 002 | O 필수 정책 입력 검수·H3 실효 정책 통합 | H2~H3 |
| 003 | 동일 Subnet 공통 경로 | H3 |
| 004 | 동일 Node·Pod, Hairpin/SNAT | H3 |
| 005 | ELB·ECS 연속 경로 | H3 |
| 006 | 실제 수집 구현 | 8-A |
| 007 | 공통 모델·연속 경로 | H3 |
| 008 | 운영 안정성·격리 | 8-C |
| 009 | 통합 작업 흐름 | H4 |
| 010 | 대규모 입력·취소 | 8-C |
| 011 | DNAT·CNI 실효 증거 연계 | H3·8-A |
| 012 | 런타임 상태 분석·증거 연계 | H3·8-A |
| 013 | 관리형 서비스·IAM 공통 연계 | H3 |
| 014 | 페이즈8 검수 대기 | 8 |
| 015 | Docker 패키징·설치 | 8-D~E |
| 016 | 자연어 진단 전체 화면 통합 | H4 |
| 017 | 운영 보안 통합 및 실측 | H4·8 |

공식 OPEN10/PARTIAL7/VERIFIED0/DEFERRED0 유지. 개발 잔여16, 페이즈8 검수 대기1, 최종 청산0.


## H2g.1aw — 필수 선언 및 typed optional 종료 보완 후보

1av 사용자 전체 9252 Python / JS237, 27756 phase, O 실제 HCL 9/9, 955 해시 복원, 기존 고정 14식 MATCH. 1aw 후보: object optional(T) 및 optional(T,null)의 미입력/명시 null을 typed null로 보존하고 확정된 sibling 선택 허용. 미확정·민감 값의 null 치환 금지, 필수 필드 null/정책 필드 미확정 제한 유지. 기존 historical 4 case는 동일 ID와 새 정확값 단언으로 갱신. 기존 inactive syntax audit를 공급 schema 비교에 재사용하여 literal zero Module/Resource의 미선언 var/local과 필수 필드 gap 함께 표기; 비활성 인스턴스 생성/Provider 실행 없음. 기존 alias/partition 선언 비교와 원본 불변성 유지. 신규 32개(합성30 PASS, 실제 HCL2 미실행: hcl2 부재 실패), 집중 기존 605 PASS/10 FAIL -> 전체 635 PASS/12 FAIL, 기존 615 ID/phase 결과 동일. JS237 PASS, 전체 수집9284, 전체 실행 미수행. 사용자 전체 전후 회귀 및 실제 O 9개, 신규 실제 HCL2 필수. R01/R03 대표 범위 보강이며 전 언어/Provider validate 재현 아님. R04 다중 provider 및 외부·교차 scope 공급 관계 실효 분석은 현재 제한; 필수 여부/연계 책임 최종 심사 전 H2 종료 미승인. 기존 H3/H4 책임, SEC/S8 및 모든 17 부채 전량 청산 유지. 상세 운영 로깅 CP-ENH-OBS-001은 V1 이후 별도 과제이며 필수 오류 진단 및 보안 증거 의무 유지. AWS DENIED, 출시 PENDING.

- 1av 사용자 보고서 SHA-256 `2eb188aeb0d06ffba48c266b86464b9504e11ffe3e5fdecd50620e11abb4acd2`
- Phase 8 진입점: `tests/test_h2g_exit_w.py`, 기존 O 검수, `compare_module_providers`, 기존 통합 비교 UI/CLI. 독립 Terraform 공식 schema/Plan 및 실제 AWS 비교는 별도. 정상/오류/미확정/민감/비활성/Provider 문맥의 차이를 검증.

### 담당 단계별 개발 잔여 관리표 (1aw 후보)

| ID | 잔여 작업 | 담당 단계 |
|---|---|---|
| 001 | 1aw 적용·R01/R03/R04 필수 종료 심사 | H2 |
| 002 | O 필수 정책 입력 검수·H3 실효 정책 통합 | H2~H3 |
| 003 | 동일 Subnet 공통 경로 | H3 |
| 004 | 동일 Node·Pod, Hairpin/SNAT | H3 |
| 005 | ELB·ECS 연속 경로 | H3 |
| 006 | 실제 수집 구현 | 8-A |
| 007 | 공통 모델·연속 경로 | H3 |
| 008 | 운영 안정성·격리 | 8-C |
| 009 | 통합 작업 흐름 | H4 |
| 010 | 대규모 입력·취소 | 8-C |
| 011 | DNAT·CNI 실효 증거 연계 | H3·8-A |
| 012 | 런타임 상태 분석·증거 연계 | H3·8-A |
| 013 | 관리형 서비스·IAM 공통 연계 | H3 |
| 014 | 페이즈8 검수 대기 | 8 |
| 015 | Docker 패키징·설치 | 8-D~E |
| 016 | 자연어 진단 전체 화면 통합 | H4 |
| 017 | 운영 보안 통합 및 실측 | H4·8 |

공식 OPEN10/PARTIAL7/VERIFIED0/DEFERRED0 유지. 개발 잔여16, 페이즈8 검수 대기1, 최종 청산0.

## 7-H2g.1ax 적용 후보 — 비활성 선언·레거시 표현식·공급 관계 통합 검수

- 기준은 7-H2g.1aw 관리 소스 956개다. H2D-R01/R03/R04, H2D-R05, H2E-R02, CP-PRED-01과 관련된다. 비활성 선언에서 인덱스·함수 인자의 선언 참조 및 확실한 리터럴 형상 불일치를 진단한다. 인스턴스를 생성하지 않으며 Provider 검증이나 실제 값 평가를 주장하지 않는다.
- 기존 참조 해석기에서 레거시 속성 전용 splat과 인덱스의 적용 순서를 구현했다. 실제 HCL의 리터럴 및 로컬 Module의 확정 목록·정확한 참조를 검수한다. 혼합 splat 문법, 미입증 참조 및 일반 Terraform 실행 제한을 유지한다.
- 공급된 HCL·Plan·스키마에서 부모 관리 ID를 정확한 자식 인수로 연결하고, 교차 스코프 Data Source의 유형·No-Op·마스크와 소비 관계를 대조한다. 사용하지 않는 별칭은 두 입력에서 명시적으로 일치하고 실제 사용하는 Provider가 하나일 때 임시 비교에서 제외된다. 서로 다른 두 사용 Provider의 실제 계정/소속, 대조 근거가 없는 외부 값, 일반 동적 조회는 계속 제한된다. 원본 입력, 제품의 독립 세션 적격성 및 실제 AWS DENIED를 보존한다.
- 재현 근거 `tests/test_h2g_exit_ax.py`, 기존 O 실제 HCL, 1aw 전체 Python 및 JavaScript 단계 일치, 공급된 고정 Plan의 14식 비교. WSL 실행 결과·관리 해시·사용자 H2 종료 승인 및 Git 기준점은 적용 보고서로 확인한다. Phase 8 독립 Terraform 산출물, 승인된 실제 AWS, Windows Native, 운영 보안 실측과 독립 호스트 설치·재시작 책임을 유지한다.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2 | 선언·레거시 splat·교차 Module/Provider 근거 보완 후보. WSL 적용·정확 회귀·종료 심사 | OPEN | 미청산 |
| 002 | H2~H3 | 공급 관계를 정책 입력과 대조. H3 실효 정책·SG/Prefix List 통합 | PARTIAL | 미청산 |
| 003 | H3 | 동일 Subnet 공통 경로 | PARTIAL | 미청산 |
| 004 | H3 | 동일 Node·Pod, Hairpin/SNAT | PARTIAL | 미청산 |
| 005 | H3 | ELB·ECS 연속 경로 | PARTIAL | 미청산 |
| 006 | 8-A | 독립 읽기 전용 수집 구현 및 실제 비교 | OPEN | 미청산 |
| 007 | H3 | 공통 모델과 다중 VPC·서비스 연속 경로 | OPEN | 미청산 |
| 008 | 8-C | 운영 안정성·격리·민감정보 | OPEN | 미청산 |
| 009 | H4/8-B | 통합 작업 흐름과 Native 브라우저 E2E | OPEN | 미청산 |
| 010 | 8-C | 대규모 입력·성능·취소 | OPEN | 미청산 |
| 011 | H3/8-A | DNAT·CNI 실효 근거 연결 및 실제 원본 수집 | PARTIAL | 미청산 |
| 012 | H3/8-A | 런타임 상태 분석과 관측 근거 | OPEN | 미청산 |
| 013 | H3 | 관리형 서비스·IAM 공통 연결 | PARTIAL | 미청산 |
| 014 | 8 | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | Docker 패키징·독립 호스트 설치 및 재시작 | OPEN | 미청산 |
| 016 | H4 | 전 화면 한국어 자연어 진단 통합 | PARTIAL | 미청산 |
| 017 | H4/8 | 사용자 보안 통제·독립 실측·수집 승인 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0 / DEFERRED 0. 출시 PENDING. CP-ENH-OBS-001은 기존 V1 이후 별도 과제다.

## Phase 7 H3/H4 통합 1차 적용 후보

H2g.1ax 사용자 검수 기준과 WSL 커밋을 대조했다. 이 후보의 구현 범위 및 남은 종료 조건은 [통합 검수 계획](PHASE_7_H3_H4_INTEGRATION.md)을 따른다.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | 1ax 적용·H2 심사 기준 확인. 선언 지원 범위 최종 추적과 실환경 검증 | OPEN | 미청산 |
| 002 | H2/H3/H4 | Peering·TGW 증거 연결. 교차 VPC SG·중간장비·공통 정책 연결 잔여 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | 공통 결과에서 요청·응답 보존. 동일 Subnet 예외와 실제 비교 | PARTIAL | 미청산 |
| 004 | H3/H4 | 기존 EKS 분기 노출. 동일 Node·Pod, hairpin/SNAT 구현과 검수 | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | 가상 외부 및 내부 ELB→ECS→RDS 조건부 경로. 다중 그룹·런타임 반환 근거 | PARTIAL | 미청산 |
| 006 | H4/8-A | 독립 읽기 전용 Collector와 승인·원본 자료 자동화 | OPEN | 미청산 |
| 007 | H3/H4 | 공통 출처·흐름·재현 후보. 다중 VPC·다중 홉, 선언/Plan의 종합 경로 | OPEN | 미청산 |
| 008 | H4/8-C | 새 화면에도 로컬 HTTP 가드 적용. 운영 격리·수명·보관과 실측 | OPEN | 미청산 |
| 009 | H4/8-B | 폴더·루트·재현 UI. 필수 편집 통합 및 Windows Native E2E | OPEN | 미청산 |
| 010 | H4/8-C | 크기 제한 재사용. 대규모 입력, 취소, 성능 기준 검수 | OPEN | 미청산 |
| 011 | H3/H4/8-A | EKS Service DNAT 요청·응답 tuple 표기. CNI·conntrack 검증 준비 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | 통신·인가·인증을 구분. DNS·TLS·호스트·앱 근거 연결 | OPEN | 미청산 |
| 013 | H3/H4 | Endpoint·RDS·S3 공통 화면. IAM 및 계획/관측 종합 연결 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | 비권한 Docker·공급망 및 독립 호스트 패키징 검수 준비 | OPEN | 미청산 |
| 016 | H4/8-B | 통합 화면의 한국어 요청·응답과 근거. 전체 화면 및 Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | 새 API에 기존 계약 적용. SEC/S8 및 Collector 승인·격리 준비 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.

## Phase 7 H3/H4 2차 후보

H3/H4 통합 1차는 사용자 WSL에서 관리 파일 963개, Python 9,342개, JS 237개, 실제 HCL 9개 및 공급 고정식 14개를 확인했다. 이번 후보는 [IPv4 후보 쌍의 요청·응답 연구 및 검수](PHASE_7_H3_H4_CORRELATED_POLICY.md)에서 범위와 후속 작업을 관리한다.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | 1ax 사용자 검수 완료. 선언 지원 범위 최종 추적과 실환경 검증 | OPEN | 미청산 |
| 002 | H3/H4 | 공통 방향별 SG·NACL·라우트와 역방향 포트 평가 재사용. Peering/TGW의 Prefix List·교차 VPC SG 근거 연동. 선언 정책 추출과 다중 홉·중간장비 잔여 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | 같은 서브넷 주소 쌍의 충돌 제외. 로컬 전달·중간장비 실제 비교 잔여 | PARTIAL | 미청산 |
| 004 | H3/H4 | 동일 Node·Pod, hairpin/SNAT 구현과 검수 | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | 조건부 ELB→ECS→RDS 경로 1차 사용자 회귀 완료. 다중 대상·런타임 반환 근거 | PARTIAL | 미청산 |
| 006 | H4/8-A | 독립 읽기 전용 Collector, 승인 및 원본 자료 자동화 | OPEN | 미청산 |
| 007 | H3/H4 | HCL/Plan의 같은 후보 쌍에 요청·조건부 응답 정책 적용. 자동 정책 취득·범용 다중 홉·가상 Plan 투영 잔여 | OPEN | 미청산 |
| 008 | H4/8-C | 기존 로컬 API 통제 재사용. 운영 격리·수명·보관 실측 | OPEN | 미청산 |
| 009 | H4/8-B | 두 후보 선택과 정책 파일 지문 재현. 필수 편집과 Windows Native E2E | OPEN | 미청산 |
| 010 | H4/8-C | 후보 구간 연산 상한 적용. 대형 구성·취소·운영 성능 검수 | OPEN | 미청산 |
| 011 | H3/H4/8-A | EKS Service 조건부 변환에 CNI·conntrack 검증 연결 잔여 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | DNS·TLS·호스트 방화벽·애플리케이션 근거 연결 | OPEN | 미청산 |
| 013 | H3/H4 | Endpoint·RDS·S3 공통 결과 1차 연결. IAM 및 계획/관측 합성 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | 비권한 Docker·공급망·독립 호스트 패키징 검수 준비 | OPEN | 미청산 |
| 016 | H4/8-B | 요청·응답별 후보 수와 미확정 규칙 한국어 표시. 전 화면 및 Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | 기존 로컬 계약 유지. SEC/S8·Collector 승인 및 독립 실측 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.

## Phase 7 H3/H4 3차 후보

2차 WSL 검수에서 관리 소스 968개, Python 9,372개, JS 237개, 실제 HCL 9개, 공급 고정식 14개를 확인했다. [Plan 가상 IPv4](PHASE_7_H3_H4_PLAN_HYPOTHESIS.md)는 특정 가상 주소와 선언 정책을 기존 엔진에 연결한다.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | 원본 Plan 지원 범위 추적과 실환경 검증 | OPEN | 미청산 |
| 002 | H3/H4 | 단일 Plan 주소 가정에 연결된 SG·NACL·경로 재검증. 전체 후보 정책, 중간장비·다중 홉 잔여 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | 로컬 전달·중간장비 교차 검증 | PARTIAL | 미청산 |
| 004 | H3/H4 | 동일 노드·Pod, hairpin/SNAT 구현·검수 | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | 다중 ELB 대상·런타임 반환 근거 | PARTIAL | 미청산 |
| 006 | H4/8-A | 독립 읽기 전용 Collector의 원본·승인 자동화 | OPEN | 미청산 |
| 007 | H3/H4 | Plan 가상 IPv4 및 기존 정책 경로 연결. 전체 후보 쌍 정책 자동 연결과 다중 VPC·다중 홉 잔여 | OPEN | 미청산 |
| 008 | H4/8-C | 로컬 운영 격리·세션 수명·보관 | OPEN | 미청산 |
| 009 | H4/8-B | Plan 증거 및 가정 재입력과 토폴로지 불변성. 편집 통합 및 Windows Native E2E | OPEN | 미청산 |
| 010 | H4/8-C | 대형 구성, 취소와 운영 성능 | OPEN | 미청산 |
| 011 | H3/H4/8-A | EKS CNI·conntrack 경로 연결 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | DNS·TLS·호스트 방화벽·앱 근거 | OPEN | 미청산 |
| 013 | H3/H4 | IAM 및 관리형 서비스 계획/관측 합성 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | 비권한 Docker·공급망·독립 호스트 검수 준비 | OPEN | 미청산 |
| 016 | H4/8-B | 가상 Plan 출처 및 미확정 사유 한국어 표시. 전체 화면·Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | SEC/S8과 Collector 승인·격리 준비 및 실측 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.

## Phase 7 H3/H4 4차 후보

사용자 WSL에서 3차 관리 소스 971개, Python 9,396개, JS 237개, 실제 HCL 9개와 고정식 14개를 확인했다. 이번 작업은 [Terraform Plan 연결 정책의 후보 쌍 평가](PHASE_7_H3_H4_DECLARED_POLICY.md)다.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | Plan 지원 프로파일 추적 및 실환경 검증 | OPEN | 미청산 |
| 002 | H3/H4 | Plan 인라인 연결 정책의 전체 후보 쌍 집계. 다른 정책 형태와 다중 홉·중간장비 연계 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | 동일 서브넷의 후보 충돌·NACL 경계 비적용 검수. 중간장비 및 실제 비교 잔여 | PARTIAL | 미청산 |
| 004 | H3/H4 | EKS 동일 노드·Pod, hairpin/SNAT 구현·검수 | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | 다중 ELB 대상 및 런타임 반환 근거 | PARTIAL | 미청산 |
| 006 | H4/8-A | 승인 기반 독립 읽기 전용 Collector 및 원본·Manifest 자동화 | OPEN | 미청산 |
| 007 | H3/H4 | 동일 VPC Plan 후보 쌍과 연결 정책 집계. HCL 연결 정책과 다중 VPC·다중 홉 잔여 | OPEN | 미청산 |
| 008 | H4/8-C | 로컬 운영 격리·세션 수명·보관 검수 | OPEN | 미청산 |
| 009 | H4/8-B | Plan 지문 재현·제외 주소 재입력. 토폴로지 편집 및 Windows Native 검수 | OPEN | 미청산 |
| 010 | H4/8-C | 기존 구간 계산 한계 재사용. 대형 구성·취소·운영 성능 검수 | OPEN | 미청산 |
| 011 | H3/H4/8-A | EKS CNI·conntrack 경로 검증 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | DNS·TLS·호스트 방화벽·앱 근거 연결 | OPEN | 미청산 |
| 013 | H3/H4 | IAM 및 관리형 서비스의 계획/관측 합성 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | 비권한 Docker·공급망·독립 호스트 검수 준비 | OPEN | 미청산 |
| 016 | H4/8-B | Plan 정책 소속·조건부 집계 한국어 표시. 전 화면 및 Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | 기존 로컬 경계, SEC/S8·Collector 승인·격리 및 실측 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.

## Phase 7 H3/H4 5차 후보

사용자 WSL에서 4차 관리 소스 974개, Python 9,416개, JS 237개, 실제 HCL 9개와 고정식 14개를 확인했다. 이번 작업은 [HCL 선언 연결 정책과 후보 쌍](PHASE_7_H3_H4_HCL_JOINT_POLICY.md)이다.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | Plan/HCL 지원 범위 추적과 실환경 검증 | OPEN | 미청산 |
| 002 | H3/H4 | HCL 연결 정책의 후보 쌍 집계. 추가 Plan 정책, 중간장비·다중 홉 연계 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | 동일 서브넷 정책 경계 재검증. 중간장비 및 실제 비교 | PARTIAL | 미청산 |
| 004 | H3/H4 | EKS 동일 노드·Pod, hairpin/SNAT 구현·검수 | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | 다중 ELB 대상 및 런타임 반환 근거 | PARTIAL | 미청산 |
| 006 | H4/8-A | 승인 기반 독립 읽기 전용 Collector와 자료 자동화 | OPEN | 미청산 |
| 007 | H3/H4 | Plan·HCL 후보 쌍의 연결 정책 검사. 다중 VPC·다중 홉 잔여 | OPEN | 미청산 |
| 008 | H4/8-C | 로컬 운영 격리·세션 수명·보관 검수 | OPEN | 미청산 |
| 009 | H4/8-B | 원본 지문, 가정·제외주소 재입력. 토폴로지 편집 및 Windows Native 검수 | OPEN | 미청산 |
| 010 | H4/8-C | 구간 계산 한계, 대형 구성·취소·운영 성능 검수 | OPEN | 미청산 |
| 011 | H3/H4/8-A | EKS CNI·conntrack 경로 검증 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | DNS·TLS·호스트 방화벽·앱 근거 연결 | OPEN | 미청산 |
| 013 | H3/H4 | IAM 및 관리형 서비스 계획/관측 합성 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | 비권한 Docker·공급망·독립 호스트 검수 준비 | OPEN | 미청산 |
| 016 | H4/8-B | HCL 정책 소속·미확정 한국어 표시. 전 화면 및 Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | 로컬 경계 및 SEC/S8·Collector 승인·격리 실측 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.


## Phase 7 H3/H4 6차 후보

사용자 WSL에서 5차 관리 소스 976개, Python 9,436개 및 기존 실행 단계, JS 237개, 실제 HCL 9개와 고정식 14개를 확인했다. 이번 작업과 잔여 구현은 [H3/H4 6차와 잔여 과제](PHASE_7_H3_H4_REMAINING_IMPLEMENTATION.md)에 기록한다.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | Plan/HCL 지원 범위 추적과 실환경 검증 | OPEN | 미청산 |
| 002 | H3/H4 | Plan 독립 SG·NACL 규칙과 후보 쌍 계산 통합. 추가 Plan 프로파일, 중간장비·다중 홉 연계 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | Plan 독립 NACL 규칙 순서와 양방향 포트 검수. 중간장비 및 실제 비교 | PARTIAL | 미청산 |
| 004 | H3/H4 | EKS 동일 노드·Pod, hairpin/SNAT 구현·검수 | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | 다중 ELB 대상 및 런타임 반환 근거 | PARTIAL | 미청산 |
| 006 | H4/8-A | 승인 기반 독립 읽기 전용 Collector와 자료 자동화 | OPEN | 미청산 |
| 007 | H3/H4 | Plan 독립 정책과 HCL 후보 쌍 검수. 다중 VPC·다중 홉 잔여 | OPEN | 미청산 |
| 008 | H4/8-C | 로컬 운영 격리·세션 수명·보관 검수 | OPEN | 미청산 |
| 009 | H4/8-B | 원본 지문, 가정·제외주소 재입력. 토폴로지 편집 및 Windows Native 검수 | OPEN | 미청산 |
| 010 | H4/8-C | 구간 계산 한계, 대형 구성·취소·운영 성능 검수 | OPEN | 미청산 |
| 011 | H3/H4/8-A | EKS CNI·conntrack 경로 검증 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | DNS·TLS·호스트 방화벽·앱 근거 연결 | OPEN | 미청산 |
| 013 | H3/H4 | IAM 및 관리형 서비스 계획/관측 합성 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | 비권한 Docker·공급망·독립 호스트 검수 준비 | OPEN | 미청산 |
| 016 | H4/8-B | Plan 독립 규칙 적용 안내. 전 화면 및 Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | 로컬 경계 및 SEC/S8·Collector 승인·격리 실측 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.


## Phase 7 H3/H4 7차 후보

사용자 WSL 6차의 관리 소스 978개, Python 9,457개 및 기존 실행 단계, JS 237개, 실제 HCL 9개, 고정식 14개를 확인했다. 변경 범위와 적용 근거는 [H3/H4 통합 7차](PHASE_7_H3_H4_CONTINUOUS_PATHS.md)에 기록한다.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | 인증된 Plan 컨텍스트·반복·로컬 모듈 회귀 및 실환경 검증 | OPEN | 미청산 |
| 002 | H3/H4 | TGW 피어링 CIDR 및 참조 미확정, Plan 확장. 중간장비·Prefix List 연계 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | TGW 방향별 NACL 경계 및 EKS 노드 로컬 검수. NAT·실제 비교 | PARTIAL | 미청산 |
| 004 | H3/H4 | 다른 Pod의 동일 노드 조건부 Service 경로. 같은 Pod hairpin/SNAT | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | ALB 가중 그룹과 여러 HCL 배치 후보 왕복. 실제 대상 선택·관측 및 추가 조합 | PARTIAL | 미청산 |
| 006 | H4/8-A | 승인 기반 독립 읽기 전용 Collector와 자료 자동화 | OPEN | 미청산 |
| 007 | H3/H4 | TGW 피어링 순방향·반환 및 Plan 모델 통합. NAT·서비스 연계 | OPEN | 미청산 |
| 008 | H4/8-C | 로컬 운영 격리·세션 수명·보관 검수 | OPEN | 미청산 |
| 009 | H4/8-B | Plan v2 배치 복원·키보드 이동·교체 감지. 전 화면과 Windows Native 검수 | OPEN | 미청산 |
| 010 | H4/8-C | 구간 계산 한계, 대형 구성·취소·운영 성능 검수 | OPEN | 미청산 |
| 011 | H3/H4/8-A | EKS 노드 로컬 DNAT·조건부 반환 및 가정 표시. 실제 CNI·conntrack 검증 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | DNS·TLS·호스트 방화벽·앱 근거 연결 | OPEN | 미청산 |
| 013 | H3/H4 | ALB 다중 후보 경로. Endpoint/S3/IAM 계획·관측 합성 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | 비권한 Docker·공급망·독립 호스트 검수 준비 | OPEN | 미청산 |
| 016 | H4/8-B | TGW 중간 검사, EKS 가정 및 ALB 분기 표시. 전 화면 및 Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | 로컬 경계 및 SEC/S8·Collector 승인·격리 실측 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.


## Phase 7 H3/H4 8차 후보

통합 7차 WSL 보고서 통과를 확인했다. 변경 범위와 Phase 8 인계 준비는 [H3/H4 통합 8차](PHASE_7_H3_H4_TRANSLATION_AND_EVIDENCE.md)에 기록한다.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | 지원 Plan의 로컬 고객 관리 Prefix List 검수. 실환경 비교 | OPEN | 미청산 |
| 002 | H3/H4 | 고객 관리형 IPv4 Prefix List SG 연계. AWS 관리형 목록·중간장비 잔여 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | Public NAT 전후 포트 검수. 중간장비·실환경 비교 | PARTIAL | 미청산 |
| 004 | H3/H4 | 근거 결합된 같은 Pod hairpin/SNAT 조건부 구현. CNI 훅별 호스트 근거 | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | HCL 다중 ALB 후보 왕복 검수. ELB/ECS/NLB/RDS 조합 및 실제 비교 | PARTIAL | 미청산 |
| 006 | H4/8-A | 독립 Collector 승인 흐름과 읽기 전용 수집 자료 자동화 | OPEN | 미청산 |
| 007 | H3/H4 | Public NAT 반환·Prefix List·S3 정책 병렬 판정. 사설 NAT 및 서비스 연계 | OPEN | 미청산 |
| 008 | H4/8-C | 로컬 운영 격리·세션 수명·보관 검수 | OPEN | 미청산 |
| 009 | H4/8-B | Plan v2 배치·교체 감지·Packet Trace 진단. Windows Native 검수 | OPEN | 미청산 |
| 010 | H4/8-C | 대형 구성·취소·운영 성능 시험 준비 | OPEN | 미청산 |
| 011 | H3/H4/8-A | 같은 Pod DNAT/SNAT와 가정 표시. 실제 CNI·conntrack 및 훅별 증거 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | DNS·TLS·호스트 방화벽·앱 근거 연결 | OPEN | 미청산 |
| 013 | H3/H4 | IaC S3 Bucket·Endpoint 정책 쌍. 전체 경로·IAM 유효 인가 연계 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | 비권한 Docker·공급망·독립 호스트 패키징과 검수 준비 | OPEN | 미청산 |
| 016 | H4/8-B | 주요 Packet Trace의 첫 중단·다음 확인·원시 근거. 전 화면과 Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | 로컬 경계 및 SEC/S8·Collector 승인·격리 검수 준비 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.


## Phase 7 H3/H4 9차 후보

통합 8차 WSL 보고서 통과를 확인했다. [9차 변경 범위](PHASE_7_H3_H4_COMPOSED_PATHS.md)와 [Phase 8 인계](PHASE_8_GPT_HANDOFF.md)를 연결했다.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | 지원 Plan의 로컬 고객 관리 Prefix List 검수. 실환경 비교 | OPEN | 미청산 |
| 002 | H3/H4 | 사설 NAT·TGW와 변환 후 CIDR 검사. AWS 관리형 목록·중간장비 잔여 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | Public/Private NAT 변환·반환 검수. 중간장비·실환경 비교 | PARTIAL | 미청산 |
| 004 | H3/H4 | 근거 결합된 같은 Pod hairpin/SNAT 조건부 구현. CNI 훅별 호스트 근거 | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | HCL 다중 ALB 후보 왕복 검수. ELB/ECS/NLB/RDS 조합 및 실제 비교 | PARTIAL | 미청산 |
| 006 | H4/8-A | 모의 승인·원장·수신자 감사 ZIP 재현. 실제 읽기 전용 수집과 실환경 | OPEN | 미청산 |
| 007 | H3/H4 | 사설 NAT와 TGW 왕복 통합. 추가 중간장비·서비스 연계 | OPEN | 미청산 |
| 008 | H4/8-C | 로컬 운영 격리·세션 수명·보관 검수 | OPEN | 미청산 |
| 009 | H4/8-B | Plan v2 배치·Packet Trace·인계 절차. Windows Native 검수 | OPEN | 미청산 |
| 010 | H4/8-C | 대형 구성·취소·운영 성능 시험 준비 | OPEN | 미청산 |
| 011 | H3/H4/8-A | 같은 Pod DNAT/SNAT와 가정 표시. 실제 CNI·conntrack 및 훅별 증거 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | DNS·TLS·호스트 방화벽·앱 근거 연결 | OPEN | 미청산 |
| 013 | H3/H4 | S3 동일 요청의 IAM·Bucket·Endpoint 결합과 독립 진단. 모델 범위 및 실제 비교 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | Phase 8 지문 인계 검수 준비. 비권한 Docker·공급망·독립 호스트 | OPEN | 미청산 |
| 016 | H4/8-B | 사설 NAT 변환·S3 요청별 인가 근거. 전 화면과 Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | 모의 Collector의 승인·감사·수신 검증. 실제 격리·SEC/S8 검수 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.


## Phase 7 H3/H4 10차 후보

통합 9차 WSL 보고서 통과를 확인했다. [10차 변경 범위](PHASE_7_H3_H4_SERVICE_AND_RUNTIME.md)와 검수 절차를 갱신했다.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | HCL·Plan·인벤토리의 명시 자원 관계 대조. 실환경 호환 검증 | OPEN | 미청산 |
| 002 | H3/H4 | 사설 NAT·TGW와 변환 후 CIDR 검사. AWS 관리형 목록·중간장비 잔여 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | Public/Private NAT 변환·반환 검수. 중간장비·실환경 비교 | PARTIAL | 미청산 |
| 004 | H3/H4 | 동일 Pod hairpin/SNAT 및 워크로드 변환 표시. CNI 훅별 근거 | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | ALB/NLB의 등록 대상별 ECS→RDS 왕복 및 독립 상태 점검. 실제 비교 | PARTIAL | 미청산 |
| 006 | H4/8-A | 모의 승인·원장·수신자 감사 ZIP 재현. 실제 읽기 전용 수집과 실환경 | OPEN | 미청산 |
| 007 | H3/H4 | HCL·Plan·인벤토리 관계와 ELB 대상별 구간 통합. 실제 대조 및 추가 조합 | OPEN | 미청산 |
| 008 | H4/8-C | 로컬 운영 격리·세션 수명·보관 검수 | OPEN | 미청산 |
| 009 | H4/8-B | Plan v2 배치·Packet Trace·인계 절차. Windows Native 검수 | OPEN | 미청산 |
| 010 | H4/8-C | 대형 구성·취소·운영 성능 시험 준비 | OPEN | 미청산 |
| 011 | H3/H4/8-A | 같은 Pod 변환·역변환 화면 복원. 실제 CNI·conntrack 및 훅 증거 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | DNS·TLS·호스트 방화벽·리스너·HTTP 제출 근거 연결. 실환경 검증 | OPEN | 미청산 |
| 013 | H3/H4 | 대상별 RDS·구성원 근거와 기존 S3 결합. 실제 비교 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | Phase 8 지문 인계 검수 준비. 비권한 Docker·공급망·독립 호스트 | OPEN | 미청산 |
| 016 | H4/8-B | 런타임 독립 근거 및 EKS 변환 표시와 다중 서비스 분기. 전 화면과 Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | 모의 Collector의 승인·감사·수신 검증. 실제 격리·SEC/S8 검수 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.

## Phase 7 H3/H4 11차 후보

통합 10차 사용자 WSL 보고서가 통과했다. [11차 구현 및 GPT 인수인계 대장](PHASE_7_H3_H4_GPT_HANDOFF.md)에 구현, 검수 결과와 인계 조건을 기록한다.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | HCL·Plan·인벤토리의 명시 자원 관계 대조. 실환경 호환 검증 | OPEN | 미청산 |
| 002 | H3/H4 | TGW 표 고객 관리형 IPv4 참조와 v2 AWS 관리형 S3·DynamoDB 목록 회귀. 중간장비 및 추가 표 조합 잔여 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | Public/Private NAT 변환·반환 검수. 중간장비·실환경 비교 | PARTIAL | 미청산 |
| 004 | H3/H4 | 동일 Pod hairpin v3의 제출 CNI 훅과 정책 근거. 적용 범위 및 실제 훅 비교 | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | ALB/NLB의 등록 대상별 ECS→RDS 왕복 및 독립 상태 점검. 실제 비교 | PARTIAL | 미청산 |
| 006 | H4/8-A | 모의 승인·원장·수신자 감사 ZIP 재현. 실제 읽기 전용 수집과 실환경 | OPEN | 미청산 |
| 007 | H3/H4 | TGW 표 근거·S3 인가의 경로 결합. 중간장비 추가 조합과 동일 논리 구성 실제 대조 | OPEN | 미청산 |
| 008 | H4/8-C | 로컬 운영 격리·세션 수명·보관 검수 | OPEN | 미청산 |
| 009 | H4/8-B | Workspace의 교체 전 결과·재현 가정 폐기와 내보내기 보호. Windows Native 검수 | OPEN | 미청산 |
| 010 | H4/8-C | 대형 구성·취소·운영 성능 시험 준비 | OPEN | 미청산 |
| 011 | H3/H4/8-A | 같은 Pod의 방향별 CNI 이벤트 과거 근거 표시. 실제 CNI·conntrack 및 훅 증거 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | DNS·TLS·호스트 방화벽·리스너·HTTP 제출 근거 연결. 실환경 검증 | OPEN | 미청산 |
| 013 | H3/H4 | S3 Interface Endpoint의 버킷 DNS 결합과 정책 진단. 승인 구성의 실제 비교 및 지원 조합 대조 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | Phase 8 지문 인계 검수 준비. 비권한 Docker·공급망·독립 호스트 | OPEN | 미청산 |
| 016 | H4/8-B | 과거 CNI 변환 전후 근거와 TGW 목록 설명. 전 화면과 Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | 모의 Collector의 승인·감사·수신 검증. 실제 격리·SEC/S8 검수 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.

## Phase 7 H3/H4 12차 후보

11차 WSL 검수 통과, 12차는 적용 검수 대기.

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | HCL·Plan·인벤토리의 명시 자원 관계 대조. 실환경 호환 검증 | OPEN | 미청산 |
| 002 | H3/H4 | TGW 추가 표·중간장비 조합 및 실효 정책 통합 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | 동일 Subnet 방향별 근거 보존·NAT 구현 유지. 중간장비 연속 경로 및 실환경 비교 | PARTIAL | 미청산 |
| 004 | H3/H4 | 동일 Pod hairpin/CNI 및 방향별 EKS 경로 근거. 실제 훅 비교 | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | ALB/NLB의 등록 대상별 ECS→RDS 왕복 및 독립 상태 점검. 실제 비교 | PARTIAL | 미청산 |
| 006 | H4/8-A | 모의 승인·원장·수신자 감사 ZIP 재현. 실제 읽기 전용 수집과 실환경 | OPEN | 미청산 |
| 007 | H3/H4 | 공통 방향별 경로 제한 재사용. 중간장비 추가 조합 및 동일 논리 구성 대조 | OPEN | 미청산 |
| 008 | H4/8-C | 로컬 운영 격리·세션 수명·보관 검수 | OPEN | 미청산 |
| 009 | H4/8-B | Workspace 명시적 대기 취소·오래된 결과 폐기. 전체 화면 통합 및 Native 검수 | OPEN | 미청산 |
| 010 | H4/8-C | Workspace 5 MiB 파일·8 MiB 요청 경계 및 대기 취소. 서버 계산 취소·대형 구성 성능 | OPEN | 미청산 |
| 011 | H3/H4/8-A | 같은 Pod의 방향별 CNI 이벤트 과거 근거 표시. 실제 CNI·conntrack 및 훅 증거 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | DNS·TLS·호스트 방화벽·리스너·HTTP 제출 근거 연결. 실환경 검증 | OPEN | 미청산 |
| 013 | H3/H4 | S3 Interface Endpoint의 버킷 DNS 결합과 정책 진단. 승인 구성의 실제 비교 및 지원 조합 대조 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | Phase 8 지문 인계 검수 준비. 비권한 Docker·공급망·독립 호스트 | OPEN | 미청산 |
| 016 | H4/8-B | 방향별 제한·독립 근거 한국어 표시. 전 화면 및 Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | 모의 Collector의 승인·감사·수신 검증. 실제 격리·SEC/S8 검수 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.


## Phase 7 H3/H4 13차 후보

12차 WSL 검수 통과. 13차 적용 검수 대기. 변경 근거·테스트·후속 실측은 [13차 상세](PHASE_7_H3_H4_RC13_TGW_INDEPENDENT_LAYERS.md).

| CP-DEBT | 담당 | 진행/잔여 | 공식 상태 | 최종 청산 |
|---|---|---|---|---|
| 001 | H2/8 | HCL·Plan·인벤토리의 명시 자원 관계 대조. 실환경 호환 검증 | OPEN | 미청산 |
| 002 | H3/H4 | TGW 단일·다중 표의 독립 근거 확보. 추가 표·중간장비 연속 경로 및 실효 정책 통합 | PARTIAL | 미청산 |
| 003 | H3/H4/8-A | 동일 Subnet·TGW 방향별 독립 근거 확보. 중간장비 연속 경로 및 실환경 비교 | PARTIAL | 미청산 |
| 004 | H3/H4 | 동일 Pod hairpin/CNI 및 방향별 EKS 경로 근거. 실제 훅 비교 | PARTIAL | 미청산 |
| 005 | H3/H4/8-A | ALB/NLB의 등록 대상별 ECS→RDS 왕복 및 독립 상태 점검. 실제 비교 | PARTIAL | 미청산 |
| 006 | H4/8-A | 모의 승인·원장·수신자 감사 ZIP 재현. 실제 읽기 전용 수집과 실환경 | OPEN | 미청산 |
| 007 | H3/H4 | TGW 세 층 독립 근거 통합. 중간장비 추가 조합 및 동일 논리 구성 대조 | OPEN | 미청산 |
| 008 | H4/8-C | 로컬 운영 격리·세션 수명·보관 검수 | OPEN | 미청산 |
| 009 | H4/8-B | Workspace 명시적 대기 취소·오래된 결과 폐기. 전체 화면 통합 및 Native 검수 | OPEN | 미청산 |
| 010 | H4/8-C | Workspace 5 MiB 파일·8 MiB 요청 경계 및 대기 취소. 서버 계산 취소·대형 구성 성능 | OPEN | 미청산 |
| 011 | H3/H4/8-A | 같은 Pod의 방향별 CNI 이벤트 과거 근거 표시. 실제 CNI·conntrack 및 훅 증거 | PARTIAL | 미청산 |
| 012 | H3/H4/8-A | DNS·TLS·호스트 방화벽·리스너·HTTP 제출 근거 연결. 실환경 검증 | OPEN | 미청산 |
| 013 | H3/H4 | S3 Interface Endpoint의 버킷 DNS 결합과 정책 진단. 승인 구성의 실제 비교 및 지원 조합 대조 | PARTIAL | 미청산 |
| 014 | 8-A~E | 페이즈8 검수 대기 | OPEN | 미청산 |
| 015 | 8-D~E | Phase 8 지문 인계 검수 준비. 비권한 Docker·공급망·독립 호스트 | OPEN | 미청산 |
| 016 | H4/8-B | TGW 단계·제한·표 ID와 독립 근거 한국어 표시. 전 화면 및 Native 검수 | PARTIAL | 미청산 |
| 017 | H4/8 | 모의 Collector의 승인·감사·수신 검증. 실제 격리·SEC/S8 검수 | OPEN | 미청산 |

OPEN 10 / PARTIAL 7 / VERIFIED 0. CP-ENH-OBS-001은 V1 이후 별도 과제다.
