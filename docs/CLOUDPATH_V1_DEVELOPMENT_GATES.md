# CloudPath Analyzer — V1 개발 단위 최적화 및 완료 계약

2026-12-01 / H2f.3e3f. 기존 Project Vision 1.4, V1 release scope, G5-S0, SEC/S8,
H2D/H2E clearance, CP-PRED-01~05, technical-debt and RTM contracts remain authoritative.
This document adds workflow/verification rules; it does not remove, defer, or close any mandatory requirement.

## 개발 착수와 종료

1. Before each work unit record the V1 user outcome, existing reusable components,
   requirement IDs, supported cases, limits and executable acceptance cases.
2. Group related modes behind one interface and one shared contract; split patches
   only when independent verification, risk, or a rollback boundary requires it.
   Prefer representative end-to-end cases plus focused negative tests over one
   patch per syntactic variation. Do not reduce existing regression requirements.
3. Record implementation, local checks, user verified baseline, and release
   evidence separately. On successful user application, update the baseline
   from report evidence in the next patch. No claim of live AWS, browser, or
   OS isolation verification from synthetic tests. Keep all unclosed IDs open.
4. Before mutation, verify baseline manifest and pinned parser version. A parser
   unavailable in the development environment is a limitation, not a pass.
   Preserve real-parser tests; no skipped tests or relaxed assertions to pass a gate.
5. Distinguish UNKNOWN caused by missing evidence, deployment-time values (CP-PRED),
   unimplemented required semantics, and an agreed unsupported profile. These are
   not equivalent. Any mandatory implementation gap remains a release blocker;
   a limit or an unresolved result never becomes an actual Allow/Deny.
6. Maintain a local, single-user, offline Analyzer. No network access, AWS access,
   automatic remote Module downloads or host credentials for analysis. Collector
   exception remains separate, explicit, read-only, and gated by SEC/S8.

## H2f.3e3f — IAM pairing consolidation

User outcome: select a Terraform IAM principal, explicitly request candidate
selection, then independently run analysis using editable addresses.
Reuse project declaration traversal, literal iteration membership and the existing
three cross-Module link validators; validate all seven web modes in the same work
unit. No policy document evaluation in pairing, no external lookup, no registered
identity and no effective authorization assertion. Cache parsed directories only
within the submitted request. Cross-Module modes accept exactly one verified
candidate pair. Unresolved Module traversal, unsupported repetition or bounded
search (>32 pairs / 300 relevant instances) preserves manual selection.
The result is a partial declaration-link candidate, not a complete policy set.
Reason codes distinguish screening limits, unresolved scope, unsupported iteration,
ambiguous links and absent verified candidates. They are not authorization verdicts.

Acceptance: existing Plan/Root/local cases unchanged; fixed root-child, child-input,
sibling/nested, literal repeated and matching provider-alias cases; sensitive output,
wrong provider/target, invalid index, remote/unresolved branch, multiple candidates,
limit, stale context, HTTP token and Origin, no evaluation during pairing, cache
reuse, editable single-selection DOM behavior. Full Python/JS/topology regression
and user environment real-parser test required. Actual browser E2E pending.

## Next work-unit exit gates

- H2f.3e4: actual browser representative journeys for all seven IAM modes,
  including candidate discovery/pairing, independent evaluation, stale requests,
  negative paths, existing IAM workspace isolation, Korean diagnoses and evidence
  export/limitations as applicable; record screenshots/results and unresolved IDs.
- H2f.4: use existing managed-service engines and a common extraction contract;
  representative ALB/NLB, ECS/EKS, RDS, S3, Endpoint cases and unresolved values.
  Confirm exact supported V1 profiles against release scope and outstanding IDs.
- H2f.5/H2f.6/H2g: independent Collector boundary and integration/official Terraform
  cross-checks. H2D/H2E clearance and security contract stay open until evidence.
- H3/H4: representative end-to-end request/response path and user flow, including
  CP-PRED-01~05, distinction between network reachability and authorization,
  independent checks after first stop, actionable evidence/UNKNOWN explanations.
- Phase 8: release acceptance, actual AWS, actual browser, security isolation,
  performance, Docker/clean-host installation and approval. No automatic release.

### Persistent managed-service browser transport gate (7-H2f.4c14)
Preserve transport-v3 capture and failure-only independent loopback health probe in every subsequent managed-service browser package. Before any browser PASS require `validate_transport` from `scripts/browser_transport_gate.py` and existing functional cases/source integrity. Store the verdict and bounded transport evidence in the hashed report. No retries that erase failures; missing or dropped diagnostics fail acceptance. No bodies/headers/tokens/query strings/raw addresses in transport trace. On failure halt progression, preserve evidence and investigate CP-INC-20261201-01. Any changed HTTP protocol/connection reuse or larger evidence budget requires a versioned, tested contract, not silent weakening. Phase 8 stability and security gates remain OPEN.

### H2f.5 security preparation (H2f.4c18)
Use `docs/PHASE_7_H2F5_COLLECTOR_SECURITY_VERIFICATION.md` as the implementation/measurement planning companion to the unchanged SEC/S8 contracts. No security controls are closed by this document. Existing legacy collector is not approved for live validation; no live calls before applicable mock controls, fixed API/endpoint review and explicit approval. Separate independent OS/AWS/browser observations, positive controls and evidence integrity; a missing observation is NOT_VERIFIED. H2f.4 exit remains open and all existing mandatory requirements retain their original gates.

## 독립 보안 검증 관리
SEC-UV-01~04는 V1 필수 게이트로 관리한다. 독립 재현 안내 및 실제 증거 보고서의 제공·검수는 출시 전 완료한다. 기존 보안 실측, H2 종료 및 회귀 기준은 유지한다.

## Collector 관련 개발 단위 통합 (H2f.5h)
사용자 제안에 따라 동일한 모듈/검수 환경/보안 계약을 공유하는 기능은 한 개발 패치로 묶는다. 기능별 단위/실패/경계/통합 시험은 유지하고, 전체 적용 전후 회귀와 SHA-256 검수 및 롤백은 묶음 단위로 한 번씩 수행한다. 독립적인 위험 경계(실제 인증 및 AWS 통신 활성화, 권한 변경, 민감정보 저장 및 실제 데이터 자동 삭제, OS 격리 전환)는 모의 계약과 분리하여 사전 조건·독립 증거·명시적 승인·중단 조건이 확보되기 전에는 활성화하지 않는다. 실패 시 패치 전체의 기준선 승격을 보류하며 필요한 경우 작은 패치로 재분리한다. 기존 출시·보안·기술부채 조건을 연기/완화하지 않는다. 향후 검수 가능한 경우 제품 적용과 웹 패키지를 함께 제공하되 실제 실행 코드 변경 없는 경우 기존 증거 범위만 유지한다.
