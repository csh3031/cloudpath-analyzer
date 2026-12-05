# CloudPath Analyzer — Codex 개발 계약 (H3/H4)

이 파일은 2026-12-04 사용자 승인 운영 원칙을 실행 지침으로 정리한 것이다. 기존 설계·보안·출시 계약을 대체하지 않는다. 모든 작업 보고는 한국어로 작성한다. H2 종료 증거 및 사용자 승인된 기준선 확인 전 H3/H4 제품 변경을 시작하지 않는다. 현재 인계 사본 기준 7-H2g.1aw, H2 O 실행 검수 PASS/요구사항 판정 대기, 실제 AWS DENIED, 출시 PENDING.

## 필수 문서와 우선순위
작업 착수 전 다음 원문을 읽고 ID/절을 작업 계획에 명시한다.
1. `PROJECT_VISION.md` (특히 3~7, 10~13절 및 2026-12-02/03 추가 결정): 제품 목적, 독립 진단, 출처, 보안 최상위 계약.
2. `docs/CLOUDPATH_V1_RELEASE_SCOPE.md`, `docs/CLOUDPATH_V1_DEVELOPMENT_GATES.md`: 필수 범위/완료 기준/작업 단위.
3. `docs/CLOUDPATH_SECURITY_ARCHITECTURE.md`, `docs/CLOUDPATH_PHASE8_SECURITY_ACCEPTANCE.md`, `docs/PHASE_7_H2F5_COLLECTOR_SECURITY_VERIFICATION.md`, `docs/CLOUDPATH_USER_SECURITY_VERIFICATION.md`: SEC-001~016, SEC-UV-01~04, S8-01~09 및 독립 검수. 보안 계약은 일정이나 기능 지시로 완화할 수 없다.
4. `docs/CLOUDPATH_TECHNICAL_DEBT.md` 전 항목 및 최신 변경 이력, `docs/PHASE_7_H2D_CLEARANCE.md`, `docs/PHASE_7_H2E_CLEARANCE.md`, `docs/PHASE_7_H2_VERIFICATION_READINESS.md`, `docs/CLOUDPATH_PREDICTION_REQUIREMENTS.md`, `project_manifest.json`.
5. `docs/PHASE_7_DESIGN.md`, `docs/CLOUDPATH_USER_MANUAL.md`, 관련 코드·테스트 및 기존 브라우저/보안 계약.
원문 충돌·필수 요구 해석 불가·지원 범위 변경은 기록하고 사용자 판단을 받는다. 과거 문서의 적용 대기 문구와 최신 사용자 보고서 승격 사실은 날짜/증거로 구분한다. 상태를 편의상 덮어쓰지 않는다.

## 작업 관리
- 공통 분석 기능 단위로 관련 기능을 묶는다. 서비스별/문법별 중복 엔진 신설 금지. 기존 `backend/analyzer`, `backend/aws`, `backend/iac`, `backend/models`의 공통 계약·함수·테스트를 찾아 재사용한다. 변경 이유와 재사용 코드 경로를 기록한다.
- 작업마다 사용자 가치, 설계 문서/절, 요구 ID, 부채 ID, 현행 계약, 재사용 경로, 구현·제외 범위, 정상/차단/UNKNOWN/오류·경계 검수, 롤백 경계를 먼저 기록한다. 보안·독립 검수 경계는 한 번에 합치지 않는다.
- V1 필수 범위 이외 신규 기능(원격 Module, 범용 Terraform 실행, V1.1 하이브리드, CloudFormation 등)은 별도 사용자 승인 없이 추가하지 않는다. 필수 결함을 UNKNOWN 또는 지원 제한으로 숨기거나 다음 버전으로 넘기지 않는다. 근거 부족과 구현 결함을 구분한다.
- 원본 입력 불변, 가정은 명시적/원본 fingerprint 결합, declared/planned/hypothetical/observed 및 unknown/sensitive 분리. 구조도 관계 edge는 packet hop이 아니다. 통신·인가·실제 애플리케이션 성공을 별도로 판정한다. 최초 차단 이후 검사 지속은 독립 검사이며 실제 패킷의 도달을 의미하지 않는다. 조건부 응답/변환/불완전 증거를 명시한다.
- 일정 단축은 병렬 개발과 패치 통합으로 한다. Phase 8 보안 실측·실환경 검수, 실제 Windows Native 브라우저 E2E, 독립 호스트 설치·재시작 검수는 생략하지 않는다. 개발·합성 검수·사용자 적용·최종 VERIFIED를 분리한다.

## 보안 불변 계약
Analyzer는 로컬 단일 사용자/loopback, 외부 송수신/DNS/API, 실제 패킷 전송, 자격 증명 파일·환경·metadata 접근, Terraform/Provider 실행 및 원격 Module 다운로드 금지. 실제 AWS 호출은 독립 Collector의 사전 모의 통제·명시적 사용자 승인·최소 권한·읽기 전용 한정 예외만 허용. 실제 접속/배포/권한 변경 금지 상태를 유지한다. 개발·검수는 합성 fixture와 승인된 오프라인 사본만 사용. 자격 증명·실데이터·로그 원본을 Codex/GitHub에 전송하지 않는다. 의존성·네트워크 설정·allowlist/보안 게이트 변경은 별도 검수 및 승인. 브라우저 transport-v3 및 실패 독립 loopback probe, `scripts/browser_transport_gate.py` 검증, 실패 증거 보존 필수. 제품 외부 코드 실행/개발 도구와 제품 runtime 권한을 혼동하지 않는다.

## 기술부채 관리 (필수)
`docs/CLOUDPATH_TECHNICAL_DEBT.md` 원본 대장 001~017 전량 출시 전 청산; 매 통합 패치마다 변경 ID, 담당 페이즈, 구현 결과, 잔여 핵심 개발, 재현 테스트·증거 경로, 제한, 다음 담당을 갱신한다. 다른 ID도 잔여 작업/담당을 빠짐없이 보고한다. 개발 잔여가 전혀 없고 Phase 8 최종 검수만 남은 항목의 진행/잔여란은 정확히 `페이즈8 검수 대기`만 적는다. VERIFIED는 해당 최종 증거 확보 후에만. OPEN/PARTIAL 등 공식 상태와 구현 종료는 구분한다. 014는 최종 검수 전담, 015는 8-D~E 패키징/설치. H2D-R01~05/H2E-R01~05/CP-PRED-01~05 및 모든 SEC/S8/RTM 요구 유지. 필수 범위 제외/DEFERRED/보안 완화는 사용자 승인 없이는 금지.

## 검수·Git·인수인계
기준선 파일 SHA-256, 실제 Git HEAD, clean/dirty 상태, pinned parser 및 환경을 확인한다. 기준선 9,284 Python, 237 JS, 27,852 setup/call/teardown, 956 관리 파일은 1aw 기준. 별도 실제 HCL O 9/9 PASS(합성 Plan/schema). H2 종료 미승인 상태 유지. 기존 테스트 ID/모든 phase 보존, 삭제/skip/xfail/선택 제외/어설션 완화 금지. 전체 회귀 및 신규 음성/경계/통합 케이스, 기존 JS ID/실행 결과, topology/브라우저 계약 및 관련 보안 회귀를 확인한다. 실패 시 승격/병합 중단, 진단 및 롤백; 증거 없는 PASS 금지. 모의 테스트와 실제 HCL/AWS/browser/OS 증거는 별도 보고한다. 기존 14개 provider-free 비교는 재사용 증거임을 표기한다.

작업은 H2 승격 후 Git 기준 커밋에서 분리 브랜치로 수행. H3 공통 모델/계약을 먼저 고정하고 H4는 고정 계약/fixture를 소비한다. 동일 파일을 여러 agent가 편집하지 않도록 소유 범위와 merge 순서를 기록한다. 사용자가 확인한 기준선 이전에는 main 갱신/태그/배포 금지. force push, 자동 secret 사용, 무단 외부 서비스 연결 금지. 매 패치 결과는 변경 파일·명령·테스트 원시 결과·환경·매니페스트·부채 대장·미실행 항목·다음 작업을 포함한다. 검수 보고/증거는 프로젝트 GitHub에 올리기 전 민감정보 검토 및 별도 보관한다. 임의로 테스트 성공/실측/승인을 만들지 않는다.

## 후속 고도화 범위
2026-12-04 사용자 결정: 상세 운영 로깅/관측 가능성 고도화는 V1 이후 별도 과제(CP-ENH-OBS-001, guide/FUTURE_ENHANCEMENTS.md)로 분리. V1의 필수 진단·보안 이벤트·검수 증거를 연기하지 않는다. H2/H3/H4에 신규 범위를 추가하지 않는다.

## 최신 착수 지시
`guide/H2_EXIT_REVIEW_1AW.md`를 먼저 읽고 H2 최종 요구사항 심사를 인수한다. H2 종료 승인 전 H3/H4 코드 변경 금지. 1aw에 이미 통과한 검수와 지원 제한을 구분한다.

## 사용자 WSL 적용 운영 지침 (2026-12-05)

- Windows 계정 `soldesk`, 다운로드 `C:\Users\soldesk\Downloads`, WSL 다운로드 `/mnt/c/Users/soldesk/Downloads/`, 프로젝트 `$HOME/cloudpath-analyzer`, 가상환경 `$HOME/cloudpath-analyzer/.venv`, 고정 Plan `$HOME/cloudpath-qa-evidence/terraform/h2g1j/fixture-plan.json`. 실행 명령에 실제 경로를 사용한다. 기존 가상환경을 우선 사용하고 새 환경/재설치/버전 변경이 필요한 경우 기존 검증 환경을 보호하고 이유를 기록한다.
- Codex가 제품 구현, 자체 검수, 자동 적용·검수·롤백 및 보고서 생성까지 제작한다. 사용자 입력은 적용 ZIP을 받아 명령 묶음을 실행하고 결과 보고서 ZIP을 Windows 다운로드 경로로 복사해 전달하는 두 단계로 한다. 다운로드용 단일 ZIP과 외부 SHA-256, ZIP 내부 SHA-256, 기준/대상 매니페스트, 변경 제품 파일 및 회귀, 증거 비교 및 기술부채 문서를 함께 제공한다. 기본 출력 경로가 읽기 전용이면 먼저 사용 가능한 전달 경로를 확인하고 파일 전달이 막혔을 때만 제한과 대안을 명시한다.
- 원래 저장소 및 사용자 파일 보호를 우선한다. 분리 작업본에서 적용 전후 전체 회귀를 검사할 수 있다. 적용 전 관리 파일 해시, Python 수집 ID와 모든 setup/call/teardown 결과, JS 실제 테스트 ID, 고정 표현식과 필수 실제 HCL 및 보안 검수, 대상 매니페스트와 원본 입력 불변성, 신규 정상·차단·미확정 검수를 자동 확인한다. 개수는 보조 지표다. 실패하면 승격을 보류하고 제품 적용이 시작됐다면 자동 복원한다. 성공과 실패 모두 원시 로그와 근거를 보존하고 하나의 보고서 ZIP을 생성한다. 제작 환경에서 수행하지 못한 실측은 미수행으로 기록한다.
- PROJECT_VISION 및 보안 계약을 우선하고 기존 엔진과 공통 기능 단위로 개발한다. 품질을 보증할 수 있는 범위에서 패치 범위를 넓히며 후속 검수를 준비한다. 사용자가 중단하기 전, 검수 이상이 없는 동일 페이즈의 통상 작업은 연속 진행한다. 페이즈 종료·보안 계약·V1 필수 범위·main 병합은 기존 승인 절차를 유지한다. H3/H4는 H2 종료 심사와 승인된 Git 기준점 확인 후 시작한다.
- 모든 보고는 한국어 일반 텍스트, 간결한 표, 명령어 블록과 일반 다운로드 링크를 사용한다. 매 패치에는 개발·검수 결과, 패키지, 실제 WSL 명령, 합격 및 회수 기준, 전체 부채 17개(업무·담당 단계·공식 상태·청산 여부), 적용 기준선과 다음 단계를 포함한다. 최종 검수만 남은 항목의 진행/잔여란은 정확히 `페이즈8 검수 대기`만 사용한다. CP-ENH-OBS-001은 V1 이후 별도 과제다.

## 확인된 다음 작업 기준

H2g.1ax 검증 Git 기준점은 `0d5bfe474a1f822089f8f9b4b3f4d8a92c84c247`이다. 사용자가 제출한 H3/H4 통합 1차 보고서 `cloudpath-h3h4-report-i_w9r1t0.zip`의 SHA-256 `ff78dee637cb2f4ad88bee88688f26131cf9254e12643b2489306726849f70b5`에서 적용 PASS를 확인했다. 후속 개발 기준은 목표 매니페스트 SHA-256 `82e0c4273e9cd1038366a4bd82de85f11dc892959f01b973c2694cf4772fd4a7`의 관리 소스 963개, Python 9,342개 및 단계 28,026개, JS 237개, 실제 HCL 9개, 승인된 고정 표현식 14개다. 사용자의 기존 Git 브랜치 및 보안·출시 승인 게이트를 유지한다.

사용자 WSL 2차 검수 ZIP `cloudpath-h3h4-rc2-report-m9yuvuuj.zip`의 SHA-256은 `17b5ec67c9e37f0389892df666ade083a799327a43809e820deca43dec12bef3`이며 `APPLY_AND_H3_H4_JOINT_POLICY_PASS`를 확인했다. 3차 개발 기준은 목표 매니페스트 SHA-256 `3f5497c53afc7633d9494368ce317ae45f289435551b4d3a857fa63c8479fe90`의 관리 소스 968개, Python 9,372개 및 단계 28,116개, JS 237개, 실제 HCL 9개, 고정 표현식 14개다.

사용자 WSL 3차 검수 ZIP `cloudpath-h3h4-rc3-report-8k2qrptc.zip`의 SHA-256은 `6501b9851a36eb56d47a0418f47d0c3cf4e18629d8a827fe817fa5d5e163ea12`이며 `APPLY_AND_H3_H4_PLAN_HYPOTHESIS_PASS`를 확인했다. 4차 개발 기준은 목표 매니페스트 SHA-256 `e289e5e4bf224ae60524e8e0a39b41692132d59d9bffcd86ca8766c15a06bdf0`의 관리 소스 971개, Python 9,396개 및 단계 28,188개, JS 237개, 실제 HCL 9개, 고정식 14개다.

## 적용 검수 후 연속 개발

사용자 WSL 보고서의 ZIP 무결성, 기준·목표 매니페스트, 기존 테스트 ID/단계 및 관련 검수를 확인해 합격했고 후속 개발이 남아 있으면, 같은 페이즈 내 다음 작업을 별도 진행 확인 없이 즉시 시작한다. 보고서에 차이가 있으면 해당 결함을 해결하고 재검수한다. 페이즈 종료, 보안 계약·필수 출시 범위 변경과 main 병합은 기존 승인 절차를 따른다.

사용자 WSL 4차 검수 ZIP `cloudpath-h3h4-rc4-report-txs40nd0.zip`의 SHA-256은 `de5c25b86772306fbcce67eff4edd1565186871ea096181e6bba6e0558cf3f76`이며 `APPLY_AND_H3_H4_PLAN_JOINT_POLICY_PASS`를 확인했다. 5차 개발 기준은 목표 매니페스트 SHA-256 `45ddcb2f17203f4ca7b70218e33ee82877886892e3106366a0afe0639240d611`의 관리 소스 974개, Python 9,416개 및 단계 28,248개, JS 237개, 실제 HCL 9개, 고정식 14개다.

사용자 WSL 5차 검수 ZIP `cloudpath-h3h4-rc5-report-jr6ik72t.zip`의 SHA-256은 `eadd012815773a82b45ea84d8388c79cffeff2370dbad93f42719951d3dc9cba`이며 `APPLY_AND_H3_H4_HCL_JOINT_POLICY_PASS`를 확인했다. 6차 개발 기준은 목표 매니페스트 SHA-256 `3e87d3bc67c669946af3f82403f839fcdd9101b9996eee86966f74f8a9450bc3`의 관리 소스 976개, Python 9,436개 및 단계 28,308개, JS 237개, 실제 HCL 9개, 고정식 14개다.

2026-12-05 사용자 지침에 따라 H3/H4에서는 V1 필수 구현, 오프라인 합성·회귀 검수, Phase 8 인계 준비에 집중한다. 서비스 구성 이후 실제 실측 및 실환경 인수 검수는 Phase 8에서 기존 승인과 보안 계약에 따라 진행한다. 남은 구현과 근거는 `docs/PHASE_7_H3_H4_REMAINING_IMPLEMENTATION.md`에서 추적한다.

사용자 WSL 6차 검수 ZIP `cloudpath-h3h4-rc6-report-kgpdltvm.zip`의 SHA-256은 `783bb0ceeaf31c27087f41d3740212573e3f2a9e5d5b87ed65ba085d45274755`이며 `APPLY_AND_H3_H4_PLAN_EXPLICIT_POLICY_PASS`를 확인했다. 7차 개발 기준은 목표 매니페스트 SHA-256 `adf5f044087e7e3c6db43a15e5c08166fa5c241a05f7605ecff7933292532b5c`의 관리 소스 978개, Python 9,457개 및 실행 단계 28,371개, JS 237개, 실제 HCL 9개, 고정식 14개다. WSL 보고의 작업 직전 HEAD는 `68d8c405722bcc585edac187b6bc4f71d18d2d7b`, 기존 1ax 검증 ref는 `0d5bfe474a1f822089f8f9b4b3f4d8a92c84c247`다. 개발 사본은 978개 매니페스트를 근거로 분리한다.

한 패치에 담을 기능은 공통 엔진과 의존 관계를 기준으로 묶는다. 독립 구현과 검수는 병행하고, 전체 회귀와 원복을 동일 패키지에서 확인한 변경을 함께 전달한다. 실환경 인수 검수 및 보안 승인 절차를 유지한다.

사용자 WSL 7차 검수 ZIP `cloudpath-h3h4-rc7-report-2wylpdnl.zip` SHA-256 `4fb66d5b056e5bdcce5827333633ef1aa10c2e1bd18f8038c92d6be0f7aa6c9f`에서 `APPLY_AND_H3_H4_MULTI_SCOPE_PASS`를 확인했다. 8차 기준은 매니페스트 SHA-256 `5be43e95cc21b1adbef3b893e7ba0d7ca5358f507feff1e10ac887db5e516be9`, 관리 소스 984개, Python 9,540개 및 단계 28,620개, JavaScript 237개, 실제 HCL 9개, 고정식 14개다. 이전 사용자 Git HEAD와 1ax 검증 ref는 그대로 확인했다.

H3/H4 완료는 출시 필수 구현과 Phase 8 독립 재현 준비를 기준으로 한다. 대장의 OPEN/PARTIAL/VERIFIED는 최종 출시 상태로 기록하며, 실환경 증거가 필요한 항목은 해당 단계에서만 VERIFIED로 판정한다.

사용자 WSL 8차 검수 ZIP `cloudpath-h3h4-rc8-report-lyb22kpr.zip` SHA-256 `380b2acbab252a8e7e3c5f02f03d99c0ea86e0aaddbaa70e833e45ab5d5ee53a`에서 `APPLY_AND_H3_H4_TRANSLATION_AND_EVIDENCE_PASS`를 확인했다. 9차 기준은 매니페스트 SHA-256 `986adaca323a3d1dde876a89dcbedf033b03d94b2100c3aaecec328995270ef3`, 관리 소스 990개, Python 9,665개 및 단계 28,995개, JavaScript 237개, 실제 HCL 9개, 고정식 14개다. WSL HEAD와 1ax 검증 ref 보존을 대조했다. Phase 8 인계 자료의 해시 일치와 실제 착수 승인·검수 상태를 독립적으로 기록한다.

사용자 WSL 9차 보고서 `cloudpath-h3h4-rc9-report-o802w2f1.zip`의 SHA-256 `57ad813583f28499aa6d99bb4ffd05c06f916413e0337a7f513cb22937ae8a30`에서 `APPLY_AND_H3_H4_PRIVATE_NAT_AND_HANDOFF_PASS`를 확인했다. 10차 기준 매니페스트 SHA-256은 `b0048357e0051f9f9a1637de4f639d6cb088abc57a4afdeec9550efbfaaf68af`이며 관리 소스 1,000개, Python 9,747개 및 단계 29,241개, JavaScript 237개, 실제 HCL 9개, 고정식 14개다. Phase 8 실측 및 승인 상태는 계속 독립 관리한다.

사용자 WSL 10차 보고서 `cloudpath-h3h4-rc10-report-mrkbv650.zip`의 SHA-256은 `57d82e991e8776a4da7048ff6ebe2cf8cea65abcf13e74c41de3880eca8e02ac`이며 `APPLY_AND_H3_H4_SERVICE_AND_RUNTIME_PASS`를 확인했다. 11차 개발 기준은 매니페스트 SHA-256 `339facb2fc5477abd47184fe3851f17b2ee5c827a52ac20241886e2a95394969`의 관리 소스 1,008개, Python 9,824개 및 단계 29,472개, JavaScript 237개, 실제 HCL 9개, 고정식 14개다. H3/H4 종료 전 필수 구현과 인계 준비는 [10차 검수 및 잔여 작업](docs/PHASE_7_H3_H4_RC10_ACCEPTANCE_AND_REMAINING.md)에 기록한다.

사용자 WSL 11차 보고서 `cloudpath-h3h4-rc11-report-_nu1pvop.zip`의 SHA-256은 `774413e810533dac616fe24c381548055a00fe68fd69fd4527f88a97c8cb9a61`이며 `APPLY_AND_H3_H4_INTEGRATION_RC11_PASS`를 확인했다. 12차 기준은 매니페스트 SHA-256 `a375e7e1c3465b6b0e2bad809b33484623407e088268294216f3db17cf05ae62`, 관리 소스 1,016개, Python 9,926개 및 단계 29,778개, JS 237개, 실제 HCL O 9개, 고정식 14개다. H2의 기존 검증 ref를 보존한다. H3/H4 12차는 [방향별 경로 근거 및 Workspace 경계](docs/PHASE_7_H3_H4_RC12_DIRECTIONAL_GUARDS_AND_WORKSPACE.md)를 참고한다. Phase 8 진입은 사용자 H단계 종료 승인 후에만 허용한다. 12차 후보와 검증된 11차 기준선을 구분한다.

사용자 WSL 12차 보고서 SHA-256 `057fb9c115e2672e7ff886653bf0f62f31324e3b7c5dfbb10cd4e0f71930c8c8`에서 `APPLY_AND_H3_H4_INTEGRATION_RC12_PASS` 확인. 13차 기준 매니페스트 SHA-256 `f8da77608a0ec4a2929ba39f9bd3810de3369c102e9d73f4997e421b35018a68`, 관리 소스 1,019개, Python 9,965개/29,895 단계, JS 237, O 9, 고정식 14. RC13은 [TGW 방향별 독립 근거 및 화면 통합](docs/PHASE_7_H3_H4_RC13_TGW_INDEPENDENT_LAYERS.md)을 참조한다. 사용자 검수 전 미승격. H3/H4 종료/Phase 8 승인 및 보안 계약 유지.
