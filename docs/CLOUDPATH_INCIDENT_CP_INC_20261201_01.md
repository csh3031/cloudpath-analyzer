# CP-INC-20261201-01 — OPEN / NOT_REPRODUCED_MONITORED

## 2026-12-01 최신 결정 (아래 초기 기록의 HOLD 상태를 대체)

사용자 승인: 동일 transport-v3 3회 추가 실행에서 재발하지 않으면 개발 재개, 상세 탐지 기록을 이후 웹 검수에 유지. 3회 모두 42/42, 1090 요청 및 10811 이벤트씩, 누락/실패 0. 이전 v3까지 4회 연속 PASS. c13 개발 기준선 승격; 장애 자체 OPEN, 근본 원인 미확정, 출시 승인 PENDING. 총 7회(진단 버전 혼합) 5 PASS/2 FAIL. 장애율 추정 금지.

| 보고서 | 초 | summary SHA-256 | ZIP SHA-256 |
|---|---:|---|---|
| cloudpath-h2f4c13-browser-diag3-e16ty6v9.zip | 74.21 | `add0045d5e649fc59da88e5addcd810b94fd81c4fc99142062b68599fde7202e` | `e07cb5e1c58cfbfc5ffe7fc1e54025bf9b3c2722058f8e7f2567e5660c5881dc` |
| cloudpath-h2f4c13-browser-diag3-kosbgdvb.zip | 74.943 | `1256d46d542cb6a2a418d23b418541dd18b814194a6216fb4378a2def54c029d` | `8dc3f423505e6a9a3b119b0f071d3c395b8740e08cceb48c70aa6b5af2c98482` |
| cloudpath-h2f4c13-browser-diag3-kssem5g7.zip | 73.308 | `71f06f78a8bc2ec6563844628077d74b4d2f93127f644b2750c3fc8cdee81aaa` | `bab520ea3b273c5ce1518730eb10fcca8b799ff7b99bcc0f701f1e0d6cd48eec` |
| cloudpath-h2f4c13-browser-diag3-n2gn7ddu.zip | 73.585 | `6798c1215f9770be6167b1c3212e4fd10af3cea6333164faee5147cfefca7dcd` | `304d37c0795492e113e88520977c35ebd97a8fe2b9c8b733355d56e6bff5c61a` |

모든 보고서 ZIP/summary 해시와 원본 QA 참조 해시 4개, 635개 소스 대조 완료. 기존 실패 이력 삭제 금지. v3의 requestfinished 누락 89건은 HTTP 400 수와 일치하나 원인 미확정. 서버/브라우저 HTTP 응답 집계는 일치. c14 공통 gate는 완료 이벤트를 필수로 강제하지 않으며 집계 기반으로 검증한다. 개별 연결 상관관계·OS 격리·실제 부하 검수의 증거가 아니다. 재발 또는 기록 누락/불일치 시 HOLD, 자동 재시도 없음. H4/8-C 준비·실측, CP-DEBT-008/010, REQ-WEB-001 연계; 종료 조건은 원인 검토 및 안정성 검수 증거.

## 초기 기록 (당시 상태, 보존용)

# CloudPath Analyzer — 개발 현황 및 장애 처리 이력

- 기록일: 2026-12-01 (KST)
- 기록 상태: 후속 패치 반영용 외부 인계 기록. 제품 관리 소스 변경 없음.
- 이슈 ID(이번에 부여한 임시 식별자): CP-INC-20261201-01
- 상태: OPEN / c13 승격 HOLD / 후속 기능 개발 HOLD

## 1. 기준선 구분

| 항목 | 마지막 확정 기준선 H2f.4c11 | 적용 후보 H2f.4c13 |
|---|---:|---:|
| Python | 5505 PASS | 5559 PASS |
| JavaScript | 237 PASS | 237 PASS |
| 집중 회귀 | 2005 PASS | 2059 PASS |
| IAM/S3 | 96 PASS | 96 PASS |
| 토폴로지 | 5 PASS | 5 PASS |
| 관리 소스 | 633 | 635 |
| Windows E2E | 38/38 PASS | 42/42 PASS 이력 2회, FAIL 2회 |
| 승격 | 확정 | HOLD |

집중, IAM/S3, 토폴로지는 Python 전체에 포함. c13 사용자 적용 보고서 `cloudpath-phase7h2f4c13_apply-uzpukbcj.zip`은 종료 0, 5505→5559, JS 237→237, 소스 635개 목표 검증 성공을 기록한다. 실제 AWS, 운영체제 격리 및 출시 승인 증거는 아니다. 최신 관리 소스 내부 `project_manifest.json`의 `implementation.current_verified_baseline`은 c10, 개별 `h2f_4c11`은 USER_APPLY_PASS/browser PASS, `h2f_4c13`은 PENDING_USER_APPLY/browser PENDING으로 기록되어 있다. 사용자 보고서 기반 실제 진행 상태와 문서상 대표 필드의 시차를 차기 검증된 패치에서 해소한다. c13 승격은 장애 검수 완료 전 금지.

## 2. 장애 기록: 간헐적인 로컬 HTTP 요청 실패

증상: 브라우저 `Failed to fetch`; 검수 assertion 실패. 최초 PLAN_S3, 이후 EKS_WORKLOAD_RESTRICTED_YAML에서 재발. 원인 미확정.

| 실행 | 보고서 ZIP | 결과 | 경과 시간 | 장애 지점 |
|---|---|---|---:|---|
| 원본 | cloudpath-h2f4c13-browser-ro4gq_oq.zip | 1 PASS, 1 FAIL, 40 미실행 | 17.440s | PLAN_S3: discovery |
| 진단 v1 | cloudpath-h2f4c13-browser-diag-qkksjn1b.zip | 42/42 PASS | 75.081s | 재현 없음 |
| 진단 v2 | cloudpath-h2f4c13-browser-diag2-ors8n7ga.zip | 19 PASS, 1 FAIL, 22 미실행 | 54.650s | EKS_WORKLOAD_RESTRICTED_YAML: invalid_duplicate_resource |
| 진단 v3 | cloudpath-h2f4c13-browser-diag3-kosbgdvb.zip | 42/42 PASS | 74.943s | 재현 없음 |

4회는 서로 다른 진단 버전을 포함하므로 동일 조건에서의 장애 확률 추정에 사용하지 않는다. v3 동일 패키지 3회 독립 실행 결과는 아직 미제출.

### 검증된 사실

- 네 보고서의 ZIP CRC, summary.json SHA-256 및 각각의 원본 QA 패키지 참조 해시 4개를 대조했다. 네 패키지 모두 소스 파일 635개 전체 해시가 동일하고 정확히 일치한다.
- 공통 source manifest SHA-256: `2748b90ff5466f23186cdb8522e8ed00de52ebd92e89d3351ca86392de38165b`.
- 환경: Windows 11 Native / Python 3.15.2 / HCL2 8.2.0 / PyYAML 6.0.4 / Playwright 1.57.0 / Chromium 143.0.7499.4.
- v2: 브라우저 요청 555, 서버 HTTP 수신 및 응답 554, 브라우저 응답 554, 실패 1. 2722개 이벤트, 누락 0. 실패 POST `/api/iac-services`, `net::ERR_CONNECTION_FAILED`, 약 39.012초. 해당 요청의 서버 HTTP 수신 로그 없음. 서버 TCP 수락 여부는 v2에서 계측하지 않았으므로 단정 불가.
- v3: 10811개 이벤트, 브라우저 요청/중계 성공/TCP 수락/Handler 시작/HTTP 수신/응답/Handler 종료/브라우저 응답 각각 1090. 실패 0. HTTP 200 1001, 400 89. 완료 이벤트 1001; 나머지 완료 이벤트 미기록 이유는 미확정. 진단 로그는 테스트 증거이지 실제 OS 격리 증거가 아니다.
- v3 보고서: HTTPServer, HTTP/1.0, configured_request_queue_size 2147483647, loopback_only true. 설정 수치는 실효 backlog 크기를 의미하지 않는다.
- 제품 코드 변경 0, 자동 재시도 없음, 기존 42개 합격 조건 유지. QA 진단 버전만 변경. YAML 파서가 원인이라는 증거 없음.

### 보고서 summary.json 해시

- 원본: `c5e1d000c7da846b5f83869ac937d5af690221298d6fc353c49bf03f1760f361`
- v1: `e9b6457e94c28131c413f03a37422c029f6fee112b36fbd760f5cc7a77ee8038`
- v2: `564007affd69ea03c3d9b1e134fb3afa933adfdbe7cbbaa8b8c315ce20a5d1b9`
- v3: `1256d46d542cb6a2a418d23b418541dd18b814194a6216fb4378a2def54c029d`

### 조치 이력과 종료 조건

1. 최초 실패: 후속 개발 중단, 원본 서버/요청 코드 변경 여부 조사. v1 HTTP 요청·응답 진단 추가.
2. v1 성공: 최근 240개만 보존하는 한계 확인. v2 전체 16000개 및 실패 별도 보존, checkpoint/누락 집계 추가.
3. v2 실패: HTTP 요청 단계에서 실패 식별. v3 TCP 수락, Handler, Playwright 중계, 서버 생존/실패 후 독립 GET 진단 추가.
4. v3 성공: 1090 요청의 전 구간 응답 확인. 실제 장애 원인 미확정. 동일 v3 패키지 3회 독립 실행을 요청했으며 결과 대기.
5. 재발 시 원본 증거 보존, 서버 수락/Handler/중계 및 독립 GET 결과 대조, 적절한 최소 수정과 기존 전체 회귀 및 Windows 브라우저 검수. HTTP 서버 동시성 변경은 공유 작업공간 및 정합성 계약의 회귀 검증이 선행되어야 한다.
6. 3회 통과만으로 근본 원인 해결 또는 무결함을 선언하지 않는다. 지속적인 미재현이라면 잔여 위험과 Phase 8 재현/부하 검수 조건을 별도 기록하고 기준선 재개 여부를 검토한다. 실패 결과를 재시도로 덮어쓰지 않는다.
7. 후속 검증된 변경 패키지에 장애 처리 이력, 기준선 증거, 기술부채 CP-DEBT-008(안정성/동시성/오류 복구), CP-DEBT-010(성능 검수 연계), REQ-WEB-001 및 Phase 8 안정성 검수와 연결한다. 이 기록 자체로 기존 요구사항을 닫지 않는다.

## 3. 개발 경과 및 남은 작업

- Phase 1~5: 기본 IaC 모델·라우팅·정책·구조도·양방향 세션·웹·자연어 기반 구현. 제한된 지원 프로파일이며 최종 V1 검수와 구분.
- Phase 6: AWS 정적 분석, 구조도 편집 및 저장, Reachability Analyzer/Flow Logs 오프라인 비교 구현. 실제 AWS 및 통합 UI 검수 잔여.
- Phase 7-A~G: IGW/NAT, Peering/TGW, ALB/NLB, ECS/EKS, RDS, Endpoint, IAM/S3 및 가상 정책 편집/비교의 제한적 분석과 웹 구현.
- H1: 공통 전달/정책 예외 보강. 중간장비, 일부 변환·Prefix List·다중 대상·CNI 등의 잔여 청산 유지.
- H2a~e: ZIP, 변수/locals, 반복/dynamic, 로컬 Module, HCL/Plan 공통 정규화. H2D-R01~05 및 H2E-R01~05는 OPEN.
- H2f.1~3: IAM 선언/관계 추출 및 7모드 대표 웹 검수.
- H2f.4c6~c11: NetworkPolicy, named port, controller templates, Service binding, native Namespace/ClusterIP/List. c12/c12b는 PyYAML 6.0.4 양쪽 환경의 제한 파싱 32/32씩 검수. c13은 명시 YAML wrapper와 로컬 입력 도우미, 제품 회귀 PASS, 브라우저 안정성 HOLD.
- H2f.4 잔여: HCL/Plan 공통 추출 계약, Module/provider/repetition과 관리형 서비스 정책/전달 연결, EKS Service NAT/CNI/응답/Pod ipBlock 및 runtime 상관관계 검토. 실제 적용 상태를 추측하지 않는다.
- H2f.5: 승인된 독립 Collector. H2f.6: 분석 통합. H2g: 독립 제공 공식 Terraform 결과 교차 검증. H2 종료 후 최신 소스/환경/Manifest/인계서/Git diff 및 사용자 GitHub 동기화.
- H3: 공통 연속 경로, 제약조건 기반 예측, 요청/응답 일관성, 독립 후속 진단.
- H4: 통합 ZIP→Topology→Packet Trace→근거/가상 가정/내보내기 사용자 흐름.
- Phase 8-A~E: 실제 AWS, 통합 E2E, 안정성/성능/보안, Docker 및 독립 출시 승인. 필수 미구현을 검수로 대체하지 않는다. V1 이후 온프레미스/다른 클라우드 확장.

## 4. 유지할 대장 및 계약

- `source/project_manifest.json`: 단계별 구현·검수 상태 및 기준선. 대표 필드의 갱신 지연 확인.
- `source/docs/PHASE_7_DESIGN.md`, `source/docs/PHASE_7_H2F4_MANAGED_SERVICES.md`: 단계별 설계·개발 기록.
- `source/docs/CLOUDPATH_TECHNICAL_DEBT.md`: 마지막 기록 기준 10 OPEN, 7 PARTIAL, 공개 운영 별도 DEFERRED. 129 OPEN은 G5e.2 파일럿 RTM 범위로 전체 제품 요구 수가 아님. 본 기록에서 상태 변경 없음.
- `source/docs/PHASE_7_H2D_CLEARANCE.md` / `PHASE_7_H2E_CLEARANCE.md`: 각 5개 OPEN. `CLOUDPATH_PREDICTION_REQUIREMENTS.md`: CP-PRED-01~05 OPEN. 서로 중복/연계되므로 단순 합산 금지.
- `CLOUDPATH_SECURITY_ARCHITECTURE.md` 및 `CLOUDPATH_PHASE8_SECURITY_ACCEPTANCE.md`: SEC-001~016, S8-01~09 미검수 유지. Analyzer 외부 통신/실제 패킷/자격 증명 접근 금지, 독립 Collector만 승인된 최소 읽기 전용 예외. 원격 Module 및 Terraform state V1 제외 유지. 신규 제외 없음.
- `CLOUDPATH_V1_DEVELOPMENT_GATES.md`: 개발 단위 통합, 안정적 테스트 ID, 전체 회귀 증거에서 그룹 집계, 기존 테스트 삭제/완화 금지, 기준선 재사용/병렬화 미활성.

## 5. 범위 및 한계

기록의 근거는 대화에 첨부된 c6 HANDOFF.md, 최신 c13 진단 v3 관리 소스 문서, c13 적용 보고서와 네 브라우저 보고서이다. 현재 사용자 PC 실제 작업 트리, Git 원격, 진행 중인 3회 검수 결과는 직접 확인하지 않았다. 이 파일은 별도 인계 기록이며 제품 소스, 기존 관리 Manifest, Git에 자동 반영되지 않았다. 다음 승인된 변경 단위에서 원본 소스 검증 후 관리 대장에 편입한다. 신규 이슈 ID는 추적 편의를 위한 임시 식별자이며 사용자 승인된 별도 요구사항 번호는 아니다.

## c14 verification (2026-12-01)
User apply and Windows Native acceptance passed, transport gate PASS (1090 requests / 10811 events, zero failures or dropped events). Source integrity 638/638. Browser report SHA-256 `c02e2708e19279346bf316160a36c87e158ec9241ffacb150ce606b19936b079`. Root cause remains unknown, incident OPEN, no runtime fix claimed. Preserve transport-v3 diagnostic evidence in subsequent browser QA.

## c15 verification (2026-12-02)
Windows 44/44 and transport gate PASS (1112 requests / 11029 events, zero failures or dropped events); 639 source hashes. Browser report SHA-256 `1e165fe590b46ea5bc637b6f6daaf524110affe13005533b9692efbe45324bb2`. Root cause remains unknown; incident OPEN, transport instrumentation retained. No runtime transport change in c16.

## c16 verification (2026-12-02)
Windows 46/46 and transport gate PASS (1164 requests / 11547 events, zero failures or dropped events); 640 source hashes. Browser report SHA-256 `98918f6d1fb0c77fe5aa72c12376bc9b4fb0f47ae607d6caddb460e829ebc887`. Root cause remains unknown, incident OPEN; instrumentation remains mandatory.

## c17 verification (2026-12-02)
Windows 48/48 and transport gate PASS (1218 requests / 12087 events, zero failures or dropped events); 641 source hashes. Browser report SHA-256 `a1f6d963d557d5de51b719d4f58cb983065c6329a15bf380329ee8544e35bfc9`. Root cause remains unknown, incident OPEN; instrumentation remains mandatory. No runtime transport change in c18.
