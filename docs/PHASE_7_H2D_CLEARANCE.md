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
