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
