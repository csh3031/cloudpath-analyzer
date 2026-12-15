#!/usr/bin/env bash
set -euo pipefail

# CloudPath Analyzer 설계 문서 v1.2 — Self-contained installer
# 기본 경로: /home/soldesk/cloudpath-analyzer
ROOT="${CLOUDPATH_ROOT:-/home/soldesk/cloudpath-analyzer}"
if [[ ! -d "$ROOT/backend" || ! -d "$ROOT/tests" ]]; then
    echo "[ERROR] CloudPath Analyzer 프로젝트 경로가 아닙니다: $ROOT" >&2
    exit 1
fi
STAMP="$(date +%Y%m%d_%H%M%S)"
TMP_MD="$(mktemp "$ROOT/.PROJECT_VISION.md.XXXXXX")"
TMP_JSON="$(mktemp "$ROOT/.project_manifest.json.XXXXXX")"
trap 'rm -f "$TMP_MD" "$TMP_JSON"' EXIT

cat > "$TMP_MD" <<'CLOUDPATH_V12_MD_END'
# CloudPath Analyzer — Project Vision

- 문서 상태: 개발 기조 및 설계 원칙 (프로젝트 기준 문서)
- 개정 버전: 1.2
- 개정일: 2026-11-17
- 개정 요지: 구조도/흐름도 화면 분리 확정, UI 색상·배치 연구 항목 분리, 구현 현황 갱신
- 초기 대상: AWS / Terraform
- 주요 용도: 배포 전 가상 인프라 검증
- 최종 지향점: 하이브리드·멀티클라우드 인프라 통합 분석

## 1. 프로젝트 개요

CloudPath Analyzer는 실제 클라우드 인프라를 배포하지 않고도 사용자가 작성한 인프라 구성 정보를 바탕으로 가상 인프라 환경을 구성·시각화하고, 출발지부터 목적지까지의 예상 통신 경로를 분석하여 잠재적인 구성 오류와 장애 원인을 배포 전에 진단하는 플랫폼이다.

Packet Tracer 및 GNS3와 같은 네트워크 경로 확인의 사용자 경험을 지향하되, 클라우드 환경의 Route Table, Security Group, NACL, IAM, CORS 등 서로 다른 계층의 정책 검증을 통합한다.

**핵심 원칙: 첫 번째 차단 지점에서 실제 예상 패킷 전달은 종료되더라도, 분석 작업 자체는 종료하지 않는다.** 확인 가능한 후속 설정과 정책을 독립적·조건부로 계속 검사하고, 여러 문제를 하나의 진단 결과로 제공한다.

Terraform 파싱은 목적 자체가 아니라 가상 환경을 구성하기 위한 초기 입력 수단이다. 실제 AWS 리소스 생성은 기본 분석 과정의 전제조건이 아니다.

## 2. 개발 배경 및 목적

### 2.1 개발 배경

클라우드 인프라 개발 과정에서는 정상 동작을 확인하기 위해 리소스를 배포하고, 장애가 발생하면 수정 후 다시 배포하는 과정이 반복될 수 있다. 이 과정은 다음 부담을 초래한다.

- 리소스 생성·유지·삭제에 따른 비용
- 배포와 삭제에 소요되는 시간
- 라우팅·보안·권한·애플리케이션 정책을 각각 확인하는 트러블슈팅 시간
- 첫 번째 문제를 수정한 뒤 다음 문제를 발견해 재검증하는 반복 작업
- 인프라 전체 구조와 통신 흐름을 함께 파악하기 어려운 문제

### 2.2 최우선 개발 목적

**실제 인프라 배포 전에 통신 가능성과 주요 구성 오류를 가상으로 검증하여, 불필요한 클라우드 비용과 트러블슈팅 시간을 줄인다.**

특히 한 차례의 분석에서 가능한 여러 문제를 수집해, 사용자가 하나의 장애만 수정하고 검증을 반복하는 횟수를 줄이는 것을 목표로 한다.

### 2.3 기대 효과와 한계

- 배포 전 잠재적 구성 오류 탐지 및 수정
- 가상 토폴로지와 예상 통신 경로를 통한 인프라 이해 향상
- 다중 장애 원인과 관련 정책을 함께 확인
- 실제 배포·수정·재배포 횟수 및 비용 절감 가능성

가상 분석은 실제 환경의 모든 동작을 보장하지 않는다. 구성 정보만으로 증명할 수 없는 조건은 `UNKNOWN` 또는 `NOT_EVALUATED`로 명확히 표현한다.

## 3. 필수 핵심 기능

### 3.1 가상 인프라 구성

사용자 입력을 공통 인프라 모델로 변환하고, 네트워크 및 서비스의 구성 관계를 가상으로 재현한다.

- 리소스 종류·속성·CIDR·주소·네트워크 연결
- VPC, Subnet, Route Table, IGW, NAT, ENI, 인스턴스 등의 관계
- 라우팅 및 보안 정책의 적용 지점
- 데이터 출처, 미해결 참조, 미지원 구성의 명시

Terraform의 단순 참조·의존 관계와 실제 통신 가능한 네트워크 연결 관계는 구분한다.

### 3.2 가상 인프라 토폴로지 시각화

실제 배포 없이 사용자가 인프라 구성과 연결 관계를 이해하도록 도식화한다.

- VPC·Subnet 및 리소스의 계층적 배치
- 네트워크 구성 관계와 Terraform 참조·의존 관계의 구분
- Route Table·SG 등 정책 적용 관계의 정확한 표현
- 리소스 상세 정보, 라우팅 규칙 및 미해결 참조 표시

**Topology View는 인프라 구조를 탐색하는 독립 화면**으로 제공한다. 실제 통신 경로나 정책 검사 순서를 이 구조도에 무조건 혼합하지 않는다. 설정 관계의 연결선은 실제 패킷의 경유 경로가 아니다.

시각화는 나중에 덧붙이는 기능이 아니라 핵심 MVP 기능이다. 분석 엔진과 동일한 공통 인프라 모델을 사용한다.

### 3.3 가상 통신 경로 시뮬레이션

출발지, 목적지, 프로토콜, 포트, 요청 유형을 입력받아 현재 구성에서 예상되는 통신 흐름을 분석한다.

- 적용 Route Table 및 Longest Prefix Match
- 다음 홉, 목적지 및 가능한 경유 구간
- 통신 방향과 반환 경로
- SG·NACL 같은 네트워크 정책 평가
- 요청 유형에 따른 별도 IAM·CORS 검증

**라우팅 규칙이 발견되었다는 사실(`ROUTE_FOUND`)은 실제 통신 가능(`REACHABLE`)을 뜻하지 않는다.**

### 3.4 통신 장애 및 특이점 진단

각 진단은 관련 리소스, 문제 내용, 판정 근거, 가정, 영향 범위, 권장 확인 사항을 반환한다. 모호한 설정을 임의로 정상 처리하지 않는다.

### 3.5 클라우드 특화 정책 분석

- 네트워크 계층: Route Table, IGW, NAT, SG, NACL, ENI 등
- 클라우드 권한 계층: IAM, 리소스 기반 정책, AWS API 접근 권한
- 애플리케이션 계층: CORS, HTTP 요청·응답 및 서비스별 접근 조건

IAM과 CORS는 일반적인 IP 패킷 전달 자체를 차단하는 네트워크 장치가 아니다. 따라서 네트워크 차단과 API 권한 거부·브라우저 접근 제한을 서로 다른 원인으로 표시한다.

### 3.6 다중 문제 진단 및 분석 지속 (필수)

**기능명: Non-Stop Multi-Issue Diagnostics**

CloudPath Analyzer는 예상 통신 경로에서 첫 번째 차단·특이점이 발생해도 전체 분석 작업을 즉시 종료하지 않는다. 목적지와 관련 리소스를 식별할 수 있다면 후속 네트워크 정책, 클라우드 권한, 애플리케이션 정책을 독립적으로 점검하고, 한 번의 분석에서 가능한 여러 문제를 함께 제시한다.

이 기능은 선택 사항이 아닌 **필수 아키텍처 요구사항**이다. 분석 엔진·결과 모델·시각화·테스트 모두 해당 요구사항을 전제로 설계한다.

#### 3.6.1 반드시 구분해야 하는 분석 종류

1. `PREDICTED_PATH`: 현재 구성대로 패킷이 전달될 것으로 예상되는 구간의 분석. 첫 차단 지점에서 패킷 전달은 종료된다.
2. `CONDITIONAL_CHECK`: 선행 장애가 해결된다는 등의 **명시된 가정** 아래 후속 구간이나 정책을 검증한다. 실제 패킷이 그 구간에 도달했다는 뜻은 아니다.
3. `INDEPENDENT_CHECK`: 현재 경로의 전달 여부와 관계없이, 구성 파일만으로 직접 평가할 수 있는 정책이나 설정을 독립적으로 검증한다.

#### 3.6.2 필수 동작 원칙

- 첫 차단 지점을 `first_blocker`로 식별할 수 있어야 한다.
- 첫 차단 지점 발견 후에도 **확인 가능한 독립·조건부 검사**를 계속 수행해야 한다.
- 모든 발견 사항을 `findings` 목록으로 수집해야 한다. 단일 오류 문자열만 반환하는 설계로 제한하지 않는다.
- 후속 경로를 알 수 없으면 임의로 연결하거나 통과했다고 주장하지 않는다.
- 조건부 검사에는 적용한 가정과 선행 조건을 기록한다.
- 후속 검사를 할 수 없으면 그 사실을 `NOT_EVALUATED`와 이유로 표현한다.
- 각 검사에서 확정 불가능한 결과는 `UNKNOWN`으로 표현한다.
- 동일 원인의 중복 경고를 정리하고, 하나의 문제가 다른 문제를 가리는 의존 관계를 표현할 수 있어야 한다.
- 분석 엔진 오류·예외와 예상 네트워크 차단을 혼동하지 않는다. 개별 검사 실패가 전체 분석 중단으로 이어지지 않도록 가능한 범위에서 격리한다.
- 분석 범위가 무한히 확장되지 않도록 경로 순환, 최대 탐색 깊이, 분기 수 등 안전한 실행 제한을 설정할 수 있어야 한다. 제한에 도달한 범위는 미분석으로 명시한다.

#### 3.6.3 예시

가상 시나리오: 애플리케이션 EC2에서 데이터베이스로 TCP 3306 접속

- `F001` / `PREDICTED_PATH` / `BLOCKED`: 출발지에서 목적지로 향하는 유효한 경로가 없음
- `F002` / `CONDITIONAL_CHECK` / `BLOCKED`: 라우팅 문제가 해결되어도 대상 SG의 인바운드 TCP 3306 허용 규칙이 없음
- `F003` / `INDEPENDENT_CHECK` / `WARNING`: 구성에 검토가 필요한 다른 정책이 존재함

이 예시는 기능 목표를 설명하기 위한 것이며, 현재 구현된 분석 결과가 아니다. 목적지 리소스 또는 정책 자체가 확인되지 않으면 `F002`를 단정하지 않고 `UNKNOWN` 또는 `NOT_EVALUATED`로 기록한다.

### 3.7 통합 결과 시각화

사용자는 분석 결과에서 다음을 구별할 수 있어야 한다.

- 확인된 예상 통신 경로와 경유 지점
- 실제 예상 전달이 중단되는 최초 차단 지점
- 조건부로 평가한 후속 구간 및 추가 잠재 문제
- 독립적인 정책 검사 결과
- 미확인·미분석 영역
- 각 결과의 근거, 가정, 관련 리소스 및 개선 방향

최초 차단 이후의 조건부 분석 구간을 실제 패킷 이동 경로처럼 표시하지 않는다. 상태 라벨, 선 종류, 설명 등 **색상 이외의 구별 수단**도 제공해야 한다.

### 3.8 구조도와 통신 흐름도의 독립 화면 제공 (확정·필수)

CloudPath Analyzer는 **인프라 구조도(Topology View)** 와 **통신 흐름도(Packet Trace View)** 를 하나의 도면에 모두 배치하는 방식이 아니라, 사용자가 선택하여 전환할 수 있는 **각각의 독립 화면**으로 제공한다.

1. `Topology View`: VPC·Subnet의 포함 관계, 리소스 배치, 네트워크 구성 및 정책의 적용 관계를 보여준다.
2. `Packet Trace View`: 사용자가 지정한 출발지·목적지·통신 조건을 기반으로 분석된 예상 통신 흐름, 최초 차단, 조건부 후속 검사 결과를 보여준다.
3. `Terraform References View`: 현재 구현된 별도 보조 화면으로, Terraform 리소스 간 참조·의존 관계를 보여준다. 이것은 실제 패킷 경로가 아니다.

**필수 설계 원칙**

- 사용자는 탭·메뉴·버튼·설정 등 명확한 화면 전환 기능으로 원하는 관점을 선택할 수 있어야 한다. 구체적인 컨트롤 디자인은 UI 연구에서 결정한다.
- 화면들은 가능한 범위에서 공통의 정규화된 인프라 모델, 식별자, 진단 데이터를 공유해야 한다.
- 화면별 표시 정보와 연결선의 의미를 명확히 구분한다.
- 패킷 추적 기능이 미구현인 상태에서 구성 관계 그래프를 패킷 이동 경로인 것처럼 표시하지 않는다.
- 분석 결과는 구조화된 데이터로 유지하고, 화면별로 표현만 달리한다.
- 향후 하나의 리소스·진단 항목에서 관련 화면으로 이동할 수 있도록 식별자와 매핑 관계를 보존한다. 화면 간 선택 상태 유지 방식은 구현 단계에서 검증한다.

**현재 구현 상태(2026-11-17 사용자 검증 기준):** `Topology View`와 `Terraform References View`의 초기 HTML 뷰어가 동작하고, `Packet Trace View`는 미구현이다. 화면 분리 **원칙 확정**과 각 화면의 **구현 완료**를 혼동하지 않는다.

### 3.9 UI 테마·색상·배치·장애 표시 정책 (연구 중·미확정)

아래 항목은 **최종 결정되지 않은 디자인 후보**로 관리한다.

- 기본 테마: VS Code 계열의 짙은 회색 다크 테마와 라이트 테마 비교
- 리소스 색상: 종류·계층 구분에 사용할 색상과 명도 대비 비교
- 장애 및 미확인 상태: 색상, 선 종류, 아이콘, 라벨 등 표현 방식 비교
- 그래프 배치: VPC/Subnet 그룹화, 자동 레이아웃, 경로 분기, 연결선 교차 최소화
- 화면 조작: Fit View, 확대·축소, 이동, 리소스 강조, 상세 패널 구성
- 규모별 사용성: 소규모·대규모 인프라의 탐색성과 분석 정확성 비교

연구 시에는 가독성·대비·접근성, 리소스 검색 시간, 구조 이해도, 차단 지점 식별 정확도, 예상 경로와 조건부 경로의 혼동 여부 등을 기준으로 검증한다. **색상만으로 상태를 전달하지 않는 원칙**은 확정하되, 색상값과 기본 테마는 확정하지 않는다.

최종 채택 전에는 후보안과 검증 결과를 별도 UI 연구 기록으로 남긴다. `docs/UI_VISUALIZATION_RESEARCH.md`는 제안된 연구 문서 경로이며, 실제 파일 생성 여부는 별도로 관리한다.

## 4. 결과 모델과 판정 규칙

### 4.1 라우팅 단위 상태 (기존 코드와 호환)

- `ROUTE_FOUND`: 해당 목적지에 일치하는 라우팅 규칙 발견
- `NO_ROUTE`: 분석 가능한 범위에서 일치하는 경로 없음
- `UNKNOWN`: 필요한 정보가 부족하거나 검증 불가

### 4.2 통합 통신 결과

- `REACHABLE`: 분석 범위와 명시한 조건에서 필요한 통신 조건이 충족될 것으로 예측
- `BLOCKED`: 현재 구성에서 통신을 막는 장애가 확인됨
- `UNKNOWN`: 전체 통신 가능 여부를 판단할 충분한 근거가 없음

`REACHABLE`은 실제 네트워크에서의 통신 성공 보장이 아니라 분석 모델에 따른 예측이다. 필요한 검사가 누락되면 함부로 `REACHABLE`을 반환하지 않는다.

### 4.3 개별 검사 상태

- `PASS`: 검사 대상 조건을 만족한다고 판단
- `BLOCKED`: 검사 대상 조건에서 차단이 예상됨
- `WARNING`: 즉시 차단으로 확정되지는 않지만 확인이 필요한 문제
- `UNKNOWN`: 검사를 수행했지만 정보 부족으로 판정 불가
- `NOT_EVALUATED`: 검사 자체를 실행할 수 없었거나 대상 식별 불가

`NOT_EVALUATED`는 개별 검사 상태이며 전체 통신 결과 상태와 구분한다.

### 4.4 통합 결과 필수 필드 (설계 목표)

- `scenario`: 출발지, 목적지, 프로토콜, 포트, 요청 유형
- `predicted_connectivity`: `REACHABLE` / `BLOCKED` / `UNKNOWN`
- `first_blocker`: 최초 차단 발견 사항 ID 또는 `null`
- `findings`: 0개 이상의 개별 진단 결과 목록
- `evidence`: 각 판정의 정책·경로·리소스 근거
- `evaluation_mode`: `PREDICTED_PATH` / `CONDITIONAL_CHECK` / `INDEPENDENT_CHECK`
- `assumptions`: 조건부 검사에 필요한 가정
- `dependencies`: 선행 장애 또는 검사 간 의존 관계
- `coverage`: 검증 완료 범위, 미확인·미분석 영역 및 이유

이 통합 결과 형식의 **기본 구조는 Phase 2-4에서 구현되었다.** 다만 실제 SG·NACL·IAM·CORS 검사 및 종단 간 패킷 추적은 미구현이며, 개별 `analyze_route()`의 반환 형식이 통합 판정을 모두 수행한다는 의미도 아니다.

## 5. 핵심 개발 방점 및 설계 원칙

1. **배포 전 검증 우선:** 분석을 위해 실제 AWS 리소스를 생성하도록 요구하지 않는다.
2. **가상 인프라 모델의 정확성:** 리소스, 네트워크, 정책, 참조와 적용 관계를 실제 규칙에 가깝게 재현한다.
3. **비중단 다중 진단:** 첫 번째 장애 이후에도 가능한 검사를 지속하며 여러 문제를 종합한다.
4. **분석 유형 분리:** 실제 예상 경로, 조건부 후속 검사, 독립 검사를 결과와 UI에서 구분한다.
5. **설명 가능성과 신뢰성:** 판단 근거, 가정, 한계와 미확인 조건을 제시한다.
6. **분리된 시각화의 필수성:** Topology View와 Packet Trace View를 독립 화면으로 제공하고 공통 분석 데이터를 활용한다.
7. **계층별 정책 분석:** 네트워크 패킷, IAM/API 권한, CORS/브라우저 정책의 차이를 보존한다.
8. **확장 가능한 아키텍처:** 입력 어댑터·공통 모델·분석 엔진·시각화 계층을 분리한다.
9. **자동 테스트:** 정상 사례뿐 아니라 다중 장애·예외·미확인 조건까지 검증한다.
10. **디자인 의사결정의 근거:** 테마·색상·배치 방식은 후보 비교와 사용성 검증 후 확정한다.

## 6. 초기 개발 범위와 제외 범위

### 6.1 초기 AWS MVP 목표

- 입력: Terraform HCL, Terraform Plan JSON, 사용자 통신 시나리오
- 인프라: VPC, Subnet, Route Table, IGW, NAT, EC2, ENI, SG, NACL
- 분석: IPv4 경로, Longest Prefix Match, 반환 경로, 네트워크 정책, 단계적 IAM/CORS 검증
- 다중 문제 진단: 첫 차단 후 후속 독립·조건부 검사, 근거·가정·미분석 범위 수집
- 출력: 공통 가상 인프라 모델, 독립된 Topology/Packet Trace 화면, 복수의 진단 결과 및 시각화 (구현 상태는 단계별 구분)

위 항목은 개발 목표이며 현재 구현이 완료된 기능 목록이 아니다.

### 6.2 초기 제외 범위

- CloudFormation 직접 지원
- 실제 AWS 인프라 자동 배포
- 실제 패킷의 완전한 에뮬레이션
- 모든 AWS 서비스의 완전 지원
- 온프레미스 장비의 초기 실시간 연동
- 멀티클라우드 동시 구현
- 구성 정보만으로 확정할 수 없는 실제 처리량·지연시간·성능 병목의 단정

본 문서의 '차단 지점/병목'은 우선 라우팅 및 정책에 의한 **통신 차단·구성상 장애**를 가리킨다. CPU, 대역폭, 지연시간 등의 **성능 병목**은 별도의 데이터와 모델이 필요한 후속 연구 대상으로 구분한다.

## 7. 아키텍처 원칙

권장 논리 계층:

1. Input Adapters (Terraform HCL/Plan 등)
2. Normalized Infrastructure Model
3. Virtual Infrastructure and Network Graph
4. Routing Analyzer
5. Network Security Analyzer
6. Cloud Authorization Analyzer
7. Application Policy Analyzer
8. Communication Scenario Orchestrator
9. Multi-Issue Diagnostic Aggregator
10. Visualization and Reporting

### 7.1 분석 엔진 구성 원칙

- 개별 분석기(라우팅, SG, NACL 등)는 자신이 검증하는 사실과 근거를 반환한다.
- 상위 오케스트레이터는 분석 시나리오를 관리하고, 각 검사 결과를 누적한다.
- 전체 분석을 멈출지 여부는 **검사 하나의 반환문이 아니라 상위 분석 정책**으로 결정한다.
- 선행 차단이 있으면 예상 패킷 전달은 중단하지만, 검증 가능한 다른 검사까지 취소하지 않는다.
- 조건부 검사는 실현되지 않은 가정을 반드시 표시한다.
- 다중 장애 정보는 구조화된 모델로 저장하고, 시각화는 이를 있는 그대로 표현한다.
- 의존 관계가 있는 장애를 단순 개수만으로 심각도 평가하지 않는다.

### 7.3 시각화 계층의 계약 (확정)

- `reference_graph`와 `network_graph`는 목적이 다른 데이터이며 혼합하여 실제 패킷 경로를 만들지 않는다.
- Topology View는 `network_graph`의 구성·소속·정책 관계를 표현하고 Terraform References View는 참조 관계를 표현한다.
- Packet Trace View는 향후 실제 Forwarding/Policy 분석 결과의 `predicted_path`, `findings`, `coverage`, `assumptions`를 소비하도록 설계한다.
- 여러 화면은 공통 리소스 ID를 연결점으로 사용하며, UI 전환 방식은 독립된 표현 계층에서 구현한다.
- 시각적 스타일 연구가 분석 결과의 의미와 상태 코드를 변경해서는 안 된다.


### 7.2 현재 라우팅 엔진과의 관계

기존 `backend/analyzer/routing_analyzer.py`는 **개별 라우팅 규칙 분석기**로 유지한다. 이 함수의 `ROUTE_FOUND`, `NO_ROUTE`, `UNKNOWN` 결과를 통합 통신 판정으로 직접 사용하지 않는다.

Phase 2-4에서 기본 구현된 모듈 및 후속 확장 예시:

- `backend/models/diagnostics.py`: 개별 진단, 근거, 가정, 분석 범위의 공통 모델 (기본 구현 완료)
- `backend/analyzer/communication_analyzer.py`: 통신 시나리오별 분석 오케스트레이션 (기본 구현 완료)
- `backend/analyzer/network_policy_analyzer.py`: SG·NACL 등 정책 분석

새 분석기의 세부 인터페이스와 정책 플러그인은 이후 단계에서 확장한다.

## 8. 개발 로드맵 및 확인된 상태

### Phase 1 — 기본 분석 엔진 (완료: 확인된 테스트 범위)

- Terraform HCL 기본 Parser
- 공통 Infrastructure Resource Model
- 기본 Topology Analyzer
- 기본 IPv4 Routing Analyzer

### Phase 2 — 가상 인프라 모델 및 라우팅 고도화 (기초 범위 완료)

- **2-1 완료:** 별도 `aws_route` 리소스 지원
- **2-2 완료:** 명시적 연결, Main Route Table, 기본 테이블 처리
- **2-3 완료:** 예외 처리 및 라우팅 진단 근거 강화
- **2-4 완료(기초 구조):** 다중 진단 결과 모델·분석 지속 오케스트레이터 도입. 추가 정책 해석기는 별도 구현 필요
- **2-5 완료:** Terraform 참조 그래프와 네트워크 구성 그래프 분리 및 정규화

### Phase 3 — 시각화 (진행 중)

- **3-1 완료(초기 뷰어):** 오프라인 HTML 기반 `Network Topology`와 `Terraform References` 독립 뷰, 리소스 상세 정보 표시
- **3-2 다음:** 시각화 규모 확장·배치 개선·화면 조작 개선. 기본 테마, 리소스 색상, 장애 표기 방식은 후보 평가 후 결정
- **Packet Trace View 예정:** 종단 간 Forwarding Engine 및 정책 검사 결과를 연동한 독립 화면. 현재 실제 패킷 경로 추적은 미구현

### Phase 4 — Terraform 입력 확장 (예정)

- Terraform Plan JSON
- 변수·모듈·`count`·`for_each` 등 해석
- 미해결 값과 지원 범위 표시

### Phase 5 — 가상 통신 시뮬레이션 (예정)

- 출발지~목적지 시나리오 기반 실제 예상 경로 추적
- 다음 홉 및 반환 경로
- 최초 차단 지점과 조건부 후속 분석 연동

### Phase 6 — 클라우드 정책 분석 (예정)

- SG·NACL, 주요 IAM·리소스 정책, CORS 등 단계별 지원
- 라우팅 분석과 독립된 정책 결과를 통합 진단 모델에 합성

Phase 5와 6은 필요한 기능을 병행할 수 있다. Phase 2-4는 이들을 연결하기 위한 **기본 구조**만 완료된 상태다.

### Phase 7 — 통합 진단 시각화 (예정)

- 예상 경로·최초 차단·조건부 후속 검사·미분석 범위의 시각적 구분
- 복수 오류, 근거, 가정, 의존 관계 및 개선 방향 표시
- 구조화된 분석 보고서 제공

### Phase 8 — 장기 확장

- 선택적 실제 AWS 환경 분석 및 예상 구성과 비교
- 온프레미스·VPN·하이브리드 네트워크
- Azure·GCP 등 멀티클라우드 어댑터

**사용자 환경의 마지막 확인 결과(2026-11-17): `57 PASS`.** 이 수치는 작성된 테스트 범위에서의 성공을 뜻하며, 미구현 Packet Trace 및 SG/NACL/IAM/CORS 분석의 완료를 의미하지 않는다.

## 9. Phase 2-4 완료 확인 기준 및 후속 범위

1. 동일 시나리오에서 **최초 차단 + 추가 문제**를 하나의 `findings` 목록에 기록한다.
2. `first_blocker`와 추가 발견 사항을 서로 구분한다.
3. 첫 차단 이후 예상 패킷 경로는 중단되며, 이후 검사는 `CONDITIONAL_CHECK` 또는 `INDEPENDENT_CHECK`로 명시한다.
4. 조건부 검사의 가정·선행 조건을 출력한다.
5. 목적지/경로가 불명확하면 후속 경로를 만들어 내지 않고 `UNKNOWN` 또는 `NOT_EVALUATED`와 이유를 기록한다.
6. 최초 차단이 없는 정상 사례의 결과를 유지한다.
7. 기존 테스트의 회귀 없이 신규 다중 진단 테스트를 통과한다.
8. 분석 결과는 후속 시각화에서 직접 사용할 수 있는 구조화된 데이터로 반환한다.

상기 기본 구조는 Phase 2-4에서 사용자 환경의 테스트를 통과했다. 다만 모든 SG·NACL·IAM·CORS 정책 해석이나 종단 간 패킷 시뮬레이션이 완성된 것은 아니다.

## 10. 개발 의사결정 기준

기능을 추가하거나 우선순위를 조정할 때 다음을 확인한다.

1. 실제 클라우드 배포 없이 검증 가능한 범위를 넓히는가?
2. 가상 인프라 모델과 경로 분석의 정확성을 높이는가?
3. 첫 문제 이후 추가 발견 가능한 문제를 불필요하게 놓치지 않는가?
4. 실제 예상 경로와 조건부·독립 검사를 구분하는가?
5. 진단 근거, 가정, 미확인 조건을 설명할 수 있는가?
6. 토폴로지·경로·다중 진단 결과를 사용자에게 시각화할 수 있는가?
7. 새로운 클라우드/온프레미스 어댑터에 확장 가능한가?
8. 정상·장애·다중 장애·미분석 사례를 자동 테스트로 검증할 수 있는가?
9. 구조도와 흐름도의 독립 화면 원칙을 지키는가?
10. UI 디자인 후보를 근거 없이 조기 확정하지 않는가?

## 11. 문서 관리 원칙

이 문서는 CloudPath Analyzer의 최상위 목적과 필수 설계 원칙을 정의한다. `project_manifest.json`은 이를 기계적으로 활용할 수 있도록 구조화한 대응 문서다.

- 설계 목표, 현재 구현, 장기 확장을 구분하여 기록한다.
- 목적 또는 필수 요구사항이 바뀌면 두 문서를 함께 수정한다.
- 문서 개정이 곧 코드 구현 완료를 의미하지 않는다.
- **Non-Stop Multi-Issue Diagnostics는 이후 개발에서도 유지해야 할 필수 개발 기조다.**
- **Topology View와 Packet Trace View의 독립 화면 제공**은 확정된 필수 UI 아키텍처 원칙이다.
- **기본 테마·색상·장애 시각화·레이아웃은 미확정 연구 대상**이며, 확정 결정과 혼동해 기록하지 않는다.
CLOUDPATH_V12_MD_END

cat > "$TMP_JSON" <<'CLOUDPATH_V12_JSON_END'
{
  "project": {
    "name": "CloudPath Analyzer",
    "version": "0.1.0-dev",
    "vision_revision": "1.2",
    "status": "early_development",
    "type": "predeployment_infrastructure_simulation",
    "primary_document": "PROJECT_VISION.md",
    "vision_updated_on": "2026-11-17"
  },
  "mission": {
    "primary": "Validate virtual infrastructure and communication paths before cloud deployment.",
    "primary_objectives": [
      "reduce_cloud_validation_cost",
      "reduce_troubleshooting_time",
      "detect_predeployment_configuration_errors",
      "reduce_repeated_debugging_cycles_through_multi_issue_diagnostics"
    ],
    "deployment_free_validation": true,
    "virtual_infrastructure_simulation": true,
    "explainable_diagnostics": true,
    "multi_issue_diagnostics_required": true
  },
  "product_identity": {
    "primary": "virtual_infrastructure_simulation_platform",
    "core_capabilities": [
      "virtual_infrastructure_modeling",
      "infrastructure_topology_visualization",
      "virtual_packet_path_simulation",
      "communication_anomaly_diagnostics",
      "cloud_specific_policy_analysis",
      "non_stop_multi_issue_diagnostics"
    ],
    "long_term_goal": "hybrid_multicloud_infrastructure_analysis"
  },
  "priorities": [
    "deployment_free_validation",
    "virtual_infrastructure_modeling",
    "topology_visualization",
    "independent_topology_and_trace_views",
    "virtual_packet_simulation",
    "non_stop_multi_issue_diagnostics",
    "communication_diagnostics",
    "cloud_policy_analysis",
    "explainable_results",
    "hybrid_cloud_extensibility"
  ],
  "quality_principles": {
    "analysis_correctness_required": true,
    "unknown_conditions_must_be_reported": true,
    "diagnostic_evidence_required": true,
    "unsupported_conditions_must_be_identified": true,
    "route_found_implies_reachable": false,
    "automatic_cloud_deployment_required": false,
    "stop_all_checks_on_first_blocker": false,
    "must_distinguish_packet_forwarding_from_diagnostic_continuation": true,
    "must_distinguish_predicted_and_conditional_paths": true,
    "must_not_invent_unresolved_paths": true,
    "must_report_unexamined_coverage": true,
    "must_preserve_existing_tests": true,
    "configuration_edges_are_not_packet_hops": true,
    "must_support_non_color_status_cues": true
  },
  "mandatory_requirements": [
    {
      "id": "REQ-MULTI-001",
      "name": "non_stop_multi_issue_diagnostics",
      "classification": "must_have_architecture_requirement",
      "description": "Continue independently or conditionally evaluable checks after the first predicted blocker; aggregate multiple findings without inventing downstream packet paths.",
      "implementation_status": "foundation_implemented_phase_2_4",
      "required_in": [
        "analysis_orchestration",
        "diagnostic_data_model",
        "visualization",
        "automated_tests"
      ]
    },
    {
      "id": "REQ-UI-VIEWS-001",
      "name": "separate_topology_and_packet_trace_views",
      "classification": "must_have_architecture_requirement",
      "decision_status": "approved",
      "implementation_status": "partially_implemented_topology_only",
      "description": "Provide independently selectable Topology View and Packet Trace View, both consuming shared infrastructure identifiers and relevant diagnostic data. Do not present configuration edges as packet hops.",
      "required_in": [
        "visualization_architecture",
        "view_navigation",
        "shared_infrastructure_model",
        "automated_tests"
      ]
    },
    {
      "id": "REQ-UI-SEMANTICS-002",
      "name": "distinguish_predicted_path_and_conditional_checks",
      "classification": "must_have_visualization_requirement",
      "decision_status": "approved",
      "implementation_status": "data_model_supported_visual_trace_pending",
      "description": "Render predicted packet movement, first blocker, conditional downstream checks and unexamined segments with unambiguous labels and non-color-only cues.",
      "required_in": [
        "packet_trace_view",
        "diagnostic_overlays",
        "accessibility_tests"
      ]
    }
  ],
  "initial_scope": {
    "cloud_provider": "aws",
    "iac": [
      "terraform_hcl",
      "terraform_plan_json"
    ],
    "network_protocols": [
      "ipv4"
    ],
    "resource_domains": [
      "vpc",
      "subnet",
      "route_table",
      "internet_gateway",
      "nat_gateway",
      "ec2_instance",
      "network_interface",
      "security_group",
      "network_acl"
    ],
    "note": "Planned MVP support; not all listed functions are implemented."
  },
  "input_sources": {
    "initial": [
      "terraform_hcl",
      "terraform_plan_json",
      "user_simulation_request"
    ],
    "future": [
      "manual_infrastructure_configuration",
      "aws_api",
      "on_premises_configuration",
      "azure_adapter",
      "gcp_adapter"
    ]
  },
  "virtual_infrastructure": {
    "enabled_as_product_goal": true,
    "requires_cloud_deployment": false,
    "core_mvp_feature": true,
    "features": [
      "resource_modeling",
      "resource_relationships",
      "network_topology",
      "routing_configuration",
      "security_configuration",
      "virtual_environment_representation"
    ]
  },
  "visualization": {
    "priority": "core_mvp",
    "views": [
      "infrastructure_topology",
      "communication_path",
      "diagnostic_results"
    ],
    "features": [
      "resource_topology",
      "network_relationships",
      "packet_path",
      "packet_direction",
      "policy_decisions",
      "anomaly_highlighting",
      "resource_details",
      "diagnostic_evidence",
      "multiple_findings",
      "conditional_path_distinction",
      "unknown_or_unevaluated_segments"
    ],
    "shared_model_with_analysis_engine": true,
    "render_conditional_check_as_actual_packet_travel": false,
    "show_first_blocker_and_additional_findings": true,
    "separate_topology_and_packet_trace_views_required": true,
    "view_switching_required": true,
    "theme_decided": false
  },
  "simulation": {
    "primary": "virtual_network_path_analysis",
    "requires_real_deployment": false,
    "request_fields": [
      "source",
      "destination",
      "protocol",
      "port",
      "direction",
      "request_type"
    ],
    "analysis_features": [
      "route_table_lookup",
      "longest_prefix_match",
      "next_hop_analysis",
      "network_security_evaluation",
      "return_path_analysis",
      "communication_path_generation",
      "separate_packet_flow_and_diagnostic_continuation"
    ]
  },
  "policy_analysis": {
    "network": [
      "route_table",
      "security_group",
      "network_acl",
      "gateway_configuration",
      "network_interface"
    ],
    "cloud_authorization": [
      "iam_policy",
      "resource_policy",
      "aws_api_permission"
    ],
    "application": [
      "cors",
      "http_request_policy",
      "service_access_configuration"
    ],
    "separate_analysis_layers": true,
    "note": "IAM/API and browser CORS authorization are separate from IP packet forwarding."
  },
  "multi_issue_diagnostics": {
    "name": "Non-Stop Multi-Issue Diagnostics",
    "required": true,
    "implementation_status": "foundation_implemented_phase_2_4",
    "stop_predicted_packet_at_blocker": true,
    "stop_entire_diagnostic_on_first_blocker": false,
    "continue_independent_checks": true,
    "continue_conditional_checks_when_assumptions_can_be_stated": true,
    "never_invent_unresolved_path": true,
    "track_first_blocker": true,
    "aggregate_all_identifiable_findings": true,
    "report_unexamined_checks": true,
    "track_check_dependencies": true,
    "avoid_duplicate_findings": true,
    "isolate_individual_check_failures": true,
    "support_execution_limits": [
      "max_path_depth",
      "max_branch_count",
      "loop_detection"
    ],
    "evaluation_modes": {
      "PREDICTED_PATH": "Evaluate predicted forwarding along the currently configured path, which stops at a blocker.",
      "CONDITIONAL_CHECK": "Evaluate downstream conditions under explicit assumptions; not evidence of actual packet traversal.",
      "INDEPENDENT_CHECK": "Evaluate known configurations independently of whether the current path is traversable."
    },
    "required_fields_per_finding": [
      "id",
      "resource",
      "status",
      "evaluation_mode",
      "reason",
      "evidence"
    ],
    "conditional_fields": [
      "assumptions",
      "dependencies"
    ],
    "coverage_fields": [
      "evaluated",
      "unknown",
      "not_evaluated",
      "reasons"
    ],
    "acceptance_criteria": [
      "report_first_blocker_and_additional_findings_in_one_scenario",
      "keep_predicted_packet_stopped_after_first_blocker",
      "label_follow_up_checks_conditional_or_independent",
      "include_assumptions_and_dependencies_for_conditional_checks",
      "do_not_fabricate_unresolved_downstream_path",
      "record_unknown_or_not_evaluated_with_reasons",
      "preserve_normal_case_behavior",
      "preserve_existing_tests_and_add_new_diagnostic_tests",
      "provide_structured_results_ready_for_visualization"
    ]
  },
  "diagnostics": {
    "features": [
      "anomaly_detection",
      "failure_point_identification",
      "configuration_error_analysis",
      "evidence_reporting",
      "recommended_actions",
      "uncertainty_reporting",
      "multi_issue_aggregation",
      "first_blocker_identification",
      "conditional_and_independent_evaluation",
      "coverage_reporting"
    ],
    "route_statuses": [
      "ROUTE_FOUND",
      "NO_ROUTE",
      "UNKNOWN"
    ],
    "connectivity_statuses": [
      "REACHABLE",
      "BLOCKED",
      "UNKNOWN"
    ],
    "check_statuses": [
      "PASS",
      "BLOCKED",
      "WARNING",
      "UNKNOWN",
      "NOT_EVALUATED"
    ],
    "not_evaluated_is_check_level_only": true,
    "integrated_result_schema": {
      "implementation_status": "foundation_implemented_phase_2_4",
      "top_level_fields": [
        "scenario",
        "predicted_connectivity",
        "first_blocker",
        "findings",
        "coverage"
      ],
      "finding_fields": [
        "id",
        "resource",
        "status",
        "evaluation_mode",
        "reason",
        "evidence",
        "assumptions",
        "dependencies"
      ],
      "first_blocker_type": "finding_id_or_null",
      "findings_type": "array",
      "coverage_type": "object"
    }
  },
  "architecture": {
    "layers": [
      "input_adapters",
      "normalized_infrastructure_model",
      "virtual_infrastructure_topology",
      "network_routing_engine",
      "network_security_engine",
      "cloud_authorization_analyzer",
      "application_policy_analyzer",
      "communication_scenario_orchestrator",
      "multi_issue_diagnostic_aggregator",
      "visualization_and_reporting"
    ],
    "separate_dependency_and_network_graphs": true,
    "separate_iam_analysis": true,
    "separate_application_policy_analysis": true,
    "shared_model_for_analysis_and_visualization": true,
    "extensible_input_adapters": true,
    "individual_analyzers_emit_facts_and_evidence": true,
    "orchestrator_aggregates_findings": true,
    "single_check_failure_must_not_abort_unrelated_checks": true,
    "suggested_new_files": [
      "backend/analyzer/network_policy_analyzer.py"
    ],
    "separate_ui_views_from_common_models": true,
    "initial_visualization_files": [
      "backend/output/topology_html.py",
      "frontend/static/topology_viewer.html",
      "scripts/export_topology.py"
    ]
  },
  "implementation": {
    "completed": [
      "terraform_hcl_basic_parser",
      "infrastructure_resource_model",
      "basic_topology_analyzer",
      "basic_ipv4_routing_analyzer",
      "standalone_aws_route_support",
      "main_route_table_support",
      "routing_exception_handling",
      "routing_diagnostic_evidence",
      "non_stop_multi_issue_diagnostic_orchestrator_foundation",
      "reference_graph_and_network_graph_separation",
      "offline_html_topology_viewer_initial",
      "offline_html_terraform_reference_viewer_initial",
      "resource_detail_panel_initial"
    ],
    "verified_tests": 57,
    "verification_basis": "user_reported_pytest_output_on_2026_11_17",
    "next": [
      "phase_3_2_visualization_usability_and_layout_research",
      "separate_topology_and_packet_trace_view_navigation_contract",
      "plan_and_implement_real_forwarding_path_simulation",
      "implement_security_group_and_nacl_policy_evaluators",
      "research_color_theme_anomaly_and_layout_options_before_commitment"
    ],
    "not_yet_implemented": [
      "end_to_end_packet_path_simulation",
      "packet_trace_view",
      "full_sg_nacl_iam_cors_policy_analysis",
      "verified_default_ui_theme_and_visual_status_color_scheme"
    ]
  },
  "roadmap": [
    {
      "phase": 1,
      "name": "basic_analysis_engine",
      "status": "completed_basic_scope"
    },
    {
      "phase": 2,
      "name": "virtual_infrastructure_model_enhancement",
      "status": "completed_initial_scope",
      "subphases": [
        {
          "id": "2-1",
          "name": "standalone_aws_route",
          "status": "completed"
        },
        {
          "id": "2-2",
          "name": "main_route_table",
          "status": "completed"
        },
        {
          "id": "2-3",
          "name": "routing_edge_cases_and_evidence",
          "status": "completed"
        },
        {
          "id": "2-4",
          "name": "non_stop_multi_issue_diagnostic_foundation",
          "status": "completed_foundation",
          "required": true
        },
        {
          "id": "2-5",
          "name": "separate_network_and_dependency_graphs",
          "status": "completed"
        }
      ]
    },
    {
      "phase": 3,
      "name": "basic_topology_visualization",
      "status": "in_progress",
      "subphases": [
        {
          "id": "3-1",
          "name": "offline_topology_and_reference_viewer",
          "status": "completed_initial_scope"
        },
        {
          "id": "3-2",
          "name": "visualization_navigation_usability_and_layout",
          "status": "next",
          "design_research_required": true
        },
        {
          "id": "3-trace",
          "name": "independent_packet_trace_view",
          "status": "planned",
          "depends_on": [
            "path_simulation",
            "diagnostic_visualization"
          ]
        }
      ]
    },
    {
      "phase": 4,
      "name": "terraform_input_expansion",
      "status": "planned"
    },
    {
      "phase": 5,
      "name": "virtual_packet_simulation",
      "status": "planned"
    },
    {
      "phase": 6,
      "name": "cloud_policy_analysis",
      "status": "planned"
    },
    {
      "phase": 7,
      "name": "integrated_multi_issue_diagnostic_visualization",
      "status": "planned"
    },
    {
      "phase": 8,
      "name": "hybrid_multicloud_expansion",
      "status": "future"
    }
  ],
  "constraints": {
    "cloudformation_initial_support": false,
    "automatic_cloud_deployment": false,
    "complete_real_packet_emulation": false,
    "all_aws_services_initially_supported": false,
    "on_premises_initial_integration": false,
    "multi_cloud_initial_implementation": false,
    "performance_bottleneck_prediction_without_observations": false,
    "scope_note": "Configuration-related blocking and reachability are distinct from throughput, latency and resource performance bottlenecks."
  },
  "future_expansion": [
    "aws_live_state_analysis",
    "terraform_drift_comparison",
    "on_premises_networks",
    "hybrid_vpn",
    "azure",
    "gcp",
    "what_if_remediation_simulation",
    "performance_analysis_with_assumptions_or_measurements"
  ],
  "documentation": {
    "vision": "PROJECT_VISION.md",
    "manifest": "project_manifest.json",
    "readme": "README.md",
    "architecture": "docs/ARCHITECTURE.md",
    "decisions": "docs/DECISIONS.md",
    "roadmap": "docs/ROADMAP.md",
    "note": "UI research document is planned, not verified on disk. Vision is updated through 2026-11-17 from user-reported 57 PASS.",
    "ui_research_proposed": "docs/UI_VISUALIZATION_RESEARCH.md"
  },
  "visualization_architecture": {
    "decision_status": "approved",
    "shared_normalized_infrastructure_model": true,
    "shared_resource_identifiers": true,
    "independent_view_navigation_required": true,
    "navigation_control": "undecided",
    "views": {
      "topology": {
        "required": true,
        "purpose": "infrastructure_configuration_and_resource_relationships",
        "implementation_status": "initial_html_view_implemented_phase_3_1",
        "packet_forwarding_claims_allowed": false
      },
      "packet_trace": {
        "required": true,
        "purpose": "predicted_packet_flow_and_diagnostic_findings",
        "implementation_status": "planned_not_implemented",
        "must_distinguish_predicted_conditional_and_independent_results": true
      },
      "terraform_references": {
        "required_as_core_product_goal": false,
        "purpose": "terraform_resource_reference_and_dependency_graph",
        "implementation_status": "initial_html_view_implemented_phase_3_1",
        "packet_forwarding_claims_allowed": false
      }
    },
    "view_data_semantics": {
      "configuration_graph_is_not_packet_path": true,
      "conditional_checks_are_not_actual_packet_hops": true,
      "visualization_must_preserve_evidence_coverage_and_assumptions": true,
      "non_color_cues_required_for_diagnostic_status": true
    }
  },
  "ui_design_research": {
    "decision_status": "under_evaluation",
    "do_not_lock_style_before_evidence": true,
    "default_theme": "undecided",
    "theme_candidates": [
      "vscode_like_dark_gray",
      "light"
    ],
    "resource_color_system": "under_evaluation",
    "anomaly_visualization": "under_evaluation",
    "graph_layout": "under_evaluation",
    "interaction_design": "under_evaluation",
    "evaluation_topics": [
      "contrast_and_text_readability",
      "non_color_status_discrimination",
      "resource_search_time",
      "infrastructure_hierarchy_comprehension",
      "first_blocker_identification_accuracy",
      "predicted_vs_conditional_path_confusion",
      "scalability_to_large_topologies",
      "zoom_pan_fit_view_and_resource_focus"
    ],
    "proposed_research_document": "docs/UI_VISUALIZATION_RESEARCH.md",
    "research_document_created": false
  }
}
CLOUDPATH_V12_JSON_END

# 문법 및 핵심 결정 값 검증 후 원본 교체
python3 - "$TMP_MD" "$TMP_JSON" <<'PY_VERIFY'
import json, pathlib, sys
md=pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
data=json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
assert data["project"]["vision_revision"] == "1.2"
assert data["visualization_architecture"]["decision_status"] == "approved"
assert data["ui_design_research"]["default_theme"] == "undecided"
assert "Non-Stop Multi-Issue Diagnostics" in md
assert "구조도와 통신 흐름도의 독립 화면 제공" in md
print("[OK] 문서 무결성·JSON 구문 검사 통과")
PY_VERIFY

for file in PROJECT_VISION.md project_manifest.json; do
    if [[ -f "$ROOT/$file" ]]; then
        cp -p "$ROOT/$file" "$ROOT/$file.bak.$STAMP"
        echo "[BACKUP] $ROOT/$file.bak.$STAMP"
    fi
done
mv -f "$TMP_MD" "$ROOT/PROJECT_VISION.md"
mv -f "$TMP_JSON" "$ROOT/project_manifest.json"
trap - EXIT

echo "[OK] $ROOT/PROJECT_VISION.md"
echo "[OK] $ROOT/project_manifest.json"
echo "[INFO] 이번 작업은 설계 문서만 변경하며 Python 분석 코드는 변경하지 않습니다."
if command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git -C "$ROOT" status --short -- PROJECT_VISION.md project_manifest.json
fi
