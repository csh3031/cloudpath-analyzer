# Phase 7 H3/H4 통합 9차

기준은 사용자 WSL 검수를 통과한 8차 관리 소스 990개다. PROJECT_VISION 3.6·4·7·12·13절 및 출시 범위 2~5·7·12절, 기존 SEC, SEC-UV, S8을 적용한다. 구현 소유 범위는 사설 NAT·TGW, S3 인가 근거, 모의 Collector 승인·감사, Phase 8 인계 확인으로 분리한다. 기존 분석 경계가 확정된 뒤 화면 및 패키지에 통합한다.

| 기능 | 진입점과 확인 기준 |
|---|---|
| 사설 NAT·TGW | `/workspace`의 Transit Gateway TCP. 두 VPC 인벤토리, TGW 및 사설 NAT 가정 파일을 선택한다. 기존 TGW 라우팅·SG·NACL을 재사용해 사설 NAT 변환 전후 IP와 포트, TGW 이후 왕복 및 원래 출발지까지 반환을 검사한다. |
| S3 네트워크·인가 증거 | `/s3` 통합 증거. 같은 요청의 Manifest와 Endpoint가 일치하고 IAM 주체·출발지 연결 근거가 있을 때 정책 계층을 함께 표시한다. 명시적 거부, 문서 허용 후보 및 미확정에 대한 독립 근거를 유지한다. 실제 API 성공 여부는 미평가다. |
| Collector | `python -m scripts.collector_mock_preflight`의 `run`, `export`, `verify`. 기존 고정 합성 계약을 사용하며, 명시 확인 후 감사 ZIP을 별도로 만들어 수신 환경에서 검증한다. 실제 조회 승인과 실측은 Phase 8 게이트를 적용한다. |
| GPT 인계 증거 | `python -m scripts.phase8_handoff_preflight`. 적용 ZIP·WSL 보고서와 관리 소스 SHA-256을 읽기 전용으로 대조하며 Phase 8 상태를 미수행으로 기록한다. |

## 사설 NAT 합성 재현

패키지 `examples/private-nat-tgw`의 출발·목적 VPC 인벤토리, TGW 자료와 가정 파일을 선택한다. 요청 값은 `10.0.1.10:50000 → 10.1.2.10:443`이다. 요청과 반환에 사용되는 NAT 주소는 `10.0.2.30:51001`이며 역변환 후에는 원래 `10.0.1.10:50000`이 사용된다.

가정 파일의 형식은 `cloudpath-private-nat-tgw-hypothesis-v1`이다. 세 원본 지문과 요청 주소·포트, 단일 사설 NAT 식별자와 확인된 사설 IPv4, 명시적 변환 포트 및 반환 상태 가정을 요구한다. 같은 리전의 비중첩 기본 IPv4 VPC와 단일 기본 NAT 주소, 출발·NAT·TGW 부착의 별도 서브넷 조건을 적용한다. NAT의 실제 추적 상태, 중첩 CIDR, 다중 NAT 및 다른 중간장비의 조합은 별도 근거가 필요하다. 차단 이후 독립 검사를 보존한다. [AWS NAT Gateway 동작](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway.html)

## 남은 준비

- NAT·중간장비의 추가 필수 입력 조합과 실제 증거 대조 준비, AWS 관리형 Prefix List 확인.
- ELB·ECS·NLB·RDS 잔여 조합과 DNS·TLS·호스트·애플리케이션의 지원 범위에 해당하는 근거 연결, 한국어 진단 적용 범위 보완.
- 비권한 Docker와 독립 호스트 설치, Windows Native, 운영 보안·성능 재현 준비. [Phase 8 GPT 인계](PHASE_8_GPT_HANDOFF.md)에 수록한 검수와 실제 실행 승인을 각각 관리한다.

이번 패치는 오프라인 합성 검수와 사용자 적용의 준비 기준이다. 실제 AWS 호출, 서비스와 패킷 실측 및 독립 보안 검수, 출시 승인은 Phase 8에서 정한 절차를 따른다. 기존 기준선 대비 적용 시 변경한 파일만 복원하고 실패 원시 보고서를 보존한다.
