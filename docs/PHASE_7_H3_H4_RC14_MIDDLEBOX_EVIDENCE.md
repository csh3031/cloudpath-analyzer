# H3/H4 RC14 중간장비 근거 적용 후보

H3-A/H3-B, CP-PRED-02·04 및 CP-DEBT-002·003·007·016을 대상으로 한다. 기준은 사용자 WSL에서 확인한 RC13 관리 파일 1,021개다. 복원한 RC14 초안의 중간장비 소속 검사와 독립 후속 라우트에 장비 설정 근거를 연결했다.

## 사용 방법

경로 Workspace에서 Transit Gateway TCP 분석을 선택하고 기존 세 필수 JSON과 선택 파일 **중간장비 방향별 설정 근거 JSON**을 첨부한다. 입력 형식은 `cloudpath-middlebox-evidence-v1`이다.

| 필드 | 값 |
|---|---|
| `format` | `cloudpath-middlebox-evidence-v1` |
| `input_sha256` | `source_file`, `destination_file`, `tgw_file`, `source_prefix_list`, `destination_prefix_list`, `sg_reference`, `private_nat`의 원본 바이트 SHA-256. 생략한 선택 파일은 64자리 0 |
| `flow` | 원래 요청의 `source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`(`tcp`) |
| `checks` | 1~16개 검사 행. 각 행은 `direction`(`request`/`response`), `layer`(`source`/`destination`), `eni_id`, `source_dest_check`, `os_forwarding`, `policy_allows_flow`를 포함 |

`source`는 해당 방향의 출발 서브넷 라우팅 단계이며 `destination`은 해당 방향의 도착 TGW 부착 서브넷 라우팅 단계다. 검사 행의 마지막 세 값은 각각 AWS 출발지·목적지 검사 활성, OS 전달 활성, 해당 방향 흐름의 호스트 정책 허용을 나타낸다. 값은 `true`, `false`, `null` 중 하나다. 같은 단계에 제출한 행의 ENI나 확정 값이 충돌하면 미확정으로 표시한다. 원본 지문이나 흐름이 달라져도 미확정이다.

장비 조건을 충족하면 독립 검사의 조건부 후보로, 제출 값에 차단 근거가 있으면 차단 후보로 표시한다. 이후 서브넷 라우팅은 기존 VPC 라우트 선택기를 재사용한다. 기존 요청·응답 판정과 최초 중단점은 유지한다. 후속 라우트·호스트 설정은 사용자가 제출한 정적 근거다. 장비 내부 전달이나 종단 성공의 실측은 별도다.

## 잔여 범위 및 검수

- 다중 장비 연쇄, 장비 ENI의 유효 SG/NACL 및 변환 후 튜플과 반환 경로의 결합, Endpoint 전달과 추가 TGW 부착 및 관리형 서비스 연결은 잔여 구현으로 추적한다.
- `tests/test_h3_h4_rc14_middlebox_continuation.py`는 왕복 및 최초 중단점, 후속 blackhole, 불일치·충돌·누락·형식 한계, 원본 불변, Workspace 및 업로드 계약을 검증한다.
- Analyzer의 로컬·오프라인 경계와 기존 보안 승인 상태를 유지한다. 적용은 RC13 기준 지문 확인 후 분리 검수하고, 적용 이후 실패 시 변경 파일을 복원한다. 사용자 보고서 확인 전 공식 기준선은 RC13이다.
