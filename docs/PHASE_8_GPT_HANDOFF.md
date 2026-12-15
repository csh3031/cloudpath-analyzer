# CloudPath Analyzer Phase 8 인계

Phase 7 H3/H4 구현 후보의 사용자 검수와 종료 승인을 확인한 후 Phase 8 담당 GPT가 이 문서를 사용한다. 개발용 합성·회귀 근거는 재현에 사용한다. Phase 8 실제 검수, 실제 AWS 읽기 전용 조회, 정식 출시는 각 승인 조건을 따른다.

## GPT 첫 작업

1. 사용자 승인된 H3/H4 적용 차수, 목표 관리 매니페스트 SHA-256, 사용자 WSL 보고서 SHA-256 및 실제 Git HEAD를 요청 자료와 대조한다. Git HEAD와 적용 후 관리 파일 지문을 각각 기록한다. 승인·회귀·릴리스 상태의 기준은 사용자와 원본 증거다.
2. [AGENTS.md](../AGENTS.md), [PROJECT_VISION.md](../PROJECT_VISION.md), [V1 출시 범위](CLOUDPATH_V1_RELEASE_SCOPE.md), [개발 게이트](CLOUDPATH_V1_DEVELOPMENT_GATES.md), [기술부채 원본 17개](CLOUDPATH_TECHNICAL_DEBT.md), [보안 아키텍처](CLOUDPATH_SECURITY_ARCHITECTURE.md), [Phase 8 보안 검수](CLOUDPATH_PHASE8_SECURITY_ACCEPTANCE.md), [사용자 독립 검수](CLOUDPATH_USER_SECURITY_VERIFICATION.md)를 검토한다. 모든 판단 근거와 결과를 한국어로 보고한다.
3. 실제 검수에 사용할 운영체제·버전, 합성 fixture 또는 승인 대상, 가용 독립 호스트와 전용 브라우저 프로필을 확인한다. 필수 미구현 결함, 누락 근거 또는 이전 단계 실패가 발견되면 해당 항목을 기록하고 수정·재검수한다. 출시 범위나 보안 계약 변경은 기존 승인 절차를 따른다.
4. 분석기는 로컬 단일 사용자 및 loopback으로 운영한다. 외부 통신, 자격 증명 접근, 실제 패킷 송신과 공급자 실행을 금지한다. 독립 Collector의 실제 AWS 사용은 모의 선행 검수와 명시 사용자 승인이 확보된 범위에서만 최소 권한·읽기 전용으로 진행한다.

## 오프라인 지문 대조

아래 명령은 사용자 WSL의 확정 적용 차수를 기준으로 실행한다. 그 차수의 적용 ZIP과 같은 실행에서 회수한 보고서 ZIP의 절대 경로, 검수 시 각각 확인한 SHA-256을 입력한다. 기존 `.venv`를 사용한다.

```bash
bash <<'WSL'
set -euo pipefail
repo="$HOME/cloudpath-analyzer"
qa="$HOME/cloudpath-qa-evidence"
IFS= read -r -p '확정 적용 ZIP 절대 경로 입력 ' package </dev/tty
IFS= read -r -p '같은 차수의 WSL 보고서 ZIP 절대 경로 입력 ' report </dev/tty
IFS= read -r -p '확인한 적용 ZIP SHA-256 입력 ' package_sha </dev/tty
IFS= read -r -p '확인한 WSL 보고서 SHA-256 입력 ' report_sha </dev/tty
out="$(mktemp "$qa/cloudpath-phase8-handoff.XXXXXX.json")"
"$repo/.venv/bin/python" "$repo/scripts/phase8_handoff_preflight.py" \
  --root "$repo" --package "$package" --package-sha256 "$package_sha" \
  --report "$report" --report-sha256 "$report_sha" | tee "$out"
printf '인계 요약 파일 %s\n' "$out"
cp -- "$out" /mnt/c/Users/soldesk/Downloads/
WSL
```

외부·내부 ZIP SHA-256, 적용 보고서의 두 매니페스트, 적용된 관리 파일 지문이 모두 일치하면 `SOURCE_AND_ARTIFACTS_MATCH`가 출력된다. 도구는 입력 파일을 읽고 해시를 대조한다. 기본 출력에서 로컬 경로, Git URL, 자격 증명, 사용자 원시 증거는 제외한다. 원본을 정리하거나 압축을 풀거나 검수 코드·서비스를 실행하지 않는다. `8-A~E`, `S8-01~09`, `SEC-UV-01~04` 기본 상태는 `NOT_PERFORMED`이며 승인 상태는 `PENDING`이다. 기존 적용 도구의 테스트 ID·실행 단계 검수와 별도의 독립 관측은 각각의 원본 증거를 보관한다.

## 8-A~E 검수 착수 기록

| 단계 | 준비와 기존 실행 경로 | 합격 근거 |
|---|---|---|
| 8-A AWS 비교 | 제품이 지원하는 동일 논리 HCL·Plan·Inventory 모델을 고정하고 독립 Collector 모의 게이트를 먼저 확인한다. 사용자 승인된 실제 읽기 전용 비교 전에 수집 범위·철회·만료·정지 기준을 확정한다. | 입력 지문, 수집 범위·시각·누락 상태, 요청/응답 정상·차단·미확정 기대값과 대조, 독립 보안 관측 |
| 8-B Windows Native | 전용 브라우저로 초기 입력부터 교체·복구, 편집·저장·복원, 요청·응답, 최초 중단·조건부·독립 근거와 원본 JSON을 검증한다. 실제 브라우저 버전과 transport-v3 기록을 확보한다. | 실행마다 입력·화면·원시 result의 일치, 전송 누락·오류 0, 불가 시 독립 loopback probe와 실패 증거 보존 |
| 8-C 운영·보안 | 권한 있는 독립 환경과 합성 데이터를 사용한다. 테스트 규모, 시간·메모리 한도, 취소·동시 입력 조건은 실측 전에 확정한다. | 실제 프로세스별 통신·권한·출력과 양성 대조, 로컬 기동·종료·오류 복구, 부하 상태와 정해진 한도 대조 |
| 8-D Docker | Dockerfile/Compose, 비관리자, 로컬 바인딩, 의존성 고정, 이미지 지문, SBOM·검토 절차를 준비하고 기능·권한·격리 조건을 확인한다. | 고정 이미지 지문 및 설치 로그, native/Docker 보안·오프라인 기능 일치, 기능·보안 실패 없음 |
| 8-E 독립 호스트·출시 | 독립 호스트에서 문서만으로 설치·기동·정지·재시작·적용 취소를 재현하고 기존 전체 회귀 및 8-A~D 증거를 재대조한다. | 독립 재현 기록, 모든 출시 게이트와 기술부채 17개 청산 증거, 사용자 최종 승인 |

모든 실제 검수는 단계/항목 ID, 버전 및 자료 해시, 실행 일시와 환경, 기대값·실제값, 증거 수집 범위와 누락, 원시 로그 보관 위치, 실패/복구/재검수 상태를 기록한다. 다른 사람이 받은 증거로 재현할 수 있도록 원본 보관과 공유용 정제를 각각 수행한다.

## 기존 오프라인 진입점

아래 명령은 합성 입력을 사용한다. Phase 8 독립 측정 환경에서 실제 검수 실행 계획을 먼저 확정한다.

```bash
cd "$HOME/cloudpath-analyzer"
source .venv/bin/activate
python scripts/serve_cloudpath.py --terraform samples/terraform/session_demo.tf
```

현재 제품의 로컬 주소는 `http://localhost:8001/`이다. 구조도, Packet Trace 및 `/workspace`가 각각 있는지 확인한다. 지원 HCL·Plan은 같은 웹 입력으로 교체하고, 컨테이너 설치 및 실행 명령은 8-D에서 승인한 패키지 기준으로 기록한다.

```bash
cd "$HOME/cloudpath-analyzer"
source .venv/bin/activate
python -m pytest -q tests/test_h3_h4_workspace.py tests/test_h3_h4_topology_plan_layout.py \
  tests/test_h3_h4_trace_korean_summary.py tests/test_browser_transport_gate.py
node --test --test-reporter=tap tests/*.test.cjs
```

위 명령에서는 기존 검수의 종료 코드, 합격 수 및 각 테스트 ID를 확인할 수 있다. 전체 적용 전후 ID와 setup/call/teardown 대조 및 실제 HCL 9개·Terraform 고정 표현식 14개는 기존 H3/H4 통합 적용 ZIP과 WSL 보고서를 사용한다. Windows 원시 브라우저와 운영 환경의 독립 증거가 확보된 항목에 한하여 해당 Phase 8 승인 절차를 진행한다.

## Collector 모의 감사 근거

[RC31 재현 절차](PHASE_7_H3_H4_RC31_COLLECTOR_WORKSPACE.md)를 사용해 독립 Collector의 고정 합성 감사 ZIP을 생성하고 수신자 검증과 Workspace 대조 결과를 함께 기록한다. 두 결과의 ZIP SHA-256이 일치해야 한다. 발신자 인증·원장 검증·실제 AWS 수집·보안 실측은 각 항목의 승인과 독립 증거가 필요하다.

## 공유 자료

사용자가 공유를 승인한 적용 ZIP 및 외부 해시, 자동 검수 ZIP과 정제한 보고서, 위 도구가 만든 인계 JSON, 승인된 Git HEAD, Phase 8 검수·보안 원문, 미청산 기술부채와 재현 경로를 전달한다. 사용자 원본 Plan/Inventory, 실제 자격 증명, 원시 민감 로그의 전달은 기존 보안 계약을 따른다.
