# Phase 7 H3/H4 RC31 Collector 모의 감사 ZIP 대조

RC30 사용자 WSL 적용 및 원복 검수를 확인한 기준선에서 출발한다. PROJECT_VISION 13절, SEC-006·016, CP-DEBT-006·009·016·017의 H4 입력 및 근거 표시와 관련된다.

- Workspace의 **Collector 모의 감사 ZIP 대조**에서 별도 승인·실행 절차를 거쳐 생성한 고정 합성 ZIP을 제출할 수 있다. 최대 512 KiB의 ZIP 입력을 받아 바이트의 SHA-256을 고정 기준과 대조한다. ZIP 구성원을 열거나 압축을 풀지 않고 원본 ZIP·파일명·원장·승인값을 결과나 시나리오에 포함하지 않는다.
- 성공 시 `SYNTHETIC_AUDIT_CONSISTENT_ONLY`와 증거 지문을 제공한다. 결과에서 발신자 인증 및 수신자 원장 확인은 미수행, 실제 수집은 `DENIED`, 제품 게이트는 `OPEN`이다. 시나리오 재현에는 동일한 바이트를 다시 제출한다.
- Phase 8 지문 인계 안내는 사용자 검수를 통과한 차수의 패키지와 해당 WSL 보고서 경로를 직접 사용한다.

## 고정 합성 ZIP 재현

기존 프로젝트 루트와 가상환경에서 아래 절차를 독립 Collector용으로 실행한다. 실행마다 새 비공개 디렉터리를 사용한다. 확인값은 이 실행의 표준 입력에 전달하고 공유 자료에는 보관하지 않는다.

```bash
(
  set -euo pipefail
  mock_root="$(mktemp -d)"
  python -m scripts.collector_mock_preflight run --root "$mock_root" |
    python -c 'import json, sys; print(json.load(sys.stdin)["local_confirmation"])' |
    python -m scripts.collector_mock_preflight export --root "$mock_root"
  python -m scripts.collector_mock_preflight verify --root "$mock_root"
  printf '모의 감사 ZIP %s/collector-mock-audit.zip\n' "$mock_root"
)
```

Workspace에서 위 ZIP을 선택해 수신자 검증과 지문이 일치하는지 확인한다. 사용을 마치면 비공개 디렉터리는 독립 Collector 쪽에서 정리한다.

집중 검수는 `tests/test_h3_h4_rc31_collector_workspace.py`를 사용한다. 실제 합성 내보내기, loopback 작업 응답, 변조·확장자·경로·크기·파일 역할 검사, 재현 지문 및 브라우저 스크립트의 한국어 표시를 확인한다. 운영 환경의 Collector 격리·수명 주기와 실제 AWS 수집, Windows Native 전체 흐름은 잔여 항목이다.
