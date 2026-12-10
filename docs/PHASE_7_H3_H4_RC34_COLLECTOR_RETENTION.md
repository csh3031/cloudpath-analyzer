# Phase 7 H3/H4 RC34 모의 Collector 관리 사본의 보관·폐기

RC33 사용자 WSL 검수를 통과한 관리 파일 1,063개를 기준으로 한다. PROJECT_VISION 5절·6.1절, H4-B, SEC-010·014 및 CP-DEBT-006·008·010·017과 관련된다.

## 독립 Collector에서 실행

기존 프로젝트 가상환경과 사용자가 관리하는 비관리자 Linux 로컬 파일시스템을 사용한다. 경로는 기존 preflight 명령과 동일한 비공개 0700 디렉터리다. 아래 명령의 예제는 고정 합성 입력과 새 디렉터리를 사용한다.

```bash
mock_root="$(mktemp -d)"
python -m scripts.collector_mock_preflight run --root "$mock_root"
python -m scripts.collector_mock_retention preview-store --root "$mock_root"
python -m scripts.collector_mock_retention store --root "$mock_root"
```

`store`가 묻는 확인값은 바로 앞의 `preview-store` 결과에 나온 `local_confirmation`이다. 출력의 `run_directory` 값을 아래 `run`에 넣는다. 확인값은 독립 CLI에서만 사용한다. 관리 사본은 검증된 모의 원장의 완료 증거로부터 생성한다. 저장을 명시적으로 다시 확인해 실행하면 새로운 관리 사본이 생성된다. 같은 루트에서도 감사 ZIP 내보내기는 별도 확인값으로 수행한다.

```bash
run='저장 결과의 run_directory'
python -m scripts.collector_mock_retention review --root "$mock_root" --run "$run" --now 100
python -m scripts.collector_mock_retention review --root "$mock_root" --run "$run" --now 100 --session-ended
python -m scripts.collector_mock_retention preview-delete --root "$mock_root" --run "$run" --now 100 --session-ended
python -m scripts.collector_mock_retention delete --root "$mock_root" --run "$run" --now 100 --session-ended
```

폐기 명령이 묻는 확인값은 `preview-delete`가 발급한 `local_confirmation`이다. 해당 사본의 모의 세션이 끝났고 다른 동일 UID 프로세스가 파일을 사용하거나 수정하지 않을 때 실행한다. 기본 보관은 `SESSION_ONLY`다. 기한 정책은 각 명령에 `--policy TIMED --expires-at 100`을 추가해 모의 초 단위로 지정한다. `PERSISTENT`는 폐기 적격 상태를 만들지 않는다. 사본이 사용 중이면 기한에 도달해도 검토 결과는 `WAIT_FOR_SESSION_END`다. 시각과 세션 종료는 호출자의 모의 입력이며 OS에서 자동 관측하지 않는다.

- 폐기 미리보기는 승인된 한 사본의 고정 파일·디렉터리 수를 표시한다. 확인값은 검증된 레이아웃·파일 지문·보관 정책과 기한에 결합된다. 변경되거나 추가 파일이 발견된 사본은 수동 점검 대상으로 남긴다. 중단된 폐기는 불완전 상태로 보고한다.
- 폐기 범위는 지정한 관리 사본의 논리 삭제다. 모의 원장과 독립 감사 ZIP, 다른 사본은 보존된다. 외부 복사본과 매체 소거는 미검증이다. 동시 실행하는 이 CLI 명령은 루트 단위 잠금을 사용한다. 실제 별도 UID·ACL 격리와 열린 외부 파일 핸들·재시작 복구는 별도 운영 검수 대상이다.
- 로컬 Workspace는 제출된 고정 감사 ZIP의 지문만 대조한다. 폐기 요청을 서버나 브라우저에서 전달하는 기능은 없고, 실제 AWS 및 OS 보안 실측은 기존 별도 승인 절차를 따른다.

## 검수와 H단계 진척

신규 `tests/test_h3_h4_rc34_collector_retention.py`는 완료 원장, 저장과 폐기의 다른 확인값, 루트·사본·정책·시각 경계, 잘못된 레이아웃, 동시 작업 및 폐기 도중 장애를 검증한다. WSL 전체 회귀는 적용 전후 ID와 실행 단계를 대조한다.

| 종료 점검 | RC34 근거 | 잔여 |
|---|---|---|
| H3-A 출처 공통 대조 | HCL·Plan·Inventory 관계 회귀 | 출처별 대표 경로와 필수 누락 조합 대조 |
| H3-B 다중 VPC·장비 | RC32 왕복 변환 회귀 | 추가 프로파일과 추적 근거 대조 |
| H3-B 관리형 서비스 | ALB/NLB→ECS→RDS, EKS CNI, Endpoint→S3/IAM 및 런타임 증거 회귀 | 필수 지원표와 미확정 조합 대조 |
| H4-A 대표 화면 흐름 | RC33 구조도→Workspace→원본 근거·복귀 | Phase 8 브라우저 검수 |
| H4-A 입력 교체 | 기존 이전 결과 폐기 검수 | 근거 충족 |
| H4-B 비동기 작업 | 기존 취소·만료 검수 | 근거 충족 |
| H4-B 모의 Collector 사본 | 로컬 모의 보관·만료·명시 폐기 흐름 | 실제 운영 경계·OS 격리 검수 |
| H4 인계 지문 | 확정 적용 ZIP·보고서·관리 소스 대조 | 근거 충족 |

H 종료 점검의 개발 근거는 5개, 잔여는 3개다. 기술부채 전체와 승인 절차는 기존 대장을 따른다. H단계 종료 및 Phase 8 진입은 별도 승인 사항이다.
