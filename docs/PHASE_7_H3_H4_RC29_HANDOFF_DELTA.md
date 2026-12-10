# Phase 7 H3/H4 RC29 검수 인계와 기술부채 표시

RC28 사용자 WSL 적용 PASS 및 원복 NOT_NEEDED. 통합 적용 ZIP, WSL 보고서, 사용자 적용 관리 소스 사이의 인계 조건을 보완한다. Phase 8 착수는 별도 승인 대상이다.

인계 도구는 통합 패키지의 실제 payload 해시와 기준·목표 매니페스트 차이를 비교하고, 보고서 변경 파일의 정렬된 목록이 같은지 확인한다. 이전 형식의 payload 없는 합성 증거를 계속 읽는다. 현재 RC28 보고서와 Cloud 관리 사본으로 지문 일치를 확인했다. 외부 해시, 내부 해시, 로컬 관리 소스 해시 및 보안 게이트는 계속 확인한다.

오프라인 재현은 프로젝트 루트에서 `python -m pytest -q tests/test_h3_h4_rc29_handoff_delta.py tests/test_h3_h4_phase8_handoff_preflight.py`로 실행한다. 정상 ZIP은 SOURCE_AND_ARTIFACTS_MATCH와 PENDING을 출력한다. 누락·추가·변조 payload 및 보고서 변경 목록 불일치는 실패한다. 실패의 nodeid·로그·입력 지문을 보존하고 재검수한다.

CP-DEBT-011의 제출 CNI 훅과 방향별 변환 근거는 `tests/test_h3_h4_eks_service_cni_evidence.py`가 검증한다. 적용 범위의 실제 CNI 훅·conntrack 대조는 Phase 8에서 수행한다. CP-DEBT-014는 독립 최종 검수를 기다린다. 두 항목의 진행/잔여는 정확히 `페이즈8 검수 대기`로 기재한다. 공식 상태와 청산은 별도 증거에 따르며, 구현이나 범위 대조가 남은 항목은 최신 대장에서 계속 추적한다.
