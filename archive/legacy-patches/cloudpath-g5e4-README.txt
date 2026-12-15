CloudPath G5e.4 — 통합 회귀 및 문서 마감 후보
1. ZIP 내 파일들을 WSL ~/cloudpath-analyzer 에 복사. 기존 .venv 활성화.
2. sha256sum -c SHA256SUMS
3. python -B cloudpath_run_logged.py ./cloudpath_phase7g5e4_apply.sh
4. [REPORT] 경로의 ZIP을 검토 후 전달. 실패해도 ZIP 전달. 제품 패치 실패 시 기존 롤백 적용; 강제 종료/전원 장애 시에는 백업 및 SHA 확인 필요.
5. (선택) 제품 적용 성공 후 bash cloudpath_g5e4_closeout.sh (offline export). --sync-git 은 원격 동기화 명시 승인 시에만 사용.
이 패치는 MD/JSON 두 파일만 변경. 목표 2661 Python / 171 JS / 5 topology / 522 SHA. 기존 G5e.3 QA 보고서 유지, 신규 브라우저 실측은 하지 않음. G5E3-UI-ACCEPTANCE OPEN, 8-B 필수 검수. RTM OPEN 129, AWS/S8 미실시, 전면 수동 대체 및 출시 미승인 유지.
로그 도구는 별도 개발 도구로 관리. 기존 패치의 전체 stdout/stderr 합본을 로컬 저장, 요약만 콘솔에 출력. 원본 로그 공유 전 민감정보 검토. 자동 전송 없음. 로그 파일은 명령의 자체 판정/exit 기록이지 독립적인 기능 또는 보안 인증이 아님. 다른 비대화형 .sh 패치에도 사용 가능.
