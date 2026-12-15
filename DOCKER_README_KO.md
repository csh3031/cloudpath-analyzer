# CloudPath Analyzer RC6 · Docker 실행

공개 대상 이미지는 `csh3031/cloudpath-analyzer:v1.0.0-rc.6`입니다. 이 파일은 공개 후 사용할 실행 안내이며 이미지 빌드·게시 영수증에서 최종 공개 상태를 확인합니다.

## 준비

- Linux의 Docker Engine·Compose v2 또는 Docker Desktop의 WSL 통합
- Linux 또는 WSL 안의 Python 3.10 이상. 중계기에 표준 라이브러리만 필요하며 별도 Python 패키지를 설치하지 않습니다.
- 첫 실행에서 공개 이미지를 내려받기 위한 Docker Hub 연결

이미지는 `linux/amd64`입니다. 최초 다운로드가 끝난 뒤 Analyzer 컨테이너는 `network_mode: none`으로 실행됩니다. 브라우저는 원본 R6의 호스트 루프백 중계기를 통해 접속합니다.

## 시작

ZIP 전체를 풀고 Windows에서는 `START_DOCKER.cmd`를 더블 클릭합니다. 이 버튼은 WSL 안의 시작 명령을 실행합니다. 원본 중계기는 Linux·WSL에서 사용하며, Windows Native Python으로 직접 실행하지 않습니다. Linux·WSL에서는 압축을 푼 폴더에서 실행합니다.

```bash
sh START_DOCKER.sh
```

시작 명령은 ZIP 파일 무결성을 먼저 확인하고 게시가 검증된 이미지의 고유 지문(digest)으로 내려받습니다. ZIP의 이미지 잠금 파일과 Compose에 같은 지문을 넣었으므로 이후 태그가 바뀌어도 지정된 이미지를 사용합니다. 콘솔에 로컬 주소가 표시되면 브라우저에서 **http://127.0.0.1:18080/** 을 엽니다. 이 콘솔을 사용하는 동안 열어 둡니다.

이미지가 이미 준비되어 있고 다운로드 없이 시작하려면 다음과 같이 실행합니다.

```bash
sh START_DOCKER.sh --offline
```

Windows에서는 `START_DOCKER.cmd --offline`을 사용합니다.

## 종료

시작한 콘솔에서 `Ctrl+C`를 누르면 중계기와 컨테이너를 종료합니다. 별도로 정리하려면 Windows에서 `STOP_DOCKER.cmd`, Linux·WSL에서 다음 명령을 사용합니다.

```bash
sh STOP_DOCKER.sh
```

## 실행 설정

| 항목 | 값 |
| --- | --- |
| 사용자 | `10001:10001` |
| 파일 시스템 | 읽기 전용, `/tmp` 32 MiB 제한 |
| 네트워크 | `none`, 외부 포트 매핑·호스트 경로 마운트 없음 |
| 권한 | capability 전체 제거, `no-new-privileges` |
| 자원 | 1 CPU, 300 MiB, PID 64 |
| 웹 접속 | 호스트 `127.0.0.1:18080`, 원본 루프백 중계 |

분석 결과는 입력 구성과 명시한 가정의 정적 예측입니다. 실제 AWS 조회·변경이나 패킷 송신을 수행하지 않습니다.

이번 이미지는 R6 코드를 바꾸지 않고 고정된 Linux 기반 이미지와 의존성으로 만든 **새 빌드**입니다. 새 이미지의 무결성·실행 설정·입력 처리·재시작을 확인하며, 실제 AWS 배포와의 대조, 운영체제 수준 격리와 외부 통신·자격증명 접근 차단에 관한 추가 검증을 별도로 추적합니다. 기본 Linux 이미지의 알려진 취약점도 별도 확인 대상입니다.

## 문제가 생기면

- Docker에 연결할 수 없음: Docker Desktop 또는 Docker Engine이 실행 중인지 확인합니다.
- 이미지를 찾을 수 없음: 릴리스의 공개 상태·태그를 확인합니다. 임의 이미지나 `latest`로 대체하지 않습니다.
- Python 또는 Docker를 찾을 수 없음: 실행하는 Linux·WSL 환경의 Python 3.10 이상과 Docker Compose v2를 확인합니다. Windows에서는 Docker Desktop의 해당 WSL 배포판 통합을 확인합니다.
- 포트가 사용 중: 다른 CloudPath 실행을 종료합니다. 고급 사용자는 `CLOUDPATH_PORT`를 지정한 동일 환경에서 시작하면 중계기가 컨테이너의 포트를 따릅니다.
- 무결성 또는 격리 설정 오류: 메시지를 보존하고 실행 설정을 확인합니다. 검사 우회나 네트워크 모드 변경으로 진행하지 않습니다.
