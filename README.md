# CloudPath Analyzer

[포트폴리오 다운로드](https://github.com/csh3031/cloudpath-analyzer/releases/download/v1.0.0-rc.6/CloudPath_Analyzer_Portfolio_Rev2.pdf) | [GitHub 저장소](https://github.com/csh3031/cloudpath-analyzer) | [사용자 설명서 다운로드](https://github.com/csh3031/cloudpath-analyzer/releases/download/v1.0.0-rc.6/CloudPath_Analyzer_User_Guide_KO.pdf)

**AWS 네트워크 구성을 불러와 구조와 예상 통신 경로, 차단 근거를 함께 살펴보는 로컬 분석기입니다.**

Terraform 코드에서 VPC·Subnet·Route Table·Security Group·Network ACL이 각각 올바르게 보이더라도, 하나의 요청이 어디에서 막히는지 파악하려면 리소스 사이의 관계와 정책을 함께 읽어야 합니다. CloudPath Analyzer는 이 구성을 구조도로 펼치고, 선택한 통신 시나리오의 요청·응답 경로와 판단 근거를 연결해 보여 줍니다.

현재 버전은 **[v1.0.0-rc.6 사전 릴리스](https://github.com/csh3031/cloudpath-analyzer/releases/tag/v1.0.0-rc.6)**입니다.

## 주요 기능

| 하고 싶은 일 | CloudPath에서 확인하는 내용 |
| --- | --- |
| 네트워크 구조 파악 | 리소스 소속, 라우팅 연결, 보안 정책 적용 관계를 구조도에서 탐색합니다. |
| 통신 차단 원인 찾기 | 출발지·목적지·프로토콜·포트를 선택해 예상 경로와 최초 차단 지점을 확인합니다. |
| 요청과 응답 함께 검토 | 요청 방향과 조건부 응답 방향의 경로·정책을 구분해서 살펴봅니다. |
| 서비스 연결 검토 | Peering, Transit Gateway, ELB, ECS/EKS, RDS, VPC Endpoint에 필요한 추가 구성 자료를 넣어 관련 경로를 확인합니다. |
| 권한 근거 확인 | S3와 IAM의 구성·정책 자료를 바탕으로 적용 근거와 확인이 필요한 조건을 살펴봅니다. |
| 선언과 Plan 비교 | Terraform 선언과 저장 Plan에서 확인되는 구성 값을 비교하고 차이의 근거를 확인합니다. |

## Docker로 시작하기

공개 이미지의 익명 다운로드와 실제 실행 도구의 시작·기본 화면 응답·종료를 확인했습니다. 아래 순서로 로컬에서 실행할 수 있습니다.

Linux 또는 Windows의 WSL에서 **Docker, Compose v2, Python 3.10 이상**을 준비합니다. Windows에서는 Docker Desktop의 Linux 컨테이너와 WSL 연동을 사용합니다. 제공 이미지는 `linux/amd64`입니다.

### 1. 공개 이미지 받기

```bash
docker pull --platform linux/amd64 csh3031/cloudpath-analyzer:v1.0.0-rc.6
```

[Docker Hub 저장소](https://hub.docker.com/r/csh3031/cloudpath-analyzer)에서 공개 이미지를 확인할 수 있습니다.

### 2. 실행 도구로 컨테이너 시작하기

[Docker 실행 도구 ZIP](https://github.com/csh3031/cloudpath-analyzer/releases/download/v1.0.0-rc.6/cloudpath-r6-docker-launcher.zip)을 내려받아 풀고, `CloudPath-Docker-RC6` 폴더에서 실행합니다.

```bash
sh START_DOCKER.sh --offline
```

실행 도구는 파일과 이미지 식별자를 확인한 뒤 컨테이너를 시작하고, 브라우저가 접속할 로컬 중계기를 엽니다. 이미지를 아직 받지 않았다면 `sh START_DOCKER.sh`로 다운로드부터 시작할 수도 있습니다.

### 3. 브라우저에서 분석하기

콘솔에 주소가 표시되면 **http://127.0.0.1:18080/** 을 엽니다. 먼저 포함된 합성 Terraform 예제로 화면을 확인한 뒤 분석할 파일을 선택합니다. 실행 콘솔은 사용하는 동안 열어 둡니다.

컨테이너의 외부 네트워크를 차단한 상태에서 로컬 중계기를 사용하므로, 별도의 `-p` 포트 매핑을 추가하지 않습니다.

### 4. 종료하기

실행 콘솔에서 `Ctrl+C`를 누르거나 별도 터미널에서 다음 명령을 실행합니다.

```bash
sh STOP_DOCKER.sh
```

Windows의 `START_DOCKER.cmd`와 `STOP_DOCKER.cmd`는 같은 명령을 WSL에서 실행하는 바로가기입니다. 자세한 준비·오류 해결은 실행 도구의 `DOCKER_README_KO.md`를 참고하세요.

## Windows 포터블로 실행하기

Docker 환경을 준비하지 않고 먼저 살펴보려면 [Windows x64 포터블 ZIP](https://github.com/csh3031/cloudpath-analyzer/releases/download/v1.0.0-rc.6/cloudpath-r6-windows-portable-candidate.zip)을 사용할 수 있습니다. Python과 필요한 의존성이 포함돼 있습니다.

1. ZIP 전체를 짧은 로컬 경로에 풉니다.
2. `START_CLOUDPATH.cmd`를 더블 클릭합니다.
3. 콘솔에 `[OK] CloudPath local UI`가 표시되면 **http://127.0.0.1:8001/** 을 엽니다.
4. 종료할 때 실행 콘솔에서 `Ctrl+C`를 누릅니다.

## 어떤 파일을 준비하나요?

기본 네트워크 구조와 경로는 **Terraform HCL, 저장 Plan JSON, 정규화한 Inventory JSON**을 입력으로 사용합니다. 프로젝트 ZIP에는 분석할 구성 파일만 넣습니다.

서비스별 검토에는 해당 서비스의 구성·정책·연결 관계를 설명하는 JSON이 더 필요할 수 있습니다. 예를 들어 ELB 검토에는 Listener·Target Group·규칙 자료가, ECS/EKS 검토에는 Task·Pod·Service와 네트워크 관계 자료가 사용됩니다. 필요한 파일과 입력칸은 [사용자 설명서 웹 원문](https://github.com/csh3031/cloudpath-analyzer/blob/chore/repository-cleanup-r6/docs/USER_GUIDE_KO.md)에 서비스별로 정리했습니다.

분석 파일에 자격증명, Terraform state, 비밀값을 포함하지 마세요. 처음에는 설명서의 합성 예제로 입력 방식과 결과를 확인하는 것이 좋습니다.

## 결과는 이렇게 읽습니다

| 표시하는 의미 | 읽는 방법 |
| --- | --- |
| 허용되는 경로 후보 | 입력 구성과 선택한 가정에서 필요한 조건이 충족된 것으로 예측합니다. |
| 차단 | 확인된 정책이나 경로 조건에서 통신이 막히는 근거를 보여 줍니다. |
| 미확정·자료 부족 | 판단에 필요한 입력이나 관측이 부족한 상태입니다. 추가 자료와 제한 사유를 확인합니다. |
| 조건부 응답·독립 검사 | 실제 패킷이 도착했다는 의미가 아니라, 명시한 조건에서 추가로 검토한 결과입니다. |

CloudPath의 결과는 **구성과 가정에 대한 정적 예측**입니다. 실제 패킷을 보내지 않으며, 정책상 통과하더라도 실제 애플리케이션의 응답 성공까지 보장하지는 않습니다.

## 현재 범위와 알려진 한계

현재 버전은 사용 흐름과 분석 결과를 검토할 수 있는 사전 릴리스입니다. 브라우저 동작과 여러 입력·정책 조건을 확인했으며, 다음 검증과 검토가 남아 있습니다.

- **실제 배포와 대조:** 같은 AWS 배포에서 얻은 Terraform 구성·저장 Plan·Provider 스키마·구성 목록을 함께 비교하고, 별도로 관측한 결과와 맞는지 확인하는 검증을 더 진행해야 합니다.
- **별도 PC에서의 격리:** 외부 통신과 자격증명 접근이 운영체제 수준에서 차단되는지, 독립된 사용자 PC에서 확인한 증거를 더 확보해야 합니다.
- **설치·복구와 수집 도구:** 독립 환경에서 Docker 새 설치·재시작·이전 버전 복구를 확인해야 합니다. AWS 구성 정보를 가져오는 별도 수집 도구의 최소 권한, 통신 제어, 감사 기록 검증도 남아 있습니다. 기본 로컬 분석에 실제 AWS 수집을 실행할 필요는 없습니다.
- **Linux 패키지 취약점:** 이전에 검사한 Linux Docker 후보에서는 Debian 패키지의 High 11건, Critical 0건이 기록됐습니다. 수정 가능 여부와 제품에 미치는 영향을 계속 검토해야 합니다. 이 수치는 과거 Linux 후보의 결과이며, Windows 패키지나 새 Docker Hub 이미지의 검사 결과를 나타내지 않습니다.

구조도에 표시되는 연결 관계가 모두 패킷이 통과하는 경로를 뜻하지는 않습니다. 제공하지 않은 구성이나 서비스 상태는 추측해 확정하지 않으며, 결과에서 제한과 추가 확인 조건을 표시합니다.

프로젝트 라이선스는 아직 지정하지 않았습니다. 배포물에 포함된 Python과 의존성의 기존 라이선스 문서는 보존합니다.

## 보조 자료

- [이력서용 한쪽 요약 Rev2](https://github.com/csh3031/cloudpath-analyzer/releases/download/v1.0.0-rc.6/CloudPath_Analyzer_Resume_Summary_Rev2.pdf)
- [합성 예제 ZIP](https://github.com/csh3031/cloudpath-analyzer/releases/download/v1.0.0-rc.6/cloudpath-rc6-user-guide-examples.zip)
- [최신 배포 파일 체크섬](https://github.com/csh3031/cloudpath-analyzer/releases/download/v1.0.0-rc.6/RELEASE_ASSET_SHA256SUMS_REV2.txt) · [최초 공개 파일 체크섬](https://github.com/csh3031/cloudpath-analyzer/releases/download/v1.0.0-rc.6/RELEASE_ASSET_SHA256SUMS.txt)

## 개발 기술과 문서

| 영역 | 구성 |
| --- | --- |
| 분석 엔진·로컬 서버 | Python |
| Terraform 입력 해석 | python-hcl2, Lark |
| 사용자 화면 | HTML, JavaScript, SVG |
| 실행 환경·배포 | Docker, Compose, GitHub Actions |
| 검수 | Python·JavaScript 회귀, 합성 입력, 브라우저 및 실행 환경 검토 |

[사용자 설명서 웹 원문](https://github.com/csh3031/cloudpath-analyzer/blob/chore/repository-cleanup-r6/docs/USER_GUIDE_KO.md) · [개발자 스크립트 안내](docs/SCRIPT_INDEX.md) · [설계 비전](PROJECT_VISION.md)

<details>
<summary>검증 기록과 상세 개발 문서</summary>

- [릴리스별 검증 기록](https://github.com/csh3031/cloudpath-analyzer/releases/tag/v1.0.0-rc.6)
- [새 Docker 이미지의 공개 실행 확인](https://github.com/csh3031/cloudpath-analyzer/actions/runs/49461866472)
- [지원 범위](docs/CLOUDPATH_V1_RELEASE_SCOPE.md)
- [보안 구조](docs/CLOUDPATH_SECURITY_ARCHITECTURE.md)
- [독립 환경 검수 기준](docs/CLOUDPATH_PHASE8_SECURITY_ACCEPTANCE.md)
- [개발·검수 추적 대장](docs/CLOUDPATH_TECHNICAL_DEBT.md)
- [과거 적용·인계 자료](archive/README.md)
- [원본 소스 검토용 ZIP](https://github.com/csh3031/cloudpath-analyzer/releases/download/v1.0.0-rc.6/cloudpath-r6-release-candidate.zip)

새 Docker 이미지의 익명 다운로드·실행 도구 시작·기본 화면 응답·완전 종료는 GitHub Actions 실행 환경에서 확인했습니다. 새로 만든 빈 Docker 로그인 설정을 사용했으며 로컬 이미지 캐시는 재사용할 수 있었습니다. 별도 PC 설치·복구와 운영체제 격리의 전체 검증은 위의 남은 과제로 유지합니다.

과거 문서는 작성 당시의 개발·검수 상태를 담고 있습니다. 현재 사용 방법은 위 실행 안내와 사용자 설명서를 기준으로 확인합니다.

</details>

조성훈 · 개인 프로젝트 · 요구사항과 검수 기준 주도, AI 보조 구현
