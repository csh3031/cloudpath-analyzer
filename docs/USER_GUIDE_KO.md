# CloudPath Analyzer 사용 설명서

**대상 버전: v1.0.0-rc.6 사전 릴리스 · 문서 기준: 2026-12-15 한국시간**

CloudPath Analyzer는 사용자가 선택한 Terraform 구성·Plan JSON·AWS 구성 정보 파일을 읽어 구조도를 그리고, 통신 경로와 정책 근거를 로컬에서 분석하는 도구입니다. 실제 패킷을 보내거나 AWS 설정을 변경하지 않습니다. 분석 결과는 **제출한 자료와 사용자가 명시한 가정에 대한 판정**입니다.

처음에는 기본 구조도를 실행한 뒤, 아래의 Peering 또는 Kubernetes 예제를 그대로 따라 해 보세요. 자신의 구성에 적용할 때는 파일 이름만 바꾸는 대신, 필요한 정보가 같은 VPC·클러스터·수집 시점에 속하는지 확인해야 합니다.

- 공개 버전: [GitHub v1.0.0-rc.6](https://github.com/csh3031/cloudpath-analyzer/releases/tag/v1.0.0-rc.6)
- 프로젝트: [CloudPath Analyzer](https://github.com/csh3031/cloudpath-analyzer)
- 상세 실행 환경과 검증 범위는 [19. 사용 범위와 남은 검증](#19-사용-범위와-남은-검증)을 참고하세요.

## 목차

1. [Docker에서 시작하기](#1-docker에서-시작하기)
2. [Windows 포터블로 시작하기](#2-windows-포터블로-시작하기)
3. [내 파일을 준비하는 방법](#3-내-파일을-준비하는-방법)
4. [구조도와 기본 통신 분석](#4-구조도와-기본-통신-분석)
5. [기능 선택 지도](#5-기능-선택-지도)
6. [VPC Peering](#6-vpc-peering)
7. [Transit Gateway](#7-transit-gateway)
8. [ALB와 NLB](#8-alb와-nlb)
9. [ECS와 Kubernetes/EKS](#9-ecs와-kuberneteseks)
10. [RDS](#10-rds)
11. [VPC Endpoint](#11-vpc-endpoint)
12. [S3 정책과 접근 경로](#12-s3-정책과-접근-경로)
13. [Terraform의 서비스·Kubernetes 선언 검사](#13-terraform의-서비스kubernetes-선언-검사)
14. [HCL·Plan·AWS 구성 정보 비교](#14-hclplanaws-구성-정보-비교)
15. [Terraform IAM 정책 분석](#15-terraform-iam-정책-분석)
16. [IAM 구성 조회와 가상 변경](#16-iam-구성-조회와-가상-변경)
17. [시나리오 저장과 고급 작업 화면](#17-시나리오-저장과-고급-작업-화면)
18. [오류·UNKNOWN 해결 순서](#18-오류unknown-해결-순서)
19. [사용 범위와 남은 검증](#19-사용-범위와-남은-검증)
20. [예제 파일 목록과 근거](#20-예제-파일-목록과-근거)

## 1. Docker에서 시작하기

<!-- DOCKER_PUBLICATION_STATUS_START -->
**Docker Hub에 `v1.0.0-rc.6` 이미지가 공개되어 있습니다.** 로그인 없이 고정 이미지 지문으로 받은 이미지와, 새 폴더에 풀어 낸 실행 패키지의 기본 실행을 확인했습니다. 구조도와 상태 조회가 정상 응답했고, STOP 명령 후 실행 프로그램의 정상 종료·컨테이너 제거·로컬 접속 포트 종료까지 확인했습니다. 검증 범위는 19장에 설명합니다. [Docker Hub에서 이미지 보기](https://hub.docker.com/r/csh3031/cloudpath-analyzer)
<!-- DOCKER_PUBLICATION_STATUS_END -->

Docker 실행은 Linux 또는 WSL을 대상으로 합니다. Windows에서 제공되는 `.cmd` 파일도 WSL에 연결하여 실행합니다.

| 준비물 | 내용 |
|---|---|
| 운영체제 | Linux 또는 Windows의 WSL |
| Python | 해당 Linux/WSL 환경의 Python 3.10 이상. 중계 프로그램은 표준 라이브러리를 사용합니다. |
| Docker | Docker Engine과 Compose v2, 또는 WSL 통합이 설정된 Docker Desktop |
| 이미지 플랫폼 | `linux/amd64` |
| 브라우저 | 호스트의 일반 웹 브라우저 |
| 이미지 | `csh3031/cloudpath-analyzer:v1.0.0-rc.6` — 실행 패키지에 기록된 고정 digest 기준 |
| 접속 주소 | `http://127.0.0.1:18080/` |

### 1.1 이미지를 받고 컨테이너 시작하기

다음 명령은 Docker Hub에 공개된 `linux/amd64` 이미지를 받습니다.

```bash
docker pull --platform linux/amd64 csh3031/cloudpath-analyzer:v1.0.0-rc.6
```

릴리스의 `cloudpath-r6-docker-launcher.zip`을 새 폴더에 풉니다. 실행 패키지는 파일 무결성과 Compose 파일을 확인하고, 해당 릴리스에 고정된 이미지 digest를 사용합니다. 태그로 이미지를 받았더라도 실행 대상은 고정된 이미지와 일치해야 합니다.

실행 패키지를 푼 폴더에서 Linux/WSL은 아래 명령으로 시작합니다. Windows는 `START_DOCKER.cmd`와 `STOP_DOCKER.cmd`를 사용합니다. 최초 이미지를 받는 과정에는 인터넷 연결이 필요하며, 분석 컨테이너는 네트워크가 없는 상태에서 실행하고 호스트의 루프백 중계로 브라우저 요청을 전달하는 구성을 사용합니다. 메모리 제한은 300MiB입니다.

```bash
sh START_DOCKER.sh --offline
# 브라우저: http://127.0.0.1:18080/
```

위의 `--offline`은 앞서 받은 고정 이미지를 로컬에서 사용하고 시작 과정의 `docker pull`을 생략하는 옵션입니다. 시작 스크립트가 이미지 다운로드도 함께 하게 하려면 옵션 없이 실행할 수 있습니다.

```bash
sh START_DOCKER.sh
```

종료할 때는 같은 폴더에서 다음 명령을 사용합니다.

```bash
sh STOP_DOCKER.sh
```

컨테이너의 웹 서버를 일반적인 `-p` 방식으로 바로 노출하는 대신, 제공된 실행 패키지의 네트워크 없는 컨테이너와 로컬 중계를 함께 사용합니다. 호스트의 일반 브라우저로 파일을 선택하므로 분석 자료를 이미지에 복사할 필요가 없습니다.

### 1.2 첫 예제는 세 가지 중 하나만 선택하세요

기본 실행에는 별도 파일이 필요 없습니다. 브라우저를 열어 기본 구조도를 본 뒤, 필요하면 `cloudpath-rc6-user-guide-examples.zip`을 풀어 아래 한 가지를 따라 합니다.

| 먼저 해 볼 일 | 선택할 파일 | 다음 단계 |
|---|---|---|
| 기본 통신 | 기본으로 열린 구조도 | 4장의 Packet Trace |
| 두 VPC 연결 | `examples/aws/phase7_demo/peering_source_policy_candidate.json`, `peering_destination_policy_candidate.json`, `peering_connections.json` | 6장의 세 파일 입력과 주소/포트 |
| Pod 사이 통신 | `examples/aws/phase7_demo/eks_pod_inventory.json`, `eks_policy_pods.json`, `eks_network_policy_evidence.json` | 9.2의 namespace/Pod/포트 |

설명서에서 **`A/파일명`은 `examples/aws/phase7_demo/파일명`**을 줄여 쓴 것입니다. 나머지 예제는 필요한 기능을 사용할 때 카탈로그에서 찾으면 됩니다.

자격증명 폴더, 홈 디렉터리 전체, Docker 소켓을 컨테이너에 임의로 추가 마운트하지 마세요. 분석 파일은 브라우저에서 선택합니다. 이미지 설치·재시작·이전 버전 복구에 관한 확정 절차와 확인 결과는 실행 패키지의 README를 함께 보세요.

## 2. Windows 포터블로 시작하기

### 2.1 가장 빠른 실행

1. 릴리스 페이지에서 `cloudpath-r6-windows-portable-candidate.zip`을 받습니다.
2. ZIP 전체를 쓰기 가능한 새 폴더에 풉니다. ZIP 내부에서 실행하거나 `runtime`, `app` 폴더를 따로 옮기지 마세요.
3. `START_CLOUDPATH.cmd`를 실행합니다. 포함된 파일의 무결성을 검사한 뒤 서버를 시작합니다.
4. 브라우저에서 `http://127.0.0.1:8001/`을 엽니다. 기본 예제 구조도가 표시됩니다.
5. 끝낼 때 서버 창에서 `Ctrl+C`를 누릅니다.

이 Windows 패키지는 Python과 고정 버전 의존성을 포함합니다. 별도의 Python·Node·Chrome 자동화 도구 설치는 필요하지 않습니다. 인터넷 연결이나 AWS 계정 로그인도 분석에 필요하지 않습니다. 패키지 이름의 `candidate`는 현재 공개 버전이 사전 릴리스임을 나타냅니다.

패키지에는 기본 예제 `app/samples/terraform/session_demo.tf`가 들어 있습니다. Peering·EKS·RDS 등 추가 입력 예제는 이 설명서와 함께 제공되는 **`cloudpath-rc6-user-guide-examples.zip`**에서 선택합니다. 해당 ZIP을 풀어 `examples` 폴더를 찾으세요. 아래에서 `A/파일명`으로 표시하는 파일은 `examples/aws/phase7_demo/파일명`입니다.

### 2.2 8001 포트가 이미 사용 중일 때

패키지 루트에서 PowerShell을 열고 다음과 같이 검사합니다.

```powershell
& .\runtime\python\python.exe -I -B .\verify_package.py
```

검사가 성공한 뒤 다른 포트로 시작합니다.

```powershell
& .\runtime\python\python.exe -I -B .\app\scripts\serve_cloudpath.py --port 18080
```

브라우저 주소도 `http://127.0.0.1:18080/`으로 바꿉니다. 검사가 실패하면 그 상태로 실행하지 말고 원본 ZIP을 새 폴더에 다시 풉니다. 자신의 분석 입력과 결과 파일은 별도 폴더에 두면 패키지를 교체할 때 보존하기 쉽습니다.

### 2.3 소스 환경이 이미 준비된 경우

고정 의존성이 준비된 Python 환경에서 저장소 루트를 기준으로 실행합니다.

```bash
python -B scripts/serve_cloudpath.py --port 8001
```

소스용 실행은 개발 환경을 이미 갖춘 사용자를 위한 방법입니다. WSL이나 Docker를 사용하지 않는 Windows 사용자는 포터블 패키지를 이용할 수 있습니다. 저장소의 과거 Bash 검수·패치 스크립트는 앱을 시작하기 위해 실행할 필요가 없습니다.

## 3. 내 파일을 준비하는 방법

### 3.1 세 가지 입력은 서로 다른 사실을 나타냅니다

| 입력 | 뜻 | 이 입력만으로 알 수 없는 것 |
|---|---|---|
| Terraform HCL `.tf`와 `.tfvars` | 작성한 구성의 선언 | 실제로 배포되었는지, 현재 어떤 IP·상태인지 |
| Terraform Plan JSON | 제출된 계획에서 확인할 수 있는 값 | 계획이 적용되었는지, 적용 후 환경이 그대로인지 |
| AWS 구성 정보 JSON | 파일이 기록한 시점의 구성 | 지금도 같은지, 실제 패킷·인증·서비스 요청이 성공하는지 |

CloudPath는 Terraform이나 AWS Provider를 실행하지 않습니다. Plan JSON과 Terraform Provider 리소스 스키마는 이미 보유한 파일을 선택합니다. 원격 Terraform Module을 내려받거나 AWS에서 빠진 자료를 자동으로 조회하지 않습니다.

가상 IP·완전성·직접 경로 가정은 별도 조건입니다. 선언이나 계획에서 부족한 사실을 가정으로 채웠다면 결과도 그 조건에 의존합니다. 화면의 `DECLARED`, `PLANNED`, `OBSERVED`, `HYPOTHETICAL` 표시는 이 출처를 구별합니다. 예제 파일의 `OBSERVED`는 데이터 형식을 연습하기 위한 합성 표시이며 실제 AWS 실측 자료가 아닙니다.

### 3.2 AWS 구성 정보와 서비스 보조 파일

기본 AWS 입력은 `format: "cloudpath-aws-inventory-v1"` 형태의 JSON입니다. VPC·Subnet·Route Table·Security Group·Network ACL·EC2·ENI 등 분석에 필요한 목록을 담습니다. Peering, EKS, RDS처럼 이 목록에 없는 근거는 **해당 기능의 별도 칸에** 추가합니다.

예를 들어 EKS 직접 통신에는 AWS VPC 구성 정보, Pod와 ENI의 연결 정보, NetworkPolicy와 적용 범위가 각각 필요합니다. `kubectl get pods -o json` 결과 하나를 Pod 근거 칸에 그대로 넣는 방식과는 다릅니다. ALB도 Load Balancer 목록 하나만으로 Listener·Rule·Target Health·노드 경로를 모두 설명할 수 없습니다.

보조 JSON에는 `format` 또는 `schema`, `collected_at`, 원본 입력 식별자, 수집 완전성 등의 필드가 있을 수 있습니다. 파일마다 형식이 다르므로 [기능별 예제 파일 표](#20-예제-파일-목록과-근거)와 원본 예제를 함께 보세요. 지원하는 필드만 가진 정규화된 파일이 필요하며, 일반 AWS CLI 응답 전체를 아무 칸에나 넣을 수 있는 방식은 아닙니다.

**자신의 자료로 바꿀 때 지킬 순서**는 다음과 같습니다.

1. 먼저 같은 기능의 합성 예제로 입력 순서와 결과를 익힙니다.
2. 승인된 절차로 이미 확보한 구성 정보 파일을 준비합니다. 이 설명서는 실제 AWS 조회나 자격증명 입력을 요구하지 않습니다.
3. 한 분석에 넣는 파일이 같은 계정·Region·VPC·클러스터·시점의 자료인지 대조합니다.
4. 각 파일을 정해진 칸에 선택하고, 실제 자료에 존재하는 리소스 ID·주소·포트를 입력합니다.
5. 입력 식별자 불일치가 나면 서로 연결된 자료 세트를 다시 준비합니다. 검사를 통과시키기 위해 해시나 `complete` 값을 임의로 바꾸지 않습니다.

현재 공개 앱은 서비스 보조 파일을 모두 자동 제작하는 수집 마법사를 제공하지 않습니다. AWS 구성 정보를 읽는 별도 수집 도구와 Analyzer는 역할이 다릅니다. 필요한 자료가 아직 없다면 구성 조회까지만 하거나 해당 결과를 `UNKNOWN`으로 남기는 것이 올바른 사용입니다.

### 3.3 HCL과 ZIP 입력 규칙

- 단일 디렉터리: 같은 루트의 `.tf` 파일들을 함께 선택하고, 필요하면 `.tfvars` 한 개를 추가합니다.
- 로컬 모듈 포함: 프로젝트를 ZIP 한 개로 묶고, ZIP 안의 실행 루트와 사용할 `.tfvars` 상대 경로를 지정합니다. ZIP 루트가 실행 루트이면 `.`을 사용합니다.
- `root` 예: `environments/dev`, `tfvars` 예: `environments/dev/dev.tfvars`. 실제 ZIP 경로와 정확히 맞아야 합니다.
- 로컬 `./` 또는 `../` 모듈은 ZIP 내부의 허용된 범위에서 분석합니다. Git·HTTP·Registry 모듈을 외부에서 받지 않습니다.
- Plan JSON과 AWS 구성 정보 JSON은 각각 단독 입력으로 선택합니다. HCL 파일과 섞어 한 구성 입력으로 넣지 않습니다.
- UTF-8 파일을 사용합니다. Terraform State, `.tf.json`, override 파일, `.terraform`·`.git` 폴더와 키 파일은 분석용 업로드에서 제외합니다.

주요 한도는 일반 입력 5MiB, 루트 파일 50개, 리소스 300개입니다. ZIP은 압축 파일 5MiB, 항목 500개, 전체 펼친 크기 20MiB의 제한이 있고, 분석 가능한 소스 파일은 200개·합계 5MiB 이내입니다. 한도 초과는 파일을 무작정 나누기보다 분석할 루트와 관련 모듈만 남겨 해결하세요. 별도 서비스 도구도 선택 파일의 합계 제한을 검사합니다.

### 3.4 데이터 취급

입력에 접근 키, 비밀 키, 세션 토큰, 인증서 개인 키를 넣지 마세요. Plan과 구성 정보에는 계정 ID·IP·리소스 이름·태그·정책이 들어갈 수 있습니다. 민감한 입력·결과를 이슈나 공개 저장소에 그대로 첨부하지 마세요. 오류를 공유할 때는 개인 자료를 대신할 최소 합성 예제, 버전, 사용한 기능, 오류 문구를 준비하면 됩니다.

## 4. 구조도와 기본 통신 분석

### 4.1 구조도를 바꾸기

1. 첫 화면에서 **인프라 구성 입력 · 구조도 교체**를 엽니다.
2. HCL 파일, 프로젝트 ZIP, Plan JSON, AWS 구성 정보 JSON 중 하나의 입력 세트를 선택합니다.
3. ZIP이면 실행 루트와 변수 파일을 지정합니다.
4. 불러오기가 성공하면 입력 종류·출처·경고를 확인합니다.
5. VPC·Subnet·리소스 관계를 살펴보고 필요한 항목을 펼칩니다. SG·NACL·Route Table 정보를 선택해 구성 근거를 확인합니다.

구조도에 선이 연결되었다고 통신이 허용된 것은 아닙니다. 구성 관계를 그린 선과 Packet Trace가 검사하는 통신 경로는 다릅니다. 리소스를 이동하고 접거나 펼친 화면 배치는 브라우저에서 사용할 수 있으며, 입력 식별자에 따라 구별됩니다.

<!-- SCREENSHOTS: upload -->

**그림 1. 내 구성 파일을 넣는 칸 찾기**

![그림 1. 내 구성 파일을 넣는 칸 찾기](images/user-guide/01-upload-input.png)

- **어디에서:** 첫 화면의 **인프라 구성 입력 · 구조도 교체**입니다. Packet Trace의 결과 JSON 추가 칸과 구별합니다.
- **무엇을 넣나요:** 프로젝트 ZIP 또는 루트 `.tf`, 필요한 `.tfvars`, Plan/Inventory JSON 중 지원되는 한 세트를 선택합니다.
- **무엇을 확인하나요:** **구성 분석 및 교체**가 성공하면 입력 정보와 구조도가 바뀝니다. 실제 AWS 배포·변경을 실행하는 버튼이 아닙니다.
- **화면 범위:** Linux GitHub Actions 환경에서 원본 R6 앱을 연 실제 합성 예제 화면입니다.

| 화면의 입력칸 / 버튼 | 따라 하기 값 또는 역할 |
|---|---|
| 구성 입력 파일 | 프로젝트 ZIP / .tf / .tfvars / Plan / Inventory |
| ZIP 루트 경로 | ZIP에 여러 .tf 디렉터리가 있으면 실행할 폴더 |
| ZIP 내 선택적 tfvars 경로 | ZIP 내부 변수 파일이 필요한 경우에만 지정 |
| 구성 분석 및 교체 | 선택한 입력으로 현재 구조도를 교체 |

**그림 2. 전체 구성 관계를 먼저 보고 필요한 부분으로 이동하기**

![그림 2. 전체 구성 관계를 먼저 보고 필요한 부분으로 이동하기](images/user-guide/topology-session-topology.zip.png)

- **어디에서:** 첫 화면의 **가상 네트워크 구성도**입니다. VPC 안의 두 Subnet과 EC2, SG, NACL, Route Table을 확인합니다.
- **무엇을 넣나요:** 기본 합성 구성 또는 불러오기가 완료된 HCL/프로젝트 ZIP/Plan을 사용합니다. 화면의 a·b 인스턴스는 예제 리소스입니다.
- **무엇을 확인하나요:** 상자 배치는 소속 관계이고, 정책 참조선은 구성 관계입니다. 선이 연결되었다는 이유만으로 통신 허용으로 해석하지 않습니다.
- **화면 범위:** Windows R6 합성 예제의 전체 구성 관계를 보여 주는 개요입니다. 다음 그림은 Linux에서 같은 기본 구성의 Subnet b 쪽을 확대한 화면입니다.

**그림 3. Subnet b와 SG b를 100%에서 읽기**

![그림 3. Subnet b와 SG b를 100%에서 읽기](images/user-guide/02-topology-100pct.png)

- **어디에서:** 앞 그림의 **가상 네트워크 구성도**를 100%로 확대한 뒤 Subnet b 쪽으로 이동한 부분 화면입니다.
- **무엇을 넣나요:** 기본 `session_demo.tf` 합성 예제의 구성 관계입니다. 자신의 파일을 선택했다면 입력 정보와 리소스 이름부터 확인합니다.
- **무엇을 확인하나요:** Subnet b 안의 Instance b와 옆에 놓인 SG b 참조를 구별합니다. SG가 Subnet 전체에 적용된다는 뜻이 아니며, 리소스를 선택해 실제 적용 관계를 확인합니다.
- **화면 범위:** Linux에서 연 원본 R6 UI입니다. 전체 구조도가 아닌 Subnet b·Instance b·SG b 부분을 확대했습니다.

<!-- END_SCREENSHOTS -->

### 4.2 새 통신 시나리오

**Packet Trace → 새 통신 시나리오 분석**에서 출발지·목적지와 TCP/UDP 포트를 지정합니다. 기본 입력 예는 출발지 포트 `49152`, 목적지 포트 `443`입니다. 실제 목적에 맞춰 바꾸세요.

화면에 나타나는 SG·NACL·라우팅 완전성, 직접 사설 경로, 추적된 응답, 수정하지 않은 기본 NACL 가정은 필요한 의미를 확인한 뒤 선택합니다. 모든 체크박스를 켜는 것이 일반적인 사용 절차는 아닙니다. 해당 조건을 설명할 자료가 없으면 끄고 `UNKNOWN`의 이유를 읽습니다.

요청과 응답의 판단을 나누어 읽습니다. 요청이 막힌 뒤에도 다른 계층을 검사하는 **독립 진단**이 표시될 수 있습니다. 이것은 실제 패킷이 차단 지점 너머에 도달했다는 뜻이 아닙니다. 조건부 응답은 요청이 해당 지점에 도달하고 명시된 변환·추적 조건이 맞는 경우에 대한 검사입니다.

<!-- SCREENSHOTS: trace -->

**그림 4. 새 통신 요청의 주소·포트와 가정 확인하기**

![그림 4. 새 통신 요청의 주소·포트와 가정 확인하기](images/user-guide/10-trace-input-1100.png)

- **어디에서:** **Packet Trace → 새 통신 시나리오 분석**에서 요청 조건을 정한 뒤 **분석 실행**을 누릅니다.
- **무엇을 넣나요:** 이 그림은 차단 예시인 `10.0.1.10:49152 → 10.0.2.20:5432`, TCP를 사용합니다. 앞 절의 기본 목적지 포트 443 예시와 구별하세요.
- **무엇을 확인하나요:** `분석 완료 · BLOCKED`를 확인한 다음 아래 결과의 최초 차단 근거를 읽습니다. 모든 가정을 무조건 선택하지 말고 입력으로 확인된 조건만 사용합니다.
- **화면 범위:** Linux GitHub Actions 환경에서 원본 R6 앱을 연 실제 합성 예제 화면입니다.

| 화면의 입력칸 / 버튼 | 따라 하기 값 또는 역할 |
|---|---|
| 출발지 / 목적지 | 기본 예제의 a 인스턴스 / b 인스턴스 |
| 출발지 포트 / 목적지 포트 | 49152 / 5432 (차단 예시) |
| 분석 가정 | SG·NACL·라우팅 완전성 및 직접 경로·응답 조건을 확인 |

**그림 5. 최초 차단과 이후 독립 검사를 구별하기**

![그림 5. 최초 차단과 이후 독립 검사를 구별하기](images/user-guide/trace-session-topology.zip.png)

- **어디에서:** 결과의 요청 흐름에서 붉은 **REQ04 · NACL_INGRESS · BLOCKED** 카드를 찾습니다.
- **무엇을 넣나요:** 같은 주소·포트 조건인 `10.0.1.10:49152 → 10.0.2.20:5432`의 기존 Windows 합성 예제 결과입니다. 인바운드 NACL에서 일치하는 허용 규칙이 없어 기본 거부가 적용됩니다.
- **무엇을 확인하나요:** 바로 아래 `REQ05 · SG_INGRESS · PASS`는 조건부 독립 검사입니다. 요청이 차단을 통과했다는 뜻이 아니며, 응답 전체 상태도 별도로 읽습니다.
- **화면 범위:** 기존 Windows R6 실제 화면입니다. PDF는 요청의 차단 카드와 이후 독립 검사를 확대했으며 실제 패킷 이동 기록이 아닙니다.

<!-- END_SCREENSHOTS -->

### 4.3 결과 JSON과 입력 JSON을 구별하기

`저장된 분석 결과 JSON 추가 (재분석 없음)`은 과거 결과를 표시하는 기능입니다. 새로운 Plan이나 AWS 구성 정보로 현재 구조도를 바꾸는 칸이 아닙니다. 입력 교체는 위의 **인프라 구성 입력**에서, 새 분석은 **새 통신 시나리오 분석**에서 수행합니다.

## 5. 기능 선택 지도

Packet Trace의 **분석 종류 → 추가 근거 검사**에서 필요한 도구를 고릅니다. 아래 경로를 서버 주소 뒤에 붙여 직접 열 수도 있습니다. Windows 기본 주소라면 Peering은 `http://127.0.0.1:8001/peering`입니다. Docker에서는 포트만 `18080`으로 바꿉니다.

| 하고 싶은 일 | 도구 경로 | 기본 입력 이외의 주요 자료 |
|---|---|---|
| 두 VPC 사이 Peering 경로 검사 | `/peering` | 양쪽 VPC 구성 정보, Peering 연결 |
| TGW를 통과하는 경로 검사 | `/tgw` | 양쪽 VPC 구성 정보, Attachment·TGW Route Table·경로 내보내기 |
| ALB/NLB 전달·Target·경로 검사 | `/elb` | ELBv2 설정, Target Health, 경로 근거, Rule 또는 Attributes |
| ECS Task / EKS Pod·Service·정책 | `/workloads` | Task·Pod·Service·NetworkPolicy·변환·CNI 관측 자료 |
| RDS 구성과 클라이언트 경로 | `/rds` | RDS 설정, DNS 응답과 ENI의 연결 근거 |
| Interface/Gateway Endpoint | `/endpoints` | Endpoint 설정, DNS 관측, Prefix List |
| S3 정책과 네트워크 근거 결합 | `/s3` | 요청·정책·IAM·조직·암호화·ACL·네트워크 연결 근거 |
| Terraform 서비스·Kubernetes 선언 검사 | `/iac-services` | HCL/Plan, 가상 요청과 선언 JSON/YAML |
| HCL과 Plan, AWS 구성 정보 비교 | `/iac-compare` | HCL, Plan, Terraform Provider 리소스 스키마; 선택적으로 구성 정보와 대응표 |
| Terraform IAM 정책·연결 분석 | `/iac-iam` | HCL/Plan, 주체·정책·연결 주소, 가상 요청 |
| IAM 구성 등록·가상 변경 조회 | `/iam` | IAM 구성 정보, 선택적으로 가상 변경과 리소스 관계 |

11개는 화면의 도구 영역 수입니다. 기존 브라우저 확인의 27개 시나리오는 이 영역에서 골라 수행한 정상·차단·근거 누락·잘못된 입력 사례의 수이며, 27개 AWS 서비스를 모두 지원한다는 뜻이 아닙니다.

## 6. VPC Peering

### 필요한 입력

| 화면의 칸 | 필수 여부 | 내용 | 따라 하기 파일 |
|---|---|---|---|
| 출발 VPC Inventory | 필수 | 출발 EC2·ENI·Subnet·Route Table·SG·NACL | `A/peering_source_policy_candidate.json` |
| 도착 VPC Inventory | 필수 | 목적지 EC2와 반대편 정책·경로 | `A/peering_destination_policy_candidate.json` |
| VPC Peering 연결 | 필수 | 연결 ID, 상태, 양쪽 VPC·Region·CIDR | `A/peering_connections.json` |
| 출발/목적 IPv4와 TCP 포트 | 필수 | 실제 선택할 양 끝단의 주소와 포트 | `10.0.1.10:50000 → 10.1.2.10:443` |

`A/`는 예제 묶음의 `examples/aws/phase7_demo/`입니다. 세 JSON을 각 칸에 선택하고 위 주소·포트를 입력한 뒤 **분석 실행**을 누릅니다. 단순 Peering 화면은 동일 Region의 제한된 IPv4 TCP 직접 경로를 대상으로 합니다. 파일을 업로드해도 첫 화면의 현재 단일 VPC 입력을 교체하지 않습니다.

예제에서는 요청과 조건부 응답이 `CONDITIONAL_CANDIDATE`, 전체 세션은 `UNKNOWN`입니다. 연결 상태와 각 정책의 조건부 허용 후보를 확인했지만 실제 통신을 수행한 것이 아니기 때문입니다.

차단 사례를 보려면 처음 두 파일만 `peering_source.json`, `peering_destination.json`으로 바꿉니다. 동일 요청에서 출발 측 NACL egress 차단을 확인할 수 있습니다. 최초 차단 뒤 다른 계층이 표시되더라도 각각의 독립 판정으로 읽습니다.

**자주 막히는 부분**은 상대 VPC로 향하는 경로 누락, 활성 Peering 연결과 양쪽 VPC ID 불일치, SG 참조 해석 근거 부족, 반대 방향의 NACL·Route Table 누락입니다. Peering JSON 칸에 VPC Inventory를 넣으면 입력 형식 오류가 됩니다. Prefix List 또는 VPC를 넘는 SG 참조 근거가 필요한 고급 요청은 [작업 화면](#17-시나리오-저장과-고급-작업-화면)의 추가 파일 칸을 사용합니다.

<!-- SCREENSHOTS: peering -->

**그림 6. Peering에 필요한 세 파일을 서로 다른 칸에 넣기**

![그림 6. Peering에 필요한 세 파일을 서로 다른 칸에 넣기](images/user-guide/03-peering-inputs.png)

- **어디에서:** `/peering`의 **두 VPC의 직접 Peering 분석** 화면입니다. 세 파일을 한 칸에 합치지 않고 각 역할에 맞춰 선택합니다.
- **무엇을 넣나요:** 아래 파일 세 개와 `10.0.1.10:50000 → 10.1.2.10:443`을 사용한 예제입니다.
- **무엇을 확인하나요:** **분석 실행** 뒤 분석 완료 문구가 나타납니다. 이 업로드는 첫 화면의 단일 VPC 입력을 교체하지 않습니다.
- **화면 범위:** Linux GitHub Actions 환경에서 원본 R6 앱을 연 실제 합성 예제 화면입니다.

| 화면의 입력칸 / 버튼 | 따라 하기 값 또는 역할 |
|---|---|
| 출발지 VPC Inventory JSON | A/peering_source_policy_candidate.json |
| 목적지 VPC Inventory JSON | A/peering_destination_policy_candidate.json |
| Peering 연결 증거 JSON | A/peering_connections.json |
| IPv4 / TCP 포트 | 출발 10.0.1.10:50000 · 목적 10.1.2.10:443 |

**그림 7. Peering의 요청·조건부 응답·전체 세션을 나누어 읽기**

![그림 7. Peering의 요청·조건부 응답·전체 세션을 나누어 읽기](images/user-guide/05-peering-result.png)

- **어디에서:** 분석 실행 후 아래에 나타나는 **선택된 EC2 간 논리적 검사 경로**입니다.
- **무엇을 넣나요:** 앞 그림의 동일한 세 파일과 요청을 분석한 결과입니다. 분석 방향으로 요청과 조건부 응답을 전환할 수 있습니다.
- **무엇을 확인하나요:** 요청과 조건부 응답은 **CONDITIONAL_CANDIDATE**, 전체 세션은 **UNKNOWN**입니다. 정책상 허용 후보와 실제 통신 성공을 구별합니다.
- **화면 범위:** Linux GitHub Actions 환경에서 원본 R6 앱을 연 실제 합성 예제 화면입니다.

<!-- END_SCREENSHOTS -->

## 7. Transit Gateway

TGW에서는 VPC 라우팅만으로 경로를 확정할 수 없습니다. **VPC의 TGW 대상 Route → 해당 VPC Attachment → 연결된 TGW Route Table → 선택 경로 → 목적 Attachment → 목적 VPC 경로**를 이어서 확인할 자료가 필요합니다.

| 화면의 칸 | 필수 여부 | 따라 하기 파일 |
|---|---|---|
| 출발 VPC Inventory | 필수 | `A/tgw_source_policy_candidate.json` |
| 도착 VPC Inventory | 필수 | `A/tgw_destination_policy_candidate.json` |
| TGW 근거 | 필수 | `A/tgw_evidence.json` |
| 출발/목적 IPv4와 TCP 포트 | 필수 | `10.0.1.10:50000 → 10.1.2.10:443` |

TGW 근거에는 `TransitGateways`, `TransitGatewayVpcAttachments`, `TransitGatewayRouteTables`, `route_exports`가 들어갑니다. 각 Attachment의 상태·Subnet·Association과 TGW 경로 표를 함께 기록합니다. 단순 TGW ID 목록으로는 충분하지 않습니다.

분석 후 요청·조건부 응답과 첫 중단 이유를 봅니다. 다음은 사용자 입장에서 확인할 항목입니다.

| 이유 표시의 예 | 확인할 자료 |
|---|---|
| `SAME_AZ_ATTACHMENT_SUBNET_NOT_CONFIRMED` | 워크로드 AZ에 맞는 Attachment Subnet이 포함되었는지 |
| `TGW_ASSOCIATION_NOT_CONFIRMED` | Attachment가 어느 TGW Route Table과 연결되었는지 |
| `TGW_ROUTE_EXPORT_INCOMPLETE` | 경로 내보내기가 해당 범위를 모두 포함하는지 |
| `TGW_SELECTED_BLACKHOLE` | 선택된 경로가 blackhole인지 |
| `TGW_ROUTE_NOT_DESTINATION_ATTACHMENT` | 선택 경로가 기대한 목적 Attachment로 가는지 |

차단 예제는 출발/도착 파일을 `tgw_source.json`, `tgw_destination.json`으로 바꿉니다. TGW 근거 파일은 그대로 두고 출발 워크로드의 NACL egress 차단을 확인합니다. TGW Peering·Private NAT·중간 장비가 관련된 요청은 추가 근거가 필요한 별도 경로입니다. 기본 세 파일만으로 그러한 장비의 변환과 경로가 자동 확정되지는 않습니다.

## 8. ALB와 NLB

### 파일과 요청을 함께 지정하기

| 자료 | ALB | NLB |
|---|---|---|
| VPC Inventory | 필수 | 필수 |
| ELBv2 설정 | 필수 | 필수 |
| Target Health | 필수 | 필수 |
| LB 경로 근거 | 필수 | 필수 |
| ALB Listener Rules | 필수 | 사용하지 않음 |
| NLB Target Group Attributes | 사용하지 않음 | 필수 |

ALB는 Host와 Path를 입력해야 어떤 Rule의 후보가 되는지 검사할 수 있습니다. NLB는 주소 보존·변환과 Target Group 속성이 경로 해석에 영향을 줍니다. 두 모드의 보조 파일을 서로 바꿔 넣지 마세요.

ALB 따라 하기:

1. `/elb`에서 ALB를 선택합니다.
2. `elbv2_inventory.json`, `elbv2_rule_evidence.json`, `alb_target_health.json`, `alb_path_evidence.json`, `alb_rules.json`을 각각 맞는 칸에 넣습니다.
3. LB ID `1111111111111111`, Listener `443`, Host `api.example.com`, Path `/api/items`를 입력합니다.
4. Client IP `10.0.1.10`, Frontend 노드 IP `10.0.2.50`, Backend 노드 IP `10.0.1.50`, Client 포트 `50000`, Backend 소스 포트 `51000`, Health 소스 포트 `52000`으로 실행합니다.
5. 결과에서 Target을 선택하고 **Frontend / Backend / HealthCheck**, 요청/조건부 응답을 각각 확인합니다.

NLB는 `elbv2_inventory.json`, `elbv2_evidence.json`, `nlb_target_health.json`, `nlb_path_evidence.json`, `nlb_attributes_translate.json`을 사용하고 LB ID `2222222222222222`, Listener `443`을 입력합니다. Client·노드 IP와 소스 포트는 위 예제의 값을 사용합니다. Host·Path는 ALB용 입력입니다. `nlb_attributes_preserve.json`으로 바꾸면 현재 조합에서 원본 클라이언트 주소 보존 경로가 확정되지 않는 `UNKNOWN_PRESERVED_NLB_PATH_NOT_COMPOSED` 사례를 볼 수 있습니다.

`healthy`는 제출된 Target Health 자료의 기록입니다. 현재의 Target 상태나 실제 애플리케이션 응답을 확인한 결과로 해석하지 마세요. 여러 Target과 가중치가 존재해도 실제 요청이 어느 대상으로 선택되었는지는 별도입니다.

## 9. ECS와 Kubernetes/EKS

### 9.1 어떤 모드를 고를까요?

| 목적 | 모드 | 꼭 필요한 자료 |
|---|---|---|
| ECS Task의 ENI·Subnet·SG 구성 확인 | ECS · Task 구성 | AWS Inventory, ECS Task 근거 |
| Task에서 Task로 TCP 경로 검사 | ECS · Task TCP 통신 | 위 두 파일, 양쪽 Task ID와 포트 |
| EKS Pod의 노드·ENI·IP 관계 | EKS · Pod 구성 | AWS Inventory, EKS Pod 근거 |
| Kubernetes Service와 대상 Pod 관계 | EKS · Service 구성 | 위 두 파일, Service/EndpointSlice 근거 |
| Pod에서 Pod로 직접 TCP 검사 | EKS · Pod TCP 통신 | AWS Inventory, Pod 근거, NetworkPolicy 근거 |
| Service IP/포트를 통해 Pod로 검사 | EKS · Service DNAT / Backend | 위 세 파일, Service 근거, Service 변환 가정 |
| 제출한 CNI 관측과 정적 근거 비교 | EKS · 과거 CNI 증거 비교 | AWS Inventory, Pod·NetworkPolicy 근거, CNI 관측 |
| ALB/NLB와 ECS Service의 등록 관계 | ECS · Service ALB/NLB | AWS Inventory, Task, Service, ELBv2, Target Health, Rule/Attributes |
| ALB/NLB를 거쳐 ECS로 가는 상세 경로 | ECS · ALB/NLB 경로 | 위 자료와 LB 노드 ENI 근거, 소스 포트 |

작업 모드를 바꾸면 필수 파일과 필드가 함께 바뀝니다. 모든 모드에 같은 파일 세트를 재사용할 수 있는 것은 아닙니다. 정확한 파일명·입력값은 함께 제공한 [예제 입력 카탈로그](EXAMPLE_CATALOG_KO.md)에 모드별로 정리했습니다.

### 9.2 EKS Pod 사이 TCP를 따라 해 보기

1. `/workloads`에서 **EKS · Pod TCP 통신**을 선택합니다.
2. AWS Inventory에 `A/eks_pod_inventory.json`을 넣습니다.
3. EKS Pod 근거에 `A/eks_policy_pods.json`을 넣습니다.
4. NetworkPolicy 근거에 `A/eks_network_policy_evidence.json`을 넣습니다.
5. 출발 namespace `demo`, Pod `app-1`, 도착 namespace `demo`, Pod `app-2`를 입력합니다.
6. 출발 포트 `50000`, 목적 포트 `443`으로 실행합니다.
7. AWS SG·NACL·경로와 Kubernetes NetworkPolicy 판정을 구별해서 읽습니다. 필요하면 목적 포트를 예제 정책에서 허용하지 않는 값으로 바꾸어 결과가 어떻게 달라지는지 확인합니다.

Pod 근거는 Pod JSON만 담은 파일이 아닙니다. 이 예제의 `cloudpath-eks-pod-evidence-v1`에는 원본 AWS 입력 식별자, cluster, CNI 설정, namespaces, nodes, pods 등이 들어 있습니다. Pod IP가 어떤 ENI·Subnet·노드에 속하는지 연결해야 AWS 네트워크 정책과 함께 판단할 수 있기 때문입니다.

NetworkPolicy 근거도 `networkPolicies` 배열 외에 적용 범위와 완전성을 포함합니다. 예제의 AWS VPC CNI, IPv4·주 인터페이스, 제한된 NetworkPolicy 지원 범위가 실제 환경과 맞는지 확인해야 합니다. 사용 중인 CNI나 보안 그룹 방식이 다르면 같은 결과를 일반화할 수 없습니다. CNI 관측 파일은 이미 확보한 관측 자료를 비교하는 입력이며, CloudPath가 클러스터에 접속해서 새로 수집하지 않습니다.

<!-- SCREENSHOTS: eks -->

**그림 8. EKS Pod TCP 모드의 필수·선택 입력 구별하기**

![그림 8. EKS Pod TCP 모드의 필수·선택 입력 구별하기](images/user-guide/06-eks-inputs.png)

- **어디에서:** `/workloads`에서 **EKS · Pod TCP 통신** 모드를 선택합니다. 선택 모드에 따라 파일 칸과 요청 필드가 바뀝니다.
- **무엇을 넣나요:** AWS 구성 정보, Pod와 ENI의 연결 근거, NetworkPolicy 근거를 각각 넣습니다. 이 예제는 `demo/app-1 → demo/app-2`, TCP `50000 → 443`입니다.
- **무엇을 확인하나요:** 필수 세 파일과 namespace·Pod·포트를 확인한 뒤 실행합니다. 선택 Prefix List 자료는 해당 규칙을 해석할 필요가 있을 때 준비합니다.
- **화면 범위:** Linux GitHub Actions 환경에서 원본 R6 앱을 연 실제 합성 예제 화면입니다.

| 화면의 입력칸 / 버튼 | 따라 하기 값 또는 역할 |
|---|---|
| AWS Inventory · 필수 | A/eks_pod_inventory.json |
| EKS Pod 증거 · 필수 | A/eks_policy_pods.json |
| NetworkPolicy · 필수 | A/eks_network_policy_evidence.json |
| Prefix List 증거 · 선택 | 이 예제는 비워 둡니다. 해당 규칙 참조가 있으면 추가합니다. |
| namespace / pod | 출발 demo / app-1 · 목적 demo / app-2 |
| source port / destination port | 50000 / 443 |

**그림 9. EKS의 정적 후보와 실제 관측 여부 구별하기**

![그림 9. EKS의 정적 후보와 실제 관측 여부 구별하기](images/user-guide/08-eks-result-summary.png)

- **어디에서:** EKS 분석 후 **결과 요약 및 구성 관계**의 상단 상태와 진단 요약을 봅니다.
- **무엇을 넣나요:** 같은 예제의 Pod IP·ENI·Subnet 연결과 선택된 정책을 사용합니다. 화면에 보이는 항목은 제출된 자료에서 찾은 관계입니다.
- **무엇을 확인하나요:** `session_status`는 **UNKNOWN**, 실제 관측 여부는 **false**입니다. 정적 검사상 차단 요인이 없다는 후보 판정은 실제 TCP 연결·애플리케이션 성공 확인과 다릅니다.
- **화면 범위:** Linux GitHub Actions 환경에서 원본 R6 앱을 연 실제 합성 예제 화면입니다.

**그림 10. AWS 네트워크 정책과 Kubernetes 정책의 검사 위치 찾기**

![그림 10. AWS 네트워크 정책과 Kubernetes 정책의 검사 위치 찾기](images/user-guide/09-eks-policy-path.png)

- **어디에서:** 결과의 **Packet Trace / 구간별 제약 검사**에서 검사 구간과 방향을 고릅니다.
- **무엇을 넣나요:** 앞 그림의 직접 Pod TCP 요청 결과입니다. 요청과 조건부 응답을 바꾸면 확인할 규칙의 방향도 달라집니다.
- **무엇을 확인하나요:** NetworkPolicy, SG, NACL, 라우팅의 근거를 각각 읽습니다. 첫 차단 이후의 독립 검사가 보이더라도 실제 패킷이 그 지점에 도착했다고 해석하지 않습니다.
- **화면 범위:** Linux의 실제 분석 결과입니다. PDF에서는 송신·수신 NetworkPolicy 카드만 확대했습니다. 그 사이 SG·NACL·라우팅 검사는 앱의 전체 결과에서 함께 확인합니다.

<!-- END_SCREENSHOTS -->

### 9.3 Kubernetes Service를 통과시키려면

Service는 Pod 직접 통신보다 입력이 더 필요합니다. `clusterIP:service_port`가 어떤 EndpointSlice·Pod IP·targetPort로 연결되는지, 출발지 주소가 보존되는지, 역방향 연결 추적을 어떤 조건으로 볼지 설명해야 합니다.

**EKS · Service DNAT / Backend**에서 다음 파일을 선택합니다.

- `eks_pod_inventory.json`
- `eks_service_session_pods.json`
- `eks_service_session_services.json`
- `eks_service_session_policy.json`
- `eks_service_translation_evidence.json`

출발 `demo/app-1`, 도착 Service `demo/demo-tls-443`, 출발 포트 `50000`, Service 포트 `443`을 사용합니다. 변환 근거는 Pod·Service·NetworkPolicy의 입력 식별자와 결합되어 있으므로 다른 예제의 파일을 섞으면 일치하지 않을 수 있습니다. 화면의 Service 변환 가정은 실제 kube-proxy·CNI 동작을 관측했다는 뜻이 아닙니다.

### 9.4 아직 배포하지 않은 Kubernetes YAML은 어디에 넣나요?

실제 구성 형식의 `/workloads` 대신 **`/iac-services`의 EKS 선언 검사**를 사용합니다. 이 기능은 Terraform의 클러스터 선언과 가상 Kubernetes Service·Pod·Controller·NetworkPolicy 선언을 연결해 보는 기능입니다. [13장](#13-terraform의-서비스kubernetes-선언-검사)의 예제를 따라 하세요. Secret이나 kubeconfig 파일을 업로드할 필요가 없습니다.

## 10. RDS

RDS **구성 조회**는 AWS Inventory와 RDS 설정이 필요합니다. **통신 경로**는 클라이언트 종류와 DNS 응답·RDS ENI 연결 자료가 추가로 필요합니다. RDS Endpoint 이름은 여러 상태 변화에 따라 다른 주소를 가리킬 수 있으므로 이름만으로 목적지 IP를 확정하지 않습니다.

| 작업 | 필수 | 선택 입력이지만 판정에 필요할 수 있는 것 |
|---|---|---|
| Instance / Cluster 구성 | Inventory, RDS 설정, 식별자 | 없음 |
| EC2 → RDS | Inventory, RDS 설정, Client IPv4·소스 포트·Endpoint 종류 | DNS/ENI 관측, Prefix List |
| ECS → RDS | 위 구성 파일과 ECS Task 근거·Task ID | DNS/ENI 관측, Prefix List |
| EKS → RDS | 위 구성 파일과 Pod·NetworkPolicy 근거, namespace/Pod | DNS/ENI 관측, Prefix List |
| 변경 전후 비교 | 전/후 Inventory·RDS 설정·관측 총 6파일 | 비교할 Instance 또는 Cluster 식별자 |

EC2 예제는 `A/rds_path_ecs_inventory.json`, `A/rds_path_ecs_configuration.json`, `A/rds_path_ec2_observation.json`을 사용합니다. 모드 **EC2 → RDS · TCP**, 식별자 `demo-mysql`, Client IP `10.0.1.10`, 소스 포트 `50000`, Endpoint 종류 `INSTANCE`를 선택합니다. 예제 이름에 `ecs`가 포함되어 있어도 이 모드의 Inventory·RDS 설정으로 사용하는 파일이 맞습니다.

관측 파일을 빼고 실행하면 `RDS_DNS_ENI_EVIDENCE_MISSING`과 같이 목적 경로를 확정하지 못하는 이유를 볼 수 있습니다. 이 파일은 원본 Inventory와 RDS 설정의 식별자, 조회 기준 시각·TTL·DNS 답·ENI·출발 위치를 결합합니다. 오래되거나 다른 환경의 DNS 답을 붙이는 방식으로 보완하지 마세요.

목적 TCP 포트는 RDS 설정에서 읽습니다. Cluster는 `WRITER`·`READER` 역할과 관측 대상을 구별하세요. 경로 후보가 성립해도 DB 로그인, TLS 협상, SQL 실행은 평가하지 않습니다.

## 11. VPC Endpoint

Interface와 Gateway Endpoint는 필요한 네트워크 근거가 다릅니다.

| 구분 | 구성 확인 | 통신 경로에서 필요한 핵심 근거 |
|---|---|---|
| Interface | Endpoint·Subnet·ENI·SG | DNS가 선택한 주소와 ENI, SG/NACL/라우팅 |
| Gateway | Endpoint·Route Table 연결 | 목적 서비스 주소가 속하는 Prefix List와 선택 경로 |

구성 조회 예제는 `A/vpc_endpoint_inventory.json`, `A/vpc_endpoint_configuration.json`입니다. Interface ID는 `vpce-11111111`, Gateway ID는 `vpce-22222222`입니다.

**EC2 → Interface** 경로 예제:

- Inventory: `interface_path_ecs_inventory.json`
- Endpoint 설정: `interface_path_ecs_configuration.json`
- 관측: `interface_path_ec2_observation.json`
- Endpoint: `vpce-11111111`, Client: `10.0.1.10`, 소스 포트: `50000`

**EC2 → Gateway** 경로 예제:

- Inventory: `gateway_path_ecs_inventory.json`
- Endpoint 설정: `gateway_path_ecs_configuration.json`
- 관측: `gateway_path_ec2_observation.json`
- Prefix List: `gateway_path_ecs_prefix_lists.json`
- Endpoint: `vpce-22222222`, Client: `10.0.1.10`, 소스 포트: `50000`

이 경로 모드는 목적 포트 TCP 443을 사용합니다. Gateway 예제에서 Prefix List를 빼면 `GATEWAY_SERVICE_PREFIX_LIST_UNCONFIRMED`처럼 서비스 주소 범위를 확인할 수 없는 결과가 나옵니다. 화면의 선택 입력이라는 표시는 파일 없이 요청을 받아들일 수 있다는 뜻이며, 원하는 판정을 보장한다는 뜻이 아닙니다.

ECS와 EKS 클라이언트 모드에서는 각각 Task 파일과 Task ID, 또는 Pod·NetworkPolicy 파일과 namespace/Pod를 추가합니다. Endpoint 경로 도구의 결과가 Endpoint 정책·IAM·S3 권한을 허용한다는 뜻은 아닙니다. S3 접근은 다음 장에서 정책과 결합합니다.

## 12. S3 정책과 접근 경로

### 12.1 먼저 정책만 확인하기

`/s3`에서 클라이언트 종류를 선택하지 않으면 정책 근거 중심으로 검사합니다. **Authorization JSON**은 항상 필수이며, 요청의 주체 ARN·Action·Resource·Endpoint·VPC·보안 전송 조건과 정책들을 담습니다. 이 예제는 제한된 `s3:GetObject` 요청을 사용합니다. 범용 AWS 권한 시뮬레이터로 해석하지 마세요.

`A/s3_authz_allow.json`을 선택하고 결과의 정책 일치·거부·미확정 이유를 읽습니다. 추가 IAM·조직·암호화·ACL 자료가 없으면 그 범위를 확인한 것처럼 결과가 바뀌지 않습니다.

### 12.2 EC2 → Gateway Endpoint → S3를 결합하기

다음 세트를 그대로 사용합니다.

| 화면의 자료 역할 | 파일 |
|---|---|
| Authorization | `s3_authz_allow.json` |
| Identity | `s3_unified_identity.json` |
| 권한 제한 | `s3_unified_limits.json` |
| Organization | `s3_unified_organization.json` |
| Encryption | `s3_unified_encryption.json` |
| ACL | `s3_unified_acl.json` |
| 통합 Manifest | `s3_unified_manifest.json` |
| AWS Inventory | `gateway_path_ecs_inventory.json` |
| Endpoint 설정 | `s3_access_gateway_configuration.json` |
| 네트워크 관측 | `s3_access_gateway_observation.json` |
| 요청/경로 Binding | `s3_access_allow_binding.json` |
| Prefix List | `gateway_path_ecs_prefix_lists.json` |

모든 파일은 `A/` 폴더에 있습니다. 클라이언트는 EC2, Endpoint 종류는 Gateway, ID는 `vpce-22222222`, Client IP는 `10.0.1.10`, 소스 포트는 `50000`으로 실행합니다. 이 같은 계정 예제에서 Resource Organization과 가상 변경 파일은 비워 둡니다.

### 12.3 파일이 많은 이유와 결과 읽기

Network, Identity 정책, Bucket 정책, Endpoint 정책, 조직의 제한, 암호화, ACL은 서로 다른 근거입니다. 통합 Manifest와 Binding은 이 자료들이 **같은 가상 요청과 같은 입력 세트**를 설명하는지 확인합니다. 파일 여러 개가 각각 파싱되었다는 사실만으로 전체 접근 허용을 만들지 않습니다.

예제의 통합 상태가 `CONDITIONAL_ACCESS_CANDIDATE`여도 실제 인가·API 성공은 `UNKNOWN`으로 남습니다. Manifest를 빼면 `UNIFIED_MANIFEST_MISSING` 등 통합 근거가 빠진 이유를 확인할 수 있습니다. `INPUT_DIGEST_MISMATCH`나 `NETWORK_RESULT_IDENTITY_MISMATCH`가 나오면 다른 예제의 파일을 섞었는지부터 점검합니다. 통과시키려고 식별자나 완전성 선언을 임의로 덮어쓰지 마세요.

S3 경로가 막혀도 IAM·Bucket·Endpoint 정책의 독립 진단은 유용합니다. 반대로 네트워크 후보가 성립해도 정책의 명시적 거부가 있으면 접근 후보는 성립하지 않을 수 있습니다. 두 영역을 나누어 원인을 읽으세요.

## 13. Terraform의 서비스·Kubernetes 선언 검사

이 도구는 아직 배포하지 않은 서비스 구성을 검토할 때 사용합니다. `/iac-services`에서 입력 방식을 **Plan JSON**, **루트 HCL 파일**, **로컬 모듈 HCL ZIP** 중 하나로 고르고 검사 유형을 선택합니다.

| 검사 유형 | 필요한 요청 정보 | 결과의 의미 |
|---|---|---|
| ALB Host/Path Rule | Listener 또는 Rule 주소, Host, Path, 규칙 범위 가정 | 선언된 조건의 선택 후보 |
| S3 정책 | 정책 주소, 가상 S3 요청 | 선택 문서의 정책 일치 |
| S3 Bucket + Endpoint 정책 | 두 정책 주소, 같은 S3 요청 | 선택한 문서 쌍의 결합 |
| ALB Backend / 여러 Backend | 소스·목적 배치, Rule, Target Group, 연결 주소, 가정 | 명시한 각 대상 후보의 정책/경로 |
| RDS 직접 경로 | 클라이언트와 RDS 선언·배치·가정 | 선언 기반 직접 경로 후보 |
| EKS Workload | 클러스터 주소, Service·Pod·Controller 선언, 연결 가정 | 제한된 선언 간 관계 |
| EKS NetworkPolicy | 클러스터 주소, 출발·목적 선언, Namespace 라벨, 정책 집합, 가정 | 제한된 직접 Pod TCP 정책 |

ALB Backend·RDS·EKS의 이 가상 선언 검사는 HCL 모드를 사용합니다. 화면에서 허용되지 않는 입력 모드와 검사 유형 조합은 선택하거나 실행할 수 없습니다.

### 13.1 ALB의 여러 대상 후보 예제

1. **로컬 모듈 HCL ZIP**, 검사 유형 **ALB 여러 Backend**를 선택합니다.
2. `examples/iac-services/weighted-nested.zip`을 업로드합니다.
3. 실행 루트는 `.`, 변수 파일은 `check.tfvars`로 입력합니다.
4. `weighted-nested-request.json`의 내용을 **가상 요청 JSON** 칸에 붙여 넣습니다.
5. 실행 후 명시한 두 대상 후보를 각각 확인합니다. 합성 입력의 가정 아래 한 분기는 443 후보가 성립하고 다른 분기는 8443 정책에서 차단되는 예제입니다.

JSON에 있는 `module.app["blue"].aws_ecs_service.web` 같은 값은 전체 Terraform 주소입니다. 로컬 모듈·반복 인스턴스가 있으면 짧은 리소스 이름으로 바꾸면 안 됩니다. 여러 Backend는 최대 16개를 명시할 수 있으며, Target Group의 가중치가 실제 선택·등록·상태를 증명하지는 않습니다.

### 13.2 Kubernetes 선언 예제

1. **로컬 모듈 HCL ZIP**, 검사 유형 **EKS NetworkPolicy**를 선택합니다.
2. `examples/iac-services/dynamic-eks.zip`을 업로드합니다. 실행 루트 `.`, 변수 파일은 비워 둡니다.
3. `dynamic-eks-request.json`의 내용을 가상 요청 칸에 붙여 넣습니다.
4. 클러스터 전체 주소, 출발·목적 Pod 선언, `destination_port`, Namespace 라벨, `networkPolicies`, `assumptions`를 확인하고 실행합니다.

예제의 가정이 `true`인 것은 준비한 합성 조건이 그 범위를 갖도록 작성했기 때문입니다. 자신의 YAML을 넣을 때 자동으로 그대로 적용할 값은 아닙니다. 클러스터 연결, 정책 집합 완전성, Namespace·Pod 라벨, 직접 TCP 조건을 실제로 설명할 수 있는지 검토하세요.

YAML을 이용하려면 **YAML 선언 도우미**에 선언을 붙여 넣고 **JSON 선언 값 만들기**를 누릅니다. 생성되는 `{"yaml": "..."}` 값을 가상 요청의 `service`, `workloads`, `namespaces`, `source`, `destination`, `networkPolicies` 또는 `service_binding.service` 중 해당 자리의 값으로 붙여 넣습니다. 전체 가상 요청을 YAML 하나로 대체하는 기능은 아닙니다.

제한된 Pod·Deployment·StatefulSet·DaemonSet 템플릿과 목록 형식을 지원합니다. 목록 항목의 `apiVersion`, `kind`, 이름·Namespace·라벨을 확인하세요. `Service`의 `port`와 `targetPort`, 목적 포트는 별개입니다. Headless Service나 지원 범위 밖의 선언은 미확정으로 남을 수 있습니다. 이 검사는 실제 Pod 생성, ENI/IP 배정, CNI 적용, 실제 Service 변환을 관측하지 않습니다.

## 14. HCL·Plan·AWS 구성 정보 비교

### 14.1 먼저 선언과 계획 비교

`/iac-compare`에서 세 가지 자료를 선택합니다.

| 칸 | 파일과 역할 |
|---|---|
| HCL | `.tf` 파일 세트 또는 로컬 모듈 ZIP |
| Plan JSON | 해당 구성의 계획 자료 |
| Terraform Provider 리소스 스키마 | Provider가 정의한 리소스 필드와 스키마 버전 정보 |

따라 하기에는 `examples/iac-compare/main.tf`, `plan.json`, `provider-resource-schema.json`을 선택합니다. 이것은 설명서용 **합성 Plan·합성 리소스 스키마**이며 Terraform을 실제 실행한 출력이 아닙니다. 예상 상태는 `VISIBLE_DECLARATION_PROJECTION_MATCH`입니다. 리소스 스키마를 `provider-resource-schema-gap.json`으로 바꾸면 버전 불일치에 따른 `DECLARATION_PROJECTION_GAPS`를 확인할 수 있습니다.

`MATCH`는 지원하는 선언 투영과 Provider 연결·필드 정보가 비교 범위에서 맞는다는 뜻입니다. 실제 AWS와 같거나 모든 정책·통신 동작이 같다고 확정하는 상태가 아닙니다.

### 14.2 AWS 구성 정보까지 비교하려면

**Inventory 파일과 리소스 대응표는 함께** 넣어야 합니다. 대응표는 HCL·Plan의 주소가 AWS 구성 정보의 어느 리소스에 대응하는지 명시합니다. 화면의 **현재 파일의 대응표 초안 저장**으로 시작한 뒤, 작성된 연결이 맞는지 사용자가 확인합니다. 서로 이름이 비슷하다는 이유만으로 동일 리소스로 간주하지 않습니다.

통신 비교까지 실행하려면 위 두 파일과 함께 출발/목적 HCL 리소스 주소·포트·완전성 가정을 입력합니다. 대응 관계가 충분하지 않으면 세 입력 사이의 통신 판정을 비교 가능한 것으로 취급하지 않습니다. 다른 시점에 저장한 Plan·Inventory·대응표를 섞었을 때는 입력 지문 불일치부터 해결하세요.

## 15. Terraform IAM 정책 분석

`/iac-iam`은 선택한 주체·정책·연결을 Terraform 선언 또는 Plan에서 읽고, 명시한 가상 요청과 대조합니다. AWS의 현재 권한을 직접 조회하는 기능이 아닙니다.

### Plan 예제

1. 입력 모드 **PLAN**을 선택하고 `examples/iac-iam/plan-allow.json`을 업로드합니다.
2. **IAM 주소 후보 찾기**를 눌러 주소를 확인합니다.
3. 주체 주소에 `aws_iam_role.selected`를 입력합니다.
4. 정책 선택에 아래 두 줄을 넣습니다. 직접 연결 후보 자동 채우기를 사용한 경우에도 최종 선택을 확인합니다.

| 정책 주소 | 연결 주소 |
|---|---|
| `aws_iam_role_policy.inline` | 비워 둠 — Inline 정책 |
| `aws_iam_policy.managed` | `aws_iam_role_policy_attachment.link` |

5. `request.json` 내용을 가상 요청 칸에 붙여 넣고 **선택 정책 분석**을 실행합니다.
6. `SELECTED_GRANT_ALLOW_CANDIDATE`와 전체 `authorization_status: UNKNOWN`을 구별해 읽습니다.
7. Plan만 `plan-deny.json`으로 바꾸면 선택 Inline 정책의 명시적 Deny 후보를 확인할 수 있습니다. 입력을 바꾼 뒤 주소 후보·선택·요청을 다시 확인합니다.

보통 선택 정책은 1~8개 범위입니다. HCL 루트·로컬 모듈·모듈 간 연결 등 모드에 따라 필요한 주소와 선택 제한이 다르므로 화면 안내를 따르세요. 입력과 관계없는 정책을 임의로 연결하거나, 연결 주소가 필요한 모드에서 생략하면 근거가 성립하지 않습니다.

이 결과는 선택한 정책의 판단과 누락 범위를 함께 보여 줍니다. 선택하지 않은 정책·조직 제한·리소스 정책·다른 거부 요인을 모두 해결한 현재의 최종 AWS 권한으로 해석할 수 없습니다.

## 16. IAM 구성 조회와 가상 변경

`/iam`은 IAM 주체·정책·연결을 읽고 가상 변경 전후를 비교하는 별도의 구성 화면입니다. 앞 장의 정책 요청 평가와 목적이 다릅니다.

1. Layer를 **OBSERVED**로 선택합니다.
2. `A/iam_inventory_observed.json`을 등록합니다. 파일에 적힌 Layer와 화면 선택이 맞아야 합니다.
3. 주체·정책과 연결 개수를 확인합니다.
4. 가상 변경 파일로 `A/iam_overlay_detach.json`을 추가해 연결 해제 후의 구성을 비교합니다.
5. 변경 파일을 지우고 다시 조회하면 원본의 연결 상태를 확인합니다. 예제는 연결 수 `1 → 0 → 1`을 확인하는 구성입니다.

가상 변경은 AWS에 적용되지 않습니다. 파일이 아닌 수동 입력을 선택하면 가상의 IAM 구성을 만들 수 있습니다. 원본 없이 새로 시작하는 수동 구성은 `HYPOTHETICAL`로 구별하세요.

화면의 **주체 추가 / 관리형 정책 추가 / 문서 편집 / attach / detach**를 사용해 가상 변경 목록을 만든 뒤 검증·조회할 수 있습니다. 이미 가상 변경 파일이나 리소스 관계 파일을 올린 경우에는 직접 편집 경로와 섞지 않습니다.

EC2·ECS·EKS 또는 User와 IAM 주체의 관계까지 보고 싶다면 관계 파일과 관계 선택을 함께 지정합니다. 정확한 ARN 또는 workload 참조를 사용합니다. 관계가 등록되었다고 그 주체의 최종 요청 권한이 허용된 것은 아닙니다. 이 화면의 `authorization`은 평가하지 않은 상태로 유지됩니다.

## 17. 시나리오 저장과 고급 작업 화면

### 17.1 입력과 시나리오를 함께 관리하기

시나리오는 입력의 식별자와 연결됩니다. 같은 시나리오 JSON이라도 다른 Plan·다른 HCL·다른 Inventory에 그대로 적용할 수 있는 것은 아닙니다. 파일 이름이 같아도 내용이 달라지면 다른 입력일 수 있습니다.

다시 열 때는 원래 입력 파일을 먼저 불러오고 시나리오를 선택합니다. 보조 파일의 재선택이나 가상 요청·Host·Path 재입력이 필요하면 화면 안내대로 채웁니다. 저장 결과 JSON을 표시하는 동작과 실제 재분석을 구별하세요. 분석 결과를 보관할 때 버전, 입력 원본, 선택한 가정, 결과 JSON을 함께 관리하면 재현하기 쉽습니다.

### 17.2 추가 근거가 더 필요한 경로

`/workspace`의 통합 작업 화면은 모드별 파일·필드를 한곳에서 지정하는 고급 입력 화면입니다. 주 화면의 기본 통신 분석과 개별 도구를 익힌 뒤 사용하는 것이 좋습니다.

여기서는 Peering/TGW의 출발·도착 Prefix List, VPC를 넘는 SG 참조, TGW 경로의 Private NAT·중간 장비, ALB/NLB → ECS → RDS 연결처럼 여러 근거를 묶는 모드를 다룹니다. 각 선택 모드에서 나타나는 필수/선택 칸을 기준으로 파일을 준비하세요. 선택지에 서비스 이름이 있다고 전체 범용 경로가 자동 발견되는 것은 아닙니다.

RDS가 여러 개이면 각 Task와 DB의 대응 자료가 필요합니다. 임의 CSV나 IP 목록을 넣는 방식이 아니며, 해당 모드가 요구하는 JSON 구조를 사용해야 합니다. 경로·변환·정책의 근거가 없을 때는 해당 부분을 `UNKNOWN`으로 남깁니다.

폴더 선택을 지원하는 브라우저에서는 HCL 프로젝트 폴더를 선택할 수 있는 화면도 있습니다. 환경 간 재현에는 실행 루트와 관련 모듈이 분명한 ZIP 방식이 편리합니다. 분석 취소는 로컬 계산을 취소하는 동작이며 AWS의 변경을 되돌리는 기능은 아닙니다.

## 18. 오류·UNKNOWN 해결 순서

`UNKNOWN`은 한 종류의 오류가 아닙니다. 자료 누락, 상충, 지원 범위, 명시되지 않은 가정이 각각 다른 이유로 표시될 수 있습니다. 최종 상태만 보고 파일을 추가하기보다 **첫 이유 코드 → 해당 파일 → 연결된 입력 식별자 → 가정** 순서로 확인하세요.

| 증상 | 흔한 원인 | 해결 순서 |
|---|---|---|
| 브라우저에서 접속되지 않음 | 서버 종료, 포트 중복, 주소 불일치 | 실행 창 오류 확인 → 사용 포트 확인 → 동일한 `127.0.0.1` 주소로 접속 |
| 무결성 검사 실패 | 불완전한 압축 해제, 파일 이동/변경 | 원본 ZIP의 해시 확인 → 새 폴더에 전체 압축 해제 |
| JSON 형식 오류 / HTTP 400 | 역할이 다른 JSON, 필수 키 누락, 잘못된 포트 | 그 도구의 합성 예제로 확인 → 파일 칸과 형식 대조 |
| Plan이 열리지 않음 | State JSON 또는 누락된 Plan 구조 | State가 아닌 Plan JSON인지, `planned_values`·변경 마스크가 있는지 확인 |
| HCL의 모듈을 못 찾음 | ZIP 루트 오류, 모듈 누락, 원격 모듈 | 실행 루트와 ZIP 경로 확인 → 관련 로컬 모듈 포함 |
| `stale context` / 입력 지문 불일치 | 화면을 연 뒤 현재 입력 교체, 다른 파일 세트 | 화면 새로 열기 → 같은 입력 세트로 재선택 |
| SG 참조·Prefix List를 못 품 | SG ID만 있거나 주소 목록 근거 없음 | 해당 참조/목록 자료 준비; 없으면 미확정 유지 |
| RDS/Interface 경로 UNKNOWN | DNS·ENI 연결 근거 누락/불일치 | 동일 입력과 시점의 관측 파일 확인 |
| Gateway Endpoint 경로 UNKNOWN | Prefix List 또는 Route Table 근거 누락 | 서비스 주소 범위와 실제 선택 경로 자료 확인 |
| EKS 경로 UNKNOWN | Pod/ENI 관계·정책 범위·CNI 가정 부족 | Pod 근거, Namespace 라벨, 정책, Service 변환을 순서대로 확인 |
| S3 통합 UNKNOWN | Manifest/Binding 누락, 서로 다른 요청 | 합성 세트로 입력 역할 확인 → 자신의 동일 요청 근거 세트 준비 |
| 선언 비교 GAPS | Provider 연결·필드·스키마 버전 또는 주소 차이 | 비교 항목의 이유 확인 → 세 입력의 버전과 대응 관계 대조 |
| 허용 후보인데 실제 서비스 실패 | 실제 통신·인증·애플리케이션은 별도 | 분석 범위를 확인하고 승인된 실제 환경 절차에서 별도 점검 |

오류가 계속되면 사용한 버전, 화면 경로, 모드, 공개 가능한 최소 합성 입력, 재현 순서, 표시된 오류 문구를 기록합니다. 실제 계정의 전체 Inventory나 정책 원문을 공개 이슈에 올릴 필요는 없습니다.

<!-- SCREENSHOTS: recovery -->

**그림 11. 다른 입력의 시나리오를 불러왔을 때**

![그림 11. 다른 입력의 시나리오를 불러왔을 때](images/user-guide/scenario-rejected.png)

- **어디에서:** **시나리오 저장·재현**에서 저장한 JSON을 선택합니다. 입력이 다르면 붉은 안내인 **저장된 시나리오의 입력 지문 또는 분석 종류가 다릅니다**가 나타납니다.
- **무엇을 넣나요:** 시나리오를 저장할 때 사용한 HCL·Plan·AWS 구성 정보와 같은 원본 세트가 필요합니다. 파일 이름이 같아도 내용이 달라지면 다른 입력입니다.
- **무엇을 확인하나요:** 잘못된 입력에 결과를 적용하지 말고, 원래 입력을 먼저 불러온 뒤 시나리오를 다시 선택합니다. 필요하면 보조 파일과 요청 값을 다시 넣습니다.
- **화면 범위:** 기존 Windows R6의 입력 불일치 안내입니다. 원래 입력으로 되돌린 뒤 같은 시나리오를 다시 선택하는 순서로 복구합니다.

<!-- END_SCREENSHOTS -->

## 19. 사용 범위와 남은 검증

CloudPath Analyzer RC6는 **로컬 단일 사용자 사전 릴리스**입니다. 입력한 자료를 바탕으로 정적 분석하며, 실제 패킷 전송·AWS API 호출·Terraform/Provider 실행을 통해 결과를 확인하지 않습니다. 실제 AWS 접속·변경이나 자격증명 접근은 이 사용 절차에 포함되지 않습니다.

공개 버전에서 확인한 결과와 아직 남은 사항은 구분합니다.

- 합성 입력에 대한 기존 회귀·브라우저 결과와 새 패키지 무결성 확인을 재사용했습니다. Windows 사용자가 실제 포터블 패키지를 검사하고 예제 구조도가 열리는 것을 확인했습니다.
- 이 확인은 모든 서비스 시나리오를 새 Windows 패키지에서 다시 수행했거나, 동일한 실제 AWS 배포와 대조 검증을 완료했다는 뜻은 아닙니다.
- 운영체제 수준의 격리, 외부 통신·DNS·자격증명·메타데이터 접근 차단, 독립된 새 호스트 설치·재시작·이전 버전 복구는 각각 검증 범위가 다릅니다. 전체 검증이 완료된 제품으로 확대 해석하지 마세요.
- 공개 Docker 이미지의 로그인 없는 다운로드와 새 폴더의 실행 패키지 시작·종료를 확인했습니다. 이 검사는 GitHub Actions 실행 환경에서 수행했고, 로컬 이미지 layer cache를 재사용할 수 있습니다. 독립된 새 PC에서의 설치·업그레이드·이전 버전 복구와 운영체제 차단 검증은 별도 범위입니다.
- 기본 Linux 이미지와 포함 패키지의 알려진 취약점, 적용 가능한 수정 및 남은 검증 범위는 정확한 배포 이미지의 기록을 기준으로 확인해야 합니다.
- 요청 경로, 정책상 허용 후보, 조건부 응답, 실제 인가, 실제 애플리케이션 성공은 서로 다른 결과입니다. `PASS` 또는 `REACHABLE`이 표시된 범위와 명시된 가정을 함께 읽어야 합니다.

현재 버전으로 가능한 것은 구성과 정책의 근거를 정리하고, 막히는 지점·자료가 부족한 지점·선택한 가정의 영향을 설명하는 일입니다. 운영 변경 전의 실제 검증 절차를 대체하는 최종 승인 도구로 사용하지 않습니다.

## 20. 예제 파일 목록과 근거

### 예제 묶음의 구조

| 폴더/파일 | 내용 |
|---|---|
| `examples/terraform/session_demo.tf` | 처음 실행하는 기본 HCL 구조도 |
| `examples/aws/phase7_demo/` | R6 원본의 합성 AWS·ECS·EKS·RDS·Endpoint·S3·IAM 예제 226개 |
| `examples/iac-services/` | ALB 여러 대상, EKS 정책 선언용 ZIP·요청 JSON |
| `examples/iac-compare/` | HCL·합성 Plan·합성 Provider 리소스 스키마 비교 |
| `examples/iac-iam/` | 선택 정책 Allow/Deny 합성 Plan·요청·선택 안내 |
| `EXAMPLE_CATALOG_KO.md` | 각 화면·모드의 파일 칸, 파일 이름, 입력값 |
| `EXAMPLE_SOURCE_MANIFEST.json` | 예제 원본 경로·SHA-256·합성 여부 |

압축을 푼 뒤에는 ZIP 전체를 각 서비스 도구에 올리지 않습니다. 예를 들어 Peering은 JSON 세 개를 각각 맞는 칸에, Terraform 로컬 모듈은 해당 프로젝트 ZIP 한 개를 HCL ZIP 칸에 넣습니다. `*-request.json`은 별도 파일 업로드가 아닌 **가상 요청 텍스트 칸에 내용을 붙여 넣는** 자료이고, `*-selection.json`은 선택값 안내입니다.

저장소에서 확인하는 사용자는 기존 AWS 합성 예제를 `samples/aws/phase7_demo/`에서 찾을 수 있습니다. 새 설명서용 최소 예제는 `samples/user-guide/`로 연결됩니다. 저장소의 문서 근거 목록은 `docs/USER_GUIDE_SOURCE_MANIFEST.json`, 예제 근거 목록은 `docs/USER_GUIDE_EXAMPLE_MANIFEST.json`이며, 위 표의 독립 예제 묶음에서는 각각 `SOURCE_MANIFEST.json`, `EXAMPLE_SOURCE_MANIFEST.json`이라는 이름을 사용합니다. 예제 중에는 차단·미확정·잘못된 입력을 의도한 파일도 있으므로, 처음에는 이 설명서가 지정한 조합을 사용하세요. 예제의 계정 ID·ARN·IP·이름은 합성 값입니다.

### 문서 근거

이 문서는 R6의 실제 화면, 입력 검증기, 합성 예제를 기준으로 작성했습니다. 과거 개발 문서의 누적 제한 설명보다 해당 R6 구현과 입력 계약을 우선하여 대조했습니다. 주요 근거는 다음과 같습니다.

- [기본 실행과 API](https://github.com/csh3031/cloudpath-analyzer/blob/cb9f7bf656f287730bfcc9e56a804bfd95ffd2c3/scripts/serve_cloudpath.py), [구조도·도구 연결](https://github.com/csh3031/cloudpath-analyzer/blob/cb9f7bf656f287730bfcc9e56a804bfd95ffd2c3/backend/output/topology_html.py)
- [R6 화면 파일](https://github.com/csh3031/cloudpath-analyzer/tree/cb9f7bf656f287730bfcc9e56a804bfd95ffd2c3/frontend/static), [AWS 서비스 입력 검증기](https://github.com/csh3031/cloudpath-analyzer/tree/cb9f7bf656f287730bfcc9e56a804bfd95ffd2c3/backend/aws)
- [Terraform 입력·비교·선언 분석](https://github.com/csh3031/cloudpath-analyzer/tree/cb9f7bf656f287730bfcc9e56a804bfd95ffd2c3/backend/iac), [원본 합성 예제](https://github.com/csh3031/cloudpath-analyzer/tree/cb9f7bf656f287730bfcc9e56a804bfd95ffd2c3/samples/aws/phase7_demo)

문서의 예제는 입력과 결과를 이해하기 위한 연습 자료입니다. 실제 구성에 적용할 때는 19장의 사용 범위와 각 결과의 근거·가정을 함께 확인하세요.
