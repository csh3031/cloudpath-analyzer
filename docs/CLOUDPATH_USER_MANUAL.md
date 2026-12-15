# CloudPath Analyzer 사용자 매뉴얼 — 프로젝트 입력 (H2b 초안)

## V1.0 지원 범위 결정 (2026-11-30)

CloudPath는 로컬 단일 사용자 분석기입니다. 기본 입력은 원본 디렉터리 구조를 유지한 Terraform 프로젝트 ZIP입니다. 동일 Root Module의 개별 .tf와 선택적 .tfvars 1개 또는 별도로 준비한 지원 Plan JSON도 사용할 수 있습니다. 폴더 직접 선택은 H4 편의 기능 후보이며 현재 미구현입니다.

**V1.0은 원격 Module을 지원하지 않습니다.** Terraform Registry, Git/GitHub, HTTP(S), 외부 저장소 등의 source는 자동 다운로드하지 않으며, 캐시를 자동 탐색하지 않습니다. 외부 요청·응답 및 자격 증명 접근 없이 분석하는 설계입니다. V1의 필수 Module 지원은 제출 ZIP 내부 상대 경로(`./`, `../`)로 연결되는 로컬 소스에 한정합니다. 원격 source가 남아 있으면 미지원으로 표시하며 해당 구성을 완전한 것으로 판정하지 않습니다. 사용자가 별도로 준비하고 검토한 로컬 소스로 명시적으로 변경한 분석용 사본 또는 민감정보를 제거한 지원 Plan JSON은 대체 입력입니다. 원본 구성을 분석기가 변경하지 않습니다. Plan의 실제 지원 범위와 미확정 값 제한은 그대로 적용됩니다.

독립 AWS Collector는 별도 승인·최소 권한·읽기 전용의 기존 예외이며 원격 Module 조회의 예외가 아닙니다. Analyzer에서 Terraform, Provider, 스크립트, 실제 패킷 및 외부 API를 실행하지 않습니다.

## 로컬 앱 실행

팀에서 같은 주소를 안내하려면 각자의 PC에서 `http://127.0.0.1:18080/`을 사용합니다. Native에서 실행 옵션을 생략하면 기존 기본 포트 8001을 사용합니다.

```bash
python scripts/serve_cloudpath.py --port 18080
```

Docker에서는 패키지의 `compose.yaml`과 로컬 이미지를 사용합니다. Compose 기본 포트는 18080입니다. 포트를 바꿀 때는 프로젝트의 `.env` 또는 쉘에 `CLOUDPATH_PORT=18110`처럼 지정한 뒤 Compose를 다시 올리고 중계기를 다시 시작합니다. 중계기는 실행 중인 컨테이너의 포트를 사용합니다.

```bash
docker compose -p cloudpath-local -f compose.yaml up -d
python scripts/docker_loopback.py --compose compose.yaml --project cloudpath-local
```

포트가 이미 사용 중이면 오류가 표시됩니다. 지정 포트를 비우거나 팀에서 사용할 다른 고정 포트를 정해 실행합니다. Docker를 종료하려면 중계기 터미널에서 Ctrl+C를 누른 다음 `docker compose -p cloudpath-local -f compose.yaml down`을 실행합니다. 접속 범위는 이 앱을 실행한 PC의 loopback입니다.

## 프로젝트 사용 방법

1. 분석할 .tf 및 필요한 .tfvars만 원본 폴더 구조 그대로 ZIP으로 압축합니다. State, 키, 자격증명, 비밀값, 환경 파일, .git, .terraform, 실행 파일, 불필요한 파일은 제외합니다. 파일 이름 필터는 모든 민감정보 탐지를 보장하지 않으므로 .tf/.tfvars 안의 비밀값도 사용자 측에서 제거해야 합니다.
2. 로컬 웹의 인프라 구성 입력에서 ZIP 한 개를 선택합니다. 다른 입력 파일과 혼합하지 않습니다.
3. .tf가 있는 디렉터리가 하나일 때만 자동 루트를 선택합니다. 둘 이상이면 오류에 나열되는 후보 중 분석할 ZIP 내부 상대 경로를 지정하고 ZIP을 다시 선택합니다(최상위는 `.`). DEV/PROD 및 공통 Module을 합치지 않습니다.
4. 필요하면 선택한 루트에 속한 .tfvars 하나의 전체 ZIP 상대 경로를 입력합니다. 자동 적용 대상 terraform.tfvars 또는 *.auto.tfvars가 선택되지 않았으면 통신 판정을 제한합니다. 다중 tfvars 및 Terraform 전체 우선순위는 현재 미지원입니다.
5. 구성 분석 및 교체를 선택합니다. 성공 시 구조도와 입력 정보에서 루트/파일 경로/제한을 확인합니다. 입력 오류 시 서버의 이전 구성은 유지됩니다.

예: `infra/environments/dev/main.tf`, `infra/environments/dev/terraform.tfvars`, `infra/modules/network/main.tf`가 있으면 루트 `infra/environments/dev`, tfvars `infra/environments/dev/terraform.tfvars`를 지정합니다.

현재 H2b는 루트 문서만 해석합니다. ZIP 내부 경로와 소스 바이트의 지문을 보존하되 Child Module 전개는 H2d에서 연결할 예정입니다. Module만 선언한 루트는 빈 부분 구조도와 제한으로 표시됩니다. 폴더 직접 선택과 .tf.json/.tfvars.json, 미지원 복합 표현식, 반복문, 다중 tfvars 및 완전한 연속 경로 분석은 아직 구현되지 않았습니다.

## 입력 한계 및 안전성

압축 ZIP 5 MiB 이하, 총 항목 500개 이하, 전체 선언 압축 해제 크기 20 MiB 이하, 허용 소스 200개/5 MiB 이하, 선택 루트 .tf/.tfvars 합계 50개 및 리소스 300개 이하. UTF-8 .tf/.tfvars만 읽으며 다른 일반 파일은 무시합니다. State/자격 증명/키 파일명 및 경로, 위험 경로, 중복/대소문자 충돌, 파일/디렉터리 충돌, 링크, 암호화 ZIP, override, 미지원 JSON HCL은 거부합니다. .git/.terraform은 자동 해석하지 않습니다. 디스크에 ZIP을 풀지 않으며 제출 소스만 일시적으로 메모리에서 읽습니다. 이 제한은 개발 기준이며 Phase 8 OS 격리·성능·브라우저 검수 완료를 의미하지 않습니다.

## H2b 제한 표현식 해석

동일 Root의 variable/locals, 명시 tfvars, 제한된 list/map(string/number/bool), 인덱스/속성 접근, 정수 + - *, IPv4 cidrsubnet(), lookup(), merge(), length()를 지원합니다. 예: `cidrsubnet(local.vpc_cidr, 8, 1)`. 결과는 기존 허용 네트워크 필드에 한해서만 적용합니다. CIDR/IP 목록 전체도 각 항목이 검증된 경우에만 적용합니다. 미확정/민감 변수, 순환 참조, 암시적 형 변환, 지원되지 않는 함수·표현식은 해석하지 않으며 관련 통신 판정을 제한합니다. 함수의 모든 인자가 확정되어야 합니다. count/for_each/dynamic, 로컬 Module 전개, 템플릿, 전체 Terraform 함수·타입·Plan 통합은 미완료입니다. 외부 Module 요청과 Terraform/provider/host 파일 실행·조회는 금지합니다.

## H2c.1 반복 리소스 구조도 후보

Root의 지원 네트워크 리소스에서 확정된 정수 count(0~128) 및 제한 Map for_each(최대 128개, 키는 영문·숫자·밑줄·하이픈 1~64자)를 전개합니다. count.index, each.key/value는 해당 인스턴스 내부에서만 사용하며 허용된 네트워크 속성 및 단일 인덱스 참조에 적용합니다. 인스턴스 주소 예: `aws_subnet.s[0]`, `aws_subnet.s["dev"]`. 인덱스가 없는 기존 선언으로 대체하지 않습니다. 전체 최대 300 인스턴스, 반복 전개 속성 직렬화 크기 5 MiB 제한. 반복이 포함된 Root는 아직 구조도 후보 전용이며 Packet Trace 판정은 제한합니다. 미확정 반복은 원 선언을 보존합니다. 전체 리소스가 0개인 입력은 기존 빈 입력 오류 정책을 따릅니다. dynamic, Set, 일반 for 표현식, Module 반복, 인덱스 정책 및 세션 통합은 미완료입니다. 원격 Module은 V1 미지원이며 외부 요청·실행을 하지 않습니다.

## H2c.2a 반복 리소스 Packet Trace

이전 H2c.1의 일괄 제한은 아래 범위에 한해 해제됩니다. 동일 Root에서 확정된 count 및 제한 Map for_each를 전개하고, 정확한 단일 리소스 주소/속성으로 Subnet·Route Table·SG·NACL을 연결합니다. 명시적인 IPv4 주소를 가진 서로 다른 지원 엔드포인트가 두 개 이상 필요하며, 직접 동일 VPC TCP/UDP 세션 및 기존 완전성 가정 범위에서만 판정합니다. 인덱스별 요청·응답은 각각 평가합니다. 미확정 반복, 없는 인덱스, 지원하지 않는 리소스, Module, dynamic, 주소 소유 미확정/중복 등은 제한 상태로 유지됩니다. 제한된 입력에서도 구조도 후보는 볼 수 있습니다. 조건부 정적 분석이지 실제 통신 증거가 아닙니다. 원격 Module은 V1 미지원이며 외부 요청을 하지 않습니다. Module 계층 주소, Set/for/dynamic, Plan 통합 및 공식 Terraform 교차 검증은 후속 필수 기능입니다.

## H2c.2b 제한 Dynamic 정책 전개

Root의 aws_security_group 및 aws_network_acl/aws_default_network_acl ingress/egress, aws_route_table/aws_default_route_table route에서 확정된 list/map 기반 dynamic 블록을 전개합니다. 기본 또는 명시적 iterator의 key/value를 해석하고 기존 정적 블록과 병합합니다. 리소스 count/Map for_each의 개별 인스턴스 내부에서도 적용합니다. 지원 필드와 기존 직접 IPv4 세션 범위에 한정됩니다. 해석할 수 없는 블록은 리소스 단위로 원본 dynamic을 보존하여 통신 판정을 제한합니다. 빈 단독 반복(명시적 빈 속성과 구별), 중첩 dynamic, labels, Set/for 및 기타 미지원 표현식은 제한 유지. 기존 Local Route 중복은 UNKNOWN, 중간장비 및 외부 경로의 확대는 별도 필수 청산 항목입니다. 전개는 Root 전체 최대 3,000개 동적 블록 및 5 MiB 생성 속성 제한을 따릅니다. 원격 Module 미지원 및 외부 조회 금지 원칙은 유지됩니다.

## H2c.3 문자열 Set 및 제한 컬렉션 표현식

문자열만 포함된 toset(list), set(string) 변수, 문자열 Set의 for_each 및 지원 dynamic 정책 반복을 지원합니다. 중복 문자열 제거, 각 Set 요소는 key/value 동일, 인덱스 접근 금지. 단일 단계 List/Map for 표현식은 기존 순수 표현식 범위에서 값 또는 key/value 반복과 Boolean if 필터를 지원합니다. Map 및 문자열 Set은 사전순, List는 입력 순서. 혼합 타입 자동 변환, 중첩 for/dynamic, 그룹핑, 빈 입력 for 및 미지원 표현식은 제한 유지. 원격 Module V1 미지원, 외부 실행/조회 금지.

## H2d.1 고정 로컬 Module 구조도 후보

ZIP 내부의 ./ 또는 ../ 상대 경로를 사용하는 고정 Module 호출을 해석합니다. 동일 소스의 별도 호출은 독립 주소와 변수 범위를 갖습니다. 중첩 Module, 확정된 제한 리터럴 입력, 민감하지 않은 직접 리소스 ID output 및 직접 input 연결을 지원합니다. 호출 64개, 깊이 8, 전체 리소스 300개 및 속성 5 MiB 제한. 선택 Root 외부라도 ZIP 내부에 있는 상대 경로만 허용하며 다른 환경의 문서는 호출된 경우에만 해석합니다. 누락·순환 참조·원격 경로·Module count/for_each/메타 인자는 미확정 또는 미전개 처리합니다. Child tfvars는 읽지 않습니다. Module이 포함된 프로젝트는 아직 구조도 후보 전용이며 Packet Trace는 제한됩니다. 원격 Module V1 미지원, 자동 다운로드 및 Terraform/Provider 실행 금지.

## H2d.2 고정 로컬 Module의 제한된 Packet Trace (최신 안내)

이 절은 H2d.1의 구조도 전용 안내를 대체합니다. 프로젝트 ZIP에서 선택 Root와 호출된 로컬 Module을 전개하고, 전체 계층 주소(예: `module.front.module.node.aws_instance.web`)를 기준으로 SG·NACL·Route Table 및 명시적 IPv4 엔드포인트를 연결합니다. 적격 구성은 직접 동일 VPC TCP/UDP 요청 및 조건부 반환 경로를 분석할 수 있습니다. 두 개 이상의 엔드포인트, 소속 VPC/Subnet, 명시적 IP 및 SG 참조, 지원 정책 관계가 확인되어야 합니다. 동일 VPC 내 중복 IP, 겹치는 Subnet, 누락/잘못된 참조, 원격 또는 미전개 호출, 미지원 리소스나 Provider 설정, 미선택 자동 tfvars 등은 제한됩니다. 제한된 고정 Module 내부 리소스 반복은 기존 H2c 적격성 범위에서만 후보가 됩니다. Module 호출의 count/for_each와 복합 I/O는 아직 지원되지 않습니다. Route 대상이나 상태가 불명확하면 UNKNOWN이며 HCL만으로 실제 blackhole을 확인할 수 없습니다. 화면의 정적 판정은 명시적 가정에 따른 결과이며 실제 연결 성공을 뜻하지 않습니다. V1 원격 Module 미지원 및 다운로드 금지, 로컬 분석기 외부 통신/자격증명 접근/실제 패킷 송신/Terraform 실행 금지는 그대로 유지됩니다. H2d.2 사용자 적용 회귀 및 Phase 8 최종 검수는 별도입니다.


## H2d.3a 반복 로컬 Module (최신 개발 후보 안내)

H2d.2 고정 Module 안내에 더하여 값이 확정된 비어 있지 않은 `count` 및 `for_each`(Map, 문자열 Set) 호출을 지원합니다. `module.nodes[0].aws_instance.x`, `module.nodes["dev"].aws_instance.x`처럼 인스턴스 전체 주소로 구분하며 입력의 `count.index`, `each.key`, `each.value`와 단일 ID output의 정확한 인덱스 참조를 처리합니다. 기존 직접 IPv4 통신 적격성 검사에 합격한 경우에만 Packet Trace가 활성화됩니다. 빈 반복, 미확정 값, 잘못된 인덱스, 복합 symbolic ID 입출력, 반복 리소스에서 동적으로 선택하는 Module output 등은 아직 제한되며 H2d.3b 및 필수 청산 게이트에서 관리합니다. Registry/Git/HTTP Module은 V1 미지원이며 다운로드하지 않습니다. 실제 통신·AWS·Phase 8 실측과 별개입니다.


## H2d.3b 복합 로컬 Module 입출력 (개발 후보 안내)

H2d.3a 범위에 더해 List/Map/Object 내부의 직접 리소스 ID를 전체 계층 주소로 유지하고 `module.net.bundle.subnet`, `module.net.bundle.groups[0]`, `var.bundle.groups` 등 확정된 속성 및 인덱스를 해석합니다. 단일 ID와 SG ID 리스트 등 지원된 슬롯에만 연결하며, 기존 직접 IPv4 적격성 검사를 통과해야 Packet Trace가 활성화됩니다. 복합 child 변수 타입은 제한된 list/map/object와 primitive의 정확한 일치를 지원하며 자동 형변환은 하지 않습니다. 민감/미확정 값, 누락 키, 잘못된 타입, splat 및 미지원 표현식은 제한됩니다. count=0/빈 for_each는 리소스를 생성하지 않으나 선언 검증 전까지 분석 제한을 유지합니다. 복합 root/default 타입, 반복 리소스 내부의 동적 Module 선택 등 잔여 기능은 필수 청산 대상입니다. 원격 Module 다운로드, Terraform/Provider 실행, 실제 패킷, 외부 통신 및 자격증명 접근 금지 원칙은 유지합니다.

## H2d.4a 복합 변수 및 반복 리소스의 Module 선택 (개발 후보 안내)

기존 H2d.3b의 복합 child 입력 타입 검사기를 Root 및 Child의 기본값·명시 입력에 공통 적용합니다. 제한된 `list`, `map`, `object`의 중첩 타입은 정확한 일치만 지원하며, 자동 형변환·optional·민감 변수·미확정 값·잘못된 default는 지원하지 않습니다. 반복 리소스의 `module.nodes[count.index].sg`, `module.nodes[each.key].sg`처럼 첫 Module 인덱스가 현재 반복 스코프에서 확정되는 참조는 전개 후 기존 ID 검증 및 Packet Trace 적격성 검사를 거칩니다. 미확정 인덱스, 잘못된 타입 및 존재하지 않는 인스턴스는 제한됩니다. 후속 복합 인덱스의 동적 선택, Splat, 일반 symbolic 연산 및 빈 Module 선언의 완전 검증은 잔여 과제입니다. 원격 Module V1 미지원, 외부 송수신·실제 패킷 송신·AWS 자격증명 접근·Terraform 실행 금지 및 Phase 8 보안 계약은 유지합니다. 실제 HCL 연동 및 전체 회귀는 사용자 검수 대기입니다.


## H2d.4b Splat 및 후속 동적 인덱스 (개발 후보 안내)

확정된 비어 있지 않은 count 기반 `aws_security_group.web[*].id`, `module.nodes[*].sg`, symbolic List의 단일 full splat을 지원합니다. 후속 속성/인덱스는 각 요소에 적용되며 숫자 순서와 전체 리소스 주소를 보존합니다. `module.nodes[count.index].bundle.groups[var.pick[count.index]]`와 같이 반복 스코프에서 확정 가능한 후속 인덱스도 처리합니다. 실제 AWS ID 조회 없이 기존 정책 및 직접 IPv4 적격성 검사를 유지합니다. Map/Set 및 단일 객체 splat, legacy/nested splat, 빈 반복, 일반 symbolic 연산, 미확정 인덱스 등은 제한됩니다. 원격 Module V1 미지원과 보안 계약 및 필수 기능 청산 유지. 전체 사용자 검수 대기.


## H2d.5a Symbolic Collection for (개발 후보 안내)

`[for g in module.nodes[*].sg : g]`, `{for k,g in var.groups : k => g}`, `[for row in var.groups : row.group if row.enabled]`처럼 확정된 비어 있지 않은 Collection의 단일 for 표현식과 명시적 Boolean 필터를 처리합니다. 원본 리소스 주소를 보존하며 Map 키는 정렬 순서로 순회하고 중복 및 비문자열 결과 키를 제한합니다. 일반 문자열은 리소스 ID 참조로 승격하지 않습니다. 중첩 for, symbolic locals 및 함수·산술, 반복 변수에 의존하는 추가 인덱스, 빈 Module 적격성은 후속 필수 청산 대상으로 유지합니다. 실제 HCL 및 전체 사용자 회귀 대기. 원격 Module 미지원 및 보안 계약 유지.


## H2d.5b Symbolic locals 및 구조 함수 (개발 후보 안내)

`local.groups`, `concat(local.groups_a,local.groups_b)`, `merge(local.a,local.b).group`, `lookup(local.groups,"dev",local.default_group)`, `keys(local.groups)`, `values(local.groups)`, `length(local.groups)` 등 확정된 구조의 참조 변환을 지원합니다. locals는 선언 스코프에서만 해석하며 현재 리소스의 count/each를 상속하지 않습니다. for 안의 `[k]`처럼 확정된 단순 키를 선택할 수 있습니다. 실제 ID 문자열에 의존하는 연산이나 자동 형변환, 일반 함수와 복합 인덱스, 빈 Module 적격성 등은 여전히 제한됩니다. 기존 정책 분석 적격성, 원격 Module V1 미지원, 보안 계약 및 필수 기능 청산 게이트 유지. 사용자 전체 회귀 및 실제 HCL 검수 대기.


## H2d.5c.1 빈 로컬 Module 정적 선언 (개발 후보 안내)

`count = 0`, 빈 Map/문자열 Set `for_each`는 인스턴스를 생성하지 않습니다. ZIP 내부 유효한 로컬 소스에 리소스나 중첩 호출이 없고 입력 변수·기본값·output이 지원되는 정적 literal 선언에 한정되면 빈 호출 자체의 제한을 해제합니다. 다른 네트워크 리소스의 기존 적격성 검사는 그대로 수행합니다. 필수 입력 누락·미선언/예약 입력·중복 선언·잘못된 자료형, 표현식 의존/민감 값, 리소스 포함 선언 등은 제한됩니다. 빈 호출의 존재하지 않는 output을 참조하는 경우도 제한됩니다. 전체 Terraform 선언 검증이 아니며 잔여 기능 청산 및 사용자 전체 회귀 대기입니다. 원격 Module 미지원 및 보안 계약 유지.

## H2d.5c.2 중첩 빈 Module 선언 검사 (개발 후보 안내)

빈 상위 호출의 로컬 하위 Module을 인스턴스 생성 없이 검사합니다. 리소스 없는 정적 선언 트리, literal 입력/출력 및 제한된 literal count/Map for_each만 적격성 후보입니다. ZIP 내부 소스 존재, 순환/경로, 메타 인자, 입력 및 중복 선언을 검사합니다. 리소스가 포함된 경우 리소스 선언 구조와 중복 및 count/for_each 동시 설정을 진단하지만 Provider 스키마와 표현식이 검증되지 않았으므로 Packet Trace 제한은 유지합니다. 별도 비활성 선언 방문 64개 및 깊이 8단계 제한. 하위 인스턴스 및 output을 생성하지 않으며 원격 소스 다운로드나 Terraform/Provider 실행이 없습니다. 기존 적격성 및 필수 청산 게이트 유지.


## H2e.1 Plan 주소 및 값 상태 (개발 후보)

지원되는 계층 주소는 HCL과 같은 주소로 보존합니다. 그 외 복잡한 주소는 기존 불투명 ID와 분석 제한을 유지합니다. Plan 입력 지문은 v2로 변경되어 이전 Plan의 저장 결과와 배치를 그대로 재사용하지 않습니다. API snapshot/context의 plan_attribute_status는 허용 네트워크 속성 및 실제 ID의 값 자체가 아닌 상태만 제공하며, 민감 마스크·미확정 마스크·누락·참조 실패를 구분합니다. 복합 속성 전체의 보수적 상태이고 상세 화면은 후속 H4 대상입니다. HCL 참조 힌트는 실제 ID 관계를 대신하지 않으며 기존 직접 IPv4 Packet Trace 허용 범위는 확대하지 않습니다. 미확정 IP를 임의 할당하지 않습니다.

### H2e.2 Plan mask detail and address constraint candidates
API snapshot/context adds `mask_detail` to each `plan_attribute_status` row: allowlisted attribute paths (field names and list indices), status, and `detail_incomplete`. No raw masked values or arbitrary map keys. Whole-field omission and Packet Trace restrictions remain unchanged. `plan_address_constraints` may contain an unresolved EC2 private IP's candidate subnet CIDR envelope when known resolved subnet/VPC membership and valid contained IPv4 CIDRs exist. This is not an AWS-assignable pool, actual IP, or communication decision. No sensitive IP candidate is generated. Web presentation and actual constraint evaluation remain future mandatory requirements.

### H2e.3 Plan relationship evidence (개발 후보)
`plan_relationship_evidence` API 메타데이터는 허용된 직접 네트워크 참조 속성의 `resolved_targets`(확정 ID로 연결된 논리 주소)와 `candidate_targets`(configuration 의존성 후보)를 분리합니다. 중첩·반복 Module은 해당 인스턴스의 스코프에서만 후보를 찾습니다. 다중 인스턴스 후보를 임의로 선택하지 않습니다. `CANDIDATE_OVERLAP`, `NO_CANDIDATE_OVERLAP`, `NO_RESOLVED_ID`, `NO_SUPPORTED_CANDIDATE`는 근거 비교 상태일 뿐 참조 일치 보증/설정 오류/통신 판정이 아닙니다. `multiple_instances`, `unsupported_reference_present`, `detail_incomplete`를 함께 확인해야 합니다. 민감 속성은 근거에서 제외합니다. Module output 및 중첩 정책 표현식 등은 해석하지 않습니다. 기존 ID 기반 그래프와 통신 분석 제한은 유지하며 후보로 미확정 소속을 확정하거나 주소 범위를 생성하지 않습니다. 신규 상세 화면은 H4 통합 대상입니다.

### H2e.4a 공통 IaC 근거 (개발 후보)
`/api/context`의 `snapshot.iac_common_model`에서 HCL 선언 참조와 Plan ID 관계를 동일한 주소/필드 구조로 확인할 수 있습니다. 출처는 각각 `EXACT_HCL_DECLARATION_LINK`, `RESOLVED_PLAN_ID_LINK`로 구분합니다. 정책 필드의 존재/값 상태만 나타내며 정책 동등성이나 통신 성공을 판단하지 않습니다. 기존 분석 제한은 변경하지 않습니다. 한국어 전용 UI는 H4에서 통합 예정입니다.

## 사용자 독립 보안 검증
`CLOUDPATH_USER_SECURITY_VERIFICATION.md`와 `CLOUDPATH_SECURITY_EVIDENCE_REPORT.md`를 참조한다. 현재 개발 초안이며 실제 보안 실측 완료가 아니다. Collector 사용은 선택 사항이며 독립 오프라인 입력 경로를 유지한다.


### Terraform 인터넷 방향 시나리오 저장과 재현

Terraform 프로젝트 ZIP을 적용한 뒤 Packet Trace의 분석 범위에서 **인터넷 방향**을 선택합니다. 출발 리소스, 외부 공인 IPv4와 TCP 포트를 지정해 분석을 실행합니다. 결과에서 **같은 Terraform 구성으로 통합 경로 분석 열기**를 선택하면 현재 입력의 인터넷 방향 분석이 열립니다. 출발지·목적지·포트와 필요한 가정을 입력하고 실행하세요. 각 검사에 표시된 리소스 링크로 구조도에서 관련 구성을 확인할 수 있습니다.

통합 경로 화면에서 **시나리오 저장·재현 → 현재 시나리오 저장**을 선택합니다. 같은 Terraform 구성으로 돌아왔을 때 저장한 시나리오 JSON을 가져와 입력을 확인한 뒤 다시 실행할 수 있습니다. 시나리오와 현재 입력의 지문이 다르면 가져오기가 거부됩니다. 정적 결과에서 실제 인터넷 세션의 성공 여부는 미확정입니다.
