"""Presentation only: scoped rows referencing existing unified evidence; never re-evaluate."""
from copy import deepcopy

STATUS = {
 'UNKNOWN':'판단 불가 (UNKNOWN)', 'NOT_EVALUATED':'미평가', 'NOT_APPLICABLE':'해당 없음',
 'ALLOW_CANDIDATE':'허용 조건 충족', 'BLOCKED':'해당 경로 차단', 'CONDITIONAL':'조건 충족 시 가능',
 'CONDITIONAL_CANDIDATE':'입력 구성 기준 통신 가능 (조건부)', 'CONDITIONAL_RESPONSE_BLOCKED':'조건부 응답 경로 차단',
 'EXPLICIT_DENY':'명시적 거부', 'EXPLICIT_DENY_CANDIDATE':'해당 계층 명시적 거부 후보', 'NO_MATCHING_ALLOW':'일치하는 Allow 없음',
 'CORRELATED_CANDIDATE':'제출된 증거 연결 일치', 'IDENTITY_GRANT_CANDIDATE':'IAM 주체 권한 부여 조건 충족',
 'ORGANIZATION_PASS_CANDIDATE':'조직 제한 통과 조건 충족', 'ORGANIZATION_BLOCKED_CANDIDATE':'조직 제한 차단 후보',
 'NOT_REQUIRED_CANDIDATE':'별도 KMS 복호화 권한 불필요', 'DECRYPT_ACCESS_CANDIDATE':'KMS 복호화 권한 조건 충족',
 'BUCKET_ACCOUNT_OWNER_CANDIDATE':'버킷 계정 소유 조건 충족', 'ACL_DISABLED_CANDIDATE':'ACL 비활성화 조건 확인',
 'NO_RESTRICT_PUBLIC_BUCKETS_BLOCK_CANDIDATE':'이 요청에 대한 RestrictPublicBuckets 차단 근거 없음',
 'NO_DIRECT_GRANT_CANDIDATE':'직접 리소스 정책 부여 경로 없음', 'RESOURCE_GRANT_ALLOW_CANDIDATE':'직접 리소스 정책 부여 조건 충족',
 'RESOURCE_GRANT_BLOCKED_CANDIDATE':'직접 리소스 정책 부여 경로 차단 후보',
 'ASSERTED_CONFIGURATION_CANDIDATE':'제출된 IAM 구성 연결 조건 충족',
 'GATEWAY_DNS_PREFIX_CORRELATION_CANDIDATE':'DNS 주소와 Prefix List 일치', 'ACTIVE_ROUTE_CANDIDATE':'활성 경로 선택 조건 충족',
 'ENDPOINT_CANDIDATE':'출발지 구성 일치', 'VPC_ENDPOINT_CONFIGURATION_CANDIDATE':'Endpoint 구성 일치',
 'POLICY_PATH_ALLOW_CANDIDATE':'해당 정책 경로 허용 조건 충족', 'POLICY_PATH_BLOCKED_CANDIDATE':'해당 정책 경로 차단 후보', 'TASK_ENDPOINT_CANDIDATE':'ECS Task 구성 일치', 'POD_ENDPOINT_CANDIDATE':'EKS Pod 구성 일치', 'ACCOUNT_READ_GRANT_CANDIDATE':'계정 ACL 읽기 부여 조건 충족',
 'IDENTITY':'IAM Identity Policy', 'RESOURCE_POLICY':'리소스 정책', 'CROSS_ACCOUNT_IDENTITY_AND_RESOURCE':'교차 계정 IAM 및 리소스 정책', 'CROSS_ACCOUNT_IDENTITY_AND_ACL':'교차 계정 IAM 및 ACL',
 'SAME_ACCOUNT':'동일 계정', 'CROSS_ACCOUNT':'교차 계정',
 'S3_REQUEST_GRANT_CANDIDATE':'동일 요청에 대한 권한 부여 후보',
 'S3_REQUEST_EXPLICIT_DENY_CANDIDATE':'동일 요청에 일치하는 정책의 명시적 거부 후보',
 'S3_REQUEST_ENDPOINT_NO_ALLOW_CANDIDATE':'선택한 Endpoint 정책에 일치하는 허용 없음',
 'S3_REQUEST_NO_SUPPORTED_GRANT_CANDIDATE':'지원하는 권한 부여 경로에서 일치하는 허용 없음',
}
REASON = {
 'MATCHING_IPV4_PREFIX_LIST_RULE':'목적지 주소가 관리형 Prefix List 및 SG 규칙과 일치합니다.',
 'MATCHING_ACL_RULE':'NACL 규칙과 주소·프로토콜·포트 조건이 일치합니다.',
 'MATCHING_GATEWAY_ENDPOINT_ROUTE':'선택된 라우팅 경로가 Gateway Endpoint를 가리킵니다.',
 'REQUIRES_SERVICE_RETURN_TO_SOURCE':'서비스가 출발지로 응답해야 합니다.',
 'REQUIRES_ESTABLISHED_TRACKED_REQUEST':'선행 요청이 성립하고 연결 추적이 유지되어야 합니다.',
 'OBSERVED_ACTIVE_ROUTE':'제출된 경로의 상태가 active입니다.',
 'MATCHED_GATEWAY_ENDPOINT_ROUTE_CONFIGURATION':'Gateway Endpoint와 라우팅 테이블 구성이 일치합니다.',
 'OBSERVED_PRIMARY_EC2_ENDPOINT_CANDIDATE':'제출된 EC2 기본 IPv4 및 ENI와 일치합니다.',
 'MATCHING_GRANT_AND_ENDPOINT_ALLOW':'제출된 부여 정책과 Endpoint Allow가 일치합니다.',
 'IAM_ASSERTED_ATTACHMENT_CORRELATED':'제출된 IAM 정책 연결과 문서가 일치합니다.',
 'ASSERTED_ABSENT':'제출된 증거에 해당 제한이 없다고 명시되어 있습니다.',
 'ASSERTED_EXEMPT_SCOPE':'제출된 증거에서 적용 제외 범위로 명시되었습니다.',
 'IDENTITY_AND_ASSERTED_LIMITS_ALLOW':'IAM 부여와 제출된 제한 조건을 충족합니다.',
 'NO_ASSERTED_ORGANIZATION_BLOCK':'제출된 조직 제한에서 차단 조건이 발견되지 않았습니다.',
 'NO_KMS_OBJECT_ENCRYPTION':'객체의 제출된 암호화 방식은 KMS를 요구하지 않습니다.',
 'NO_KMS_DECRYPT_REQUIREMENT':'이 분석에서 별도 KMS 복호화 조건이 요구되지 않습니다.',
 'BUCKET_OWNER_ENFORCED':'Bucket Owner Enforced 설정입니다.',
 'NO_SUPPORTED_EXACT_PRINCIPAL_GRANT':'지원 범위의 정확한 주체 직접 부여가 없습니다.',
 'SUBMITTED_POLICY_LAYER':'해당 제출 정책 계층의 독립 검사입니다.',
 'MATCHED_ASSERTED_S3_REQUEST_CONTEXT':'제출된 Endpoint 경로와 S3 가상 요청의 조건을 대조했습니다.',
 'S3_INTERFACE_BUCKET_DNS_NAME_UNCONFIRMED':'제출된 DNS 이름이 선택한 Interface Endpoint의 S3 Bucket 요청용 이름과 일치하지 않습니다.',
 'S3_REQUEST_POLICY_BINDING_UNCONFIRMED':'동일 가상 요청의 Manifest와 Endpoint 경로 증거를 연결할 수 없습니다.',
 'S3_REQUEST_POLICY_ACCOUNT_SCOPE_UNCONFIRMED':'계정 범위 또는 주체 유형의 근거를 확인할 수 없습니다.',
 'S3_REQUEST_POLICY_IAM_ATTACHMENT_UNCONFIRMED':'가상 요청의 IAM 주체와 정책 연결을 확인할 수 없습니다.',
 'S3_REQUEST_POLICY_IAM_SOURCE_UNCONFIRMED':'제출된 IAM 주체를 이 경로의 출발지와 연결할 수 없습니다.',
 'S3_REQUEST_POLICY_BUCKET_SCOPE_UNCONFIRMED':'제출된 Bucket과 대상 리소스 소유 관계를 확인할 수 없습니다.',
 'S3_REQUEST_POLICY_LAYER_UNRESOLVED':'해당 정책 계층의 요청 조건을 확인할 수 없습니다.',
 'S3_REQUEST_POLICY_LAYER_CORRELATED':'제출된 정책 계층과 가상 요청의 조건을 대조했습니다.',
 'S3_REQUEST_MATCHING_CORRELATED_DENY':'가상 요청의 조건에 명시적 거부가 일치하는 정책 계층이 있습니다.',
 'S3_REQUEST_CORRELATED_ENDPOINT_NO_ALLOW':'선택한 Endpoint의 제출 정책 전체에서 일치하는 허용이 확인되지 않았습니다.',
 'S3_REQUEST_CORRELATED_GRANT':'제출한 가상 요청에 대해 지원하는 권한 부여와 조건부 경로가 일치합니다.',
 'S3_REQUEST_CORRELATED_DIRECT_GRANTS_ABSENT':'제출된 동일 계정 IAM과 Bucket의 지원 직접 부여 경로에 일치하는 허용이 없습니다.',
 'S3_REQUEST_POLICY_CONSTRAINTS_UNRESOLVED':'권한 부여 또는 차단 후보를 연결하는 데 필요한 근거가 미확정입니다.',
}
STAGES = {'SOURCE_SG_EGRESS':'출발지 SG 송신','SOURCE_NACL_EGRESS':'출발지 NACL 송신','GATEWAY_ROUTE':'Gateway 라우팅','GATEWAY_RETURN':'Gateway 응답','DESTINATION_NACL_INGRESS':'응답 NACL 수신','DESTINATION_SG_INGRESS':'응답 SG 수신','ENDPOINT_POLICY':'Endpoint 정책'}
FIELDS = {'submitted_status':'제출 문서 독립 판정','request_path_status':'요청 경로 판정','grant_path':'지원 부여 경로','deny_layers':'거부 근거 정책 계층','group_id':'SG ID','rule_index':'규칙 인덱스','acl_id':'NACL ID','rule_number':'NACL 규칙 번호','prefix_list_id':'Prefix List ID','prefix_list_version':'Prefix List 버전','matched_cidr':'일치 CIDR','eni_id':'ENI ID','subnet_id':'Subnet ID','evaluation_mode':'평가 방식','route_table_id':'Route Table ID','hostname':'DNS 이름','ip':'IPv4','ttl_seconds':'TTL (초)','resolved_at':'제출된 DNS 시각','collected_at':'제출된 수집 시각','instance_id':'Instance ID','endpoint_id':'Endpoint ID','endpoint_type':'Endpoint 유형','service_name':'서비스','encryption_mode':'암호화 방식','key_arn':'KMS Key ARN','effective_mode':'유효 구성 모드','base_layer':'기준 계층','input_identity':'입력 지문'}

def details(result):
    c=result['components']; net=(c.get('network') or {}).get('network') or {}; sections=[]
    def section(title):
        rows=[];sections.append({'title':title,'rows':rows});return rows
    def add(rows,label,path,obj,status='status',reason='reason',fields=()):
        if not isinstance(obj,dict):
            rows.append({'label':label,'code':None,'text_ko':'평가 결과 없음','reason':None,'reason_ko':None,'facts':[],'path':path,'evaluation_mode':None});return
        code=obj.get(status); why=obj.get(reason)
        facts=[{'label':FIELDS.get(k,k),'value':deepcopy(obj[k])} for k in fields if k in obj and obj[k] is not None]
        rows.append({'label':label,'code':code,'text_ko':STATUS.get(code,'설명 미등록 — 원본 판정 확인') if code is not None else '판정 정보 없음','reason':why,'reason_ko':REASON.get(why,'설명 미등록 — 원본 근거 확인') if why is not None else None,'facts':facts,'path':path,'evaluation_mode':obj.get('evaluation_mode')})
    rows=section('요청 및 증거 범위')
    for key,label in [('account_scope','계정 범위'),('grant_path','권한 부여 경로'),('authorization_status','최종 권한 판정'),('api_status','실제 API 성공'),('runtime_identity_status','런타임 IAM 주체')]:
        add(rows,label,key,{'status':result.get(key)})
    rows=section('네트워크 구성 및 경로 선택')
    for key,label in [('source_endpoint','출발지'),('endpoint_configuration','VPC Endpoint'),('dns_evidence','DNS 및 Prefix List'),('route_selection','선택 경로')]:
        add(rows,label,'components.network.network.'+key,net.get(key),fields=FIELDS)
    if c.get('network') is not None:
        add(rows,'Endpoint 경로와 S3 요청 연결','components.network',c['network'],'binding_status','binding_reason')
    for key,title in [('request','네트워크 요청 경로'),('response','네트워크 응답 경로')]:
        rows=section(title)
        for i,obj in enumerate(net.get(key) or []):
            stage=obj.get('stage');add(rows,STAGES.get(stage,stage or '단계 미등록'),f'components.network.network.{key}[{i}]',obj,fields=FIELDS)
        if not rows:add(rows,'경로 검사 결과','components.network.network.'+key,None)
    rows=section('IAM 및 S3 정책 계층 — 독립 검사')
    base=c.get('cross_account') if result['account_scope']=='CROSS_ACCOUNT' else c.get('authorization'); basekey='cross_account' if result['account_scope']=='CROSS_ACCOUNT' else 'authorization'
    for key,label in [('identity','IAM Identity Policy'),('bucket','Bucket Policy'),('endpoint','Endpoint Policy')]:
        add(rows,label,f'components.{basekey}.layers.{key}',(base or {}).get('layers',{}).get(key),fields=('complete_asserted','matching_allows','matching_denies','unresolved_statements'))
    for key,label,st in [('identity','IAM 정책 연결','identity_status'),('limits','IAM 권한 부여','identity_grant_status'),('organization','조직 제약 종합','organization_status'),('resource_grant','직접 리소스 부여','status'),('inventory_source_binding','등록 구성 / 출발지 연결','status'),('cross_account','교차 계정 정책 경로','policy_path_status')]:
        add(rows,label,'components.'+key,c.get(key),st,fields=('attachments','effective_mode','base_layer'))
    for key,children in [('limits',('boundary','session')),('organization',('scp','rcp'))]:
        for child in children:add(rows,child.upper(),f'components.{key}.{child}',(c.get(key) or {}).get(child),fields=('levels',))
    correlated=c.get('request_authorization')
    if correlated is not None:
        rows=section('동일 가상 요청의 정책 조건')
        for key,label in [('identity','IAM Identity Policy'),('bucket','Bucket Policy'),('endpoint','Endpoint Policy'),
                          ('boundary','Permissions Boundary'),('session','Session Policy'),('scp','SCP'),('rcp','RCP')]:
            entry=correlated['layers'][key]
            # Original independent result remains visible when this layer cannot be correlated.
            add(rows,label,'components.request_authorization.layers.'+key,entry,fields=('submitted_status',))
        add(rows,'권한 조건 종합','components.request_authorization',correlated,fields=('request_path_status','grant_path','deny_layers'))
    rows=section('암호화 및 객체 소유권 / 공개 접근 제한')
    add(rows,'KMS 객체 암호화','components.kms',c.get('kms'),'kms_status',fields=('encryption_mode','key_arn'))
    add(rows,'KMS 통합 제약','components.kms_composition',c.get('kms_composition'))
    for parent in ('kms','kms_composition'):
        for key,obj in (c.get(parent) or {}).get('layers',{}).items():
            add(rows,('KMS 정책' if parent=='kms' else 'KMS 통합 제한')+' · '+key,f'components.{parent}.layers.{key}',obj,fields=('matching_allows','matching_denies','levels'))
    for key,label in [('ownership_status','객체 소유권'),('acl_status','ACL'),('public_access_status','공개 접근 제한')]:
        add(rows,label,'components.acl',c.get('acl'),key,fields=('effective_public_access_block','acl_read_candidate_refs'))
    return sections
