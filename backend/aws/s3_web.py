"""Stateless S3 upload adapter; exact original bytes, no I/O or verdict changes."""
from ipaddress import IPv4Address
from backend.iac.upload_snapshot import validate_files, MAX_BYTES
from backend.aws.s3_unified_evidence import analyze_s3_unified
from backend.aws.s3_web_details import details

SIDECARS = ('identity','limits','organization','resource_organization','encryption','acl','manifest')
NETWORK_FILES = {'inventory':'inventory_raw','endpoints':'endpoint_raw','observation':'observation_raw','binding':'binding_raw','ecs':'ecs_raw','eks':'eks_raw','policy':'policy_raw','prefix_lists':'prefix_list_raw'}
SOURCE = {'ec2': (('client_ip',),()), 'ecs': (('task_id',),('ecs',)), 'eks': (('namespace','pod_name'),('eks','policy'))}
STATUS_KO = {
    'UNKNOWN':'판단 불가 (UNKNOWN): 제공된 증거가 충분하지 않습니다.',
    'NOT_EVALUATED':'해당 검사는 수행되지 않았습니다.',
    'CONDITIONAL_ACCESS_CANDIDATE':'입력 구성 기준 접근 가능 (조건부).',
    'NETWORK_PATH_BLOCKED_CANDIDATE':'선택한 네트워크 경로에서 차단.',
    'ENDPOINT_POLICY_BLOCK_CANDIDATE':'Endpoint 정책에서 차단.',
    'CONDITIONAL_CANDIDATE':'입력 구성 기준 통신 가능 (조건부).',
    'EXPLICIT_DENY':'해당 정책 계층에서 명시적 거부 확인.',
    'NO_MATCHING_ALLOW':'제출된 해당 정책 계층에서 일치하는 허용이 확인되지 않았습니다.',
    'ASSERTED_REQUEST_CORRELATED':'제출된 요청과 증거의 일치 확인.',
    'ALLOW_CANDIDATE':'해당 검사에서 허용 조건 충족.',
    'CONDITIONAL':'선행 요청 성립 등 해당 조건 충족 시 가능.',
    'BLOCKED':'해당 분석 경로에서 차단으로 판정되었습니다.',
    'CONDITIONAL_RESPONSE_BLOCKED':'조건부 요청에 대한 응답 경로 차단입니다.',
}
REASON_KO = {
    'UNIFIED_MANIFEST_MISSING':'통합 Manifest가 제출되지 않았습니다.',
    'INPUT_DIGEST_MISMATCH':'원본 입력 바이트의 SHA-256이 Manifest와 일치하지 않습니다.',
    'NETWORK_RESULT_IDENTITY_MISMATCH':'재계산한 네트워크 결과 지문이 일치하지 않습니다.',
    'EXACT_INPUTS_AND_ASSERTED_TIME_WINDOW':'입력 지문과 주장된 수집 시간 범위를 대조했습니다.',
    'REQUEST_ASSERTION_MISSING':'동일 가상 요청이라는 명시적 주장이 없습니다.',
    'EVIDENCE_TIME_MISSING':'증거 수집 시각이 누락되었습니다.',
    'EVIDENCE_TIME_SCOPE_UNCONFIRMED':'증거 수집 시각의 허용 범위를 확인할 수 없습니다.',
    'SUBMITTED_POLICY_LAYER':'제출된 정책 계층에 대한 독립 검사입니다.',
    'NETWORK_REQUEST_BINDING':'네트워크와 요청 증거의 연결이 미확정입니다.',
    'IAM_INVENTORY_SOURCE_BINDING':'IAM 등록 모델과 출발지 연결이 미확정입니다.',
    'ORGANIZATION_GUARDRAILS':'조직 제약의 통과 후보가 확인되지 않았습니다.',
    'KMS_COMPOSITION_UNSUPPORTED_OR_UNKNOWN':'KMS 통합 조건이 미지원 또는 미확정입니다.',
}

def explain(code, mapping):
    if code is None: return None
    return {'code':code,'text_ko':mapping.get(code,'한국어 설명 미등록: 원본 판정 코드와 증거를 확인하세요.')}

def korean_summary(r):
    net=(r['components']['network'] or {}).get('network') or {}
    return {'integrated':explain(r['integrated_status'],STATUS_KO),
            'evidence':explain(r['evidence_status'],STATUS_KO),
            'evidence_reason':explain(r['evidence_reason'],REASON_KO),
            'request':explain(net.get('request_status','NOT_EVALUATED'),STATUS_KO),
            'response':explain(net.get('response_status','NOT_EVALUATED'),{**STATUS_KO, 'CONDITIONAL_CANDIDATE':'요청이 전달되고 서비스가 응답할 경우 통신 가능.'}),
            'first_stop':r['first_stop'],
            'independent_findings':[{'layer':f['layer'],'status':explain(f['status'],STATUS_KO),'reason':explain(f['reason'],REASON_KO)} for f in r['independent_findings']],
            'unresolved':[explain(x,REASON_KO) for x in r['unresolved']],
            'details':details(r),
            'notice':'이 결과는 제출된 증거와 지원 분석 범위에 대한 정적 예측입니다. 실제 환경과 다를 수 있으며 증거의 진위, 실제 AWS 호출, 인증, API 성공 및 런타임 IAM 주체는 검증하지 않습니다.'}

def analyze_s3_upload(data,current_identity):
    if not isinstance(data,dict) or set(data)!={'input_identity','files','params'} or data['input_identity']!=current_identity:
        raise ValueError('Invalid or stale S3 request')
    files,params=data['files'],data['params']
    if not isinstance(files,dict) or not isinstance(params,dict): raise ValueError('Invalid S3 roles or parameters')
    required={'authorization'}; optional=set(SIDECARS)|{'what_if_overlay'}
    if params:
        kind=params.get('source_kind')
        if not isinstance(kind,str) or kind not in SOURCE or params.get('endpoint_type') not in ('Gateway','Interface'): raise ValueError('Invalid S3 network mode')
        fields,roles=SOURCE[kind]
        if set(params)!={'endpoint_id','endpoint_type','source_kind','source_port',*fields}: raise ValueError('Invalid S3 network parameters')
        required.update(('inventory','endpoints',*roles)); optional.update(('observation','binding','prefix_lists'))
        for k,v in params.items():
            if k=='source_port':
                if type(v) is not int or not 1<=v<=65535: raise ValueError('Invalid TCP port')
            elif not isinstance(v,str) or not 1<=len(v)<=512 or any(ord(c)<32 or ord(c)==127 for c in v): raise ValueError('Invalid S3 parameter')
        if kind=='ec2' and str(IPv4Address(params['client_ip']))!=params['client_ip']: raise ValueError('Explicit IPv4 required')
    if not required<=set(files)<=required|optional: raise ValueError('Incorrect S3 file roles')
    raw={}; total=0
    for role,entry in files.items():
        name,content=validate_files([entry],allow_plan=True)[0]
        if not name.endswith('.json'): raise ValueError('JSON evidence only')
        total+=len(content)
        if total>MAX_BYTES: raise ValueError('Total file size exceeds 5 MiB')
        raw[role]=content
    network=None
    if params:
        network=dict(params)
        network.update({NETWORK_FILES[k]:raw[k] for k in NETWORK_FILES if k in raw})
        for k in ('observation_raw','binding_raw'): network.setdefault(k,None)
    result=analyze_s3_unified(raw['authorization'],network=network,**{k:raw[k] for k in SIDECARS if k in raw})
    if 'what_if_overlay' in raw:
        from backend.aws.s3_iam_what_if import compare_identity_layer
        result['iam_what_if']=compare_identity_layer(raw['authorization'],raw.get('identity'),raw['what_if_overlay'],result,limits=raw.get('limits'),organization=raw.get('organization'),encryption=raw.get('encryption'))
    return {'result':result,'diagnostics_ko':korean_summary(result)}
