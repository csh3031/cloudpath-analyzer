"""Original local JSON in the existing Workspace. No file paths or collection."""
from backend.aws.local_service_exports import analyze
from backend.iac.upload_snapshot import MAX_BYTES, validate_files

KINDS = {
    'local_elb': 'ELB · ALB/NLB 기본 전달 구성',
    'local_ecs': 'ECS · 태스크와 네트워크 인터페이스',
    'local_instance': 'RDS · 인스턴스 구성',
    'local_cluster': 'RDS · 클러스터 구성',
    'local_peering': 'Peering · 양방향 경로',
    'local_iam': 'IAM · 주체 부분 등록',
}

def _check(ok):
    if not ok:
        raise ValueError('Invalid local export request')

def _decode(body):
    kind=body['mode'].removeprefix('local_')
    values=body['params']
    files=body['files']
    params={'account','at','declared'}
    counts={'service':{'elb':(3,3),'ecs':(2,41),'instance':(3,3),
                       'cluster':(3,3),'peering':(1,1),'iam':(1,3)}[kind]}
    if kind!='iam':
        params.update(('region','vpc','inventory_time'))
        counts['ec2']=(9,9)
    if kind=='peering':
        params.update(('peer_account','peer_region','peer_vpc','peer_inventory_time','source','destination'))
        counts['peer']=(9,9)
    elif kind!='iam':
        params.add('target')
    if kind=='elb':
        params.add('port')
    _check(type(values) is dict and set(values)==params and values['declared'] is True)
    for key,value in values.items():
        if key=='port':
            _check(type(value) is int and 1<=value<=65535)
        elif key!='declared':
            _check(type(value) is str and value==value.strip() and 0<len(value)<=128 and value.isprintable())
    _check(type(files) is dict and set(files)==set(counts))
    total=0
    blocks={}
    for role,(low,high) in counts.items():
        group=files[role]
        _check(type(group) is list and low<=len(group)<=high)
        blocks[role]=[]
        for item in group:
            name,raw=validate_files([item],allow_plan=True)[0]
            total+=len(raw)
            _check(name.endswith('.json') and raw and total<=MAX_BYTES)
            blocks[role].append(raw)
    def scope(prefix):
        return dict({key:values[prefix+key] for key in ('account','region','vpc','inventory_time')},
                    complete=values['declared'])
    report=analyze(kind,blocks['service'],values['account'],values['at'],
                   scope=None if kind=='iam' else scope(''),ec2=blocks.get('ec2',()),
                   other=scope('peer_') if kind=='peering' else None,peer=blocks.get('peer',()),
                   **{k:values[k] for k in ('target','port','source','destination') if k in values})
    return report

def analyze_exports(app,body):
    _check(type(body) is dict and set(body)=={'input_identity','mode','params','files'}
           and body['input_identity']==app.identity and body['mode'] in KINDS)
    try:
        if body['mode']=='local_iam' and isinstance(body['params'],dict) and 'arns' in body['params']:
            from backend.iac.workspace_declarations import manual_identities
            report=manual_identities(body)
        else:
            report=_decode(body)
    except (TypeError,ValueError,KeyError,IndexError,AttributeError,OverflowError,RecursionError):
        raise ValueError('원본 그룹, 범위, 참조, 페이지 및 시각을 확인하세요.') from None
    result=report.pop('result')
    return dict(schema='cloudpath-path-workspace-result-v1', input_identity=app.identity,
                mode=body['mode'], evidence_source_label='사용자 가정 · 권한 미평가' if report.get('source')=='MANUAL' else '선택한 로컬 원본 · 사용자 진술 포함',
                view=None,result=result,component_evidence=report,scenario=None)
