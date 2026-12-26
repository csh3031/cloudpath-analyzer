"""Translate optional original file groups into existing workspace file roles only."""
from hashlib import sha256
from backend.aws import local_service_exports as svc
from backend.aws.local_exports import normalize,entry,stamp,validate_files,MAX_BYTES

LIMIT={'inventory':(9,9),'source_file':(9,9),'destination_file':(9,9),
       'ecs':(2,41),'rds':(3,3),'endpoints':(1,1),'peering_file':(1,1)}

def prepare(ctx,body):
    try:
        return _prepare(ctx,body)
    except (ValueError,KeyError,TypeError,AttributeError,IndexError,RecursionError,OverflowError):
        raise ValueError('공식 원본의 그룹·범위·시각·페이지·필수 역할을 확인하세요.') from None

def _prepare(ctx,body):
    need=svc.need
    need(set(body) in ({'mode','input_identity','params','files','originals'},
                       {'mode','input_identity','params','files','originals','replay_evidence'}))
    need(body['input_identity']==ctx['input_identity'])
    spec=ctx['modes'][body['mode']]
    required=set(spec['required_files'])
    original=body['originals']
    files=dict(body['files'])
    need(type(body['files']) is dict and type(original) is dict and original and
         original.keys()<=required & LIMIT.keys() and not files.keys() & original.keys())
    need(required<=files.keys()|original.keys()<=required|set(spec['optional_files']))
    need(len(original)<=len(LIMIT))
    need('elbv2' not in required or 'ecs' not in original)
    total=0
    def read(item):
        nonlocal total
        name,raw=validate_files([item],allow_plan=True)[0]
        total+=len(raw)
        need(name.endswith('.json') and raw and total<=MAX_BYTES)
        return raw
    for item in files.values():read(item)
    blocks={}; scopes={}; evidence={}
    for role,group in original.items():
        network=role in ('inventory','source_file','destination_file')
        need(type(group) is dict and set(group)==({'files','scope'} if network else {'files','at'}))
        lo,hi=LIMIT[role]
        need(type(group['files']) is list and lo<=len(group['files'])<=hi)
        blobs=blocks[role]=[read(x) for x in group['files']]
        hashes=[sha256(x).hexdigest() for x in blobs]
        need(len(set(hashes))==len(hashes))
        evidence[role]=dict(input_sha256=hashes)
        if network:
            scopes[role]=scope=group['scope']
            need(type(scope) is dict)
            raw,proof=svc.inventory(blobs,scope)
            files[role]=entry(role+'.json',raw)
            evidence[role]['declared_scope']=scope
            evidence[role]['identity']=proof['inventory_identity']
        else:
            stamp(group['at'])
            evidence[role]['declared_at']=group['at']
    for role in blocks.keys()-scopes.keys():
        at=original[role]['at']
        blobs=blocks[role]
        if role=='peering_file':
            raw=svc.peering(blobs,scopes['source_file'],scopes['destination_file'],at)
        else:
            scope=scopes['inventory']
            if role=='endpoints':
                inputs=[entry(str(i)+'.json',x) for i,x in enumerate(blocks['inventory']+blobs)]
                result,proof=normalize(inputs,dict(scope,endpoint_time=at),endpoint=True)
                need(proof['inventory_identity']==evidence['inventory']['identity'])
                files[role]=result['endpoints']
                continue
            if role=='ecs':raw=svc.ecs(blobs,scope,at)
            elif role=='rds':raw=svc.database(blobs,scope,at,evidence['inventory']['identity'])
            else:raise ValueError()
        files[role]=entry(role+'.json',raw)
    converted={k:v for k,v in body.items() if k!='originals'}
    converted['files']=files
    return converted,dict(groups=evidence,source='LOCAL_UNAUTHENTICATED',verified_account='UNKNOWN',
        verified_region='UNKNOWN',verified_time='UNKNOWN',page_coverage='UNKNOWN',permissions='NOT_EVALUATED',
        session='UNKNOWN',live_observation=False)
