"""G3e.5 normalized group and workload inventory composition."""
import copy
import json
import pytest
from backend.aws.iam_inventory import register_iam_inventory
from backend.aws.s3_identity_evidence import analyze_s3_identity
from backend.aws.s3_unified_evidence import analyze_s3_unified,digest
from backend.aws.s3_inventory_identity import match_workload_source
from test_aws_s3_unified_evidence import args, enc, change, manifest, raw, rebind_auth
from test_aws_s3_resource_grant_evidence import case, set_limit
from test_aws_s3_unified_cross_account import cross_args

PASS='CONDITIONAL_ACCESS_CANDIDATE'
T='2026-11-25T10:59:40Z'
G='arn:aws:iam::123456789012:group/demo-group'

def refresh(a,e):
    a['identity']=enc(e)
    manifest(a,lambda m:m['digests'].update(identity=digest(a['identity'])))
    change(a,'limits',lambda x:x.update(identity_input_identity='sha256-s3-inventory-identity-v1:'+digest(a['identity'])))

def align(e):
    model=register_iam_inventory(enc(e['inventory']),None if e['overlay'] is None else enc(e['overlay']))
    e['relationships'].update(base_identity=model['base_identity'],overlay_identity=model['overlay_identity'])

def make(a=None):
    a=args() if a is None else a
    old=json.loads(a['identity']); p=old['principal_before']; arn=p['arn']; user=':user/' in arn
    identities=[dict(arn=arn,kind='USER' if user else 'ROLE',unique_id=p['unique_id'])]
    owner=G if user else arn
    if user: identities.append(dict(arn=G,kind='GROUP',unique_id='AGPASYNTHETICGROUP123'))
    docs=json.loads(a['authorization'])['policies']['identity']; policies=[]; attachments=[]
    for i,doc in enumerate(docs):
        ref=f'arn:aws:iam::123456789012:policy/demo-{i}'
        policies.append(dict(ref=ref,kind='MANAGED',owner_arn=None,policy_id=f'ANPASYNTHETICDEMO{i:04}',default_version='v1',document_version='v1',document=doc))
        attachments.append(dict(identity_arn=owner,policy_ref=ref,kind='IDENTITY_POLICY'))
    if p['permissions_boundary_arn'] is not None:
        b=json.loads(a['limits'])['boundary']['policy']; policies.append(dict(ref=b['arn'],kind='MANAGED',owner_arn=None,policy_id=b['policy_id_before'],default_version=b['default_version_before'],document_version=b['document_version'],document=b['document']))
        attachments.append(dict(identity_arn=arn,policy_ref=b['arn'],kind='PERMISSIONS_BOUNDARY'))
    inv=dict(schema='cloudpath-iam-inventory-v1',account_id='123456789012',layer='OBSERVED',source='AWS_SNAPSHOT',registered_at=T,complete=dict(identities=True,policies=True,attachments=True),identities=identities,policies=policies,attachments=attachments)
    rel=dict(schema='cloudpath-iam-relationships-v1',account_id=inv['account_id'],base_identity=None,overlay_identity=None,registered_at=T,complete=dict(memberships=True,bindings=True),memberships=[dict(user_arn=arn,group_arn=G)] if user else [],bindings=[] if user else [dict(service='EC2',workload_ref='i-12345678',kind='INSTANCE_PROFILE',via_ref='demo-profile',role_arn=arn)])
    e={k:old[k] for k in ('authorization_input_identity','request_at','started_at','collected_at','principal_before')}
    e.update(schema='cloudpath-s3-inventory-identity-v1',inventory=inv,relationships=rel,overlay=None,selection=dict(user_arn=arn) if user else dict(service='EC2',workload_ref='i-12345678'))
    align(e); refresh(a,e);return a,e

def run(a):
    r=analyze_s3_unified(**a);assert r['api_status']==r['runtime_identity_status']==r['authorization_status']=='UNKNOWN' and not r['live_observation'];return r

@pytest.mark.parametrize('kind',['role','user','cross'])
def test_allow(kind):
    a,e=make(case('user',identity_effect='Allow') if kind=='user' else cross_args() if kind=='cross' else None)
    r=run(a);assert r['integrated_status']==PASS
    assert r['components']['identity']['attachments'][0]['relationship']==('GROUP_INHERITED' if kind=='user' else 'DIRECT')
    assert r['components']['inventory_source_binding']['status']=='ASSERTED_CONFIGURATION_CANDIDATE'

@pytest.mark.parametrize('field',['identities','policies','attachments'])
def test_incomplete_inventory(field):
    a,e=make();e['inventory']['complete'][field]=False;align(e);refresh(a,e);assert run(a)['integrated_status']=='UNKNOWN'

@pytest.mark.parametrize('field',['memberships','bindings'])
def test_incomplete_relationship(field):
    a,e=make(case('user',identity_effect='Allow') if field=='memberships' else None);e['relationships']['complete'][field]=False;refresh(a,e);assert run(a)['integrated_status']=='UNKNOWN'

@pytest.mark.parametrize('mode',['doc','version','uid','attachment','base','account','time','future','principal','boundary','selection','authorization'])
def test_mismatch(mode):
    a,e=make();i=e['inventory'];r=e['relationships']
    if mode=='doc':i['policies'][0]['document']['Statement'][0]['Effect']='Deny'
    elif mode=='version':i['policies'][0]['document_version']='v2'
    elif mode=='uid':i['identities'][0]['unique_id']='AROASYNTHETICOTHER123'
    elif mode=='attachment':i['attachments']=[]
    elif mode=='base':r['base_identity']='wrong'
    elif mode=='account':r['account_id']='222222222222'
    elif mode=='time':i['registered_at']='2026-11-25T10:00:00Z'
    elif mode=='future':r['registered_at']='2026-11-25T11:01:00Z'
    elif mode=='principal':e['principal_before']['arn']='arn:aws:iam::123456789012:role/wrong'
    elif mode=='boundary':e['principal_before']['permissions_boundary_arn']='arn:aws:iam::123456789012:policy/wrong'
    elif mode=='selection':e['selection']={'user_arn':e['principal_before']['arn']}
    else:e['authorization_input_identity']='bad'
    if mode not in ('base','account'):align(e)
    refresh(a,e)
    if mode in ('base','account'):
        with pytest.raises(ValueError):run(a)
    else:assert run(a)['integrated_status']=='UNKNOWN'

@pytest.mark.parametrize('mode',['wrong_instance','missing_role','auxiliary_only'])
def test_wrong_workload(mode):
    a,e=make();r=e['relationships']
    if mode=='wrong_instance':e['selection']['workload_ref']='i-87654321';r['bindings'][0]['workload_ref']='i-87654321'
    elif mode=='missing_role':r['bindings']=[]
    else:e['selection']['service']='ECS';r['bindings'][0].update(service='ECS',kind='EXECUTION_ROLE')
    refresh(a,e);assert run(a)['integrated_status']=='UNKNOWN'

@pytest.mark.parametrize('service,source,ref',[('EC2',dict(status='ENDPOINT_CANDIDATE',instance_id='i-12345678'),'i-12345678'),('ECS',dict(status='TASK_ENDPOINT_CANDIDATE',task_id='a'*32),'a'*32),('EKS',dict(status='POD_ENDPOINT_CANDIDATE',cluster={'name':'demo'},namespace='default',pod_name='pod',pod={'uid':'u'}),'demo/default/pod/u')])
@pytest.mark.parametrize('valid',[True,False])
def test_network_selector(service,source,ref,valid):
    ctx={'selection':{'service':service,'workload_ref':ref if valid else 'other'}};net=dict(binding_status='CORRELATED_CANDIDATE',network=dict(scenario={'source_kind':service.lower()},source_endpoint=source));assert match_workload_source(ctx,net)==valid

@pytest.mark.parametrize('mode',['allow','deny','miss','mismatch'])
def test_boundary(mode):
    a=args();set_limit(a,'boundary', 'allow' if mode=='mismatch' else mode);a,e=make(a)
    if mode=='mismatch':change(a,'limits',lambda x:x['boundary']['policy']['document']['Statement'][0].update(Resource='arn:aws:s3:::other/*'))
    r=run(a);assert (r['integrated_status']==PASS)==(mode=='allow')
    if mode=='mismatch':assert r['components']['limits']['boundary']['reason']=='BOUNDARY_INVENTORY_DOCUMENT_MISMATCH'

@pytest.mark.parametrize('mode',['allow','delete','stale','wrong_base'])
def test_overlay(mode):
    a,e=make();i=e['inventory'];before=copy.deepcopy(i);row=i['attachments'][0];key=[row[k] for k in ('identity_arn','kind','policy_ref')]
    e['overlay']=dict(schema='cloudpath-iam-overlay-v1',account_id=i['account_id'],base_identity=e['relationships']['base_identity'],registered_at=T,operations=[dict(operation='UPSERT' if mode=='allow' else 'DELETE',collection='attachments',key=key,record=row if mode=='allow' else None)])
    if mode=='stale':e['overlay']['registered_at']='2026-11-25T10:00:00Z'
    align(e)
    if mode=='wrong_base':e['overlay']['base_identity']='wrong'
    refresh(a,e)
    if mode=='wrong_base':
        with pytest.raises(ValueError):run(a)
    else:
        r=run(a);assert (r['integrated_status']==PASS)==(mode=='allow');assert r['components']['identity']['inventory_context']['effective_mode']=='WHAT_IF'
    assert i==before

def test_group_deny():
    a,e=make(case('user',identity_effect='Deny'));r=run(a);assert r['integrated_status']=='UNKNOWN' and r['components']['identity']['identity_status']=='CORRELATED_CANDIDATE'

def test_tamper_manifest():
    a,e=make();a['identity']+=b' ';assert run(a)['evidence_reason']=='INPUT_DIGEST_MISMATCH'

def test_limit_hash():
    a,e=make();change(a,'limits',lambda x:x.update(identity_input_identity='wrong'));assert run(a)['integrated_status']=='UNKNOWN'

@pytest.mark.parametrize('mode',['ecs','eks'])
def test_workload_end_to_end(mode):
    from test_aws_gateway_endpoint_session_evidence import data
    from backend.aws.s3_access_evidence import analyze_s3_access
    a,e=make(); inv,cfg,obs,pl,kw=data(mode)
    c=json.loads(cfg);c['VpcEndpoints'][0]['PolicyDocument']=json.dumps(json.loads(a['authorization'])['policies']['endpoint'][0]);cfg=enc(c)
    o=json.loads(obs);o['endpoint_input_identity']='sha256-vpc-endpoints-v1:'+digest(cfg);obs=enc(o)
    n=dict(inventory_raw=inv,endpoint_raw=cfg,observation_raw=obs,prefix_list_raw=pl,endpoint_id='vpce-22222222',endpoint_type='Gateway',source_kind=mode,source_port=50000,**kw)
    r=analyze_s3_access(authorization_raw=a['authorization'],binding_raw=None,**n)
    source=r['network']['source_endpoint']
    ref=source['task_id'] if mode=='ecs' else '/'.join((source['cluster']['name'],source['namespace'],source['pod_name'],source['pod']['uid']))
    e['selection']=dict(service=mode.upper(),workload_ref=ref)
    e['relationships']['bindings'][0].update(service=mode.upper(),workload_ref=ref,kind='TASK_ROLE' if mode=='ecs' else 'IRSA')
    # Auxiliary roles do not contribute permissions, even if they have a deny.
    auxiliary='arn:aws:iam::123456789012:role/aux'
    e['inventory']['identities'].append(dict(arn=auxiliary,kind='ROLE',unique_id='AROASYNTHETICAUX123'))
    policy=copy.deepcopy(e['inventory']['policies'][0]);policy['ref']+='-aux';policy['policy_id']='ANPASYNTHETICAUX123';policy['document']['Statement'][0]['Effect']='Deny';e['inventory']['policies'].append(policy)
    e['inventory']['attachments'].append(dict(identity_arn=auxiliary,policy_ref=policy['ref'],kind='IDENTITY_POLICY'))
    e['relationships']['bindings'].append(dict(service=mode.upper(),workload_ref=ref,kind='EXECUTION_ROLE' if mode=='ecs' else 'NODE_ROLE',via_ref='aux',role_arn=auxiliary))
    align(e);refresh(a,e)
    b=json.loads(a['network']['binding_raw']);b['network_result_identity']=r['network_result_identity'];n['binding_raw']=enc(b);a['network']=n
    manifest(a,lambda m:(m['digests'].update(network_binding=digest(n['binding_raw'])),m.update(network_result_identity=b['network_result_identity'])))
    out=run(a);assert out['integrated_status']==PASS, out['unresolved'];assert len(out['components']['identity']['attachments'])==1

@pytest.mark.parametrize('layer,source',[('PLANNED','TERRAFORM'),('HYPOTHETICAL','MANUAL')])
def test_hypothetical_layer(layer,source):
    a,e=make();e['inventory'].update(layer=layer,source=source);align(e);refresh(a,e)
    r=run(a);assert r['integrated_status']==PASS and r['components']['inventory_source_binding']['base_layer']==layer


def test_overlay_policy_change():
    a,e=make();i=e['inventory'];before=copy.deepcopy(i);policy=copy.deepcopy(i['policies'][0]);policy['document']['Statement'][0]['Effect']='Deny'
    # Same hypothetical request, changed policy; all request-bound sidecars must be rebound.
    orig=json.loads(a['identity']);
    rebind_auth(a,lambda x:x['policies'].update(identity=[policy['document']]))
    e['authorization_input_identity']='sha256-s3-authz-v1:'+digest(a['authorization'])
    e['overlay']=dict(schema='cloudpath-iam-overlay-v1',account_id=i['account_id'],base_identity=e['relationships']['base_identity'],registered_at=T,operations=[dict(operation='UPSERT',collection='policies',key=policy['ref'],record=policy)])
    align(e);refresh(a,e);r=run(a)
    assert r['integrated_status']=='UNKNOWN' and r['components']['identity']['identity_status']=='CORRELATED_CANDIDATE'
    assert r['components']['identity']['attachments'][0]['relationship']=='DIRECT'
    assert i==before and orig['inventory']==before
