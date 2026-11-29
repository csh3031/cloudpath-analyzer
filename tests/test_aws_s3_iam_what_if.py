import copy,json,base64
import pytest
from test_aws_s3_unified_inventory import make
from test_aws_s3_web import body
from backend.aws.s3_web import analyze_s3_upload
from backend.aws.s3_unified_evidence import analyze_s3_unified

def fixture(mode='deny'):
    a,e=make(); p=copy.deepcopy(e['inventory']['policies'][0]); row=e['inventory']['attachments'][0]
    p['default_version']=p['document_version']=None
    p['document']['Statement'][0]['Effect']='Deny' if mode=='deny' else 'Allow'
    if mode=='unsupported':p['document']['Statement'][0]['Condition']={'Unsupported':{'x':'y'}}
    op=dict(operation='UPSERT',collection='policies',key=p['ref'],record=p)
    if mode=='detach':op=dict(operation='DELETE',collection='attachments',key=[row[k] for k in ('identity_arn','kind','policy_ref')],record=None)
    ov=dict(schema='cloudpath-iam-overlay-v1',account_id=e['inventory']['account_id'],base_identity=e['relationships']['base_identity'],registered_at='2026-11-29T05:00:00Z',operations=[op])
    return a,ov

def call(a,ov):
    b=body(a); b['files']['what_if_overlay']=dict(name='overlay.json',content_base64=base64.b64encode(json.dumps(ov).encode()).decode()); old=copy.deepcopy(b)
    r=analyze_s3_upload(b,'current')['result']; assert b==old
    w=r.pop('iam_what_if'); assert r==analyze_s3_unified(**a)
    assert w['api_status']=='UNKNOWN' and not w['live_observation']
    if w['status']=='COMPARED': assert w['after_integrated_status']==w['integrated_comparison']['status']
    else: assert w['after_integrated_status']=='NOT_EVALUATED'
    return w

@pytest.mark.parametrize('mode,status',[('deny','EXPLICIT_DENY'),('detach','NO_MATCHING_ALLOW'),('allow','ALLOW_CANDIDATE'),('unsupported','UNKNOWN')])
def test_compare(mode,status):
    a,ov=fixture(mode); w=call(a,ov); assert w['status']=='COMPARED' and w['before']['status']=='ALLOW_CANDIDATE' and w['after']['status']==status
    assert w['network_status']=='CONDITIONAL_CANDIDATE' and w['baseline_integrated_status']=='CONDITIONAL_ACCESS_CANDIDATE'

def test_missing_manifest():
    a,ov=fixture(); a['manifest']=None; assert call(a,ov)['reason']=='BASE_EVIDENCE_UNCORRELATED'

def test_tamper():
    a,ov=fixture(); a['identity']+=b' '; assert call(a,ov)['reason']=='BASE_EVIDENCE_UNCORRELATED'

def test_wrong_base():
    a,ov=fixture(); ov['base_identity']='wrong';
    with pytest.raises(ValueError):call(a,ov)

def test_wrong_account():
    a,ov=fixture(); ov['account_id']='222222222222';
    with pytest.raises(ValueError):call(a,ov)

def test_identity_change():
    a,ov=fixture(); p=json.loads(a['identity'])['inventory']['identities'][0]; p['unique_id']=None
    ov['operations']=[dict(operation='UPSERT',collection='identities',key=p['arn'],record=p)]
    assert call(a,ov)['reason']=='IDENTITY_OR_POLICY_SET_CHANGE_UNSUPPORTED'

def test_version():
    a,ov=fixture(); ov['operations'][0]['record'].update(default_version='v2',document_version='v2'); assert call(a,ov)['reason']=='HYPOTHETICAL_VERSION_MUST_BE_UNCONFIRMED'

def test_boundary():
    a,ov=fixture(); inv=json.loads(a['identity'])['inventory']; row=inv['attachments'][0]; row['kind']='PERMISSIONS_BOUNDARY'; ov['operations']=[dict(operation='UPSERT',collection='attachments',key=[row[k] for k in ('identity_arn','kind','policy_ref')],record=row)]; assert call(a,ov)['reason']=='BOUNDARY_CHANGE_UNSUPPORTED'

def test_no_identity():
    a,ov=fixture(); a['identity']=None; assert call(a,ov)['reason']=='INVENTORY_IDENTITY_REQUIRED'
