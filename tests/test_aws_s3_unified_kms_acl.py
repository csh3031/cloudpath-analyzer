"""G3e.4 end-to-end composition; synthetic evidence only."""
import json
import pytest
from backend.aws.s3_unified_evidence import analyze_s3_unified,digest
from test_aws_s3_unified_evidence import args, raw, change, rebind_auth, drop, manifest
from test_aws_s3_unified_cross_account import cross_args, sync_auth
from test_aws_s3_resource_grant_evidence import set_limit, refresh_limits

PASS='CONDITIONAL_ACCESS_CANDIDATE'
DECRYPT='DECRYPT_ACCESS_CANDIDATE'

def bind(a,edit):
    rebind_auth(a,edit)
    if 'resource_organization' in a:
        change(a,'resource_organization',lambda x:x.update(authorization_input_identity='sha256-s3-authz-v1:'+digest(a['authorization'])))

def kms_case(cross=False, identity_allow=True):
    a=cross_args() if cross else args()
    req=json.loads(a['authorization'])['request']; key='arn:aws:kms:ap-northeast-2:'+req['bucket_account']+':key/12345678-1234-1234-1234-123456789012'
    def edit(x):
        x['assertions']['no_kms_requirement']=False
        if identity_allow:x['policies']['identity'][0]['Statement'].append(dict(Effect='Allow',Action='kms:Decrypt',Resource=key))
    bind(a,edit)
    change(a,'identity',lambda x:x['managed_policies'][0].update(document=json.loads(a['authorization'])['policies']['identity'][0]));refresh_limits(a)
    e=json.loads(raw('s3_kms_allow'));e['authorization_input_identity']='sha256-s3-authz-v1:'+digest(a['authorization']);e['object'].update(key_arn=key);e['key'].update(arn=key)
    change(a,'encryption',lambda x:(x.clear(),x.update(e)))
    return a

def acl_case(cross=False, acl_only=False, mode='ObjectWriter'):
    a=cross_args() if cross else args();req=json.loads(a['authorization'])['request']
    def edit(x):
        x['assertions']['bucket_owner_enforced']=False
        if acl_only:x['policies']['bucket']=[]
    bind(a,edit)
    e=json.loads(raw('s3_acl_account_read'));e['authorization_input_identity']='sha256-s3-authz-v1:'+digest(a['authorization']);e['ownership'].update(mode=mode,bucket_account=req['bucket_account'],resource_owner_account=req['bucket_account'])
    if not cross:
        e['acl']['owner_canonical_id']='a'*64;e['acl']['canonical_accounts']={'a'*64:req['bucket_account']};e['acl']['grants']=[dict(type='CanonicalUser',id='a'*64,permission='FULL_CONTROL')]
    change(a,'acl',lambda x:(x.clear(),x.update(e)))
    return a

def run(a):
    r=analyze_s3_unified(**a);assert r['authorization_status']==r['api_status']==r['runtime_identity_status']=='UNKNOWN' and r['live_observation'] is False
    return r

@pytest.mark.parametrize('cross',[False,True])
def test_decrypt_allow(cross):
    r=run(kms_case(cross));assert r['integrated_status']==PASS and r['components']['kms_composition']['status']==DECRYPT and not r['unresolved']

@pytest.mark.parametrize('cross',[False,True])
@pytest.mark.parametrize('which',['boundary','session'])
@pytest.mark.parametrize('effect',['Allow','Deny','Missing'])
def test_decrypt_limits(cross,which,effect):
    a=kms_case(cross);set_limit(a,which,'allow')
    if cross:sync_auth(a)
    if effect!='Missing':
        def edit(x):
            doc=x[which]['policy']['document'] if which=='boundary' else x[which]['inline_document'];doc['Statement'].append(dict(Effect=effect,Action='kms:Decrypt',Resource='*'))
        change(a,'limits',edit)
    r=run(a);k=r['components']['kms_composition'];assert r['components']['limits'][which]['status']=='ALLOW_CANDIDATE'
    assert k['layers'][which]['status']=={'Allow':'ALLOW_CANDIDATE','Deny':'EXPLICIT_DENY','Missing':'NO_MATCHING_ALLOW'}[effect]
    assert r['integrated_status']==(PASS if effect=='Allow' else 'UNKNOWN')

@pytest.mark.parametrize('side,kind,blocks',[('organization','scp',True),('resource_organization','rcp',True),('organization','rcp',False),('resource_organization','scp',False)])
def test_decrypt_org_scopes(side,kind,blocks):
    a=kms_case(True)
    def edit(x):
        s=dict(Effect='Deny',Action='kms:Decrypt',Resource='*');
        if kind=='rcp':s['Principal']='*'
        x['levels'][-1][kind+'s'].append(dict(id='p-DenyKmsDecrypt',name='DenyKmsDecrypt',aws_managed=False,document=dict(Version='2012-10-17',Statement=[s])))
    change(a,side,edit);r=run(a);assert r['components']['organization']['organization_status']=='ORGANIZATION_PASS_CANDIDATE'
    assert r['integrated_status']==('UNKNOWN' if blocks else PASS)
    if blocks:assert r['components']['kms_composition']['layers'][kind]['status']=='EXPLICIT_DENY'

def test_decrypt_scp_allow_missing():
    a=kms_case(True)
    change(a,'organization',lambda x:x['levels'][-1]['scps'][0].update(id='p-S3OnlyAllow',name='S3OnlyAllow',aws_managed=False,document=dict(Version='2012-10-17',Statement=[dict(Effect='Allow',Action='s3:GetObject',Resource='*')])))
    r=run(a);assert r['integrated_status']=='UNKNOWN' and r['components']['kms_composition']['layers']['scp']['status']=='NO_MATCHING_ALLOW'

@pytest.mark.parametrize('mode',['disabled','deny','grant_unknown','key_owner','cache','context','region','identity_missing','unsupported_condition','stale','tamper'])
def test_decrypt_unknown(mode):
    a=kms_case(identity_allow=mode!='identity_missing')
    if mode=='disabled':change(a,'encryption',lambda x:x['key'].update(state='Disabled'))
    elif mode=='deny':change(a,'encryption',lambda x:x['key']['policy'][0]['Statement'][0].update(Effect='Deny'))
    elif mode=='grant_unknown':change(a,'encryption',lambda x:x['key'].update(no_grants_asserted=False))
    elif mode=='key_owner':
        def f(x):
            key=x['key']['arn'].replace(':123456789012:',':333333333333:');x['key']['arn']=x['object']['key_arn']=key
        change(a,'encryption',f)
    elif mode=='cache':
        def f(x):
            x['object']['bucket_key_enabled']=True;x['key']['policy'][0]['Statement'][0]['Condition']['StringEquals']['kms:EncryptionContext:aws:s3:arn']=x['object']['resource'].split('/',1)[0]
        change(a,'encryption',f)
    elif mode=='context':change(a,'encryption',lambda x:x['key']['policy'][0]['Statement'][0]['Condition']['StringEquals'].update({'kms:EncryptionContext:aws:s3:arn':'wrong'}))
    elif mode=='region':
        key=json.loads(a['encryption'])['key']['arn'].replace('ap-northeast-2','us-east-1')
        bind(a,lambda x:x['policies']['identity'][0]['Statement'][-1].update(Resource=key));change(a,'identity',lambda x:x['managed_policies'][0].update(document=json.loads(a['authorization'])['policies']['identity'][0]));refresh_limits(a)
        change(a,'encryption',lambda x:(x['object'].update(region='us-east-1',key_arn=key),x['key'].update(arn=key),x['key']['policy'][0]['Statement'][0]['Condition']['StringEquals'].update({'kms:ViaService':'s3.us-east-1.amazonaws.com'})))
    elif mode=='unsupported_condition':change(a,'encryption',lambda x:x['key']['policy'][0]['Statement'][0]['Condition']['StringEquals'].update({'aws:SourceVpce':'vpce-22222222'}))
    elif mode=='stale':manifest(a,lambda x:x['observed_at'].update(encryption='2026-11-25T10:00:00Z'))
    elif mode=='tamper':a['encryption']+=b' '
    r=run(a);assert r['integrated_status']=='UNKNOWN'
    if mode=='region':assert 'KMS_S3_REGION_BINDING' in r['unresolved']
    if mode=='cache':assert r['components']['kms']['kms_status']=='POLICY_PATH_ALLOW_CANDIDATE' and r['components']['kms_composition']['status']=='UNKNOWN'

@pytest.mark.parametrize('cross',[False,True])
@pytest.mark.parametrize('mode',['ObjectWriter','BucketOwnerPreferred'])
def test_acl_policy_coexistence(cross,mode):
    r=run(acl_case(cross,mode=mode));assert r['integrated_status']==PASS and r['components']['acl_composition']['ownership_ok']

def test_cross_acl_alternative():
    r=run(acl_case(True,True));assert r['integrated_status']==PASS and r['grant_path']=='CROSS_ACCOUNT_IDENTITY_AND_ACL'

@pytest.mark.parametrize('mode',['no_read','owner','incomplete','public','public_block','deny','no_identity','boundary','endpoint_unknown','tamper'])
def test_acl_alternative_block(mode):
    a=acl_case(True,True)
    if mode=='no_read':change(a,'acl',lambda x:x['acl']['grants'].pop(0))
    elif mode=='owner':
        bind(a,lambda x:x['assertions'].update(object_owned_by_bucket_account=False));change(a,'acl',lambda x:x['ownership'].update(resource_owner_account='333333333333'))
    elif mode=='incomplete':change(a,'acl',lambda x:x['acl'].update(complete=False))
    elif mode=='public':change(a,'acl',lambda x:x['acl']['grants'].append(dict(type='Group',id='AllUsers',permission='READ')))
    elif mode=='public_block':
        bind(a,lambda x:x['policies']['bucket'].append(dict(Version='2012-10-17',Statement=[dict(Effect='Allow',Principal='*',Action='s3:PutObject',Resource='*')])));change(a,'acl',lambda x:(x['public_access'].update(bucket_policy_public=True),x['public_access']['bucket_flags'].update(RestrictPublicBuckets=True)))
    elif mode=='deny':bind(a,lambda x:x['policies']['bucket'].append(dict(Version='2012-10-17',Statement=[dict(Effect='Deny',Principal='*',Action='s3:GetObject',Resource='*')])))
    elif mode=='no_identity':
        bind(a,lambda x:x['policies'].update(identity=[]));change(a,'identity',lambda x:x.update(managed_policies=[],managed_arns_before=[],managed_arns_after=[]));refresh_limits(a)
    elif mode=='boundary':set_limit(a,'boundary','miss');sync_auth(a)
    elif mode=='endpoint_unknown':bind(a,lambda x:x['complete'].update(endpoint=False))
    elif mode=='tamper':a['acl']+=b' '
    r=run(a);assert r['integrated_status']=='UNKNOWN'

def test_acl_combined_kms():
    a=kms_case(True);b=acl_case(True,True)
    bind(a,lambda x:(x['assertions'].update(bucket_owner_enforced=False),x['policies'].update(bucket=[])))
    change(a,'acl',lambda x:x.update(ownership=json.loads(b['acl'])['ownership'],acl=json.loads(b['acl'])['acl']))
    r=run(a);assert r['integrated_status']==PASS and r['grant_path']=='CROSS_ACCOUNT_IDENTITY_AND_ACL' and r['components']['kms_composition']['status']==DECRYPT
