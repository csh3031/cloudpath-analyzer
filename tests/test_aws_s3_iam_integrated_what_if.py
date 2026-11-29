"""Counterfactual integration regression; no live AWS or reconstructed evidence."""
import copy,json
import pytest
from test_aws_s3_iam_what_if import fixture,call
from test_aws_s3_unified_inventory import make, refresh
from test_aws_s3_unified_evidence import args,change,drop,rebind_auth,manifest,g2_fixture
from test_aws_s3_resource_grant_evidence import case,set_limit
from test_aws_s3_unified_kms_acl import kms_case

PASS='CONDITIONAL_ACCESS_CANDIDATE'

def overlay(e, mode):
    p=copy.deepcopy(e['inventory']['policies'][0]); row=e['inventory']['attachments'][0]
    p.update(default_version=None,document_version=None)
    if mode=='deny': p['document']['Statement'][0]['Effect']='Deny'
    if mode=='allow': p['document']['Statement'][0]['Effect']='Allow'
    if mode=='kms_remove': p['document']['Statement']=[s for s in p['document']['Statement'] if s['Action']!='kms:Decrypt']
    if mode=='kms_deny': p['document']['Statement'][-1]['Effect']='Deny'
    op=dict(operation='UPSERT',collection='policies',key=p['ref'],record=p)
    if mode=='detach': op=dict(operation='DELETE',collection='attachments',key=[row[k] for k in ('identity_arn','kind','policy_ref')],record=None)
    return dict(schema='cloudpath-iam-overlay-v1',account_id=e['inventory']['account_id'],base_identity=e['relationships']['base_identity'],registered_at='2026-11-29T05:00:00Z',operations=[op])

def project(a,ov):
    old=copy.deepcopy(a);w=call(a,ov);assert a==old
    p=w['integrated_comparison'];assert p['api_status']==p['authorization_status']==p['runtime_identity_status']=='UNKNOWN' and p['live_observation'] is False
    assert p['source_evidence_status']=='ASSERTED_REQUEST_CORRELATED' and p['network_reused'] is True
    assert p['status_ko'] and p['reason_ko'];return p

@pytest.mark.parametrize('mode,status',[('deny','POLICY_DENY_CANDIDATE'),('detach','NO_SUPPORTED_GRANT_CANDIDATE'),('allow',PASS),('unsupported','UNKNOWN')])
def test_basics(mode,status):
    p=project(*fixture(mode));assert p['status']==status and p['first_stop'] is None
    assert ('identity' in p['denial_layers'])==(mode=='deny')

@pytest.mark.parametrize('mode,status',[('detach',PASS),('deny','POLICY_DENY_CANDIDATE')])
def test_bucket_alternative(mode,status):
    a,e=make(case('role',identity_effect='Allow'));p=project(a,overlay(e,mode));assert p['status']==status
    if mode=='detach':assert p['grant_path']=='RESOURCE_POLICY'

@pytest.mark.parametrize('which,mode,status',[('boundary','allow',PASS),('boundary','miss','UNKNOWN'),('boundary','deny','POLICY_DENY_CANDIDATE'),('session','allow',PASS),('session','miss','UNKNOWN'),('session','deny','POLICY_DENY_CANDIDATE')])
def test_limits(which,mode,status):
    a=args();set_limit(a,which,mode);a,e=make(a);p=project(a,overlay(e,'allow'));assert p['status']==status

@pytest.mark.parametrize('key',['limits','organization','encryption','acl'])
def test_missing_fixed_evidence(key):
    a,ov=fixture('allow');drop(a,key);assert project(a,ov)['status']=='UNKNOWN'

@pytest.mark.parametrize('mode,status',[('allow',PASS),('kms_remove','UNKNOWN'),('kms_deny','UNKNOWN')])
def test_kms_recalculation(mode,status):
    a,e=make(kms_case());p=project(a,overlay(e,mode));assert p['status']==status
    assert p['kms']['layers']['identity']['status']=={'allow':'ALLOW_CANDIDATE','kms_remove':'NO_MATCHING_ALLOW','kms_deny':'EXPLICIT_DENY'}[mode]
    assert p['kms_composition']['status']==('DECRYPT_ACCESS_CANDIDATE' if mode=='allow' else 'UNKNOWN')

@pytest.mark.parametrize('mode,status',[('network_blocked','NETWORK_PATH_BLOCKED_CANDIDATE'),('endpoint_implicit','ENDPOINT_POLICY_BLOCK_CANDIDATE')])
def test_fixed_path_block(mode,status):
    a=args();g2_fixture(a,mode);a,e=make(a)
    if mode=='network_blocked':
        from backend.aws.s3_unified_evidence import analyze_s3_unified
        source=analyze_s3_unified(**a)['components']['network']['network']['source_endpoint']
        ref='/'.join((source['cluster']['name'],source['namespace'],source['pod_name'],source['pod']['uid']))
        e['selection']=dict(service='EKS',workload_ref=ref)
        e['relationships']['bindings'][0].update(service='EKS',workload_ref=ref,kind='IRSA')
        refresh(a,e)
    p=project(a,overlay(e,'deny'));assert p['status']==status and p['first_stop'] and 'identity' in p['denial_layers']

def test_bucket_unsupported_grant_not_absence():
    a,e=make(case('role','wildcard','Allow'));p=project(a,overlay(e,'detach'));assert p['status']=='UNKNOWN'

def test_org_unknown():
    a,ov=fixture('allow');change(a,'organization',lambda x:x.update(scope_complete=False));p=project(a,ov);assert p['status']=='UNKNOWN' and 'ORGANIZATION_GUARDRAILS' in p['unresolved']

def test_extra_service_unknown():
    a=args();rebind_auth(a,lambda x:x['assertions'].update(no_additional_service_restrictions=False));a,e=make(a);p=project(a,overlay(e,'allow'));assert p['status']=='UNKNOWN' and 'ADDITIONAL_SERVICE_RESTRICTIONS' in p['unresolved']

def test_shared_session_policy():
    a=args();set_limit(a,'session','allow');a,e=make(a);p=e['inventory']['policies'][0]
    def edit(x):
        x['session']['managed_policies']=[dict(arn=p['ref'],policy_id_before=p['policy_id'],policy_id_after=p['policy_id'],default_version_before='v1',default_version_after='v1',document_version='v1',is_default_version=True,document=p['document'])]
    change(a,'limits',edit);r=project(a,overlay(e,'deny'));assert r['status']=='UNKNOWN' and r['reason']=='SHARED_SESSION_POLICY_CHANGED'
