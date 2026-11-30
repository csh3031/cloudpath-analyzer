import copy
import json
import pytest
from backend.aws.iam_inventory import register_iam_inventory
from backend.iac.iam_correlation import correlate_iam_declarations, declaration_identity
from test_iac_iam_declarations import h, r
from test_iac_iam_plan_relationships import fixture, projection
from test_plan_adapter import row

ACCOUNT='123456789012'
ROLE=f'arn:aws:iam::{ACCOUNT}:role/PRIVATE_ROLE'
POLICY=f'arn:aws:iam::{ACCOUNT}:policy/PRIVATE_POLICY'
A='aws_iam_role.target'
B='aws_iam_policy.target'
C='aws_iam_role_policy_attachment.attach'

def raw(x): return json.dumps(x).encode()

def inventory(*, kind='IDENTITY_POLICY', attached=True, complete=True):
    return dict(schema='cloudpath-iam-inventory-v1', account_id=ACCOUNT, layer='HYPOTHETICAL',
        source='MANUAL', registered_at='2026-01-01T00:00:00Z',
        complete=dict.fromkeys(('identities','policies','attachments'),complete),
        identities=[dict(arn=ROLE,kind='ROLE',unique_id=None)],
        policies=[dict(ref=POLICY,kind='MANAGED',owner_arn=None,policy_id=None,
                       default_version=None,document_version=None,document={'private':'PRIVATE_DOCUMENT'})],
        attachments=[dict(identity_arn=ROLE,kind=kind,policy_ref=POLICY)] if attached else [])

def hcl():
    return h([r(A),r(B),r(C,role='${'+A+'.name}',policy_arn='${'+B+'.arn}')])

def plan():
    d=fixture()
    a=row('aws_iam_policy','target',{'arn':'SECRET_ARN'})
    d['planned_values']['root_module']['resources'].append(a)
    d['planned_values']['root_module']['resources'][0]['values']['policy_arn']='SECRET_POLICY'
    d['configuration']['root_module']['resources'][0]['expressions']['policy_arn']={'references':[B+'.arn']}
    d['configuration']['root_module']['resources'].append(dict(address=B,mode='managed',expressions={}))
    d['resource_changes'].append(dict(address=B,mode='managed',change={'actions':['create'],'after_unknown':{},'after_sensitive':{}}))
    return projection(d)

def mapping(p, inv, bindings=None):
    return dict(schema='cloudpath-iac-iam-correlation-map-v1', declaration_identity=declaration_identity(p),
                base_identity=register_iam_inventory(raw(inv))['base_identity'],
                bindings=[dict(address=A,registered_ref=ROLE),dict(address=B,registered_ref=POLICY)] if bindings is None else bindings)

def run(p, inv=None, bindings=None):
    inv=inventory() if inv is None else inv
    return correlate_iam_declarations(p,raw(inv),raw(mapping(p,inv,bindings)))

def attach(result):
    return next(x for x in result['rows'] if x['address']==C)

@pytest.mark.parametrize('make',[hcl,plan])
def test_match(make):
    p=make(); before=copy.deepcopy(p); x=run(p)
    assert attach(x)['status']=='SUBMITTED_ATTACHMENT_MATCH_CANDIDATE'
    assert x['authorization_status']=='NOT_EVALUATED' and not x['complete'] and not x['live_observation']
    assert x['runtime_identity_status']=='UNKNOWN' and x['inventory_issue_count']>0
    assert 'PRIVATE' not in repr(x) and p==before and x==run(p)

@pytest.mark.parametrize('complete',[True,False])
def test_missing_not_deny(complete):
    x=run(hcl(),inventory(attached=False,complete=complete))
    assert attach(x)['status']=='NO_MATCH_IN_SUBMITTED_ATTACHMENTS'
    assert x['authorization_status']=='NOT_EVALUATED'

def test_binding_required():
    assert attach(run(hcl(),bindings=[]))['status']=='EXPLICIT_BINDING_REQUIRED'

@pytest.mark.parametrize('key',['base_identity','declaration_identity','schema'])
def test_mismatch(key):
    p=hcl(); inv=inventory(); m=mapping(p,inv); m[key]='wrong'
    with pytest.raises(ValueError): correlate_iam_declarations(p,raw(inv),raw(m))

@pytest.mark.parametrize('bindings',[
    [dict(address=A,registered_ref=POLICY)], [dict(address=B,registered_ref=ROLE)],
    [dict(address='aws_iam_role.missing',registered_ref=ROLE)],
    [dict(address=A,registered_ref=ROLE)]*2,
    [dict(address=A,registered_ref='arn:aws:iam::999999999999:role/other')],
    [dict(address=C,registered_ref=ROLE)],
])
def test_invalid_mapping(bindings):
    with pytest.raises(ValueError): run(hcl(),bindings=bindings)

@pytest.mark.parametrize('key,value', [('multiple_instances',True),('unsupported_reference_present',True),
    ('authorization_status','ALLOW'),('candidate_targets',[]),('value_status','SENSITIVE')])
def test_uncertain_plan(key,value):
    p=plan(); a=next(x for x in p['resources'] if x['address']==C)
    next(x for x in a['plan_relationship_detail'] if x['field']=='role')[key]=value
    assert attach(run(p))['status']=='UNRESOLVED_DECLARATION_CANDIDATE'

def test_sensitive_field():
    p=plan(); next(x for x in p['resources'] if x['address']==C)['field_status']['role']='SENSITIVE'
    assert attach(run(p))['status']=='UNRESOLVED_DECLARATION_CANDIDATE'

def test_boundary_separate():
    p=h([r(A,permissions_boundary='${'+B+'.arn}'),r(B)])
    x=run(p,inventory(kind='PERMISSIONS_BOUNDARY'))['rows'][0]
    assert x['attachment_kind']=='PERMISSIONS_BOUNDARY' and x['status']=='SUBMITTED_ATTACHMENT_MATCH_CANDIDATE'
    assert run(p)['rows'][0]['status']=='NO_MATCH_IN_SUBMITTED_ATTACHMENTS'

def test_duplicate_declaration():
    p=hcl(); p['resources'].append(p['resources'][0])
    with pytest.raises(ValueError): run(p)

def test_duplicate_binding_ref():
    p=h([r(A),r('aws_iam_role.other'),r(B)])
    with pytest.raises(ValueError): run(p,bindings=[dict(address=A,registered_ref=ROLE),dict(address='aws_iam_role.other',registered_ref=ROLE)])

def test_existing_inventory_validation():
    inv=inventory(); inv['identities'][0]['kind']='USER'
    with pytest.raises(ValueError): run(hcl(),inv)
