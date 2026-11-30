import copy
import json
import pytest
from backend.iac.iam_policy_composition import compose_planned_iam_policies
from test_plan_adapter import row, raw
from test_iac_iam_policy_evaluation import REQUEST, ALLOW, DENY

P='aws_iam_role.selected'
I='aws_iam_role_policy.inline'
M='aws_iam_policy.managed'
A='aws_iam_role_policy_attachment.link'
B='aws_iam_policy.boundary'
ARN='arn:aws:iam::123456789012:policy/'
SEL=[{'policy':I,'attachment':None},{'policy':M,'attachment':A}]
NO={**ALLOW,'Action':'s3:PutObject'}
UNKNOWN={**DENY,'Condition':{'IpAddress':{'aws:SourceIp':'10.0.0.0/8'}}}


def fixture(inline=ALLOW, managed=ALLOW, boundary=None):
    d={'format_version':'1.2','complete':True,'planned_values':{'root_module':{'resources':[]}},'resource_changes':[]}
    def add(addr, values):
        t,n=addr.split('.');r=row(t,n,values);d['planned_values']['root_module']['resources'].append(r)
        d['resource_changes'].append({'address':addr,'mode':'managed','change':{'actions':['create'],'after':copy.deepcopy(values),'after_sensitive':{},'after_unknown':{}}})
    def policy(s):return json.dumps({'Version':'2012-10-17','Statement':s})
    add(P,{'arn':REQUEST['principal_arn'],'name':'example','permissions_boundary':None if boundary is None else ARN+'boundary'})
    add(I,{'role':'example','policy':policy(inline)})
    add(M,{'arn':ARN+'managed','policy':policy(managed)})
    add(A,{'role':'example','policy_arn':ARN+'managed'})
    if boundary is not None:add(B,{'arn':ARN+'boundary','policy':policy(boundary)})
    d['configuration']={'provider_config':{'aws':{'full_name':'registry.terraform.io/hashicorp/aws'}},'root_module':{'resources':[{'address':r['address'],'mode':'managed','provider_config_key':'aws'} for r in d['planned_values']['root_module']['resources']]}}
    return d


def evaluate(d, sel=SEL, p=P, req=REQUEST):
    x=compose_planned_iam_policies(raw(d),p,sel,raw(req))
    assert x['authorization_status']=='UNKNOWN' and x['complete'] is False and x['live_observation'] is False
    assert x['inventory_registration']=='NOT_PERFORMED'
    assert all(s not in repr(x) for s in ('123456789012','PRIVATE_OBJECT','example-bucket','Statement','Effect'))
    return x


def change(d,a,key,value):
    next(r for r in d['planned_values']['root_module']['resources'] if r['address']==a)['values'][key]=value
    next(r for r in d['resource_changes'] if r['address']==a)['change']['after'][key]=value


@pytest.mark.parametrize('i,m,b,expected',[
    (ALLOW,ALLOW,None,'SELECTED_GRANT_ALLOW_CANDIDATE'),(NO,ALLOW,None,'SELECTED_GRANT_ALLOW_CANDIDATE'),
    (NO,NO,None,'SELECTED_GRANT_NO_ALLOW_CANDIDATE'),(DENY,ALLOW,None,'EXPLICIT_DENY_CANDIDATE'),
    (ALLOW,DENY,ALLOW,'EXPLICIT_DENY_CANDIDATE'),(ALLOW,ALLOW,ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE'),
    (ALLOW,ALLOW,NO,'SELECTED_GRANT_NO_ALLOW_CANDIDATE'),(ALLOW,ALLOW,DENY,'EXPLICIT_DENY_CANDIDATE'),
    (ALLOW,UNKNOWN,None,'UNKNOWN'),(UNKNOWN,DENY,None,'EXPLICIT_DENY_CANDIDATE'),
    (ALLOW,ALLOW,UNKNOWN,'UNKNOWN'),(NO,NO,ALLOW,'SELECTED_GRANT_NO_ALLOW_CANDIDATE'),
])
def test_composition(i,m,b,expected):
    x=evaluate(fixture(i,m,b));assert x['selected_grant_status']==expected


@pytest.mark.parametrize('addr,key,value',[(I,'role','other'),(A,'role','other'),(A,'policy_arn',ARN+'other'),(M,'arn',ARN+'other'),(M,'arn','arn:aws:iam::999999999999:policy/managed'),(P,'name','other'),(P,'arn','arn:aws:iam::123456789012:role/other'),(P,'permissions_boundary',ARN+'external')])
def test_conflict(addr,key,value):
    d=fixture();change(d,addr,key,value);assert evaluate(d)['selected_grant_status']=='UNKNOWN'


@pytest.mark.parametrize('addr,key,mask',[(P,'arn','after_unknown'),(P,'name','after_sensitive'),(I,'role','after_unknown'),(A,'policy_arn','after_sensitive'),(M,'arn','after_unknown'),(P,'permissions_boundary','after_unknown'),(I,'policy','after_sensitive'),(B,'policy','after_unknown')])
def test_masks(addr,key,mask):
    d=fixture(boundary=ALLOW);c=next(r['change'] for r in d['resource_changes'] if r['address']==addr);c[mask]={key:True};assert evaluate(d)['selected_grant_status']=='UNKNOWN'


@pytest.mark.parametrize('addr,key',[(P,'arn'),(I,'role'),(A,'policy_arn'),(M,'arn'),(P,'permissions_boundary')])
def test_after_mismatch(addr,key):
    d=fixture();c=next(r['change'] for r in d['resource_changes'] if r['address']==addr);c['after'][key]='different';assert evaluate(d)['selected_grant_status']=='UNKNOWN'


@pytest.mark.parametrize('key,value',[('complete',False),('deferred_changes',[{}]),('action_invocations',[{}])])
def test_incomplete(key,value):
    d=fixture();d[key]=value;assert evaluate(d)['selected_grant_status']=='UNKNOWN'


@pytest.mark.parametrize('sel',[[],SEL+SEL,[{'policy':I}],[{'policy':'bad','attachment':None}],SEL*5])
def test_bad_selection(sel):
    with pytest.raises(ValueError):evaluate(fixture(),sel)


def test_cross_account():
    assert evaluate(fixture(),req={**REQUEST,'bucket_account':'999999999999'})['selected_grant_status']=='UNKNOWN'


def test_missing_boundary_field_is_not_absent():
    d=fixture();del d['planned_values']['root_module']['resources'][0]['values']['permissions_boundary'];assert evaluate(d)['boundary_status']=='UNKNOWN'


def test_unlinked_deny_not_promoted():
    d=fixture(managed=DENY);change(d,A,'role','other');assert evaluate(d)['selected_grant_status']=='UNKNOWN'


def test_wrong_attachment_type():
    assert evaluate(fixture(),[{'policy':M,'attachment':I}])['selected_grant_status']=='UNKNOWN'


def test_unselected_deny_not_effective():
    x=evaluate(fixture(managed=DENY),[SEL[0]]);assert x['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE' and not x['complete']


def test_duplicate_policy_identifier():
    d=fixture(boundary=ALLOW);change(d,B,'arn',ARN+'managed');assert evaluate(d)['selected_grant_status']=='UNKNOWN'


def test_user_scope():
    d=fixture();req={**REQUEST,'principal_arn':REQUEST['principal_arn'].replace(':role/',':user/')}
    for r,c in zip(d['planned_values']['root_module']['resources'],d['resource_changes']):
        r['address']=r['address'].replace('aws_iam_role','aws_iam_user');c['address']=r['address'];r['type']=r['type'].replace('aws_iam_role','aws_iam_user')
        for v in (r['values'],c['change']['after']):
            if 'role' in v:v['user']=v.pop('role')
            if v.get('arn')==REQUEST['principal_arn']:v['arn']=req['principal_arn']
    for r in d['configuration']['root_module']['resources']:r['address']=r['address'].replace('aws_iam_role','aws_iam_user')
    sel=[{k:(v.replace('aws_iam_role','aws_iam_user') if v else None) for k,v in s.items()} for s in SEL]
    assert evaluate(d,sel,p=P.replace('role','user'),req=req)['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'


@pytest.mark.parametrize('addr',[P,I,M,A,B])
def test_provider_alias_mismatch(addr):
    d=fixture(boundary=ALLOW)
    d['configuration']['provider_config']['aws.other']={'full_name':'registry.terraform.io/hashicorp/aws'}
    next(r for r in d['configuration']['root_module']['resources'] if r['address']==addr)['provider_config_key']='aws.other'
    assert evaluate(d)['selected_grant_status']=='UNKNOWN'


def test_missing_provider_configuration():
    d=fixture();del d['configuration'];assert evaluate(d)['selected_grant_status']=='UNKNOWN'


def test_duplicate_provider_configuration_row():
    d=fixture();d['configuration']['root_module']['resources'].append(copy.deepcopy(d['configuration']['root_module']['resources'][0]));assert evaluate(d)['selected_grant_status']=='UNKNOWN'


def test_provider_full_name_mismatch():
    d=fixture();d['configuration']['provider_config']['aws']['full_name']='other';assert evaluate(d)['selected_grant_status']=='UNKNOWN'
