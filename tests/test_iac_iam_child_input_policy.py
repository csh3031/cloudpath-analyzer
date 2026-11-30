"""Fixed root policy passed to a child attachment; no effective authority."""
import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_cross_module_policy import compose_child_input_iam_policy_zip
from test_iac_iam_module_policy import entry, REQ, ALLOW, DENY
from test_iac_iam_hcl_composition import policy
from test_iac_iam_hcl_policy import EXPR

P='module.child.aws_iam_role.p'
T='module.child.aws_iam_role_policy_attachment.link'
C='aws_iam_policy.selected'

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def project(effect=ALLOW):
    return {'main.tf':{'module':[{'child':{'source':'./child','policy_arn':'${'+C+'.arn}'}}], 'resource':[
        {'aws_iam_policy':{'selected':{'policy':policy(effect)}}}]},
        'child/main.tf':{'variable':[{'policy_arn':{'type':'string'}}], 'resource':[
        {'aws_iam_role':{'p':{}}}, {'aws_iam_role_policy_attachment':{'link':{'role':'${aws_iam_role.p.name}','policy_arn':'${var.policy_arn}'}}}]}}

def call(d):return d['main.tf']['module'][0]['child']
def variable(d):return d['child/main.tf']['variable'][0]['policy_arn']
def att(d):return d['child/main.tf']['resource'][1]['aws_iam_role_policy_attachment']['link']
def role(d):return d['child/main.tf']['resource'][0]['aws_iam_role']['p']
def run(d,p=P,t=T,c=C,request=REQ):
    original=copy.deepcopy(d)
    r=compose_child_input_iam_policy_zip(entry(d),p,t,c,request,root='.')
    assert d==original and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED'
    assert all(x not in repr(r) for x in ('Statement','example-bucket','123456789012','cp_principal','cp_parent',C,P))
    return r

@pytest.mark.parametrize('effect,expected',[(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE'),(DENY,'EXPLICIT_DENY_CANDIDATE')])
def test_exact(effect,expected):
    r=run(project(effect));assert r['module_status']=='FIXED_CHILD_INPUT_CANDIDATE' and r['selected_grant_status']==expected

@pytest.mark.parametrize('value',['${aws_iam_policy.other.arn}','${aws_iam_policy.selected.id}','"${aws_iam_policy.selected.arn}"','${var.arn}','arn:aws:iam::123456789012:policy/p',None])
def test_argument(value):
    d=project();call(d)['policy_arn']=value;assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('value',['${var.other}','${local.policy_arn}','"${var.policy_arn}"','${var.policy_arn[0]}','${aws_iam_policy.selected.arn}'])
def test_attachment(value):
    d=project();att(d)['policy_arn']=value;assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('meta',[{'sensitive':True},{'sensitive':'${false}'},{'default':'some-value'},{'validation':[]},{'ephemeral':True},{'type':'number'}])
def test_variable(meta):
    d=project();variable(d).update(meta);assert run(d)['module_status']=='INPUT_VARIABLE_UNSUPPORTED'

@pytest.mark.parametrize('meta',[{'count':1},{'for_each':{'a':1}},{'providers':{'aws':'aws'}},{'extra':'Allow'}])
def test_module(meta):
    d=project();call(d).update(meta);assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('source',['hashicorp/test/aws','./','../escape','./missing','${var.path}'])
def test_source(source):
    d=project();call(d)['source']=source;assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('effect,expected',[(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE'),(DENY,'EXPLICIT_DENY_CANDIDATE')])
def test_boundary(effect,expected):
    d=project();role(d)['permissions_boundary']='${aws_iam_policy.boundary.arn}'
    d['child/main.tf']['resource'].append({'aws_iam_policy':{'boundary':{'policy':policy(effect)}}})
    assert run(d)['selected_grant_status']==expected

def test_boundary_variable():
    d=project();role(d)['permissions_boundary']='${var.policy_arn}';r=run(d);assert r['selected_grant_status']=='UNKNOWN' and r['boundary_status']=='UNKNOWN'

def test_boundary_expression():
    d=project();role(d)['permissions_boundary']='${aws_iam_policy.boundary.arn}'
    d['child/main.tf']['resource'].append({'aws_iam_policy':{'boundary':{'policy':EXPR.replace('"Allow"','var.effect')}}})
    d['child/main.tf']['variable'].append({'effect':{'default':'"Allow"'}})
    assert run(d)['selected_grant_status']=='UNKNOWN'

def test_missing_variable():
    d=project();del d['child/main.tf']['variable'];assert run(d)['module_status']=='INPUT_VARIABLE_UNSUPPORTED'

def test_root_policy_scope():
    d=project();d['main.tf']['resource'][0]['aws_iam_policy']['selected']['policy']=EXPR.replace('"Allow"','var.effect')
    d['main.tf']['variable']=[{'effect':{'default':'"Deny"'}}]
    d['child/main.tf']['variable'].append({'effect':{'default':'"Allow"'}})
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_provider():
    d=project();d['child/main.tf']['provider']=[{'aws':{}}];assert run(d)['selected_grant_status']=='UNKNOWN'

def test_wrong_principal():
    d=project();att(d)['role']='${aws_iam_role.other.name}';assert run(d)['selected_grant_status']=='UNKNOWN'

def test_cross_selection():
    with pytest.raises(ValueError):run(project(),t=T.replace('module.child','module.other'))

def test_auto_tfvars():
    d=project();d['terraform.tfvars']='x=1';assert run(d)['selected_grant_status']=='UNKNOWN'

def test_duplicate_variable():
    d=project();d['child/main.tf']['variable'].append(copy.deepcopy(d['child/main.tf']['variable'][0]))
    with pytest.raises(ValueError):run(d)

def test_user():
    d=project()
    rs=d['child/main.tf']['resource'];rs[0]={'aws_iam_user':{'p':{}}};rs[1]={'aws_iam_user_policy_attachment':{'link':{'user':'${aws_iam_user.p.name}','policy_arn':'${var.policy_arn}'}}}
    assert run(d,p=P.replace('role','user'),t=T.replace('role','user'))['selected_grant_status']=='UNKNOWN'
    req=json.loads(REQ);req['principal_arn']=req['principal_arn'].replace(':role/',':user/')
    assert run(d,p=P.replace('role','user'),t=T.replace('role','user'),request=json.dumps(req).encode())['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'

def test_real_parser():
    d={'main.tf': '''module "child" {
 source = "./child"
 policy_arn = aws_iam_policy.selected.arn
}
resource "aws_iam_policy" "selected" {
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
''', 'child/main.tf': '''variable "policy_arn" { type = string }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy_attachment" "link" {
 role = aws_iam_role.p.name
 policy_arn = var.policy_arn
}
'''}
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

@pytest.mark.parametrize('type_expr',['${string}','string'])
def test_parser_shape(type_expr):
    d=project(DENY)
    d['main.tf']['module']=[{'"child"':{'source':'"./child"','policy_arn':'${'+C+'.arn}','__is_block__':True}}]
    d['child/main.tf']['variable']=[{'"policy_arn"':{'type':type_expr,'__is_block__':True}}]
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
