"""Exact root-child output link candidates; never effective authorization."""
import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_cross_module_policy import compose_root_child_iam_policy_zip
from test_iac_iam_module_policy import entry, P, REQ, ALLOW, DENY
from test_iac_iam_hcl_composition import policy, T, B
from test_iac_iam_hcl_policy import EXPR

C='module.child.aws_iam_policy.selected'
@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def project(effect=ALLOW):
    return {'main.tf':{'module':[{'child':{'source':'./child'}}], 'resource':[
        {'aws_iam_role':{'p':{}}}, {'aws_iam_role_policy_attachment':{'link':{'role':'${'+P+'.name}','policy_arn':'${module.child.policy_arn}'}}}]},
        'child/main.tf':{'resource':[{'aws_iam_policy':{'selected':{'policy':policy(effect)}}}], 'output':[{'policy_arn':{'value':'${aws_iam_policy.selected.arn}'}}]}}

def run(d,principal=P,attachment=T,child=C,root='.'):
    original=copy.deepcopy(d)
    r=compose_root_child_iam_policy_zip(entry(d),principal,attachment,child,REQ,root=root)
    assert d==original and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED'
    assert all(s not in repr(r) for s in ('Statement','example-bucket','123456789012','cp_principal','cp_child',C))
    return r

def att(d):return d['main.tf']['resource'][1]['aws_iam_role_policy_attachment']['link']
def out(d):return d['child/main.tf']['output'][0]['policy_arn']
def child_attrs(d):return d['child/main.tf']['resource'][0]['aws_iam_policy']['selected']
def role(d):return d['main.tf']['resource'][0]['aws_iam_role']['p']

@pytest.mark.parametrize('effect,expected',[(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE'),(DENY,'EXPLICIT_DENY_CANDIDATE')])
def test_exact(effect,expected):
    r=run(project(effect));assert r['module_status']=='FIXED_ROOT_CHILD_OUTPUT_CANDIDATE' and r['selected_grant_status']==expected

@pytest.mark.parametrize('value',['${module.other.policy_arn}','${module.child.missing}','"${module.child.policy_arn}"','${module.child[0].policy_arn}','arn:aws:iam::123456789012:policy/p','${aws_iam_policy.cp_child.arn}'])
def test_attachment(value):
    d=project();att(d)['policy_arn']=value;assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('value',['${aws_iam_policy.other.arn}','${aws_iam_policy.selected.id}','"${aws_iam_policy.selected.arn}"','${var.arn}','${module.other.policy_arn}','${aws_iam_policy.selected[0].arn}'])
def test_output(value):
    d=project();out(d)['value']=value;assert run(d)['module_status']=='OUTPUT_LINK_UNRESOLVED'

@pytest.mark.parametrize('extra',[{'sensitive':True},{'sensitive':'${false}'},{'depends_on':[]},{'ephemeral':True}])
def test_output_meta(extra):
    d=project();out(d).update(extra);assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('extra',[{'count':1},{'for_each':{'a':1}},{'providers':{'aws':'aws'}},{'effect':'Allow'}])
def test_module_meta(extra):
    d=project();d['main.tf']['module'][0]['child'].update(extra);assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('source',['hashicorp/test/aws','./','../escape','./missing','${var.path}'])
def test_module_source(source):
    d=project();d['main.tf']['module'][0]['child']['source']=source;assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('field,value',[('provider','${aws.other}'),('count',1),('for_each',{'a':1}),('dynamic',[])])
def test_child_scope(field,value):
    d=project();child_attrs(d)[field]=value;assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('effect,expected',[(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE'),(DENY,'EXPLICIT_DENY_CANDIDATE')])
def test_boundary(effect,expected):
    d=project();role(d)['permissions_boundary']='${'+B+'.arn}';d['main.tf']['resource'].append({'aws_iam_policy':{'boundary':{'policy':policy(effect)}}});assert run(d)['selected_grant_status']==expected

def test_unresolved_boundary():
    d=project();role(d)['permissions_boundary']='${module.child.policy_arn}';r=run(d);assert r['boundary_status']=='UNKNOWN' and r['selected_grant_status']=='UNKNOWN'

def test_own_policy_scope():
    d=project();child_attrs(d)['policy']=EXPR.replace('"Allow"','var.effect');d['main.tf']['variable']=[{'effect':{'default':'"Allow"'}}];d['child/main.tf']['variable']=[{'effect':{'default':'"Deny"'}}];assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    del d['child/main.tf']['variable'];assert run(d)['selected_grant_status']=='UNKNOWN'

def test_auto_tfvars():
    d=project();d['terraform.tfvars']='x=1';assert run(d)['selected_grant_status']=='UNKNOWN'

def test_child_provider():
    d=project();d['child/main.tf']['provider']=[{'aws':{}}];assert run(d)['selected_grant_status']=='UNKNOWN'

def test_wrong_principal():
    d=project();att(d)['role']='${aws_iam_role.other.name}';assert run(d)['selected_grant_status']=='UNKNOWN'

def test_duplicates():
    d=project();d['child/main.tf']['output'].append(copy.deepcopy(d['child/main.tf']['output'][0]));
    with pytest.raises(ValueError):run(d)

def test_real_parser():
    d={'main.tf':'''module "child" { source = "./child" }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy_attachment" "link" {
 role = aws_iam_role.p.name
 policy_arn = module.child.policy_arn
}
''','child/main.tf':'''resource "aws_iam_policy" "selected" {
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
output "policy_arn" { value = aws_iam_policy.selected.arn }
'''}
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
