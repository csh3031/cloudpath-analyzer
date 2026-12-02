"""Exact, literal IAM instance links across local Module branches only."""
import copy,json,sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_cross_module_policy import compose_multilevel_iam_policy_zip
from test_iac_iam_module_policy import entry,REQ,ALLOW,DENY
from test_iac_iam_sibling_policy import project,P,T,C,consumer,producer,role,att,output,policy
from test_iac_iam_forwarding_aliases import sample as alias_sample

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def selected(d):return d['producer/main.tf']['resource'][0]['aws_iam_policy']['selected']
def repeated(effect=DENY,alias=False):
    d=alias_sample(effect) if alias else project(effect)
    role(d)['count']=2;att(d)['count']=2;selected(d)['count']=2
    att(d)['role']='${aws_iam_role.p[1].name}';output(d)['value']='${aws_iam_policy.selected[1].arn}'
    return d

def run(d,p=P+'[1]',t=T+'[1]',c=C+'[1]',mode=True,aliases=False,modules=False):
    old=copy.deepcopy(d)
    r=compose_multilevel_iam_policy_zip(entry(d),p,t,c,REQ,root='.',explicit_repeated_iam=mode,explicit_provider_aliases=aliases,explicit_repeated_modules=modules)
    assert old==d and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED' and 'Statement' not in repr(r) and 'example-bucket' not in repr(r)
    return r

@pytest.mark.parametrize('effect,status',[(DENY,'EXPLICIT_DENY_CANDIDATE'),(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE')])
def test_count(effect,status):
    r=run(repeated(effect));assert r['selected_grant_status']==status and r['module_status']=='INDEXED_IAM_MULTILEVEL_OUTPUT_INPUT_CANDIDATE'

def test_opt_in():
    with pytest.raises(ValueError):run(repeated(),mode=False)

def test_fixed_compatible():
    assert run(project(DENY),P,T,C)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

@pytest.mark.parametrize('p,t,c',[(P+'[0]',T+'[1]',C+'[1]'),(P,T+'[1]',C+'[1]'),(P+'[1]',T,C+'[1]'),(P+'[1]',T+'[1]',C),(P+'[1]',T+'[2]',C+'[1]'),(P+'[1]',T+'[1]',C+'[2]'),(P+'[1]',T+'[1]',C+'[0]')])
def test_wrong_selection(p,t,c):assert run(repeated(),p,t,c)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('change',[{'count':0},{'count':'${var.n}'},{'count':True},{'for_each':{'a':1}},{'count':129}])
def test_membership(change):
    d=repeated();selected(d).update(change);assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('expr',['${aws_iam_role.p[count.index].name}','${aws_iam_role.p[0].name}','${aws_iam_role.p[1].arn}'])
def test_exact_principal(expr):
    d=repeated();att(d)['role']=expr;assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('expr',['${aws_iam_policy.selected[count.index].arn}','${aws_iam_policy.selected[0].arn}','${aws_iam_policy.selected[1].id}'])
def test_exact_output(expr):
    d=repeated();output(d)['value']=expr;assert run(d)['selected_grant_status']=='UNKNOWN'

def test_each_keys():
    d=repeated();
    for attrs in (role(d),att(d),selected(d)):
        attrs.pop('count');attrs['for_each']={'"blue"':'"x"','green':'"y"'}
    att(d)['role']='${aws_iam_role.p["blue"].name}';output(d)['value']='${aws_iam_policy.selected["green"].arn}'
    assert run(d,P+'["blue"]',T+'["green"]',C+'["green"]')['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    assert run(d,P+'["missing"]',T+'["green"]',C+'["green"]')['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('effect,status',[(DENY,'EXPLICIT_DENY_CANDIDATE'),(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE')])
def test_boundary(effect,status):
    d=repeated(ALLOW);role(d)['permissions_boundary']='${aws_iam_policy.boundary[1].arn}'
    d['consumer/main.tf']['resource'].append({'aws_iam_policy':{'boundary':{'count':2,'policy':policy(effect)}}})
    assert run(d)['selected_grant_status']==status
    role(d)['permissions_boundary']='${aws_iam_policy.boundary[2].arn}'
    assert run(d)['selected_grant_status']=='UNKNOWN'

def test_aliases_and_indexed_module():
    d=repeated(alias=True);producer(d)['count']=2;consumer(d)['policy_arn']='${module.producer[1].arn}'
    c=C.replace('producer.','producer[1].')+'[1]'
    assert run(d,c=c,aliases=True,modules=True)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    selected(d).pop('provider');assert run(d,c=c,aliases=True,modules=True)['selected_grant_status']=='UNKNOWN'

def test_iteration_policy_unsupported():
    d=repeated();selected(d)['policy']='${jsonencode({Version="2012-10-17",Statement=[{Effect="Allow",Action="s3:GetObject",Resource=each.value}]})}'
    assert run(d)['selected_grant_status']=='UNKNOWN'

def test_real_parser():
    d={'main.tf':'''module "consumer" {
 source = "./consumer"
 policy_arn = module.producer.arn
}
module "producer" { source = "./producer" }
''','producer/main.tf':'''resource "aws_iam_policy" "selected" {
 count = 2
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
output "arn" { value = aws_iam_policy.selected[1].arn }
''','consumer/main.tf':'''variable "policy_arn" { type = string }
resource "aws_iam_role" "p" { count = 2 }
resource "aws_iam_role_policy_attachment" "link" {
 count = 2
 role = aws_iam_role.p[1].name
 policy_arn = var.policy_arn
}
'''}
    r=run(d);assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE',r['module_status']
