"""Opt-in bounded dynamic index and policy references across local Modules."""
import copy,json,sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_cross_module_policy import compose_multilevel_iam_policy_zip
from test_iac_iam_forwarding_resources import repeated,selected
from test_iac_iam_module_policy import entry,REQ,ALLOW,DENY
from test_iac_iam_sibling_policy import P,T,C,project,role,att,consumer,producer,output,policy
from test_iac_iam_hcl_policy import EXPR

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def run(d,p=P+'[1]',t=T+'[1]',c=C+'[1]',*,mode=True,modules=False,aliases=False,resources=True):
    old=copy.deepcopy(d)
    r=compose_multilevel_iam_policy_zip(entry(d),p,t,c,REQ,root='.',explicit_repeated_iam=resources,explicit_repeated_modules=modules,explicit_provider_aliases=aliases,explicit_iteration_forwarding=mode)
    assert old==d and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED' and 'Statement' not in repr(r) and 'example-bucket' not in repr(r)
    return r

@pytest.mark.parametrize('effect,status',[(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE'),(DENY,'EXPLICIT_DENY_CANDIDATE')])
def test_count(effect,status):
    d=repeated(effect);att(d)['role']='${aws_iam_role.p[count.index].name}'
    assert run(d)['selected_grant_status']==status
    assert run(d,mode=False)['selected_grant_status']=='UNKNOWN'
    assert run(d,p=P+'[0]')['selected_grant_status']=='UNKNOWN'

def test_own_context():
    d=repeated();att(d)['role']='${aws_iam_role.p[count.index].name}'
    assert run(d,p=P+'[0]',t=T+'[0]')['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

@pytest.mark.parametrize('expr',['${aws_iam_role.p[count.index+1].name}','${aws_iam_role.p[each.key].name}','${aws_iam_role.p[var.x].name}','${aws_iam_role.p[count.index].arn}','${aws_iam_role.other[count.index].name}'])
def test_invalid_index(expr):
    d=repeated();att(d)['role']=expr;assert run(d)['selected_grant_status']=='UNKNOWN'

def keyed():
    d=repeated()
    for attrs in (role(d),att(d),selected(d)):
        attrs.pop('count');attrs['for_each']={'Allow':'"Allow"','Deny':'"Deny"'}
    att(d)['role']='${aws_iam_role.p[each.key].name}'
    return d

@pytest.mark.parametrize('key,status',[('Allow','SELECTED_GRANT_ALLOW_CANDIDATE'),('Deny','EXPLICIT_DENY_CANDIDATE')])
@pytest.mark.parametrize('ref',['each.key','each.value'])
def test_policy(key,status,ref):
    d=keyed();output(d)['value']='${aws_iam_policy.selected["'+key+'"].arn}';selected(d)['policy']=EXPR.replace('"Allow"',ref)
    suffix='["'+key+'"]';assert run(d,P+suffix,T+suffix,C+suffix)['selected_grant_status']==status

def test_policy_own_context():
    d=keyed();output(d)['value']='${aws_iam_policy.selected["Deny"].arn}';selected(d)['policy']=EXPR.replace('"Allow"','each.key')
    assert run(d,P+'["Allow"]',T+'["Allow"]',C+'["Deny"]')['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_boundary():
    d=repeated(ALLOW);role(d)['permissions_boundary']='${aws_iam_policy.boundary[count.index].arn}'
    d['consumer/main.tf']['resource'].append({'aws_iam_policy':{'boundary':{'count':2,'policy':policy(DENY)}}})
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    d['consumer/main.tf']['resource'][-1]['aws_iam_policy']['boundary']['count']=1
    assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('key,status',[('Allow','SELECTED_GRANT_ALLOW_CANDIDATE'),('Deny','EXPLICIT_DENY_CANDIDATE')])
def test_boundary_iteration(key,status):
    d=keyed();selected(d)['policy']=policy(ALLOW);output(d)['value']='${aws_iam_policy.selected["Allow"].arn}'
    role(d)['permissions_boundary']='${aws_iam_policy.boundary[each.key].arn}'
    d['consumer/main.tf']['resource'].append({'aws_iam_policy':{'boundary':{'for_each':{'Allow':'Allow','Deny':'Deny'},'policy':EXPR.replace('"Allow"','each.key')}}})
    suffix='["'+key+'"]';assert run(d,P+suffix,T+suffix,C+'["Allow"]')['selected_grant_status']==status

@pytest.mark.parametrize('mode',['count','each'])
def test_module_argument(mode):
    d=project(DENY)
    if mode=='count':
        consumer(d)['count']=producer(d)['count']=2; suffix='[1]';expr='count.index'
    else:
        consumer(d)['for_each']=producer(d)['for_each']={'blue':'x'};suffix='["blue"]';expr='each.key'
    consumer(d)['policy_arn']='${module.producer['+expr+'].arn}'
    p=P.replace('consumer.','consumer'+suffix+'.');t=T.replace('consumer.','consumer'+suffix+'.');c=C.replace('producer.','producer'+suffix+'.')
    assert run(d,p,t,c,modules=True,resources=False)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    assert run(d,p,t,c,modules=True,resources=False,mode=False)['selected_grant_status']=='UNKNOWN'

def test_no_context_in_output():
    d=repeated();output(d)['value']='${aws_iam_policy.selected[count.index].arn}'
    assert run(d)['selected_grant_status']=='UNKNOWN'

def test_sensitive_iteration():
    d=keyed();selected(d)['for_each']='${var.values}';selected(d)['policy']=EXPR.replace('"Allow"','each.value');output(d)['value']='${aws_iam_policy.selected["Allow"].arn}'
    d['producer/main.tf']['variable']=[{'values':{'default':{'Allow':'Allow'},'sensitive':True}}]
    assert run(d,P+'["Allow"]',T+'["Allow"]',C+'["Allow"]')['selected_grant_status']=='UNKNOWN'

def test_mode_identity():
    d=repeated();a=run(d,mode=False);b=run(d)
    assert a['selection_identity']!=b['selection_identity'] and a['selected_grant_status']==b['selected_grant_status']

def test_invalid_mode():
    with pytest.raises(ValueError):run(project(),P,T,C,resources=False)

def test_real_parser():
    d={'main.tf':'''module "consumer" {
 source = "./consumer"
 policy_arn = module.producer.arn
}
module "producer" { source = "./producer" }
''','producer/main.tf':'''resource "aws_iam_policy" "selected" {
 for_each = { Deny = "Deny" }
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect=each.value,Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
output "arn" { value = aws_iam_policy.selected["Deny"].arn }
''','consumer/main.tf':'''variable "policy_arn" { type = string }
resource "aws_iam_role" "p" { count = 2 }
resource "aws_iam_role_policy_attachment" "link" {
 count = 2
 role = aws_iam_role.p[count.index].name
 policy_arn = var.policy_arn
}
'''}
    r=run(d,c=C+'["Deny"]');assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE',r['module_status']
