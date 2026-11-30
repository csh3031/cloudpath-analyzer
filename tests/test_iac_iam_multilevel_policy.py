"""Explicit fixed multilevel forwarding; selected candidates only."""
import copy,json,sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_cross_module_policy import compose_multilevel_iam_policy_zip
from test_iac_iam_module_policy import entry,REQ,ALLOW,DENY
from test_iac_iam_sibling_policy import project, P,T,C,role
from test_iac_iam_hcl_composition import policy

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def fixture(effect=ALLOW):
    d=project(effect)
    d['consumer/leaf/main.tf']=d.pop('consumer/main.tf')
    d['producer/leaf/main.tf']=d.pop('producer/main.tf')
    d['consumer/main.tf']={'variable':[{'policy_arn':{'type':'string'}}],'module':[{'leaf':{'source':'./leaf','policy_arn':'${var.policy_arn}'}}]}
    d['producer/main.tf']={'module':[{'leaf':{'source':'./leaf'}}],'output':[{'arn':{'value':'${module.leaf.arn}'}}]}
    return d

def address(v):return v.replace('.aws_iam_','.module.leaf.aws_iam_')
def run(d,p=None,t=None,c=None):
    before=copy.deepcopy(d);r=compose_multilevel_iam_policy_zip(entry(d),p or address(P),t or address(T),c or address(C),REQ,root='.')
    assert d==before and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation'] and r['inventory_registration']=='NOT_PERFORMED'
    assert all(v not in repr(r) for v in ('Statement','example-bucket','123456789012',address(P),'cp_forwarded'))
    return r

@pytest.mark.parametrize('effect,expected',[(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE'),(DENY,'EXPLICIT_DENY_CANDIDATE')])
def test_forward(effect,expected):
    r=run(fixture(effect));assert r['selected_grant_status']==expected and r['module_status']=='FIXED_MULTILEVEL_OUTPUT_INPUT_CANDIDATE'

@pytest.mark.parametrize('path',['producer/main.tf','producer/leaf/main.tf'])
@pytest.mark.parametrize('extra',[{'sensitive':True},{'value':'${module.other.arn}'},{'depends_on':[]}])
def test_outputs(path,extra):
    d=fixture();d[path]['output'][0]['arn'].update(extra);assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('path',['consumer/main.tf','consumer/leaf/main.tf'])
@pytest.mark.parametrize('extra',[{'sensitive':True},{'type':'number'},{'default':'bad'}])
def test_variables(path,extra):
    d=fixture();d[path]['variable'][0]['policy_arn'].update(extra);assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('path',['producer/main.tf','consumer/main.tf'])
@pytest.mark.parametrize('extra',[{'count':1},{'providers':{'aws':'aws'}},{'source':'../'},{'source':'hashicorp/aws/aws'}])
def test_calls(path,extra):
    d=fixture();d[path]['module'][0]['leaf'].update(extra);assert run(d)['selected_grant_status']=='UNKNOWN'

def test_wrong_input():
    d=fixture();d['consumer/main.tf']['module'][0]['leaf']['policy_arn']='${var.other}';assert run(d)['selected_grant_status']=='UNKNOWN'
def test_boundary():
    d=fixture();leaf=d['consumer/leaf/main.tf'];leaf['resource'][0]['aws_iam_role']['p']['permissions_boundary']='${aws_iam_policy.limit.arn}';leaf['resource'].append({'aws_iam_policy':{'limit':{'policy':policy(DENY)}}});assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
def test_unknown_boundary():
    d=fixture();d['consumer/leaf/main.tf']['resource'][0]['aws_iam_role']['p']['permissions_boundary']='${var.other}';assert run(d)['selected_grant_status']=='UNKNOWN'
def test_parser_shape():
    d=fixture(DENY);d['consumer/main.tf']['variable']=[{'"policy_arn"':{'type':'${string}','__is_block__':True}}];d['producer/main.tf']['output']=[{'"arn"':{'value':'${module.leaf.arn}','__is_block__':True}}];assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
def test_real_parser():
    d={'main.tf':'''module "consumer" {
 source = "./consumer"
 policy_arn = module.producer.arn
}
module "producer" { source = "./producer" }
''','producer/main.tf':'''module "leaf" { source = "./leaf" }
output "arn" { value = module.leaf.arn }
''','producer/leaf/main.tf':'''resource "aws_iam_policy" "selected" {
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
output "arn" { value = aws_iam_policy.selected.arn }
''','consumer/main.tf':'''variable "policy_arn" { type = string }
module "leaf" {
 source = "./leaf"
 policy_arn = var.policy_arn
}
''','consumer/leaf/main.tf':'''variable "policy_arn" { type = string }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy_attachment" "link" {
 role = aws_iam_role.p.name
 policy_arn = var.policy_arn
}
'''}
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_common_ancestor():
    d={'wrapper/'+k:v for k,v in fixture(DENY).items()};d['main.tf']={'module':[{'wrapper':{'source':'./wrapper'}}]}
    assert run(d,*['module.wrapper.'+address(x) for x in (P,T,C)])['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_asymmetric():
    d=fixture(DENY);d['consumer/main.tf']=d.pop('consumer/leaf/main.tf');assert run(d,p=P,t=T)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_provider():
    d=fixture();d['producer/main.tf']['provider']=[{'aws':{}}];assert run(d)['selected_grant_status']=='UNKNOWN'

def test_depth():
    with pytest.raises(ValueError,match='depth'):run(fixture(),p='module.extra.'*8+address(P),t='module.extra.'*8+address(T))
