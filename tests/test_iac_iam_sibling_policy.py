"""Fixed sibling policy link candidates; no effective authority."""
import copy,json,sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_cross_module_policy import compose_sibling_iam_policy_zip
from test_iac_iam_module_policy import entry, REQ, ALLOW, DENY
from test_iac_iam_hcl_composition import policy
from test_iac_iam_hcl_policy import EXPR
P='module.consumer.aws_iam_role.p'
T='module.consumer.aws_iam_role_policy_attachment.link'
C='module.producer.aws_iam_policy.selected'
@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
def project(effect=ALLOW):
    return {'main.tf':{'module':[{'consumer':{'source':'./consumer','policy_arn':'${module.producer.arn}'}},{'producer':{'source':'./producer'}}]},
        'producer/main.tf':{'resource':[{'aws_iam_policy':{'selected':{'policy':policy(effect)}}}], 'output':[{'arn':{'value':'${aws_iam_policy.selected.arn}'}}]},
        'consumer/main.tf':{'variable':[{'policy_arn':{'type':'string'}}], 'resource':[{'aws_iam_role':{'p':{}}},{'aws_iam_role_policy_attachment':{'link':{'role':'${aws_iam_role.p.name}','policy_arn':'${var.policy_arn}'}}}]}}
def consumer(d):return d['main.tf']['module'][0]['consumer']
def producer(d):return d['main.tf']['module'][1]['producer']
def output(d):return d['producer/main.tf']['output'][0]['arn']
def variable(d):return d['consumer/main.tf']['variable'][0]['policy_arn']
def role(d):return d['consumer/main.tf']['resource'][0]['aws_iam_role']['p']
def att(d):return d['consumer/main.tf']['resource'][1]['aws_iam_role_policy_attachment']['link']
def run(d,p=P,t=T,c=C):
    before=copy.deepcopy(d);r=compose_sibling_iam_policy_zip(entry(d),p,t,c,REQ,root='.')
    assert before==d and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED'
    assert all(v not in repr(r) for v in ('Statement','example-bucket','123456789012',C,P,'cp_sibling'))
    return r
@pytest.mark.parametrize('effect,expected',[(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE'),(DENY,'EXPLICIT_DENY_CANDIDATE')])
def test_exact(effect,expected):
    r=run(project(effect));assert r['module_status']=='FIXED_SIBLING_OUTPUT_INPUT_CANDIDATE' and r['selected_grant_status']==expected
@pytest.mark.parametrize('value',['${module.other.arn}','${module.producer.other}','${module.producer[0].arn}',None])
def test_output_reference(value):
    d=project();consumer(d)['policy_arn']=value;assert run(d)['selected_grant_status']=='UNKNOWN'
@pytest.mark.parametrize('meta',[{'sensitive':True},{'value':'${aws_iam_policy.other.arn}'},{'value':'${aws_iam_policy.selected.id}'},{'depends_on':[]}])
def test_output(meta):
    d=project();output(d).update(meta);assert run(d)['selected_grant_status']=='UNKNOWN'
@pytest.mark.parametrize('meta',[{'sensitive':True},{'default':'x'},{'type':'number'},{'validation':[]}])
def test_input(meta):
    d=project();variable(d).update(meta);assert run(d)['selected_grant_status']=='UNKNOWN'
@pytest.mark.parametrize('which,meta',[(consumer,{'count':1}),(producer,{'for_each':{'a':1}}),(producer,{'providers':{'aws':'aws'}}),(consumer,{'extra':1}),(producer,{'source':'hashicorp/aws/aws'}),(consumer,{'source':'../outside'})])
def test_call(which,meta):
    d=project();which(d).update(meta);assert run(d)['selected_grant_status']=='UNKNOWN'
@pytest.mark.parametrize('effect,expected',[(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE'),(DENY,'EXPLICIT_DENY_CANDIDATE')])
def test_boundary(effect,expected):
    d=project();role(d)['permissions_boundary']='${aws_iam_policy.boundary.arn}'
    d['consumer/main.tf']['resource'].append({'aws_iam_policy':{'boundary':{'policy':policy(effect)}}})
    assert run(d)['selected_grant_status']==expected
def test_unresolved_boundary():
    d=project();role(d)['permissions_boundary']='${var.policy_arn}';assert run(d)['selected_grant_status']=='UNKNOWN'
def test_wrong_principal():
    d=project();att(d)['role']='${aws_iam_role.other.name}';assert run(d)['selected_grant_status']=='UNKNOWN'
def test_wrong_scope():
    with pytest.raises(ValueError):run(project(),c=C.replace('producer','consumer'))
def test_scope():
    d=project();d['producer/main.tf']['resource'][0]['aws_iam_policy']['selected']['policy']=EXPR.replace('"Allow"','var.effect')
    d['producer/main.tf']['variable']=[{'effect':{'default':'"Deny"'}}];d['consumer/main.tf']['variable'].append({'effect':{'default':'"Allow"'}})
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
@pytest.mark.parametrize('path',['producer/terraform.tfvars.json','consumer/extra.auto.tfvars','terraform.tfvars','producer/extra.tf.json'])
def test_unmodeled_input(path):
    d=project();d[path]='{}'
    if path.endswith('.json'):
        with pytest.raises(ValueError,match='JSON HCL source'):run(d)
    else:assert run(d)['selected_grant_status']=='UNKNOWN'
def test_provider():
    d=project();d['producer/main.tf']['provider']=[{'aws':{}}];assert run(d)['selected_grant_status']=='UNKNOWN'
def test_parser_shape():
    d=project(DENY);d['main.tf']['module']=[{'"consumer"':{'source':'"./consumer"','policy_arn':'${module.producer.arn}','__is_block__':True}},{'"producer"':{'source':'"./producer"','__is_block__':True}}]
    d['consumer/main.tf']['variable']=[{'"policy_arn"':{'type':'${string}','__is_block__':True}}]
    d['producer/main.tf']['output']=[{'"arn"':{'value':'${aws_iam_policy.selected.arn}','__is_block__':True}}]
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
def test_real_parser():
    d={'main.tf':'''module "consumer" {
 source = "./consumer"
 policy_arn = module.producer.arn
}
module "producer" { source = "./producer" }
''','producer/main.tf':'''resource "aws_iam_policy" "selected" {
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
output "arn" { value = aws_iam_policy.selected.arn }
''','consumer/main.tf':'''variable "policy_arn" { type = string }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy_attachment" "link" {
 role = aws_iam_role.p.name
 policy_arn = var.policy_arn
}
'''}
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
