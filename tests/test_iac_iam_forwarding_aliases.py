"""Opt-in provider mapping across explicit branches; no AWS account inference."""
import copy,json,sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_cross_module_policy import compose_multilevel_iam_policy_zip
from test_iac_iam_module_policy import entry,REQ,ALLOW,DENY
from test_iac_iam_sibling_policy import project,P,T,C,consumer,producer,role,att,policy
from test_iac_iam_indexed_forwarding import select

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def sample(effect=DENY):
    d=project(effect)
    d['main.tf']['provider']=[{'aws':{}},{'"aws"':{'alias':'"slot"'}}]
    for name,call in [('consumer',consumer(d)),('producer',producer(d))]:
        call['providers']={'aws':'aws','${aws.child}':'${aws.slot}'}
        docs=d[name+'/main.tf'];docs['terraform']=[{'required_providers':[{'aws':{'source':'"hashicorp/aws"','configuration_aliases':['${aws.child}']}}]}]
        for block in docs['resource']:
            for instances in block.values():
                for attrs in instances.values():attrs['provider']='${aws.child}'
    return d

def run(d,p=P,t=T,c=C,mode=True,repeated=False):
    old=copy.deepcopy(d)
    r=compose_multilevel_iam_policy_zip(entry(d),p,t,c,REQ,root='.',explicit_provider_aliases=mode,explicit_repeated_modules=repeated)
    assert old==d and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED' and 'aws.slot' not in repr(r) and 'Statement' not in repr(r)
    return r

@pytest.mark.parametrize('effect,expected',[(DENY,'EXPLICIT_DENY_CANDIDATE'),(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE')])
def test_same_configuration(effect,expected):
    r=run(sample(effect));assert r['selected_grant_status']==expected and r['provider_scope']=='SAME_ROOT_AWS_CONFIGURATION_CANDIDATE_NOT_ACCOUNT_MATCH'

def test_opt_in():assert run(sample(),mode=False)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('mapping',[{'aws':'aws'},{'aws':'aws','aws.child':'${aws.missing}'},{'aws':'aws','aws.child':'${aws.slot}','${aws.child}':'${aws.slot}'}, {'aws':'aws','aws.child':'${aws}'}])
def test_bad_mapping(mapping):
    d=sample();producer(d)['providers']=mapping;assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('which',['role','attachment','policy'])
@pytest.mark.parametrize('value',[None,'${aws.missing}','${var.provider}'])
def test_resource_mismatch(which,value):
    d=sample();attrs={'role':role(d),'attachment':att(d),'policy':d['producer/main.tf']['resource'][0]['aws_iam_policy']['selected']}[which]
    if value is None:attrs.pop('provider')
    else:attrs['provider']=value
    assert run(d)['selected_grant_status']=='UNKNOWN'

def test_same_default_mapping():
    d=sample();consumer(d)['providers']['aws']='${aws.slot}';role(d).pop('provider');assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_boundary_mismatch():
    d=sample(ALLOW);role(d)['permissions_boundary']='${aws_iam_policy.boundary.arn}'
    d['consumer/main.tf']['resource'].append({'aws_iam_policy':{'boundary':{'policy':policy(ALLOW)}}})
    assert run(d)['selected_grant_status']=='UNKNOWN'
    d['consumer/main.tf']['resource'][-1]['aws_iam_policy']['boundary']['provider']='${aws.child}'
    assert run(d)['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'

def test_indexed_aliases():
    d=sample();producer(d)['count']=2;consumer(d)['policy_arn']='${module.producer[1].arn}'
    assert run(d,c=select(C,'producer','[1]'),repeated=True)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_local_provider_rejected():
    d=sample();d['producer/main.tf']['provider']=[{'aws':{}}];assert run(d)['selected_grant_status']=='UNKNOWN'

def test_nested_mapping():
    d=sample();d['main.tf']['module']=[{'wrap':{'source':'./wrap','providers':{'aws':'aws','${aws.outer}':'${aws.slot}'}}}]
    d['wrap/main.tf']={'terraform':[{'required_providers':[{'aws':{'source':'"hashicorp/aws"','configuration_aliases':['${aws.outer}']}}]}], 'module':[{'consumer':{'source':'../consumer','providers':{'aws':'aws','${aws.child}':'${aws.outer}'},'policy_arn':'${module.producer.arn}'}},{'producer':{'source':'../producer','providers':{'aws':'aws','${aws.child}':'${aws.outer}'}}}]}
    assert run(d,'module.wrap.'+P,'module.wrap.'+T,'module.wrap.'+C)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_real_parser_alias():
    d={'main.tf':'''provider "aws" {}
provider "aws" { alias = "slot" }
module "consumer" {
 source = "./consumer"
 providers = { aws = aws, aws.child = aws.slot }
 policy_arn = module.producer.arn
}
module "producer" {
 source = "./producer"
 providers = { aws = aws, aws.child = aws.slot }
}
''','producer/main.tf':'''terraform {
 required_providers { aws = { source = "hashicorp/aws", configuration_aliases = [aws.child] } }
}
resource "aws_iam_policy" "selected" {
 provider = aws.child
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
output "arn" { value = aws_iam_policy.selected.arn }
''','consumer/main.tf':'''terraform {
 required_providers { aws = { source = "hashicorp/aws", configuration_aliases = [aws.child] } }
}
variable "policy_arn" { type = string }
resource "aws_iam_role" "p" { provider = aws.child }
resource "aws_iam_role_policy_attachment" "link" {
 provider = aws.child
 role = aws_iam_role.p.name
 policy_arn = var.policy_arn
}
'''}
    r=run(d);assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE',r['module_status']
