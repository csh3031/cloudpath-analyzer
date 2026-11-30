import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_module_policy import compose_local_module_iam_policy_zip
from test_iac_iam_module_inputs import project, entry, P, SEL, REQ

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def sample():
    d=project()
    d['main.tf']['provider']=[{'aws':{}},{'"aws"':{'alias':'"private_slot"'}}]
    d['main.tf']['module'][0]['iam']['providers']={'aws':'${aws}','aws.child':'${aws.private_slot}'}
    d['iam/main.tf']['terraform']=[{'required_providers':[{'aws':{'source':'"hashicorp/aws"','configuration_aliases':['${aws.child}']}}]}]
    for b in d['iam/main.tf']['resource']:
        for instances in b.values():
            for attrs in instances.values(): attrs['provider']='${aws.child}'
    return d

def run(d,prefix='module.iam.',aliases=True,inputs=True,selection=None):
    before=copy.deepcopy(d)
    sel=selection or [{'policy':prefix+x['policy'],'attachment':prefix+x['attachment'] if x['attachment'] else None} for x in SEL]
    r=compose_local_module_iam_policy_zip(entry(d),prefix+P,sel,REQ,root='.',explicit_module_inputs=inputs,explicit_child_aliases=aliases)
    assert d==before and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED'
    assert all(v not in repr(r) for v in ('private_slot','aws.child','example-bucket','Statement','123456789012'))
    return r

def test_alias():
    r=run(sample()); assert r['module_status']=='FIXED_LOCAL_SCOPE_CANDIDATE'; assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'; assert r['provider_scope']=='EXPLICIT_CHILD_AWS_SLOT_CANDIDATE_NOT_ACCOUNT_MATCH'

def test_old_mode():
    assert run(sample(),aliases=False)['selected_grant_status']=='UNKNOWN'
    with pytest.raises(ValueError,match='child alias mode'): run(sample(),inputs=False)

def test_identity_mode():
    d=project(); assert run(d)['input_identity']!=run(d,aliases=False)['input_identity']

@pytest.mark.parametrize('mapping',[{}, {'aws':'${aws}'},{'aws.child':'${aws.private_slot}'},{'aws':'${aws}','aws.child':'${aws.missing}'},{'aws':'${aws}','aws.child':'aws.private_slot'},{'aws':'${aws}','aws.child':'${aws.private_slot}','aws.extra':'${aws}'},{'aws':'${aws}','"aws"':'${aws}','aws.child':'${aws.private_slot}'},[]])
def test_mapping_reject(mapping):
    d=sample();d['main.tf']['module'][0]['iam']['providers']=mapping
    r=run(d);assert r['module_status']=='PROVIDER_MAPPING_UNRESOLVED' and r['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('aliases',[[],['${aws}'],['${aws.child}','${aws.child}'],['aws.child'],['${other.child}'],['${aws.child}','${aws.other}']*9,{},'${aws.child}'])
def test_bad_declarations(aliases):
    d=sample();d['iam/main.tf']['terraform'][0]['required_providers'][0]['aws']['configuration_aliases']=aliases
    assert run(d)['module_status']=='PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED'

@pytest.mark.parametrize('value',[None,'${aws}','${aws.missing}','aws.child','${var.provider}',True])
def test_mixed_or_unresolved(value):
    d=sample(); attrs=d['iam/main.tf']['resource'][0]['aws_iam_role']['p']
    if value is None: attrs.pop('provider')
    else: attrs['provider']=value
    assert run(d)['module_status']=='IAM_RESOURCE_PROVIDER_SCOPE_UNRESOLVED'

def test_same_root_configuration():
    d=sample();d['main.tf']['module'][0]['iam']['providers']['aws']='${aws.private_slot}'
    d['iam/main.tf']['resource'][0]['aws_iam_role']['p'].pop('provider')
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_child_local_provider_rejected():
    d=sample();d['iam/main.tf']['provider']=[{'aws':{'alias':'"child"'}}]
    assert run(d)['module_status']=='PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED'

def test_nested_alias():
    d=sample();d['main.tf']['module']=[{'wrap':{'source':'./wrap','providers':{'aws':'${aws}','aws.outer':'${aws.private_slot}'},'effect':'"Deny"'}}]
    d['wrap/main.tf']={'terraform':[{'required_providers':[{'aws':{'source':'"hashicorp/aws"','configuration_aliases':['${aws.outer}']}}]}], 'variable':[{'effect':{'type':'${string}'}}], 'module':[{'inner':{'source':'../iam','effect':'${var.effect}','providers':{'aws':'${aws}','aws.child':'${aws.outer}'}}}]}
    assert run(d,'module.wrap.module.inner.')['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    d['wrap/main.tf']['module'][0]['inner']['providers']['aws.child']='${aws.private_slot}'
    assert run(d,'module.wrap.module.inner.')['module_status']=='PROVIDER_MAPPING_UNRESOLVED'

@pytest.mark.parametrize('key',['count','for_each'])
def test_repeat_still_rejected(key):
    d=sample();d['main.tf']['module'][0]['iam'][key]=1
    assert run(d)['module_status']=='MODULE_ARGUMENT_OR_META_UNSUPPORTED'

def test_real_parser_alias():
    d={'main.tf':'''provider "aws" {}
provider "aws" { alias = "private_slot" }
module "iam" {
 source = "./iam"
 providers = { aws = aws, aws.child = aws.private_slot }
 effect = "Deny"
}
''','iam/main.tf':'''terraform {
 required_providers {
  aws = { source = "hashicorp/aws", configuration_aliases = [aws.child] }
 }
}
variable "effect" { type = string }
resource "aws_iam_role" "p" { provider = aws.child }
resource "aws_iam_role_policy" "inline" {
 provider = aws.child
 role = aws_iam_role.p.name
 policy = jsonencode({Version="2012-10-17", Statement=[{Effect=var.effect,Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
'''}
    r=run(d,selection=[{'policy':'module.iam.aws_iam_role_policy.inline','attachment':None}])
    assert r['module_status']=='FIXED_LOCAL_SCOPE_CANDIDATE',r['module_status']
    assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE',r['identity_documents']


@pytest.mark.parametrize('key,default', [('${aws.child}','aws'), ('aws.child','aws'), ('${aws.child}','${aws}'), ('${aws.child}','${aws.private_slot}')])
def test_parser_mapping_shapes(key,default):
    d=sample()
    d['main.tf']['module'][0]['iam']['providers']={'aws':default,key:'${aws.private_slot}'}
    r=run(d)
    assert r['module_status']=='FIXED_LOCAL_SCOPE_CANDIDATE'
    assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

@pytest.mark.parametrize('mapping',[
    {'aws':'aws','aws.child':'${aws.private_slot}','${aws.child}':'${aws.private_slot}'},
    {'aws':'aws','${aws}':'${aws}','${aws.child}':'${aws.private_slot}'},
    {'aws':'aws','${aws.child}':'aws.private_slot'},
    {'aws':'"aws"','${aws.child}':'${aws.private_slot}'},
    {'aws':'aws','${aws.child }':'${aws.private_slot}'},
    {'aws':'aws','${var.child}':'${aws.private_slot}'},
    {'aws':'aws','${aws.child}':'${aws.missing}'},
])
def test_parser_mapping_shapes_reject(mapping):
    d=sample()
    d['main.tf']['module'][0]['iam']['providers']=mapping
    r=run(d)
    assert r['module_status']=='PROVIDER_MAPPING_UNRESOLVED'
    assert r['selected_grant_status']=='UNKNOWN'
