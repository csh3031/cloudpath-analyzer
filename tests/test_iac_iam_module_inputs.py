import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_module_policy import compose_local_module_iam_policy_zip
from test_iac_iam_module_policy import entry, fixture
from test_iac_iam_hcl_composition import P, SEL, REQ, EXPR

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def project():
    d=fixture()
    d['iam/main.tf']['variable']=[{'effect':{'type':'${string}'}}]
    d['iam/main.tf']['resource'][1]['aws_iam_role_policy']['inline']['policy']=EXPR.replace('"Allow"','var.effect')
    d['main.tf']['module'][0]['iam']['effect']='"Deny"'
    return d

def run(d,prefix='module.iam.',mode=True,selection=None):
    before=copy.deepcopy(d)
    sel=selection or [{'policy':prefix+x['policy'],'attachment':prefix+x['attachment'] if x['attachment'] else None} for x in SEL]
    r=compose_local_module_iam_policy_zip(entry(d),prefix+P,sel,REQ,root='.',explicit_module_inputs=mode)
    assert d==before and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED'
    assert all(x not in repr(r) for x in ('Statement','example-bucket','123456789012','aws.secret_alias'))
    return r

@pytest.mark.parametrize('value,expected',[('"Deny"','EXPLICIT_DENY_CANDIDATE'),('"Allow"','SELECTED_GRANT_ALLOW_CANDIDATE')])
def test_literal(value,expected):
    d=project();d['main.tf']['module'][0]['iam']['effect']=value
    assert run(d)['selected_grant_status']==expected

def test_parent_local_default():
    d=project();d['main.tf'].update(variable=[{'x':{'default':'"Deny"'}}],locals=[{'x':'${var.x}'}]);d['main.tf']['module'][0]['iam']['effect']='${local.x}'
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_nested_inputs():
    d=project();d['main.tf']['module']=[{'wrapper':{'source':'./wrapper','effect':'"Deny"'}}];d['wrapper/main.tf']={'variable':[{'effect':{'type':'${string}'}}],'module':[{'inner':{'source':'../iam','effect':'${var.effect}'}}]}
    assert run(d,'module.wrapper.module.inner.')['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

@pytest.mark.parametrize('value',['${var.missing}','${file("/etc/passwd")}','${data.x.y}','${aws_iam_role.p.name}',1,True])
def test_unresolved_argument(value):
    d=project();d['main.tf']['module'][0]['iam']['effect']=value
    r=run(d);assert r['module_status']=='MODULE_INPUT_UNRESOLVED' and r['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('spec',[{'sensitive':True},{'ephemeral':True},{'validation':[]},{'default':'${var.missing}'}])
def test_unsupported_child_variable(spec):
    d=project();d['iam/main.tf']['variable'][0]['effect'].update(spec)
    assert run(d)['module_status']=='MODULE_INPUT_UNRESOLVED'

def test_parent_sensitive():
    d=project();d['main.tf']['variable']=[{'x':{'default':'"Deny"','sensitive':True}}];d['main.tf']['module'][0]['iam']['effect']='${var.x}'
    assert run(d)['module_status']=='MODULE_INPUT_UNRESOLVED'

def test_missing_required():
    d=project();del d['main.tf']['module'][0]['iam']['effect'];assert run(d)['module_status']=='MODULE_INPUT_UNRESOLVED'

def test_undeclared():
    d=project();d['main.tf']['module'][0]['iam']['extra']='"x"';assert run(d)['module_status']=='MODULE_INPUT_UNRESOLVED'

@pytest.mark.parametrize('mapping',[{'aws':'${aws.secret_alias}'},{'aws':'${aws}'}])
def test_provider_map(mapping):
    d=project();d['main.tf']['provider']=[{'aws':{'alias':'"secret_alias"','region':'"ap-northeast-2"'}}];d['main.tf']['module'][0]['iam']['providers']=mapping
    r=run(d);assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE' and r['provider_scope']=='EXPLICIT_DEFAULT_AWS_MAPPING_CANDIDATE_NOT_ACCOUNT_MATCH'

@pytest.mark.parametrize('mapping',[{'aws':'${aws.missing}'},{'aws':'aws.secret_alias'},{'aws':'"${aws.secret_alias}"'},{'aws.other':'${aws.secret_alias}'},{'aws':'${aws}','aws.other':'${aws.secret_alias}'},[],{}])
def test_bad_map(mapping):
    d=project();d['main.tf']['provider']=[{'aws':{'alias':'"secret_alias"'}}];d['main.tf']['module'][0]['iam']['providers']=mapping
    r=run(d);assert r['module_status']=='PROVIDER_MAPPING_UNRESOLVED' and r['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('spec',[{'alias':'${var.alias}'},{'alias':'"secret_alias"','profile':'"private"'},{'region':'${var.region}'}])
def test_bad_root_provider(spec):
    d=project();d['main.tf']['provider']=[{'aws':spec}];assert run(d)['module_status']=='PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED'

def test_duplicate_provider():
    d=project();d['main.tf']['provider']=[{'aws':{}},{'aws':{}}];assert run(d)['module_status']=='PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED'

@pytest.mark.parametrize('name',['terraform.tfvars.json','iam/x.auto.tfvars.json'])
def test_auto_json(name):
    d=project();d[name]='{}'
    with pytest.raises(ValueError,match='JSON HCL source or variable files'): run(d)

def test_mode_separation():
    d=fixture();assert run(d)['input_identity']!=run(d,mode=False)['input_identity'];assert run(project(),mode=False)['module_status']=='MODULE_ARGUMENT_OR_META_UNSUPPORTED'

def test_real_parser():
    d={'main.tf':'''provider "aws" { alias = "secret_alias" }
module "iam" {
 source = "./iam"
 providers = { aws = aws.secret_alias }
 effect = "Deny"
}
''','iam/main.tf':'''variable "effect" { type = string }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy" "inline" {
 role = aws_iam_role.p.name
 policy = jsonencode({Version="2012-10-17", Statement=[{Effect=var.effect,Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
'''}
    r=run(d,selection=[{'policy':'module.iam.aws_iam_role_policy.inline','attachment':None}])
    assert r['module_status']=='FIXED_LOCAL_SCOPE_CANDIDATE', r['module_status']
    assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE', r['identity_documents']

def test_nested_provider_default_remap():
    d=project();d['main.tf']['provider']=[{'aws':{'alias':'"secret_alias"'}}];d['main.tf']['module']=[{'wrapper':{'source':'./wrapper','providers':{'aws':'${aws.secret_alias}'},'effect':'"Deny"'}}];d['wrapper/main.tf']={'variable':[{'effect':{'type':'${string}'}}],'module':[{'inner':{'source':'../iam','effect':'${var.effect}','providers':{'aws':'${aws}'}}}]}
    r=run(d,'module.wrapper.module.inner.');assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE' and r['provider_scope']=='EXPLICIT_DEFAULT_AWS_MAPPING_CANDIDATE_NOT_ACCOUNT_MATCH'
    d['wrapper/main.tf']['module'][0]['inner']['providers']={'aws':'${aws.secret_alias}'}
    assert run(d,'module.wrapper.module.inner.')['module_status']=='PROVIDER_MAPPING_UNRESOLVED'


@pytest.mark.parametrize('label', ['"aws"','aws'])
def test_provider_serialized_label(label):
    d=project(); d['main.tf']['provider']=[{label:{'alias':'"secret_alias"','__is_block__':True}}]
    d['main.tf']['module'][0]['iam']['providers']={'"aws"':'${aws.secret_alias}'}
    r=run(d)
    assert r['module_status']=='FIXED_LOCAL_SCOPE_CANDIDATE'
    assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

@pytest.mark.parametrize('block', [{'aws':{},'"aws"':{}},{'"other"':{}},{'"aws"':{},'other':{}},{'"aws"':[]}])
def test_provider_serialized_invalid_label(block):
    d=project(); d['main.tf']['provider']=[block]
    r=run(d)
    assert r['module_status']=='PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED'
    assert r['selected_grant_status']=='UNKNOWN'


def test_provider_serialized_default_legacy():
    d=fixture(); d['main.tf']['provider']=[{'"aws"':{'region':'"ap-northeast-2"','__is_block__':True}}]
    assert run(d,mode=False)['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'


def test_provider_serialized_duplicate_configs():
    d=project(); d['main.tf']['provider']=[{'aws':{}},{'"aws"':{}}]
    assert run(d)['module_status']=='PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED'
