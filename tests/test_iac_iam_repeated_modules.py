"""Selected repeated Module scopes; no real account or grant inference."""
import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_module_policy import compose_local_module_iam_policy_zip
from test_iac_iam_module_aliases import sample
from test_iac_iam_module_inputs import project, entry, P, SEL, REQ

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def run(d,prefix='module.iam[0].',*,repeat=True,aliases=True,inputs=True,selection=None):
    before=copy.deepcopy(d)
    if selection is None:
        selection=[{'policy':prefix+x['policy'],'attachment':prefix+x['attachment'] if x['attachment'] else None} for x in SEL]
    r=compose_local_module_iam_policy_zip(entry(d),prefix+P,selection,REQ,root='.',explicit_module_inputs=inputs,explicit_child_aliases=aliases,explicit_repeated_modules=repeat)
    assert d==before and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED'
    assert not any(x in repr(r) for x in ('Statement','example-bucket','123456789012',prefix+P))
    return r

def count_project():
    d=project(); d['main.tf']['variable']=[{'effects':{'default':['"Deny"','"Allow"']}}]; c=d['main.tf']['module'][0]['iam']; c.update(count=2,effect='${var.effects[count.index]}')
    return d

def test_count():
    d=count_project();a=run(d); b=run(d,'module.iam[1].')
    assert a['module_status']==b['module_status']=='REPEATED_LOCAL_SCOPE_CANDIDATE'
    assert a['scope']==b['scope']=='SELECTED_REPEATED_LOCAL_MODULE_ONLY'
    assert a['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    assert b['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'
    assert a['input_identity']==b['input_identity'] and a['selection_identity']!=b['selection_identity']

def test_each_map():
    d=sample();c=d['main.tf']['module'][0]['iam'];c.update(for_each={'blue':'"Deny"','green':'"Allow"'},effect='${each.value}')
    assert run(d,'module.iam["blue"].')['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    assert run(d,'module.iam["green"].')['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'

def test_each_set():
    d=project();c=d['main.tf']['module'][0]['iam'];c.update(for_each='${toset(["Deny","Allow"])}',effect='${each.key}')
    assert run(d,'module.iam["Deny"].')['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    assert run(d,'module.iam["Allow"].')['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'

@pytest.mark.parametrize('count',[0,False,-1,129,2.0,'${var.missing}','${file("/etc/passwd")}'])
def test_bad_count(count):
    d=count_project();d['main.tf']['module'][0]['iam']['count']=count
    r=run(d);assert r['module_status']=='MODULE_INSTANCE_UNRESOLVED' and r['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('suffix',['','[2]','["0"]'])
def test_missing_count_index(suffix):
    r=run(count_project(),'module.iam'+suffix+'.');assert r['module_status']=='MODULE_INSTANCE_UNRESOLVED'

@pytest.mark.parametrize('mapping',[{},[],{'bad.key':'"Deny"'},'${var.missing}',{'other':'"Deny"'}])
def test_bad_each(mapping):
    d=project();d['main.tf']['module'][0]['iam'].update(for_each=mapping,effect='${each.value}')
    r=run(d,'module.iam["blue"].');assert r['module_status']=='MODULE_INSTANCE_UNRESOLVED'

def test_conflicting_meta():
    d=count_project();d['main.tf']['module'][0]['iam']['for_each']={'a':'"Deny"'}
    assert run(d)['module_status']=='MODULE_INSTANCE_UNRESOLVED'

def test_fixed_with_index():
    assert run(project())['module_status']=='MODULE_INSTANCE_UNRESOLVED'

def test_opt_in():
    with pytest.raises(ValueError,match='Invalid fixed Module IAM address'):run(count_project(),repeat=False)
    with pytest.raises(ValueError,match='Invalid repeated Module mode'):run(count_project(),aliases=False)
    d=project();a=run(d,'module.iam.');b=run(d,'module.iam.',repeat=False)
    assert a['input_identity']!=b['input_identity'] and a['selected_grant_status']==b['selected_grant_status']

def test_cross_instance_rejected():
    with pytest.raises(ValueError,match='Cross-Module'):
        run(count_project(),selection=[{'policy':'module.iam[1].'+SEL[0]['policy'],'attachment':None}])

def test_sensitive_count():
    d=count_project();d['main.tf']['variable']=[{'n':{'default':2,'sensitive':True}}];d['main.tf']['module'][0]['iam']['count']='${var.n}'
    assert run(d)['module_status']=='MODULE_INSTANCE_UNRESOLVED'

def test_nested():
    d=project();d['main.tf']['module']=[{'wrap':{'source':'./wrap','for_each':{'a':'"Deny"','b':'"Allow"'},'effect':'${each.value}'}}]
    d['wrap/main.tf']={'variable':[{'effect':{'type':'${string}'}}],'module':[{'inner':{'source':'../iam','count':1,'effect':'${var.effect}'}}]}
    assert run(d,'module.wrap["a"].module.inner[0].')['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    assert run(d,'module.wrap["b"].module.inner[0].')['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'

def test_remote_rejected():
    d=count_project();d['main.tf']['module'][0]['iam']['source']='hashicorp/example/aws'
    assert run(d)['module_status']=='NONLOCAL_OR_INVALID_SOURCE'

def test_unresolved_each_argument():
    d=count_project();d['main.tf']['module'][0]['iam']['effect']='${each.value}'
    assert run(d)['module_status']=='MODULE_INPUT_UNRESOLVED'

def test_real_parser_count():
    d={'main.tf':'''variable "effects" { default = ["Deny","Allow"] }
module "iam" {
 source = "./iam"
 count = 2
 effect = var.effects[count.index]
}
''','iam/main.tf':'''variable "effect" { type = string }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy" "inline" {
 role = aws_iam_role.p.name
 policy = jsonencode({Version="2012-10-17", Statement=[{Effect=var.effect,Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
'''}
    for i,expected in enumerate(('EXPLICIT_DENY_CANDIDATE','SELECTED_GRANT_ALLOW_CANDIDATE')):
        prefix=f'module.iam[{i}].'
        r=run(d,prefix,selection=[{'policy':prefix+'aws_iam_role_policy.inline','attachment':None}])
        assert r['module_status']=='REPEATED_LOCAL_SCOPE_CANDIDATE',r['module_status']
        assert r['selected_grant_status']==expected,r['identity_documents']
