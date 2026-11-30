"""Nested common-parent sibling IAM candidates."""
import copy, json, sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_cross_module_policy import compose_nested_sibling_iam_policy_zip
from test_iac_iam_sibling_policy import project, P, T, C
from test_iac_iam_module_policy import entry, REQ, ALLOW, DENY

PREFIX='module.wrapper.'
@pytest.fixture(autouse=True)
def parser(monkeypatch, request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def nested(effect=ALLOW, levels=1):
    d=project(effect)
    folder='/'.join(['wrapper']*levels)
    result={folder+'/'+k:v for k,v in d.items()}
    for i in range(levels):
        base='/'.join(['wrapper']*i)
        result[(base+'/' if base else '')+'main.tf']={'module':[{'wrapper':{'source':'./wrapper'}}]}
    return result

def run(d,prefix=PREFIX,p=P,t=T,c=C):
    before=copy.deepcopy(d)
    r=compose_nested_sibling_iam_policy_zip(entry(d),prefix+p,prefix+t,prefix+c,REQ,root='.')
    assert d==before and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED'
    assert all(s not in repr(r) for s in ('Statement','example-bucket','123456789012',prefix+p,'cp_sibling'))
    return r

@pytest.mark.parametrize('levels',[1,2,3,8])
@pytest.mark.parametrize('effect,expected',[(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE'),(DENY,'EXPLICIT_DENY_CANDIDATE')])
def test_exact(levels,effect,expected):
    r=run(nested(effect,levels),PREFIX*levels)
    assert r['module_status']=='FIXED_NESTED_SIBLING_OUTPUT_INPUT_CANDIDATE'
    assert r['selected_grant_status']==expected

@pytest.mark.parametrize('extra',[{'count':1},{'for_each':{'x':1}},{'providers':{'aws':'aws'}},{'argument':'x'},{'depends_on':[]}])
def test_ancestor_call(extra):
    d=nested();d['main.tf']['module'][0]['wrapper'].update(extra)
    assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('source',['.','./','../outside','hashicorp/aws/aws','./missing'])
def test_source(source):
    d=nested();d['main.tf']['module'][0]['wrapper']['source']=source
    assert run(d)['selected_grant_status']=='UNKNOWN'

@pytest.mark.parametrize('path',['main.tf','wrapper/main.tf'])
def test_provider(path):
    d=nested();d[path]['provider']=[{'aws':{'alias':'other'}}]
    assert run(d)['selected_grant_status']=='UNKNOWN'

def test_nested_plain_provider_rejected():
    d=nested();d['wrapper/main.tf']['provider']=[{'aws':{}}]
    assert run(d)['selected_grant_status']=='UNKNOWN'

def test_root_plain_provider():
    d=nested(DENY);d['main.tf']['provider']=[{'aws':{'region':'us-east-1'}}]
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

@pytest.mark.parametrize('path',['terraform.tfvars','wrapper/extra.auto.tfvars'])
def test_ancestor_tfvars(path):
    d=nested();d[path]='{}'
    assert run(d)['selected_grant_status']=='UNKNOWN'

def test_cycle():
    d=nested();d['wrapper/main.tf']['module'][1]['producer']['source']='../'
    assert run(d)['selected_grant_status']=='UNKNOWN'

def test_depth():
    with pytest.raises(ValueError,match='depth limit'):run(nested(levels=9),PREFIX*9)

def test_cross_scope():
    with pytest.raises(ValueError):run(nested(),c='module.other.'+C)

def test_sensitive_output():
    d=nested();d['wrapper/producer/main.tf']['output'][0]['arn']['sensitive']=True
    assert run(d)['selected_grant_status']=='UNKNOWN'

def test_identity_binding():
    a=run(nested());b=run(nested(levels=2),PREFIX*2)
    assert a['input_identity']!=b['input_identity'] and a['selection_identity']!=b['selection_identity']

def test_real_parser():
    d={'main.tf':'module "wrapper" { source = "./wrapper" }',
       'wrapper/main.tf':'''module "consumer" {
 source = "./consumer"
 policy_arn = module.producer.arn
}
module "producer" { source = "./producer" }
''','wrapper/producer/main.tf':'''resource "aws_iam_policy" "selected" {
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
output "arn" { value = aws_iam_policy.selected.arn }
''','wrapper/consumer/main.tf':'''variable "policy_arn" { type = string }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy_attachment" "link" {
 role = aws_iam_role.p.name
 policy_arn = var.policy_arn
}
'''}
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
