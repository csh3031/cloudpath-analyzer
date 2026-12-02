import copy, json, sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_pairing_web import suggest_iam_pairs
from test_iac_iam_module_policy import fixture, entry

PREFIX = 'module.iam.'
P = 'aws_iam_role.p'

@pytest.fixture
def synthetic(monkeypatch):
    monkeypatch.setitem(sys.modules, 'hcl2', SimpleNamespace(loads=json.loads))

def run(d, principal=PREFIX+P, root='.'):
    out = suggest_iam_pairs({'mode':'LOCAL_MODULE','input_identity':'ctx','principal_address':principal,
        'project_file':entry(d),'root':root}, 'ctx')
    assert out['authorization_status']=='NOT_EVALUATED' and out['complete'] is False
    assert out['inventory_registration']=='NOT_PERFORMED'
    assert all(v not in repr(out) for v in ('Statement','123456789012','example-bucket'))
    return out

def test_local(synthetic):
    d=fixture(); before=copy.deepcopy(d)
    out=run(d); assert d==before
    assert out['status']=='DIRECT_LINK_CANDIDATES'
    assert len(out['selections'])==2
    assert all(x['policy'].startswith(PREFIX) and (x['attachment'] is None or x['attachment'].startswith(PREFIX)) for x in out['selections'])

def test_nested(synthetic):
    d=fixture(); d['main.tf']={'module':[{'wrap':{'source':'./wrap'}}]}; d['wrap/main.tf']={'module':[{'iam':{'source':'../iam'}}]}
    p='module.wrap.module.iam.'
    assert all(x['policy'].startswith(p) for x in run(d,p+P)['selections'])
    assert len(run(d,p+P)['selections'])==2

@pytest.mark.parametrize('source',['./missing','../outside','hashicorp/example/aws','./','${var.path}'])
def test_source(synthetic,source):
    d=fixture();d['main.tf']['module'][0]['iam']['source']=source
    assert run(d)['status']=='PRINCIPAL_UNRESOLVED'

@pytest.mark.parametrize('key,value',[('count',1),('for_each',{}),('effect','Allow'),('depends_on',[]),('version','1.0')])
def test_meta(synthetic,key,value):
    d=fixture();d['main.tf']['module'][0]['iam'][key]=value
    assert run(d)['selections']==[]

@pytest.mark.parametrize('path',['terraform.tfvars','iam/terraform.tfvars.json','iam/test.auto.tfvars','test.auto.tfvars.json'])
def test_auto_vars(synthetic,path):
    d=fixture();d[path]='{}'
    if path.endswith('.json'):
        with pytest.raises(ValueError, match='JSON HCL'): run(d)
    else:
        assert run(d)['selections']==[]

@pytest.mark.parametrize('key,value',[('count',1),('for_each',{}),('provider','${aws.other}'),('dynamic',[])])
def test_restricted_resource(synthetic,key,value):
    d=fixture(); next(iter(next(iter(d['iam/main.tf']['resource'][0].values())).values()))[key]=value
    assert run(d)['selections']==[]

def test_provider_mapping(synthetic):
    d=fixture();d['main.tf']['provider']=[{'aws':{'alias':'"alt"'}}];d['main.tf']['module'][0]['iam']['providers']={'aws':'${aws.alt}'}
    assert len(run(d)['selections'])==2
    d['main.tf']['module'][0]['iam']['providers']={'aws':'${aws.missing}'}
    assert run(d)['selections']==[]

def test_missing_principal(synthetic):
    assert run(fixture(),PREFIX+'aws_iam_role.absent')['selections']==[]

def test_repeated_address(synthetic):
    assert run(fixture(),'module.iam[0].'+P)['selections']==[]

def test_real_parser():
    d={'main.tf':'module "iam" { source = "./iam" }','iam/main.tf':'resource "aws_iam_role" "p" { name = "test" }\nresource "aws_iam_role_policy" "i" {\n role = aws_iam_role.p.name\n policy = "{}"\n}'}
    assert run(d)['selections']==[{'policy':PREFIX+'aws_iam_role_policy.i','attachment':None}]
