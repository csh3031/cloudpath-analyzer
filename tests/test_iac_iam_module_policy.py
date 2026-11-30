import base64
import copy
import io
import json
import sys
import zipfile
from types import SimpleNamespace

import pytest

from backend.iac.iam_module_policy import compose_local_module_iam_policy_zip
from test_iac_iam_hcl_composition import composition, P, SEL, REQ
from test_iac_iam_policy_evaluation import ALLOW, DENY


def entry(d):
    f=io.BytesIO()
    with zipfile.ZipFile(f,'w') as z:
        for k,v in d.items(): z.writestr(k,json.dumps(v) if isinstance(v,dict) else v)
    return {'name':'project.zip','content_base64':base64.b64encode(f.getvalue()).decode()}


def fixture(**kwargs):
    return {'main.tf':{'module':[{'iam':{'source':'./iam'}}]}, 'iam/main.tf':composition(**kwargs)[0]}


def call(d,prefix='module.iam.', selections=None,root='.'):
    s=[{'policy':prefix+x['policy'],'attachment':prefix+x['attachment'] if x['attachment'] else None} for x in SEL] if selections is None else selections
    before=copy.deepcopy(d)
    r=compose_local_module_iam_policy_zip(entry(d),prefix+P,s,REQ,root=root)
    assert d==before and r['authorization_status']=='UNKNOWN' and r['complete'] is False and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED'
    assert all(x not in repr(r) for x in ('Statement','123456789012','example-bucket',prefix+P))
    return r


@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))


@pytest.mark.parametrize('inline,managed,boundary,expected',[(ALLOW,ALLOW,None,'SELECTED_GRANT_ALLOW_CANDIDATE'),(DENY,ALLOW,None,'EXPLICIT_DENY_CANDIDATE'),(ALLOW,DENY,None,'EXPLICIT_DENY_CANDIDATE'),(ALLOW,ALLOW,DENY,'EXPLICIT_DENY_CANDIDATE'),(ALLOW,ALLOW,ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE')])
def test_composition(inline,managed,boundary,expected):
    r=call(fixture(inline=inline,managed=managed,boundary=boundary))
    assert r['selected_grant_status']==expected
    assert r['module_status']=='FIXED_LOCAL_SCOPE_CANDIDATE'
    assert r['provider_scope']=='INHERITED_DEFAULT_AWS_CONFIGURATION_CANDIDATE_NOT_ACCOUNT_MATCH'


def test_nested_scope_and_reuse():
    d=fixture();d['main.tf']['module']=[{'wrapper':{'source':'./wrapper'}},{'iam':{'source':'./iam'}}];d['wrapper/main.tf']={'module':[{'inner':{'source':'../iam'}}]}
    a=call(d,'module.wrapper.module.inner.');b=call(d)
    assert a['selected_grant_status']==b['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'
    assert a['selection_identity']!=b['selection_identity'] and a['input_identity']==b['input_identity']


def test_root_selection_and_identity():
    d=fixture();d={'env/'+k:v for k,v in d.items()};a=call(d,root='env');d['env/unused.tf']={};b=call(d,root='env')
    assert a['input_identity']!=b['input_identity']


@pytest.mark.parametrize('block',[{}, {'provider':[{'aws':{'region':'"ap-northeast-2"'}}]}, {'terraform':[{'required_providers':[{'aws':{'source':'"hashicorp/aws"','version':'"~> 6.0"'}}]}]}])
def test_default_provider(block):
    d=fixture();d['main.tf'].update(block);assert call(d)['module_status']=='FIXED_LOCAL_SCOPE_CANDIDATE'


@pytest.mark.parametrize('key,value',[('count',1),('for_each',{}),('providers',{'aws':'${aws.other}'}),('effect','"Allow"'),('depends_on',[]),('version','1.0')])
def test_module_meta(key,value):
    d=fixture();d['main.tf']['module'][0]['iam'][key]=value
    r=call(d);assert r['module_status']=='MODULE_ARGUMENT_OR_META_UNSUPPORTED' and r['selected_grant_status']=='UNKNOWN'


@pytest.mark.parametrize('source,status',[('./missing','LOCAL_SOURCE_MISSING'),('../outside','NONLOCAL_OR_INVALID_SOURCE'),('hashicorp/example/aws','NONLOCAL_OR_INVALID_SOURCE'),('./','LOCAL_SOURCE_CYCLE'),('${var.path}','NONLOCAL_OR_INVALID_SOURCE')])
def test_source_restriction(source,status):
    d=fixture();d['main.tf']['module'][0]['iam']['source']=source;assert call(d)['module_status']==status


@pytest.mark.parametrize('where,block',[('root',{'provider':[{'aws':{'alias':'"other"'}}]}),('root',{'provider':[{'aws':{'region':'${var.region}'}}]}),('root',{'provider':[{'aws':{'profile':'"example"'}}]}),('child',{'provider':[{'aws':{}}]}),('child',{'terraform':[{'required_providers':[{'aws':{'source':'"other/aws"'}}]}]}),('child',{'terraform':[{'required_providers':[{'aws':{'source':'"hashicorp/aws"','configuration_aliases':['${aws.other}']}}]}]}),('child',{'data':[{'aws_iam_policy_document':{'x':{}}}]})])
def test_unsupported_provider(where,block):
    d=fixture();d['main.tf' if where=='root' else 'iam/main.tf'].update(block)
    r=call(d);assert r['module_status']=='PROVIDER_OR_DECLARATION_SCOPE_UNSUPPORTED' and r['selected_grant_status']=='UNKNOWN'


@pytest.mark.parametrize('resource_index,key,value',[(0,'provider','${aws.other}'),(1,'count',1),(2,'for_each',{}),(3,'provider','${aws.other}')])
def test_resource_scope(resource_index,key,value):
    d=fixture();block=d['iam/main.tf']['resource'][resource_index];attrs=next(iter(next(iter(block.values())).values()));attrs[key]=value
    assert call(d)['module_status']=='IAM_RESOURCE_SCOPE_UNSUPPORTED'


@pytest.mark.parametrize('name',['terraform.tfvars','iam/terraform.tfvars','iam/one.auto.tfvars'])
def test_auto_tfvars(name):
    d=fixture();d[name]='effect="Deny"';assert call(d)['module_status']=='UNSELECTED_AUTO_TFVARS'


def test_required_child_input():
    d=fixture();d['iam/main.tf']['variable']=[{'effect':{'type':'${string}'}}];assert call(d)['module_status']=='MODULE_INPUT_UNRESOLVED'


def test_wrong_module_selection():
    with pytest.raises(ValueError,match='Cross-Module'):call(fixture(),selections=[{'policy':'module.other.'+SEL[0]['policy'],'attachment':None}])


def test_repeat_address_rejected():
    with pytest.raises(ValueError,match='fixed Module'):call(fixture(),'module.iam[0].')


def test_missing_call():
    assert call(fixture(),'module.other.')['module_status']=='MODULE_CALL_MISSING'


def test_real_parser():
    d={'main.tf':'module "iam" {\n source = "./iam"\n}\n', 'iam/main.tf':'''resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy" "inline" {
 role = aws_iam_role.p.name
 policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
'''}
    r=call(d,selections=[{'policy':'module.iam.aws_iam_role_policy.inline','attachment':None}]);assert r['module_status']=='FIXED_LOCAL_SCOPE_CANDIDATE' and r['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'
