import base64, json, sys, copy
from types import SimpleNamespace
from urllib.request import Request
from urllib.error import HTTPError
import pytest
from backend.iac.iam_pairing_web import suggest_iam_pairs
from test_iac_iam_policy_composition import fixture, P, I, M, A, ARN, change
from test_iac_iam_discovery_web import file, plan, composition, entry
from test_iac_iam_ui import server_url


def run(b):
    out=suggest_iam_pairs(b,'context-id')
    assert out['authorization_status']=='NOT_EVALUATED' and out['complete'] is False
    assert out['inventory_registration']=='NOT_PERFORMED'
    assert all(x not in repr(out) for x in ('123456789012','Statement','example-bucket','PRIVATE_OBJECT'))
    return out


def body(d=None):
    b=plan();b['principal_address']=P
    if d is not None:b['plan_file']=file('sample.json',d)
    return b


def test_plan():
    assert run(body())['selections']==[{'policy':M,'attachment':A},{'policy':I,'attachment':None}]

@pytest.mark.parametrize('field,value', [('complete',False),('deferred_changes',[{}]),('action_invocations',[{}])])
def test_incomplete(field,value):
    d=fixture();d[field]=value
    assert run(body(d))['status']=='PRINCIPAL_UNRESOLVED'

@pytest.mark.parametrize('addr,key,value',[(I,'role','other'),(A,'policy_arn',ARN+'other'),(M,'arn',ARN+'other')])
def test_wrong_link(addr,key,value):
    d=fixture();change(d,addr,key,value)
    assert len(run(body(d))['selections'])==1

@pytest.mark.parametrize('addr,key,mask',[(I,'role','after_unknown'),(A,'policy_arn','after_sensitive'),(M,'arn','after_unknown')])
def test_mask(addr,key,mask):
    d=fixture();next(r['change'] for r in d['resource_changes'] if r['address']==addr)[mask]={key:True}
    assert len(run(body(d))['selections'])==1


def test_provider_conflict():
    d=fixture();c=d['configuration'];c['provider_config']['aws.alt']={'full_name':'registry.terraform.io/hashicorp/aws'}
    next(r for r in c['root_module']['resources'] if r['address']==M)['provider_config_key']='aws.alt'
    assert run(body(d))['selections']==[{'policy':I,'attachment':None}]


def test_duplicate_attachment():
    d=fixture();a='aws_iam_role_policy_attachment.extra'
    for rows in (d['planned_values']['root_module']['resources'],d['resource_changes'],d['configuration']['root_module']['resources']):
        row=copy.deepcopy(next(r for r in rows if r['address']==A));row['address']=a
        if 'name' in row:row['name']='extra'
        rows.append(row)
    assert run(body(d))['status']=='MANUAL_SELECTION_REQUIRED'

@pytest.mark.parametrize('key,value',[('input_identity','stale'),('mode','LOCAL_MODULE'),('principal_address','module.x.aws_iam_role.p'),('request_json','{}')])
def test_invalid(key,value):
    b=body();b[key]=value
    with pytest.raises(ValueError):run(b)

@pytest.fixture
def synthetic(monkeypatch):
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))


def test_root(synthetic):
    b={'mode':'HCL_ROOT','input_identity':'context-id','principal_address':'aws_iam_role.p','files':[file('main.tf',composition()[0])]}
    out=run(b);assert out['status']=='DIRECT_LINK_CANDIDATES';assert len(out['selections'])==2
    b['principal_address']='aws_iam_role.absent';assert run(b)['status']=='PRINCIPAL_UNRESOLVED'


def test_zip(synthetic):
    b={'mode':'HCL_ZIP_ROOT','input_identity':'context-id','principal_address':'aws_iam_role.p','root':'.','tfvars':None,'project_file':entry({'main.tf':composition()[0]})}
    assert len(run(b)['selections'])==2
    b['project_file']=entry({'main.tf':composition()[0],'terraform.tfvars':{}})
    with pytest.raises(ValueError):run(b)


def test_real_parser():
    raw=b'resource "aws_iam_role" "p" { name = "test" }\nresource "aws_iam_role_policy" "i" {\n role = aws_iam_role.p.name\n policy = "{}"\n}'
    b={'mode':'HCL_ROOT','input_identity':'context-id','principal_address':'aws_iam_role.p','files':[{'name':'main.tf','content_base64':base64.b64encode(raw).decode()}]}
    assert run(b)['selections']==[{'policy':'aws_iam_role_policy.i','attachment':None}]


def test_http(server_url):
    base, opener, app=server_url; before=app.context()
    headers={'Origin':base,'X-CloudPath-Token':before['token'],'Content-Type':'application/json'}
    b=body();b['input_identity']=before['input_identity']
    with opener.open(Request(base+'/api/iac-iam-pairing',json.dumps(b).encode(),headers)) as r:
        assert len(json.load(r)['selections'])==2
    for h in [{'Origin':'http://other.example'},{'X-CloudPath-Token':'bad'}]:
        with pytest.raises(HTTPError) as e:opener.open(Request(base+'/api/iac-iam-pairing',json.dumps(b).encode(),{**headers,**h}))
        assert e.value.code==403
    with pytest.raises(HTTPError) as e:opener.open(Request(base+'/api/iac-iam-pairing',b'{"mode":"PLAN","mode":"PLAN"}',headers))
    assert e.value.code==400
    assert app.context()==before
