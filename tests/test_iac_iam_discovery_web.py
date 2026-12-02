import base64, json, sys
from types import SimpleNamespace
from urllib.request import Request
from urllib.error import HTTPError
import pytest
from backend.iac.iam_discovery_web import discover_iam_addresses
from test_iac_iam_policy_composition import fixture, P, I, M, A
from test_iac_iam_hcl_composition import composition
from test_iac_iam_module_policy import entry, fixture as module_fixture
from test_iac_iam_ui import server_url


def file(name, value):
    return {'name':name, 'content_base64':base64.b64encode(json.dumps(value).encode()).decode()}


def plan():
    return {'mode':'PLAN','input_identity':'context-id','plan_file':file('sample.json',fixture())}


def run(body):
    out=discover_iam_addresses(body,'context-id')
    assert out['authorization_status']=='NOT_EVALUATED' and out['complete'] is False
    assert out['inventory_registration']=='NOT_PERFORMED'
    assert set(out)=={'schema','mode','layer','authorization_status','complete','inventory_registration','candidates'}
    assert all(s not in repr(out) for s in ('Statement','123456789012','example-bucket','sample.json','PRIVATE_OBJECT'))
    return out['candidates']


def test_plan():
    assert run(plan())=={'principals':[P],'policies':[M,I],'attachments':[A]}

@pytest.mark.parametrize('case',['stale','extra','missing','bad_ext','bad_json','state','mode'])
def test_invalid(case):
    b=plan()
    if case=='stale': b['input_identity']='old'
    elif case=='extra': b['request_json']='{}'
    elif case=='missing': del b['plan_file']
    elif case=='bad_ext': b['plan_file']['name']='sample.tf'
    elif case=='bad_json': b['plan_file']['content_base64']='?'
    elif case=='state': b['plan_file']=file('state.json',{'version':4,'resources':[]})
    elif case=='mode': b['mode']=[]
    with pytest.raises(ValueError): run(b)

@pytest.fixture
def synthetic(monkeypatch):
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))


def test_hcl_root(synthetic):
    c=run({'mode':'HCL_ROOT','input_identity':'context-id','files':[file('main.tf',composition()[0])]})
    assert c['principals']==['aws_iam_role.p']
    assert c['attachments']==['aws_iam_role_policy_attachment.link']
    assert 'aws_iam_role_policy.inline' in c['policies']

@pytest.mark.parametrize('mode',['LOCAL_MODULE','CROSS_MODULE','ROOT_CHILD_OUTPUT','CHILD_POLICY_INPUT'])
def test_module_candidates(synthetic,mode):
    c=run({'mode':mode,'input_identity':'context-id','root':'.','project_file':entry(module_fixture())})
    assert c['principals']==['module.iam.aws_iam_role.p']
    assert c['attachments']==['module.iam.aws_iam_role_policy_attachment.link']


def test_zip_root(synthetic):
    b={'mode':'HCL_ZIP_ROOT','input_identity':'context-id','root':'.','tfvars':None,'project_file':entry({'main.tf':composition()[0]})}
    assert run(b)['principals']==['aws_iam_role.p']
    b['project_file']=entry({'main.tf':composition()[0],'terraform.tfvars':{}})
    with pytest.raises(ValueError): run(b)
    b['tfvars']='terraform.tfvars'
    assert run(b)['principals']==['aws_iam_role.p']


def test_real_parser():
    raw=b'resource "aws_iam_role" "p" { name = "private-value" }'
    b={'mode':'HCL_ROOT','input_identity':'context-id','files':[{'name':'main.tf','content_base64':base64.b64encode(raw).decode()}]}
    assert run(b)=={'principals':['aws_iam_role.p'],'policies':[],'attachments':[]}


def test_http(server_url):
    base, opener, app=server_url
    before=app.context()
    headers={'Origin':base,'X-CloudPath-Token':before['token'],'Content-Type':'application/json'}
    b=plan(); b['input_identity']=before['input_identity']
    with opener.open(Request(base+'/api/iac-iam-discovery',json.dumps(b).encode(),headers)) as r:
        assert json.load(r)['candidates']['principals']==[P]
    for change, code in [({'Origin':'http://other.example'},403),({'X-CloudPath-Token':'bad'},403)]:
        with pytest.raises(HTTPError) as e: opener.open(Request(base+'/api/iac-iam-discovery',json.dumps(b).encode(),{**headers,**change}))
        assert e.value.code==code
    with pytest.raises(HTTPError) as e: opener.open(Request(base+'/api/iac-iam-discovery',b'{"mode":"PLAN","mode":"PLAN"}',headers))
    assert e.value.code==400
    assert app.context()==before
