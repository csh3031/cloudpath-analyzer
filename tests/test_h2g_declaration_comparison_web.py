import base64
import copy
import json
import sys
import threading
from types import SimpleNamespace
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import pytest
from rc41_spawned_parser import spawned_synthetic_parser
from backend.iac.declaration_comparison_web import compare_declaration_upload
from scripts.serve_cloudpath import AnalysisApp, create_server
from test_h2g_integrated_declaration_evidence import pair, entry
from test_plan_adapter import row
from test_session_analyzer import fixture


def inputs():
    h,p,s,_,_=pair()
    h['.'][0]['resource'][0]['aws_vpc']['v']['cidr_block']='10.0.0.0/16'
    p['planned_values']['root_module']['resources']=[row('aws_vpc','v',{'id':'vpc-demo','cidr_block':'10.0.0.0/16'})]
    p['resource_changes']=[{'address':'aws_vpc.v','mode':'managed','change':{'actions':['no-op'],'after_unknown':{},'after_sensitive':{}}}]
    p['complete']=True
    return h['.'][0],p,s


def body(h,p,s):
    return {'input_identity':'base','hcl_files':[entry('main.tf',json.dumps(h).encode())], 'plan_file':entry('plan.json',json.dumps(p).encode()),'schema_file':entry('schema.json',json.dumps(s).encode())}

@pytest.fixture
def synthetic(monkeypatch):
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

@pytest.mark.parametrize('bad',[False,True])
def test_comparison(synthetic,bad):
    h,p,s=inputs()
    if bad:p['configuration']['root_module']['resources'][0]['schema_version']=999
    d=body(h,p,s);before=copy.deepcopy(d);out=compare_declaration_upload(d,'base');r=out['comparison']
    assert d==before and out['inventory_registration']=='NOT_PERFORMED' and not out['session_admission_changed']
    assert r['declaration_projection']['status']==('DECLARATION_PROJECTION_GAPS' if bad else 'VISIBLE_DECLARATION_PROJECTION_MATCH'),r['declaration_projection']
    assert r['connectivity']==r['effective_policy_equivalence']=='NOT_EVALUATED' and 'direct_session' not in r
    assert 'private-value' not in json.dumps(out) and 'opaque!' not in json.dumps(out)
    assert len(out['provider_schema_sha256'])==64

@pytest.mark.parametrize('case',['stale','unknown','session','plan_role','schema_role','hcl_role','duplicate_json','bad_base64','root_nonzip','size','wrong_schema','state_instead_of_plan'])
def test_invalid(synthetic,case):
    h,p,s=inputs();d=body(h,p,s)
    if case=='stale':d['input_identity']='old'
    if case=='unknown':d['path']='/tmp/input'
    if case=='session':d['session']={}
    if case=='plan_role':d['plan_file']['name']='plan.tf'
    if case=='schema_role':d['schema_file']['name']='schema.tf'
    if case=='hcl_role':d['hcl_files'][0]['name']='main.json'
    if case=='duplicate_json':d['schema_file']=entry('schema.json',b'{"a":1,"a":2}')
    if case=='bad_base64':d['schema_file']['content_base64']='!'
    if case=='root_nonzip':d['root']='env'
    if case=='size':d['schema_file']['content_base64']='A'*(7*1024*1024)
    if case=='wrong_schema':d['schema_file']=entry('schema.json',b'{}')
    if case=='state_instead_of_plan':d['plan_file']=entry('plan.json',b'{"format_version":"1.0","values":{}}')
    with pytest.raises(ValueError):compare_declaration_upload(d,'base')


def test_http(synthetic, spawned_synthetic_parser):
    app=AnalysisApp(fixture(),'base');original=copy.deepcopy(app.context());resources=copy.deepcopy(app.resources)
    with create_server(app,0) as server:
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        try:
            base=f'http://127.0.0.1:{server.server_port}'
            def request(data,headers):return urlopen(Request(base+'/api/iac-compare',data,headers),timeout=4)
            headers={'Origin':base,'Content-Type':'application/json','X-CloudPath-Token':app.token}
            with urlopen(base+'/iac-compare',timeout=4) as response:
                page=response.read().decode();assert 'IaC 선언 비교' in page and "connect-src 'self'" in response.headers['Content-Security-Policy']
                assert 'textContent=JSON.stringify' in page and 'innerHTML' not in page
            assert b'id="packet-trace-tab"' in app.html
            with urlopen(base+'/', timeout=5) as workspace:
                assert b'data-tool="iac-compare"' in workspace.read()
            data=json.dumps(body(*inputs())).encode()
            with request(data,headers) as r:assert json.load(r)['schema']=='cloudpath-declaration-comparison-web-v1'
            for altered in ({**headers,'Origin':'https://example.invalid'},{**headers,'X-CloudPath-Token':'bad'},{**headers,'Host':'example.invalid'}):
                with pytest.raises(HTTPError) as e:request(data,altered)
                assert e.value.code==403
            for invalid in (b'{"secret":"private-value","secret":"duplicate"}',json.dumps({'input_identity':'stale'}).encode()):
                with pytest.raises(HTTPError) as e:request(invalid,headers)
                assert e.value.code==400 and b'private-value' not in e.value.read()
            assert app.context()==original and app.resources==resources
            with urlopen(base+'/api/context',timeout=4) as r:assert json.load(r)==original
        finally:server.shutdown();t.join(timeout=4)


def test_actual_hcl():
    h,p,s=inputs();d=body(h,p,s);d['hcl_files']=[entry('main.tf',b'''terraform { required_providers { aws = { source = "hashicorp/aws" } } }
provider "aws" { alias = "second" }
resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }
''')]
    out=compare_declaration_upload(d,'base');assert out['comparison']['declaration_projection']['status']=='VISIBLE_DECLARATION_PROJECTION_MATCH',out['comparison']['declaration_projection']
