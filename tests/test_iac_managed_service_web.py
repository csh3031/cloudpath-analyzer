import base64
import copy
import json
import sys
import threading
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, build_opener, ProxyHandler
import pytest

from backend.iac.managed_service_web import analyze_managed_service_upload
from backend.iac.managed_service_request import evaluate_plan_service_request
from test_iac_managed_service_request import alb, req, policy, checked_plan, raw
from test_iac_managed_services import plan
from test_plan_adapter import row


def entry(name, data):
    return {'name':name,'content_base64':base64.b64encode(data).decode()}


def body(d=None, q=None, op='EVALUATE'):
    b={'mode':'PLAN','operation':op,'input_identity':'ctx','files':[entry('private-plan.json',raw(alb('plan') if d is None else d))]}
    if op=='EVALUATE': b['request_json']=raw(req() if q is None else q).decode()
    return b


def run(b):
    out=analyze_managed_service_upload(b,'ctx')
    assert out['authorization_status']=='UNKNOWN' and out['connectivity_status']=='NOT_EVALUATED' and out['runtime_state']=='NOT_OBSERVED'
    assert out['complete'] is False and out['inventory_registration']=='NOT_PERFORMED'
    assert all(s not in repr(out) for s in ('private-plan.json','private.example','private-secret','private-aws_lb'))
    return out


def test_plan_web_parity():
    b=body();o=run(b);assert o['evaluation']==evaluate_plan_service_request(base64.b64decode(b['files'][0]['content_base64']),b['request_json'].encode())
    assert o['evaluation']['status']=='FORWARD_CONFIGURATION_CANDIDATE'


def test_discovery_value_free():
    b=body(op='DISCOVER');o=run(b);assert o['candidates']=={'ALB_RULE':['aws_lb_listener.a'],'S3_POLICY':[]};assert 'evaluation' not in o and 'request_identity' not in o


@pytest.mark.parametrize('kind',['aws_s3_bucket_policy','aws_vpc_endpoint'])
def test_policy_deny(kind):
    doc,q=policy(kind);o=run(body(checked_plan(plan([row(kind,'a',{'policy':doc})])),q));assert o['evaluation']['document_match_status']=='EXPLICIT_DENY'


def test_request_identity_not_context_identity():
    b=body();a=run(b);b['request_json']+=' ';c=run(b);assert a['source_identity']==c['source_identity'] and a['request_identity']!=c['request_identity']
    b['files'][0]['name']='renamed.json';assert run(b)['source_identity']!=a['source_identity']


@pytest.mark.parametrize('case',['stale','extra','mode','op','request','duplicate','unknown_kind','wrong_address_kind','missing_files','tf_in_plan','bad_path','bad_base64','two_plans','discover_request','oversize','state'])
def test_reject(case):
    b=body()
    if case=='stale':b['input_identity']='old'
    elif case=='extra':b['evaluation']={}
    elif case=='mode':b['mode']='LOCAL_MODULE'
    elif case=='op':b['operation']='OTHER'
    elif case=='request':b['request_json']={}
    elif case=='duplicate':b['request_json']='{"kind":"ALB_RULE","kind":"S3_POLICY"}'
    elif case=='unknown_kind':b['request_json']=raw(dict(req(),kind='OTHER')).decode()
    elif case=='wrong_address_kind':b['request_json']=raw(dict(req(),address='aws_instance.x')).decode()
    elif case=='missing_files':b['files']=[]
    elif case=='tf_in_plan':b['files'][0]['name']='x.tf'
    elif case=='bad_path':b['files'][0]['name']='../x.json'
    elif case=='bad_base64':b['files'][0]['content_base64']='!'
    elif case=='two_plans':b['files'].append(entry('other.json',b'{}'))
    elif case=='discover_request':b['operation']='DISCOVER'
    elif case=='oversize':b['request_json']='x'*16385
    elif case=='state':b['files']=[entry('state.json',b'{"version":4,"resources":[]}')]
    with pytest.raises(ValueError):run(b)


def hcl_body(doc,op='EVALUATE'):
    b={'mode':'HCL_ROOT','operation':op,'input_identity':'ctx','files':[entry('root.tf',raw(doc))]}
    if op=='EVALUATE':b['request_json']=raw(req()).decode()
    return b


def hcl_doc():
    return {'resource':[{x.id.split('.')[0]:{x.id.split('.')[1]:copy.deepcopy(x.attributes)}} for x in alb()]}


def test_hcl_direct(monkeypatch):
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));d=hcl_doc()
    assert run(hcl_body(d))['evaluation']['status']=='FORWARD_CONFIGURATION_CANDIDATE'
    assert run(hcl_body(d,'DISCOVER'))['candidates']['ALB_RULE']==['aws_lb_listener.a']


@pytest.mark.parametrize('case',['module','data','provider_alias','resource_provider','region','repeat','dynamic','duplicate','nonaws','empty','tfvars'])
def test_hcl_scope(monkeypatch,case):
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads));d=hcl_doc();a=d['resource'][0]['aws_lb']['a']
    if case=='module':d['module']=[{'child':{'source':'./child'}}]
    elif case=='data':d['data']=[{'aws_vpc':{'main':{}}}]
    elif case=='provider_alias':d['provider']=[{'aws':{'alias':'other'}}]
    elif case=='resource_provider':a['provider']='${aws.other}'
    elif case=='region':a['region']='us-west-2'
    elif case=='repeat':a['count']=2
    elif case=='dynamic':a['dynamic']=[{'subnet_mapping':{}}]
    elif case=='duplicate':d['resource'].append(d['resource'][0])
    elif case=='nonaws':d['resource'].append({'random_id':{'a':{}}})
    elif case=='empty':d={}
    b=hcl_body(d)
    if case=='tfvars':b['files'].append(entry('x.tfvars',b'{}'))
    with pytest.raises(ValueError):run(b)


def test_real_hcl_parser():
    text=b'''resource "aws_lb" "a" { load_balancer_type = "application" }
resource "aws_lb_listener" "a" {
  load_balancer_arn = aws_lb.a.arn
  port = 443
  protocol = "HTTPS"
  default_action {
    type = "forward"
    target_group_arn = aws_lb_target_group.a.arn
  }
}
resource "aws_lb_target_group" "a" {
  protocol = "HTTP"
  port = 80
  target_type = "ip"
  ip_address_type = "ipv4"
}
'''
    b=hcl_body({},'DISCOVER');b['files']=[entry('root.tf',text)];assert run(b)['candidates']['ALB_RULE']==['aws_lb_listener.a']
    b['operation']='EVALUATE';b['request_json']=raw(req()).decode();assert run(b)['evaluation']['status']=='FORWARD_CONFIGURATION_CANDIDATE'


def test_http_and_nonmutation():
    from scripts.serve_cloudpath import AnalysisApp, create_server
    from test_session_analyzer import fixture
    app=AnalysisApp(fixture(),'ctx');before=copy.deepcopy(app.context());opener=build_opener(ProxyHandler({}))
    with create_server(app,0) as server:
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        try:
            url=f'http://127.0.0.1:{server.server_port}'
            with opener.open(url+'/iac-services',timeout=5) as r:
                assert b'/api/iac-services' in r.read() and "connect-src 'self'" in r.headers['Content-Security-Policy']
            with opener.open(url+'/', timeout=5) as response:
                assert b'id="packet-trace-tab"' in response.read()
            with opener.open(url+'/', timeout=5) as workspace:
                assert b'data-tool="iac-services"' in workspace.read()
            h={'Content-Type':'application/json','Origin':url,'X-CloudPath-Token':app.token}
            for b in (body(),body(op='DISCOVER')):
                with opener.open(Request(url+'/api/iac-services',raw(b),h),timeout=5) as r:assert json.load(r)==run(b) and r.headers['Cache-Control']=='no-store'
            for data,headers,code in [(raw(body()),dict(h,Origin='http://invalid.example'),403),(raw(body()),{**h,'X-CloudPath-Token':'wrong'},403),(raw(dict(body(),input_identity='stale')),h,400),(b'{"mode":"PLAN","mode":"HCL_ROOT"}',h,400),(raw(body()),{**h,'Content-Type':'text/plain'},400)]:
                with pytest.raises(HTTPError) as e:opener.open(Request(url+'/api/iac-services',data,headers),timeout=5)
                assert e.value.code==code
                assert b'private-plan' not in e.value.read()
        finally:server.shutdown();t.join(timeout=3)
    assert app.context()==before
