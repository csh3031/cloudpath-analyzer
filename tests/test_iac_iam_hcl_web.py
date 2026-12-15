import base64
import copy
import json
import sys
import threading
from types import SimpleNamespace
from urllib.request import Request, build_opener, ProxyHandler
from urllib.error import HTTPError
import pytest
from rc41_spawned_parser import spawned_synthetic_parser
from backend.iac.iam_hcl_web import analyze_hcl_iam_upload
from backend.iac.iam_hcl_policy import compose_hcl_iam_policy_files
from backend.iac.iam_coverage_summary import summarize_iam_coverage
from test_iac_iam_hcl_composition import composition, P, SEL, REQ, policy
from test_iac_iam_module_policy import entry, fixture as module_fixture
from test_iac_iam_sibling_policy import P as CP, T as CT, C as CC, project
from test_iac_iam_policy_evaluation import ALLOW, DENY

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def file(name, content):
    return {'name':name,'content_base64':base64.b64encode(content).decode()}

def payload(mode='HCL_ROOT', deny=False):
    effect=DENY if deny else ALLOW
    b={'input_identity':'context-id','mode':mode,'principal_address':P,'selections':copy.deepcopy(SEL),'request_json':REQ.decode()}
    if mode=='HCL_ROOT': b['files']=[file('private.tf',json.dumps(composition(managed=effect)[0]).encode())]
    elif mode=='LOCAL_MODULE':
        prefix='module.iam.'; b.update(principal_address=prefix+P, selections=[{'policy':prefix+s['policy'],'attachment':prefix+s['attachment'] if s['attachment'] else None} for s in SEL], project_file=entry(module_fixture(managed=effect)),root='.')
    else: b.update(principal_address=CP,selections=[{'policy':CC,'attachment':CT}],project_file=entry(project(effect)),root='.')
    return b

def run(b):
    old=copy.deepcopy(b); r=analyze_hcl_iam_upload(b,'context-id');assert b==old
    assert r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED' and r['source']=='TERRAFORM_HCL'
    assert all(v not in repr(r) for v in ('Statement','example-bucket','123456789012','private.tf','project.zip',b['principal_address']))
    return r

@pytest.mark.parametrize('mode',['HCL_ROOT','LOCAL_MODULE','CROSS_MODULE'])
@pytest.mark.parametrize('deny',[False,True])
def test_modes(mode,deny):
    r=run(payload(mode,deny));assert r['selected_grant_status']==('EXPLICIT_DENY_CANDIDATE' if deny else 'SELECTED_GRANT_ALLOW_CANDIDATE')
    assert r['coverage']['mode']==mode
    assert r['coverage']['sections']['direct_selection']['state']=='REPORTED'
    if mode=='CROSS_MODULE': assert r['coverage']['sections']['outside_consumer_target_links']['state']=='REPORTED'

def test_root_parity():
    b=payload();r=run(b);original=compose_hcl_iam_policy_files([base64.b64decode(b['files'][0]['content_base64'])],P,SEL,REQ,check_selection_coverage=True)
    assert r['source_identity']==original['input_identity'] and r['coverage']==summarize_iam_coverage(original)
    assert r['identity_documents']==original['identity_documents']

def test_omission_and_separate_identities():
    b=payload(deny=True);a=run(b);b['selections']=[SEL[0]];c=run(b)
    assert c['coverage']['sections']['direct_selection']['counts']['omitted_count']==1
    assert c['source_identity']==a['source_identity'] and c['selection_identity']!=a['selection_identity']
    assert c['request_identity']==a['request_identity']

def test_explicit_tfvars_identity():
    b=payload();a=run(b);b['files'].append(file('chosen.tfvars',b'{}'));c=run(b)
    assert c['source_identity']!=a['source_identity']

@pytest.mark.parametrize('case',['stale','extra','mode','missing','request_type','request_size','unicode_size','duplicate_request','empty_selection','bad_attachment','bad_principal','path','base64','zip_path','zip_state','root','multi_cross','no_attachment'])
def test_invalid(case):
    b=payload('CROSS_MODULE' if case in ('zip_path','zip_state','root','multi_cross','no_attachment') else 'HCL_ROOT')
    if case=='stale': b['input_identity']='old'
    elif case=='extra': b['coverage']={}
    elif case=='mode': b['mode']=[]
    elif case=='missing': del b['files']
    elif case=='request_type': b['request_json']=None
    elif case=='request_size': b['request_json']='x'*16385
    elif case=='unicode_size': b['request_json']='가'*6000
    elif case=='duplicate_request': b['request_json']='{"action":1,"action":2}'
    elif case=='empty_selection': b['selections']=[]
    elif case=='bad_attachment': b['selections'][0]['attachment']=[]
    elif case=='bad_principal': b['principal_address']=None
    elif case=='path': b['files'][0]['name']='../x.tf'
    elif case=='base64': b['files'][0]['content_base64']='?'
    elif case=='zip_path': b['project_file']=entry({'../bad.tf':'{}'})
    elif case=='zip_state': b['project_file']=entry({'main.tf':'{}','terraform.tfstate':'{}'})
    elif case=='root': b['root']='../other'
    elif case=='multi_cross': b['selections']*=2
    elif case=='no_attachment': b['selections'][0]['attachment']=None
    with pytest.raises(ValueError):analyze_hcl_iam_upload(b,'context-id')

def test_real_parser_root():
    b=payload(); src=('resource "aws_iam_role" "p" {}\nresource "aws_iam_role_policy" "inline" {\n role = aws_iam_role.p.name\n policy = '+json.dumps(policy(DENY))+'\n}\n').encode()
    b['files']=[file('main.tf',src)];b['selections']=[SEL[0]]
    assert run(b)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_local_http_contract(spawned_synthetic_parser):
    from scripts.serve_cloudpath import AnalysisApp, create_server
    from test_session_analyzer import fixture as network_fixture
    app=AnalysisApp(network_fixture(),'context-id');before=copy.deepcopy(app.context());opener=build_opener(ProxyHandler({}))
    with create_server(app,0) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            base=f'http://127.0.0.1:{server.server_port}';url=base+'/api/iac-iam-hcl';headers={'Content-Type':'application/json','Origin':base,'X-CloudPath-Token':app.token}
            for mode in ('HCL_ROOT','LOCAL_MODULE','CROSS_MODULE'):
                b=payload(mode);data=json.dumps(b).encode()
                with opener.open(Request(url,data,headers),timeout=5) as response:
                    assert response.status==200 and response.headers['Cache-Control']=='no-store';assert json.load(response)==run(b)
            for data,h,code in [(data,{**headers,'Origin':'http://example.invalid'},403),(data,{**headers,'X-CloudPath-Token':'wrong'},403),(b'{"mode":1,"mode":2}',headers,400),(json.dumps({**b,'input_identity':'old'}).encode(),headers,400)]:
                with pytest.raises(HTTPError) as exc:opener.open(Request(url,data,h),timeout=5)
                assert exc.value.code==code;assert 'private.tf' not in exc.value.read().decode()
            with opener.open(base+'/api/context',timeout=5) as response: assert json.load(response)==before
        finally: server.shutdown();thread.join(timeout=5)
    assert app.context()==before


def test_real_parser_module():
    b=payload('LOCAL_MODULE');b['selections']=b['selections'][:1]
    b['project_file']=entry({'main.tf':'module "iam" {\n source = "./iam"\n}\n', 'iam/main.tf':'''resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy" "inline" {
 role = aws_iam_role.p.name
 policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
'''})
    assert run(b)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'


def test_real_parser_cross_module():
    b=payload('CROSS_MODULE');b['project_file']=entry({'main.tf':'''module "consumer" {
 source = "./consumer"
 policy_arn = module.producer.arn
}
module "producer" { source = "./producer" }
resource "aws_iam_role_policy_attachment" "extra" {
 count = 2
 role = module.consumer.principal
 policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
''','producer/main.tf':'''resource "aws_iam_policy" "selected" {
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
output "arn" { value = aws_iam_policy.selected.arn }
''','consumer/main.tf':'''variable "policy_arn" { type = string }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy_attachment" "link" {
 role = aws_iam_role.p.name
 policy_arn = var.policy_arn
}
output "principal" { value = aws_iam_role.p.name }
'''})
    r=run(b);assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    assert r['coverage']['sections']['outside_consumer_target_links']['counts']['additional_target_link_candidate_count']==2
