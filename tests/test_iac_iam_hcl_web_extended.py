"""Explicit direct Root/child and root-in-ZIP IAM API contracts."""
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
from backend.iac.iam_cross_module_policy import compose_root_child_iam_policy_zip, compose_child_input_iam_policy_zip
from backend.iac.iam_coverage_summary import summarize_iam_coverage
from test_iac_iam_hcl_web import run, payload
from test_iac_iam_hcl_composition import composition, P, SEL, REQ
from test_iac_iam_hcl_policy import EXPR
from test_iac_iam_module_policy import entry
from test_iac_iam_policy_evaluation import ALLOW, DENY
import test_iac_iam_cross_module_policy as output
import test_iac_iam_child_input_policy as child

@pytest.fixture(autouse=True)
def parser(monkeypatch, request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules, 'hcl2', SimpleNamespace(loads=json.loads))

DIRECT = {'ROOT_CHILD_OUTPUT': (output, compose_root_child_iam_policy_zip),
          'CHILD_POLICY_INPUT': (child, compose_child_input_iam_policy_zip)}


def direct(mode, effect=ALLOW, sources=None):
    model, _ = DIRECT[mode]
    return {'input_identity':'context-id', 'mode':mode, 'principal_address':model.P,
            'selections':[{'policy':model.C, 'attachment':model.T}], 'request_json':REQ.decode(),
            'project_file':entry(model.project(effect) if sources is None else sources), 'root':'.'}


@pytest.mark.parametrize('mode', DIRECT)
@pytest.mark.parametrize('effect,expected', [(ALLOW,'SELECTED_GRANT_ALLOW_CANDIDATE'),(DENY,'EXPLICIT_DENY_CANDIDATE')])
def test_direct_parity(mode, effect, expected):
    b=direct(mode,effect); r=run(b); model, evaluator=DIRECT[mode]
    original=evaluator(b['project_file'], model.P, model.T, model.C, REQ, root='.')
    assert r['selected_grant_status']==expected and r['source_identity']==original['input_identity']
    assert r['identity_documents']==original['identity_documents']
    assert r['coverage']==summarize_iam_coverage(original) and r['coverage']['mode']==mode
    assert all(x['state']=='NOT_REQUESTED' and all(v is None for v in x['counts'].values()) for x in r['coverage']['sections'].values())


@pytest.mark.parametrize('mode', DIRECT)
def test_sensitive_link(mode):
    model,_=DIRECT[mode]; d=model.project(DENY)
    if mode=='ROOT_CHILD_OUTPUT': output.out(d)['sensitive']=True
    else: child.variable(d)['sensitive']=True
    r=run(direct(mode,sources=d));assert r['selected_grant_status']=='UNKNOWN'


@pytest.mark.parametrize('mode', DIRECT)
@pytest.mark.parametrize('case',['multiple','missing_attachment','wrong_principal','extra_tfvars','stale'])
def test_direct_invalid(mode,case):
    b=direct(mode)
    if case=='multiple':b['selections']*=2
    elif case=='missing_attachment':b['selections'][0]['attachment']=None
    elif case=='wrong_principal':b['principal_address']='aws_iam_group.other'
    elif case=='extra_tfvars':b['tfvars']='chosen.tfvars'
    else:b['input_identity']='stale'
    with pytest.raises(ValueError):analyze_hcl_iam_upload(b,'context-id')


def ziproot(selected='env/selected.tfvars',extra=None):
    d=composition()[0];d['resource'][1]['aws_iam_role_policy']['inline']['policy']=EXPR.replace('"Allow"','var.effect')
    d['variable']=[{'effect':{'type':'${string}','default':'"Allow"'}}]
    sources={'env/main.tf':d,'env/selected.tfvars':{'effect':'"Deny"'},'env/other.tfvars':{'effect':'"Allow"'},'unused/main.tf':{}}
    sources.update(extra or {})
    b=payload();del b['files'];b.update(mode='HCL_ZIP_ROOT',project_file=entry(sources),root='env',tfvars=selected)
    b['selections']=[SEL[0]]
    return b


def test_zip_override_and_identity():
    a=run(ziproot());b=run(ziproot('env/other.tfvars'));c=run(ziproot(None))
    assert a['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
    assert b['selected_grant_status']==c['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'
    assert len({r['source_identity'] for r in (a,b,c)})==3
    assert a['request_identity']==b['request_identity'] and a['selection_identity']==b['selection_identity']
    assert a['coverage']['mode']=='HCL_ROOT' and 'selected.tfvars' not in repr(a)


def test_zip_source_binding():
    a=run(ziproot());b=run(ziproot(extra={'unused/main.tf':{'locals':[{'x':1}]}}))
    assert a['source_identity']!=b['source_identity'] and a['selected_grant_status']==b['selected_grant_status']


@pytest.mark.parametrize('selected',['missing.tfvars','env/main.tf','../selected.tfvars','unused/other.tfvars',[],True])
def test_zip_bad_selection(selected):
    with pytest.raises(ValueError):analyze_hcl_iam_upload(ziproot(selected,{'unused/other.tfvars':{}}),'context-id')


@pytest.mark.parametrize('name',['env/terraform.tfvars','env/one.auto.tfvars'])
def test_unselected_auto_rejected(name):
    with pytest.raises(ValueError):analyze_hcl_iam_upload(ziproot(extra={name:{}}),'context-id')


def test_explicit_auto_allowed():
    r=run(ziproot('env/terraform.tfvars',{'env/terraform.tfvars':{'effect':'"Deny"'}}));assert r['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'


def test_zip_requires_explicit_tfvars_field():
    b=ziproot();del b['tfvars']
    with pytest.raises(ValueError):analyze_hcl_iam_upload(b,'context-id')


def test_local_http_extended(spawned_synthetic_parser):
    from scripts.serve_cloudpath import AnalysisApp, create_server
    from test_session_analyzer import fixture as network_fixture
    app=AnalysisApp(network_fixture(),'context-id');before=copy.deepcopy(app.context());opener=build_opener(ProxyHandler({}))
    with create_server(app,0) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            base=f'http://127.0.0.1:{server.server_port}';url=base+'/api/iac-iam-hcl';headers={'Content-Type':'application/json','Origin':base,'X-CloudPath-Token':app.token}
            for b in (direct('ROOT_CHILD_OUTPUT'),direct('CHILD_POLICY_INPUT'),ziproot()):
                with opener.open(Request(url,json.dumps(b).encode(),headers),timeout=5) as response:
                    assert response.headers['Cache-Control']=='no-store' and json.load(response)==run(b)
            b=ziproot();b['tfvars']='PRIVATE_MARKER.tfvars'
            with pytest.raises(HTTPError) as exc:opener.open(Request(url,json.dumps(b).encode(),headers),timeout=5)
            assert exc.value.code==400 and 'PRIVATE_MARKER' not in exc.value.read().decode()
        finally:server.shutdown();thread.join(timeout=5)
    assert app.context()==before


def test_real_parser_zip_root():
    b=ziproot();b['root']='env';b['project_file']=entry({'env/main.tf':'''variable "effect" { default = "Allow" }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy" "inline" {
 role = aws_iam_role.p.name
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect=var.effect,Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
''','env/selected.tfvars':'effect = "Deny"'})
    assert run(b)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'


@pytest.mark.parametrize('mode',DIRECT)
def test_real_parser_direct(mode):
    # Same HCL contract as the independently user-verified engine tests.
    common='''resource "aws_iam_policy" "selected" {
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
'''
    principal='''resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy_attachment" "link" {
 role = aws_iam_role.p.name
'''
    if mode=='ROOT_CHILD_OUTPUT':
        d={'main.tf':'module "child" { source = "./child" }\n'+principal+' policy_arn = module.child.policy_arn\n}\n','child/main.tf':common+'output "policy_arn" { value = aws_iam_policy.selected.arn }\n'}
    else:
        d={'main.tf':'module "child" {\n source = "./child"\n policy_arn = aws_iam_policy.selected.arn\n}\n'+common,'child/main.tf':'variable "policy_arn" { type = string }\n'+principal+' policy_arn = var.policy_arn\n}\n'}
    assert run(direct(mode,sources=d))['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'
