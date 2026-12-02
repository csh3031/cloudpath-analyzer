"""Exact symbolic outside-consumer target links; no effective authority."""
import copy,json,sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_cross_module_policy import compose_multilevel_iam_policy_zip
from test_iac_iam_sibling_policy import project,P,T,C,consumer
from test_iac_iam_module_policy import entry,REQ

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def run(d,**kw):
    original=copy.deepcopy(d); args=(entry(d),P,T,C,REQ)
    flags=dict(root='.',check_selection_coverage=True,check_project_selection_coverage=True,**kw)
    r=compose_multilevel_iam_policy_zip(*args,**flags,check_project_grant_links=True)
    c=r.pop('project_grant_links')
    assert r==compose_multilevel_iam_policy_zip(*args,**flags) and d==original
    assert r['authorization_status']=='UNKNOWN' and c['status']=='UNKNOWN' and not c['effective_policy_set_complete']
    assert all(v not in repr(c) for v in ('secret_marker','Statement','example-bucket',P,T,C))
    return c

def exported():
    d=project();d['consumer/main.tf']['output']=[{'principal':{'value':'${aws_iam_role.p.name}'}}];return d

def grant(d,file='main.tf',ref='${module.consumer.principal}',kind='aws_iam_role_policy_attachment',**attrs):
    d[file].setdefault('resource',[]).append({kind:{'secret_marker':{'role':ref,**attrs}}});return d

def external():
    d=exported();d['main.tf']['module'].append({'extra':{'source':'./extra','principal':'${module.consumer.principal}'}})
    d['extra/main.tf']={'variable':[{'principal':{'type':'string'}}]};return grant(d,'extra/main.tf','${var.principal}')

def test_empty():assert run(project())['additional_target_link_candidate_count']==0
@pytest.mark.parametrize('kind',['aws_iam_role_policy','aws_iam_role_policy_attachment'])
def test_root(kind):
    c=run(grant(exported(),kind=kind));assert c['additional_target_link_candidate_count']==1 and c['unresolved_target_declaration_count']==0

def test_sibling():assert run(external())['additional_target_link_candidate_count']==1

def test_nested():
    d=external();d['extra/main.tf'].pop('resource');d['extra/main.tf']['module']=[{'inner':{'source':'./inner','principal':'${var.principal}'}}];d['extra/inner/main.tf']={'variable':[{'principal':{}}]};grant(d,'extra/inner/main.tf','${var.principal}');assert run(d)['additional_target_link_candidate_count']==1

@pytest.mark.parametrize('ref',['p','${aws_iam_role.p.name}','${module.consumer.nope}','${module.consumer.principal[0]}','${module.consumer.principal}suffix','${local.principal}'])
def test_unresolved_ref(ref):
    c=run(grant(exported(),ref=ref));assert c['additional_target_link_candidate_count']==0 and c['unresolved_target_declaration_count']==1

@pytest.mark.parametrize('attr',[{'sensitive':True},{'depends_on':[]},{'value':'${aws_iam_role.other.name}'},{'value':'${aws_iam_role.p.arn}'}])
def test_output(attr):
    d=grant(exported());d['consumer/main.tf']['output'][0]['principal'].update(attr);assert run(d)['unresolved_target_declaration_count']==1

@pytest.mark.parametrize('attr',[{'sensitive':True},{'type':'number'},{'default':'x'}])
def test_variable(attr):
    d=external();d['extra/main.tf']['variable'][0]['principal'].update(attr);assert run(d)['unresolved_target_declaration_count']==1

@pytest.mark.parametrize('attr',[{'provider':'${aws.alias}'},{'count':1},{'for_each':{'a':1}},{'dynamic':[]}])
def test_resource_modes(attr):assert run(grant(exported(),**attr))['unresolved_target_declaration_count']==1

def test_module_repetition():
    d=external();d['main.tf']['module'][-1]['extra']['count']=2;c=run(d);assert c['additional_target_link_candidate_count']==0 and c['unresolved_target_declaration_count']==2

def test_explicit_mapping():
    d=external();d['main.tf']['module'][-1]['extra']['providers']={'aws':'aws'};assert run(d)['unresolved_target_declaration_count']==1

def test_unreachable():
    d=exported();d['unused/main.tf']={};grant(d,'unused/main.tf');assert run(d)['additional_target_link_candidate_count']==0

def test_failed_selected():
    d=external();consumer(d)['policy_arn']='${module.missing.arn}';assert run(d)['reason_codes']==['SELECTED_LINK_UNRESOLVED']

def test_mode():
    c=run(external(),explicit_repeated_modules=True);assert c['reason_codes']==['SELECTED_SCOPE_MODE_UNSUPPORTED']

def test_bad_flag():
    with pytest.raises(ValueError,match='project grant link mode'):compose_multilevel_iam_policy_zip(entry(project()),P,T,C,REQ,root='.',check_project_grant_links=True)

def test_real_parser():
    d={'main.tf':'''module "consumer" {
 source = "./consumer"
 policy_arn = module.producer.arn
}
module "producer" { source = "./producer" }
resource "aws_iam_role_policy_attachment" "extra" {
 role = module.consumer.principal
 policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
''','producer/main.tf':'''resource "aws_iam_policy" "selected" {
 policy = jsonencode({Version="2012-10-17",Statement=[{Effect="Allow",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
output "arn" { value = aws_iam_policy.selected.arn }
''','consumer/main.tf':'''variable "policy_arn" { type = string }
resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy_attachment" "link" {
 role = aws_iam_role.p.name
 policy_arn = var.policy_arn
}
output "principal" { value = aws_iam_role.p.name }
'''}
    assert run(d)['additional_target_link_candidate_count']==1

def test_unknown_argument():
    d=external();d['main.tf']['module'][-1]['extra']['unknown_arg']='x';assert run(d)['unresolved_target_declaration_count']==1

def test_cycle_reference():
    d=external();d['main.tf']['module'][-1]['extra']['principal']='${module.extra.loop}';d['extra/main.tf']['output']=[{'loop':{'value':'${var.principal}'}}];assert run(d)['unresolved_target_declaration_count']==1
