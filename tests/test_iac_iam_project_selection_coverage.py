"""Bounded project screening; no cross-scope authorization claim."""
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
    old=copy.deepcopy(d); args=(entry(d),P,T,C,REQ)
    r=compose_multilevel_iam_policy_zip(*args,root='.',check_selection_coverage=True,check_project_selection_coverage=True,**kw)
    c=r.pop('project_selection_coverage')
    assert r==compose_multilevel_iam_policy_zip(*args,root='.',check_selection_coverage=True,**kw) and old==d
    assert r['authorization_status']=='UNKNOWN' and c['status']=='UNKNOWN' and not c['effective_policy_set_complete']
    assert not any(v in repr(c) for v in ('example-bucket','Statement',P,T,C,'secret_marker'))
    return c

def extra(d,call=None,docs=None):
    d['main.tf']['module'].append({'extra':{'source':'./extra',**(call or {})}})
    if docs is not None:d['extra/main.tf']=docs
    return d

def iam():return {'resource':[{'aws_iam_role_policy':{'secret_marker':{'role':'literal','policy':'secret_marker'}}}]}

def test_basic():
    c=run(project());assert (c['scanned_module_instance_count'],c['scanned_iam_declaration_count'],c['outside_consumer_iam_declaration_count'],c['unresolved_module_branch_count'])==(3,3,1,0)

def test_extra():
    c=run(extra(project(),docs=iam()));assert c['scanned_module_instance_count']==4 and c['outside_consumer_iam_declaration_count']==2

def test_root():
    d=project();d['main.tf'].update(iam());assert run(d)['outside_consumer_iam_declaration_count']==2

def test_nested():
    d=extra(project(),docs={'module':[{'inner':{'source':'./inner'}}]});d['extra/inner/main.tf']=iam();c=run(d);assert c['scanned_module_instance_count']==5 and c['outside_consumer_iam_declaration_count']==2

@pytest.mark.parametrize('call,n',[({'count':2},2),({'for_each':{'a':1,'b':2}},2),({'count':0},0)])
def test_repetition(call,n):
    c=run(extra(project(),call,iam()));assert c['scanned_module_instance_count']==3+n and c['outside_consumer_iam_declaration_count']==1+n
    if not n:assert 'INACTIVE_MODULE_DECLARATION_NOT_VALIDATED' in c['reason_codes']

@pytest.mark.parametrize('call',[{'count':'${var.n}'},{'count':True},{'count':129},{'count':1,'for_each':{}},{'for_each':'${var.x}'}])
def test_unresolved_repetition(call):
    c=run(extra(project(),call,iam()));assert c['unresolved_module_branch_count']==1 and 'MODULE_INSTANCE_EXPANSION_UNRESOLVED' in c['reason_codes']

@pytest.mark.parametrize('source',['hashicorp/example/aws','../escape','https://example.invalid/module'])
def test_nonlocal(source):
    c=run(extra(project(),{'source':source},iam()));assert c['unresolved_module_branch_count']==1 and 'NONLOCAL_OR_INVALID_MODULE_SOURCE' in c['reason_codes']

def test_missing():
    c=run(extra(project()));assert c['unresolved_module_branch_count']==1 and 'MODULE_DECLARATION_UNRESOLVED' in c['reason_codes']

def test_cycle():
    c=run(extra(project(),docs={'module':[{'loop':{'source':'../'}}]}));assert c['unresolved_module_branch_count']==1 and 'MODULE_DEPTH_OR_CYCLE_UNRESOLVED' in c['reason_codes']

def test_same_source_distinct_instances():
    d=project();d['main.tf']['module'].append({'copy':{'source':'./consumer'}});assert run(d)['outside_consumer_iam_declaration_count']==3

def test_unreachable():
    d=project();d['unused/main.tf']=iam();assert run(d)['scanned_iam_declaration_count']==3

def test_budget():
    d=extra(project(),{'count':128},iam());d['main.tf']['module'] += [{'b':{'source':'./extra','count':128}},{'c':{'source':'./extra','count':128}}];c=run(d);assert c['scanned_module_instance_count'] is None and 'PROJECT_MODULE_VISIT_LIMIT' in c['reason_codes']

def test_unresolved_selected():
    d=project();consumer(d)['policy_arn']='${module.missing.arn}';c=run(d);assert c['scanned_module_instance_count'] is None and c['reason_codes']==['SELECTED_LINK_UNRESOLVED']

@pytest.mark.parametrize('flags',[{'check_project_selection_coverage':True},{'check_project_selection_coverage':1,'check_selection_coverage':True}])
def test_invalid_flag(flags):
    with pytest.raises(ValueError,match='project selection coverage mode'):compose_multilevel_iam_policy_zip(entry(project()),P,T,C,REQ,root='.',**flags)

def test_other_declarations():
    d=extra(project(),docs={'data':[{'aws_iam_policy':{'x':{}}}]});assert 'OTHER_DECLARATION_KIND_UNMODELED' in run(d)['reason_codes']

def test_unresolved_branch_budget():
    d=project();d['main.tf']['module'] += [{f'x{i}':{'source':'remote/module/aws'}} for i in range(301)];assert 'PROJECT_MODULE_VISIT_LIMIT' in run(d)['reason_codes']

def test_real_parser():
    d={'main.tf':'''module "consumer" {
 source = "./consumer"
 policy_arn = module.producer.arn
}
module "producer" { source = "./producer" }
module "extra" {
 source = "./extra"
 count = 2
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
''','extra/main.tf':'resource "aws_iam_role" "extra" {}'}
    c=run(d);assert c['scanned_module_instance_count']==5 and c['outside_consumer_iam_declaration_count']==3
