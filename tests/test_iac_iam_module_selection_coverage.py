"""Selection coverage is local to the chosen Module, never deployed IAM."""
import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_module_policy import compose_local_module_iam_policy_zip
from test_iac_iam_module_policy import fixture, entry, P, SEL, REQ, DENY
from test_iac_iam_hcl_composition import policy
from test_iac_iam_module_aliases import sample
from test_iac_iam_repeated_modules import count_project
from test_iac_iam_repeated_resources import project as repeated_project

ALL = 'ALL_SUBMITTED_STANDALONE_DIRECT_CANDIDATES_SELECTED'
OMITTED = 'OMITTED_DIRECT_CANDIDATES'
SCOPE = 'SUBMITTED_SELECTED_LOCAL_MODULE_STANDALONE_DIRECT_POLICIES_ONLY'

@pytest.fixture(autouse=True)
def parser(monkeypatch, request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules, 'hcl2', SimpleNamespace(loads=json.loads))

def evaluate(d, selected=SEL, prefix='module.iam.', suffix='', **kw):
    selections=[{'policy':prefix+s['policy']+suffix, 'attachment':prefix+s['attachment']+suffix if s['attachment'] else None} for s in selected]
    before=copy.deepcopy(d)
    args=(entry(d),prefix+P+suffix,selections,REQ)
    r=compose_local_module_iam_policy_zip(*args,root='.',check_selection_coverage=True,**kw)
    c=r.pop('selection_coverage')
    assert r==compose_local_module_iam_policy_zip(*args,root='.',**kw)
    assert d==before and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert c['scope']==SCOPE and c['effective_policy_set_complete'] is False
    assert c['selected_count']==len(selected)
    assert not any(x in repr(c) for x in ('Statement','example-bucket','123456789012',prefix+P,'cp_selected_'))
    return r,c

def test_all():
    _,c=evaluate(fixture()); assert c['status']==ALL and c['candidate_count']==2 and c['omitted_count']==0

@pytest.mark.parametrize('selected',[[SEL[0]],[SEL[1]]])
def test_omitted(selected):
    _,c=evaluate(fixture(managed=DENY),selected); assert c['status']==OMITTED and c['omitted_count']==1

def test_omitted_deny_not_reinterpreted():
    r,c=evaluate(fixture(managed=DENY),[SEL[0]]); assert c['status']==OMITTED and r['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'

def test_child_scope_only():
    d=fixture();d['main.tf']['resource']=[{'aws_iam_role_policy':{'other':{'role':'${var.role}','policy':policy(DENY)}}}]
    _,c=evaluate(d);assert c['status']==ALL and c['scope']==SCOPE and not c['effective_policy_set_complete']

def test_nested():
    d=fixture();d['main.tf']['module']=[{'wrap':{'source':'./wrap'}}];d['wrap/main.tf']={'module':[{'iam':{'source':'../iam'}}]}
    _,c=evaluate(d,prefix='module.wrap.module.iam.');assert c['status']==ALL

def test_child_module_unmodeled():
    d=fixture();d['iam/main.tf']['module']=[{'other':{'source':'./other'}}]
    _,c=evaluate(d);assert c['status']=='UNKNOWN' and 'MODULE_SCOPE_UNMODELED' in c['reason_codes']

@pytest.mark.parametrize('target',['literal','${var.role}','${module.other.role_name}'])
def test_unknown_target(target):
    d=fixture();d['iam/main.tf']['resource'].append({'aws_iam_role_policy':{'other':{'role':target,'policy':policy(DENY)}}})
    _,c=evaluate(d);assert c['status']=='UNKNOWN' and 'DIRECT_TARGET_UNCORROBORATED' in c['reason_codes']

def test_embedded():
    _,c=evaluate(fixture(managed_policy_arns=['external']));assert c['status']=='UNKNOWN' and 'EMBEDDED_POLICY_UNMODELED' in c['reason_codes']

def test_boundary():
    _,c=evaluate(fixture(permissions_boundary='${var.boundary}'));assert c['status']=='UNKNOWN' and 'BOUNDARY_UNRESOLVED' in c['reason_codes']

def test_provider_alias():
    _,c=evaluate(sample(),explicit_module_inputs=True,explicit_child_aliases=True);assert c['status']==ALL

def test_provider_mixed():
    d=sample();d['iam/main.tf']['resource'][0]['aws_iam_role']['p'].pop('provider')
    _,c=evaluate(d,explicit_module_inputs=True,explicit_child_aliases=True);assert c['status']=='UNKNOWN' and c['candidate_count'] is None

@pytest.mark.parametrize('i',[0,1])
def test_repeated_module(i):
    _,c=evaluate(count_project(),prefix=f'module.iam[{i}].',explicit_module_inputs=True,explicit_child_aliases=True,explicit_repeated_modules=True);assert c['status']==ALL

@pytest.mark.parametrize('each,suffix',[(False,'[0]'),(True,'["blue"]')])
def test_repeated_projection_never_complete(each,suffix):
    _,c=evaluate(repeated_project(each=each),[SEL[0]],suffix=suffix,explicit_module_inputs=True,explicit_child_aliases=True,explicit_repeated_modules=True,explicit_repeated_iam=True)
    assert c['status']=='UNKNOWN' and c['reason_codes']==['SELECTED_INSTANCE_PROJECTION_NOT_COMPLETE'] and c['candidate_count'] is None

@pytest.mark.parametrize('source',['./missing','remote/example/aws','./'])
def test_prerequisite(source):
    d=fixture();d['main.tf']['module'][0]['iam']['source']=source
    _,c=evaluate(d);assert c['status']=='UNKNOWN' and c['candidate_count'] is None

def test_invalid_flag():
    with pytest.raises(ValueError,match='coverage mode'):
        compose_local_module_iam_policy_zip(entry(fixture()),'module.iam.'+P,SEL,REQ,root='.',check_selection_coverage=1)

def test_real_parser():
    d={'main.tf':'module "iam" {\n source = "./iam"\n}\n','iam/main.tf':'''resource "aws_iam_role" "p" {}
resource "aws_iam_role_policy" "inline" {
 role = aws_iam_role.p.name
 policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
resource "aws_iam_role_policy" "other" {
 role = aws_iam_role.p.name
 policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
'''}
    _,c=evaluate(d,[SEL[0]]); assert c['status']==OMITTED and c['omitted_count']==1
