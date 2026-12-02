"""Independent original-declaration coverage for selected repeated IAM."""
import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_module_policy import compose_local_module_iam_policy_zip
from test_iac_iam_module_policy import entry, fixture, P, SEL, REQ, DENY
from test_iac_iam_repeated_resources import project, attrs, I, A, T

@pytest.fixture(autouse=True)
def parser(monkeypatch, request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def run(d, suffix='[0]', selected=SEL, prefix='module.iam.'):
    s=[{'policy':prefix+x['policy']+suffix,'attachment':prefix+x['attachment']+suffix if x['attachment'] else None} for x in selected]
    kw=dict(root='.',explicit_module_inputs=True,explicit_child_aliases=True,explicit_repeated_modules=True,explicit_repeated_iam=True,check_selection_coverage=True)
    before=copy.deepcopy(d)
    args=(entry(d),prefix+P+suffix,s,REQ)
    r=compose_local_module_iam_policy_zip(*args,**kw,check_repeated_selection_coverage=True)
    c=r.pop('selection_coverage')
    old=compose_local_module_iam_policy_zip(*args,**kw)
    old.pop('selection_coverage')
    assert r==old and d==before and r['authorization_status']=='UNKNOWN' and not r['complete']
    assert c['effective_policy_set_complete'] is False
    assert c['selected_count']==len(selected)
    assert c['scope']=='SUBMITTED_SELECTED_LOCAL_MODULE_DIRECT_INSTANCE_CANDIDATES_ONLY'
    assert not any(x in repr(c) for x in ('Statement','example-bucket','123456789012',prefix+P,'cp_selected_'))
    return c

@pytest.mark.parametrize('each,suffix',[(False,'[0]'),(False,'[1]'),(True,'["blue"]'),(True,'["green"]')])
def test_omission(each,suffix):
    c=run(project(each=each,managed=DENY),suffix,[SEL[0]])
    assert c['status']=='OMITTED_DIRECT_CANDIDATES' and c['candidate_count']==2 and c['omitted_count']==1

@pytest.mark.parametrize('each,suffix',[(False,'[0]'),(True,'["blue"]')])
def test_all_selected_other_targets(each,suffix):
    c=run(project(each=each),suffix)
    assert c['status']=='UNKNOWN' and c['candidate_count']==2 and c['omitted_count']==0
    assert 'DIRECT_TARGET_UNCORROBORATED' in c['reason_codes']

def test_single_count():
    d=project()
    for a in (P,I,A,T,'aws_iam_policy.boundary'):attrs(d,a)['count']=1
    c=run(d)
    assert c['status']=='ALL_SUBMITTED_STANDALONE_DIRECT_CANDIDATES_SELECTED'

def test_zero_extra():
    d=project()
    d['iam/main.tf']['resource'].append({'aws_iam_role_policy':{'unused':{'count':0,'role':'${var.unknown}'}}})
    c=run(d,selected=[SEL[0]])
    assert c['candidate_count']==2 and c['omitted_count']==1

@pytest.mark.parametrize('count',[129,-1,True,'${var.missing}'])
def test_unresolved_extra(count):
    d=project()
    d['iam/main.tf']['resource'].append({'aws_iam_role_policy':{'unknown':{'count':count,'role':'${var.unknown}'}}})
    c=run(d)
    assert c['status']=='UNKNOWN' and c['candidate_count'] is None
    assert 'INSTANCE_EXPANSION_UNRESOLVED' in c['reason_codes']

def test_cap():
    d=project()
    for i in range(3):
        d['iam/main.tf']['resource'].append({'aws_iam_policy':{f'extra{i}':{'count':128}}})
    c=run(d)
    assert c['status']=='UNKNOWN' and c['candidate_count'] is None and 'INSTANCE_COVERAGE_LIMIT' in c['reason_codes']

def test_child_scope():
    d=project();d['iam/main.tf']['module']=[{'child':{'source':'./child'}}]
    c=run(d)
    assert c['status']=='UNKNOWN' and 'MODULE_SCOPE_UNMODELED' in c['reason_codes']

def test_missing_policy_link():
    d=project();attrs(d,T)['policy_arn']='${aws_iam_policy.selected[7].arn}'
    c=run(d)
    assert c['status']=='UNKNOWN' and 'MANAGED_POLICY_LINK_UNRESOLVED' in c['reason_codes']

def test_invalid_flag():
    with pytest.raises(ValueError,match='repeated selection coverage mode'):
        compose_local_module_iam_policy_zip(entry(fixture()),'module.iam.'+P,SEL,REQ,root='.',check_repeated_selection_coverage=True)

def test_real_parser():
    d={'main.tf':'module "iam" { source = "./iam" }','iam/main.tf':"""resource "aws_iam_role" "p" { count = 1 }
resource "aws_iam_role_policy" "inline" {
 count = 1
 role = aws_iam_role.p[count.index].name
 policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
resource "aws_iam_role_policy" "omitted" {
 count = 1
 role = aws_iam_role.p[count.index].name
 policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Deny",Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
"""}
    c=run(d,selected=[SEL[0]])
    assert c['status']=='OMITTED_DIRECT_CANDIDATES' and c['omitted_count']==1
