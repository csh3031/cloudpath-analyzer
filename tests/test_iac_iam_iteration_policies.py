"""Selected resource iteration policy normalization; hypothetical only."""
import copy
import json
import sys
from types import SimpleNamespace
import pytest
from backend.iac.iam_module_policy import compose_local_module_iam_policy_zip
from backend.iac.iam_hcl_policy import _normalize_hcl
from backend.iac.terraform_parser import _MISSING
from test_iac_iam_repeated_resources import project, attrs, P,I,A,T,B,SEL,REQ,entry,fixture,DENY,ALLOW
from test_iac_iam_hcl_policy import EXPR

@pytest.fixture(autouse=True)
def parser(monkeypatch,request):
    if 'real_parser' not in request.node.name:
        monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))

def run(d,suffix='["Allow"]',*,mode=True,prefix='module.iam.',selected=None):
    original=copy.deepcopy(d)
    if selected is None:
        selected=[{'policy':prefix+s['policy']+suffix,'attachment':prefix+s['attachment']+suffix if s['attachment'] else None} for s in SEL]
    r=compose_local_module_iam_policy_zip(entry(d),prefix+P+suffix,selected,REQ,root='.',explicit_module_inputs=True,explicit_child_aliases=True,explicit_repeated_modules=True,explicit_repeated_iam=True,explicit_iteration_policies=mode)
    assert d==original and r['authorization_status']=='UNKNOWN' and not r['complete'] and not r['live_observation']
    assert r['inventory_registration']=='NOT_PERFORMED'
    assert all(x not in repr(r) for x in ('Statement','example-bucket','123456789012','cp_selected_',prefix+P))
    return r

def key_project():
    d=project(each=True)
    for a in (P,I,A,T,B): attrs(d,a)['for_each']={'Allow':'Allow','Deny':'Deny'}
    return d

def expr(ref): return EXPR.replace('"Allow"',ref)

@pytest.mark.parametrize('field',[I,A])
@pytest.mark.parametrize('ref',['each.key','each.value','each.value.effect'])
@pytest.mark.parametrize('key,expected',[('Allow','SELECTED_GRANT_ALLOW_CANDIDATE'),('Deny','EXPLICIT_DENY_CANDIDATE')])
def test_each(field,ref,key,expected):
    d=key_project(); attrs(d,field)['policy']=expr(ref)
    if ref.endswith('.effect'): attrs(d,field)['for_each']={k:{'effect':k} for k in ('Allow','Deny')}
    r=run(d,f'["{key}"]'); assert r['selected_grant_status']==expected,r
    assert r['identity_documents'][0 if field==I else 1]['document_status']=='NORMALIZED_SELECTED_ITERATION_CANDIDATE'

@pytest.mark.parametrize('key,expected',[('Allow','SELECTED_GRANT_ALLOW_CANDIDATE'),('Deny','EXPLICIT_DENY_CANDIDATE')])
def test_boundary(key,expected):
    d=key_project();attrs(d,P)['permissions_boundary']='${'+B+'[each.key].arn}';attrs(d,B)['policy']=expr('each.key')
    assert run(d,f'["{key}"]')['selected_grant_status']==expected

@pytest.mark.parametrize('ref',['count.index','each.value.missing','each.key.foo','var.missing','local.missing','each.value[0]','file("x")','"${each.key}"'])
def test_unresolved(ref):
    d=key_project();attrs(d,I)['policy']=expr(ref);assert run(d)['selected_grant_status']=='UNKNOWN'

def test_disabled():
    d=key_project();attrs(d,I)['policy']=expr('each.key');a=run(d,mode=False);b=run(d)
    assert a['selected_grant_status']=='UNKNOWN' and b['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'
    assert a['input_identity']!=b['input_identity']

def test_count_context():
    # Numeric count.index in the JSON tree is normalized without coercion.
    doc=_normalize_hcl(EXPR.replace('Resource=', 'Condition={NumericEquals={"aws:MultiFactorAuthAge"=count.index}}, Resource='),lambda v:1 if v=='${count.index}' else _MISSING,iteration=True)
    assert doc['Statement'][0]['Condition']['NumericEquals']['aws:MultiFactorAuthAge']==1
    assert _normalize_hcl(EXPR.replace('Resource=', 'Condition={NumericEquals={"aws:MultiFactorAuthAge"=count.index}}, Resource='),lambda v:1) is None

def test_count_policy():
    d=project();attrs(d,I)['policy']=EXPR.replace('Resource=', 'Condition={NumericEquals={"aws:MultiFactorAuthAge"=count.index}}, Resource=')
    r=run(d,'[1]');assert r['identity_documents'][0]['document_status']=='NORMALIZED_SELECTED_ITERATION_CANDIDATE' and r['selected_grant_status']=='UNKNOWN'

def test_sensitive():
    d=key_project();d['iam/main.tf']['variable']=[{'values':{'default':{'Allow':'Allow'},'sensitive':True}}];attrs(d,I)['for_each']='${var.values}';attrs(d,I)['policy']=expr('each.value');assert run(d)['selected_grant_status']=='UNKNOWN'

def test_module_iteration_not_resource_iteration():
    d=fixture();d['main.tf']['module'][0]['iam']['for_each']={'Allow':'Allow'};attrs(d,I)['policy']=expr('each.key');assert run(d,'',prefix='module.iam["Allow"].')['selected_grant_status']=='UNKNOWN'

def test_invalid_mode():
    with pytest.raises(ValueError,match='Invalid iteration policy mode'):
        compose_local_module_iam_policy_zip({},'x',[],REQ,root='.',explicit_iteration_policies=True)

def test_own_context():
    d=key_project();attrs(d,I)['for_each']={'Allow':'Deny','Deny':'Allow'};attrs(d,I)['policy']=expr('each.value')
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_whole_policy():
    d=key_project();attrs(d,I)['for_each']={'Allow':{'Version':'2012-10-17','Statement':[DENY]}};attrs(d,I)['policy']='${jsonencode(each.value)}'
    assert run(d)['selected_grant_status']=='EXPLICIT_DENY_CANDIDATE'

def test_root_policy_unchanged():
    d=key_project();a=run(d,mode=False);b=run(d)
    assert a['identity_documents']==b['identity_documents'] and a['selected_grant_status']==b['selected_grant_status']

def test_real_parser():
    d={'main.tf':'module "iam" { source = "./iam" }','iam/main.tf':'''resource "aws_iam_role" "p" { for_each = { Allow = "Allow", Deny = "Deny" } }
resource "aws_iam_role_policy" "inline" {
 for_each = { Allow = "Allow", Deny = "Deny" }
 role = aws_iam_role.p[each.key].name
 policy = jsonencode({Version="2012-10-17", Statement=[{Effect=each.value,Action="s3:GetObject",Resource="arn:aws:s3:::example-bucket/*"}]})
}
'''}
    for k,expected in [('Allow','SELECTED_GRANT_ALLOW_CANDIDATE'),('Deny','EXPLICIT_DENY_CANDIDATE')]:
        s=f'["{k}"]';r=run(d,s,selected=[{'policy':'module.iam.'+I+s,'attachment':None}]);assert r['selected_grant_status']==expected,r
