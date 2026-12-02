import copy
import json
import pytest
from backend.iac.iam_hcl_policy import compose_hcl_iam_policies, compose_hcl_iam_policy_files
from test_iac_iam_hcl_composition import composition, P, I, A, T, B, SEL, policy, REQ
from test_iac_iam_policy_evaluation import ALLOW, DENY, REQUEST

ALL = 'ALL_SUBMITTED_STANDALONE_DIRECT_CANDIDATES_SELECTED'
OMITTED = 'OMITTED_DIRECT_CANDIDATES'

def evaluate(d, selections=SEL, req=REQ, **kw):
    original = copy.deepcopy(d)
    x = compose_hcl_iam_policies(d, P, selections, req, check_selection_coverage=True, **kw)
    assert d == original
    assert x['authorization_status'] == 'UNKNOWN' and x['complete'] is False
    assert x['selection_coverage']['effective_policy_set_complete'] is False
    assert x['inventory_registration'] == 'NOT_PERFORMED' and not x['live_observation']
    assert all(v not in repr(x) for v in (P, I, A, T, 'PRIVATE_OBJECT', 'Statement', '123456789012'))
    return x

def add(d, kind, attrs):
    d[0]['resource'].append({kind: {'extra': attrs}})

def test_full_scope_and_legacy():
    d = composition(); x = evaluate(d); c = x.pop('selection_coverage')
    assert c['status'] == ALL and c['candidate_count'] == 2 and c['omitted_count'] == c['unresolved_count'] == 0
    assert x == compose_hcl_iam_policies(d, P, SEL, REQ)

@pytest.mark.parametrize('sel', [[SEL[0]], [SEL[1]]])
def test_omitted(sel):
    x = evaluate(composition(managed=DENY), sel)
    assert x['selection_coverage']['status'] == OMITTED and x['selection_coverage']['omitted_count'] == 1

def test_unselected_deny_preserves_selected_result():
    assert evaluate(composition(managed=DENY), [SEL[0]])['selected_grant_status'] == 'SELECTED_GRANT_ALLOW_CANDIDATE'

@pytest.mark.parametrize('target', ['literal', '${var.role}', '${aws_iam_role.other.name}', None])
def test_unresolved_target(target):
    d = composition(); add(d, 'aws_iam_role_policy', {'role': target, 'policy': policy(DENY)})
    if target == '${aws_iam_role.other.name}':
        d[0]['resource'].append({'aws_iam_role': {'other': {}}})
    c = evaluate(d)['selection_coverage']; assert c['status'] == 'UNKNOWN' and 'DIRECT_TARGET_UNCORROBORATED' in c['reason_codes']

@pytest.mark.parametrize('key,value', [('count', 2), ('for_each', {'a':'x'}), ('provider', '${aws.alias}'), ('dynamic', [])])
def test_restricted_attachment(key, value):
    d = composition(); add(d, 'aws_iam_role_policy_attachment', {'role':'${'+P+'.name}', 'policy_arn':'${'+A+'.arn}', key:value})
    assert evaluate(d)['selection_coverage']['status'] == 'UNKNOWN'

@pytest.mark.parametrize('arn', ['arn:aws:iam::aws:policy/example', '${var.arn}', '${aws_iam_policy.missing.arn}'])
def test_unresolved_managed(arn):
    d = composition(); add(d, 'aws_iam_role_policy_attachment', {'role':'${'+P+'.name}', 'policy_arn':arn})
    c = evaluate(d)['selection_coverage']; assert c['status'] == 'UNKNOWN' and 'MANAGED_POLICY_LINK_UNRESOLVED' in c['reason_codes']

@pytest.mark.parametrize('kind', ['aws_iam_policy_attachment', 'aws_iam_group_membership', 'aws_iam_role_policies_exclusive', 'aws_iam_role_policy_attachments_exclusive'])
def test_unmodeled(kind):
    d = composition(); add(d, kind, {})
    assert 'OTHER_IAM_DECLARATION_UNMODELED' in evaluate(d)['selection_coverage']['reason_codes']

@pytest.mark.parametrize('field,value', [('inline_policy',[{}]), ('managed_policy_arns','${var.arns}'), ('managed_policy_arns',None)])
def test_embedded(field,value):
    assert 'EMBEDDED_POLICY_UNMODELED' in evaluate(composition(**{field:value}))['selection_coverage']['reason_codes']

def test_empty_embedded():
    assert evaluate(composition(inline_policy=[], managed_policy_arns=[]))['selection_coverage']['status'] == ALL

@pytest.mark.parametrize('source', ['"./child"','"remote/example/aws"'])
def test_module_scope(source):
    d=composition(); d.append({'module':[{'child':{'source':source}}]})
    c=evaluate(d)['selection_coverage']; assert c['status']=='UNKNOWN' and 'MODULE_SCOPE_UNMODELED' in c['reason_codes']

def test_extra_candidate():
    d=composition(); add(d,'aws_iam_role_policy',{'role':'${'+P+'.name}','policy':policy(DENY)})
    c=evaluate(d)['selection_coverage']; assert c['status']==OMITTED and c['candidate_count']==3

def test_boundary_unknown():
    d=composition(permissions_boundary='${var.boundary}')
    assert 'BOUNDARY_UNRESOLVED' in evaluate(d)['selection_coverage']['reason_codes']

def test_selected_document_unknown():
    d=composition(); d[0]['resource'][1]['aws_iam_role_policy']['inline']['policy']='${var.policy}'
    assert 'SELECTED_DOCUMENT_UNRESOLVED' in evaluate(d)['selection_coverage']['reason_codes']

def test_prerequisite():
    d=composition(provider='${aws.alias}')
    c=evaluate(d)['selection_coverage']; assert c['candidate_count'] is None and c['status']=='UNKNOWN'

def test_invalid_flag():
    with pytest.raises(ValueError): compose_hcl_iam_policies(composition(),P,SEL,REQ,check_selection_coverage=1)

def test_real_hcl_files():
    src=('resource "aws_iam_role" "p" {}\n'
         'resource "aws_iam_role_policy" "inline" {\n role = aws_iam_role.p.name\n policy = '+json.dumps(policy(ALLOW))+'\n}\n'
         'resource "aws_iam_policy" "selected" {\n policy = '+json.dumps(policy(DENY))+'\n}\n'
         'resource "aws_iam_role_policy_attachment" "link" {\n role = aws_iam_role.p.name\n policy_arn = aws_iam_policy.selected.arn\n}\n').encode()
    x=compose_hcl_iam_policy_files([src],P,[SEL[0]],REQ,check_selection_coverage=True)
    assert x['selection_coverage']['status']==OMITTED and x['selection_coverage']['omitted_count']==1
    assert x['authorization_status']=='UNKNOWN'
