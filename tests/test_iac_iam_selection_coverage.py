import copy
import pytest
from backend.iac.iam_policy_composition import compose_planned_iam_policies
from test_iac_iam_policy_composition import fixture, P, I, M, A, B, ARN, SEL, change
from test_iac_iam_policy_evaluation import REQUEST, ALLOW, DENY
from test_plan_adapter import raw, row

ALL='ALL_SUBMITTED_STANDALONE_DIRECT_CANDIDATES_SELECTED'
OMITTED='OMITTED_DIRECT_CANDIDATES'

def evaluate(d, sel=SEL, **kw):
    x=compose_planned_iam_policies(raw(d), P, sel, raw(REQUEST), check_selection_coverage=True, **kw)
    assert x['authorization_status']=='UNKNOWN' and x['complete'] is False
    assert x['selection_coverage']['effective_policy_set_complete'] is False
    assert x['inventory_registration']=='NOT_PERFORMED'
    assert all(v not in repr(x) for v in (P,I,M,A,ARN,'PRIVATE_OBJECT','Statement'))
    return x

def add(d, kind, name, values, *, module=False):
    r=row(kind,name,values,'module.other.' if module else '')
    root=d['planned_values']['root_module']
    if module:
        root.setdefault('child_modules',[]).append({'address':'module.other','resources':[r]})
    else: root['resources'].append(r)
    d['resource_changes'].append({'address':r['address'],'mode':'managed','change':{'actions':['create'],'after':copy.deepcopy(values),'after_sensitive':{},'after_unknown':{}}})
    if not module: d['configuration']['root_module']['resources'].append({'address':r['address'],'mode':'managed','provider_config_key':'aws'})
    return r['address']

def test_full_scope_and_legacy_mode():
    d=fixture(); x=evaluate(d); c=x.pop('selection_coverage')
    assert c['status']==ALL and c['candidate_count']==2 and c['omitted_count']==0 and c['unresolved_count']==0
    assert x==compose_planned_iam_policies(raw(d),P,SEL,raw(REQUEST))

@pytest.mark.parametrize('sel',[[SEL[0]],[SEL[1]]])
def test_omitted(sel):
    x=evaluate(fixture(managed=DENY),sel);c=x['selection_coverage'];assert c['status']==OMITTED and c['omitted_count']==1
    assert 'DIRECT_CANDIDATE_NOT_SELECTED' in c['reason_codes']

def test_unselected_deny_preserves_selected_result_only():
    x=evaluate(fixture(managed=DENY),[SEL[0]]);assert x['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'

@pytest.mark.parametrize('addr,key,val',[(I,'role','other'),(A,'role','other'),(A,'policy_arn',ARN+'external'),(M,'arn',ARN+'external'),(P,'permissions_boundary',ARN+'external')])
def test_conflict(addr,key,val):
    d=fixture();change(d,addr,key,val);assert evaluate(d)['selection_coverage']['status']=='UNKNOWN'

@pytest.mark.parametrize('addr,key,mask',[(I,'role','after_unknown'),(A,'role','after_sensitive'),(A,'policy_arn','after_unknown'),(M,'arn','after_sensitive'),(I,'policy','after_sensitive'),(P,'permissions_boundary','after_unknown')])
def test_masks(addr,key,mask):
    d=fixture();next(r['change'] for r in d['resource_changes'] if r['address']==addr)[mask]={key:True};assert evaluate(d)['selection_coverage']['status']=='UNKNOWN'

@pytest.mark.parametrize('kind,values',[('aws_iam_policy_attachment',{'roles':['example'],'policy_arn':ARN+'managed'}),('aws_iam_role_policy_attachments_exclusive',{'role_name':'example','policy_arns':[]}),('aws_iam_role_policies_exclusive',{'role_name':'example','policy_names':[]}),('aws_iam_group_membership',{'group':'x','users':['example']})])
def test_unmodeled(kind,values):
    d=fixture();add(d,kind,'extra',values);c=evaluate(d)['selection_coverage'];assert c['status']=='UNKNOWN' and 'OTHER_IAM_DECLARATION_UNMODELED' in c['reason_codes']

@pytest.mark.parametrize('key,val',[('inline_policy',[{'name':'x'}]),('managed_policy_arns',[ARN+'extra'])])
def test_embedded(key,val):
    d=fixture();change(d,P,key,val);c=evaluate(d)['selection_coverage'];assert c['status']=='UNKNOWN' and 'EMBEDDED_POLICY_UNMODELED' in c['reason_codes']

@pytest.mark.parametrize('key',['inline_policy','managed_policy_arns'])
def test_empty_embedded(key):
    d=fixture();change(d,P,key,[]);assert evaluate(d)['selection_coverage']['status']==ALL

def test_unknown_embedded_missing_value():
    d=fixture();d['resource_changes'][0]['change']['after_unknown']={'inline_policy':True};assert evaluate(d)['selection_coverage']['status']=='UNKNOWN'

def test_child_attachment_not_ignored():
    d=fixture();add(d,'aws_iam_role_policy_attachment','extra',{'role':'example','policy_arn':ARN+'managed'},module=True);c=evaluate(d)['selection_coverage'];assert c['status']=='UNKNOWN' and 'DIRECT_SCOPE_UNRESOLVED' in c['reason_codes']

def test_other_principal_known():
    d=fixture();add(d,'aws_iam_role_policy','extra',{'role':'other','policy':'unparsed'});assert evaluate(d)['selection_coverage']['status']==ALL

def test_extra_direct_candidate():
    d=fixture();add(d,'aws_iam_role_policy','extra',{'role':'example','policy':'unparsed'});c=evaluate(d)['selection_coverage'];assert c['status']==OMITTED and c['candidate_count']==3

def test_duplicate_arn():
    d=fixture(boundary=ALLOW);change(d,B,'arn',ARN+'managed');assert evaluate(d)['selection_coverage']['status']=='UNKNOWN'

def test_prerequisite_incomplete():
    d=fixture();d['complete']=False;c=evaluate(d)['selection_coverage'];assert c['status']=='UNKNOWN' and c['candidate_count'] is None

def test_invalid_flag():
    with pytest.raises(ValueError):compose_planned_iam_policies(raw(fixture()),P,SEL,raw(REQUEST),check_selection_coverage=1)

def test_known_boundary():
    assert evaluate(fixture(boundary=DENY))['selection_coverage']['status']==ALL
