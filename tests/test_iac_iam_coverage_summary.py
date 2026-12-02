import copy
import pytest
from backend.iac.iam_coverage_summary import summarize_iam_coverage as summary
from backend.iac.iam_policy_composition import compose_planned_iam_policies
from backend.iac.iam_hcl_policy import compose_hcl_iam_policies
from backend.iac.iam_module_policy import compose_local_module_iam_policy_zip
from backend.iac.iam_cross_module_policy import compose_multilevel_iam_policy_zip
from test_iac_iam_policy_composition import fixture as plan_fixture, P as PP, SEL as PS
from test_iac_iam_policy_evaluation import REQUEST, DENY
from test_plan_adapter import raw
from test_iac_iam_hcl_composition import composition, P as HP, SEL as HS, REQ
from test_iac_iam_module_policy import fixture as module_fixture, entry, P as MP, SEL as MS
from test_iac_iam_project_grant_links import parser, exported, grant
from test_iac_iam_sibling_policy import P, T, C


def plan(coverage=True, selected=PS):
    return compose_planned_iam_policies(raw(plan_fixture(managed=DENY)), PP, selected, raw(REQUEST), check_selection_coverage=coverage)


def hcl():
    return compose_hcl_iam_policies(composition(), HP, HS, REQ, check_selection_coverage=True)


def cross(d=None, **kw):
    return compose_multilevel_iam_policy_zip(entry(d if d is not None else exported()), P, T, C, REQ, root='.', **kw)


def all_flags():
    return dict(check_selection_coverage=True, check_project_selection_coverage=True,
                check_project_grant_links=True, check_project_grant_scope=True, check_project_grant_instances=True)


def checked(r):
    old=copy.deepcopy(r); s=summary(r)
    assert r==old and s['authorization_status']=='UNKNOWN' and not s['effective_policy_set_complete']
    assert not s['live_observation'] and s['inventory_registration']=='NOT_PERFORMED'
    return s['sections']


def test_plan_complete_only_in_scope():
    c=checked(plan())['direct_selection']; assert c['status']=='ALL_SUBMITTED_STANDALONE_DIRECT_CANDIDATES_SELECTED' and c['counts']['candidate_count']==2


def test_plan_omitted_deny():
    r=plan(selected=[PS[0]]); c=checked(r)['direct_selection']; assert c['status']=='OMITTED_DIRECT_CANDIDATES' and c['counts']['omitted_count']==1
    assert r['selected_grant_status']=='SELECTED_GRANT_ALLOW_CANDIDATE'


def test_not_requested():
    assert all(c['state']=='NOT_REQUESTED' for c in checked(plan(False)).values())


def test_hcl():
    c=checked(hcl())['direct_selection']; assert c['state']=='REPORTED' and c['counts']['candidate_count']==2


def test_module():
    sel=[{'policy':'module.iam.'+s['policy'],'attachment':'module.iam.'+s['attachment'] if s['attachment'] else None} for s in MS]
    r=compose_local_module_iam_policy_zip(entry(module_fixture()),'module.iam.'+MP,sel,REQ,root='.',check_selection_coverage=True)
    c=checked(r)['direct_selection']; assert c['state']=='REPORTED' and c['counts']['candidate_count']==2


def test_cross_units():
    c=checked(cross(grant(exported(),count=2),**all_flags()))
    assert all(x['state']=='REPORTED' for x in c.values())
    assert c['direct_selection']['count_unit']=='DIRECT_GRANT_DECLARATION_INSTANCE'
    assert c['project_declaration_screening']['count_unit']=='IAM_RESOURCE_DECLARATION_PER_MODULE_INSTANCE'
    assert c['outside_consumer_target_links']['counts']['additional_target_link_candidate_count']==2
    assert c['outside_consumer_target_links']['counts']['unresolved_expansion_template_count']==0
    assert 'total' not in repr(c)


def test_cross_unknown_templates():
    c=checked(cross(grant(exported(),count='${var.n}'),**all_flags()))['outside_consumer_target_links']
    assert c['counts']['unresolved_expansion_template_count']==1
    assert c['counts']['additional_target_link_candidate_count']==0 and c['status']=='UNKNOWN'


def test_cross_without_instance_mode():
    flags=all_flags(); flags.pop('check_project_grant_instances')
    c=checked(cross(**flags))['outside_consumer_target_links']
    assert c['state']=='REPORTED' and c['counts']['unresolved_expansion_template_count'] is None


@pytest.mark.parametrize('key,value',[('scope','secret_marker'),('status','ALLOW'),('candidate_count',True),('candidate_count',-1),('candidate_count','secret_marker'),('effective_policy_set_complete',True),('omitted_count',3),('unresolved_count',1),('selected_count',1),('candidate_count',None),('count_unit','secret_marker')])
def test_invalid_direct(key,value):
    r=plan();r['selection_coverage'][key]=value
    c=checked(r)['direct_selection'];assert c['state']=='INVALID_OR_UNSUPPORTED' and c['status']=='UNKNOWN'
    assert all(v is None for v in c['counts'].values())


@pytest.mark.parametrize('key,value',[('authorization_status','ALLOW'),('complete',True),('live_observation',True),('inventory_registration','REGISTERED'),('layer','OBSERVED'),('schema',[])])
def test_reject_nonplanned(key,value):
    r=plan();r[key]=value
    with pytest.raises(ValueError):summary(r)


def test_no_raw_values():
    r=plan();r['secret_marker']='secret_marker';r['selection_coverage']['reason_codes']=['secret_marker']
    s=summary(r);assert 'secret_marker' not in repr(s) and PP not in repr(s)


def test_invalid_dependency():
    r=cross(**all_flags());del r['selection_coverage']
    c=checked(r);assert c['project_declaration_screening']['state']=='INVALID_OR_UNSUPPORTED' and c['outside_consumer_target_links']['state']=='INVALID_OR_UNSUPPORTED'


def test_null_counts_preserved():
    r=plan();r['selection_coverage'].update(status='UNKNOWN',candidate_count=None,omitted_count=None,unresolved_count=None)
    c=checked(r)['direct_selection'];assert c['state']=='REPORTED' and c['counts']['candidate_count'] is None
