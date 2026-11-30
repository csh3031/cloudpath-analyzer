import copy
import pytest
from backend.iac.plan_adapter import load_plan
from test_plan_adapter import row, raw


def fixture(refs=None, *, kind='aws_iam_role_policy_attachment', field='role', target='aws_iam_role', suffix='', source_scope='', target_suffixes=('',)):
    sources = [row(kind, 'attach', {field:'SECRET_VALUE'}, source_scope)]
    sources[0]['address'] += suffix
    targets = [row(target, 'target', {'name':'SECRET_NAME','arn':'SECRET_ARN','id':'SECRET_ID_'+str(i)}, source_scope) for i, _ in enumerate(target_suffixes)]
    for t, idx in zip(targets, target_suffixes): t['address'] += idx
    rows = sources + targets
    cfg = [{'address':kind+'.attach','mode':'managed','expressions':{field:{'references': refs if refs is not None else [target+'.target.name']}}},
           {'address':target+'.target','mode':'managed','expressions':{}}]
    root = {'resources':rows} if not source_scope else {'child_modules':[{'address':source_scope[:-1], 'resources':rows}]}
    config = {'resources':cfg} if not source_scope else {'module_calls':{'child':{'module':{'resources':cfg}}}}
    return {'format_version':'1.2','complete':True,'planned_values':{'root_module':root},'configuration':{'root_module':config},'resource_changes':[{'address':r['address'],'mode':'managed','change':{'actions':['create'],'after_unknown':{},'after_sensitive':{}}} for r in rows]}


def projection(d):
    rs,_,s=load_plan(raw(d)); m=s['iac_common_model']['iam_declarations']; assert 'SECRET' not in repr((rs,s)); assert all(not r.attributes for r in rs); assert s['analysis_restricted']; assert m['authorization_status']=='NOT_EVALUATED' and m['inventory_registration']=='NOT_PERFORMED' and not m['complete']; return m


def detail(d):
    m=projection(d); a=next(r for r in m['resources'] if '.attach' in r['address']); assert not a['relationship_candidates']; return a['plan_relationship_detail']


@pytest.mark.parametrize('kind,field,target,attr', [
 ('aws_iam_role_policy_attachment','role','aws_iam_role','name'),('aws_iam_user_policy_attachment','user','aws_iam_user','name'),('aws_iam_group_policy_attachment','group','aws_iam_group','name'),('aws_iam_role_policy_attachment','policy_arn','aws_iam_policy','arn'),('aws_iam_role','permissions_boundary','aws_iam_policy','arn'),('aws_iam_user','permissions_boundary','aws_iam_policy','arn'),('aws_iam_role_policy','role','aws_iam_role','id'),('aws_iam_user_policy','user','aws_iam_user','name'),('aws_iam_group_policy','group','aws_iam_group','name'),('aws_iam_instance_profile','role','aws_iam_role','name'),('aws_iam_user_group_membership','groups','aws_iam_group','name'),('aws_iam_group_membership','users','aws_iam_user','name'),('aws_iam_role','managed_policy_arns','aws_iam_policy','arn')])
def test_typed_candidate(kind,field,target,attr):
    d=fixture([target+'.target.'+attr,target+'.target'],kind=kind,field=field,target=target); x=detail(d)[0]
    assert x=={'field':field,'value_status':'PLANNED_VALUE','candidate_targets':[target+'.target'],'multiple_instances':False,'unsupported_reference_present':False,'evidence':'PLAN_CONFIGURATION_DEPENDENCY_CANDIDATE','authorization_status':'NOT_EVALUATED'}


@pytest.mark.parametrize('refs', [['var.role'],['local.role'],['data.aws_iam_role.target.name'],['module.other.aws_iam_role.target.name'],['aws_iam_role.target.arn'],['aws_iam_policy.target.name'],['aws_iam_role.missing.name'],['aws_iam_role.target'],['${aws_iam_role.target.name}'],[42]])
def test_unsupported_no_invention(refs):
    x=detail(fixture(refs))[0]; assert not x['candidate_targets'] and x['unsupported_reference_present']


@pytest.mark.parametrize('scope',['','module.child[0].','module.child["blue"].'])
def test_repeated_ambiguous(scope):
    x=detail(fixture(source_scope=scope,suffix='[1]',target_suffixes=('[0]','[1]')))[0]
    assert x['candidate_targets']==[scope+'aws_iam_role.target[0]',scope+'aws_iam_role.target[1]'] and x['multiple_instances']


def test_index_no_guess():
    x=detail(fixture(['aws_iam_role.target[1].name'],suffix='[0]',target_suffixes=('[0]','[1]')))[0]; assert x['candidate_targets']==['aws_iam_role.target[1]'] and not x['multiple_instances']


def test_wrong_index_no_fallback():
    assert not detail(fixture(['aws_iam_role.target[2].name'],target_suffixes=('[0]',)))[0]['candidate_targets']


def test_unknown_stays_unknown():
    d=fixture(); d['resource_changes'][0]['change']['after_unknown']={'role':True}; x=detail(d)[0]; assert x['value_status']=='UNKNOWN_AFTER_APPLY' and x['candidate_targets']


@pytest.mark.parametrize('mask',['after_sensitive','sensitive_values','missing_mask'])
def test_source_sensitive_or_missing(mask):
    d=fixture()
    if mask=='sensitive_values': d['planned_values']['root_module']['resources'][0][mask]={'role':True}
    elif mask=='missing_mask': del d['resource_changes'][0]['change']['after_sensitive'];d['resource_changes'][0]['change']['after_unknown']={'role':True}
    else: d['resource_changes'][0]['change'][mask]={'role':True}
    assert detail(d)==[]


def test_target_sensitive():
    d=fixture();d['resource_changes'][1]['change']['after_sensitive']={'name':True};assert not detail(d)[0]['candidate_targets']


def test_missing_target_change():
    d=fixture();d['resource_changes'].pop();assert not detail(d)[0]['candidate_targets']


def test_duplicate_config():
    d=fixture(); cfg=d['configuration']['root_module']['resources'];cfg.append(copy.deepcopy(cfg[0]));assert not detail(d) and projection(d)['relationship_detail_incomplete']


def test_no_configuration():
    d=fixture();del d['configuration'];assert not detail(d) and projection(d)['relationship_detail_incomplete']


def test_mixed_dependencies():
    x=detail(fixture(['aws_iam_role.target.name','var.role']))[0];assert x['candidate_targets'] and x['unsupported_reference_present']


def test_work_bound(monkeypatch):
    import backend.iac.iam_plan_relationships as mod
    monkeypatch.setattr(mod,'MAX_WORK',4);assert projection(fixture())['relationship_detail_incomplete']


def test_target_bound(monkeypatch):
    import backend.iac.iam_plan_relationships as mod
    monkeypatch.setattr(mod,'MAX_TARGETS',1);d=fixture(target_suffixes=('[0]','[1]'));assert not detail(d) and projection(d)['relationship_detail_incomplete']


def test_module_instance_isolation():
    d=fixture(source_scope='module.child[0].'); other=copy.deepcopy(d['planned_values']['root_module']['child_modules'][0]);other['address']='module.child[1]';other['resources']=[other['resources'][1]];other['resources'][0]['address']='module.child[1].aws_iam_role.target';d['planned_values']['root_module']['child_modules'].append(other);d['resource_changes'].append({'address':other['resources'][0]['address'],'mode':'managed','change':{'actions':['create'],'after_unknown':{},'after_sensitive':{}}});assert detail(d)[0]['candidate_targets']==['module.child[0].aws_iam_role.target']
