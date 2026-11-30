import copy
import json
import pytest
from backend.iac.common_model import project_common_model
from backend.iac.iam_projection import FIELDS
from backend.iac.plan_adapter import load_plan
from backend.models.infrastructure import InfrastructureResource
from test_plan_adapter import row, raw


def r(a, **attrs):
    return InfrastructureResource(a, 'aws', 'unknown', a.split('.')[0], a, attrs)


def h(rs):
    return project_common_model(rs, source='TERRAFORM_HCL')['iam_declarations']


def p(rows, changes=None):
    if changes is None:
        changes = [dict(address=x['address'], mode='managed', change={'actions':['create'], 'after_unknown':{}, 'after_sensitive':{}}) for x in rows]
    d = dict(format_version='1.2', complete=True, planned_values={'root_module':{'resources':rows}}, resource_changes=changes)
    return load_plan(raw(d))


def test_hcl_candidate_and_privacy():
    rs = [r('aws_iam_role.a', name='SECRET_ROLE', assume_role_policy='SECRET_DOC'), r('aws_iam_policy.b', policy='SECRET_POLICY'), r('aws_iam_role_policy_attachment.c', role='${aws_iam_role.a.name}', policy_arn='${aws_iam_policy.b.arn}')]
    before=copy.deepcopy(rs); m=h(rs)
    assert m==h(rs[::-1]) and rs==before
    attachment=next(x for x in m['resources'] if x['kind']=='aws_iam_role_policy_attachment')
    assert attachment['relationship_candidates']==[{'field':'role','target':'aws_iam_role.a','evidence':'HCL_DECLARATION_CANDIDATE'},{'field':'policy_arn','target':'aws_iam_policy.b','evidence':'HCL_DECLARATION_CANDIDATE'}]
    assert 'SECRET' not in repr(m) and m['complete'] is False and m['authorization_status']=='NOT_EVALUATED' and m['inventory_registration']=='NOT_PERFORMED'


@pytest.mark.parametrize('value',['${aws_iam_role.a.arn}', '${aws_iam_policy.a.name}', '${aws_iam_role.missing.name}', 'aws_iam_role.a.name', 'literal-secret', ['${aws_iam_role.a.name}'], '${aws_iam_role.a.name}suffix'])
def test_hcl_no_false_candidate(value):
    m=h([r('aws_iam_role.a'),r('aws_iam_policy.a'),r('aws_iam_role_policy_attachment.b',role=value)])
    assert not next(x for x in m['resources'] if x['address']=='aws_iam_role_policy_attachment.b')['relationship_candidates']


@pytest.mark.parametrize('field',['provider','count','for_each','dynamic'])
def test_restricted_target(field):
    m=h([r('aws_iam_role.a',**{field:'unresolved'}),r('aws_iam_role_policy.b',role='${aws_iam_role.a.name}')])
    assert not next(x for x in m['resources'] if x['kind']=='aws_iam_role_policy')['relationship_candidates']


@pytest.mark.parametrize('kind',sorted(FIELDS))
def test_supported_kind_presence(kind):
    field=FIELDS[kind][0]; m=h([r(kind+'.a',**{field:'secret'})]); x=m['resources'][0]
    assert x['field_status'][field]=='HCL_PRESENT_UNVERIFIED' and 'secret' not in repr(m)


@pytest.mark.parametrize('unknown,sensitive,expected',[({}, {}, 'PLANNED_VALUE'),({'policy':True},{},'UNKNOWN_AFTER_APPLY'),({'policy':True},{'policy':{'nested':True}},'SENSITIVE'),(True,{},'UNKNOWN_AFTER_APPLY'),({},True,'SENSITIVE')])
def test_plan_masks_and_no_raw_values(unknown,sensitive,expected):
    a=row('aws_iam_policy','a',{'id':'SECRET_ID','policy':'SECRET_POLICY','name':'SECRET_NAME'})
    changes=[dict(address=a['address'],mode='managed',change={'actions':['create'],'after_unknown':unknown,'after_sensitive':sensitive})]
    rs,_,s=p([a],changes); m=s['iac_common_model']['iam_declarations']; x=m['resources'][0]
    assert x['field_status']['policy']==expected and x['relationship_candidates']==[]
    assert 'SECRET' not in repr((rs,s)) and s['analysis_restricted'] and m['layer']=='PLANNED'
    assert rs[0].attributes=={} and m['authorization_status']=='NOT_EVALUATED'


def test_plan_missing_change_is_unresolved():
    _,_,s=p([row('aws_iam_role','a',{'name':'secret'})],[])
    assert s['iac_common_model']['iam_declarations']['resources'][0]['field_status']['name']=='UNRESOLVED_REFERENCE_OR_VALUE'


def test_plan_sensitive_values_and_absent():
    a=row('aws_iam_role','a',{'name':'secret'});a['sensitive_values']={'name':True}
    _,_,s=p([a]);f=s['iac_common_model']['iam_declarations']['resources'][0]['field_status'];assert f['name']=='SENSITIVE' and f['path']=='NOT_PROVIDED'


def test_plan_no_literal_attachment_link():
    _,_,s=p([row('aws_iam_role','a',{'name':'secret'}),row('aws_iam_role_policy_attachment','b',{'role':'secret','policy_arn':'secret_arn'})])
    assert all(not x['relationship_candidates'] for x in s['iac_common_model']['iam_declarations']['resources'])


def test_no_iam_no_new_key():
    m=project_common_model([r('aws_vpc.a')],source='TERRAFORM_HCL');assert 'iam_declarations' not in m


def test_non_aws_omitted():
    a=r('aws_iam_role.a');a.provider='other';assert 'iam_declarations' not in project_common_model([a],source='TERRAFORM_HCL')
