"""Common-model evidence is advisory and preserves the input-specific gate."""
import copy
import json
import pytest
from backend.iac.common_model import project_common_model
from backend.iac.plan_adapter import load_plan
from backend.models.infrastructure import InfrastructureResource
from test_plan_adapter import fixture, raw
from test_plan_session import fixture as direct, change
from test_upload_snapshot import _h2c_snapshot
from test_module_session import setup
from test_local_modules import fixture as modules
from scripts.serve_cloudpath import AnalysisApp
from test_web_analysis import payload


def row(model, address):
    return next(x for x in model['resources'] if x['address'] == address)


def relation(model, address, field):
    return next(x for x in row(model, address)['relationships'] if x['field'] == field)


def model(rs, source='TERRAFORM_HCL', provenance=()):
    return project_common_model(rs, source=source, provenance=provenance)


def r(address, **attrs):
    from backend.iac.resource_address import resource_kind
    return InfrastructureResource(address, 'aws', 'network', resource_kind(address), address, attrs)


def test_common_schema_and_cross_input_address(monkeypatch):
    doc={'resource':[{'aws_vpc':{'main':{'cidr_block':'10.0.0.0/16'}}},
                     {'aws_subnet':{'a':{'vpc_id':'${aws_vpc.main.id}','cidr_block':'10.0.1.0/24'}}}]}
    _,_,h=_h2c_snapshot(doc,monkeypatch)
    _,_,p=load_plan(raw(direct()))
    hm,pm=(s['iac_common_model'] for s in (h,p))
    assert hm['schema']==pm['schema']=='cloudpath-iac-evidence-v1'
    a,b=(relation(m,'aws_subnet.a','vpc_id') for m in (hm,pm))
    assert a['targets']==b['targets']==['aws_vpc.main']
    assert a['evidence']=='EXACT_HCL_DECLARATION_LINK' and b['evidence']=='RESOLVED_PLAN_ID_LINK'
    assert hm['policy_equivalence']==pm['policy_equivalence']=='NOT_EVALUATED'


def test_module_upload_and_scopes(monkeypatch):
    rs,_,s=setup(modules(),monkeypatch);m=s['iac_common_model']
    assert any(x['address'].startswith('module.') for x in m['resources'])
    assert all(t in {r.id for r in rs} for x in m['resources'] for rel in x['relationships'] for t in rel['targets'])


def test_plan_scope_and_privacy():
    _,_,s=load_plan(raw(fixture()));m=s['iac_common_model']
    assert relation(m,'module.compute.aws_instance.a','subnet_id')['targets']==['module.network.aws_subnet.a']
    text=json.dumps(m);assert all(x not in text for x in ('10.0.1.10','sg-abc','NEVER_SHOW_THIS','user_data','vpc-abc'))
    assert s['analysis_restricted'] and m['connectivity_status']=='NOT_EVALUATED'


@pytest.mark.parametrize('mask,state',[('after_unknown','UNKNOWN_AFTER_APPLY'),('after_sensitive','SENSITIVE')])
def test_plan_masks_not_links(mask,state):
    d=direct();change(d,'aws_subnet.a')[mask]={'vpc_id':True}
    _,_,s=load_plan(raw(d));rel=relation(s['iac_common_model'],'aws_subnet.a','vpc_id')
    assert rel['value_status']==state and rel['targets']==[] and rel['evidence']=='NOT_ESTABLISHED'
    assert s['analysis_restricted']


@pytest.mark.parametrize('value',['${aws_vpc.missing.id}', '${aws_subnet.a.id}', '${aws_vpc.main.name}', 'aws_vpc.main.id', 'vpc-SECRET', '${var.secret}', '${aws_vpc.main.id}suffix', None])
def test_bad_links_not_promoted(value):
    rs=[r('aws_vpc.main'),r('aws_subnet.a',vpc_id=value)]
    rel=relation(model(rs),'aws_subnet.a','vpc_id')
    assert rel['targets']==[] and rel['evidence']=='NOT_ESTABLISHED'
    assert 'SECRET' not in repr(rel)


def test_collection_all_or_nothing_and_order():
    rs=[r('aws_security_group.a'),r('aws_security_group.b'),r('aws_instance.a',vpc_security_group_ids=['${aws_security_group.b.id}','${aws_security_group.a.id}'])]
    assert relation(model(rs),'aws_instance.a','vpc_security_group_ids')['targets']==['aws_security_group.a','aws_security_group.b']
    rs[-1].attributes['vpc_security_group_ids'].append('${aws_security_group.missing.id}')
    assert relation(model(rs),'aws_instance.a','vpc_security_group_ids')['targets']==[]


def test_policy_fields_value_free():
    rs=[r('aws_security_group.a',ingress=[{'description':'SECRET','cidr_blocks':['10.0.0.0/8']}],user_data='OTHER')]
    m=model(rs);assert row(m,'aws_security_group.a')['policy_fields']=={'ingress':'HCL_PRESENT_UNVERIFIED','egress':'NOT_PROVIDED'}
    assert all(t not in repr(m) for t in ('SECRET','OTHER','10.0.0.0/8'))


def test_plan_policy_masks():
    d=direct();change(d,'aws_security_group.a')['after_sensitive']={'ingress':True}
    _,_,s=load_plan(raw(d));assert row(s['iac_common_model'],'aws_security_group.a')['policy_fields']['ingress']=='SENSITIVE'


def test_unsupported_and_opaque_omitted():
    rs=[r('aws_vpc.main'),r('aws_other.secret'),r('aws_vpc.cpplan_abc')];rs[-1].name='module.bad["a.b"].aws_vpc.x'
    m=model(rs,'TERRAFORM_PLAN_JSON');assert m['incomplete'] and [x['address'] for x in m['resources']]==['aws_vpc.main']


def test_work_and_target_bound(monkeypatch):
    import backend.iac.common_model as c
    rs=[r('aws_vpc.main'),r('aws_subnet.a',vpc_id='${aws_vpc.main.id}')]
    for name in ('MAX_WORK','MAX_TARGETS'):
        with monkeypatch.context() as p:
            p.setattr(c,name,0);m=model(rs);assert m['incomplete']
            assert not any(rel['targets'] for x in m['resources'] for rel in x['relationships'])


def test_no_mutation_and_deterministic():
    rs=[r('aws_vpc.main'),r('aws_subnet.a',vpc_id='${aws_vpc.main.id}')];before=copy.deepcopy(rs)
    assert model(rs)==model(rs[::-1]) and rs==before


def test_unchanged_session_gate_and_result():
    rs,i,s=load_plan(raw(direct()));app=AnalysisApp(rs,i,s);assert not s['analysis_restricted']
    assert app.analyze(payload(app))['predicted_connectivity']=='REACHABLE'
    assert app.context()['snapshot']['iac_common_model']['connectivity_status']=='NOT_EVALUATED'


def test_real_hcl():
    from backend.iac.upload_snapshot import load_snapshot
    from test_upload_snapshot import entry
    _,_,s=load_snapshot([entry(raw=b'resource "aws_vpc" "a" { cidr_block = "10.0.0.0/16" }\nresource "aws_subnet" "a" { vpc_id = aws_vpc.a.id }')]);assert relation(s['iac_common_model'],'aws_subnet.a','vpc_id')['targets']==['aws_vpc.a']
