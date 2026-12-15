"""Contradictory explicit Plan evidence cannot create a static policy or identity."""
import copy
import pytest
from backend.iac.plan_adapter import load_plan, UNKNOWN
from test_plan_session import fixture, get, change, app
from test_plan_adapter import raw
from test_web_analysis import payload


def complete_fixture():
    d=fixture()
    for r in d['planned_values']['root_module']['resources']:
        change(d,r['address'])['after']=copy.deepcopy(r['values'])
    return d

@pytest.mark.parametrize('field,address,value',[
 ('cidr_block','aws_vpc.main','10.1.0.0/16'),
 ('cidr_block','aws_subnet.a','10.0.9.0/24'),
 ('vpc_id','aws_subnet.a','vpc-other'),
 ('subnet_id','aws_instance.a','subnet-b'),
 ('private_ip','aws_instance.a','10.0.1.11'),
 ('vpc_security_group_ids','aws_instance.a',['sg-b']),
 ('ingress','aws_security_group.b',[]),
 ('egress','aws_security_group.a',[]),
 ('ingress','aws_network_acl.b',[]),
 ('egress','aws_network_acl.a',[]),
 ('subnet_ids','aws_network_acl.a',['subnet-b']),
 ('route','aws_route_table.main',[]),
 ('route_table_id','aws_route_table_association.a','rtb-other'),
 ('subnet_id','aws_route_table_association.a','subnet-b'),
])
def test_explicit_conflict(field,address,value):
    d=complete_fixture();change(d,address)['after'][field]=value;before=copy.deepcopy(d)
    rs,_,s=load_plan(raw(d));assert d==before
    r=next(r for r in rs if r.id==address)
    assert r.attributes[field]==UNKNOWN and s['analysis_restricted']
    state=next(p for p in s['plan_attribute_status'] if p['resource']==address)
    assert state['attributes'][field]=='UNRESOLVED_REFERENCE_OR_VALUE'
    assert 'Contradictory planned network attribute evidence' in s['warnings']

@pytest.mark.parametrize('case',['mismatch','missing','null','malformed','bool','duplicate'])
def test_contradictory_identity_not_linked(case):
    d=complete_fixture();c=change(d,'aws_vpc.main')
    if case=='mismatch':c['after']['id']='vpc-conflicting-secret'
    if case=='missing':del c['after']['id']
    if case=='null':c['after']['id']=None
    if case=='malformed':c['after']=[]
    if case=='bool':c['after']['id']=True
    if case=='duplicate':
        c['after']['id']='vpc-conflicting-secret'
        get(d,'aws_security_group.a')['id']='vpc-demo';change(d,'aws_security_group.a')['after']['id']='vpc-demo'
    rs,_,s=load_plan(raw(d));idx={r.id:r for r in rs}
    assert idx['aws_subnet.a'].attributes['vpc_id']==UNKNOWN
    assert s['analysis_restricted'] and 'vpc-conflicting-secret' not in repr((rs,s))
    p=next(p for p in s['plan_attribute_status'] if p['resource']=='aws_vpc.main')
    assert p['native_id_status']=='UNRESOLVED_REFERENCE_OR_VALUE'

@pytest.mark.parametrize('mask,state',[('after_sensitive','SENSITIVE'),('after_unknown','UNKNOWN_AFTER_APPLY')])
def test_mask_precedes_conflict(mask,state):
    d=complete_fixture();c=change(d,'aws_instance.a');c['after']['private_ip']='secret-value';c[mask]={'private_ip':True}
    rs,_,s=load_plan(raw(d));p=next(p for p in s['plan_attribute_status'] if p['resource']=='aws_instance.a')
    assert p['attributes']['private_ip']==state and 'secret-value' not in repr((rs,s))

@pytest.mark.parametrize('case',['exact','legacy_absent','dict_order'])
def test_consistent_static_request_and_response(case):
    d=complete_fixture()
    if case=='legacy_absent':
        for c in d['resource_changes']:del c['change']['after']
    if case=='dict_order':
        c=change(d,'aws_security_group.b');c['after']['ingress'][0]=dict(reversed(list(c['after']['ingress'][0].items())))
    a=app(d);assert not a.snapshot['analysis_restricted'];result=a.analyze(payload(a))
    assert result['predicted_connectivity']=='REACHABLE'

@pytest.mark.parametrize('case',['missing','after_only','malformed','bool_numeric'])
def test_attribute_presence_and_type(case):
    d=complete_fixture();a='aws_security_group.a';c=change(d,a);field='ingress'
    if case=='missing':del c['after'][field]
    if case=='after_only':del get(d,a)[field]
    if case=='malformed':c['after']=False
    if case=='bool_numeric':c['after'][field][0]['from_port']=False
    rs,_,s=load_plan(raw(d));assert next(r for r in rs if r.id==a).attributes[field]==UNKNOWN and s['analysis_restricted']

@pytest.mark.parametrize('address,field,value',[
 ('aws_subnet.a','vpc_id','sg-a'),
 ('aws_instance.a','subnet_id','vpc-demo'),
 ('aws_instance.a','vpc_security_group_ids',['subnet-a']),
 ('aws_network_acl.a','subnet_ids',['sg-a']),
 ('aws_route_table_association.a','route_table_id','subnet-a'),
 ('aws_route_table_association.a','subnet_id','rtb-demo'),
])
def test_wrong_kind_not_projected_as_relationship(address,field,value):
    d=complete_fixture();get(d,address)[field]=value;change(d,address)['after'][field]=copy.deepcopy(value)
    rs,_,s=load_plan(raw(d));v=next(r for r in rs if r.id==address).attributes[field]
    assert v in (UNKNOWN,[UNKNOWN]) and s['analysis_restricted']
    assert 'Planned reference target type mismatch' in s['warnings']
    row=next(r for r in s['iac_common_model']['resources'] if r['address']==address)
    rel=next(r for r in row['relationships'] if r['field']==field)
    assert rel['targets']==[] and rel['evidence']=='NOT_ESTABLISHED'

@pytest.mark.parametrize('field,wrong', [('security_groups',['subnet-a']),('prefix_list_ids',['sg-a'])])
def test_nested_policy_wrong_kind(field,wrong):
    d=complete_fixture();a='aws_security_group.a';get(d,a)['ingress'][0][field]=wrong
    change(d,a)['after']['ingress']=copy.deepcopy(get(d,a)['ingress'])
    rs,_,s=load_plan(raw(d));assert next(r for r in rs if r.id==a).attributes['ingress'][0][field]==[UNKNOWN]
    assert s['analysis_restricted'] and 'Planned reference target type mismatch' in s['warnings']
