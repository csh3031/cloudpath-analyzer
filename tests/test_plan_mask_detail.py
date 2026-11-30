import copy
import pytest
from backend.iac.plan_adapter import load_plan, UNKNOWN
from backend.iac.plan_detail import masked_paths, MAX_DETAIL_NODES
from test_plan_session import fixture, change, get, raw
from scripts.serve_cloudpath import AnalysisApp
from test_web_analysis import payload


def record(doc, address='aws_security_group.a'):
    resources, identity, snapshot = load_plan(raw(doc))
    return next(x for x in snapshot['plan_attribute_status'] if x['resource']==address), resources, snapshot


def test_nested_mask_keeps_whole_field_restricted():
    d=fixture();change(d,'aws_security_group.a')['after_unknown']={'ingress':[{'cidr_blocks':[True]}]}
    r,rs,s=record(d)
    assert r['mask_detail']=={'paths':[{'path':['ingress',0,'cidr_blocks',0],'status':'UNKNOWN_AFTER_APPLY'}],'detail_incomplete':False}
    assert r['attributes']['ingress']=='UNKNOWN_AFTER_APPLY'
    assert next(x for x in rs if x.id=='aws_security_group.a').attributes['ingress']==UNKNOWN
    assert s['analysis_restricted']

@pytest.mark.parametrize('mask_source',['after_sensitive','sensitive_values'])
def test_sensitive_mask_wins(mask_source):
    d=fixture();change(d,'aws_security_group.a')['after_unknown']={'ingress':[{'cidr_blocks':[True]}]}
    mask={'ingress':[{'cidr_blocks':[True]}]}
    if mask_source=='after_sensitive':change(d,'aws_security_group.a')[mask_source]=mask
    else:next(x for x in d['planned_values']['root_module']['resources'] if x['address']=='aws_security_group.a')[mask_source]=mask
    r,_,_=record(d);assert r['mask_detail']['paths']==[{'path':['ingress',0,'cidr_blocks',0],'status':'SENSITIVE'}]


def test_unknown_parent_sensitive_child():
    d=fixture();c=change(d,'aws_security_group.a');c['after_unknown']={'ingress':True};c['after_sensitive']={'ingress':[{'cidr_blocks':True}]}
    r,_,_=record(d);assert r['mask_detail']['paths']==[{'path':['ingress'],'status':'UNKNOWN_OR_SENSITIVE'}]
    assert r['attributes']['ingress']=='SENSITIVE'


def test_sensitive_parent_unknown_child():
    d=fixture();c=change(d,'aws_security_group.a');c['after_sensitive']={'ingress':True};c['after_unknown']={'ingress':[{'cidr_blocks':True}]}
    r,_,_=record(d);assert r['mask_detail']['paths']==[{'path':['ingress'],'status':'SENSITIVE'}]


def test_unknown_arbitrary_keys_not_exposed():
    d=fixture();change(d,'aws_security_group.a')['after_sensitive']={'ingress':[{'SECRET_KEY':True,'cidr_blocks':True}], 'user_data':True}
    r,rs,s=record(d);assert r['mask_detail']['detail_incomplete'];assert 'SECRET_KEY' not in repr(s);assert 'user_data' not in repr(s);assert s['analysis_restricted']


def test_budget():
    d=fixture();change(d,'aws_security_group.a')['after_unknown']={'ingress':[True]*1000};r,_,s=record(d)
    assert r['mask_detail']['detail_incomplete'];assert len(r['mask_detail']['paths'])<=MAX_DETAIL_NODES;assert s['analysis_restricted']


def test_depth_bound():
    m=True
    for _ in range(15):m=[m]
    d=fixture();change(d,'aws_security_group.a')['after_unknown']={'ingress':m};r,_,s=record(d)
    assert r['mask_detail']['detail_incomplete'];assert s['analysis_restricted']


def test_whole_mask():
    d=fixture();change(d,'aws_instance.a')['after_unknown']=True;r,_,s=record(d,'aws_instance.a')
    assert {'path':['id'],'status':'UNKNOWN_AFTER_APPLY'} in r['mask_detail']['paths'];assert s['analysis_restricted']


def test_unmasked_known_plan_unchanged():
    d=fixture();old=copy.deepcopy(d);a=AnalysisApp(*load_plan(raw(d)))
    assert not a.snapshot['analysis_restricted'];assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE';assert d==old
    assert all(x['mask_detail']=={'paths':[],'detail_incomplete':False} for x in a.snapshot['plan_attribute_status'])


def test_mixed_mask_shape_marked_incomplete():
    out=masked_paths([('ingress',([True],{'cidr_blocks':True},False))],{'cidr_blocks'})
    assert out['detail_incomplete']


def test_mask_metadata_does_not_unlock_session():
    d=fixture();change(d,'aws_instance.a')['after_unknown']={'private_ip':True};a=AnalysisApp(*load_plan(raw(d)))
    assert a.context()['snapshot']['analysis_restricted']
    with pytest.raises(ValueError,match='restricted'):a.analyze(payload(a))

@pytest.mark.parametrize('case',['unknown','absent'])
def test_subnet_envelope_only(case):
    d=fixture()
    if case=='unknown':change(d,'aws_instance.a')['after_unknown']={'private_ip':True}
    else:del get(d,'aws_instance.a')['private_ip']
    rs,_,s=load_plan(raw(d));assert s['analysis_restricted']
    assert s['plan_address_constraints']==[{'resource':'aws_instance.a','attribute':'private_ip',
        'subnet':'aws_subnet.a','vpc':'aws_vpc.main','cidr_envelope':'10.0.1.0/24',
        'source':'TERRAFORM_PLAN_JSON','kind':'SUBNET_ENVELOPE_CANDIDATE',
        'allocation_status':'NOT_EVALUATED','connectivity_status':'NOT_EVALUATED'}]
    assert next(r for r in rs if r.id=='aws_instance.a').attributes.get('private_ip') in (None,UNKNOWN)

@pytest.mark.parametrize('case',['sensitive_ip','unknown_subnet','unknown_cidr','wrong_vpc','outside_vpc','ipv6','unknown_vpc_cidr','known_ip'])
def test_no_domain_without_required_evidence(case):
    d=fixture()
    if case!='known_ip':change(d,'aws_instance.a')['after_unknown']={'private_ip':True}
    if case=='sensitive_ip':change(d,'aws_instance.a')['after_sensitive']={'private_ip':True}
    elif case=='unknown_subnet':change(d,'aws_instance.a')['after_unknown']['subnet_id']=True
    elif case=='unknown_cidr':change(d,'aws_subnet.a')['after_unknown']={'cidr_block':True}
    elif case=='wrong_vpc':get(d,'aws_subnet.a')['vpc_id']='vpc-external'
    elif case=='outside_vpc':get(d,'aws_subnet.a')['cidr_block']='192.168.0.0/24'
    elif case=='ipv6':get(d,'aws_subnet.a')['cidr_block']='2001:db8::/64'
    elif case=='unknown_vpc_cidr':change(d,'aws_vpc.main')['after_unknown']={'cidr_block':True}
    _,_,s=load_plan(raw(d));assert s['plan_address_constraints']==[]

@pytest.mark.parametrize('field',['network_interface','primary_network_interface','network_interface_id'])
def test_unresolved_attachment_excludes_envelope(field):
    d=fixture();change(d,'aws_instance.a')['after_unknown']={'private_ip':True,field:True}
    _,_,s=load_plan(raw(d));assert s['plan_address_constraints']==[]
