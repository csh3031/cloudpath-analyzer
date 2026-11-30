import copy
import pytest
from backend.iac.plan_adapter import load_plan, UNKNOWN
from backend.iac.resource_address import resource_kind
from backend.analyzer.reference_graph_analyzer import analyze_reference_graph
from test_plan_adapter import fixture, raw
from test_plan_session import fixture as session_fixture, change
from scripts.serve_cloudpath import AnalysisApp
from test_web_analysis import payload


def states(s, address):
    return next(x for x in s['plan_attribute_status'] if x['resource']==address)


def test_common_address_and_edges():
    rs,identity,s=load_plan(raw(fixture()))
    by={r.id:r for r in rs}
    a='module.compute.aws_instance.a'; b='module.network.aws_subnet.a'
    assert resource_kind(a)=='aws_instance' and by[a].attributes['subnet_id']=='${'+b+'.id}'
    assert any(e['source']==a and e['target']==b and not e['packet_traversable'] for e in analyze_reference_graph(rs)['edges'])
    assert s['analysis_restricted'] and identity.startswith('sha256-plan-v2:')

@pytest.mark.parametrize('suffix',['[0]','["dev"]'])
def test_indexed_and_nested_address(suffix):
    d=fixture();root=d['planned_values']['root_module'];child=root['child_modules'][0]
    old=child['resources'][0]['address']; child['address']='module.network'+suffix
    nested=child['address']+'.module.inner'; rr=child.pop('resources')[0];rr['address']=nested+'.aws_subnet.a'+suffix
    child['child_modules']=[{'address':nested,'resources':[rr]}]
    next(x for x in d['resource_changes'] if x['address']==old)['address']=rr['address']
    rs,_,s=load_plan(raw(d));assert any(r.id==rr['address'] for r in rs); assert s['analysis_restricted']

@pytest.mark.parametrize('case',['wrong_scope','wrong_type','wrong_name','duplicate_module'])
def test_bad_address_tree(case):
    d=fixture();children=d['planned_values']['root_module']['child_modules'];r=children[0]['resources'][0]
    if case=='wrong_scope':r['address']='module.other.aws_subnet.a'
    elif case=='wrong_type':r['address']='module.network.aws_vpc.a'
    elif case=='wrong_name':r['address']='module.network.aws_subnet.ab'
    else:children.append(copy.deepcopy(children[0]))
    with pytest.raises(ValueError):load_plan(raw(d))

@pytest.mark.parametrize('mask,expected',[('after_unknown','UNKNOWN_AFTER_APPLY'),('after_sensitive','SENSITIVE')])
def test_mask_state_and_no_native_value(mask,expected):
    d=fixture();a='module.compute.aws_instance.a'; c=next(x['change'] for x in d['resource_changes'] if x['address']==a);c[mask]={'private_ip':True,'id':True}
    rs,_,s=load_plan(raw(d));row=states(s,a)
    assert row['attributes']['private_ip']==expected and row['native_id_status']==expected
    assert next(r for r in rs if r.id==a).attributes['private_ip']==UNKNOWN
    assert '10.0.1.10' not in repr(s) and 'i-abc' not in repr(s) and 'i-abc' not in repr(rs)
    assert s['analysis_restricted']


def test_absent_ip_and_unmapped_reference():
    d=fixture();v=d['planned_values']['root_module']['child_modules'][1]['resources'][0]['values'];del v['private_ip'];v['subnet_id']='subnet-external'
    _,_,s=load_plan(raw(d));a=states(s,'module.compute.aws_instance.a')['attributes'];assert a['private_ip']=='NOT_PROVIDED' and a['subnet_id']=='UNRESOLVED_REFERENCE_OR_VALUE';assert s['analysis_restricted']


def test_duplicate_id_status():
    d=fixture();d['planned_values']['root_module']['resources'][1]['values']['id']='vpc-abc';_,_,s=load_plan(raw(d));assert states(s,'aws_vpc.main')['native_id_status']=='AMBIGUOUS' and states(s,'aws_security_group.a')['native_id_status']=='AMBIGUOUS'


def test_unusual_key_keeps_opaque_restricted():
    d=fixture();r=d['planned_values']['root_module']['child_modules'][0]['resources'][0];old=r['address'];r['address']+='["a.b"]';next(x for x in d['resource_changes'] if x['address']==old)['address']=r['address'];rs,_,s=load_plan(raw(d));assert next(x for x in rs if x.name==r['address']).id.startswith('aws_subnet.cpplan_');assert s['analysis_restricted']


def test_root_indexed_does_not_relax_gate():
    d=session_fixture();r=next(x for x in d['planned_values']['root_module']['resources'] if x['address']=='aws_instance.a');r['address']+='[0]';next(x for x in d['resource_changes'] if x['address']=='aws_instance.a')['address']=r['address'];next(x for x in d['configuration']['root_module']['resources'] if x['address']=='aws_instance.a')['address']=r['address'];rs,_,s=load_plan(raw(d));assert any(x.id=='aws_instance.a[0]' for x in rs) and s['analysis_restricted']


def test_known_plan_session_and_input_immutable():
    d=session_fixture();old=copy.deepcopy(d);a=AnalysisApp(*load_plan(raw(d)));assert a.analyze(payload(a))['predicted_connectivity']=='REACHABLE';assert d==old
    assert states(a.snapshot,'aws_instance.a')['attributes']['private_ip']=='PLANNED_VALUE'


def test_unknown_ip_not_promoted_by_config_hint():
    d=session_fixture();change(d,'aws_instance.a')['after_unknown']={'private_ip':True};a=AnalysisApp(*load_plan(raw(d)));assert a.snapshot['analysis_restricted'];assert states(a.snapshot,'aws_instance.a')['attributes']['private_ip']=='UNKNOWN_AFTER_APPLY';
    with pytest.raises(ValueError,match='restricted'):a.analyze(payload(a))
