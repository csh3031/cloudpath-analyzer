import copy
import json
import pytest
from test_cross_input_audit import snap, HCL, PLAN
from test_iac_common_model import r
from backend.iac.cross_input_audit import compare_snapshots

ACL='aws_network_acl.a'
RT='aws_route_table.a'
GW='aws_internet_gateway.a'

def acl(**kw):
    row=dict(rule_no=100,action='allow',protocol='tcp',from_port=80,to_port=80,cidr_block='192.0.2.0/24');row.update(kw)
    return r(ACL,ingress=[row])

def rule(**kw):
    row=dict(network_acl_id='${'+ACL+'.id}',rule_number=100,rule_action='allow',egress=False,protocol=6,from_port=80,to_port=80,cidr_block='192.0.2.0/24');row.update(kw)
    return r('aws_network_acl_rule.a',**row)

def route(**kw):
    row=dict(route_table_id='${'+RT+'.id}',destination_cidr_block='192.0.2.0/24',gateway_id='${'+GW+'.id}');row.update(kw)
    return r('aws_route.a',**row)

def table(**kw):
    row=dict(cidr_block='192.0.2.0/24',gateway_id='${'+GW+'.id}');row.update(kw)
    return r(RT,route=[row])

def compare(left,right,address,field,masks=None):
    a,b=snap(left,HCL),snap(right,PLAN,masks)
    before=copy.deepcopy((a,b)); result=compare_snapshots(a,b)
    assert before==(a,b)
    assert result['effective_policy_equivalence']==result['connectivity']=='NOT_EVALUATED'
    rows=result['other_policy_declarations'];assert '192.0.2.' not in json.dumps(rows)
    return next(x['status'] for x in rows if x['address']==address and x['field']==field)

@pytest.mark.parametrize('changes,expected',[
    ({},'SAME_NORMALIZED_RULES'),({'rule_number':101},'DIFFERENT_NORMALIZED_RULES'),({'rule_action':'deny'},'DIFFERENT_NORMALIZED_RULES'),({'from_port':79},'DIFFERENT_NORMALIZED_RULES'),({'egress':True},'NOT_COMPARABLE'),({'egress':1},'NOT_COMPARABLE'),({'rule_number':True},'NOT_COMPARABLE'),({'network_acl_id':'acl-unknown'},'NOT_COMPARABLE'),({'icmp_type':0},'NOT_COMPARABLE'),({'ipv6_cidr_block':'2001:db8::/32'},'NOT_COMPARABLE'),({'protocol':'icmp'},'NOT_COMPARABLE'),({'cidr_block':'192.0.2.1/24'},'NOT_COMPARABLE'),({'rule_no':100},'NOT_COMPARABLE')])
def test_acl(changes,expected):
    assert compare([acl()],[r(ACL),rule(**changes)],ACL,'ingress')==expected

@pytest.mark.parametrize('changes,expected',[
    ({},'SAME_NORMALIZED_RULES'),({'destination_cidr_block':'198.51.100.0/24'},'DIFFERENT_NORMALIZED_RULES'),({'gateway_id':'igw-unknown'},'NOT_COMPARABLE'),({'route_table_id':'rtb-unknown'},'NOT_COMPARABLE'),({'destination_ipv6_cidr_block':'2001:db8::/32'},'NOT_COMPARABLE'),({'destination_prefix_list_id':'pl-unknown'},'NOT_COMPARABLE'),({'nat_gateway_id':'${aws_nat_gateway.a.id}'},'NOT_COMPARABLE'),({'cidr_block':'192.0.2.0/24'},'NOT_COMPARABLE')])
def test_route(changes,expected):
    assert compare([table(),r(GW)],[r(RT),route(**changes),r(GW)],RT,'route')==expected

@pytest.mark.parametrize('field',['network_acl_id','egress','rule_number','from_port','cidr_block'])
def test_acl_mask(field):
    assert compare([acl()],[r(ACL),rule()],ACL,'ingress',{'aws_network_acl_rule.a':{field:'UNKNOWN'}})=='NOT_COMPARABLE'

@pytest.mark.parametrize('field',['route_table_id','gateway_id','destination_cidr_block'])
def test_route_mask(field):
    assert compare([table(),r(GW)],[r(RT),route(),r(GW)],RT,'route',{'aws_route.a':{field:'SENSITIVE'}})=='NOT_COMPARABLE'

def test_duplicate_rule():
    other=rule();other.id='aws_network_acl_rule.b'
    assert compare([acl()],[r(ACL),rule(),other],ACL,'ingress')=='NOT_COMPARABLE'

def test_duplicate_route():
    other=route();other.id='aws_route.b'
    assert compare([table(),r(GW)],[r(RT),route(),other,r(GW)],RT,'route')=='NOT_COMPARABLE'

def test_mixed_ownership():
    assert compare([acl()],[acl(),rule()],ACL,'ingress')=='NOT_COMPARABLE'

def test_propagation():
    assert compare([table(),r(GW)],[r(RT,propagating_vgws=['vgw-x']),route(),r(GW)],RT,'route')=='NOT_COMPARABLE'

def test_reverse_comparison():
    assert compare([r(ACL),rule()],[acl()],ACL,'ingress')=='SAME_NORMALIZED_RULES'

def test_explicit_empty_not_missing():
    assert compare([r(ACL,ingress=[])],[r(ACL)],ACL,'ingress')=='NOT_COMPARABLE'

def test_egress():
    row=acl().attributes['ingress'];assert compare([r(ACL,egress=row)],[r(ACL),rule(egress=True)],ACL,'egress')=='SAME_NORMALIZED_RULES'

@pytest.mark.parametrize('mask',[False,True])
def test_loader_acl(monkeypatch,mask):
    from test_plan_adapter import row,raw
    from test_upload_snapshot import _h2c_snapshot
    from backend.iac.plan_adapter import load_plan
    h=_h2c_snapshot({'resource':[{'aws_network_acl':{'a':acl().attributes}}]},monkeypatch)
    rows=[row('aws_network_acl','a',{'id':'acl-demo'}),row('aws_network_acl_rule','a',{**rule().attributes,'network_acl_id':'acl-demo','id':'rule-demo'})]
    d=dict(format_version='1.2',complete=True,planned_values={'root_module':{'resources':rows}},resource_changes=[dict(address=x['address'],mode='managed',change={'actions':['no-op'],'after_unknown':{},'after_sensitive':{'rule_number':True} if mask and x['type']=='aws_network_acl_rule' else {}}) for x in rows])
    p=load_plan(raw(d));res=compare_snapshots(h,p)
    assert next(x['status'] for x in res['other_policy_declarations'] if x['address']==ACL and x['field']=='ingress')==('NOT_COMPARABLE' if mask else 'SAME_NORMALIZED_RULES')

@pytest.mark.parametrize('mask',[False,True])
def test_loader_route(monkeypatch,mask):
    from test_plan_adapter import row,raw
    from test_upload_snapshot import _h2c_snapshot
    from backend.iac.plan_adapter import load_plan
    h=_h2c_snapshot({'resource':[{'aws_route_table':{'a':table().attributes}},{'aws_internet_gateway':{'a':{}}}]},monkeypatch)
    rows=[row('aws_route_table','a',{'id':'rtb-demo'}),row('aws_internet_gateway','a',{'id':'igw-demo'}),row('aws_route','a',{**route().attributes,'route_table_id':'rtb-demo','gateway_id':'igw-demo','id':'route-demo'})]
    d=dict(format_version='1.2',complete=True,planned_values={'root_module':{'resources':rows}},resource_changes=[dict(address=x['address'],mode='managed',change={'actions':['no-op'],'after_unknown':{'gateway_id':True} if mask and x['type']=='aws_route' else {},'after_sensitive':{}}) for x in rows])
    p=load_plan(raw(d));res=compare_snapshots(h,p)
    assert next(x['status'] for x in res['other_policy_declarations'] if x['address']==RT and x['field']=='route')==('NOT_COMPARABLE' if mask else 'SAME_NORMALIZED_RULES')
