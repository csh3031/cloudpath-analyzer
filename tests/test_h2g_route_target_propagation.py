"""Route target and VGW propagation declaration evidence only."""
import pytest
from test_h2g_standalone_policy_comparison import RT, table, route, compare
from test_iac_common_model import r

SAME='SAME_NORMALIZED_RULES'; DIFF='DIFFERENT_NORMALIZED_RULES'; NO='NOT_COMPARABLE'
TARGETS=[('gateway_id','aws_vpn_gateway'),('transit_gateway_id','aws_ec2_transit_gateway'),('vpc_peering_connection_id','aws_vpc_peering_connection'),('vpc_endpoint_id','aws_vpc_endpoint'),('egress_only_gateway_id','aws_egress_only_internet_gateway')]

def ref(a): return '${'+a+'.id}'

@pytest.mark.parametrize('field,kind',TARGETS)
@pytest.mark.parametrize('case,expected',[('same',SAME),('different',DIFF),('missing',NO),('wrong_kind',NO),('masked',NO)])
def test_target(field,kind,case,expected):
    a=kind+'.a'; b=kind+'.b' if case=='different' else a
    extra=[] if case=='missing' else [r(b)]
    if case=='wrong_kind': b='aws_instance.b';extra=[r(b)]
    left=dict(gateway_id=None);right=dict(gateway_id=None)
    if field=='egress_only_gateway_id':
        left.update(cidr_block=None,ipv6_cidr_block='2001:db8::/32');right.update(destination_cidr_block=None,destination_ipv6_cidr_block='2001:db8::/32')
    left[field]=ref(a);right[field]=ref(b)
    masks={'aws_route.a':{field:'SENSITIVE'}} if case=='masked' else None
    assert compare([table(**left),r(a)],[r(RT),route(**right),*extra],RT,'route',masks)==expected

VG='aws_vpn_gateway.a'; VG2='aws_vpn_gateway.b'; PROP='aws_vpn_gateway_route_propagation.a'
def inline(*refs):return r(RT,propagating_vgws=list(refs))
def rule(v=VG,**kw):return r(PROP,**dict({'route_table_id':ref(RT),'vpn_gateway_id':ref(v)},**kw))

@pytest.mark.parametrize('case,expected',[('same',SAME),('different',DIFF),('unknown',NO),('masked',NO),('mixed',NO),('duplicate',NO),('missing',NO),('wrong_kind',NO),('reverse',SAME),('reordered',SAME)])
def test_propagation(case,expected):
    left=[inline(ref(VG)),r(VG)];right=[r(RT),rule(),r(VG)];masks=None
    if case=='different':right=[r(RT),rule(VG2),r(VG2)]
    if case=='unknown':right=[r(RT),rule(route_table_id='unknown'),r(VG)]
    if case=='masked':masks={PROP:{'vpn_gateway_id':'SENSITIVE'}}
    if case=='mixed':right=[inline(ref(VG)),rule(),r(VG)]
    if case=='duplicate':right=[inline(ref(VG),ref(VG)),r(VG)]
    if case=='missing':right=[r(RT),r(VG)]
    if case=='wrong_kind':right=[r(RT),rule('aws_instance.a'),r('aws_instance.a')]
    if case=='reverse':left,right=right,left
    if case=='reordered':left=[inline(ref(VG),ref(VG2)),r(VG),r(VG2)];right=[inline(ref(VG2),ref(VG)),r(VG),r(VG2)]
    assert compare(left,right,RT,'propagating_vgws',masks)==expected

def test_egress_only_ipv4_not_comparable():
    a='aws_egress_only_internet_gateway.a'
    assert compare([table(gateway_id=None,egress_only_gateway_id=ref(a)),r(a)],[r(RT),route(gateway_id=None,egress_only_gateway_id=ref(a)),r(a)],RT,'route')==NO

def test_static_route_not_comparable_with_propagation():
    gw='aws_internet_gateway.a'
    assert compare([table(),r(gw)],[r(RT),route(),rule(),r(gw),r(VG)],RT,'route')==NO

@pytest.mark.parametrize('mask',[False,True])
def test_real_plan_propagation(mask):
    from test_plan_adapter import row,raw
    from test_cross_input_audit import snap,HCL
    from backend.iac.plan_adapter import load_plan
    from backend.iac.cross_input_audit import compare_snapshots
    rows=[row('aws_route_table','a',{'id':'rtb-demo'}),row('aws_vpn_gateway','a',{'id':'vgw-demo'}),row('aws_vpn_gateway_route_propagation','a',{'id':'prop-demo','route_table_id':'rtb-demo','vpn_gateway_id':'vgw-demo'})]
    d=dict(format_version='1.2',complete=True,planned_values={'root_module':{'resources':rows}},resource_changes=[dict(address=x['address'],mode='managed',change={'actions':['no-op'],'after_unknown':{},'after_sensitive':{'vpn_gateway_id':True} if mask and x['type']=='aws_vpn_gateway_route_propagation' else {}}) for x in rows])
    p=load_plan(raw(d)); h=snap([inline(ref(VG)),r(VG)],HCL);result=compare_snapshots(h,p)
    assert p[2]['analysis_restricted'] and result['connectivity']=='NOT_EVALUATED'
    assert next(x['status'] for x in result['other_policy_declarations'] if x['address']==RT and x['field']=='propagating_vgws')==(NO if mask else SAME)
    import json
    assert 'vgw-demo' not in json.dumps(result)

@pytest.mark.parametrize('field,kind',TARGETS)
@pytest.mark.parametrize('mask',[False,True])
def test_real_plan_target(field,kind,mask):
    from test_plan_adapter import row,raw
    from test_cross_input_audit import snap,HCL
    from backend.iac.plan_adapter import load_plan
    from backend.iac.cross_input_audit import compare_snapshots
    address=kind+'.a'
    left=dict(gateway_id=None);right=dict(destination_cidr_block='192.0.2.0/24')
    if field=='egress_only_gateway_id':
        left.update(cidr_block=None,ipv6_cidr_block='2001:db8::/32');right=dict(destination_ipv6_cidr_block='2001:db8::/32')
    left[field]=ref(address);right[field]='target-demo'
    rows=[row('aws_route_table','a',{'id':'rtb-demo'}),row('aws_route','a',{'id':'route-demo','route_table_id':'rtb-demo',**right}),row(kind,'a',{'id':'target-demo'})]
    d=dict(format_version='1.2',complete=True,planned_values={'root_module':{'resources':rows}},resource_changes=[dict(address=x['address'],mode='managed',change={'actions':['no-op'],'after_unknown':{},'after_sensitive':{'id':True} if mask and x['type']==kind else {}}) for x in rows])
    p=load_plan(raw(d)); h=snap([table(**left),r(address)],HCL);result=compare_snapshots(h,p)
    assert p[2]['analysis_restricted'] and result['connectivity']=='NOT_EVALUATED'
    assert next(x['status'] for x in result['other_policy_declarations'] if x['address']==RT and x['field']=='route')==(NO if mask else SAME)

@pytest.mark.parametrize('mode,expected',[('known',SAME),('missing',NO),('masked',NO),('ambiguous',NO)])
def test_real_plan_inline_propagation(mode,expected):
    from test_plan_adapter import row,raw
    from test_cross_input_audit import snap,HCL
    from backend.iac.plan_adapter import load_plan
    from backend.iac.cross_input_audit import compare_snapshots
    attrs={'id':'rtb-demo','propagating_vgws':['vgw-demo']}
    if mode=='missing': attrs.pop('propagating_vgws')
    rows=[row('aws_route_table','a',attrs),row('aws_vpn_gateway','a',{'id':'vgw-demo'})]
    if mode=='ambiguous': rows.append(row('aws_vpn_gateway','b',{'id':'vgw-demo'}))
    d=dict(format_version='1.2',complete=True,planned_values={'root_module':{'resources':rows}},resource_changes=[dict(address=x['address'],mode='managed',change={'actions':['no-op'],'after_unknown':{},'after_sensitive':{'propagating_vgws':True} if mode=='masked' and x['type']=='aws_route_table' else {}}) for x in rows])
    p=load_plan(raw(d)); h=snap([r(RT),rule(),r(VG)],HCL);result=compare_snapshots(h,p)
    assert p[2]['analysis_restricted'] and result['connectivity']=='NOT_EVALUATED'
    assert next(x['status'] for x in result['other_policy_declarations'] if x['address']==RT and x['field']=='propagating_vgws')==expected
    import json
    assert 'vgw-demo' not in json.dumps(result)
