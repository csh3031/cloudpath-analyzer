"""Declaration-only comparison: no AWS calls or admission changes."""
import pytest
from test_h2g_standalone_policy_comparison import ACL, RT, GW, acl, rule, route, table, compare
from test_cross_input_audit import inline, modern, check, snap, HCL, PLAN
from test_iac_common_model import r
from backend.iac.cross_input_audit import compare_snapshots

PL = 'aws_ec2_managed_prefix_list.a'
REF = '${'+PL+'.id}'
V6 = '2001:db8::/32'

@pytest.mark.parametrize('value,expected', [(V6,'SAME_NORMALIZED_RULES'),('2001:0db8:0::/32','SAME_NORMALIZED_RULES'),('2001:db9::/32','DIFFERENT_NORMALIZED_RULES'),('2001:db8::1/32','NOT_COMPARABLE'),('192.0.2.0/24','NOT_COMPARABLE'),('${var.cidr}','NOT_COMPARABLE'),(None,'NOT_COMPARABLE')])
def test_acl_v6(value,expected):
    a=acl(cidr_block=None,ipv6_cidr_block=V6)
    b=rule(cidr_block=None,ipv6_cidr_block=value)
    assert compare([a],[r(ACL),b],ACL,'ingress')==expected

@pytest.mark.parametrize('value,expected', [(V6,'SAME_NORMALIZED_RULES'),('2001:0db8:0::/32','SAME_NORMALIZED_RULES'),('2001:db9::/32','DIFFERENT_NORMALIZED_RULES'),('2001:db8::1/32','NOT_COMPARABLE'),('192.0.2.0/24','NOT_COMPARABLE'),(None,'NOT_COMPARABLE')])
def test_route_v6(value,expected):
    a=table(cidr_block=None,ipv6_cidr_block=V6)
    b=route(destination_cidr_block=None,destination_ipv6_cidr_block=value)
    assert compare([a,r(GW)],[r(RT),b,r(GW)],RT,'route')==expected

@pytest.mark.parametrize('value,extra,expected',[(REF,[PL],'SAME_NORMALIZED_RULES'),('${aws_ec2_managed_prefix_list.b.id}',[PL,'aws_ec2_managed_prefix_list.b'],'DIFFERENT_NORMALIZED_RULES'),('pl-opaque',[PL],'NOT_COMPARABLE'),(REF,[],'NOT_COMPARABLE'),('${aws_vpc.a.id}',[PL,'aws_vpc.a'],'NOT_COMPARABLE')])
def test_route_prefix(value,extra,expected):
    a=table(cidr_block=None,destination_prefix_list_id=REF)
    b=route(destination_cidr_block=None,destination_prefix_list_id=value)
    assert compare([a,r(GW),r(PL)],[r(RT),b,r(GW),*[r(x) for x in extra]],RT,'route')==expected

@pytest.mark.parametrize('value,extra,expected',[(REF,[PL],'SAME_DECLARED_ATOMS'),('${aws_ec2_managed_prefix_list.b.id}',[PL,'aws_ec2_managed_prefix_list.b'],'DIFFERENT_DECLARED_ATOMS'),('pl-opaque',[PL],'NOT_COMPARABLE'),(REF,[],'NOT_COMPARABLE'),('${aws_vpc.a.id}',[PL,'aws_vpc.a'],'NOT_COMPARABLE')])
def test_sg_prefix(value,extra,expected):
    assert check([inline(prefix_list_ids=[REF]),r(PL)],[r('aws_security_group.a'),modern(prefix_list_id=value),*[r(x) for x in extra]])==expected

@pytest.mark.parametrize('field',['destination_ipv6_cidr_block','gateway_id','route_table_id'])
def test_v6_mask(field):
    assert compare([table(cidr_block=None,ipv6_cidr_block=V6),r(GW)],[r(RT),route(destination_cidr_block=None,destination_ipv6_cidr_block=V6),r(GW)],RT,'route',{'aws_route.a':{field:'SENSITIVE'}})=='NOT_COMPARABLE'

def test_prefix_mask():
    assert check([inline(prefix_list_ids=[REF]),r(PL)],[r('aws_security_group.a'),modern(prefix_list_id=REF),r(PL)],{'aws_vpc_security_group_ingress_rule.a':{'prefix_list_id':'SENSITIVE'}})=='NOT_COMPARABLE'

@pytest.mark.parametrize('mask',[False,True])
def test_plan_prefix_resolution(monkeypatch,mask):
    from test_plan_adapter import row,raw
    from test_upload_snapshot import _h2c_snapshot
    from backend.iac.plan_adapter import load_plan
    h=_h2c_snapshot({'resource':[{'aws_route_table':{'a':table(cidr_block=None,destination_prefix_list_id=REF).attributes}},{'aws_ec2_managed_prefix_list':{'a':{}}},{'aws_internet_gateway':{'a':{}}}]},monkeypatch)
    rows=[row('aws_route_table','a',{'id':'rtb-demo'}),row('aws_route','a',{'id':'route-demo','route_table_id':'rtb-demo','destination_prefix_list_id':'pl-demo','gateway_id':'igw-demo'}),row('aws_ec2_managed_prefix_list','a',{'id':'pl-demo'}),row('aws_internet_gateway','a',{'id':'igw-demo'})]
    d=dict(format_version='1.2',complete=True,planned_values={'root_module':{'resources':rows}},resource_changes=[dict(address=x['address'],mode='managed',change={'actions':['no-op'],'after_unknown':{},'after_sensitive':{'id':True} if mask and x['type']=='aws_ec2_managed_prefix_list' else {}}) for x in rows])
    p=load_plan(raw(d));res=compare_snapshots(h,p)
    assert p[2]['analysis_restricted'] and res['connectivity']=='NOT_EVALUATED'
    assert next(x['status'] for x in res['other_policy_declarations'] if x['address']==RT and x['field']=='route')==('NOT_COMPARABLE' if mask else 'SAME_NORMALIZED_RULES')

@pytest.mark.parametrize('mask',[False,True])
def test_plan_sg_prefix_resolution(monkeypatch,mask):
    from test_plan_adapter import row,raw
    from test_upload_snapshot import _h2c_snapshot
    from backend.iac.plan_adapter import load_plan
    h=_h2c_snapshot({'resource':[{'aws_security_group':{'a':inline(prefix_list_ids=[REF]).attributes}},{'aws_ec2_managed_prefix_list':{'a':{}}}]},monkeypatch)
    rows=[row('aws_security_group','a',{'id':'sg-demo'}),row('aws_vpc_security_group_ingress_rule','a',{'id':'sgr-demo','security_group_id':'sg-demo','ip_protocol':'tcp','from_port':443,'to_port':443,'prefix_list_id':'pl-demo'}),row('aws_ec2_managed_prefix_list','a',{'id':'pl-demo'})]
    d=dict(format_version='1.2',complete=True,planned_values={'root_module':{'resources':rows}},resource_changes=[dict(address=x['address'],mode='managed',change={'actions':['no-op'],'after_unknown':{'prefix_list_id':True} if mask and x['type']=='aws_vpc_security_group_ingress_rule' else {},'after_sensitive':{}}) for x in rows])
    p=load_plan(raw(d));res=compare_snapshots(h,p)
    assert p[2]['analysis_restricted'] and res['connectivity']=='NOT_EVALUATED'
    assert next(x['status'] for x in res['sg_declarations'] if x['address']=='aws_security_group.a' and x['direction']=='ingress')==('NOT_COMPARABLE' if mask else 'SAME_DECLARED_ATOMS')

@pytest.mark.parametrize('family',['ipv6','prefix'])
def test_duplicate_extended_route(family):
    kw={'destination_cidr_block':None,'destination_ipv6_cidr_block':V6} if family=='ipv6' else {'destination_cidr_block':None,'destination_prefix_list_id':REF}
    a=table(cidr_block=None,**({'ipv6_cidr_block':V6} if family=='ipv6' else {'destination_prefix_list_id':REF}))
    b=route(**kw);c=route(**kw);c.id='aws_route.b'
    assert compare([a,r(GW),r(PL)],[r(RT),b,c,r(GW),r(PL)],RT,'route')=='NOT_COMPARABLE'

@pytest.mark.parametrize('mask',[False,True])
def test_plan_inline_v6(monkeypatch,mask):
    from test_plan_adapter import row,raw
    from test_upload_snapshot import _h2c_snapshot
    from backend.iac.plan_adapter import load_plan
    a=table(cidr_block=None,ipv6_cidr_block=V6)
    h=_h2c_snapshot({'resource':[{'aws_route_table':{'a':a.attributes}},{'aws_internet_gateway':{'a':{}}}]},monkeypatch)
    rows=[row('aws_route_table','a',{'id':'rtb-demo','route':[{'ipv6_cidr_block':V6,'gateway_id':'igw-demo'}]}),row('aws_internet_gateway','a',{'id':'igw-demo'})]
    d=dict(format_version='1.2',complete=True,planned_values={'root_module':{'resources':rows}},resource_changes=[dict(address=x['address'],mode='managed',change={'actions':['no-op'],'after_unknown':{},'after_sensitive':{'route':[{'ipv6_cidr_block':True}]} if mask and x['type']=='aws_route_table' else {}}) for x in rows])
    p=load_plan(raw(d));res=compare_snapshots(h,p)
    assert res['connectivity']=='NOT_EVALUATED'
    assert next(x['status'] for x in res['other_policy_declarations'] if x['address']==RT and x['field']=='route')==('NOT_COMPARABLE' if mask else 'SAME_NORMALIZED_RULES')

def test_repeated_prefix_reference_exact():
    address='module.net[0].aws_ec2_managed_prefix_list.a["x"]'
    ref='${'+address+'.id}'
    assert check([inline(prefix_list_ids=[ref]),r(address)],[r('aws_security_group.a'),modern(prefix_list_id=ref),r(address)])=='SAME_DECLARED_ATOMS'
    assert check([inline(prefix_list_ids=[ref]),r(address)],[r('aws_security_group.a'),modern(prefix_list_id=ref),r(address.replace('[0]','[1]'))])=='NOT_COMPARABLE'
