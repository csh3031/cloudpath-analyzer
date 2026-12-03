"""Bounded declaration comparison, not packet delivery or provider validation."""
import pytest
from test_h2g_standalone_policy_comparison import ACL, RT, acl, rule, table, route, compare
from test_cross_input_audit import check
from test_iac_common_model import r

SAME='SAME_NORMALIZED_RULES'; DIFF='DIFFERENT_NORMALIZED_RULES'; NO='NOT_COMPARABLE'
SG='aws_security_group.a'; MOD='aws_vpc_security_group_ingress_rule.a'

def icmp_acl(**kw):
    a=dict(protocol='icmp',from_port=0,to_port=0,icmp_type=8,icmp_code=0);a.update(kw);return acl(**a)

def icmp_rule(**kw):
    a=dict(protocol=1,from_port=0,to_port=0,icmp_type=8,icmp_code=0);a.update(kw);return rule(**a)

@pytest.mark.parametrize('change,expected',[
    ({},SAME),({'protocol':'ICMP'},SAME),({'icmp_type':0},DIFF),({'icmp_code':1},DIFF),
    ({'icmp_type':-1,'icmp_code':-1},DIFF),({'icmp_type':-1},NO),({'icmp_type':True},NO),
    ({'icmp_code':256},NO),({'icmp_code':-2},NO),({'icmp_code':None},NO),({'from_port':80},NO),
    ({'protocol':58},NO),({'protocol':'tcp'},NO),({'icmp_type':'8'},NO),
])
def test_acl_icmp(change,expected):
    assert compare([icmp_acl()],[r(ACL),icmp_rule(**change)],ACL,'ingress')==expected

@pytest.mark.parametrize('protocol,expected',[('icmpv6',SAME),(58,SAME),('58',SAME),('icmp',NO)])
def test_acl_icmpv6(protocol,expected):
    a=icmp_acl(protocol='icmpv6',icmp_type=128,cidr_block=None,ipv6_cidr_block='2001:db8::/32')
    b=icmp_rule(protocol=protocol,icmp_type=128,cidr_block=None,ipv6_cidr_block='2001:db8::/32')
    assert compare([a],[r(ACL),b],ACL,'ingress')==expected

@pytest.mark.parametrize('field',['icmp_type','icmp_code','protocol','network_acl_id'])
def test_acl_mask(field):
    assert compare([icmp_acl()],[r(ACL),icmp_rule()],ACL,'ingress',{'aws_network_acl_rule.a':{field:'SENSITIVE'}})==NO

def test_acl_missing_ports():
    b=icmp_rule(); del b.attributes['from_port'];del b.attributes['to_port']
    assert compare([icmp_acl()],[r(ACL),b],ACL,'ingress')==SAME
    b.attributes['to_port']=0
    assert compare([icmp_acl()],[r(ACL),b],ACL,'ingress')==NO

@pytest.mark.parametrize('p,t,c,peer,expected',[
    ('icmp',8,0,'192.0.2.0/24','SAME_DECLARED_ATOMS'),(1,8,0,'192.0.2.0/24','SAME_DECLARED_ATOMS'),
    ('icmp',8,1,'192.0.2.0/24','DIFFERENT_DECLARED_ATOMS'),('icmp',-1,-1,'192.0.2.0/24','DIFFERENT_DECLARED_ATOMS'),
    ('icmp',-1,0,'192.0.2.0/24',NO),('icmp',8,-1,'192.0.2.0/24','DIFFERENT_DECLARED_ATOMS'),
    ('icmp',256,0,'192.0.2.0/24',NO),('icmp',8,True,'192.0.2.0/24',NO),('icmpv6',8,0,'192.0.2.0/24',NO),
])
def test_sg_icmp(p,t,c,peer,expected):
    a=r(SG,ingress=[dict(protocol='icmp',from_port=8,to_port=0,cidr_blocks=['192.0.2.0/24'])])
    b=r(MOD,security_group_id='${'+SG+'.id}',ip_protocol=p,from_port=t,to_port=c,cidr_ipv4=peer)
    assert check([a],[r(SG),b])==expected

@pytest.mark.parametrize('p,expected',[('icmpv6','SAME_DECLARED_ATOMS'),(58,'SAME_DECLARED_ATOMS'),('icmp',NO)])
def test_sg_icmpv6(p,expected):
    a=r(SG,ingress=[dict(protocol='icmpv6',from_port=128,to_port=0,ipv6_cidr_blocks=['2001:db8::/32'])])
    b=r(MOD,security_group_id='${'+SG+'.id}',ip_protocol=p,from_port=128,to_port=0,cidr_ipv6='2001:db8::/32')
    assert check([a],[r(SG),b])==expected

ENI='aws_network_interface.a'; REF='${'+ENI+'.id}'
@pytest.mark.parametrize('value,resources,expected',[
    (REF,[ENI],SAME),('${aws_network_interface.b.id}',['aws_network_interface.b'],DIFF),
    ('eni-opaque',[ENI],NO),(REF,[],NO),('${aws_instance.a.id}',['aws_instance.a'],NO),
])
def test_route_eni(value,resources,expected):
    a=table(gateway_id=None,network_interface_id=REF)
    b=route(gateway_id=None,network_interface_id=value)
    assert compare([a,r(ENI)],[r(RT),b,*[r(x) for x in resources]],RT,'route')==expected

@pytest.mark.parametrize('mask',[False,True])
def test_plan_eni_resolution(monkeypatch,mask):
    from test_plan_adapter import row,raw
    from test_upload_snapshot import _h2c_snapshot
    from backend.iac.plan_adapter import load_plan
    from backend.iac.cross_input_audit import compare_snapshots
    a=table(gateway_id=None,network_interface_id=REF)
    h=_h2c_snapshot({'resource':[{'aws_route_table':{'a':a.attributes}},{'aws_network_interface':{'a':{}}}]},monkeypatch)
    rows=[row('aws_route_table','a',{'id':'rtb-demo'}),row('aws_route','a',{'id':'route-demo','route_table_id':'rtb-demo','destination_cidr_block':'192.0.2.0/24','network_interface_id':'eni-demo'}),row('aws_network_interface','a',{'id':'eni-demo'})]
    d=dict(format_version='1.2',complete=True,planned_values={'root_module':{'resources':rows}},resource_changes=[dict(address=x['address'],mode='managed',change={'actions':['no-op'],'after_unknown':{},'after_sensitive':{'id':True} if mask and x['type']=='aws_network_interface' else {}}) for x in rows])
    p=load_plan(raw(d));res=compare_snapshots(h,p)
    assert res['connectivity']=='NOT_EVALUATED'
    assert next(x['status'] for x in res['other_policy_declarations'] if x['address']==RT and x['field']=='route')==(NO if mask else SAME)
