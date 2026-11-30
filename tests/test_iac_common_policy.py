"""H2e.4b: bounded projection parity; no promotion to reachability."""
import copy
import json
import pytest
from backend.iac.common_policy import compare_inline, normalized_inline
from backend.iac.common_model import project_common_model
from backend.iac.plan_adapter import load_plan
from test_iac_common_model import r, row, model
from test_plan_session import fixture, change, raw
from test_upload_snapshot import _h2c_snapshot

H='TERRAFORM_HCL'; P='TERRAFORM_PLAN_JSON'

def sg(**kw):
    return dict(protocol='tcp',from_port=443,to_port=443,cidr_blocks=['10.0.0.0/24'],**kw)

def acl(n=100,action='allow'):
    return dict(rule_no=n,action=action,protocol='tcp',from_port=443,to_port=443,cidr_block='10.0.0.0/24')

def compare(a,b,field='ingress',**kw):
    return compare_inline(a,b,field,left_source=H,right_source=P,right_states={field:'PLANNED_VALUE'},**kw)


def test_sg_split_order_alias_description():
    a=r('aws_security_group.a',ingress=[dict(sg(description='secret'),cidr_blocks=['10.0.0.0/24','10.0.1.0/24'])])
    b=r(a.id,ingress=[dict(sg(),protocol=6,cidr_blocks=['10.0.1.0/24']),sg()])
    assert compare(a,b)=='SAME_NORMALIZED_RULES'
    assert 'secret' not in repr(model([a])) and '10.0.0.0/24' not in repr(model([a]))

@pytest.mark.parametrize('field,value',[('from_port',80),('protocol','udp'),('cidr_blocks',['10.0.1.0/24'])])
def test_sg_difference(field,value):
    a=r('aws_security_group.a',ingress=[sg()]); b=copy.deepcopy(a); b.attributes['ingress'][0][field]=value
    assert compare(a,b)=='DIFFERENT_NORMALIZED_RULES'

@pytest.mark.parametrize('change_rule',[{'self':True},{'security_groups':['${aws_security_group.b.id}']},{'ipv6_cidr_blocks':['::/0']},{'prefix_list_ids':['pl-SECRET']},{'protocol':'icmp'},{'from_port':True},{'cidr_blocks':['${var.cidr}']},{'cidr_blocks':[]},{'cidr_blocks':['10.0.0.2/24']},{'unknown_field':True}])
def test_unsupported_sg(change_rule):
    a=r('aws_security_group.a',ingress=[sg()]); b=r(a.id,ingress=[dict(sg(),**change_rule)])
    assert compare(a,b)=='NOT_COMPARABLE'


def test_acl_order_and_action():
    a=r('aws_network_acl.a',ingress=[acl(100),acl(50,'deny')]);b=r(a.id,ingress=[acl(50,'deny'),acl(100)])
    assert compare(a,b)=='SAME_NORMALIZED_RULES'
    b.attributes['ingress'][0]['action']='allow';assert compare(a,b)=='DIFFERENT_NORMALIZED_RULES'
    b.attributes['ingress'][0]['rule_no']=100;assert compare(a,b)=='NOT_COMPARABLE'


def test_route_typed_targets():
    a=r('aws_route_table.a',route=[{'cidr_block':'0.0.0.0/0','gateway_id':'${aws_internet_gateway.a.id}'}]);b=copy.deepcopy(a)
    kinds={'aws_internet_gateway.a':'aws_internet_gateway'}
    assert compare(a,b,'route',left_kinds=kinds,right_kinds=kinds)=='SAME_NORMALIZED_RULES'
    assert compare(a,b,'route')=='NOT_COMPARABLE'
    b.attributes['route'][0]['nat_gateway_id']='${aws_nat_gateway.a.id}'
    assert compare(a,b,'route',left_kinds=kinds,right_kinds=kinds)=='NOT_COMPARABLE'


def test_duplicate_route_and_limit():
    a=r('aws_route_table.a',route=[{'cidr_block':'10.0.0.0/16','gateway_id':'local'}]*2)
    assert normalized_inline(a,'route',source=H)[0]=='UNSUPPORTED_POLICY'
    a=r('aws_security_group.a',ingress=[sg()]*129)
    assert row(model([a]),a.id)['inline_policy_projection']['ingress']=='LIMIT_EXCEEDED'
    assert model([a])['incomplete']

@pytest.mark.parametrize('state',['SENSITIVE','UNKNOWN_AFTER_APPLY','NOT_PROVIDED','UNRESOLVED_REFERENCE_OR_VALUE'])
def test_mask_no_comparison(state):
    a=r('aws_security_group.a',ingress=[sg()]);assert compare_inline(a,a,'ingress',left_source=H,right_source=P,right_states={'ingress':state})=='NOT_COMPARABLE'


def test_no_address_guess():
    a=r('aws_security_group.a',ingress=[]);b=r('aws_security_group.b',ingress=[])
    assert compare(a,b)=='NOT_COMPARABLE'
    assert compare(a,a)=='SAME_NORMALIZED_RULES'
    assert compare(a,r(a.id))=='NOT_COMPARABLE'


def network():
    return [r('aws_vpc.a',cidr_block='10.0.0.0/16'),r('aws_subnet.a',vpc_id='${aws_vpc.a.id}',cidr_block='10.0.1.0/24'),r('aws_instance.a',subnet_id='${aws_subnet.a.id}')]


def test_common_envelope_parity_and_immutability():
    rs=network();before=copy.deepcopy(rs)
    h=model(rs);p=model(rs,P,[{'resource':x.id,'attributes':{**{k:'PLANNED_VALUE' for k in x.attributes},'private_ip':'UNKNOWN_AFTER_APPLY'}} for x in rs]);a,b=h['address_constraints'][0],p['address_constraints'][0]
    assert a['source']==H and b['source']==P
    assert {k:v for k,v in a.items() if k!='source'}=={k:v for k,v in b.items() if k!='source'}
    assert a['cidr_envelope']=='10.0.1.0/24' and a['connectivity_status']=='NOT_EVALUATED' and rs==before

@pytest.mark.parametrize('index,key,value',[(2,'private_ip','${var.ip}'),(2,'network_interface',[]),(2,'provider','aws.other'),(1,'vpc_id','${aws_vpc.missing.id}'),(1,'cidr_block','192.168.1.0/24'),(0,'cidr_block','${var.cidr}'),(0,'dynamic',[])])
def test_no_hcl_envelope_when_uncertain(index,key,value):
    rs=network();rs[index].attributes[key]=value;assert model(rs)['address_constraints']==[]


def test_plan_and_hcl_adapters(monkeypatch):
    d=fixture();change(d,'aws_instance.a')['after_unknown']={'private_ip':True};_,_,s=load_plan(raw(d))
    assert s['iac_common_model']['address_constraints']==s['plan_address_constraints']
    assert s['analysis_restricted'] and s['iac_common_model']['policy_equivalence']=='NOT_EVALUATED'
    doc={'resource':[{x.id.split('.')[0]:{x.id.split('.')[1]:x.attributes}} for x in network()]}
    _,_,h=_h2c_snapshot(doc,monkeypatch);assert h['iac_common_model']['address_constraints'][0]['source']==H


def test_real_hcl_candidate():
    from backend.iac.upload_snapshot import load_snapshot
    from test_upload_snapshot import entry
    _,_,s=load_snapshot([entry(raw=b'resource "aws_vpc" "a" { cidr_block = "10.0.0.0/16" }\nresource "aws_subnet" "a" {\n vpc_id = aws_vpc.a.id\n cidr_block = "10.0.1.0/24"\n}\nresource "aws_instance" "a" { subnet_id = aws_subnet.a.id }')])
    assert s['iac_common_model']['address_constraints'][0]['cidr_envelope']=='10.0.1.0/24'
