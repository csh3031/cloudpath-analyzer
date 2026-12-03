"""Conservative offline declaration defaults, not effective reachability."""
import pytest
from test_h2g_standalone_policy_comparison import ACL, acl, rule, compare
from test_iac_common_model import r

SAME='SAME_NORMALIZED_RULES'
NO='NOT_COMPARABLE'
DIFF='DIFFERENT_NORMALIZED_RULES'

def omit(obj,*keys):
    for k in keys: obj.attributes.pop(k,None)
    return obj

@pytest.mark.parametrize('mode,expected', [('omitted',SAME),('explicit_false',SAME),('explicit_true',NO),('null',NO),('int',NO),('symbolic',NO)])
def test_direction(mode,expected):
    obj=rule()
    if mode=='omitted':omit(obj,'egress')
    elif mode!='explicit_false':obj.attributes['egress']={'explicit_true':True,'null':None,'int':0,'symbolic':'${var.direction}'}[mode]
    assert compare([r(ACL),obj],[acl()],ACL,'ingress')==expected

@pytest.mark.parametrize('state',['missing','SENSITIVE','UNKNOWN_AFTER_APPLY','NOT_PROVIDED'])
def test_plan_direction_not_inferred(state):
    obj=rule(); masks=None
    if state=='missing':omit(obj,'egress')
    else:masks={obj.id:{'egress':state}}
    assert compare([acl()],[r(ACL),obj],ACL,'ingress',masks)==NO

@pytest.mark.parametrize('protocol',[-1,'-1','all','ALL'])
@pytest.mark.parametrize('ports',[(0,0),(12,65),('omit','omit'),('omit',0),(0,'omit')])
def test_standalone_all_hcl(protocol,ports):
    obj=rule(protocol=protocol,from_port=ports[0],to_port=ports[1])
    for key,value in zip(('from_port','to_port'),ports):
        if value=='omit':omit(obj,key)
    assert compare([r(ACL),obj],[acl(protocol=-1,from_port=0,to_port=0)],ACL,'ingress')==SAME

@pytest.mark.parametrize('value',[None,True,-1,65536,'${var.port}',1.5,'0'])
def test_all_rejects_invalid_or_symbolic_operand(value):
    assert compare([r(ACL),rule(protocol='all',from_port=value,to_port=0)],[acl(protocol=-1,from_port=0,to_port=0)],ACL,'ingress')==NO

@pytest.mark.parametrize('mode',['explicit','omitted','masked','unknown'])
def test_plan_all(mode):
    obj=rule(protocol='all',from_port=12,to_port=65); masks=None
    if mode=='omitted':omit(obj,'from_port')
    if mode in ('masked','unknown'):masks={obj.id:{'from_port':'SENSITIVE' if mode=='masked' else 'UNKNOWN_AFTER_APPLY'}}
    assert compare([acl(protocol=-1,from_port=0,to_port=0)],[r(ACL),obj],ACL,'ingress',masks)==(SAME if mode=='explicit' else NO)

@pytest.mark.parametrize('ports,expected',[((0,0),SAME),((1,2),NO),((True,0),NO)])
def test_inline_all(ports,expected):
    assert compare([acl(protocol='all',from_port=ports[0],to_port=ports[1])],[acl(protocol=-1,from_port=0,to_port=0)],ACL,'ingress')==expected

@pytest.mark.parametrize('protocol',['tcp','udp','icmp','icmpv6'])
def test_non_all_does_not_infer_ports(protocol):
    obj=omit(rule(protocol=protocol),'from_port','to_port')
    assert compare([r(ACL),obj],[acl()],ACL,'ingress')==NO

def test_all_difference_preserved():
    assert compare([r(ACL),omit(rule(protocol='all',rule_action='deny'),'egress','from_port','to_port')],[acl(protocol=-1,from_port=0,to_port=0)],ACL,'ingress')==DIFF
