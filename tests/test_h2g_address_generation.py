"""Address generation and scoped logical selection; offline synthetic contract."""
import copy
import pytest
from backend.iac.terraform_parser import _Expression, _MISSING, _Unresolved, _function, resolve_root_documents
from test_h2g_symbolic_projection import project as symbolic_project, G0, G1, UNKNOWN

@pytest.mark.parametrize('expr,expected',[
 ('cidrhost("10.0.0.0/24",0)','10.0.0.0'),
 ('cidrhost("10.0.0.0/24",10)','10.0.0.10'),
 ('cidrhost("10.0.0.0/24",-2)','10.0.0.254'),
 ('cidrhost("10.0.0.0/24",-256)','10.0.0.0'),
 ('cidrhost("10.0.0.1/32",0)','10.0.0.1'),
 ('cidrhost("::/0",1)','::1'),
 ('cidrhost("2001:db8::/64",-1)','2001:db8::ffff:ffff:ffff:ffff'),
 ('cidrnetmask("10.0.0.0/16")','255.255.0.0'),
 ('cidrnetmask("0.0.0.0/0")','0.0.0.0'),
 ('cidrnetmask("192.0.2.1/32")','255.255.255.255'),
 ('cidrsubnets("10.0.0.0/16",4,4,8,4)',['10.0.0.0/20','10.0.16.0/20','10.0.32.0/24','10.0.48.0/20']),
 ('cidrsubnets("10.0.0.0/24",1,1)',['10.0.0.0/25','10.0.0.128/25']),
 ('cidrsubnets("2001:db8::/48",16,16)',['2001:db8::/64','2001:db8:0:1::/64']),
 ('cidrsubnets("::/0",32)',['::/32']),
 ('cidrhost(cidrsubnets("10.0.0.0/16",8,8)[1],10)','10.0.1.10'),
 ('startswith("private-a","private-")',True),('startswith("a","b")',False),('startswith("","")',True),
 ('endswith("private-a","-a")',True),('endswith("private-a","b")',False),
 ('strcontains("private-a","vate")',True),('strcontains("private-a","missing")',False),
 ('trimprefix("private-a","private-")','a'),('trimprefix("aaa","a")','aa'),('trimprefix("abc","d")','abc'),
 ('trimsuffix("private-a","-a")','private'),('trimsuffix("aaa","a")','aa'),('trimsuffix("abc","")','abc'),
 ('trimspace("  private-a  ")','private-a'),('trimspace("   ")',''),
 ('setproduct(["a","b"],[1,2])',[['a',1],['a',2],['b',1],['b',2]]),
 ('setproduct(["a"],[1],[true,false])',[['a',1,True],['a',1,False]]),
 ('setproduct([1],[])',[]),('setproduct([1,1],[2])',[[1,2],[1,2]]),
 ('matchkeys([10,20,30],["a","b","a"],["a"])',[10,30]),
 ('matchkeys(["a","b"],[1,2],[2,1])',['a','b']),
 ('matchkeys(["a","b"],[true,false],[false])',['b']),
 ('matchkeys([1,2],["a","b"],toset(["b"]))',[2]),
 ('matchkeys([1],["a"],[])',[]),('matchkeys([],[],[])',[]),
 ('[for row in setproduct(["a","b"],[1,2]):join("-",[row[0],tostring(row[1])])]', ['a-1','a-2','b-1','b-2']),
 ('[for n in ["private-a","public-a"]:n if startswith(n,"private-")]', ['private-a']),
])
def test_address_selection_functions(expr,expected):
    actual=_Expression(expr,lambda *_:_MISSING).parse()
    assert type(actual) is type(expected) and actual==expected

@pytest.mark.parametrize('expr',[
 'cidrhost()', 'cidrhost("10.0.0.0/24",256)', 'cidrhost("10.0.0.0/24",-257)',
 'cidrhost("10.0.0.0/24",true)', 'cidrhost("10.0.0.0/24","1")',
 'cidrhost("10.0.0.1/24",1)', 'cidrhost("010.0.0.0/24",1)', 'cidrhost("bad",1)',
 'cidrhost("fe80::%eth0/64",1)', 'cidrhost("10.0.0.0/33",1)', 'cidrhost("10.0.0.0",1)',
 'cidrnetmask("2001:db8::/64")', 'cidrnetmask("10.0.0.0/24",1)',
 'cidrsubnets("10.0.0.0/24")', 'cidrsubnets("10.0.0.0/24",0)',
 'cidrsubnets("10.0.0.0/24",9)', 'cidrsubnets("10.0.0.0/24",1,1,1)',
 'cidrsubnets("10.0.0.0/24",2,1,1)', 'cidrsubnets("2001:db8::/48",33)',
 'cidrsubnets("10.0.0.0/24",true)', 'cidrsubnets("10.0.0.0/24",local.missing)',
 'startswith(1,"a")', 'endswith("a",1)', 'strcontains("a")', 'trimspace("한글")',
 'trimprefix("a",local.missing)', 'trimsuffix("a","b","c")',
 'setproduct([1])', 'setproduct([1],[true,1])','setproduct(toset(["a"]),[1])',
 'setproduct(range(12),range(12))','setproduct([local.missing],[])',
 'matchkeys([1,2],["a"],["a"])', 'matchkeys([1],[true],[1])',
 'matchkeys([1],["a"],"a")','matchkeys([1],[local.missing],[])',
 'matchkeys([local.missing],["a"],[])','matchkeys([[1]],["a"],["a"])',
])
def test_address_selection_restrictions(expr):
    with pytest.raises(_Unresolved): _Expression(expr,lambda *_:_MISSING).parse()

@pytest.mark.parametrize('expr,expected',[
 ('matchkeys(local.chain,["a","b"],["a"])',[G0]),
 ('matchkeys(local.chain,["a","b"],["b"])',[G1]),
 ('matchkeys(local.chain,["a","a"],["a"])',[G0,G1]),
 ('matchkeys(reverse(local.chain),["a","b"],["a"])',[G1]),
 ('matchkeys(local.chain,[1,2],[2])',[G1]),
])
def test_symbolic_selection(expr,expected):
    value,w=symbolic_project(expr);assert not w,w;assert value==expected

@pytest.mark.parametrize('expr',[
 'matchkeys(local.chain,local.chain,["a"])',
 'matchkeys(local.chain,["a","b"],local.chain)',
 'matchkeys(local.chain,["a"],["a"])',
 'matchkeys([local.chain[0],"literal"],["a","b"],["a"])',
 'matchkeys([local.chain[0],local.missing],["a","b"],["a"])',
 'cidrhost(local.chain[0],1)', 'startswith(local.chain[0],"a")',
])
def test_symbolic_restrictions(expr):
    value,w=symbolic_project(expr);assert w;assert value==UNKNOWN

@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('blocked',[False,True])
def test_generated_addresses_and_selection_session(nested,blocked,monkeypatch):
    from test_module_session import project,setup,run,out
    d=project(nested); root=d['main.tf']; root['locals']=[{
      'cidrs':'${cidrsubnets("10.0.0.0/16",8,8,8)}',
      'groups':[out('a','sg'),out('b','sg')],
      'send':'${matchkeys(local.groups,["a","b"],["a"])[0]}',
      'receive':'${matchkeys(local.groups,["a","b"],["b"])[0]}'}]
    root['module'][0]['a'].update(cidr='${local.cidrs[1]}',ip='${cidrhost(local.cidrs[1],10)}')
    root['module'][1]['b'].update(cidr='${local.cidrs[2]}',ip='${cidrhost(local.cidrs[2],20)}')
    root['resource'][1]['aws_vpc_security_group_egress_rule']['send']['security_group_id']='${local.send}'
    recv=root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']
    recv.update(security_group_id='${local.receive}',referenced_security_group_id='${local.'+('receive' if blocked else 'send')+'}')
    before=copy.deepcopy(d); r,i,s=setup(d,monkeypatch);assert d==before;assert not s['analysis_restricted'],s
    assert {x.attributes['private_ip'] for x in r if '.aws_instance.' in x.id}=={'10.0.1.10','10.0.2.20'}
    _,o=run(r,i,s);assert o['predicted_connectivity']==('BLOCKED' if blocked else 'REACHABLE'),o
    if not blocked: assert o['session_trace']['response']['status']=='PASS'

@pytest.mark.parametrize('expr', ['cidrhost(var.secret,1)','cidrsubnets(var.secret,8)','startswith(var.secret,"10")'])
def test_sensitive_address_not_resolved(expr):
    doc={'variable':[{'secret':{'type':'string','sensitive':True,'default':'10.0.0.0/16'}}], 'locals':[{'value':'${'+expr+'}'}]}
    scope=[];resolve_root_documents([doc],_scope_export=scope);assert scope[0]('${local.value}') is _MISSING
