"""Bounded instance-generation and predicate functions, synthetic expressions."""
import copy
import pytest
from backend.iac.terraform_parser import _Expression, _MISSING, _Unresolved, _function, resolve_root_documents

@pytest.mark.parametrize('expr,expected', [
 ('range(0)', []), ('range(4)', [0,1,2,3]), ('range(2,5)',[2,3,4]),
 ('range(5,2)',[5,4,3]), ('range(0,-3)',[0,-1,-2]), ('range(0,6,2)',[0,2,4]),
 ('range(6,0,-2)',[6,4,2]), ('range(2,2)',[]), ('range(128)',list(range(128))),
 ('contains([1,2],2)',True), ('contains([true],1)',False), ('contains([1],true)',False),
 ('contains([],1)',False), ('contains(toset(["a","b"]),"b")',True),
 ('index(["a","b","a"],"a")',0), ('index([1,2,3],3)',2), ('index([true,1],1)',1),
 ('element(["a","b"],3)','b'), ('element([443],100)',443),
 ('setunion(["a","b"],["b","c"])',frozenset('abc')),
 ('setunion([],[])',frozenset()), ('setunion(["a"],["b"],["c"])',frozenset('abc')),
 ('setintersection(["a","b"],["b","c"])',frozenset('b')),
 ('setintersection(["a"],[])',frozenset()), ('setsubtract(["a","b"],["b"])',frozenset('a')),
 ('alltrue([])',True), ('alltrue([true,"true"])',True), ('alltrue([true,false])',False),
 ('anytrue([])',False), ('anytrue([false,"true"])',True), ('anytrue([false,"false"])',False),
 ('join("-",["a","b"])','a-b'), ('join("",[])',''), ('join("",["a","b"])','ab'),
 ('split(",","a,,b,")',['a','','b','']), ('split(",","")',['']),
 ('lower("TCP")','tcp'), ('upper("abc")','ABC'), ('min(3,-1,2)',-1), ('max(3,-1,2)',3),
 ('sum([1,-2,3])',2), ('sum([0])',0),
 ('[for i in range(4):i+1 if contains([1,3],i)]',[2,4]),
 ('[for i in range(3):element([443,8443],i)]',[443,8443,443]),
 ('[for k in setsubtract(["a","b"],["b"]):upper(k)]',['A']),
 ('alltrue([for i in range(2):contains([0,1],i)])',True),
 ('join("-",[for i in range(3):tostring(i)])','0-1-2'),
 ('sum([for i in range(4):i*2])',12),
])
def test_generation_functions(expr,expected):
    result=_Expression(expr,lambda *_:_MISSING).parse()
    assert type(result) is type(expected) and result==expected

@pytest.mark.parametrize('expr',[
 'range()', 'range(129)', 'range(0,4,0)', 'range(0,4,-1)', 'range(4,0,1)', 'range(true)',
 'range("4")','range(0,1,1,1)','range(9007199254740991)', 'range(local.missing)',
 'contains({a=1},1)', 'contains([local.missing],1)', 'contains([[1]],[1])','contains([1],local.missing)',
 'index([1],2)','index(toset(["a"]),"a")','index([1],true)',
 'element([],1)','element([1],-1)','element([1],true)','element([local.missing,1],1)',
 'setunion()','setunion([1],[2])','setunion(["a"],[local.missing])','setsubtract(["a"])',
 'setintersection({a=1},["a"])','alltrue([1])','alltrue(["TRUE"])','anytrue([true,local.missing])',
 'anytrue([null])','join("-",[1])','join("-",["a",local.missing])','split("","abc")',
 'split(1,"abc")','lower(1)','upper("é")','min()','max(true,1)','sum([])','sum([true])',
 'sum([9007199254740991,1])','sum([local.missing])', 'contains([1],1,1)',
 'alltrue([for i in range(3):contains([0,1],local.missing)])',
])
def test_generation_restrictions(expr):
    with pytest.raises(_Unresolved): _Expression(expr,lambda *_:_MISSING).parse()

@pytest.mark.parametrize('name,args',[
 ('setunion',[[str(i) for i in range(128)],['extra']]),
 ('join',['-', ['x'*128]*3]), ('split',[',', ','*128]),
 ('contains',[['${aws_security_group.x.id}'],'literal']),
 ('element',[['${var.unknown}','safe'],1]),
 ('alltrue',[[True,'${var.unknown}']]), ('range',[2**53]),
])
def test_no_guess_and_limits(name,args):
    original=copy.deepcopy(args)
    with pytest.raises(_Unresolved): _function(name,args)
    assert original==args

@pytest.mark.parametrize('limit',[1,2,3,4])
def test_composed_root_scope(limit):
    doc={'variable':[{'n':{'default':limit}}], 'locals':[{'indices':'${range(var.n)}',
      'ports':'${[for i in local.indices : element([443,8443],i)]}',
      'allowed':'${alltrue([for p in local.ports : contains([443,8443],p)])}',
      'name':'${join("-",[for i in local.indices:tostring(i)])}'}]}
    old=copy.deepcopy(doc);scope=[];resolve_root_documents([doc],_scope_export=scope)
    assert scope[0]('${local.ports}')==[443 if i%2==0 else 8443 for i in range(limit)]
    assert scope[0]('${local.allowed}') is True
    assert scope[0]('${local.name}')=='-'.join(map(str,range(limit)))
    assert doc==old

from test_h2g_symbolic_projection import project, G0, G1, UNKNOWN

@pytest.mark.parametrize('expr,expected',[
 ('flatten(local.rows)',[G0,G1,G1,G0]),
 ('slice(local.chain,0,1)',[G0]), ('slice(local.chain,1,2)',[G1]),
 ('slice(flatten(local.rows),1,3)',[G1,G1]),
 ('chunklist(local.chain,1)[0]',[G0]), ('chunklist(local.chain,1)[1]',[G1]),
 ('chunklist(flatten(local.rows),2)[1]',[G1,G0]),
 ('element(local.rows,3)',[G1,G0]),
 ('values(zipmap(["a","b"],local.chain))',[G0,G1]),
 ('values(zipmap(["a","a"],local.chain))',[G1]),
])
def test_symbolic_structural_functions(expr,expected):
    value,w=project(expr);assert not w,w;assert value==expected

@pytest.mark.parametrize('expr',[
 'slice(local.chain,0,9)','slice(local.chain,0,local.chain[0])',
 'chunklist(local.chain,0)','chunklist(local.chain,local.chain[0])',
 'element(local.chain,local.chain[0])','element(local.chain,-1)',
 'zipmap(local.chain,["a","b"])','zipmap(["a"],local.chain)',
 'flatten(local.missing)','slice([local.missing,local.chain[0]],1,2)',
 'contains(local.chain,local.chain[0])','join("-",local.chain)',
])
def test_symbolic_stays_unresolved(expr):
    value,w=project(expr);assert w;assert value==UNKNOWN

@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('blocked',[False,True])
def test_symbolic_generation_session(nested,blocked,monkeypatch):
    from test_composite_modules import composite
    from test_module_session import setup,run,out
    d,names=composite(nested,'count');root=d['main.tf']
    root['locals']=[{'rows':[out(n,'bundle.groups') for n in names],
      'groups':'${flatten(local.rows)}', 'chosen':'${zipmap(["a","b"],local.groups)}'}]
    send=root['resource'][1]['aws_vpc_security_group_egress_rule']['send'];recv=root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']
    send['security_group_id']='${local.chosen.a}'
    recv['security_group_id']='${element(local.groups,1)}'
    recv['referenced_security_group_id']='${local.chosen.'+('b' if blocked else 'a')+'}'
    before=copy.deepcopy(d);r,i,s=setup(d,monkeypatch);assert d==before;assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']==('BLOCKED' if blocked else 'REACHABLE'),o
    if not blocked: assert o['session_trace']['response']['status']=='PASS'
