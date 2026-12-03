"""Bounded collection functions; no provider/runtime identifier evaluation."""
import copy
import pytest
from backend.iac.terraform_parser import _Expression, _MISSING, _Unresolved, resolve_root_documents
from test_h2g_symbolic_projection import project, G0, G1, UNKNOWN

@pytest.mark.parametrize('expr,expected', [
 ('keys({z=1,a=2})',['a','z']), ('keys({})',[]),
 ('keys({z=[1],a=true})',['a','z']),
 ('values({z=1,a=2})',[2,1]), ('values({})',[]),
 ('values({b="y",a="x"})',['x','y']),
 ('sort(["z","a","a"])',['a','a','z']), ('sort([])',[]),
 ('sort(["b","A","a"])',['A','a','b']),
 ('reverse([1,2,3])',[3,2,1]), ('reverse([])',[]),
 ('reverse([true,false])',[False,True]),
 ('distinct([3,1,3,2,1])',[3,1,2]), ('distinct([])',[]),
 ('distinct([true,false,true])',[True,False]),
 ('distinct(["b","a","b"])',['b','a']),
 ('concat([1],[],[2,3])',[1,2,3]), ('concat([])',[]),
 ('concat(["a"],["b"])',['a','b']),
 ('reverse(sort(keys({b=1,a=2})))',['b','a']),
 ('[for k in reverse(keys({a=1,b=2})):k]',['b','a']),
 ('values({a=1,b=2})[1]',2),
])
def test_literal_collection(expr,expected):
    assert _Expression(expr,lambda *_:_MISSING).parse()==expected

@pytest.mark.parametrize('expr', [
 'keys([])', 'keys({a=local.missing})', 'keys({a=file("no")})',
 'keys({a=1}, {})', 'values({a=1,b="2"})', 'values({a=[1]})',
 'sort([2,1])', 'sort(["a",2])', 'sort(["é","a"])',
 'reverse({a=1})', 'reverse([1,true])', 'reverse([[1]])',
 'distinct([true,1])', 'distinct([[1]])', 'distinct([local.missing])',
 'concat()', 'concat([1],[true])', 'concat([1],{a=1})', 'concat([file("no")])',
 'reverse(local.unknown)', 'sort(local.unknown)', 'values(local.unknown)',
])
def test_restricted_collection(expr):
    with pytest.raises(_Unresolved): _Expression(expr,lambda *_:_MISSING).parse()

@pytest.mark.parametrize('expr,value', [
 ('keys(local.x)',{'b':'${var.secret}'}),
 ('reverse(local.x)',['${aws_security_group.g.id}']),
 ('distinct(local.x)',['${aws_security_group.g.id}']),
 ('concat(local.x,local.x)',list(range(65))),
 ('reverse(local.x)',list(range(129))),
])
def test_operand_validation(expr,value):
    original=copy.deepcopy(value)
    with pytest.raises(_Unresolved): _Expression(expr,lambda *_:value).parse()
    assert value==original

@pytest.mark.parametrize('expr,expected',[('reverse(local.chain)',[G1,G0]),('reverse(reverse(local.chain))',[G0,G1])])
def test_symbolic_reverse(expr,expected):
    value,w=project(expr); assert not w,w; assert value==expected

@pytest.mark.parametrize('expr',['sort(local.chain)','distinct(local.chain)','reverse(local.chain)[9]','reverse(local.rows)'])
def test_symbolic_unknown(expr):
    value,w=project(expr); assert w; assert value==UNKNOWN

def test_root_collection_scope():
    doc={'variable':[{'ports':{'type':'list(number)','default':[443,80,443]}}],
         'locals':[{'ports':'${reverse(distinct(var.ports))}'}]}
    original=copy.deepcopy(doc); scope=[];resolve_root_documents([doc],_scope_export=scope)
    assert scope[0]('${local.ports}')==[80,443] and doc==original
