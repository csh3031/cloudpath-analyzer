"""Bounded explicit conversions; unsupported forms stay unresolved."""
import copy
import pytest
from backend.iac.terraform_parser import _Expression, _MISSING, _Unresolved, resolve_root_documents
from test_h2g_symbolic_projection import project, UNKNOWN

@pytest.mark.parametrize('expr,expected', [
    ('tostring("x")','x'), ('tostring(0)','0'), ('tostring(-42)','-42'),
    ('tostring(true)','true'), ('tostring(false)','false'),
    ('tonumber("443")',443), ('tonumber("-443")',-443), ('tonumber("0")',0),
    ('tonumber(443)',443), ('tonumber("9007199254740991")',9007199254740991),
    ('tobool(true)',True), ('tobool(false)',False),
    ('tobool("true")',True), ('tobool("false")',False),
    ('tolist([])',[]), ('tolist([1,2])',[1,2]), ('tolist([true,false])',[True,False]),
    ('tolist(["a",3,true])',['a','3','true']), ('tolist(["a","b"])',['a','b']),
    ('tomap({})',{}), ('tomap({a=1,b=2})',{'a':1,'b':2}),
    ('tomap({a=true,b=false})',{'a':True,'b':False}),
    ('tomap({a="x",b=true,c=3})',{'a':'x','b':'true','c':'3'}),
    ('tonumber(tostring(443))',443), ('tobool(tostring(false))',False),
    ('tolist(["80",443])[1]','443'), ('tomap({a=1,b="2"}).a','1'),
    ('[for p in tolist(["80",443]):tonumber(p)]',[80,443]),
    ('sort(tolist(["b",2,"a"]))',['2','a','b']),
])
def test_explicit_conversion(expr,expected):
    actual=_Expression(expr,lambda *_:_MISSING).parse()
    assert type(actual) is type(expected) and actual==expected
    if isinstance(expected,(list,dict)):
        a=actual if isinstance(actual,list) else actual.values()
        b=expected if isinstance(expected,list) else expected.values()
        assert list(map(type,a))==list(map(type,b))

@pytest.mark.parametrize('expr', [
    'tostring()', 'tostring(1,2)', 'tostring([])', 'tostring(null)', 'tostring({a=1})',
    'tonumber(true)', 'tonumber("01")', 'tonumber("+1")', 'tonumber("-0")',
    'tonumber("1.5")', 'tonumber("1e3")', 'tonumber(" 1")', 'tonumber("9007199254740992")',
    'tonumber("-9007199254740992")', 'tonumber("abc")', 'tonumber("١")',
    'tobool(1)', 'tobool("TRUE")', 'tobool("1")', 'tobool("False")',
    'tolist({a=1})', 'tolist(toset(["a","b"]))', 'tolist([[1]])', 'tolist([true,1])',
    'tomap([1])', 'tomap({a=[1]})', 'tomap({a=true,b=1})',
    'tostring(local.missing)', 'tonumber(file("no"))', 'tolist([local.missing])',
])
def test_restricted_conversion(expr):
    with pytest.raises(_Unresolved): _Expression(expr,lambda *_:_MISSING).parse()

@pytest.mark.parametrize('expr,value', [
    ('tostring(local.x)',1.5), ('tonumber(local.x)',float('inf')),
    ('tostring(local.x)',2**53), ('tolist(local.x)',list(range(129))),
    ('tomap(local.x)',{'a':'${var.secret}'}), ('tolist(local.x)',[None]),
    ('tostring(local.x)','${aws_security_group.g.id}'),
])
def test_conversion_operand_limits(expr,value):
    original=copy.deepcopy(value)
    with pytest.raises(_Unresolved): _Expression(expr,lambda *_:value).parse()
    assert value==original

@pytest.mark.parametrize('expr',['tostring(local.chain[0])','tolist(local.chain)','tonumber(local.chain[0])'])
def test_symbolic_conversion_unresolved(expr):
    value,w=project(expr); assert w and value==UNKNOWN

def test_root_explicit_conversion_scope():
    doc={'variable':[{'port':{'type':'string','default':'443'}}],
         'locals':[{'port':'${tonumber(var.port)}','enabled':'${tobool("true")}'}]}
    original=copy.deepcopy(doc); scope=[]
    resolve_root_documents([doc],_scope_export=scope)
    assert scope[0]('${local.port}')==443 and scope[0]('${local.enabled}') is True
    assert doc==original

def test_sensitive_root_conversion_scope():
    doc={'variable':[{'secret':{'type':'string','default':'443','sensitive':True}}],
         'locals':[{'port':'${tonumber(var.secret)}'}]}
    scope=[]; resolve_root_documents([doc],_scope_export=scope)
    assert scope[0]('${local.port}') is _MISSING
