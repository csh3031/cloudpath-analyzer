"""Bounded literal predicates and conditional generation, offline development evidence."""
import copy
import pytest
from backend.iac.terraform_parser import _Expression, _MISSING, _Unresolved, resolve_root_documents

@pytest.mark.parametrize("expr,expected", [
    ("true && false",False),("false || true",True),("!false",True),("!!true",True),
    ("true || false && false",True),("(true || false) && false",False),
    ("1 + 2 * 3 == 7",True),("1 + 2 >= 3",True),("3 < 2",False),
    ("3 <= 3",True),("3 > 2",True),("3 != 2",True),
    ('"tcp" == "tcp"',True),('"tcp" != "udp"',True),("true == false",False),
    ("! (1 == 2)",True),("2 * -3 + 7",1),("- -2",2),
    ("8 % 3",2),("8 % 3 * 2",4),("0 % 5",0),
    ("true ? 443 : 80",443),("false ? 443 : 80",80),
    ('true ? "a" : "b"',"a"),("false ? true : false",False),
    ("1 < 2 && 3 > 2 ? 443 : 80",443),
    ("false ? 1 : true ? 2 : 3",2),
    ("true ? (false ? 1 : 2) : 3",2),
    ("[for i in range(6): i if i % 2 == 0]",[0,2,4]),
    ("[for i in range(5): i if i >= 1 && i < 4]",[1,2,3]),
    ("[for i in range(4): i % 2 == 0 ? 443 : 80]",[443,80,443,80]),
    ('{for i in range(3): tostring(i) => i % 2 == 0 ? 443 : 80}',{"0":443,"1":80,"2":443}),
    ("length([for i in range(4):i if i != 1]) == 3",True),
    ("(true ? 1 : 2) + 3",4),
])
def test_literal_predicate(expr,expected):
    actual=_Expression(expr,lambda *_:_MISSING).parse()
    assert type(actual) is type(expected) and actual==expected

@pytest.mark.parametrize("expr",[
    "1 && true","true || 1","!1","true < false",'"a" < "b"',
    "1 == true","[1] == [1]","{a=1} == {a=1}","null == null",
    "5 % 0","-5 % 3","5 % -3","5 % true",
    "1 ? 2 : 3","true ? 1 : false","true ? 1 : local.missing",
    "false ? local.missing : 1","true || local.missing","false && local.missing",
    'true ? "a" : file("a")',"true ? 1 : 2 / 3",
    "true ? [1] : [2]", "true ? 1", "true ? 1 :",
    "9007199254740991 + 1 == 0","1 < 2 < 3",
    'local.masked == "a"','true ? "a" : local.masked',
])
def test_predicates_fail_closed(expr):
    def lookup(scope,key):
        return '${aws_security_group.x.id}' if key=='masked' else _MISSING
    # Integrated A expands exact composite conditional selection. Retain
    # the original test ID and explicitly verify its newly supported result.
    if expr == "true ? [1] : [2]":
        assert _Expression(expr,lookup).parse() == [1]
    else:
        with pytest.raises(_Unresolved):
            _Expression(expr,lookup).parse()

@pytest.mark.parametrize("count",[1,2,3,4,5,8])
def test_root_predicate_generation(count):
    doc={'variable':[{'n':{'default':count}}], 'locals':[{
        'indices':'${[for i in range(var.n): i if i % 2 == 0]}',
        'ports':'${[for i in range(var.n): i % 2 == 0 ? 443 : 80]}',
        'active':'${var.n >= 2 && var.n <= 8}',
    }]}
    before=copy.deepcopy(doc);scope=[]
    resolve_root_documents([doc],_scope_export=scope)
    assert scope[0]('${local.indices}')==list(range(0,count,2))
    assert scope[0]('${local.ports}')==[443 if i%2==0 else 80 for i in range(count)]
    assert scope[0]('${local.active}') is (count>=2)
    assert doc==before
