"""Bounded structural collection functions, no external evaluation."""
import copy
import pytest
from backend.iac.terraform_parser import _Expression, _MISSING, _Unresolved, _function, resolve_root_documents

@pytest.mark.parametrize('expr,expected', [
 ('flatten([])', []), ('flatten([[],[]])', []), ('flatten([[1,2],[],[3]])',[1,2,3]),
 ('flatten([[[1]],2,[3,[4]]])',[1,2,3,4]), ('flatten([1,true,"x"])',[1,True,'x']),
 ('flatten([[{x=[1,2]}],[{x=[3]}]])',[{'x':[1,2]},{'x':[3]}]),
 ('flatten([[[[]]]])',[]), ('flatten([[1,2]])[1]',2),
 ('zipmap([],[])',{}), ('zipmap(["a","b"],[1,2])',{'a':1,'b':2}),
 ('zipmap(["a","a"],[1,2])',{'a':2}), ('zipmap(["a"],[true])',{'a':True}),
 ('zipmap(["a","b"],["x","y"]).b','y'),
 ('compact([])',[]), ('compact(["",""])',[]), ('compact(["a","","b"])',['a','b']),
 ('compact([" ","0"])',[' ','0']), ('compact(["a","a"])',['a','a']),
 ('slice([1,2,3],0,3)',[1,2,3]), ('slice([1,2,3],1,2)',[2]),
 ('slice([1,2,3],3,3)',[]), ('slice([],0,0)',[]), ('slice([1,true,"a"],1,3)',[True,'a']),
 ('slice([[1],[2]],0,1)',[[1]]),
 ('chunklist([],2)',[]), ('chunklist([1,2,3],2)',[[1,2],[3]]),
 ('chunklist([1,2,3],1)',[[1],[2],[3]]), ('chunklist([1,2],9)',[[1,2]]),
 ('chunklist([true,false],2)',[[True,False]]),
 ('flatten(chunklist([1,2,3],2))',[1,2,3]),
 ('zipmap(["a","b"],flatten([[1],[2]]))',{'a':1,'b':2}),
 ('[for x in flatten([[1],[2]]):x+1]',[2,3]),
])
def test_collection_shape(expr,expected):
    actual=_Expression(expr,lambda *_:_MISSING).parse()
    assert type(actual) is type(expected) and actual==expected

@pytest.mark.parametrize('expr', [
 'flatten()', 'flatten(1)', 'flatten({a=[1]})', 'flatten(toset(["a"]))',
 'flatten([local.missing])','flatten([toset(["a"])])','zipmap(["a"],[])','zipmap([1],[2])',
 'zipmap(["a","b"],[true,1])','zipmap(["__is_block__"],[1])',
 'zipmap(["a"],[[1]])','zipmap(["a"],toset(["a"]))',
 'compact([null])','compact([1])','compact([true])','compact("a")',
 'slice([1],-1,1)','slice([1],0,2)','slice([1],1,0)','slice([1],false,1)',
 'slice([1],0,"1")','slice(toset(["a"]),0,1)', 'chunklist([1],0)',
 'chunklist([1],-1)','chunklist([1],true)','chunklist([1],"2")',
 'chunklist([[1]],2)','chunklist([1,true],2)','chunklist([1])',
 'slice([1,local.missing],0,1)','zipmap(["a","a"],[local.missing,1])',
])
def test_restricted(expr):
    with pytest.raises(_Unresolved): _Expression(expr,lambda *_:_MISSING).parse()

@pytest.mark.parametrize('name,args', [
 ('flatten',[[list(range(128)),[0]]]), ('flatten',[[[None]]]),
 ('slice',[[1,'${var.secret}'],0,1]), ('compact',[['${var.secret}','']]),
 ('zipmap',[['a','a'],['${var.secret}','safe']]),('chunklist',[[0]*129,2]),
])
def test_limits(name,args):
    old=copy.deepcopy(args)
    with pytest.raises(_Unresolved): _function(name,args)
    assert args==old

def test_scope_and_no_mutation():
    doc={'locals':[{'groups':[[1,2],[3]], 'flat':'${flatten(local.groups)}', 'part':'${slice(local.flat,1,3)}'}]}
    old=copy.deepcopy(doc); scope=[]
    resolve_root_documents([doc],_scope_export=scope)
    assert scope[0]('${local.part}')==[2,3]
    assert doc==old
