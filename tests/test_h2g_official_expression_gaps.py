"""Bounded corrections for H2g.1j's seven reported expression gaps."""
import copy
import pytest
from backend.iac.terraform_parser import _Expression, _MISSING, _Unresolved, _var_value, resolve_root_documents

@pytest.mark.parametrize('expr,expected', [
    ('lookup({ https = 443 }, "missing", 80)',80),
    ('lookup({"https":443},"https",80)',443),
    ('merge({port=22},{port=443})',{'port':443}),
    ('merge({"port":22,"keep":80},{"port":443})',{'port':443,'keep':80}),
    ('merge({outer={port=22}},{outer={port=443}}).outer.port',443),
    ('[for p in [] : p]',[]),
    ('[for i,p in [] : p]',[]),
    ('[for row in [[443,8443],[22,80]] : [for p in row : p]]',[[443,8443],[22,80]]),
    ('[for i,row in [[443,8443],[22,80]] : [for p in row : p+i]]',[[443,8443],[23,81]]),
    ('[for row in [[]] : [for p in row : p]]',[[]]),
])
def test_new_literal_expression(expr,expected):
    assert _Expression(expr,lambda *_:_MISSING).parse()==expected

@pytest.mark.parametrize('expr',[
    'merge({port=22,port=443})','merge({"port":22,port=443})',
    'merge({a=local.missing},{a=443})','lookup({a=file("no")},"missing",80)',
    '[for p in [] : file("no")]','[for p in [] : missing]',
    '[for p in [] : p if false]', '[for p in [[1]] : [for p in p : p]]',
    '[for a in [1]:[for b in [1]:[for c in [1]:[for d in [1]:[for e in [1]:e]]]]]',
    'merge({__is_block__=true},{})',
])
def test_new_expression_fail_closed(expr):
    with pytest.raises(_Unresolved): _Expression(expr,lambda *_:_MISSING).parse()

@pytest.mark.parametrize('schema,value,expected',[
    ('number','443',443),('number','"443"',443),('number','-1',-1),
    ('object({port=number})',{'port':443,'ignored':True},{'port':443}),
    ('object({port=optional(number,443)})',{'port':None},{'port':443}),
    ('object({child=optional(object({port=optional(number,443)}),{})})',{'child':None},{'child':{'port':443}}),
    ('list(number)',['443','80'],[443,80]),
])
def test_bounded_conversion(schema,value,expected):
    original=copy.deepcopy(value)
    assert _var_value({'type':schema},value)==expected and value==original

@pytest.mark.parametrize('schema,value',[
    ('number','01'),('number','4.43e2'),('number',True),('number','9007199254740992'),
    ('number',None),('object({p=number})',{'p':None}),
    ('object({p=number})',{'p':443,'unused':'${var.secret}'}),
    ('object({p=optional(number,443)})',{'p':'${var.missing}'}),
    ('object({p=optional(number,443)})',{'p':'"null"'}),
    ('object({p=optional(number)})',{}),
])
def test_unknown_or_invalid_not_coerced(schema,value):
    result = _var_value({'type':schema},value)
    if schema == 'object({p=optional(number)})' and value == {}:
        assert result == {'p':None}
    else:
        assert result is _MISSING

def test_sensitive_and_invalid_default_still_blocked():
    assert _var_value({'type':'number','sensitive':True},'443') is _MISSING
    doc={'variable':[{'port':{'type':'number','default':'bad'}}]}
    scope=[];resolve_root_documents([doc],{'port':'443'},_scope_export=scope)
    assert scope[0]('${var.port}') is _MISSING

def test_real_hcl_seven_gap_cases():
    import hcl2
    doc=hcl2.loads('''variable "coerce" { type = number\n default = "443" }
variable "extra" { type = object({port=number})\n default = {port=443,ignored=true} }
variable "null_default" {type = object({port=optional(number,443)})\n default={port=null} }
locals { rows = [[443,8443],[22,80]] }
output "lookup_default" { value = lookup({https=443},"missing",80) }
output "merge_override" { value = merge({port=22},{port=443}) }
output "empty_for" { value = [for p in []:p] }
output "nested_for" { value = [for row in local.rows:[for p in row:p]] }
output "implicit_coercion" { value = var.coerce }
output "object_extra" { value = var.extra.port }
output "explicit_null_default" { value = var.null_default.port }
''')
    from backend.iac.terraform_parser import clean_value
    scope=[];resolve_root_documents([doc],_scope_export=scope)
    outputs={clean_value(k):scope[0](v['value']) for block in doc['output'] for k,v in block.items() if k!='__is_block__'}
    assert outputs=={'lookup_default':80,'merge_override':{'port':443},'empty_for':[], 'nested_for':[[443,8443],[22,80]], 'implicit_coercion':443,'object_extra':443,'explicit_null_default':443}
