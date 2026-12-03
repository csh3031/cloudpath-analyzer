import copy
import json
import pytest
from backend.iac.provider_schema_audit import audit_provider_declarations
from test_h2g_provider_schema_audit import fixture, root, row, table


def setup(mode='list', value=None):
    p,s=fixture()
    block={'attributes':{'port':{'required':True},'id':{'computed':True},'description':{'optional':True}},'block_types':{}}
    table(s)['block']['block_types']={'rule':{'nesting_mode':mode,'block':block}}
    if value is not None:
        row(p)['expressions']['rule']=value
    return p,s,block


@pytest.mark.parametrize('mode,wrap', [('single',lambda r:r),('group',lambda r:r),('list',lambda r:[r]),('set',lambda r:[r]),('map',lambda r:{'key':r})])
def test_visible_block(mode,wrap):
    p,s,_=setup(mode,wrap({'port':{'constant_value':443},'description':{'constant_value':'do-not-export'}}))
    before=copy.deepcopy((p,s)); result=audit_provider_declarations(p,s); r=result['rows'][0]
    assert r['nested_static_evidence']=='NO_VISIBLE_BLOCK_FIELD_ISSUES'
    assert r['schema_comparison']=='TOP_LEVEL_FIELD_NAMES_MATCH'
    assert r['dynamic_completeness']=='NOT_EVIDENCED_BY_CONFIGURATION'
    assert 'do-not-export' not in json.dumps(result)
    assert (p,s)==before and not result['session_admission_changed']


@pytest.mark.parametrize('body,expected', [({},'NESTED_REQUIRED_ATTRIBUTE_NOT_EVIDENCED'),({'port':{'constant_value':443},'typo':{}},'NESTED_UNRECOGNIZED_FIELD'),({'port':{'constant_value':443},'id':{'constant_value':'x'}},'NESTED_COMPUTED_ONLY_FIELD_PRESENT'),({'port':None},'NESTED_EXPRESSION_SHAPE_NOT_EVIDENCED')])
def test_nested_issue(body,expected):
    p,s,_=setup(value=[body]); r=audit_provider_declarations(p,s)['rows'][0]
    assert expected in r['findings'] and r['nested_static_evidence']=='VISIBLE_BLOCK_FIELDS_INCOMPLETE'


@pytest.mark.parametrize('mode,value',[('list',{}),('set',[1]),('single',[]),('map',{'a':1}),('group',1)])
def test_wrong_shape(mode,value):
    p,s,_=setup(mode,value); assert 'NESTED_BLOCK_SHAPE_NOT_EVIDENCED' in audit_provider_declarations(p,s)['rows'][0]['findings']


@pytest.mark.parametrize('value',[None,[]])
def test_missing_or_empty_not_proof(value):
    p,s,_=setup(value=value); out=audit_provider_declarations(p,s)
    r=out['rows'][0]
    assert r['dynamic_completeness']=='NOT_EVIDENCED_BY_CONFIGURATION'
    assert out['dynamic_block_validation']=='NOT_PERFORMED'
    assert out['terraform_validation']=='NOT_PERFORMED'
    assert 'NESTED_BLOCK_SEMANTICS_NOT_CHECKED' in r['findings']


def test_recursive_inactive():
    p,s,b=setup(value=[{'port':{'constant_value':443},'child':[{'wrong':{}}]}]); b['block_types']['child']={'nesting_mode':'list','block':{'attributes':{'required':{'required':True}}}}
    root(p)['module_calls']['unused']['module']['resources'][0]=copy.deepcopy(row(p)); out=audit_provider_declarations(p,s); r=out['rows'][1]
    assert r['activity']=='LITERAL_ZERO_DECLARATION'
    assert 'NESTED_UNRECOGNIZED_FIELD' in r['findings'] and 'NESTED_REQUIRED_ATTRIBUTE_NOT_EVIDENCED' in r['findings']
    assert not out['session_admission_changed']


def test_depth_limit():
    p,s,b=setup(value=[{'port':{'constant_value':443}}]); r=row(p)['expressions']['rule'][0]
    for i in range(14):
        child={'attributes':{},'block_types':{}}; b['block_types']={'child':{'nesting_mode':'single','block':child}}; r['child']={};r=r['child'];b=child
    with pytest.raises(ValueError,match='limit'):audit_provider_declarations(p,s)


def test_invalid_nested_flag():
    p,s,b=setup(value=[{}]);b['attributes']['port']['required']=1
    with pytest.raises(ValueError):audit_provider_declarations(p,s)
