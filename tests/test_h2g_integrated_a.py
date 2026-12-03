"""Bounded structural selection and policy linkage, offline synthetic evidence."""
import copy
import pytest
from backend.iac.terraform_parser import _Expression, _MISSING, _Unresolved, _var_value, resolve_root_documents
from test_h2g_symbolic_projection import project as symbolic_project, G0, G1, UNKNOWN
from test_module_session import project, setup, run, out

@pytest.mark.parametrize('expr,expected', [
 ('true ? local.chain : reverse(local.chain)',[G0,G1]),
 ('false ? local.chain : reverse(local.chain)',[G1,G0]),
 ('[true ? local.chain[0] : local.chain[1]]',[G0]),
 ('[false ? local.chain[0] : local.chain[1]]',[G1]),
 ('(true ? local.chain : reverse(local.chain))[0] == "x"',UNKNOWN),
 ('(false ? local.chain : reverse(local.chain))',[G1,G0]),
 ('(true ? {groups=local.chain} : {groups=reverse(local.chain)}).groups',[G0,G1]),
 ('(false ? {groups=local.chain} : {groups=reverse(local.chain)}).groups',[G1,G0]),
 ('[{group=local.chain[0]},{group=local.chain[1]}][*].group',[G0,G1]),
 ('{groups=[local.chain[1],local.chain[0]]}.groups',[G1,G0]),
 ('[true ? false ? local.chain[0] : local.chain[1] : local.chain[0]]',[G1]),
 ('[for i,g in local.chain : g if i == 1]',[G1]),
 ('[for i,g in local.chain : g if i != 1]',[G0]),
 ('[for i,g in local.chain : i == 0 ? g : local.chain[0]]',[G0,G0]),
 ('[for i,g in local.chain : i == 0 ? local.chain[1] : g]',[G1,G1]),
 ('[for i,g in local.chain : local.chain[(i+1)%2]]',[G1,G0]),
 ('[for k,g in local.keys : g if k == "a"]',[G0]),
 ('[for k,g in local.keys : g if k == "b"]',[G1]),
 ('[for row in [{g=local.chain[0],enabled=true},{g=local.chain[1],enabled=false}] : row.g if row.enabled]',[G0]),
 ('true ? local.chain : [local.chain[0]]',UNKNOWN),
 ('true ? local.chain : [local.chain[0],"literal"]',UNKNOWN),
 ('true ? local.chain : local.missing',UNKNOWN),
 ('false ? local.missing : local.chain',UNKNOWN),
 ('true ? local.chain : file("x")',UNKNOWN),
 ('local.chain[0] == local.chain[1] ? local.chain : reverse(local.chain)',UNKNOWN),
 ('(true ? {a=local.chain} : {b=local.chain}).a',UNKNOWN),
 ('{groups=local.chain,groups=reverse(local.chain)}.groups',UNKNOWN),
 ('[for i,g in local.chain : g if g == "x"]',UNKNOWN),
 ('[for i,g in local.chain : i == 0 ? g : local.missing]',UNKNOWN),
 ('[for i,g in local.chain : g if i < 0 && local.missing]',UNKNOWN),
 ('[for i,g in local.chain : local.chain[g%2]]',UNKNOWN),
])
def test_structural_projection(expr,expected):
    value,warnings=symbolic_project(expr)
    assert value==expected, (expr,value,warnings)
    assert bool(warnings)==(expected==UNKNOWN)

@pytest.mark.parametrize('expr,expected',[
 ('true ? [1,2] : [3,4]',[1,2]),
 ('false ? [1,2] : [3,4]',[3,4]),
 ('(false ? {ports=[443,80]} : {ports=[8443,8080]}).ports[0]',8443),
 ('(true ? {a=1,b=true} : {b=false,a=2}).a',1),
 ('[for i in range(3): i==0 ? {port=443} : {port=80}]',[{'port':443},{'port':80},{'port':80}]),
 ('length(true ? [1,2] : [3,4])',2),
])
def test_literal_composite_selection(expr,expected):
    assert _Expression(expr,lambda *_:_MISSING).parse()==expected
    scope=[]; resolve_root_documents([{'locals':[{'selected':'${'+expr+'}'}]}],_scope_export=scope)
    assert scope[0]('${local.selected}')==expected

@pytest.mark.parametrize('expr',[
 'true ? [1] : [1,2]', 'false ? [true] : [1]', 'true ? {a=1} : {b=2}',
 'true ? [1] : [local.missing]', 'false ? [file("x")] : [1]',
 'true ? [1] : ["1"]', 'true ? {a=null} : {a=1}',
])
def test_literal_composite_unknown(expr):
    with pytest.raises(_Unresolved): _Expression(expr,lambda *_:_MISSING).parse()

@pytest.mark.parametrize('spec,raw,expected',[
 ({'type':'number','nullable':False,'default':443},None,443),
 ({'type':'string','nullable':False,'default':'tcp'},None,'tcp'),
 ({'type':'bool','nullable':False,'default':False},None,False),
 ({'type':'list(number)','nullable':False,'default':[443,80]},None,[443,80]),
 ({'type':'object({port=optional(number,443)})','nullable':False,'default':{}},None,{'port':443}),
 ({'type':'number','nullable':False},None,_MISSING),
 ({'type':'number','nullable':False,'default':None},None,_MISSING),
 ({'type':'number','nullable':True,'default':443},None,_MISSING),
 ({'type':'number','nullable':False,'default':443,'sensitive':True},None,_MISSING),
 ({'type':'number','nullable':False,'default':443},'${local.missing}',_MISSING),
 ({'type':'number','nullable':False,'default':443},_MISSING,_MISSING),
 ({'type':'number','nullable':False,'default':'no'},None,_MISSING),
])
def test_nonnullable_explicit_null(spec,raw,expected):
    original=copy.deepcopy(spec)
    result=_var_value(spec,raw)
    assert result is expected if expected is _MISSING else result==expected
    assert spec==original

@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('blocked',[False,True])
@pytest.mark.parametrize('variant',['conditional','object','filter','nested'])
def test_selected_policy_session(nested,blocked,variant,monkeypatch):
    d=project(nested); root=d['main.tf'];root['variable']=[{'blocked':{'type':'bool','default':blocked}}]
    root['locals']=[{'groups':[out('a','sg'),out('b','sg')], 'selected':{
        'conditional':'${var.blocked ? local.groups[1] : local.groups[0]}',
        'object':'${(var.blocked ? {group=local.groups[1]} : {group=local.groups[0]}).group}',
        'filter':'${[for i,g in local.groups : g if i == (var.blocked ? 1 : 0)][0]}',
        'nested':'${var.blocked ? (true ? local.groups[1] : local.groups[0]) : local.groups[0]}',
    }[variant]}]
    row=root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']
    row['referenced_security_group_id']='${local.selected}'
    before=copy.deepcopy(d);r,i,s=setup(d,monkeypatch);assert d==before
    assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']==('BLOCKED' if blocked else 'REACHABLE'),o
    if not blocked: assert o['session_trace']['response']['status']=='PASS'

@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('mode',['sensitive','missing','invalid_branch','id_comparison'])
def test_unresolved_policy_selection_restricts_session(nested,mode,monkeypatch):
    d=project(nested); root=d['main.tf']
    root['variable']=[{'flag':{'type':'bool','default':True,'sensitive':True}}]
    expr={'sensitive':'var.flag ? module.a.sg : module.b.sg',
          'missing':'var.absent ? module.a.sg : module.b.sg',
          'invalid_branch':'true ? module.a.sg : module.b.absent',
          'id_comparison':'module.a.sg == module.b.sg ? module.a.sg : module.b.sg'}[mode]
    root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['referenced_security_group_id']='${'+expr+'}'
    before=copy.deepcopy(d);r,_,s=setup(d,monkeypatch);assert d==before
    assert s['analysis_restricted'],s
    assert next(x.attributes['referenced_security_group_id'] for x in r if x.id.endswith('.receive'))==UNKNOWN

@pytest.mark.parametrize('mode',['root','child'])
@pytest.mark.parametrize('port',[443,8443])
def test_nonnullable_default_policy_integration(mode,port,monkeypatch):
    from test_local_modules import var
    d=project(False); root=d['main.tf']; row=root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']
    if mode=='root':
        # Explicit typed null fallback in root variable override.
        doc={'variable':[var('port',type='number',nullable=False,default=port)],'resource':root['resource']}
        row['from_port']=row['to_port']='${var.port}'
        resolved,_=resolve_root_documents([doc],{'port':None})
        assert resolved[0]['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['from_port']==port
    else:
        # Same input contract crosses a module boundary and reaches a network field.
        child=d['node/main.tf']
        child['variable'].append(var('port',type='number',nullable=False,default=port))
        root['module'][0]['a']['port']=None
        root['module'][1]['b']['port']=None
        child['resource'][5]['aws_network_acl']['x']['ingress'][0].update(protocol='tcp',from_port='${var.port}',to_port='${var.port}')
        before=copy.deepcopy(d);r,_,s=setup(d,monkeypatch);assert d==before
        assert not s['analysis_restricted'],s
        assert {x.attributes['ingress'][0]['from_port'] for x in r if '.aws_network_acl.' in x.id}=={port}
