"""H2g bounded symbolic projection; parser-shaped fixtures, not provider evidence."""
import copy
import pytest
from test_module_splat import list_fixture
from test_local_modules import expand
from test_module_session import ref

G0='${module.net.aws_security_group.g[0].id}'
G1='${module.net.aws_security_group.g[1].id}'
UNKNOWN='${cloudpath_unresolved.module_value}'


def project(expr, nested=None):
    d=list_fixture('${'+expr+'}')
    net=d['modules/net/main.tf']
    net['locals']=[{'chain':'${aws_security_group.g[*].id}',
                   'rows':[[ref('aws_security_group','g[0]'),ref('aws_security_group','g[1]')],
                           [ref('aws_security_group','g[1]'),ref('aws_security_group','g[0]')]],
                   'pick':[1,0], 'keys':{'a':ref('aws_security_group','g[0]'),'b':ref('aws_security_group','g[1]')}}]
    if nested is not None: net['locals'][0]['nested']='${'+nested+'}'
    before=copy.deepcopy(d)
    r,_,w,_=expand(d)
    assert d==before
    return next(x.attributes['vpc_security_group_ids'] for x in r if x.id=='module.compute.aws_instance.web'),w


@pytest.mark.parametrize('expr,expected',[
    ('[for i,g in local.chain : local.chain[i + 0]]',[G0,G1]),
    ('[for i,g in local.chain : local.chain[1 - i]]',[G1,G0]),
    ('[for i,g in local.chain : local.chain[(i * 1)]]',[G0,G1]),
    ('[for i,sg in local.chain : aws_security_group.g[1 - i].id]',[G1,G0]),
    ('[for i,g in local.chain : local.chain[local.pick[i + 0]]]',[G1,G0]),
    ('[for i,row in local.rows : row[1 - i]]',[G1,G1]),
    ('[for i,g in local.chain : concat(local.chain,local.chain)[1 - i]]',[G1,G0]),
    ('[for k,g in local.keys : local.keys[k]]',[G0,G1]),
])
def test_compound_symbolic_index(expr,expected):
    value,w=project(expr); assert not w,w; assert value==expected


@pytest.mark.parametrize('nested,expr,expected',[
    ('[for row in local.rows : [for g in row : g]]','local.nested[0]',[G0,G1]),
    ('[for row in local.rows : [for g in row : g]]','local.nested[1]',[G1,G0]),
    ('[for i,row in local.rows : [for j,g in row : row[1 - j]]]','local.nested[0]',[G1,G0]),
    ('[for i,row in local.rows : [for j,g in row : row[i]]]','local.nested[1]',[G0,G0]),
    ('{for i,row in local.rows : "row" => [for g in row : g] if false}','local.nested["row"]',UNKNOWN),
    ('{for k,g in local.keys : k => [for i,x in local.chain : g]}','local.nested["a"]',[G0,G0]),
    ('[for row in local.rows : [for g in row : [for j,x in local.chain : g]]]','local.nested[1][0]',[G1,G1]),
])
def test_nested_symbolic_projection(nested,expr,expected):
    value,w=project(expr,nested); assert value==expected; assert bool(w)==(expected==UNKNOWN)


@pytest.mark.parametrize('expr',[
    '[for i,g in local.chain : local.chain[i + 9]]',
    '[for i,g in local.chain : local.chain[i - 1]]',
    '[for i,g in local.chain : local.chain[i * 9007199254740991]]',
    '[for i,g in local.chain : local.chain[g + 0]]',
    '[for i,g in local.chain : local.chain[g]]',
    '[for i,g in local.chain : local.chain[length(g)]]',
    '[for i,g in local.chain : local.chain[true]]',
    '[for i,g in local.chain : local.chain[local.pick[i + 9]]]',
    '[for i,g in local.chain : local.chain[local.pick[g]]]',
    '[for i,g in local.chain : local.chain[i - 1] if false]',
    '[for k,g in local.keys : local.keys[k + 1]]',
    '[for row in local.rows : [for row in row : row]]',
])
def test_invalid_index_fail_closed(expr):
    value,w=project(expr); assert w; assert value==UNKNOWN


@pytest.mark.parametrize('nested',[
    '[for row in local.rows : [for g in row : g + 1]]',
    '[for row in local.rows : [for g in row : local.chain[9]]]',
    '[for row in local.rows : [for g in row : missing]]',
    '[for row in local.rows : [for g in row : g if missing]]',
    '[for row in local.rows : [for g in row : g if g]]',
    '[for row in local.rows : [for g in row : g if false] trailing]',
    '[for row in local.rows : [for g in row : local.chain[9] if false]]',
])
def test_nested_invalid_entire_projection(nested):
    value,w=project('local.nested[0]',nested); assert w; assert value==UNKNOWN


@pytest.mark.parametrize('blocked',[False,True])
@pytest.mark.parametrize('nested',[False,True])
def test_nested_projection_session(blocked,nested,monkeypatch):
    from test_composite_modules import composite
    from test_module_session import setup,run
    d,names=composite(nested,'count'); root=d['main.tf']
    root['locals']=[{'rows':'${[for item in module.nodes[*].sg : [for x in module.nodes[*].sg : item]]}',
                     'reversed':'${[for i,row in local.rows : local.rows[1 - i][0]]}'}]
    send=root['resource'][1]['aws_vpc_security_group_egress_rule']['send']
    recv=root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']
    send['security_group_id']='${local.reversed[1]}'
    recv['security_group_id']='${local.reversed[0]}'
    recv['referenced_security_group_id']='${local.reversed['+('0' if blocked else '1')+']}'
    before=copy.deepcopy(d);r,i,s=setup(d,monkeypatch);assert d==before
    assert not s['analysis_restricted'],s
    _,o=run(r,i,s); assert o['predicted_connectivity']==('BLOCKED' if blocked else 'REACHABLE'),o
    if not blocked: assert o['session_trace']['response']['status']=='PASS'
