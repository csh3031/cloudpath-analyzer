"""H2d.6 cross-feature integration audit, parser-shaped fixtures only."""
import copy
import pytest
from test_composite_modules import composite
from test_local_modules import mod, var, resource
from test_module_session import setup, run, out
from backend.analyzer.graph_analyzer import analyze_reference_graph


def combined(mode, nested):
    d, names = composite(nested, mode)
    root = d['main.tf']
    root['locals'] = [{'groups': '${module.nodes[*].sg}' if mode == 'count' else [out(n, 'bundle.groups[0]') for n in names],
                       'selected': '${[for g in local.groups : g if true]}',
                       'combined': '${concat(local.selected,local.selected)}'}]
    root['module'].append(mod('unused', './unused', count=0))
    d['unused/main.tf'] = {'module': [mod('leaf', './leaf', count=2, x='fixed')]}
    d['unused/leaf/main.tf'] = {'variable': [var('x', type='string')]}
    root['resource'][1]['aws_vpc_security_group_egress_rule']['send']['security_group_id'] = '${local.combined[0]}'
    recv = root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']
    recv['security_group_id'] = '${local.combined[1]}'
    recv['referenced_security_group_id'] = '${local.combined[2]}'
    return d, names


@pytest.mark.parametrize('mode', ['count','map'])
@pytest.mark.parametrize('nested', [False,True])
@pytest.mark.parametrize('blocked', [False,True])
def test_combined_active_inactive_and_policy(mode,nested,blocked,monkeypatch):
    d,names=combined(mode,nested)
    if blocked:
        d['main.tf']['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['referenced_security_group_id']='${local.combined[3]}'
    before=copy.deepcopy(d)
    r,i,s=setup(d,monkeypatch)
    assert d==before and not s['analysis_restricted'],s
    assert not any(x.id.startswith('module.unused.') for x in r)
    a,o=run(r,i,s)
    prefix=lambda n:'module.'+n+('.module.inner' if nested else '')
    assert {e['resource'] for e in a.endpoints}=={prefix(n)+'.aws_instance.x' for n in names}
    assert o['predicted_connectivity']==('BLOCKED' if blocked else 'REACHABLE'),o
    assert o['forwarding']['route_lookups'][0]['route_table']==prefix(names[0])+'.aws_route_table.x'
    if not blocked:
        assert o['session_trace']['response']['status']=='PASS'
        assert o['session_trace']['response']['forwarding']['route_lookups'][0]['route_table']==prefix(names[1])+'.aws_route_table.x'
    assert all(not e['packet_traversable'] for e in analyze_reference_graph(r)['edges'])


@pytest.mark.parametrize('mode', ['count','map'])
@pytest.mark.parametrize('fault', ['index','inactive_reference','inactive_resource','inactive_remote','inactive_cycle','unknown_local'])
def test_combined_restriction(mode,fault,monkeypatch):
    d,_=combined(mode,True)
    root=d['main.tf']; recv=root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']
    if fault=='index':recv['security_group_id']='${local.combined[99]}'
    elif fault=='inactive_reference':recv['security_group_id']=out('unused[0]','sg')
    elif fault=='inactive_resource':d['unused/leaf/main.tf']['resource']=[resource('aws_vpc','x',cidr_block='10.9.0.0/16')]
    elif fault=='inactive_remote':d['unused/main.tf']['module'][0]['leaf']['source']='https://example.invalid/module'
    elif fault=='inactive_cycle':d['unused/main.tf']['module'][0]['leaf']['source']='./'
    else:root['locals'][0]['combined']='${concat(local.selected,local.missing)}'
    r,_,s=setup(d,monkeypatch)
    assert s['analysis_restricted'],s
    assert s['warnings']
    assert not any(x.id.startswith('module.unused.') for x in r)
