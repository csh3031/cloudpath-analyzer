"""H2d.4b: bounded full splat and scoped nested traversal contracts."""
import copy
import pytest
from backend.iac.upload_snapshot import load_snapshot
from test_local_modules import fixture, expand, mod, var, output, resource
from test_module_session import setup, run, out, v, ref, zip_bytes
from test_composite_modules import composite, bridge
from test_repeated_modules import repeated


def list_fixture(expr, mode='count'):
    d=fixture();root=d['main.tf'];net=d['modules/net/main.tf'];compute=d['modules/compute/main.tf']
    net['resource'].append(resource('aws_security_group','g',vpc_id=ref('aws_vpc','main'),**({'count':2} if mode=='count' else {'for_each':{'a':1,'b':2}} if mode=='map' else {})))
    net['output'].append(output('groups',expr))
    root['module'][0]['compute']['groups']=out('net','groups')
    compute['variable'].append(var('groups',type='list(string)'))
    compute['resource'][0]['aws_instance']['web']['vpc_security_group_ids']=v('groups')
    return d


def test_resource_count_splat_order():
    d=list_fixture('${aws_security_group.g[*].id}');before=copy.deepcopy(d)
    r,_,w,_=expand(d);assert not w,w;assert d==before
    assert next(x.attributes['vpc_security_group_ids'] for x in r if x.id=='module.compute.aws_instance.web')==['${module.net.aws_security_group.g[0].id}','${module.net.aws_security_group.g[1].id}']

@pytest.mark.parametrize('mode,expr',[('map','${aws_security_group.g[*].id}'),('fixed','${aws_security_group.g[*].id}'),('count','${aws_security_group.g.*.id}'),('count','${aws_security_group.g[*].id[0]}'),('count','${aws_security_group.g[*].name}'),('count','${aws_security_group.g[*][*].id}'),('count','${aws_security_group.missing[*].id}')])
def test_resource_splat_rejected(mode,expr):
    documents = list_fixture(expr, mode)
    original = copy.deepcopy(documents)
    resources, _, warnings, _ = expand(documents)
    groups = next(x.attributes['vpc_security_group_ids'] for x in resources if x.id=='module.compute.aws_instance.web')
    assert documents == original
    if expr == '${aws_security_group.g.*.id}':
        # Keep the historical test ID and verify the newly supported order.
        assert not warnings
        assert groups == ['${module.net.aws_security_group.g[0].id}', '${module.net.aws_security_group.g[1].id}']
    else:
        assert warnings
        assert groups == '${cloudpath_unresolved.module_value}'

@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('blocked',[False,True])
@pytest.mark.parametrize('tail',['sg','bundle.groups[0]'])
def test_module_splat_session(nested,blocked,tail,monkeypatch):
    d,names=composite(nested,'count');root=d['main.tf']
    # Pass the projected IDs into a third module and use an exact per-rule index.
    root['module'].append(mod('rules','./rules',groups=out('nodes[*]',tail)))
    root['resource']=root['resource'][:1]
    d['rules/main.tf']={'variable':[var('groups',type='list(string)')], 'resource':[
        resource('aws_vpc_security_group_egress_rule','send',security_group_id=v('groups[0]'),ip_protocol='-1',cidr_ipv4='10.0.0.0/16'),
        resource('aws_vpc_security_group_ingress_rule','receive',security_group_id=v('groups[1]'),referenced_security_group_id=v('groups[1]' if blocked else 'groups[0]'),ip_protocol='tcp',from_port=443,to_port=443)]}
    r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']==('BLOCKED' if blocked else 'REACHABLE'),o
    if not blocked:assert o['session_trace']['response']['status']=='PASS'

@pytest.mark.parametrize('expr',['module.nodes[*].missing','module.nodes[*].bundle.groups[9]','module.nodes[*].bundle.groups[*]','module.nodes.*.sg','module.nodes[*].sg[0]','module.nodes[*]'])
def test_bad_module_projection(expr,monkeypatch):
    d,_=composite(False,'count');root=d['main.tf'];root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['security_group_id']='${'+expr+'}'
    r,_,s=setup(d,monkeypatch);assert s['analysis_restricted'],s
    assert next(x.attributes['security_group_id'] for x in r if x.id.endswith('.receive'))=='${cloudpath_unresolved.module_value}'

@pytest.mark.parametrize('mode',['fixed','map','empty','unknown','sensitive'])
def test_no_implicit_module_splat(mode,monkeypatch):
    d,_=composite(False,'map' if mode=='map' else 'fixed' if mode=='fixed' else 'count');root=d['main.tf']
    if mode=='empty': root['module'][0]['nodes']['count']=0
    if mode=='unknown':root['module'][0]['nodes']['count']=v('absent')
    if mode=='sensitive':d['node/main.tf']['output'][0]['sg']['sensitive']=True
    root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['security_group_id']=out('a[*]' if mode=='fixed' else 'nodes[*]','sg')
    r,_,s=setup(d,monkeypatch);assert s['analysis_restricted'],s

@pytest.mark.parametrize('mode',['count','map'])
def test_dynamic_followup_index(mode,monkeypatch):
    d,names=composite(False,mode);root=d['main.tf'];child=d['node/main.tf']
    child['resource'].append(resource('aws_security_group','extra',vpc_id=v('vpc')))
    child['output'][-1]['bundle']['value']['groups']=[ref('aws_security_group'),ref('aws_security_group','extra')]
    root['variable'].append(var('pick',default=[1,0] if mode=='count' else {'a':1,'b':0}))
    spec={'count':2} if mode=='count' else {'for_each':{'a':1,'b':2}}
    selector='count.index' if mode=='count' else 'each.key'
    # Both the module instance and the subsequent index are resource-scoped.
    root['resource'].append(resource('aws_vpc_security_group_ingress_rule','extra',**spec,security_group_id=out('nodes['+selector+']','bundle.groups[var.pick['+selector+']]'),cidr_ipv4='192.0.2.0/24',ip_protocol='tcp',from_port=8443,to_port=8443))
    r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    rows=[x for x in r if x.id.startswith('aws_vpc_security_group_ingress_rule.extra[')]
    assert [x.attributes['security_group_id'] for x in rows]==['${module.'+n+'.aws_security_group.'+g+'.id}' for n,g in zip(names,('extra','x'))]
    _,o=run(r,i,s);assert o['predicted_connectivity']=='REACHABLE'

@pytest.mark.parametrize('index',['var.pick[count.index]','var.absent[count.index]','var.pick[9]','var.pick[-1]'])
def test_nested_invalid_index(index,monkeypatch):
    d,_=composite(False,'count');root=d['main.tf'];root['variable'].append(var('pick',default=[9,9]))
    root['resource'].append(resource('aws_vpc_security_group_ingress_rule','extra',count=2,security_group_id=out('nodes[count.index]','bundle.groups['+index+']'),cidr_ipv4='192.0.2.0/24',ip_protocol='tcp',from_port=8443,to_port=8443))
    r,_,s=setup(d,monkeypatch);assert s['analysis_restricted'],s
    assert all(x.attributes['security_group_id']=='${cloudpath_unresolved.module_value}' for x in r if x.id.startswith('aws_vpc_security_group_ingress_rule.extra['))


def test_symbolic_list_splat_traversal():
    d=bridge();net=d['modules/net/main.tf'];compute=d['modules/compute/main.tf']
    net['output'][0]['bundle']['value']['groups']=[{'group':ref('aws_security_group','g')}]
    compute['resource'][0]['aws_instance']['web']['vpc_security_group_ids']=v('bundle.groups[*].group')
    r,_,w,_=expand(d);assert not w,w
    assert next(x.attributes['vpc_security_group_ids'] for x in r if x.id=='module.compute.aws_instance.web')==['${module.net.aws_security_group.g.id}']


def test_actual_hcl_resource_splat():
    files={'main.tf':'''module "net" { source="./net" }
resource "aws_instance" "x" {
 subnet_id=module.net.subnet
 vpc_security_group_ids=module.net.groups
 private_ip="10.0.1.10"
}''','net/main.tf':'''resource "aws_vpc" "v" { cidr_block="10.0.0.0/16" }
resource "aws_subnet" "s" {
 vpc_id=aws_vpc.v.id
 cidr_block="10.0.1.0/24"
}
resource "aws_security_group" "g" { count=2
 vpc_id=aws_vpc.v.id }
output "groups" { value=aws_security_group.g[*].id }
output "subnet" { value=aws_subnet.s.id }'''}
    r,_,_=load_snapshot([zip_bytes(files)],root='.')
    assert next(x.attributes['vpc_security_group_ids'] for x in r if x.id=='aws_instance.x')==['${module.net.aws_security_group.g[0].id}','${module.net.aws_security_group.g[1].id}']
