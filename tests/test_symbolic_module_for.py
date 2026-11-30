"""Bounded symbolic collection projections; preserve exact identity and fail closed."""
import copy
import pytest
from backend.iac.upload_snapshot import load_snapshot
from test_local_modules import expand, mod, var, output, resource
from test_module_session import setup, run, out, v, ref, zip_bytes
from test_composite_modules import composite, bridge
from test_module_splat import list_fixture

@pytest.mark.parametrize('expr',[
    '${[for g in aws_security_group.g[*].id : g]}',
    '${[for i, g in aws_security_group.g[*].id : g]}',
    '${[for g in aws_security_group.g[*].id : g if true]}',
    '${[for i,g in aws_security_group.g[*].id : g if true]}',
])
def test_resource_projection(expr):
    d=list_fixture(expr); before=copy.deepcopy(d)
    r,_,w,_=expand(d);assert not w,w;assert d==before
    assert next(x.attributes['vpc_security_group_ids'] for x in r if x.id=='module.compute.aws_instance.web')==['${module.net.aws_security_group.g[0].id}','${module.net.aws_security_group.g[1].id}']

@pytest.mark.parametrize('expr,selector',[
    ('${{for k,g in var.bundle.groups : "selected" => g}}','selected'),
    ('${{for k,g in var.bundle.groups : "selected" => g if true}}','selected'),
])
def test_symbolic_object_output(expr,selector):
    d=bridge();compute=d['modules/compute/main.tf'];compute['output']=[output('chosen',expr)]
    d['main.tf']['module'].append(mod('consumer','./consumer',group=out('compute','chosen.'+selector)))
    d['consumer/main.tf']={'variable':[var('group',type='string')],'resource':[resource('aws_vpc_security_group_egress_rule','r',security_group_id=v('group'),ip_protocol='-1',cidr_ipv4='10.0.0.0/16')]}
    r,_,w,_=expand(d);assert not w,w
    assert next(x.attributes['security_group_id'] for x in r if x.id=='module.consumer.aws_vpc_security_group_egress_rule.r')=='${module.net.aws_security_group.g.id}'

@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('blocked',[False,True])
@pytest.mark.parametrize('mode',['list','map'])
def test_module_projection_session(nested,blocked,mode,monkeypatch):
    d,_=composite(nested,'count');root=d['main.tf'];root['resource']=root['resource'][:1]
    expr='${[for g in module.nodes[*].sg : g]}' if mode=='list' else '${{for k,g in module.nodes[*].sg : lookup(var.keys,k,"unused") => g}}'
    # Map projection with literal string keys and symbolic values via a child
    # map input instead of implicit integer-to-string conversion.
    if mode=='map':
        root['module'].append(mod('bridge','./bridge',groups={'a':out('nodes[0]','sg'),'b':out('nodes[1]','sg')}))
        d['bridge/main.tf']={'variable':[var('groups',type='map(string)')],'output':[output('groups','${{for k,g in var.groups : k => g}}')]}
        expr=out('bridge','groups')
    root['module'].append(mod('rules','./rules',groups=expr))
    first,second=('groups[0]','groups[1]') if mode=='list' else ('groups.a','groups.b')
    d['rules/main.tf']={'variable':[var('groups',type=mode+'(string)')],'resource':[
        resource('aws_vpc_security_group_egress_rule','send',security_group_id=v(first),ip_protocol='-1',cidr_ipv4='10.0.0.0/16'),
        resource('aws_vpc_security_group_ingress_rule','receive',security_group_id=v(second),referenced_security_group_id=v(second if blocked else first),ip_protocol='tcp',from_port=443,to_port=443)]}
    r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']==('BLOCKED' if blocked else 'REACHABLE'),o
    if not blocked:assert o['session_trace']['response']['status']=='PASS'

@pytest.mark.parametrize('expr',[
    '${[for g in aws_security_group.g[*].id : g[0]]}',
    '${[for g in aws_security_group.g[*].id : g+1]}',
    '${[for g in aws_security_group.g[*].id : g if g]}',
    '${[for g in aws_security_group.g[*].id : missing]}',
    '${[for g in aws_security_group.g[*].id : g if var.missing]}',
    '${[for g in aws_security_group.g[*].id : missing if false]}',
    '${[for g in aws_security_group.g[*].id : g[*]]}',
    '${[for g in aws_security_group.g[*].id : [for x in g : x]]}',
    '${[for var in aws_security_group.g[*].id : var]}',
    '${[for k,k in aws_security_group.g[*].id : k]}',
    '${{for g in aws_security_group.g[*].id : "same" => g}}',
    '${{for g in aws_security_group.g[*].id : g => g}}',
    '${{for g in aws_security_group.g[*].id : "__is_block__" => g}}',
    '${[for g in aws_security_group.g[*].id : "${module.net.aws_security_group.g[0].id}"]}',
    '${[for g in aws_security_group.g[*].id : var.foo - 1]}',
    '${[for g in aws_security_group.g[*].id : g if false] trailing}',
])
def test_invalid_projection_fail_closed(expr):
    r,_,w,_=expand(list_fixture(expr));assert w
    assert next(x.attributes['vpc_security_group_ids'] for x in r if x.id=='module.compute.aws_instance.web')=='${cloudpath_unresolved.module_value}'

@pytest.mark.parametrize('case',['sensitive','missing','empty','map_splat'])
def test_source_limits(case,monkeypatch):
    d,_=composite(False,'count');root=d['main.tf'];root['module'].append(mod('rules','./rules',groups='${[for g in module.nodes[*].sg : g]}'))
    d['rules/main.tf']={'variable':[var('groups',type='list(string)')],'resource':[resource('aws_vpc_security_group_egress_rule','extra',security_group_id=v('groups[0]'),ip_protocol='-1',cidr_ipv4='10.0.0.0/16')]}
    if case=='sensitive':d['node/main.tf']['output'][0]['sg']['sensitive']=True
    if case=='missing':d['node/main.tf']['output']=[]
    if case=='empty':root['module'][0]['nodes']['count']=0
    if case=='map_splat':root['module'][0]['nodes'].pop('count');root['module'][0]['nodes']['for_each']={'a':1}
    r,_,s=setup(d,monkeypatch);assert s['analysis_restricted'],s
    assert next(x.attributes['security_group_id'] for x in r if x.id=='module.rules.aws_vpc_security_group_egress_rule.extra')=='${cloudpath_unresolved.module_value}'


def test_actual_hcl_symbolic_for():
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
resource "aws_security_group" "g" {
 count=2
 vpc_id=aws_vpc.v.id
}
output "subnet" { value=aws_subnet.s.id }
output "groups" { value=[for g in aws_security_group.g[*].id : g] }
'''}
    r,_,s=load_snapshot([zip_bytes(files)],root='.')
    a=next(x.attributes for x in r if x.id=='aws_instance.x')
    assert a['vpc_security_group_ids']==['${module.net.aws_security_group.g[0].id}','${module.net.aws_security_group.g[1].id}']
    assert s['analysis_restricted'] # only one endpoint

@pytest.mark.parametrize('mode',['list','map'])
def test_object_member_projection_and_boolean_filter(mode):
    d=bridge();net=d['modules/net/main.tf'];compute=d['modules/compute/main.tf']
    net['resource'].append(resource('aws_security_group','other',vpc_id=ref('aws_vpc','main')))
    rows=[{'group':ref('aws_security_group','g'),'enabled':True},{'group':ref('aws_security_group','other'),'enabled':False}]
    net['output'][0]['bundle']['value']['groups']=rows if mode=='list' else {'z':rows[1],'a':rows[0]}
    compute['resource'][0]['aws_instance']['web']['vpc_security_group_ids']='${[for row in var.bundle.groups : row.group if row.enabled]}'
    r,_,w,_=expand(d);assert not w,w
    assert next(x.attributes['vpc_security_group_ids'] for x in r if x.id=='module.compute.aws_instance.web')==['${module.net.aws_security_group.g.id}']


def test_map_projection_order():
    d=bridge();net=d['modules/net/main.tf'];compute=d['modules/compute/main.tf']
    net['resource'].append(resource('aws_security_group','other',vpc_id=ref('aws_vpc','main')))
    net['output'][0]['bundle']['value']['groups']={'z':ref('aws_security_group','other'),'a':ref('aws_security_group','g')}
    compute['resource'][0]['aws_instance']['web']['vpc_security_group_ids']='${[for k,g in var.bundle.groups : g]}'
    r,_,w,_=expand(d);assert not w,w
    assert next(x.attributes['vpc_security_group_ids'] for x in r if x.id=='module.compute.aws_instance.web')==['${module.net.aws_security_group.g.id}','${module.net.aws_security_group.other.id}']


def test_symbolic_projection_does_not_create_id_from_literal():
    d=list_fixture('${[for g in aws_security_group.g[*].id : "sg-0123456789abcdef0"]}')
    r,_,w,_=expand(d);assert w
    assert next(x.attributes['vpc_security_group_ids'] for x in r if x.id=='module.compute.aws_instance.web')=='${cloudpath_unresolved.module_value}'
