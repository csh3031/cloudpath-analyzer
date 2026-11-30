"""H2d.5b structural symbolic functions and declaration-scoped locals."""
import copy
import pytest
from backend.iac.upload_snapshot import load_snapshot
from test_local_modules import expand, mod, var, output, resource
from test_module_session import setup, run, out, v, ref, zip_bytes
from test_composite_modules import composite, bridge
from test_module_splat import list_fixture

G0='${module.net.aws_security_group.g[0].id}'
G1='${module.net.aws_security_group.g[1].id}'
UNKNOWN='${cloudpath_unresolved.module_value}'

def groups(d):
    r,_,w,_=expand(d)
    return next(x.attributes['vpc_security_group_ids'] for x in r if x.id=='module.compute.aws_instance.web'),w

@pytest.mark.parametrize('expression,expected',[
    ('local.first',[G0]),('local.chain',[G0,G1]),('concat(local.first,local.second)',[G0,G1]),
    ('concat(local.second,local.first)',[G1,G0]),('concat(local.first,local.first)',[G0,G0]),
    ('merge(local.left,local.right).groups',[G1]),('values(local.by_key)',[G0,G1]),
    ('[for k in keys(local.by_key) : local.by_key[k]]',[G0,G1]),
    ('[for i,g in local.chain : local.chain[i]]',[G0,G1]),
    ('[for i,g in local.chain : local.chain[0]]',[G0,G0]),
    ('[for i,g in local.chain : local.chain[i] if true]',[G0,G1]),
])
def test_structural_functions_and_locals(expression,expected):
    d=list_fixture('${'+expression+'}');net=d['modules/net/main.tf']
    net['locals']=[{'first':[ref('aws_security_group','g[0]')],'second':[ref('aws_security_group','g[1]')],
                    'chain':'${concat(local.first,local.second)}','left':{'groups':'${local.first}'},
                    'right':{'groups':'${local.second}'},'by_key':{'z':ref('aws_security_group','g[1]'),'a':ref('aws_security_group','g[0]')}}]
    before=copy.deepcopy(d);a,w=groups(d);assert not w,w;assert a==expected;assert d==before

@pytest.mark.parametrize('expr,expected',[
    ('lookup(local.by_key,"a",aws_security_group.g[1].id)',G0),
    ('lookup(local.by_key,"missing",aws_security_group.g[1].id)',G1),
    ('concat(local.first,local.second)[1]',G1),
    ('values(local.by_key)[0]',G0),
    ('local.chain[length(local.first)]',G1),
])
def test_function_scalar_reference(expr,expected):
    d=list_fixture('${local.chain}');net=d['modules/net/main.tf'];compute=d['modules/compute/main.tf']
    net['locals']=[{'first':[ref('aws_security_group','g[0]')],'second':[ref('aws_security_group','g[1]')],
                    'chain':'${concat(local.first,local.second)}','by_key':{'a':ref('aws_security_group','g[0]'),'z':ref('aws_security_group','g[1]')}}]
    net['output'].append(output('chosen','${'+expr+'}'))
    d['main.tf']['module'][0]['compute']['chosen']=out('net','chosen')
    compute['variable'].append(var('chosen',type='string'))
    compute['resource'].append(resource('aws_vpc_security_group_ingress_rule','r',security_group_id=v('chosen'),ip_protocol='tcp',from_port=443,to_port=443,cidr_ipv4='10.0.0.0/16'))
    r,_,w,_=expand(d);assert not w,w
    assert next(x.attributes['security_group_id'] for x in r if x.id.endswith('.r'))==expected

@pytest.mark.parametrize('expr',[
    'concat(local.first,local.missing)','concat(local.first,42)','concat(local.first,local.ints)',
    'merge(local.left,local.missing).groups','values(local.mixed)','values(local.first)',
    'sort(local.first)','toset(local.first)','length(aws_security_group.g[0].id)',
    'local.cycle','local.self','local.iteration','local.chain[9]',
    'concat(local.first,local.second)[9]',
    '[for g in local.chain : local.chain[g]]','[for i,g in local.chain : local.chain[i+9]]',
    'local.forged','local.sensitive','lookup(local.by_key,"a","literal")',
])
def test_restrictions(expr):
    d=list_fixture('${'+expr+'}');net=d['modules/net/main.tf']
    net['variable'].append(var('secret',type='string',default='hidden',sensitive=True))
    net['locals']=[{'first':[ref('aws_security_group','g[0]')],'second':[ref('aws_security_group','g[1]')],
                    'chain':'${concat(local.first,local.second)}','ints':[1], 'left':{'groups':'${local.first}'},
                    'mixed':{'a':ref('aws_security_group','g[0]'),'b':1},'by_key':{'a':ref('aws_security_group','g[0]')},
                    'cycle':'${local.cycle2}','cycle2':'${local.cycle}','self':'${local.self}',
                    'iteration':'${count.index}','forged':['"${aws_security_group.g[0].id}"'],'sensitive':'${var.secret}'}]
    a,w=groups(d);assert w;assert a==UNKNOWN

@pytest.mark.parametrize('blocked',[False,True])
@pytest.mark.parametrize('nested',[False,True])
def test_local_function_session(blocked,nested,monkeypatch):
    d,names=composite(nested,'count');root=d['main.tf']
    root['locals']=[{'first':out(names[0],'bundle.groups'),'second':out(names[1],'bundle.groups'),
                     'groups':'${concat(local.first,local.second)}'}]
    send=root['resource'][1]['aws_vpc_security_group_egress_rule']['send'];recv=root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']
    send['security_group_id']='${local.groups[0]}'
    recv['security_group_id']='${local.groups[1]}'
    recv['referenced_security_group_id']='${local.groups['+('1' if blocked else '0')+']}'
    r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']==('BLOCKED' if blocked else 'REACHABLE'),o
    if not blocked: assert o['session_trace']['response']['status']=='PASS'

@pytest.mark.parametrize('mode',['count','map'])
def test_resource_local_iteration(mode,monkeypatch):
    d,names=composite(False,mode);root=d['main.tf']
    root['locals']=[{'groups':[out(n,'sg') for n in names] if mode=='count' else {k:out(n,'sg') for k,n in zip(('a','b'),names)}}]
    meta={'count':2} if mode=='count' else {'for_each':{'a':1,'b':2}}
    index='count.index' if mode=='count' else 'each.key'
    root['resource'].append(resource('aws_vpc_security_group_ingress_rule','extra',**meta,security_group_id='${local.groups['+index+']}',ip_protocol='tcp',from_port=8443,to_port=8443,cidr_ipv4='10.0.0.0/16'))
    r,_,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    assert [x.attributes['security_group_id'] for x in r if x.id.startswith('aws_vpc_security_group_ingress_rule.extra[')]==['${module.'+n+'.aws_security_group.x.id}' for n in names]


def test_no_resource_iteration_leak_to_local(monkeypatch):
    d,names=composite(False,'count');root=d['main.tf']
    root['locals']=[{'bad':'${module.nodes[count.index].sg}'}]
    root['resource'].append(resource('aws_vpc_security_group_ingress_rule','extra',count=2,security_group_id='${local.bad}',ip_protocol='tcp',from_port=8443,to_port=8443,cidr_ipv4='10.0.0.0/16'))
    r,_,s=setup(d,monkeypatch);assert s['analysis_restricted'];assert all(x.attributes['security_group_id']==UNKNOWN for x in r if x.id.startswith('aws_vpc_security_group_ingress_rule.extra['))


def test_actual_hcl_symbolic_local_functions():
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
locals { groups = aws_security_group.g[*].id }
output "subnet" { value=aws_subnet.s.id }
output "groups" { value=concat(local.groups,local.groups) }
'''}
    r,_,s=load_snapshot([zip_bytes(files)],root='.')
    a=next(x.attributes for x in r if x.id=='aws_instance.x')
    assert a['vpc_security_group_ids']==[G0,G1,G0,G1]
