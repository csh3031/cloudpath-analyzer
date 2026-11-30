"""H2d.3b composite module values are exact, typed and atomic."""
import copy
import pytest
from test_module_session import project, setup, run, out, v, ref, zip_bytes
from test_local_modules import fixture, expand, mod, var, output, resource
from test_repeated_modules import repeated
from backend.iac.upload_snapshot import load_snapshot


def composite(nested=False, mode='fixed'):
    d=project(nested) if mode=='fixed' else repeated(mode,nested)[0]
    child=d['leaf/main.tf' if nested else 'node/main.tf']
    child['output'].append(output('bundle',{'groups':[ref('aws_security_group')], 'network':{'subnet':ref('aws_subnet'),'route':ref('aws_route_table'),'acl':ref('aws_network_acl')}}))
    if nested: d['node/main.tf']['output'].append(output('bundle',out('inner','bundle')))
    names={'fixed':['a','b'],'count':['nodes[0]','nodes[1]'],'map':['nodes["a"]','nodes["b"]']}[mode]
    root=d['main.tf']; row=root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']
    root['resource'][1]['aws_vpc_security_group_egress_rule']['send']['security_group_id']=out(names[0],'bundle.groups[0]')
    row['security_group_id']=out(names[1],'bundle["groups"][0]');row['referenced_security_group_id']=out(names[0],'bundle.groups[0]')
    return d,names

@pytest.mark.parametrize('mode',['fixed','count','map'])
@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('blocked',[False,True])
def test_composite_session(mode,nested,blocked,monkeypatch):
    d,names=composite(nested,mode)
    if blocked: d['main.tf']['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['referenced_security_group_id']=out(names[1],'bundle.groups[0]')
    before=copy.deepcopy(d);r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s;assert d==before
    _,o=run(r,i,s);assert o['predicted_connectivity']==('BLOCKED' if blocked else 'REACHABLE'),o
    if not blocked: assert o['session_trace']['response']['status']=='PASS'


def bridge(constraint=None):
    d=fixture();root=d['main.tf'];net=d['modules/net/main.tf'];compute=d['modules/compute/main.tf']
    net['output']=[output('bundle',{'subnet':ref('aws_subnet','private'),'groups':[ref('aws_security_group','g')],'ip':'10.0.1.10'})]
    net['resource'].append(resource('aws_security_group','g',vpc_id=ref('aws_vpc','main')))
    root['module'][0]=mod('compute','./modules/compute',bundle=out('net','bundle'))
    compute['variable']=[var('bundle',**({'type':constraint} if constraint else {}))]
    compute['resource'][0]['aws_instance']['web'].update(subnet_id=v('bundle.subnet'),vpc_security_group_ids=v('bundle.groups'),private_ip=v('bundle.ip'))
    return d

@pytest.mark.parametrize('constraint',[None,'${object({subnet=string, groups=list(string), ip=string})}','object({"subnet":string,"groups":list(string),"ip":string})'])
def test_whole_tree_input(constraint):
    d=bridge(constraint);r,_,w,_=expand(d);assert not w,w
    a=next(x.attributes for x in r if x.id=='module.compute.aws_instance.web')
    assert a['subnet_id']=='${module.net.aws_subnet.private.id}' and a['vpc_security_group_ids']==['${module.net.aws_security_group.g.id}'] and a['private_ip']=='10.0.1.10'

@pytest.mark.parametrize('constraint',['list(string)','object({subnet=number, groups=list(string), ip=string})','object({subnet=string, groups=set(string), ip=string})','object({subnet=string, groups=list(string)})','object({subnet=string, groups=list(string), ip=optional(string)})'])
def test_rejected_constraint(constraint):
    r,_,w,_=expand(bridge(constraint));assert w
    assert next(x.attributes for x in r if x.id=='module.compute.aws_instance.web')['subnet_id']=='${cloudpath_unresolved.module_value}'

@pytest.mark.parametrize('case',['sensitive_output','sensitive_input','missing_key','negative_index','wrong_index','out_of_range','splat','unknown_leaf','forged_leaf','duplicate_key','wrong_kind','unresolved_default'])
def test_rejected_tree(case,monkeypatch):
    d,names=composite();root=d['main.tf'];child=d['node/main.tf'];bundle=child['output'][-1]['bundle'];row=root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']
    if case=='sensitive_output':bundle['sensitive']=True
    elif case=='sensitive_input':
        child['variable'][0]['vpc']['sensitive']=True
    elif case in ('missing_key','negative_index','wrong_index','out_of_range','splat'):
        row['security_group_id']=out('b',{'missing_key':'bundle.nope[0]','negative_index':'bundle.groups[-1]','wrong_index':'bundle.groups["0"]','out_of_range':'bundle.groups[9]','splat':'bundle.groups[*]'}[case])
    elif case=='unknown_leaf':bundle['value']['unused']='${var.absent}'
    elif case=='forged_leaf':bundle['value']['groups']=['${module.a.aws_security_group.x.id}']
    elif case=='duplicate_key':bundle['value']['"groups"']=[]
    elif case=='wrong_kind':bundle['value']['groups']=[ref('aws_subnet')]
    elif case=='unresolved_default':child['variable'][0]['vpc']['default']='${var.absent}'
    r,i,s=setup(d,monkeypatch);assert s['analysis_restricted'],s

@pytest.mark.parametrize('kind',['count','map'])
def test_indexed_resource_output(kind):
    d=fixture();net=d['modules/net/main.tf'];root=d['main.tf'];attrs=net['resource'][1]['aws_subnet']['private'];attrs.update({'count':2} if kind=='count' else {'for_each':{'a':1,'b':2}})
    net['output']=[output('subnet','${aws_subnet.private[1].id}' if kind=='count' else '${aws_subnet.private["b"].id}')]
    r,_,w,_=expand(d);assert not w,w
    assert next(x.attributes for x in r if x.id=='module.compute.aws_instance.web')['subnet_id']==('${module.net.aws_subnet.private[1].id}' if kind=='count' else '${module.net.aws_subnet.private["b"].id}')

@pytest.mark.parametrize('spec',[{'count':0},{'for_each':{}},{'for_each':'${toset([])}'}])
def test_empty_no_resources_no_release(spec,monkeypatch):
    d=project();d['main.tf']['module'].append(mod('unused','./node',**spec));r,i,s=setup(d,monkeypatch)
    assert not any(x.id.startswith('module.unused.') for x in r);assert s['analysis_restricted']
    assert 'Empty local Module declaration validation pending' in s['warnings']

@pytest.mark.parametrize('kind',['depth','width','size'])
def test_composite_bounds(kind):
    d=fixture();net=d['modules/net/main.tf'];value=ref('aws_subnet','private')
    if kind=='depth':
        for _ in range(14):value=[value]
    elif kind=='width':value=[value]*129
    else:value=[[value]*128]*128
    net['output']=[output('subnet',value)];r,_,w,_=expand(d);assert w
    assert next(x.attributes for x in r if x.id=='module.compute.aws_instance.web')['subnet_id']=='${cloudpath_unresolved.module_value}'


def test_actual_hcl_composite():
    # Actual parser contract; never substitute synthetic JSON in this test.
    files={'main.tf': '''module "network" { source = "./network" }
module "compute" { source = "./compute"
 bundle = module.network.bundle
}''','network/main.tf': '''resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }
resource "aws_subnet" "s" { vpc_id = aws_vpc.v.id
 cidr_block = "10.0.1.0/24" }
resource "aws_security_group" "g" { vpc_id = aws_vpc.v.id }
output "bundle" { value = { subnet = aws_subnet.s.id, groups = [aws_security_group.g.id] } }''','compute/main.tf': '''variable "bundle" {}
resource "aws_instance" "x" { subnet_id = var.bundle.subnet
 vpc_security_group_ids = var.bundle.groups
 private_ip = "10.0.1.10" }'''}
    r,_,s=load_snapshot([zip_bytes(files)],root='.')
    a=next(x.attributes for x in r if x.id=='module.compute.aws_instance.x')
    assert a['subnet_id']=='${module.network.aws_subnet.s.id}' and a['vpc_security_group_ids']==['${module.network.aws_security_group.g.id}']
    assert s['analysis_restricted'] # one endpoint only

@pytest.mark.parametrize('nested',[False,True])
def test_composite_route_acl_policy_binding(nested,monkeypatch):
    d,names=composite(nested);root=d['main.tf'];child=d['leaf/main.tf' if nested else 'node/main.tf'];child['resource']=[r for r in child['resource'] if not any(k in r for k in ('aws_route_table_association','aws_network_acl_association'))]
    for name in names:
        root['resource'].extend([resource('aws_route_table_association','rt_'+name,subnet_id=out(name,'bundle.network.subnet'),route_table_id=out(name,'bundle.network.route')),resource('aws_network_acl_association','acl_'+name,subnet_id=out(name,'bundle.network.subnet'),network_acl_id=out(name,'bundle.network.acl'))])
    r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']=='REACHABLE',o
    assert o['forwarding']['route_lookups'][0]['route_table']=='module.a'+('.module.inner' if nested else '')+'.aws_route_table.x'

@pytest.mark.parametrize('kind',['list','map'])
def test_typed_collection(kind):
    d=fixture();net=d['modules/net/main.tf'];compute=d['modules/compute/main.tf'];net['output']=[output('bundle',[ref('aws_subnet','private')] if kind=='list' else {'s':ref('aws_subnet','private')})];d['main.tf']['module'][0]=mod('compute','./modules/compute',bundle=out('net','bundle'));compute['variable']=[var('bundle',type=kind+'(string)')];compute['resource'][0]['aws_instance']['web']['subnet_id']=v('bundle[0]' if kind=='list' else 'bundle.s')
    r,_,w,_=expand(d);assert not w,w
    assert next(x.attributes for x in r if x.id=='module.compute.aws_instance.web')['subnet_id']=='${module.net.aws_subnet.private.id}'

@pytest.mark.parametrize('source',['git::https://example.invalid/x','./missing','../'])
def test_empty_invalid_source(source,monkeypatch):
    d=project();d['main.tf']['module'].append(mod('unused',source,count=0));r,i,s=setup(d,monkeypatch)
    assert s['analysis_restricted'] and 'Unsupported empty local Module declaration' in s['warnings']
