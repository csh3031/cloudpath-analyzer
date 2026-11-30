import base64
import copy
import io
import json
import sys
import zipfile
from types import SimpleNamespace

import pytest

from backend.iac.local_modules import expand_project_modules, local_directory
from backend.iac.upload_snapshot import load_snapshot
from backend.analyzer.reference_graph_analyzer import analyze_reference_graph
from backend.analyzer.network_graph_analyzer import analyze_network_graph
from backend.iac.resource_address import parse_reference


def resource(typ,name,**attrs): return {typ:{name:attrs}}
def mod(name,source,**kwargs): return {name:{'source':source,**kwargs}}
def output(name,value,**kwargs): return {name:{'value':value,**kwargs}}
def var(name,**kwargs): return {name:kwargs}


def fixture():
    return {'main.tf':{'module':[mod('compute','./modules/compute',subnet='${module.net.subnet}'),mod('net','./modules/net',cidr='${local.cidr}')],
                       'locals':[{'cidr':'${cidrsubnet("10.0.0.0/8", 8, 0)}'}]},
            'modules/net/main.tf':{'variable':[var('cidr',type='${string}')],
               'resource':[resource('aws_vpc','main',cidr_block='${var.cidr}'),resource('aws_subnet','private',vpc_id='${aws_vpc.main.id}',cidr_block='10.0.1.0/24')],
               'output':[output('subnet','${aws_subnet.private.id}')]},
            'modules/compute/main.tf':{'variable':[var('subnet',type='${string}')],
                'resource':[resource('aws_instance','web',subnet_id='${var.subnet}',private_ip='10.0.1.10')]}}


def expand(d, root='.', overrides=None):
    sources={k:json.dumps(v).encode() for k,v in d.items()}
    docs=[v for k,v in d.items() if k=='main.tf' and root=='.' or k.startswith(root+'/') and k.count('/')==root.count('/')+1]
    return expand_project_modules(docs,overrides,sources,root,lambda n,b:json.loads(b))


def zip_entry(d):
    f=io.BytesIO()
    with zipfile.ZipFile(f,'w') as z:
        for k,v in d.items(): z.writestr(k,json.dumps(v))
    return {'name':'project.zip','content_base64':base64.b64encode(f.getvalue()).decode()}


def test_scoped_sibling_output_and_input(monkeypatch):
    d=fixture(); before=copy.deepcopy(d)
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    r,identity,s=load_snapshot([zip_entry(d)],root='.')
    by={x.id:x for x in r}
    assert by['module.net.aws_vpc.main'].attributes['cidr_block']=='10.0.0.0/16'
    assert by['module.compute.aws_instance.web'].attributes['subnet_id']=='${module.net.aws_subnet.private.id}'
    g=analyze_reference_graph(r)
    assert any(e['source']=='module.compute.aws_instance.web' and e['target']=='module.net.aws_subnet.private' and e['packet_traversable'] is False for e in g['edges'])
    assert any(e['source']=='module.net.aws_subnet.private' and e['target']=='module.compute.aws_instance.web' for e in analyze_network_graph(r)['edges'])
    assert s['analysis_restricted'] and s['project']['module_expansion']=='LOCAL_TOPOLOGY_H2D1'
    assert d==before and identity.startswith('sha256-hcl-project-v1:')


def test_reuse_source_isolates_scopes():
    d=fixture();d['main.tf']['module']=[mod('a','./modules/net',cidr='10.1.0.0/16'),mod('b','./modules/net',cidr='10.2.0.0/16')]
    r,_,_,_=expand(d); by={x.id:x.attributes for x in r}
    assert by['module.a.aws_vpc.main']['cidr_block']=='10.1.0.0/16'
    assert by['module.b.aws_vpc.main']['cidr_block']=='10.2.0.0/16'
    assert by['module.b.aws_subnet.private']['vpc_id']=='${module.b.aws_vpc.main.id}'


def test_nested_relative_source_and_output():
    d=fixture();d['main.tf']['module'][1]=mod('net','./modules/wrapper',cidr='10.3.0.0/16')
    d['modules/wrapper/main.tf']={'variable':[var('cidr')],'module':[mod('inner','../net',cidr='${var.cidr}')], 'output':[output('subnet','${module.inner.subnet}')]}
    r,_,_,_=expand(d);by={x.id:x.attributes for x in r}
    assert by['module.net.module.inner.aws_vpc.main']['cidr_block']=='10.3.0.0/16'
    assert by['module.compute.aws_instance.web']['subnet_id']=='${module.net.module.inner.aws_subnet.private.id}'

@pytest.mark.parametrize('source,expected',[('./net','env/dev/net'),('../net','env/net'),('../../net','net'),('../../../net',None),('/etc',None),('git::https://x',None),('./a//b',None),('./${var.x}',None),('./a\\b',None)])
def test_local_path(source,expected): assert local_directory('env/dev',source)==expected

@pytest.mark.parametrize('case',['missing','remote','count','sensitive_output','unknown_input','wrong_var_type','sensitive_var','unrelated_scope','forged_address'])
def test_unresolved_module_never_creates_wrong_link(case):
    d=fixture();n=d['main.tf']['module'][1]['net'];c=d['main.tf']['module'][0]['compute'];child=d['modules/compute/main.tf']
    if case=='missing': n['source']='./missing'
    if case=='remote': n['source']='terraform-aws-modules/vpc/aws'
    if case=='count': n['count']=2
    if case=='sensitive_output': d['modules/net/main.tf']['output'][0]['subnet']['sensitive']=True
    if case=='unknown_input': c['subnet']='${module.net.unknown}'
    if case=='wrong_var_type': child['variable'][0]['subnet']['type']='${number}'
    if case=='sensitive_var': child['variable'][0]['subnet']['sensitive']=True
    if case=='unrelated_scope': child['resource'][0]['aws_instance']['web']['subnet_id']='${aws_subnet.private.id}'
    if case=='forged_address': child['resource'][0]['aws_instance']['web']['subnet_id']='${module.net.aws_subnet.private.id}'
    r,_,w,_=expand(d);by={x.id:x.attributes for x in r}
    assert by['module.compute.aws_instance.web']['subnet_id']=='${cloudpath_unresolved.module_value}'
    assert w


def test_source_cycle_and_unused_directory():
    d={'main.tf':{'module':[mod('a','./a')]},'a/main.tf':{'module':[mod('root','../')]},'unused/main.tf':{'resource':[resource('aws_vpc','x')]}}
    r,_,w,calls=expand(d); assert not r and len(calls)==2 and 'Local Module source cycle' in w


def test_sibling_dependency_cycle():
    d=fixture();d['main.tf']['module']=[mod('a','./modules/compute',subnet='${module.b.id}'),mod('b','./modules/compute',subnet='${module.a.id}')]
    d['modules/compute/main.tf']['output']=[output('id','${var.subnet}')]
    r,_,w,calls=expand(d);assert len(r)==2 and len(calls)==2 and 'Local Module output dependency cycle' in w


def test_unknown_override_never_defaults():
    d=fixture();d['main.tf']['module'][1]['net']['cidr']='${var.absent}'
    d['modules/net/main.tf']['variable'][0]['cidr']['default']='10.4.0.0/16'
    r,_,_,_=expand(d);assert next(x for x in r if x.id=='module.net.aws_vpc.main').attributes['cidr_block']=='${cloudpath_unresolved.module_value}'

@pytest.mark.parametrize('address',['module.a.aws_vpc.x','module.a.module.b.aws_vpc.x','module.a[0].module.b["dev"].aws_subnet.x[1]'])
def test_hierarchical_reference(address): assert parse_reference('${'+address+'.id}',attribute='id',aws_only=True)==address


def test_real_hcl_nested_modules():
    d={'main.tf':b'module "net" { source = "./net" }\nresource "aws_subnet" "s" {\n vpc_id = module.net.id\n cidr_block = "10.0.1.0/24"\n}', 'net/main.tf':b'resource "aws_vpc" "v" { cidr_block = "10.0.0.0/16" }\noutput "id" { value = aws_vpc.v.id }'}
    f=io.BytesIO()
    with zipfile.ZipFile(f,'w') as z:
        for k,v in d.items():z.writestr(k,v)
    r,_,s=load_snapshot([{'name':'project.zip','content_base64':base64.b64encode(f.getvalue()).decode()}],root='.')
    assert next(x for x in r if x.id=='aws_subnet.s').attributes['vpc_id']=='${module.net.aws_vpc.v.id}' and s['analysis_restricted']
