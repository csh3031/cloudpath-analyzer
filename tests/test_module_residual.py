"""H2d.4a: exact composite variable types and resource-scoped module selection."""
import copy
import pytest
from backend.iac.terraform_parser import _var_value, _MISSING, resolve_root_documents
from backend.iac.upload_snapshot import load_snapshot
from test_local_modules import fixture, expand, mod, var, resource
from test_module_session import project, setup, run, out, v, ref, zip_bytes
from test_repeated_modules import repeated

SCHEMA='object({cidr=string, nodes=list(object({ip=string, enabled=bool})), ports=map(number)})'
VALUE={'cidr':'10.0.0.0/16','nodes':[{'ip':'10.0.1.10','enabled':True}],'ports':{'web':443}}

@pytest.mark.parametrize('schema',[SCHEMA,'${'+SCHEMA+'}', 'map(list(object({ip=string})))'])
def test_exact_nested_types(schema):
    value=VALUE if 'cidr' in schema else {'a':[{'ip':'10.0.1.10'}]}
    assert _var_value({'type':schema},value)==value

@pytest.mark.parametrize('change',['missing','extra','wrong_bool','wrong_number','sensitive','validation','optional','duplicate','unknown_leaf','quoted_duplicate','bad_default'])
def test_restricted_composite(change):
    value=copy.deepcopy(VALUE);spec={'type':SCHEMA}
    if change=='missing': del value['cidr']
    elif change=='extra':
        value['extra']=1
        before=copy.deepcopy(value)
        result=_var_value(spec,value)
        assert result == VALUE
        assert 'extra' not in result
        assert value == before
        return
    elif change=='wrong_bool':value['nodes'][0]['enabled']=1
    elif change=='wrong_number':value['ports']['web']=True
    elif change=='sensitive':spec['sensitive']=True
    elif change=='validation':spec['validation']=[{}]
    elif change=='optional':
        spec['type']='object({cidr=optional(string)})'
        before=copy.deepcopy(value)
        assert _var_value(spec,value)=={'cidr':VALUE['cidr']} and value==before
        return
    elif change=='duplicate':spec['type']='object({cidr=string,cidr=string})'
    elif change=='unknown_leaf':value['nodes'][0]['ip']='${var.unknown}'
    elif change=='quoted_duplicate':value['"cidr"']=value['cidr']
    elif change=='bad_default':
        spec['default']={};doc={'variable':[var('config',**spec)],'resource':[resource('aws_vpc','v',cidr_block=v('config.cidr'))]}
        r,_=resolve_root_documents([doc],{'config':value});assert r[0]['resource'][0]['aws_vpc']['v']['cidr_block']==v('config.cidr');return
    assert _var_value(spec,value) is _MISSING

@pytest.mark.parametrize('mode',['root_default','root_override','child_default','child_input'])
def test_composite_scope(mode):
    d=fixture();root=d['main.tf'];net=d['modules/net/main.tf'];before=copy.deepcopy(d)
    schema='object({cidr=string})'; value={'cidr':'10.0.0.0/16'};overrides=None
    if mode.startswith('root'):
        root['variable']=[var('config',type=schema,default=value)]
        root['module'][1]['net']['cidr']=v('config.cidr')
        if mode=='root_override':overrides={'config':{'cidr':'10.2.0.0/16'}}
    else:
        net['variable']=[var('config',type=schema,default=value)]
        net['resource'][0]['aws_vpc']['main']['cidr_block']=v('config.cidr')
        del root['module'][1]['net']['cidr']
        if mode=='child_input':root['module'][1]['net']['config']={'cidr':'10.2.0.0/16'}
    before=copy.deepcopy(d);r,_,w,_=expand(d,overrides=overrides);assert not w,w;assert d==before
    assert next(x.attributes['cidr_block'] for x in r if x.id=='module.net.aws_vpc.main')==('10.2.0.0/16' if mode in ('root_override','child_input') else value['cidr'])

@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('blocked',[False,True])
def test_resource_iteration_selects_module(mode,nested,blocked,monkeypatch):
    d,names=repeated(mode,nested); root=d['main.tf']
    # Add one independently expanded rule per module, with its own group ID.
    spec={'count':2} if mode=='count' else {'for_each':{'a':1,'b':2}}
    selector='count.index' if mode=='count' else 'each.key'
    root['resource'].append(resource('aws_vpc_security_group_ingress_rule','extra',**spec,security_group_id=out('nodes['+selector+']','sg'),cidr_ipv4='192.0.2.0/24',ip_protocol='tcp',from_port=8443,to_port=8443))
    if blocked: root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['referenced_security_group_id']=out(names[1],'sg')
    r,identity,s=setup(d,monkeypatch); assert not s['analysis_restricted'],s
    rows=[x for x in r if x.id.startswith('aws_vpc_security_group_ingress_rule.extra[')]
    assert len(rows)==2
    for row,name in zip(rows,names):
        assert row.attributes['security_group_id']=='${module.'+name+('.module.inner' if nested else '')+'.aws_security_group.x.id}'
    _,o=run(r,identity,s);assert o['predicted_connectivity']==('BLOCKED' if blocked else 'REACHABLE')

@pytest.mark.parametrize('index',['count.index + 9','each.key','"bad"','-1','var.absent'])
def test_invalid_resource_selector(index,monkeypatch):
    d,_=repeated('count',False);root=d['main.tf'];root['resource'].append(resource('aws_vpc_security_group_ingress_rule','extra',count=2,security_group_id=out('nodes['+index+']','sg'),cidr_ipv4='192.0.2.0/24',ip_protocol='tcp',from_port=8443,to_port=8443))
    r,_,s=setup(d,monkeypatch);assert s['analysis_restricted'],s
    assert all(x.attributes['security_group_id']=='${cloudpath_unresolved.module_value}' for x in r if x.id.startswith('aws_vpc_security_group_ingress_rule.extra['))


def test_actual_hcl_nested_variable_type():
    files={'main.tf':'''variable "config" {
 type = object({cidr=string, ports=list(number)})
 default = {cidr="10.0.0.0/16", ports=[443]}
}
module "net" { source="./net"
 cidr=var.config.cidr }
''','net/main.tf':'''variable "cidr" { type=string }
resource "aws_vpc" "v" { cidr_block=var.cidr }
'''}
    r,_,s=load_snapshot([zip_bytes(files)],root='.')
    assert next(x.attributes['cidr_block'] for x in r if x.id=='module.net.aws_vpc.v')=='10.0.0.0/16'
