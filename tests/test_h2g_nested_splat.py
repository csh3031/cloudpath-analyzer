"""Nested full-splat projections preserve collection shape and resource identity."""
import copy
import pytest
from test_composite_modules import composite, bridge
from test_local_modules import expand, mod, var, output, resource
from test_module_session import setup, run, out, v, ref
from backend.iac.terraform_parser import _reference_steps, _Unresolved

@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('blocked',[False,True])
@pytest.mark.parametrize('extra',[False,True])
def test_nested_module_projection(nested,blocked,extra,monkeypatch):
    d,names=composite(nested,'count'); root=d['main.tf']; child=d['leaf/main.tf' if nested else 'node/main.tf']
    if extra:
        child['resource'].append(resource('aws_security_group','extra',vpc_id=v('vpc')))
        child['output'][-1]['bundle']['value']['groups'].append(ref('aws_security_group','extra'))
    root['resource']=root['resource'][:1]
    root['module'].append(mod('rules','./rules',groups=out('nodes[*]','bundle.groups[*]')))
    d['rules/main.tf']={'variable':[var('groups',type='list(list(string))')], 'resource':[
        resource('aws_vpc_security_group_egress_rule','send',security_group_id=v('groups[0][0]'),ip_protocol='-1',cidr_ipv4='10.0.0.0/16'),
        resource('aws_vpc_security_group_ingress_rule','receive',security_group_id=v('groups[1][0]'),referenced_security_group_id=v('groups[1][0]' if blocked else 'groups[0][0]'),ip_protocol='tcp',from_port=443,to_port=443)]}
    before=copy.deepcopy(d); r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s;assert d==before
    _,o=run(r,i,s);assert o['predicted_connectivity']==('BLOCKED' if blocked else 'REACHABLE'),o
    if not blocked: assert o['session_trace']['response']['status']=='PASS'

@pytest.mark.parametrize('expr',['bundle.groups[*][*]','bundle.groups[*][*].group','bundle.groups[*][*][*]'])
def test_scalar_and_object_projections_not_flattened(expr):
    d=bridge(); compute=d['modules/compute/main.tf']; compute['resource'][0]['aws_instance']['web']['vpc_security_group_ids']=v(expr)
    r,_,w,_=expand(d);assert w
    assert next(x.attributes['vpc_security_group_ids'] for x in r if x.id=='module.compute.aws_instance.web')=='${cloudpath_unresolved.module_value}'

@pytest.mark.parametrize('tail',['[*][*]','[*].rows[*].id','[*][*][*]'])
def test_parse_nested_traversal(tail):
    assert len([x for x in _reference_steps(tail) if x[0]=='splat'])==tail.count('[*]')

@pytest.mark.parametrize('tail',['[*][*][*][*]','.*.rows[*]','[*].rows[*].id trailing'])
def test_parse_limits(tail):
    with pytest.raises(_Unresolved):_reference_steps(tail)


def test_actual_hcl_nested_splat():
    from backend.iac.upload_snapshot import load_snapshot
    from test_module_session import zip_bytes
    files={'main.tf':'''module "net" { source="./net" }
module "compute" {
 source="./compute"
 groups=module.net.groups
 subnet=module.net.subnet
}''','net/main.tf':'''resource "aws_vpc" "v" { cidr_block="10.0.0.0/16" }
resource "aws_subnet" "s" {
 vpc_id=aws_vpc.v.id
 cidr_block="10.0.1.0/24"
}
resource "aws_security_group" "g" {
 count=2
 vpc_id=aws_vpc.v.id
}
output "groups" { value=[aws_security_group.g[*].id] }
output "subnet" { value=aws_subnet.s.id }
''','compute/main.tf':'''variable "groups" { type=list(list(string)) }
variable "subnet" { type=string }
locals { projected=var.groups[*][*] }
resource "aws_instance" "x" {
 subnet_id=var.subnet
 private_ip="10.0.1.10"
 vpc_security_group_ids=local.projected[0]
}'''}
    r,_,_=load_snapshot([zip_bytes(files)],root='.')
    a=next(x.attributes for x in r if x.id=='module.compute.aws_instance.x')
    assert a['vpc_security_group_ids']==['${module.net.aws_security_group.g[0].id}','${module.net.aws_security_group.g[1].id}']
