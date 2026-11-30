"""H2d.3a bounded local Module instances, exact output selectors, isolation."""
import copy
import pytest
from test_module_session import project, setup, run, out, v, ref, hcl_file, zip_bytes
from test_local_modules import fixture, expand, mod, var, output
from backend.iac.upload_snapshot import load_snapshot


def repeated(mode='count', nested=False):
    d=project(nested); root=d['main.tf']
    root['variable']=[var('nodes',default=[{'cidr':'10.0.1.0/24','ip':'10.0.1.10'},{'cidr':'10.0.2.0/24','ip':'10.0.2.20'}])]
    if mode=='count':
        root['module']=[mod('nodes','./node',count='${length(var.nodes)}',vpc=ref('aws_vpc'),cidr='${var.nodes[count.index].cidr}',ip='${var.nodes[count.index].ip}')]
        names=['nodes[0]','nodes[1]']
    else:
        root['variable'][0]['nodes']['default']={'a':{'cidr':'10.0.1.0/24','ip':'10.0.1.10'},'b':{'cidr':'10.0.2.0/24','ip':'10.0.2.20'}}
        root['module']=[mod('nodes','./node',for_each=v('nodes'),vpc=ref('aws_vpc'),cidr='${each.value.cidr}',ip='${each.value.ip}')]
        names=['nodes["a"]','nodes["b"]']
    root['resource'][1]['aws_vpc_security_group_egress_rule']['send']['security_group_id']=out(names[0],'sg')
    row=root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive'];row['security_group_id']=out(names[1],'sg');row['referenced_security_group_id']=out(names[0],'sg')
    return d,names

@pytest.mark.parametrize('mode',['count','map'])
@pytest.mark.parametrize('nested',[False,True])
@pytest.mark.parametrize('blocked',[False,True])
def test_exact_session(mode,nested,blocked,monkeypatch):
    d,names=repeated(mode,nested)
    if blocked: d['main.tf']['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['referenced_security_group_id']=out(names[1],'sg')
    r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    assert s['project']['module_expansion']=='LOCAL_DIRECT_H2D3A'
    a,o=run(r,i,s); assert o['predicted_connectivity']==('BLOCKED' if blocked else 'REACHABLE'),o
    assert {x['resource'] for x in a.endpoints}=={'module.'+k+('.module.inner' if nested else '')+'.aws_instance.x' for k in names}
    if blocked: assert o['first_blocker_step']=='REQ05'
    else: assert o['session_trace']['response']['status']=='PASS'

@pytest.mark.parametrize('case',['negative','zero','boolean','too_many','unknown','both','list','bad_key','empty_map','remote','missing_source','sensitive','missing_index','wrong_index_type','unknown_index','unindexed','unsupported_meta'])
def test_restricted(case,monkeypatch):
    d,names=repeated();root=d['main.tf'];m=root['module'][0]['nodes'];row=root['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']
    if case in ('negative','zero','boolean','too_many','unknown'):m['count']={'negative':-1,'zero':0,'boolean':True,'too_many':129,'unknown':'${var.nope}'}[case]
    if case=='both':m['for_each']={'a':1}
    if case in ('list','bad_key','empty_map'):del m['count'];m['for_each']={'list':['a'],'bad_key':{'a/b':1},'empty_map':{}}[case]
    if case=='remote':m['source']='git::https://example.invalid/x'
    if case=='missing_source':m['source']='./nope'
    if case=='sensitive':root['variable'][0]['nodes']['sensitive']=True
    if case in ('missing_index','wrong_index_type','unknown_index','unindexed'):row['security_group_id']=out({'missing_index':'nodes[9]','wrong_index_type':'nodes["0"]','unknown_index':'nodes[var.nope]','unindexed':'nodes'}[case],'sg')
    if case=='unsupported_meta':m['providers']={'aws':'${aws.alt}'}
    r,i,s=setup(d,monkeypatch);assert s['analysis_restricted'],s
    if case in ('missing_index','wrong_index_type','unknown_index','unindexed'):assert next(x for x in r if x.id.endswith('.receive')).attributes['security_group_id']=='${cloudpath_unresolved.module_value}'


def test_set_and_sibling_index():
    d=fixture();root=d['main.tf'];root['module']=[mod('net','./modules/net',for_each='${toset(["a", "b"])}',cidr='10.0.0.0/16'),mod('compute','./modules/compute',for_each='${toset(["a", "b"])}',subnet='${module.net[each.key].subnet}')]
    r,_,w,calls=expand(d);assert not w; assert len(calls)==4
    for key in ('a','b'):
        assert next(x for x in r if x.id==f'module.compute["{key}"].aws_instance.web').attributes['subnet_id']==f'${{module.net["{key}"].aws_subnet.private.id}}'


def test_nested_repeat_scope():
    d=fixture();root=d['main.tf'];root['module']=[mod('wrap','./wrapper',count=2,cidr='${cidrsubnet("10.0.0.0/8",8,count.index)}')]
    d['wrapper/main.tf']={'variable':[var('cidr')],'module':[mod('inner','../modules/net',for_each={'a':1,'b':2},cidr=v('cidr'))]}
    r,_,w,calls=expand(d);assert not w and len(calls)==6
    assert {x.id for x in r if 'aws_vpc.' in x.id}=={f'module.wrap[{n}].module.inner["{k}"].aws_vpc.main' for n in range(2) for k in ('a','b')}
    assert {x.attributes['cidr_block'] for x in r if 'aws_vpc.' in x.id}=={'10.0.0.0/16','10.1.0.0/16'}


def test_repeat_limit():
    d=fixture();d['main.tf']['module']=[mod('net','./modules/net',count=65,cidr='10.0.0.0/16')]
    with pytest.raises(ValueError,match='call limit'):expand(d)


def test_instance_dependency_cycle():
    d=fixture();d['main.tf']['module']=[mod('compute','./modules/compute',count=2,subnet='${module.compute[1-count.index].id}')];d['modules/compute/main.tf']['output']=[output('id',v('subnet'))]
    r,_,w,calls=expand(d);assert len(calls)==2 and 'Local Module output dependency cycle' in w

@pytest.mark.parametrize('mode',['count','map'])
def test_actual_hcl(mode):
    import hcl2
    d,_=repeated(mode); root=d['main.tf']; variable=root.pop('variable')[0]['nodes']; import json
    files={k:hcl_file(x) for k,x in d.items()}
    files['main.tf'] += '\nvariable "nodes" {\n default = '+json.dumps(variable['default'])+'\n}\n'
    r,i,s=load_snapshot([zip_bytes(files)],root='.')
    assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']=='REACHABLE',o
