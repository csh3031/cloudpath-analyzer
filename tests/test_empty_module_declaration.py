"""H2d.5c.1: zero-call static declarations, no simulated instance."""
import copy
import pytest
from backend.iac.upload_snapshot import load_snapshot
from test_local_modules import mod, var, output, resource, expand
from test_module_session import project, setup, run, zip_bytes, out


def configured(spec, child, **args):
    d=project()
    d['main.tf']['module'].append(mod('unused','./unused',**spec,**args))
    d['unused/main.tf']=child
    return d


@pytest.mark.parametrize('spec',[{'count':0},{'for_each':{}},{'for_each':'${toset([])}'}])
@pytest.mark.parametrize('child,args',[({},{}),({'output':[output('x','literal')]},{}),
    ({'variable':[var('x',type='string',default='literal')]},{}),
    ({'variable':[var('x',type='list(string)')],'output':[output('a',[1,2])]}, {'x':['a','b']})])
def test_qualified_zero_static(spec,child,args,monkeypatch):
    d=configured(spec,child,**args); before=copy.deepcopy(d)
    r,i,s=setup(d,monkeypatch); assert d==before
    assert not s['analysis_restricted'],s
    assert not any(x.id.startswith('module.unused.') for x in r)
    _,o=run(r,i,s); assert o['predicted_connectivity']=='REACHABLE',o
    assert o['session_trace']['response']['status']=='PASS'


@pytest.mark.parametrize('case',[
    'missing','extra','reserved','duplicate_var','duplicate_output','bad_default','wrong_type','sensitive',
    'iteration','nonliteral','output_reference','output_sensitive','output_missing','resource','nested',
    'data','provider','locals','terraform','unknown_block','validation','bad_description'])
def test_zero_restriction(case,monkeypatch):
    child={}; args={}
    if case=='missing':child={'variable':[var('x')]}
    if case=='extra':args={'x':'literal'}
    if case=='reserved':child={'variable':[var('source',default='literal')]}
    if case=='duplicate_var':child={'variable':[var('x',default=1),var('x',default=2)]}
    if case=='duplicate_output':child={'output':[output('x',1),output('x',2)]}
    if case=='bad_default':child={'variable':[var('x',type='number',default='bad')]};args={'x':1}
    if case=='wrong_type':child={'variable':[var('x',type='number')]};args={'x':'bad'}
    if case=='sensitive':child={'variable':[var('x',default='hidden',sensitive=True)]}
    if case in ('iteration','nonliteral'):child={'variable':[var('x')]};args={'x':'${count.index}' if case=='iteration' else '${var.missing}'}
    if case=='output_reference':child={'output':[output('x','${aws_vpc.missing.id}')]}
    if case=='output_sensitive':child={'output':[output('x','hidden',sensitive=True)]}
    if case=='output_missing':child={'output':[{'x':{}}]}
    if case=='resource':child={'resource':[resource('aws_vpc','x',cidr_block='10.9.0.0/16')]}
    if case=='nested':child={'module':[mod('x','git::https://example.invalid/x')]}
    if case in ('data','provider','locals','terraform','unknown_block'):child={case:[{}]}
    if case=='validation':child={'variable':[var('x',default=1,validation=[{}])]}
    if case=='bad_description':child={'variable':[var('x',default=1,description='${var.y}')]}
    r,i,s=setup(configured({'count':0},child,**args),monkeypatch)
    assert s['analysis_restricted'],s
    assert 'Empty local Module declaration validation pending' in s['warnings']
    assert not any(x.id.startswith('module.unused.') for x in r)


@pytest.mark.parametrize('expr',['unused[0]','unused["x"]','unused','unused[*]'])
def test_zero_never_fabricates_output(expr,monkeypatch):
    d=configured({'count':0},{'output':[output('x','literal')]})
    d['main.tf']['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['security_group_id']=out(expr,'x')
    r,i,s=setup(d,monkeypatch);assert s['analysis_restricted'],s
    assert next(x.attributes['security_group_id'] for x in r if x.id.endswith('.receive'))=='${cloudpath_unresolved.module_value}'


def test_zero_does_not_override_blocked_policy(monkeypatch):
    d=configured({'count':0},{})
    d['main.tf']['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['referenced_security_group_id']=out('b','sg')
    r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']=='BLOCKED'


def test_actual_hcl_zero_static():
    files={'main.tf':'''module "unused" {
 source="./unused"
 count=0
 x=["a","b"]
}''','unused/main.tf':'''variable "x" { type=list(string) }
output "literal" { value="fixed" }'''}
    r,_,s=load_snapshot([zip_bytes(files)],root='.')
    assert not r
    assert not any('Empty local Module' in w for w in s['warnings']),s
    assert s['analysis_restricted'] # no endpoints: independent eligibility remains
