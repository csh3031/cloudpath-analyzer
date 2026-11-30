"""H2d.5c.2: bounded inactive declaration audit, never instantiate children."""
import copy
import pytest
from backend.iac.upload_snapshot import load_snapshot
from test_local_modules import mod, var, output, resource, expand
from test_module_session import setup, run, zip_bytes, out
from test_empty_module_declaration import configured


def tree(call=None, leaf=None):
    d=configured({'count':0},{'module':[call or mod('leaf','./leaf')]})
    d['unused/leaf/main.tf']={} if leaf is None else leaf
    return d


@pytest.mark.parametrize('meta',[{}, {'count':0}, {'count':2}, {'for_each':{}}, {'for_each':{'dev':'a','prod':'b'}}])
@pytest.mark.parametrize('leaf,args',[({},{}),({'variable':[var('x',type='string')],'output':[output('x','fixed')]},{'x':'valid'})])
def test_static_nested(meta,leaf,args,monkeypatch):
    d=tree(mod('leaf','./leaf',**meta,**args),leaf); before=copy.deepcopy(d)
    r,i,s=setup(d,monkeypatch)
    assert d==before and not s['analysis_restricted'],s
    assert not any(x.id.startswith('module.unused.') for x in r)
    assert not any(c['address'].startswith('module.unused.module.') for c in s['module_calls'])
    _,o=run(r,i,s); assert o['predicted_connectivity']=='REACHABLE'
    assert o['session_trace']['response']['status']=='PASS'


@pytest.mark.parametrize('case,diagnostic',[
    ('remote','Remote or non-local Module is unsupported in V1; no download'),
    ('escape','Remote or non-local Module is unsupported in V1; no download'),
    ('self','Local Module source cycle'),('ancestor','Local Module source cycle'),
    ('missing','Local Module source missing from ZIP'),
    ('providers','Unsupported local Module meta-arguments'),('depends','Unsupported local Module meta-arguments'),
    ('negative','Unresolved local Module repetition'),('bool','Unresolved local Module repetition'),
    ('both','Unresolved local Module repetition'),('unknown','Unresolved local Module repetition'),
    ('badkey','Unresolved local Module repetition'),('list','Unresolved local Module repetition'),
    ('missing_input','Empty local Module required input missing'),('extra_input','Empty local Module undeclared or reserved input'),
    ('iteration','Empty local Module declaration validation pending'),('sensitive','Empty local Module declaration validation pending'),
    ('duplicate','Empty local Module duplicate or invalid declaration'),
])
def test_invalid_nested(case,diagnostic,monkeypatch):
    d=tree(); spec=d['unused/main.tf']['module'][0]['leaf']; leaf=d['unused/leaf/main.tf']
    if case=='remote':spec['source']='git::https://example.invalid/remote'
    if case=='escape':spec['source']='../../outside'
    if case=='self':spec['source']='./'
    if case=='ancestor':spec['source']='../'
    if case=='missing':spec['source']='./missing'
    if case=='providers':spec['providers']={'aws':'${aws.other}'}
    if case=='depends':spec['depends_on']=[]
    if case=='negative':spec['count']=-1
    if case=='bool':spec['count']=True
    if case=='both':spec.update(count=0,for_each={})
    if case=='unknown':spec['count']='${var.unknown}'
    if case=='badkey':spec['for_each']={'bad.key':'a'}
    if case=='list':spec['for_each']=['a']
    if case=='missing_input':leaf['variable']=[var('x')]
    if case=='extra_input':spec['x']='literal'
    if case=='iteration':spec.update(count=2,x='${count.index}');leaf['variable']=[var('x',type='number')]
    if case=='sensitive':leaf['variable']=[var('x',default='secret',sensitive=True)]
    if case=='duplicate':d['unused/other.tf']={'module':[mod('leaf','./leaf')]}
    r,_,s=setup(d,monkeypatch);assert s['analysis_restricted'],s
    assert diagnostic in s['warnings'] and 'Empty local Module declaration validation pending' in s['warnings']
    assert not any(x.id.startswith('module.unused.') for x in r)


@pytest.mark.parametrize('blocks,diagnostic',[
    ([resource('aws_vpc','x',cidr_block='10.9.0.0/16')],'Empty local Module resource schema validation pending'),
    ([resource('aws_vpc','x'),resource('aws_vpc','x')],'Empty local Module duplicate resource declaration'),
    ([resource('aws_vpc','bad.name')],'Empty local Module invalid resource declaration'),
    ([{'aws_vpc':{'x':[]}}],'Empty local Module invalid resource declaration'),
    ([resource('aws_vpc','x',count=0,for_each={})],'Empty local Module conflicting resource repetition'),
])
def test_resource_bearing_nested_remains_pending(blocks,diagnostic,monkeypatch):
    r,_,s=setup(tree(leaf={'resource':blocks}),monkeypatch)
    assert s['analysis_restricted'] and diagnostic in s['warnings'],s
    assert not any(x.id.startswith('module.unused.') for x in r)


def test_nested_same_source_is_checked_per_call(monkeypatch):
    d=tree(mod('leaf','./leaf',x='a'),{'variable':[var('x',type='string')]})
    d['unused/main.tf']['module'].append(mod('other','./leaf',x=42))
    r,_,s=setup(d,monkeypatch);assert s['analysis_restricted']
    assert 'Empty local Module declaration validation pending' in s['warnings']


def test_inactive_depth_limit():
    d={'main.tf':{'module':[mod('a','./a',count=0)]}}
    path='a'
    for _ in range(9):
        d[path+'/main.tf']={'module':[mod('next','./a')]};path+='/a'
    d[path+'/main.tf']={}
    r,_,w,c=expand(d);assert not r and len(c)==1 and 'Empty local Module declaration depth limit' in w


def test_inactive_work_limit():
    d={'main.tf':{'module':[mod('a','./a',count=0)]},'a/main.tf':{'module':[mod('m'+str(i),'./leaf') for i in range(64)]},'a/leaf/main.tf':{}}
    r,_,w,c=expand(d);assert not r and len(c)==1 and 'Empty local Module declaration work limit' in w


def test_nested_static_does_not_override_blocked_policy(monkeypatch):
    d=tree();d['main.tf']['resource'][2]['aws_vpc_security_group_ingress_rule']['receive']['referenced_security_group_id']=out('b','sg')
    r,i,s=setup(d,monkeypatch);assert not s['analysis_restricted'],s
    _,o=run(r,i,s);assert o['predicted_connectivity']=='BLOCKED'


def test_actual_hcl_nested_static():
    files={'main.tf':'module "unused" {\n source="./unused"\n count=0\n}',
           'unused/main.tf':'module "leaf" {\n source="./leaf"\n count=2\n x="literal"\n}',
           'unused/leaf/main.tf':'variable "x" { type=string }\noutput "fixed" { value="fixed" }'}
    r,_,s=load_snapshot([zip_bytes(files)],root='.')
    assert not r and not any('Empty local Module' in w for w in s['warnings']),s
    assert s['analysis_restricted'] # independent endpoint eligibility


@pytest.mark.parametrize('kind', ['variable','output','module'])
def test_malformed_declaration_stays_pending(kind,monkeypatch):
    r,_,s=setup(tree(leaf={kind:[{'__is_block__':True}]}),monkeypatch)
    assert s['analysis_restricted'] and 'Empty local Module duplicate or invalid declaration' in s['warnings']


def test_resource_and_remote_nested_both_reported(monkeypatch):
    d=tree(leaf={'resource':[resource('aws_vpc','x')], 'module':[mod('remote','https://example.invalid/a')]})
    r,_,s=setup(d,monkeypatch);assert s['analysis_restricted']
    assert 'Empty local Module resource schema validation pending' in s['warnings']
    assert 'Remote or non-local Module is unsupported in V1; no download' in s['warnings']
    assert not any(x.id.startswith('module.unused.') for x in r)
