"""Bounded tuple and explicit optional default normalization; no provider execution."""
import copy
import pytest
from backend.iac.terraform_parser import _var_value, _MISSING, resolve_root_documents
from test_local_modules import fixture, expand, var, resource
from test_module_session import v
from test_composite_modules import bridge
from test_upload_snapshot import _indexed_doc, _dynamic_policy, _h2c_snapshot, payload, web

@pytest.mark.parametrize('schema,value,expected', [
    ('tuple([string,number,bool])',['10.0.0.0/16',443,True],['10.0.0.0/16',443,True]),
    ('tuple([])',[],[]),
    ('${tuple([string, list(number)])}',['tcp',[443,8443]],['tcp',[443,8443]]),
    ('object({cidr=optional(string,"10.0.0.0/16")})',{}, {'cidr':'10.0.0.0/16'}),
    ('object({port=optional(number,443)})',{'port':8443},{'port':8443}),
    ('object({flag=optional(bool,false)})',{}, {'flag':False}),
    ('object({port=optional(number,-1)})',{}, {'port':-1}),
    ('object({ports=optional(list(number),[443,8443])})',{}, {'ports':[443,8443]}),
    ('object({child=optional(object({port=optional(number,443)}),{})})',{}, {'child':{'port':443}}),
    ('list(object({port=optional(number,443)}))',[{}, {'port':22}], [{'port':443},{'port':22}]),
    ('map(object({port=optional(number,443)}))',{'a':{},'b':{'port':22}}, {'a':{'port':443},'b':{'port':22}}),
    ('tuple([object({enabled=optional(bool,true)}),number])',[{},443],[{'enabled':True},443]),
])
def test_explicit_defaults(schema,value,expected):
    original=copy.deepcopy(value)
    got=_var_value({'type':schema},value)
    assert got==expected and value==original
    if isinstance(got,(list,dict)):
        got.clear()
        assert _var_value({'type':schema},value)==expected

@pytest.mark.parametrize('schema,value', [
    ('tuple([string,number])',['tcp']),
    ('tuple([string,number])',['tcp',443,True]),
    ('tuple([string,number])',['tcp','443']),
    ('tuple([string,number])',['tcp',True]),
    ('tuple([string,number])',{'0':'tcp','1':443}),
    ('tuple([optional(number,443)])',[443]),
    ('object({p=optional(number,"443")})',{'p':443}),
    ('object({p=optional(number,443)})',{'p':False}),
    ('object({p=optional(number,443)})',{'p':None}),
    ('object({p=optional(number)})',{}),
    ('object({p=optional(number,null)})',{}),
    ('object({p=optional(number,var.secret)})',{}),
    ('object({p=optional(string,"${var.secret}")})',{}),
    ('object({p=optional(number,9007199254740992)})',{}),
    ('object({p=optional(number,443)})',{'extra':1}),
    ('object({p=optional(number,443),p=number})',{'p':1}),
    ('object({p=optional(map(number),{a=1,a=2})})',{}),
    ('object({p=optional(number,443)}) trailing',{}),
    ('object({p=optional(number,443),required=string})',{}),
    ('object({p=optional(number,443)})',{'p':'${local.unknown}'}),
])
def test_unsupported_conversion_stays_unknown(schema,value):
    # H2g.1k: these four formerly unsupported inputs now have a bounded,
    # explicit conversion. Retain each original case/ID and assert its value.
    converted = _var_value({'type':schema},value)
    if schema == 'tuple([string,number])' and value == ['tcp','443']:
        assert converted == ['tcp',443]
    elif schema == 'object({p=optional(number,"443")})' and value == {'p':443}:
        assert converted == {'p':443}
    elif schema == 'object({p=optional(number,443)})' and (value == {'p':None} or value == {'extra':1}):
        assert converted == {'p':443}
    elif schema in ('object({p=optional(number)})', 'object({p=optional(number,null)})') and value == {}:
        assert converted == {'p':None}
    else:
        assert converted is _MISSING

@pytest.mark.parametrize('mode',['root_default','root_override','child_default','child_input'])
def test_optional_module_scope(mode):
    d=fixture();root=d['main.tf'];net=d['modules/net/main.tf']
    schema='object({cidr=optional(string,"10.0.0.0/16")})'; overrides=None
    if mode.startswith('root'):
        root['variable']=[var('config',type=schema,default={})]
        root['module'][1]['net']['cidr']=v('config.cidr')
        if mode=='root_override':overrides={'config':{'cidr':'10.2.0.0/16'}}
    else:
        net['variable']=[var('config',type=schema,default={})]
        net['resource'][0]['aws_vpc']['main']['cidr_block']=v('config.cidr')
        del root['module'][1]['net']['cidr']
        if mode=='child_input':root['module'][1]['net']['config']={'cidr':'10.2.0.0/16'}
    before=copy.deepcopy(d);r,_,w,_=expand(d,overrides=overrides)
    assert not w,w;assert d==before
    assert next(x.attributes['cidr_block'] for x in r if x.id=='module.net.aws_vpc.main')==('10.2.0.0/16' if mode in ('root_override','child_input') else '10.0.0.0/16')

@pytest.mark.parametrize('port,expected',[ (443,'REACHABLE'), (49152,'BLOCKED') ])
def test_optional_dynamic_policy(port,expected,monkeypatch):
    d=_indexed_doc();a=d['resource'][3]['aws_security_group']['x'];a.pop('ingress')
    d.setdefault('variable',[]).append(var('rules',type=f'list(object({{port=optional(number,{port})}}))',default=[{}]))
    a['dynamic']=[_dynamic_policy('ingress','${var.rules}',dict(protocol='tcp',from_port='${ingress.value.port}',to_port='${ingress.value.port}',cidr_blocks=['10.0.0.0/16']))]
    r,identity,snap=_h2c_snapshot(d,monkeypatch);assert not snap['analysis_restricted'],snap
    assert all(x.attributes['ingress'][0]['from_port']==port for x in r if x.id.startswith('aws_security_group.x'))
    app=web.AnalysisApp(r,identity,snap);o=app.analyze(payload(app)); assert o['predicted_connectivity']==expected,o

@pytest.mark.parametrize('flag',[{'sensitive':True},{'validation':[{}]}])
def test_optional_sensitive_or_unverified(flag):
    assert _var_value({'type':'object({p=optional(number,443)})',**flag},{}) is _MISSING


def test_invalid_declared_default_cannot_be_overridden():
    doc={'variable':[var('config',type='object({cidr=optional(string,"10.0.0.0/16")})',default={'cidr':False})], 'resource':[resource('aws_vpc','v',cidr_block=v('config.cidr'))]}
    r,_=resolve_root_documents([doc],{'config':{}})
    assert r[0]['resource'][0]['aws_vpc']['v']['cidr_block']==v('config.cidr')


def test_symbolic_optional_does_not_emit_surrogate():
    d=bridge('object({subnet=string,groups=list(string),ip=optional(string,"10.0.1.10")})')
    r,_,w,_=expand(d);assert w
    assert next(x.attributes['subnet_id'] for x in r if x.id=='module.compute.aws_instance.web')=='${cloudpath_unresolved.module_value}'


def test_actual_hcl_optional_default_module():
    from backend.iac.upload_snapshot import load_snapshot
    from test_module_session import zip_bytes
    files={'main.tf': '''variable "config" {
  type = object({ cidr = optional(string, "10.0.0.0/16"), port = optional(number, 443) })
  default = {}
}
module "net" {
  source = "./net"
  cidr = var.config.cidr
}
''', 'net/main.tf': '''variable "cidr" { type = string }
resource "aws_vpc" "v" { cidr_block = var.cidr }
'''}
    r,_,_=load_snapshot([zip_bytes(files)],root='.')
    assert next(x.attributes['cidr_block'] for x in r if x.id=='module.net.aws_vpc.v')=='10.0.0.0/16'
