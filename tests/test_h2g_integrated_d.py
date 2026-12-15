"""Typed Module arguments: explicit null and explicit conversion, no implicit widening."""
import copy
import pytest
from backend.iac.terraform_parser import _var_value, _MISSING
from test_module_session import project, setup, run

@pytest.mark.parametrize('schema,raw', [('string',6),('string',True),('bool','true'),('list(string)',[6]),('map(bool)',{'x':'false'}),('object({p=string})',{'p':6}),('object({p=optional(string,6)})',{}),('object({p=optional(bool,"true")})',{})])
def test_implicit_conversion_contract_unchanged(schema,raw):
    assert _var_value({'type':schema},raw) is _MISSING

def configure(d, value, schema):
    root=d['main.tf']; child=d['node/main.tf']
    child['variable'].append({'cfg':{'type':schema}})
    root['module'][0]['a']['cfg']={'protocol':'-1','port':0}
    root['module'][1]['b']['cfg']=copy.deepcopy(value)
    row=child['resource'][5]['aws_network_acl']['x']['ingress'][0]
    row.update(protocol='${var.cfg.protocol}',from_port='${var.cfg.port}',to_port='${var.cfg.port}')

@pytest.mark.parametrize('protocol',['6','${tostring(6)}'])
@pytest.mark.parametrize('default',[443,8443])
@pytest.mark.parametrize('port',[None,'443','8443','${tonumber("443")}'])
def test_child_typed_network_policy(protocol,default,port,monkeypatch):
    d=project(False)
    configure(d,{'protocol':protocol,'port':port},f'object({{protocol=string,port=optional(number,{default})}})')
    before=copy.deepcopy(d); resources,i,snapshot=setup(d,monkeypatch)
    assert d==before and not snapshot['analysis_restricted'],snapshot
    _,result=run(resources,i,snapshot)
    selected=default if port is None else 443 if port=='${tonumber("443")}' else int(port)
    assert result['predicted_connectivity']==('REACHABLE' if selected==443 else 'BLOCKED'),result
    if selected==443: assert result['session_trace']['response']['status']=='PASS'

@pytest.mark.parametrize('value',[
    {'protocol':6,'port':None}, {'protocol':True,'port':None},
    {'protocol':'6','port':'null'}, {'protocol':'6','port':'${var.missing}'},
    {'protocol':'6','port':True}, {'protocol':'6','port':None,'unused':'${var.secret}'},
    {'protocol':'${tostring(aws_security_group.x.id)}','port':None},
    {'protocol':'${data.aws_vpc.x.id}','port':None}, {'protocol':None,'port':None},
    {'protocol':'6','port':None,'unused':'${file("secret")}'},
    {'protocol':'6','port':None,'__is_block__':True},
])
def test_child_invalid_value_restricted(value,monkeypatch):
    d=project(False); configure(d,value,'object({protocol=string,port=optional(number,443)})')
    before=copy.deepcopy(d); _,_,snapshot=setup(d,monkeypatch)
    assert d==before and snapshot['analysis_restricted'],snapshot

@pytest.mark.parametrize('spec',[{'sensitive':True},{'default':{'protocol':6,'port':443}},{'validation':[]}])
def test_child_typed_boundary_rejects_invalid_declaration(spec,monkeypatch):
    d=project(False); configure(d,{'protocol':'6','port':None},'object({protocol=string,port=optional(number,443)})')
    d['node/main.tf']['variable'][-1]['cfg'].update(spec)
    before=copy.deepcopy(d);_,_,snapshot=setup(d,monkeypatch)
    assert d==before and snapshot['analysis_restricted'],snapshot

@pytest.mark.parametrize('schema',['object({protocol=string,port=number})','object({protocol=string,port=optional(number)})','map(string)'])
def test_null_without_supported_default_restricted(schema,monkeypatch):
    d=project(False);configure(d,{'protocol':'6','port':None},schema)
    before=copy.deepcopy(d);_,_,snapshot=setup(d,monkeypatch)
    assert d==before and snapshot['analysis_restricted'],snapshot
