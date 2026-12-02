"""Regression for pinned HCL parser lexical JSON-string handling."""
import copy
import json
import pytest
from backend.iac.terraform_parser import resources_from_document
from backend.iac.managed_service_config import ecs_mapping_status
from backend.iac.managed_service_segment import evaluate_hcl_service_segment
from test_iac_managed_service_segment import data, attr


def parsed(raw, kind='aws_ecs_task_definition'):
    doc={'resource':[{kind:{'a':{'container_definitions':raw}}}]}
    original=copy.deepcopy(doc)
    result=resources_from_document(doc)[0].attributes['container_definitions']
    assert doc==original
    return result


def payload(name='web'):
    return json.dumps([{'name':name,'portMappings':[{'containerPort':443,'hostPort':443,'protocol':'tcp'}]}])


def status(raw):
    return ecs_mapping_status({'load_balancer':[{'container_name':'web'}]}, {'container_definitions':raw},443)


@pytest.mark.parametrize('name',['web','web"quote','web\\slash','web\nline','한글'])
def test_single_literal_decode(name):
    text=payload(name)
    assert parsed(json.dumps(text))==text
    assert parsed(text)==text


def test_scope_only_ecs():
    raw=json.dumps(payload())
    assert parsed(raw,'aws_instance')==raw[1:-1]
    assert status(raw)=='UNKNOWN'  # model/Plan evaluator does not unescape input
    assert status(parsed(raw))=='SUPPORTED_CONFIG_CANDIDATE'


@pytest.mark.parametrize('raw',[
    '"[{}]${var.x}"','"[{}]%{ if true }"',r'"\u0024{var.x}"',
    r'"\u0025{ if true }"',r'"\/[{}]"',r'"\b[{}]"',r'"\f[{}]"',
    r'"\uD800"',r'"\uD83D\uDE00"',r'"\q[{}]"','"[{}]',
    '"'+ 'x'*262144+'"',json.dumps(json.dumps(payload())),
    json.dumps('[{"name":"web","name":"web","portMappings":[]}]'),
    json.dumps('[NaN]'),json.dumps('${jsonencode(var.x)}')],
    ids=['template','directive','escaped-template','escaped-directive','slash','backspace','formfeed','surrogate','surrogate-pair','invalid-escape','missing-quote','size','double-encoded','duplicate','nonfinite','expression'])
def test_invalid_or_unsupported_remains_unknown(raw):
    assert status(parsed(raw))=='UNKNOWN'


@pytest.mark.parametrize('scenario,expected,step',[('reachable','REACHABLE',None),('response','BLOCKED','RET02'),('multiple','BLOCKED','REQ01')])
def test_lexical_model_segment(scenario,expected,step):
    rs,q=data('ALB_BACKEND',True)
    if scenario=='response':attr(rs,'aws_network_acl.b')['egress']=[]
    if scenario=='multiple':
        attr(rs,'aws_security_group.a')['egress']=[];attr(rs,'aws_network_acl.b')['ingress']=[]
    doc={'resource':[{x.id.split('.')[0]:{x.name:copy.deepcopy(x.attributes)}} for x in rs]}
    task=next(v['a'] for b in doc['resource'] for k,v in b.items() if k=='aws_ecs_task_definition')
    task['container_definitions']=json.dumps(task['container_definitions'])
    o=evaluate_hcl_service_segment(resources_from_document(doc),json.dumps(q).encode())
    assert (o['segment_prediction'],o['first_blocker_step'])==(expected,step)
    assert o['authorization_status']=='UNKNOWN' and o['connectivity_status']=='NOT_EVALUATED' and not o['complete']


@pytest.mark.parametrize('scenario,expected,step',[('reachable','REACHABLE',None),('response','BLOCKED','RET02'),('multiple','BLOCKED','REQ01')])
def test_actual_hcl_ecs_segment(scenario,expected,step):
    from backend.iac.managed_service_web import _root_resources
    rs,q=data('ALB_BACKEND',True)
    if scenario=='response':attr(rs,'aws_network_acl.b')['egress']=[]
    if scenario=='multiple':
        attr(rs,'aws_security_group.a')['egress']=[];attr(rs,'aws_network_acl.b')['ingress']=[]
    def expr(v):
        if isinstance(v,str) and v.startswith('${') and v.endswith('}'):return v[2:-1]
        if isinstance(v,list):return '['+', '.join(expr(x) for x in v)+']'
        if isinstance(v,dict):return '{ '+', '.join(k+' = '+expr(x) for k,x in v.items())+' }'
        return json.dumps(v)
    def body(attrs):
        lines=[]
        for k,v in attrs.items():
            if k in {'ingress','egress','default_action','network_configuration','load_balancer'} and isinstance(v,list) and v:
                lines.extend(k+' {\n'+body(x)+'\n}' for x in v)
            else:lines.append(k+' = '+expr(v))
        return '\n'.join(lines)
    text='\n'.join('resource '+json.dumps(x.id.split('.')[0])+' '+json.dumps(x.name)+' {\n'+body(x.attributes)+'\n}' for x in rs)
    result=_root_resources([('segment.tf',text.encode())])
    assert attr(result,'aws_ecs_task_definition.a')['container_definitions']==attr(rs,'aws_ecs_task_definition.a')['container_definitions']
    o=evaluate_hcl_service_segment(result,json.dumps(q).encode())
    assert (o['segment_prediction'],o['first_blocker_step'])==(expected,step)
