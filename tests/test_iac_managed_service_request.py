import copy
import json
import pytest
from backend.iac.managed_service_request import evaluate_hcl_service_request, evaluate_plan_service_request
from backend.iac.managed_services import project_hcl_services
from test_iac_managed_service_paths import fixture, DOC
from test_iac_managed_services import r,plan
from test_plan_adapter import row
from test_aws_s3_authorization_evidence import sample


def raw(v):return json.dumps(v).encode()


def checked_plan(d):
    rows=d['planned_values']['root_module']['resources']
    for rr,c in zip(rows,d['resource_changes']):c['change']['after']=copy.deepcopy(rr['values'])
    return d


def alb(source='hcl'):
    d=fixture(source=source)
    rule=fixture(rule=True,source=source)
    if source=='hcl':d.append(rule[2]);return d
    d['planned_values']['root_module']['resources'].append(rule['planned_values']['root_module']['resources'][2])
    d['resource_changes'].append(rule['resource_changes'][2]);return checked_plan(d)


def req(**kw):return dict(kind='ALB_RULE',address='aws_lb_listener.a',host='private.example',path='/api',complete_rules=True,**kw)


def run(d,q,source='hcl'):
    out=evaluate_hcl_service_request(d,raw(q)) if source=='hcl' else evaluate_plan_service_request(raw(d),raw(q))
    assert out['authorization_status']=='UNKNOWN' and out['connectivity_status']=='NOT_EVALUATED' and out['runtime_state']=='NOT_OBSERVED'
    assert out['complete'] is False and out['inventory_registration']=='NOT_PERFORMED'
    assert 'private.example' not in repr(out) and 'private-secret' not in repr(out)
    return out


@pytest.mark.parametrize('source',['hcl','plan'])
@pytest.mark.parametrize('match',[True,False])
def test_request_selection(source,match):
    q=req();q['host']='private.example' if match else 'unmatched.example';o=run(alb(source),q,source)
    assert o['status']=='FORWARD_CONFIGURATION_CANDIDATE'
    assert o['selected_rule']==('aws_lb_listener_rule.a' if match else 'aws_lb_listener.a')
    assert len(o['targets'])==2 and o['rule_selection']=='RULE_MATCH_CANDIDATE'


def test_no_completeness():
    q=req();q['complete_rules']=False;assert run(alb(),q)['reason']=='RULE_SET_COMPLETENESS_NOT_ASSERTED'


@pytest.mark.parametrize('condition,reason',[([{'http_header':[{'values':['secret']}]}],'EARLIER_RULE_UNRESOLVED'),([{'host_header':[{'regex_values':['private.example']}]}],'EARLIER_RULE_UNRESOLVED'),([{'host_header':[{'values':['*']} ]},{'host_header':[{'values':['*']}]}],'EARLIER_RULE_UNRESOLVED'),([{'host_header':[{'values':['*']} ]},{'path_pattern':[{'values':['/wrong']}]}], 'ASSERTED_RULE_SET_ONLY')])
def test_condition_handling(condition,reason):
    d=alb();d[-1].attributes['condition']=condition;assert run(d,req())['reason']==reason


def test_ordering():
    d=alb();other=copy.deepcopy(d[-1].attributes);other['priority']=1;other['condition']=[{'path_pattern':[{'values':['/api']}]}];d.append(r('aws_lb_listener_rule.early',**other));o=run(d,req());assert o['selected_rule']=='aws_lb_listener_rule.early' and len(o['evaluated_rules'])==1


@pytest.mark.parametrize('mutation,reason',[('duplicate','RULE_PRIORITY_UNRESOLVED_OR_DUPLICATE'),('unlinked','RULE_LISTENER_UNRESOLVED'),('transform','RULE_TRANSFORM_UNSUPPORTED'),('stickiness','FORWARD_STICKINESS_UNSUPPORTED'),('redirect','SELECTED_FORWARDING_UNRESOLVED')])
def test_rule_ambiguity(mutation,reason):
    d=alb();attrs=d[-1].attributes
    if mutation=='duplicate':d.append(r('aws_lb_listener_rule.b',**copy.deepcopy(attrs)))
    if mutation=='unlinked':attrs['listener_arn']='${var.listener}'
    if mutation=='transform':attrs['transform']=[{}]
    if mutation=='stickiness':attrs['action'][0]['forward'][0]['stickiness']=[{'enabled':True}]
    if mutation=='redirect':attrs['action'][0]['type']='redirect'
    assert run(d,req())['reason']==reason


def test_zero_weight_not_selected():
    d=alb();d[-1].attributes['action'][0]['forward'][0]['target_group'][0]['weight']=0;o=run(d,req());assert len(o['targets'])==1 and o['targets'][0]['address']=='aws_lb_target_group.a'


@pytest.mark.parametrize('mutation,reason',[('incomplete','INPUT_CONTEXT_INCOMPLETE'),('after','EARLIER_RULE_UNRESOLVED'),('unknown','EARLIER_RULE_UNRESOLVED'),('sensitive','EARLIER_RULE_UNRESOLVED'),('metadata','INPUT_CONTEXT_INCOMPLETE'),('missing_change','INPUT_CONTEXT_INCOMPLETE'),('unknown_transform','RULE_TRANSFORM_UNSUPPORTED')])
def test_plan_verification(mutation,reason):
    d=alb('plan');c=d['resource_changes'][-1]
    if mutation=='incomplete':d['complete']=False
    if mutation=='after':c['change']['after']['condition']=[]
    if mutation=='unknown':c['change']['after_unknown']['condition']=True
    if mutation=='sensitive':c['change']['after_sensitive']['condition']=True
    if mutation=='metadata':c['type']='aws_s3_bucket'
    if mutation=='missing_change':d['resource_changes'].pop()
    if mutation=='unknown_transform':c['change']['after_unknown']['transform']=True
    assert run(d,req(),'plan')['reason']==reason


def policy(kind,effect='Deny'):
    q=sample()['request'];q['resource']='arn:aws:s3:::private-secret/a'
    doc=json.dumps({'Version':'2012-10-17','Statement':[{'Effect':effect,'Principal':'*','Action':'s3:GetObject','Resource':'arn:aws:s3:::private-secret/*'}]})
    return doc,{'kind':'S3_POLICY','address':kind+'.a','request':q}


@pytest.mark.parametrize('source',['hcl','plan'])
@pytest.mark.parametrize('kind',['aws_s3_bucket_policy','aws_vpc_endpoint'])
@pytest.mark.parametrize('effect,expected',[('Deny','EXPLICIT_DENY'),('Allow','ALLOW_CANDIDATE')])
def test_policy_selected_document(source,kind,effect,expected):
    doc,q=policy(kind,effect);d=[r(kind+'.a',policy=doc)] if source=='hcl' else checked_plan(plan([row(kind,'a',{'policy':doc})]));o=run(d,q,source)
    assert o['status']=='DOCUMENT_EVALUATED' and o['document_match_status']==expected and o['attachment_status']=='NOT_EVALUATED'


@pytest.mark.parametrize('mutation,reason',[('sensitive','POLICY_VALUE_UNRESOLVED'),('after','POLICY_VALUE_UNRESOLVED'),('invalid','POLICY_DOCUMENT_UNSUPPORTED'),('cross','REQUEST_SCOPE_UNSUPPORTED')])
def test_policy_fail_closed(mutation,reason):
    k='aws_s3_bucket_policy';doc,q=policy(k)
    if mutation=='invalid':doc='{}'
    d=checked_plan(plan([row(k,'a',{'policy':doc})]));c=d['resource_changes'][0]['change']
    if mutation=='sensitive':c['after_sensitive']['policy']=True
    if mutation=='after':c['after']['policy']='{}'
    if mutation=='cross':q['request']['bucket_account']='999999999999'
    assert run(d,q,'plan')['reason']==reason


@pytest.mark.parametrize('key,value',[('host','a..b'),('path','/../a'),('path','//a'),('complete_rules',1),('kind','unknown')])
def test_invalid_request(key,value):
    q=req();q[key]=value
    with pytest.raises(ValueError):run(alb(),q)


def test_duplicate_json():
    with pytest.raises(ValueError):evaluate_hcl_service_request(alb(),b'{"kind":"ALB_RULE","kind":"S3_POLICY"}')


def test_no_request_no_projection_change():
    assert 'request_evaluation' not in project_hcl_services(alb())


def test_no_selected_address():
    q=req();q['address']='aws_lb_listener.private_missing';o=run(alb(),q);assert o['address'] is None and o['status']=='UNKNOWN'


def test_duplicate_hcl_context():
    d=alb();d.append(d[-1]);assert run(d,req())['reason']=='INPUT_CONTEXT_INCOMPLETE'


@pytest.mark.parametrize('source',['hcl','plan'])
def test_instance_attachment_binding(source):
    d=alb(source)
    if source=='hcl':
        d[2].attributes['target_type']='instance'
        d.extend([r('aws_instance.target'),r('aws_lb_target_group_attachment.attach',target_group_arn='${aws_lb_target_group.z.arn}',target_id='${aws_instance.target.id}',port=8080)])
    else:
        rows=d['planned_values']['root_module']['resources'];rows[2]['values']['target_type']='instance'
        new=[row('aws_instance','target',{'id':'private-instance'}),row('aws_lb_target_group_attachment','attach',{'target_group_arn':'private-aws_lb_target_group.z','target_id':'private-instance','port':8080})]
        rows.extend(new);d['resource_changes'].extend(plan(new)['resource_changes']);checked_plan(d)
    o=run(d,req(),source);assert o['status']=='FORWARD_CONFIGURATION_CANDIDATE'
    b=o['path_bindings'][0];assert b['bindings']==[{'kind':'INSTANCE_ATTACHMENT_DECLARATION','address':'aws_lb_target_group_attachment.attach','target_address':'aws_instance.target','port':8080}]
    assert b['complete'] is False and b['membership_status']=='NOT_OBSERVED' and 'private-instance' not in repr(o)


def test_no_implicit_attachment_port():
    d=alb();d[2].attributes['target_type']='instance';d.extend([r('aws_instance.target'),r('aws_lb_target_group_attachment.attach',target_group_arn='${aws_lb_target_group.z.arn}',target_id='${aws_instance.target.id}')]);b=run(d,req())['path_bindings'][0];assert b['bindings']==[] and b['unresolved_binding_count']==1


@pytest.mark.parametrize('mapped',[True,False])
def test_ecs_binding(mapped):
    d=alb();d.extend([r('aws_ecs_task_definition.task',network_mode='awsvpc',container_definitions=json.dumps([{'name':'private-container','portMappings':[{'containerPort':80,'hostPort':80,'protocol':'tcp'}]}])),r('aws_ecs_service.svc',launch_type='FARGATE',task_definition='${aws_ecs_task_definition.task.arn}',load_balancer=[{'target_group_arn':'${aws_lb_target_group.z.arn}','container_name':'private-container','container_port':80 if mapped else 81}])])
    o=run(d,req());b=o['path_bindings'][0];assert bool(b['bindings']) is mapped and 'private-container' not in repr(o)
    if mapped:assert b['bindings'][0]['task_definition']=='aws_ecs_task_definition.task'


def test_explicit_endpoint_type_conflict():
    k='aws_vpc_endpoint';doc,q=policy(k);q['request']['endpoint_type']='Gateway';assert run([r(k+'.a',policy=doc,vpc_endpoint_type='Interface')],q)['reason']=='ASSERTED_ENDPOINT_TYPE_CONFLICT'


def test_omitted_hcl_rule_provider():
    d=alb();d[-1].provider='nonaws';assert run(d,req())['reason']=='INPUT_CONTEXT_INCOMPLETE'
