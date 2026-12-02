import copy
import json
import pytest
from backend.iac.managed_service_segment import evaluate_hcl_service_segment
from backend.iac.terraform_parser import resources_from_document
from test_session_analyzer import fixture as session_fixture, ref


def r(address, **attrs):
    kind,name=address.split('.')
    return resources_from_document({'resource':[{kind:{name:attrs}}]})[0]


def data(kind='ALB_BACKEND',ecs=False):
    rs=[r(x.id,**x.attributes) for x in session_fixture()]
    # Use the direct fixture's exact route, SG and ACL model, with explicit RT association.
    rs.extend([r('aws_route_table.main',vpc_id=ref('aws_vpc.main'),route=[]),
               *[r('aws_route_table_association.'+s,subnet_id=ref('aws_subnet.'+s),route_table_id=ref('aws_route_table.main')) for s in ('a','b')]])
    destport=443
    if ecs:
        rs.extend([r('aws_ecs_task_definition.a',network_mode='awsvpc',container_definitions=json.dumps([{'name':'web','portMappings':[{'containerPort':443,'hostPort':443,'protocol':'tcp'}]}])),
                   r('aws_ecs_service.a',launch_type='FARGATE',task_definition='${aws_ecs_task_definition.a.arn}',network_configuration=[{'subnets':[ref('aws_subnet.b' if kind=='ALB_BACKEND' else 'aws_subnet.a')],'security_groups':[ref('aws_security_group.b' if kind=='ALB_BACKEND' else 'aws_security_group.a')]}],load_balancer=[{'target_group_arn':'${aws_lb_target_group.a.arn}','container_name':'web','container_port':443}] if kind=='ALB_BACKEND' else [])])
    q={'kind':kind,'source_port':49152,'assumptions':{k:True for k in ('complete_config','complete_nacl_config','complete_routing_config','assume_direct_private','assume_tracked_response')}}
    if kind=='ALB_BACKEND':
        rs.extend([r('aws_lb.a',load_balancer_type='application',ip_address_type='ipv4',subnets=[ref('aws_subnet.a'),ref('aws_subnet.b')],security_groups=[ref('aws_security_group.a')]),
                   r('aws_lb_listener.a',load_balancer_arn='${aws_lb.a.arn}',port=443,protocol='HTTPS',default_action=[{'type':'forward','target_group_arn':'${aws_lb_target_group.a.arn}'}]),
                   r('aws_lb_target_group.a',port=443,protocol='HTTP',target_type='ip' if ecs else 'instance',ip_address_type='ipv4',vpc_id=ref('aws_vpc.main'))])
        if not ecs:rs.append(r('aws_lb_target_group_attachment.a',target_group_arn='${aws_lb_target_group.a.arn}',target_id=ref('aws_instance.b'),port=443))
        q.update(alb_request={'kind':'ALB_RULE','address':'aws_lb_listener.a','host':'test.example','path':'/','complete_rules':True},target_group='aws_lb_target_group.a',binding='aws_ecs_service.a' if ecs else 'aws_lb_target_group_attachment.a',source={'address':'aws_lb.a','subnet':'aws_subnet.a','ip':'10.0.1.11'},destination={'address':'aws_ecs_service.a' if ecs else 'aws_instance.b','subnet':'aws_subnet.b','ip':'10.0.2.21' if ecs else '10.0.2.20'})
    else:
        rs.extend([r('aws_db_subnet_group.a',subnet_ids=[ref('aws_subnet.a'),ref('aws_subnet.b')]),r('aws_db_instance.a',engine='postgres',port=443,network_type='IPV4',publicly_accessible=False,multi_az=False,db_subnet_group_name='${aws_db_subnet_group.a.name}',vpc_security_group_ids=[ref('aws_security_group.b')])])
        q.update(source={'address':'aws_ecs_service.a' if ecs else 'aws_instance.a','subnet':'aws_subnet.a','ip':'10.0.1.11' if ecs else '10.0.1.10'},destination={'address':'aws_db_instance.a','subnet':'aws_subnet.b','ip':'10.0.2.21'})
    return rs,q


def attr(rs,id):return next(x.attributes for x in rs if x.id==id)
def run(rs,q):
    before=copy.deepcopy(rs);o=evaluate_hcl_service_segment(rs,json.dumps(q).encode());assert rs==before
    assert o['connectivity_status']=='NOT_EVALUATED' and o['authorization_status']=='UNKNOWN' and o['runtime_state']=='NOT_OBSERVED' and not o['complete']
    assert o['inventory_registration']=='NOT_PERFORMED' and o['layer']=='HYPOTHETICAL'
    assert 'cp_hypothetical_service' not in repr(o) and '10.0.' not in repr(o) and 'test.example' not in repr(o)
    return o


@pytest.mark.parametrize('kind',['ALB_BACKEND','RDS_DIRECT'])
@pytest.mark.parametrize('ecs',[False,True])
def test_segments(kind,ecs):
    rs,q=data(kind,ecs);o=run(rs,q);assert o['segment_prediction']=='REACHABLE',o
    assert o['status']=='SEGMENT_EVALUATED' and o['destination_port']==443
    assert len(o['request_steps'])==len(o['response_steps'])==5 and o['first_blocker_step'] is None


@pytest.mark.parametrize('kind',['ALB_BACKEND','RDS_DIRECT'])
@pytest.mark.parametrize('ecs',[False,True])
def test_return_block(kind,ecs):
    rs,q=data(kind,ecs);attr(rs,'aws_network_acl.b')['egress']=[];o=run(rs,q)
    assert o['segment_prediction']=='BLOCKED' and o['first_blocker_step']=='RET02',o


@pytest.mark.parametrize('kind',['ALB_BACKEND','RDS_DIRECT'])
def test_multiple_blocks(kind):
    rs,q=data(kind);attr(rs,'aws_security_group.a')['egress']=[];attr(rs,'aws_network_acl.b')['ingress']=[];o=run(rs,q)
    assert o['segment_prediction']=='BLOCKED' and o['first_blocker_step']=='REQ01' and 'REQ04' in o['conditional_blocker_steps']


@pytest.mark.parametrize('flag',['complete_config','complete_nacl_config','complete_routing_config','assume_direct_private','assume_tracked_response'])
def test_missing_assumption(flag):
    rs,q=data();q['assumptions'][flag]=False;assert run(rs,q)['segment_prediction']=='UNKNOWN'


@pytest.mark.parametrize('mutation,reason',[
    ('wrong_binding','EXPLICIT_TARGET_BINDING_UNRESOLVED'),('unmatched_rule','ALB_FORWARDING_NOT_ESTABLISHED'),('bad_group_vpc','TARGET_GROUP_VPC_UNRESOLVED'),('outside','HYPOTHETICAL_IP_OUTSIDE_USABLE_SUBNET'),('reserved','HYPOTHETICAL_IP_OUTSIDE_USABLE_SUBNET'),('collision','NETWORK_DECLARATION_SCOPE_UNCONFIRMED'),('wrong_ip','INSTANCE_ADDRESS_UNCONFIRMED'),('bad_sg','SERVICE_PLACEMENT_UNCONFIRMED'),('alias','UNSUPPORTED_ROOT_CONTEXT'),('unknown_kind','UNSUPPORTED_ROOT_CONTEXT'),('no_rt','EXPLICIT_NETWORK_POLICY_COVERAGE_REQUIRED'),('no_acl','EXPLICIT_NETWORK_POLICY_COVERAGE_REQUIRED'),('ipv6','ALB_PLACEMENT_PROFILE_UNSUPPORTED'),('overlay_id','OVERLAY_ID_COLLISION')])
def test_fail_closed(mutation,reason):
    rs,q=data()
    if mutation=='wrong_binding':q['binding']='aws_lb_target_group_attachment.missing'
    if mutation=='unmatched_rule':q['alb_request']['complete_rules']=False
    if mutation=='bad_group_vpc':attr(rs,'aws_lb_target_group.a')['vpc_id']='${var.vpc}'
    if mutation=='outside':q['source']['ip']='10.5.5.5'
    if mutation=='reserved':q['source']['ip']='10.0.1.2'
    if mutation=='collision':q['source']['ip']='10.0.1.10'
    if mutation=='wrong_ip':q['destination']['ip']='10.0.2.30'
    if mutation=='bad_sg':attr(rs,'aws_lb.a')['security_groups']=['${var.sg}']
    if mutation=='alias':attr(rs,'aws_lb.a')['provider']='aws.other'
    if mutation=='unknown_kind':rs.append(r('aws_vpc_endpoint.a'))
    if mutation=='no_rt':rs=[x for x in rs if x.id!='aws_route_table_association.a']
    if mutation=='no_acl':rs=[x for x in rs if x.id!='aws_network_acl.a']
    if mutation=='ipv6':attr(rs,'aws_lb.a')['ip_address_type']='dualstack'
    if mutation=='overlay_id':rs.append(r('aws_network_interface.cp_hypothetical_service_0'))
    o=run(rs,q);assert o['status']=='UNKNOWN' and o['reason']==reason,o


@pytest.mark.parametrize('mutate,reason',[('public','RDS_CONFIGURATION_UNCONFIRMED'),('multi_az','RDS_INSTANCE_PLACEMENT_UNSUPPORTED'),('replica','RDS_INSTANCE_PLACEMENT_UNSUPPORTED'),('subnet_group','SERVICE_PLACEMENT_UNCONFIRMED'),('ecs','ECS_CONFIGURATION_UNCONFIRMED')])
def test_rds_and_ecs_limits(mutate,reason):
    rs,q=data('RDS_DIRECT',ecs=True)
    if mutate=='public':attr(rs,'aws_db_instance.a')['publicly_accessible']=True
    if mutate=='multi_az':attr(rs,'aws_db_instance.a')['multi_az']=True
    if mutate=='replica':attr(rs,'aws_db_instance.a')['replicate_source_db']='other'
    if mutate=='subnet_group':attr(rs,'aws_db_instance.a')['db_subnet_group_name']='${var.db}'
    if mutate=='ecs':attr(rs,'aws_ecs_task_definition.a')['network_mode']='bridge'
    assert run(rs,q)['reason']==reason


@pytest.mark.parametrize('mutation',['boolean_port','extra','flags','ipv6','kind','wrong_subnet'])
def test_invalid_schema(mutation):
    rs,q=data()
    if mutation=='boolean_port':q['source_port']=True
    if mutation=='extra':q['extra']=True
    if mutation=='flags':q['assumptions']['assume_direct_private']=1
    if mutation=='ipv6':q['source']['ip']='::1'
    if mutation=='kind':q['kind']='UNKNOWN'
    if mutation=='wrong_subnet':q['source']['subnet']='aws_vpc.main'
    with pytest.raises(ValueError):run(rs,q)


def test_duplicate_keys():
    rs,q=data()
    with pytest.raises(ValueError):evaluate_hcl_service_segment(rs,b'{"kind":"ALB_BACKEND","kind":"RDS_DIRECT"}')


def test_web_segment_contract(monkeypatch):
    import base64,sys
    from types import SimpleNamespace
    from backend.iac.managed_service_web import analyze_managed_service_upload
    rs,q=data('RDS_DIRECT',True)
    doc={'resource':[{x.id.split('.')[0]:{x.id.split('.')[1]:x.attributes}} for x in rs]}
    monkeypatch.setitem(sys.modules,'hcl2',SimpleNamespace(loads=json.loads))
    b={'mode':'HCL_ROOT','operation':'SEGMENT','input_identity':'ctx','files':[{'name':'root.tf','content_base64':base64.b64encode(json.dumps(doc).encode()).decode()}],'request_json':json.dumps(q)}
    o=analyze_managed_service_upload(b,'ctx');assert o['layer']=='HYPOTHETICAL' and o['evaluation']==run(rs,q)
    assert o['connectivity_status']=='NOT_EVALUATED' and o['request_identity'].startswith('sha256-managed-service-request-v1:')
    for bad in [dict(b,mode='PLAN'),dict(b,input_identity='stale'),dict(b,operation='EVALUATE'),dict(b,request_json='{"kind":"RDS_DIRECT","kind":"ALB_BACKEND"}')]:
        with pytest.raises(ValueError):analyze_managed_service_upload(bad,'ctx')


def test_web_actual_hcl_segment():
    import base64
    from backend.iac.managed_service_web import analyze_managed_service_upload
    rs,q=data()
    def hcl(v):
        if isinstance(v,str) and v.startswith('${') and v.endswith('}'):return v[2:-1]
        if isinstance(v,list):return '['+', '.join(hcl(x) for x in v)+']'
        if isinstance(v,dict):return '{ '+', '.join(k+' = '+hcl(x) for k,x in v.items())+' }'
        return json.dumps(v)
    # Use literal attributes and nested HCL blocks, not a provider execution.
    def body(attrs):
        lines=[]
        for k,v in attrs.items():
            if k in ('ingress','egress','default_action') and v and isinstance(v,list):
                lines.extend(k+' {\n'+body(x)+'\n}' for x in v)
            else:lines.append(k+' = '+hcl(v))
        return '\n'.join(lines)
    text='\n'.join('resource '+json.dumps(x.id.split('.')[0])+' '+json.dumps(x.name)+' {\n'+body(x.attributes)+'\n}' for x in rs)
    b={'mode':'HCL_ROOT','operation':'SEGMENT','input_identity':'ctx','files':[{'name':'root.tf','content_base64':base64.b64encode(text.encode()).decode()}],'request_json':json.dumps(q)}
    o=analyze_managed_service_upload(b,'ctx');assert o['evaluation']['segment_prediction']=='REACHABLE',o
