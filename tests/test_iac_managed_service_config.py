import json
import pytest
from backend.iac.managed_services import project_hcl_services
from test_iac_managed_services import r, plan, pm
from test_plan_adapter import row


def resource(model,address):
    return next(r for r in model['resources'] if r['address']==address)


def check(model,address,name):
    return next(c['status'] for c in resource(model,address)['configuration_checks'] if c['check']==name)


@pytest.mark.parametrize('address,field,value',[
    ('aws_lb.a','load_balancer_type','application'),('aws_lb.a','internal',False),
    ('aws_lb_listener.a','port',443),('aws_lb_target_group.a','target_type','ip'),
    ('aws_ecs_service.a','desired_count',0),('aws_ecs_task_definition.a','network_mode','awsvpc'),
    ('aws_eks_node_group.a','capacity_type','SPOT'),('aws_db_instance.a','engine','mysql'),
    ('aws_db_instance.a','publicly_accessible',False),('aws_rds_cluster.a','port',5432),
    ('aws_s3_bucket_public_access_block.a','block_public_acls',True),('aws_s3_bucket_acl.a','acl','private'),
    ('aws_vpc_endpoint.a','vpc_endpoint_type','Interface'),('aws_vpc_endpoint.a','ip_address_type','ipv4')])
def test_normalized_configuration_sources(address,field,value):
    h=resource(project_hcl_services([r(address,**{field:value})]),address)
    p=resource(pm(plan([row(*address.split('.'),{field:value})])),address)
    assert h['configuration'][field]=={'status':'HCL_LITERAL_CANDIDATE','value':value}
    assert p['configuration'][field]=={'status':'PLANNED_CONFIG_CANDIDATE','value':value}


@pytest.mark.parametrize('value',[True,0,65536,'443','${var.port}',3.5,None])
def test_invalid_port_no_value(value):
    m=project_hcl_services([r('aws_lb_listener.a',port=value)])
    assert 'value' not in resource(m,'aws_lb_listener.a')['configuration']['port']


@pytest.mark.parametrize('mask,expected',[('after_sensitive','SENSITIVE'),('after_unknown','UNKNOWN_AFTER_APPLY')])
def test_masked_nested_eks_configuration(mask,expected):
    d=plan([row('aws_eks_cluster','a',{'vpc_config':[{'endpoint_public_access':True,'endpoint_private_access':False}]})])
    d['resource_changes'][0]['change'][mask]={'vpc_config':[{'endpoint_public_access':True}]}
    cfg=resource(pm(d),'aws_eks_cluster.a')['configuration']
    assert cfg['vpc_config.endpoint_public_access']==cfg['vpc_config.endpoint_private_access']=={'status':expected}


def test_eks_literal_nested():
    cfg=resource(project_hcl_services([r('aws_eks_cluster.a',vpc_config=[{'endpoint_public_access':False,'endpoint_private_access':True}])]),'aws_eks_cluster.a')['configuration']
    assert cfg['vpc_config.endpoint_public_access']['value'] is False
    assert cfg['vpc_config.endpoint_private_access']['value'] is True


def test_no_default_no_repeated_scope_no_secret():
    m=project_hcl_services([r('aws_lb.a',load_balancer_type='SECRET',internal=True,count=2),r('aws_db_instance.a',password='SECRET')])
    assert 'SECRET' not in repr(m)
    assert resource(m,'aws_lb.a')['configuration']['internal']=={'status':'UNRESOLVED_DECLARATION_CONTEXT'}
    assert resource(m,'aws_db_instance.a')['configuration']['port']=={'status':'NOT_PROVIDED'}
    assert m['runtime_state']=='NOT_OBSERVED' and m['connectivity_status']=='NOT_EVALUATED' and m['complete'] is False


@pytest.mark.parametrize('protocol,expected',[('HTTP','SUPPORTED_CONFIG_CANDIDATE'),('TCP','OUTSIDE_EVALUATOR_PROFILE')])
def test_elb_shared_profile(protocol,expected):
    m=project_hcl_services([r('aws_lb.a',load_balancer_type='application'),r('aws_lb_listener.a',load_balancer_arn='${aws_lb.a.arn}',port=443,protocol='HTTPS',default_action=[{'type':'forward','target_group_arn':'${aws_lb_target_group.a.arn}'}]),r('aws_lb_target_group.a',port=80,protocol=protocol,target_type='ip',ip_address_type='ipv4')])
    assert check(m,'aws_lb_listener.a','ELBV2_LISTENER_PROFILE')=='SUPPORTED_CONFIG_CANDIDATE'
    assert check(m,'aws_lb_listener.a','ELBV2_DIRECT_TARGET_PROFILE')==expected


def test_direct_target_does_not_assume_forward():
    m=project_hcl_services([r('aws_lb.a',load_balancer_type='application'),r('aws_lb_listener.a',load_balancer_arn='${aws_lb.a.arn}',port=443,protocol='HTTPS',default_action=[{'type':'redirect','target_group_arn':'${aws_lb_target_group.a.arn}'}]),r('aws_lb_target_group.a',port=80,protocol='HTTP',target_type='ip',ip_address_type='ipv4')])
    assert check(m,'aws_lb_listener.a','ELBV2_DIRECT_TARGET_PROFILE')=='UNKNOWN'


@pytest.mark.parametrize('mapping,expected',[
    ({'containerPort':80,'hostPort':80,'protocol':'tcp'},'SUPPORTED_CONFIG_CANDIDATE'),
    ({'containerPort':80,'hostPort':81,'protocol':'tcp'},'OUTSIDE_EVALUATOR_PROFILE'),
    ({'containerPort':80,'protocol':'tcp'},'UNKNOWN'),
    ({'containerPort':80,'hostPort':80,'protocol':'udp'},'OUTSIDE_EVALUATOR_PROFILE')])
def test_ecs_explicit_mapping(mapping,expected):
    raw=json.dumps([{'name':'private-name','environment':[{'name':'password','value':'SECRET'}],'portMappings':[mapping]}])
    a=r('aws_ecs_service.a',launch_type='FARGATE',task_definition='${aws_ecs_task_definition.a.arn}',load_balancer=[{'container_name':'private-name','container_port':80}]);b=r('aws_ecs_task_definition.a',network_mode='awsvpc',container_definitions=raw)
    m=project_hcl_services([a,b]);assert check(m,a.id,'ECS_EXPLICIT_TCP_MAPPING_PROFILE')==expected
    assert 'SECRET' not in repr(m) and 'private-name' not in repr(m)
    d=plan([row('aws_ecs_service','a',dict(a.attributes,task_definition='private-arn')),row('aws_ecs_task_definition','a',dict(b.attributes,arn='private-arn'))]);assert check(pm(d),a.id,'ECS_EXPLICIT_TCP_MAPPING_PROFILE')==expected
    d['resource_changes'][1]['change']['after_sensitive']={'container_definitions':True}
    assert check(pm(d),a.id,'ECS_EXPLICIT_TCP_MAPPING_PROFILE')=='UNKNOWN'


@pytest.mark.parametrize('address,attrs,name,expected',[
 ('aws_db_instance.a',dict(engine='mysql',port=3306,publicly_accessible=False,network_type='IPV4'),'RDS_PRIVATE_IPV4_PROFILE','SUPPORTED_CONFIG_CANDIDATE'),
 ('aws_db_instance.a',dict(engine='mysql',port=3306,publicly_accessible=True,network_type='IPV4'),'RDS_PRIVATE_IPV4_PROFILE','OUTSIDE_EVALUATOR_PROFILE'),
 ('aws_vpc_endpoint.a',dict(vpc_endpoint_type='Gateway',ip_address_type='ipv4'),'ENDPOINT_IPV4_TYPE_PROFILE','SUPPORTED_CONFIG_CANDIDATE'),
 ('aws_vpc_endpoint.a',dict(vpc_endpoint_type='Resource',ip_address_type='ipv4'),'ENDPOINT_IPV4_TYPE_PROFILE','OUTSIDE_EVALUATOR_PROFILE')])
def test_service_profiles(address,attrs,name,expected):
    assert check(project_hcl_services([r(address,**attrs)]),address,name)==expected


def test_elb_direct_and_weighted_not_selected():
    m=project_hcl_services([r('aws_lb.a',load_balancer_type='application'),r('aws_lb_listener.a',load_balancer_arn='${aws_lb.a.arn}',port=443,protocol='HTTPS',default_action=[{'type':'forward','target_group_arn':'${aws_lb_target_group.a.arn}','forward':[{'target_group':[{'arn':'${aws_lb_target_group.b.arn}'}]}]}]),r('aws_lb_target_group.a',port=80,protocol='HTTP',target_type='ip',ip_address_type='ipv4'),r('aws_lb_target_group.b')])
    assert check(m,'aws_lb_listener.a','ELBV2_DIRECT_TARGET_PROFILE')=='UNKNOWN'


@pytest.mark.parametrize('raw', ['[{"name":"x","name":"x","portMappings":[]}]','[NaN]','[{}]','${jsonencode(var.containers)}','[', 'x'*262145],ids=['duplicate','nonfinite','missing','expression','invalid','limit'])
def test_ecs_malformed_definition_is_unknown(raw):
    from backend.iac.managed_service_config import ecs_mapping_status
    assert ecs_mapping_status({'load_balancer':[{'container_name':'x'}]}, {'container_definitions':raw}, 80)=='UNKNOWN'


def test_cluster_config_predicate():
    m=project_hcl_services([r('aws_rds_cluster.a',engine='aurora-postgresql',port=5432,network_type='IPV4')])
    assert check(m,'aws_rds_cluster.a','RDS_CLUSTER_IPV4_PROFILE')=='SUPPORTED_CONFIG_CANDIDATE'
