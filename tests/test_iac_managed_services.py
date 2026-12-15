import copy
import json
import pytest
from backend.iac.managed_services import project_hcl_services, CONTRACT
from backend.iac.common_model import project_common_model
from backend.iac.plan_adapter import load_plan
from backend.models.infrastructure import InfrastructureResource
from backend.iac.resource_address import resource_kind
from test_plan_adapter import row, raw


def r(address, **attrs):
    return InfrastructureResource(address, 'aws', 'unknown', resource_kind(address), address, attrs)


def rel(model, address, path):
    return next(x for x in next(r for r in model['resources'] if r['address']==address)['relationships'] if x['path']==path)


def plan(rows):
    return {'format_version':'1.2','complete':True,'planned_values':{'root_module':{'resources':rows}},
            'resource_changes':[{'address':r['address'],'mode':'managed','change':{'actions':['create'],'after_unknown':{},'after_sensitive':{}}} for r in rows]}


def pm(doc):
    return load_plan(raw(doc))[2]['iac_common_model']['managed_services']


CASES = [
    ('aws_lb.a','subnets',['${aws_subnet.b.id}'],'aws_subnet.b','subnets',['sub-id'],'id'),
    ('aws_lb_listener.a','load_balancer_arn','${aws_lb.b.arn}','aws_lb.b','load_balancer_arn','arn-secret','arn'),
    ('aws_lb_listener_rule.a','listener_arn','${aws_lb_listener.b.arn}','aws_lb_listener.b','listener_arn','arn-secret','arn'),
    ('aws_lb_target_group.a','vpc_id','${aws_vpc.b.id}','aws_vpc.b','vpc_id','vpc-secret','id'),
    ('aws_lb_target_group_attachment.a','target_id','${aws_instance.b.id}','aws_instance.b','target_id','i-secret','id'),
    ('aws_ecs_service.a','cluster','${aws_ecs_cluster.b.arn}','aws_ecs_cluster.b','cluster','arn-secret','arn'),
    ('aws_ecs_service.a','task_definition','${aws_ecs_task_definition.b.arn}','aws_ecs_task_definition.b','task_definition','arn-secret','arn'),
    ('aws_ecs_task_definition.a','task_role_arn','${aws_iam_role.b.arn}','aws_iam_role.b','task_role_arn','arn-secret','arn'),
    ('aws_eks_node_group.a','cluster_name','${aws_eks_cluster.b.name}','aws_eks_cluster.b','cluster_name','cluster-secret','name'),
    ('aws_eks_fargate_profile.a','subnet_ids',['${aws_subnet.b.id}'],'aws_subnet.b','subnet_ids',['sub-secret'],'id'),
    ('aws_db_instance.a','db_subnet_group_name','${aws_db_subnet_group.b.name}','aws_db_subnet_group.b','db_subnet_group_name','db-secret','name'),
    ('aws_rds_cluster_instance.a','cluster_identifier','${aws_rds_cluster.b.cluster_identifier}','aws_rds_cluster.b','cluster_identifier','db-secret','cluster_identifier'),
    ('aws_s3_bucket_policy.a','bucket','${aws_s3_bucket.b.bucket}','aws_s3_bucket.b','bucket','bucket-secret','bucket'),
    ('aws_s3_bucket_acl.a','bucket','${aws_s3_bucket.b.id}','aws_s3_bucket.b','bucket','bucket-secret','id'),
    ('aws_vpc_endpoint.a','route_table_ids',['${aws_route_table.b.id}'],'aws_route_table.b','route_table_ids',['rt-secret'],'id'),
    ('aws_vpc_endpoint_security_group_association.a','vpc_endpoint_id','${aws_vpc_endpoint.b.id}','aws_vpc_endpoint.b','vpc_endpoint_id','vpce-secret','id'),
]

@pytest.mark.parametrize('source,path,hcl,target,field,value,identity',CASES,ids=[str(i) for i in range(len(CASES))])
def test_hcl_and_plan_typed_candidate(source,path,hcl,target,field,value,identity):
    rs=[r(source,**{field:hcl}),r(target)]
    model=project_common_model(rs,source='TERRAFORM_HCL')['managed_services']
    assert rel(model,source,path)['targets']==[target]
    d=plan([row(*source.split('.'),{field:value}),row(*target.split('.'),{identity:value[0] if isinstance(value,list) else value})])
    m=pm(d)
    assert rel(m,source,path)['targets']==[target]
    assert rel(m,source,path)['evidence']=='PLANNED_TYPED_VALUE_CANDIDATE'
    assert '-secret' not in repr(m) and 'arn-secret' not in repr(m)
    assert m['complete'] is False and m['connectivity_status']=='NOT_EVALUATED' and m['inventory_registration']=='NOT_PERFORMED'


@pytest.mark.parametrize('field,mask,expected',[('source','after_unknown','UNKNOWN_AFTER_APPLY'),('source','after_sensitive','SENSITIVE'),('target','after_unknown','UNRESOLVED_REFERENCE_OR_VALUE'),('target','after_sensitive','UNRESOLVED_REFERENCE_OR_VALUE')])
def test_masks(field,mask,expected):
    d=plan([row('aws_lb_listener','a',{'load_balancer_arn':'secret'}),row('aws_lb','b',{'arn':'secret'})])
    i=0 if field=='source' else 1
    d['resource_changes'][i]['change'][mask]={'load_balancer_arn' if i==0 else 'arn':True}
    result=rel(pm(d),'aws_lb_listener.a','load_balancer_arn')
    assert result['value_status']==expected and not result['targets']


def test_nested_paths_and_mask():
    d=plan([row('aws_lb_listener','a',{'default_action':[{'forward':[{'target_group':[{'arn':'tg-a'},{'arn':'tg-b'}]}]}]}),row('aws_lb_target_group','b',{'arn':'tg-a'}),row('aws_lb_target_group','c',{'arn':'tg-b'})])
    path='default_action.*.forward.*.target_group.*.arn'
    assert rel(pm(d),'aws_lb_listener.a',path)['targets']==['aws_lb_target_group.b','aws_lb_target_group.c']
    d['resource_changes'][0]['change']['after_sensitive']={'default_action':[{'forward':[{'target_group':[{}, {'arn':True}]}]}]}
    assert rel(pm(d),'aws_lb_listener.a',path)['value_status']=='SENSITIVE'
    assert not rel(pm(d),'aws_lb_listener.a',path)['targets']


def test_hcl_nested_and_no_raw_task_policy_values():
    rs=[r('aws_ecs_service.a',network_configuration=[{'subnets':['${aws_subnet.b.id}'],'security_groups':['${aws_security_group.c.id}']}]),r('aws_subnet.b'),r('aws_security_group.c'),r('aws_ecs_task_definition.d',container_definitions='SECRET'),r('aws_s3_bucket_policy.e',policy='SECRET')]
    before=copy.deepcopy(rs);m=project_hcl_services(rs)
    assert rel(m,'aws_ecs_service.a','network_configuration.*.subnets')['targets']==['aws_subnet.b']
    assert rel(m,'aws_ecs_service.a','network_configuration.*.security_groups')['targets']==['aws_security_group.c']
    assert 'SECRET' not in repr(m) and rs==before and m==project_hcl_services(rs[::-1])


@pytest.mark.parametrize('bad',['${aws_vpc.b.id}','${aws_subnet.b.arn}','${var.subnets}','aws_subnet.b.id','literal-secret',None])
def test_bad_hcl_link(bad):
    m=project_hcl_services([r('aws_lb.a',subnets=[bad]),r('aws_subnet.b'),r('aws_vpc.b')])
    assert not rel(m,'aws_lb.a','subnets')['targets']


@pytest.mark.parametrize('flag',['provider','count','for_each','dynamic'])
def test_hcl_unsupported_scope(flag):
    rs=[r('aws_lb.a',subnets=['${aws_subnet.b.id}'],**{flag:'x'}),r('aws_subnet.b')]
    assert not rel(project_hcl_services(rs),'aws_lb.a','subnets')['targets']


def test_hcl_child_does_not_bind_root():
    m=project_hcl_services([r('module.a.aws_lb.a',subnets=['${aws_subnet.b.id}']),r('aws_subnet.b')])
    assert not rel(m,'module.a.aws_lb.a','subnets')['targets']
    m=project_hcl_services([r('module.a.aws_lb.a',subnets=['${module.a.aws_subnet.b.id}']),r('module.a.aws_subnet.b')])
    assert rel(m,'module.a.aws_lb.a','subnets')['targets']==['module.a.aws_subnet.b']


def test_plan_ambiguous_and_wrong_kind():
    d=plan([row('aws_lb_listener','a',{'load_balancer_arn':'same'}),row('aws_lb','b',{'arn':'same'}),row('aws_alb','c',{'arn':'same'})])
    assert not rel(pm(d),'aws_lb_listener.a','load_balancer_arn')['targets']
    d['planned_values']['root_module']['resources'].pop();d['resource_changes'].pop()
    d['planned_values']['root_module']['resources'][1]['type']='aws_iam_role'
    d['planned_values']['root_module']['resources'][1]['address']='aws_iam_role.b'
    d['resource_changes'][1]['address']='aws_iam_role.b'
    assert not rel(pm(d),'aws_lb_listener.a','load_balancer_arn')['targets']


def test_plan_no_metadata_and_no_legacy_gate_change():
    d=plan([row('aws_lb_listener','a',{'load_balancer_arn':'same'}),row('aws_lb','b',{'arn':'same'})])
    del d['resource_changes'][0]['change']['after_sensitive']
    rs,_,snapshot=load_plan(raw(d));assert snapshot['analysis_restricted']
    assert all(not r.attributes for r in rs)
    assert not rel(snapshot['iac_common_model']['managed_services'],'aws_lb_listener.a','load_balancer_arn')['targets']


def test_bounds(monkeypatch):
    import backend.iac.managed_services as ms
    monkeypatch.setattr(ms,'MAX_WORK',0)
    m=project_hcl_services([r('aws_lb.a',subnets=['${aws_subnet.b.id}']),r('aws_subnet.b')]);assert m['work_limit_exceeded'] and not rel(m,'aws_lb.a','subnets')['targets']


def test_families_and_no_empty_section():
    assert {c[0] for c in CONTRACT.values()}=={'ELBV2','ECS','EKS','RDS','S3','VPC_ENDPOINT','VPC_PEERING'}
    assert 'managed_services' not in project_common_model([r('aws_vpc.a')],source='TERRAFORM_HCL')


def test_real_hcl_upload_managed_service():
    from backend.iac.upload_snapshot import load_snapshot
    from test_upload_snapshot import entry
    source=b'''resource "aws_subnet" "a" { cidr_block = "10.0.1.0/24" }
resource "aws_ecs_service" "a" {
  network_configuration { subnets = [aws_subnet.a.id] }
}
'''
    _,_,snapshot=load_snapshot([entry(raw=source)])
    m=snapshot['iac_common_model']['managed_services']
    assert rel(m,'aws_ecs_service.a','network_configuration.*.subnets')['targets']==['aws_subnet.a']
