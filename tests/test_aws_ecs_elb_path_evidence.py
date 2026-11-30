import copy,hashlib,json
from pathlib import Path
import pytest
from backend.aws.ecs_elb_path_evidence import inspect_ecs_elb_paths
from backend.aws.peering_evidence import _load

ROOT=Path(__file__).resolve().parents[1]/'samples/aws/phase7_demo'
def raw(x):return json.dumps(x).encode()
def read(n):return json.loads((ROOT/(n+'.json')).read_text())
@pytest.fixture
def inputs():
    return {k:read(v) for k,v in dict(inv='ecs_elb_path_inventory',ecs='ecs_service_tasks',svc='ecs_service_evidence',elb='ecs_elb_path_elbv2',health='ecs_elb_path_health',alb='ecs_elb_path_alb_nodes',nlb='ecs_elb_path_nlb_nodes',rules='alb_rules',translate='ecs_elb_path_nlb_translate',preserve='ecs_elb_path_nlb_preserve').items()}
def run(x,mode='alb',bind=True,**kwargs):
    nlb=mode!='alb';node=x['nlb' if nlb else 'alb']; attrs=x[mode] if nlb else None
    if bind:
        node['inventory_identity']=_load(raw(x['inv']))[0]; ident='sha256-elbv2-v1:'+hashlib.sha256(raw(x['elb'])).hexdigest()
        node['elbv2_input_identity']=x['health']['elbv2_input_identity']=ident
        if attrs is not None:attrs['elbv2_input_identity']=ident
        x['svc']['ecs_input_identity']='sha256-ecs-task-v1:'+hashlib.sha256(raw(x['ecs'])).hexdigest()
    opts=dict(node_eni_id='eni-55555556' if nlb else 'eni-55555555',client_port=50000,backend_source_port=51000,health_source_port=52000)
    client_ip=kwargs.pop('client_ip','10.0.1.10')
    opts.update(kwargs)
    return inspect_ecs_elb_paths(*(raw(x[k]) for k in ('inv','ecs','svc','elb','health')),raw(node),'arn:aws:ecs:ap-northeast-2:000000000000:service/demo/'+('demo-tcp' if nlb else 'demo-api'),'2'*16 if nlb else '1'*16,443,client_ip,**opts,**({'attributes_raw':raw(attrs)} if nlb else {'rules_raw':raw(x['rules']),'host':'api.example.com','path':'/api/items'}))
def test_alb(inputs):
    r=run(inputs); t=r['targets'][0];assert r['status']=='ECS_ELB_PATH_CONSTRAINTS_CANDIDATE';assert t['backend_status']=='CONDITIONAL_CANDIDATE';assert t['health_check_status']=='BLOCKED';assert t['composition_status']=='TWO_LEGS_CONDITIONAL_CANDIDATE';assert r['session_status']=='UNKNOWN' and r['target_selection']=='NOT_EVALUATED' and not r['live_observation'];assert t['backend']['request'][-1]['reason']=='MATCHING_DIRECT_PEER_SG_REFERENCE'
def test_nlb_translate(inputs):
    r=run(inputs,'translate');t=r['targets'][0];assert t['backend_status']=='BLOCKED' and t['backend_reason']=='DESTINATION_SG_INGRESS';assert t['health_check_status']=='CONDITIONAL_CANDIDATE';assert t['backend']['source_ip']=='10.0.3.51';assert t['backend']['response_status']=='NOT_EVALUATED';assert all(z['evaluation_mode']=='INDEPENDENT_CHECK' for z in t['backend']['response'])
def test_preserve(inputs):
    t=run(inputs,'preserve')['targets'][0];assert t['backend']['source_ip']=='10.0.1.10' and t['backend_source_ip_candidate']=='10.0.1.10' and t['backend_status']=='BLOCKED' and t['backend_reason']=='DESTINATION_SG_INGRESS';assert t['health_check_status']=='CONDITIONAL_CANDIDATE'
@pytest.mark.parametrize('key,value,reason',[('complete',False,'NODE_EVIDENCE_IDENTITY_OR_COMPLETENESS_UNCONFIRMED'),('load_balancer_arn','arn:aws:elasticloadbalancing:ap-northeast-2:000000000000:loadbalancer/net/demo-net/2222222222222222','NODE_EVIDENCE_IDENTITY_OR_COMPLETENESS_UNCONFIRMED'),('collected_at','2026-11-25T11:06:00+00:00','SNAPSHOT_TIME_GAP')])
def test_wrapper(inputs,key,value,reason):
    inputs['alb'][key]=value;assert run(inputs)['reason']==reason
@pytest.mark.parametrize('key,value',[('private_ip','10.0.3.52'),('subnet_id','subnet-12345678'),('eni_id','eni-77777777')])
def test_node_record(inputs,key,value):
    inputs['alb']['nodes'][0][key]=value;assert run(inputs)['status']=='UNKNOWN'
@pytest.mark.parametrize('key,value',[('Status','available'),('RequesterManaged',False),('InterfaceType','interface'),('Attachment',{'InstanceId':'i-12345678','DeviceIndex':1}),('Groups',[]),('PrivateIpAddresses',[{'PrivateIpAddress':'10.0.3.50','Primary':False}]),('Association',{'PublicIp':'198.51.100.5'})])
def test_eni_mismatch(inputs,key,value):
    inputs['inv']['inventory']['NetworkInterfaces'][-2][key]=value;assert run(inputs)['reason']=='LB_NODE_ENI_UNCONFIRMED'
def test_node_identity(inputs):
    assert run(inputs,bind=False)['status']=='UNKNOWN'
def test_wrong_node(inputs):
    assert run(inputs,node_eni_id='eni-55555556')['reason']=='SELECTED_NODE_NOT_IN_EVIDENCE'
def test_duplicate_node(inputs):
    inputs['alb']['nodes']*=2
    with pytest.raises(ValueError):run(inputs)
@pytest.mark.parametrize('port',[0,65536,True])
def test_port(inputs,port):
    with pytest.raises(ValueError):run(inputs,client_port=port)
def test_group_conflict(inputs):
    inputs['elb']['LoadBalancers'][0]['SecurityGroups']=['sg-12345678'];assert run(inputs)['reason']=='LB_NODE_ENI_UNCONFIRMED'
def test_external(inputs):
    inputs['elb']['LoadBalancers'][0]['Scheme']='internet-facing';assert run(inputs)['reason']=='INTERNAL_PRIMARY_VPC_SCOPE_REQUIRED'
@pytest.mark.parametrize('enabled',[False,None])
def test_cross_zone(inputs,enabled):
    inputs['alb']['alb_cross_zone_enabled']=enabled;t=run(inputs)['targets'][0];assert t['backend_reason']=='CROSS_ZONE_ELIGIBILITY_UNCONFIRMED' and t['health_check'] is not None
@pytest.mark.parametrize('field,value',[('enabled',False),('protocol','UDP'),('port',0),('path',None)])
def test_bad_health(inputs,field,value):
    inputs['alb']['health_check'][field]=value;t=run(inputs)['targets'][0];assert t['health_check_reason']=='HEALTH_CONFIGURATION_UNSUPPORTED' and t['backend_status']=='CONDITIONAL_CANDIDATE'
def test_health_traffic_port(inputs):
    inputs['alb']['health_check']['port']='traffic-port';t=run(inputs)['targets'][0];assert t['health_check_status']=='CONDITIONAL_CANDIDATE' and t['health_check']['destination_port']==8081
def test_front_block_independent(inputs):
    inputs['inv']['inventory']['SecurityGroups'][-1]['IpPermissions']=[];r=run(inputs);assert r['frontend']['request_status']=='BLOCKED';assert r['targets'][0]['backend_status']=='CONDITIONAL_CANDIDATE';assert r['targets'][0]['composition_status']=='UNKNOWN'
def test_health_history_independent(inputs):
    inputs['health']['target_groups'][0]['TargetHealthDescriptions'][0]['TargetHealth']['State']='unhealthy';t=run(inputs)['targets'][0];assert t['health_state']=='unhealthy' and t['backend_status']=='CONDITIONAL_CANDIDATE'
def test_no_registration(inputs):
    inputs['health']['target_groups'][0]['TargetHealthDescriptions']=[];assert run(inputs)['reason']=='SERVICE_CORRELATION_UNCONFIRMED'
def test_return_port(inputs):
    t=run(inputs)['targets'][0]['backend'];assert t['source_port']==51000 and t['response_status']=='CONDITIONAL_CANDIDATE';assert t['response'][0]['status']=='CONDITIONAL'
def test_nlb_proxy(inputs):
    for a in inputs['translate']['TargetGroupAttributes']:
        if a['Key']=='proxy_protocol_v2.enabled':a['Value']='true'
    assert run(inputs,'translate')['targets'][0]['backend_reason']=='NLB_PROXY_PROTOCOL_SCOPE_UNSUPPORTED'
def test_nlb_cross_zone(inputs):
    inputs['translate']['LoadBalancerAttributes'][0]['Value']='false';assert run(inputs,'translate')['targets'][0]['backend_reason']=='CROSS_ZONE_ELIGIBILITY_UNCONFIRMED'

def test_prefix_list(inputs):
    inv=inputs['inv']['inventory'];inv['SecurityGroups'][0]['IpPermissions'][-1]=dict(IpProtocol='tcp',FromPort=8081,ToPort=8081,PrefixListIds=[dict(PrefixListId='pl-11111111')])
    prefix=read('ecs_prefix_list_evidence');prefix['inventory_identity']=_load(raw(inputs['inv']))[0];prefix['prefix_lists'][0]['entries']=['10.0.3.0/24']
    t=run(inputs,prefix_list_raw=raw(prefix))['targets'][0];assert t['backend_status']=='CONDITIONAL_CANDIDATE';assert t['backend']['request'][-1]['reason']=='MATCHING_IPV4_PREFIX_LIST_RULE'
    t=run(inputs)['targets'][0];assert t['backend_status']=='UNKNOWN'

def test_same_subnet(inputs):
    e=inputs['inv']['inventory']['NetworkInterfaces'][-2];e['SubnetId']='subnet-12345678';e['PrivateIpAddress']='10.0.1.50';e['PrivateIpAddresses']=[dict(PrivateIpAddress='10.0.1.50',Primary=True)]
    inputs['alb']['nodes'][0].update(private_ip='10.0.1.50',subnet_id='subnet-12345678');r=run(inputs);assert r['frontend']['request_status']=='CONDITIONAL_CANDIDATE';assert r['targets'][0]['backend_status']=='CONDITIONAL_CANDIDATE';assert r['targets'][0]['backend']['request'][1]['status']=='NOT_APPLICABLE'

def test_nlb_without_sg(inputs):
    inputs['elb']['LoadBalancers'][1]['SecurityGroups']=[];inputs['inv']['inventory']['NetworkInterfaces'][-1]['Groups']=[]
    r=run(inputs,'translate');assert r['frontend']['request'][-1]['status']=='NOT_APPLICABLE';assert r['targets'][0]['health_check']['request'][0]['status']=='NOT_APPLICABLE'

def test_health_group(inputs):
    inputs['alb']['health_check']['target_group_arn']=inputs['elb']['TargetGroups'][0]['TargetGroupArn'];assert run(inputs)['reason']=='HEALTH_GROUP_IDENTITY_MISMATCH'

@pytest.mark.parametrize('case',['nonmatch','blackhole','incomplete'])
def test_h1a_elb_prefix_routes(inputs,case):
    for t in inputs['inv']['inventory']['RouteTables']:
        t['Routes'].append(dict(DestinationPrefixListId='pl-11111111',GatewayId='igw-12345678',State='blackhole' if case=='blackhole' else 'active'))
    prefix=read('ecs_prefix_list_evidence');prefix['inventory_identity']=_load(raw(inputs['inv']))[0];prefix['prefix_lists'][0]['entries']=['10.0.3.0/24'] if case=='blackhole' else ['192.0.2.0/24'];prefix['prefix_lists'][0]['complete']=case!='incomplete'
    r=run(inputs,prefix_list_raw=raw(prefix));f=r['frontend'];route=next(x for x in f['request'] if x['stage']=='LOCAL_ROUTE')
    assert route['status']=={'nonmatch':'ALLOW_CANDIDATE','blackhole':'BLOCKED','incomplete':'UNKNOWN'}[case]
    assert f['request_status']=={'nonmatch':'CONDITIONAL_CANDIDATE','blackhole':'BLOCKED','incomplete':'UNKNOWN'}[case]
    assert r['session_status']=='UNKNOWN' and not r['live_observation']

@pytest.mark.parametrize('side',['request','response'])
def test_h1c_legacy_propagation(inputs,side):
    original=run(inputs);rtid=next(x for x in original['frontend'][side] if x['stage']=='LOCAL_ROUTE')['route_evidence']['route_table_id']
    next(t for t in inputs['inv']['inventory']['RouteTables'] if t['RouteTableId']==rtid)['PropagatingVgws']=[{'GatewayId':'vgw-12345678'}]
    r=run(inputs);f=r['frontend'];route=next(x for x in f[side] if x['stage']=='LOCAL_ROUTE')
    assert route['status']=='UNKNOWN' and route['reason']=='ROUTE_PROPAGATION_NOT_IN_SCOPE'
    assert f[side+'_status']=='UNKNOWN' and r['session_status']=='UNKNOWN'
    if side=='response':assert f['request_status']=='CONDITIONAL_CANDIDATE'


@pytest.mark.parametrize('mixed',[False,True])
def test_h1d_multiple_target_paths(inputs,mixed):
    from test_aws_ecs_service_evidence import rolling_inputs
    first,second,_=rolling_inputs(inputs['inv'],inputs['ecs'],inputs['svc'],inputs['health'],mixed=mixed)
    # Make the second backend use a different SG so one candidate can be blocked independently.
    inv=inputs['inv']['inventory'];new=copy.deepcopy(inv['SecurityGroups'][0]);new['GroupId']='sg-33333334';new['IpPermissions']=[];inv['SecurityGroups'].append(new)
    next(e for e in inv['NetworkInterfaces'] if e['NetworkInterfaceId']=='eni-33333334')['Groups']=[dict(GroupId='sg-33333334')]
    r=run(inputs);assert r['status']=='ECS_ELB_PATH_CONSTRAINTS_CANDIDATE',r['reason']
    assert len(r['targets'])==2; a,b=r['targets']
    assert a['task_arn']==first['taskArn'] and b['task_arn']==second['taskArn']
    assert a['backend_status']=='CONDITIONAL_CANDIDATE' and b['backend_status']=='BLOCKED'
    assert a['task_definition_arn']==first['taskDefinitionArn'] and b['task_definition_arn']==second['taskDefinitionArn']
    assert b['composition_status']=='UNKNOWN' and r['target_selection']=='NOT_EVALUATED' and r['session_status']=='UNKNOWN'


# Synthetic public-address strings are configuration fixtures only, never network targets.
def external_alb(inputs):
    inv=inputs['inv']['inventory'];inputs['elb']['LoadBalancers'][0]['Scheme']='internet-facing'
    node=inv['NetworkInterfaces'][-2];node['Association']={'PublicIp':'12.0.0.50'};node['PrivateIpAddresses'][0]['Association']={'PublicIp':'12.0.0.50'}
    inv['SecurityGroups'][-1]['IpPermissions']=[dict(IpProtocol='tcp',FromPort=443,ToPort=443,IpRanges=[dict(CidrIp='11.0.0.0/24')])]
    return inv

def external_run(inputs,**kwargs):
    return run(inputs,external_client=True,client_ip=kwargs.pop('client_ip','11.0.0.10'),**kwargs)

def test_h1e_external_alb(inputs):
    external_alb(inputs);r=external_run(inputs);f=r['frontend'];t=r['targets'][0]
    assert r['status']=='ECS_ELB_PATH_CONSTRAINTS_CANDIDATE'
    assert r['client']['status']=='HYPOTHETICAL_EXTERNAL_CLIENT' and f['source_ip']=='11.0.0.10'
    assert f['destination_ip']=='12.0.0.50' and f['destination_private_ip']=='10.0.3.50'
    assert f['request_status']==f['response_status']=='CONDITIONAL_CANDIDATE'
    assert f['request'][-1]['reason']=='MATCHING_IPV4_SG_RULE' and f['response'][2]['reason']=='DIRECT_IGW_RETURN_ROUTE_CANDIDATE'
    assert f['response'][0]['status']=='CONDITIONAL' and f['external_runtime_status']=='UNKNOWN'
    assert t['backend']['source_ip']=='10.0.3.50' and t['backend']['destination_ip']=='10.0.1.60'
    assert t['composition_status']=='EXTERNAL_TWO_LEGS_CONDITIONAL_CANDIDATE'
    assert t['health_check_status']=='BLOCKED' and r['session_status']=='UNKNOWN' and r['target_selection']=='NOT_EVALUATED' and not r['live_observation']

@pytest.mark.parametrize('case',['absent','top_missing','different','carrier','duplicate','nonpublic','nat_duplicate'])
def test_h1e_mapping_uncertain(inputs,case):
    inv=external_alb(inputs);e=inv['NetworkInterfaces'][-2];a=e['PrivateIpAddresses'][0]
    if case=='absent':e.pop('Association');a.pop('Association')
    elif case=='top_missing':e.pop('Association')
    elif case=='different':e['Association']['PublicIp']='12.0.0.51'
    elif case=='carrier':e['Association']['CarrierIp']='12.0.0.51'
    elif case=='duplicate':inv['NetworkInterfaces'][0]['Association']={'PublicIp':'12.0.0.50'}
    elif case=='nonpublic':e['Association']['PublicIp']=a['Association']['PublicIp']='10.0.3.99'
    else:inv['NatGateways'][0]['NatGatewayAddresses']=[dict(PublicIp='12.0.0.50')]
    r=external_run(inputs);f=r['frontend'];assert f['request_status']=='UNKNOWN' and f['first_request_stop']=='LB_PUBLIC_ADDRESS_MAPPING'
    assert f['destination_ip'] is None and f['response_status']=='NOT_EVALUATED' and f['request'][-1]['evaluation_mode']=='INDEPENDENT_CHECK'
    assert r['targets'][0]['backend_status']=='CONDITIONAL_CANDIDATE' and r['targets'][0]['composition_status']=='UNKNOWN'

@pytest.mark.parametrize('client',['10.0.1.10','100.64.0.1','192.0.2.1','12.0.0.50'])
def test_h1e_external_client_scope(inputs,client):
    external_alb(inputs);r=external_run(inputs,client_ip=client);assert r['reason']=='EXTERNAL_CLIENT_PUBLIC_IPV4_SCOPE_UNCONFIRMED' and r['frontend'] is None

def test_h1e_internal_scope(inputs):
    assert external_run(inputs)['reason']=='EXTERNAL_IPV4_ALB_SCOPE_REQUIRED'

def test_h1f_external_nlb_missing_mapping(inputs):
    inputs['elb']['LoadBalancers'][1]['Scheme']='internet-facing'
    r=external_run(inputs,mode='translate');assert r['frontend']['request_status']=='UNKNOWN' and r['frontend']['first_request_stop']=='LB_PUBLIC_ADDRESS_MAPPING' and r['session_status']=='UNKNOWN'

@pytest.mark.parametrize('case',['missing','detached','edge'])
def test_h1e_igw_ingress_scope(inputs,case):
    inv=external_alb(inputs)
    if case=='missing':inv['InternetGateways']=[]
    elif case=='detached':inv['InternetGateways'][0]['Attachments'][0]['State']='attaching'
    else:
        inv['RouteTables'].append(dict(RouteTableId='rtb-99999999',VpcId='vpc-12345678',Associations=[dict(RouteTableAssociationId='rtbassoc-99999999',GatewayId='igw-12345678',AssociationState=dict(State='associated'))],Routes=[dict(DestinationCidrBlock='10.0.0.0/16',GatewayId='local',State='active')]))
    f=external_run(inputs)['frontend'];assert f['request_status']=='UNKNOWN' and f['first_request_stop']=='IGW_INGRESS_SCOPE' and f['response_status']=='NOT_EVALUATED'
    assert f['request'][0]['reason']==('IGW_EDGE_ROUTE_NOT_IN_SCOPE' if case=='edge' else 'IGW_ATTACHMENT_UNCONFIRMED')

@pytest.mark.parametrize('case',['blackhole','nat','propagated','no_route','prefix_missing','prefix_blackhole','prefix_nonmatch'])
def test_h1e_return_route(inputs,case):
    inv=external_alb(inputs);t=inv['RouteTables'][0];prefix=None
    if case=='blackhole':t['Routes'][-1]['State']='blackhole'
    elif case=='nat':t['Routes'][-1].pop('GatewayId');t['Routes'][-1]['NatGatewayId']='nat-12345678'
    elif case=='propagated':t['PropagatingVgws']=[dict(GatewayId='vgw-12345678')]
    elif case=='no_route':t['Routes'].pop()
    else:
        t['Routes'].append(dict(DestinationPrefixListId='pl-11111111',GatewayId='igw-12345678',State='blackhole'))
        if case!='prefix_missing':
            prefix=read('ecs_prefix_list_evidence');prefix['inventory_identity']=_load(raw(inputs['inv']))[0];prefix['prefix_lists'][0]['entries']=['11.0.0.0/24' if case=='prefix_blackhole' else '13.0.0.0/24']
    r=external_run(inputs,prefix_list_raw=raw(prefix) if prefix else None);f=r['frontend']
    assert f['request_status']=='CONDITIONAL_CANDIDATE'
    expected='BLOCKED' if case in ('blackhole','prefix_blackhole') else 'CONDITIONAL_CANDIDATE' if case=='prefix_nonmatch' else 'UNKNOWN'
    assert f['response_status']==expected
    assert f['conditional_first_response_stop']==(None if case=='prefix_nonmatch' else 'IGW_RETURN_ROUTE')
    assert r['targets'][0]['composition_status']==('EXTERNAL_TWO_LEGS_CONDITIONAL_CANDIDATE' if case=='prefix_nonmatch' else 'UNKNOWN')

@pytest.mark.parametrize('case',['sg_deny','sg_ref','acl_ingress','acl_reply'])
def test_h1e_external_policy(inputs,case):
    inv=external_alb(inputs)
    if case=='sg_deny':inv['SecurityGroups'][-1]['IpPermissions']=[]
    elif case=='sg_ref':inv['SecurityGroups'][-1]['IpPermissions']=[dict(IpProtocol='tcp',FromPort=443,ToPort=443,UserIdGroupPairs=[dict(GroupId='sg-12345678')])]
    else:inv['NetworkAcls'][0]['Entries'].append(dict(RuleNumber=10,Protocol='6',RuleAction='deny',Egress=case=='acl_reply',CidrBlock='11.0.0.0/24',PortRange=dict(From=50000 if case=='acl_reply' else 443,To=50000 if case=='acl_reply' else 443)))
    r=external_run(inputs);f=r['frontend'];assert r['targets'][0]['backend_status']=='CONDITIONAL_CANDIDATE'
    if case=='acl_reply':assert f['request_status']=='CONDITIONAL_CANDIDATE' and f['response_status']=='BLOCKED' and f['conditional_first_response_stop']=='SOURCE_NACL_EGRESS'
    else:assert f['request_status']==('UNKNOWN' if case=='sg_ref' else 'BLOCKED') and f['first_request_stop']==('DESTINATION_NACL_INGRESS' if case=='acl_ingress' else 'DESTINATION_SG_INGRESS') and f['response_status']=='NOT_EVALUATED'
    assert r['targets'][0]['composition_status']=='UNKNOWN'

@pytest.mark.parametrize('complete',[True,False])
def test_h1e_external_prefix_sg(inputs,complete):
    inv=external_alb(inputs);inv['SecurityGroups'][-1]['IpPermissions']=[dict(IpProtocol='tcp',FromPort=443,ToPort=443,PrefixListIds=[dict(PrefixListId='pl-11111111')])]
    prefix=read('ecs_prefix_list_evidence');prefix['inventory_identity']=_load(raw(inputs['inv']))[0];prefix['prefix_lists'][0].update(entries=['11.0.0.0/24'],complete=complete)
    f=external_run(inputs,prefix_list_raw=raw(prefix))['frontend'];assert f['request_status']==('CONDITIONAL_CANDIDATE' if complete else 'UNKNOWN')
    assert f['request'][-1]['reason']==('MATCHING_IPV4_PREFIX_LIST_RULE' if complete else 'SG_RULE_UNRESOLVED')

def test_h1e_mode_type(inputs):
    with pytest.raises(ValueError):run(inputs,external_client='true')

def test_h1e_external_loopback_rejected(inputs):
    external_alb(inputs)
    with pytest.raises(ValueError,match='unicast IPv4'):external_run(inputs,client_ip='127.0.0.1')

# H1f: static NLB IPv4 preserved-client policy legs; no live path claim.
def _h1f_allow(inputs, source='10.0.1.10/32', *, ref=False):
    inv=inputs['inv']['inventory']
    rule=dict(IpProtocol='tcp',FromPort=8080,ToPort=8080)
    rule.update(UserIdGroupPairs=[dict(GroupId='sg-33333333')]) if ref else rule.update(IpRanges=[dict(CidrIp=source)])
    inv['SecurityGroups'][0]['IpPermissions'].append(rule)
    return inv

def _h1f_external(inputs, *, with_sg=True):
    inv=inputs['inv']['inventory']; inputs['elb']['LoadBalancers'][1]['Scheme']='internet-facing'
    node=inv['NetworkInterfaces'][-1];node['Association']={'PublicIp':'12.0.0.51'};node['PrivateIpAddresses'][0]['Association']={'PublicIp':'12.0.0.51'}
    if with_sg:inv['SecurityGroups'][-1]['IpPermissions']=[dict(IpProtocol='tcp',FromPort=443,ToPort=443,IpRanges=[dict(CidrIp='11.0.0.0/24')])]
    else:inputs['elb']['LoadBalancers'][1]['SecurityGroups']=[];node['Groups']=[]
    return inv

@pytest.mark.parametrize('external',[False,True])
@pytest.mark.parametrize('kind',['cidr','nlb_sg'])
def test_h1f_preserved_source(inputs,external,kind):
    if external:_h1f_external(inputs)
    ip='11.0.0.10' if external else '10.0.1.10'
    _h1f_allow(inputs,ip+'/32',ref=kind=='nlb_sg')
    r=run(inputs,'preserve',external_client=external,client_ip=ip);t=r['targets'][0];b=t['backend']
    assert r['frontend']['request_status']==r['frontend']['response_status']=='CONDITIONAL_CANDIDATE'
    assert t['backend_status']==b['response_status']=='CONDITIONAL_CANDIDATE'
    assert b['source_ip']==ip and b['forwarding_node_ip']=='10.0.3.51' and b['source_port_mapping']=='NOT_EVALUATED'
    assert b['request'][-1]['reason']==('MATCHING_NLB_PRESERVED_CLIENT_SG_REFERENCE' if kind=='nlb_sg' else 'MATCHING_IPV4_SG_RULE')
    if kind=='nlb_sg':assert b['request'][-1]['peer_private_ip']=='10.0.3.51' and b['request'][-1]['packet_source_ip']==ip
    assert b['response'][2]['reason']=='NLB_MANAGED_REVERSE_LOCAL_CONFIGURATION_GUARD'
    assert t['composition_status']==('EXTERNAL_TWO_LEGS_CONDITIONAL_CANDIDATE' if external else 'TWO_LEGS_CONDITIONAL_CANDIDATE')
    assert t['health_check']['source_ip']=='10.0.3.51' and r['session_status']=='UNKNOWN' and not r['live_observation'] and r['target_selection']=='NOT_EVALUATED'

@pytest.mark.parametrize('preserve',[False,True])
@pytest.mark.parametrize('with_sg',[False,True])
def test_h1f_external_modes(inputs,preserve,with_sg):
    _h1f_external(inputs,with_sg=with_sg);_h1f_allow(inputs,'11.0.0.10/32' if preserve else '10.0.3.51/32')
    r=external_run(inputs,mode='preserve' if preserve else 'translate');t=r['targets'][0];f=r['frontend']
    assert f['scope']=='CONDITIONAL_EXTERNAL_CLIENT_TO_NLB_NODE' and f['destination_ip']=='12.0.0.51'
    assert f['request_status']==f['response_status']=='CONDITIONAL_CANDIDATE'
    assert f['request'][-1]['status']==('ALLOW_CANDIDATE' if with_sg else 'NOT_APPLICABLE')
    assert t['backend']['source_ip']==('11.0.0.10' if preserve else '10.0.3.51') and t['backend_status']=='CONDITIONAL_CANDIDATE'
    assert t['composition_status']=='EXTERNAL_TWO_LEGS_CONDITIONAL_CANDIDATE' and r['session_status']=='UNKNOWN'

@pytest.mark.parametrize('reply',[False,True])
def test_h1f_acl_preserved_address(inputs,reply):
    inv=_h1f_allow(inputs);acl=inv['NetworkAcls'][0]
    acl['Entries'].append(dict(RuleNumber=10,Protocol='6',RuleAction='deny',Egress=reply,CidrBlock='10.0.1.10/32',PortRange=dict(From=51000 if reply else 8080,To=51000 if reply else 8080)))
    r=run(inputs,'preserve');b=r['targets'][0]['backend']
    assert b['request_status']==('CONDITIONAL_CANDIDATE' if reply else 'BLOCKED')
    if reply:assert b['response_status']=='BLOCKED' and b['conditional_first_response_stop']=='SOURCE_NACL_EGRESS'
    else:assert b['first_request_stop']=='DESTINATION_NACL_INGRESS' and b['response_status']=='NOT_EVALUATED'
    assert r['targets'][0]['composition_status']=='UNKNOWN'

@pytest.mark.parametrize('complete',[True,False])
def test_h1f_prefix_preserved_address(inputs,complete):
    inv=inputs['inv']['inventory'];inv['SecurityGroups'][0]['IpPermissions']=[dict(IpProtocol='tcp',FromPort=8080,ToPort=8080,PrefixListIds=[dict(PrefixListId='pl-11111111')])]
    prefix=read('ecs_prefix_list_evidence');prefix['inventory_identity']=_load(raw(inputs['inv']))[0];prefix['prefix_lists'][0].update(entries=['10.0.1.10/32'],complete=complete)
    b=run(inputs,'preserve',prefix_list_raw=raw(prefix))['targets'][0]['backend'];assert b['request_status']==('CONDITIONAL_CANDIDATE' if complete else 'UNKNOWN')
    assert b['request'][-1]['reason']==('MATCHING_IPV4_PREFIX_LIST_RULE' if complete else 'SG_RULE_UNRESOLVED')

@pytest.mark.parametrize('missing',['mapping','igw'])
def test_h1f_external_unknown_independent_backend(inputs,missing):
    inv=_h1f_external(inputs);_h1f_allow(inputs,'11.0.0.10/32')
    if missing=='mapping':inv['NetworkInterfaces'][-1].pop('Association')
    else:inv['InternetGateways']=[]
    r=external_run(inputs,mode='preserve');assert r['frontend']['request_status']=='UNKNOWN';assert r['targets'][0]['backend_status']=='CONDITIONAL_CANDIDATE';assert r['targets'][0]['composition_status']=='UNKNOWN'

@pytest.mark.parametrize('mode',['proxy','zone'])
def test_h1f_preserve_unsupported(inputs,mode):
    _h1f_allow(inputs)
    if mode=='proxy':next(a for a in inputs['preserve']['TargetGroupAttributes'] if a['Key']=='proxy_protocol_v2.enabled')['Value']='true'
    else:inputs['preserve']['LoadBalancerAttributes'][0]['Value']='false'
    t=run(inputs,'preserve')['targets'][0];assert t['backend'] is None and t['backend_reason']==('NLB_PROXY_PROTOCOL_SCOPE_UNSUPPORTED' if mode=='proxy' else 'CROSS_ZONE_ELIGIBILITY_UNCONFIRMED');assert t['health_check_status']=='CONDITIONAL_CANDIDATE'

def test_h1f_node_address_not_client_address(inputs):
    inv=inputs['inv']['inventory'];inv['SecurityGroups'][0]['IpPermissions']=[dict(IpProtocol='tcp',FromPort=8080,ToPort=8080,IpRanges=[dict(CidrIp='10.0.3.51/32')])]
    p=run(inputs,'preserve')['targets'][0];n=run(inputs,'translate')['targets'][0];assert p['backend_status']=='BLOCKED' and n['backend_status']=='CONDITIONAL_CANDIDATE'
