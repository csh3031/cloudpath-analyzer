"""An exceptional route in one direction does not erase the other direction."""
import pytest
from test_aws_local_delivery_evidence import ec2, DST
from test_aws_forwarding_evidence import SRC
from test_aws_inventory import raw
from backend.aws.session_evidence import analyze_observed_session
from backend.analyzer.path_contract import describe_path
from backend.iac.path_workspace import TEXT_KO

@pytest.mark.parametrize('direction,ip',[('request',DST),('response',SRC)])
@pytest.mark.parametrize('target',[{'NetworkInterfaceId':'eni-12345678'},{'InstanceId':'i-12345678'},{'VpcEndpointId':'vpce-12345678'}])
@pytest.mark.parametrize('state',['active','blackhole'])
def test_same_subnet_exception_is_directional(direction,ip,target,state):
    d=ec2()
    d['inventory']['RouteTables'][0]['Routes'].append(dict(DestinationCidrBlock=ip+'/32', State=state, **target))
    source=raw(d)
    result=analyze_observed_session(source,SRC,DST,50000,443)
    other='response' if direction=='request' else 'request'
    f=result['evidence']['forwarding']
    assert f[direction]['status']=='UNKNOWN' and f[direction]['reason']=='SAME_SUBNET_NORMAL_LOCAL_CONFIGURATION_UNCONFIRMED'
    assert f[other]['status']=='FORWARDING_CANDIDATE'
    assert f[direction]['local_delivery']['configuration_guard']['selected_route']==d['inventory']['RouteTables'][0]['Routes'][-1]
    assert f[direction]['packet_stopped'] is None
    findings=result['findings']
    acl=lambda side:[r for r in findings if r['direction']==side and '_NACL_' in r['stage']]
    assert len(acl(other))==2 and all(r['status']=='NOT_APPLICABLE' for r in acl(other))
    assert len(acl(direction))==2 and all(r['status']=='NOT_EVALUATED' for r in acl(direction))
    assert result['first_blocker'] is None and result['predicted_connectivity']=='UNKNOWN'
    assert result['request']['status']==('UNKNOWN' if direction=='request' else 'REACHABLE')
    assert result['response']['status']==('NOT_EVALUATED' if direction=='request' else 'UNKNOWN')
    view=describe_path('aws_direct',result)
    assert all(row['evaluation_mode']=='INDEPENDENT_CHECK' for row in view['independent_findings'])
    assert any(row['direction']=='response' and '_NACL_' in row['stage'] for row in view['independent_findings'])
    assert raw(d)==source and not result['live_observation']
    assert '중간장비' in TEXT_KO[f[direction]['reason']]


@pytest.mark.parametrize('direction,ip',[('request','10.0.2.60'),('response','10.0.2.61')])
@pytest.mark.parametrize('state',['active','blackhole'])
def test_ecs_directional_scope(direction,ip,state):
    import json
    from pathlib import Path
    from test_aws_ecs_session_evidence import run
    root=Path('samples/aws/phase7_demo')
    data=[json.loads((root/n).read_text()) for n in ('ecs_task_inventory.json','ecs_task_evidence.json')]
    inv=data[0]['inventory']; task=data[1]['tasks'][0]; eni=inv['NetworkInterfaces'][-2]
    eni.update(SubnetId='subnet-87654321',PrivateIpAddress='10.0.2.61',PrivateIpAddresses=[{'PrivateIpAddress':'10.0.2.61','Primary':True}])
    task['availabilityZone']='ap-northeast-2c'
    for detail in task['attachments'][0]['details']:
        if detail['name']=='subnetId': detail['value']='subnet-87654321'
        if detail['name']=='privateIPv4Address': detail['value']='10.0.2.61'
    inv['RouteTables'][0]['Routes'].append(dict(DestinationCidrBlock=ip+'/32',NetworkInterfaceId='eni-12345678',State=state))
    source=raw(data);r=run(data)
    assert raw(data)==source
    verify_workload_direction(r,direction,'ECS_SCOPE')


@pytest.mark.parametrize('direction,ip',[('request','10.0.1.71'),('response','10.0.1.70')])
@pytest.mark.parametrize('state',['active','blackhole'])
def test_eks_directional_scope(direction,ip,state):
    from test_aws_local_delivery_evidence import pod_inputs,pod_run
    data=pod_inputs(False)
    data[0]['inventory']['RouteTables'][1]['Routes'].append(dict(DestinationCidrBlock=ip+'/32',NetworkInterfaceId='eni-12345678',State=state))
    source=raw(data);r=pod_run(data)
    assert raw(data)==source
    verify_workload_direction(r,direction,'EKS_SCOPE')


def verify_workload_direction(r,direction,stage):
    other='response' if direction=='request' else 'request'
    assert r['request_status']==('UNKNOWN' if direction=='request' else 'CONDITIONAL_CANDIDATE')
    assert r['response_status']==('NOT_EVALUATED' if direction=='request' else 'UNKNOWN')
    assert len(r[direction])==1 and r[direction][0]['stage']==stage
    assert r[direction][0]['status']=='UNKNOWN' and r[direction][0]['route_evidence']['configuration_guard']['selected_route']['NetworkInterfaceId']=='eni-12345678'
    assert all(x['status']=='NOT_APPLICABLE' for x in r[other] if '_NACL_' in x['stage'])
    assert r['session_status']=='UNKNOWN' and not r['live_observation']
    if direction=='request': assert all(x['evaluation_mode']=='INDEPENDENT_CHECK' for x in r['response'])


@pytest.mark.parametrize('direction,ip',[('request',DST),('response',SRC)])
def test_direct_service_uses_the_same_local_guard(direction,ip):
    from backend.aws.direct_service_tcp import evaluate_direct_service_tcp
    from backend.aws.forwarding_evidence import trace_observed_forwarding
    from backend.aws.snapshot import sanitize_inventory
    d=ec2();d['inventory']['RouteTables'][0]['Routes'].append(dict(DestinationCidrBlock=ip+'/32',NetworkInterfaceId='eni-12345678',State='active'))
    source=raw(d);f=trace_observed_forwarding(source,SRC,DST);out={'session_status':'UNKNOWN'}
    a,b=(f['endpoints'][k] for k in ('source','destination'))
    evaluate_direct_service_tcp(out,source,sanitize_inventory(d['inventory']),a,b,443,50000,{},None)
    assert out['request_status']==('UNKNOWN' if direction=='request' else 'CONDITIONAL_CANDIDATE')
    assert out['response_status']==('NOT_EVALUATED' if direction=='request' else 'UNKNOWN')
    assert len(out[direction])==1 and out[direction][0]['stage']=='LOCAL_ROUTE' and out[direction][0]['status']=='UNKNOWN'
    assert out['session_status']=='UNKNOWN' and raw(d)==source
