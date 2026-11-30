import json
from pathlib import Path
import pytest
from backend.aws.tgw_session_evidence import analyze_tgw_session

P=Path(__file__).resolve().parents[1]/'samples/aws/phase7_demo'
@pytest.fixture
def data():
    return [json.loads((P/f'tgw_{n}.json').read_text()) for n in ('source_policy_candidate','destination_policy_candidate','evidence')]

def run(data,sp=50000,dp=443):
    return analyze_tgw_session(*(json.dumps(d).encode() for d in data),'10.0.1.10','10.1.2.10',sp,dp)

def row(r,stage,d='request'):
    return next(x for x in r[d] if x['stage']==stage)

def test_positive(data):
    r=run(data); assert r['request_status']==r['response_status']=='CONDITIONAL_CANDIDATE'
    assert r['session_status']=='UNKNOWN' and r['live_observation'] is False
    assert r['route']['policy_status']=='NOT_EVALUATED'
    assert row(r,'SOURCE_ATTACHMENT_NACL_INGRESS')['rule_number']==100
    assert row(r,'DESTINATION_WORKLOAD_NACL_INGRESS')['status']=='NOT_APPLICABLE'
    assert row(r,'SOURCE_SG_EGRESS','response')['status']=='CONDITIONAL'
    assert row(r,'TGW_ROUTE')['route_table_id']!=row(r,'TGW_ROUTE','response')['route_table_id']

@pytest.mark.parametrize('sp,dp',[(0,443),(50000,65536),(True,443),(50000,'443')])
def test_bad_port(data,sp,dp):
    with pytest.raises(ValueError):run(data,sp,dp)

@pytest.mark.parametrize('index,stage',[(0,'SOURCE_WORKLOAD_NACL_EGRESS'),(1,'DESTINATION_SG_INGRESS')])
def test_policy_block(data,index,stage):
    inv=data[index]['inventory']
    if index==0: inv['NetworkAcls'][0]['Entries']=[x for x in inv['NetworkAcls'][0]['Entries'] if x['RuleNumber']!=110]
    else: inv['SecurityGroups'][0]['IpPermissions']=[]
    r=run(data); assert r['first_request_stop']==stage and r['session_status']=='BLOCKED'
    assert r['response_status']=='NOT_EVALUATED'
    assert all(x['evaluation_mode']=='INDEPENDENT_CHECK' for x in r['response'])

@pytest.mark.parametrize('index',[0,1])
def test_blackhole(data,index):
    data[2]['route_exports'][index]['Routes'][0].update(State='blackhole',TransitGatewayAttachments=[])
    r=run(data)
    if index==0: assert r['first_request_stop']=='TGW_ROUTE' and r['session_status']=='BLOCKED'
    else: assert r['conditional_first_response_stop']=='TGW_ROUTE' and r['session_status']=='UNKNOWN'

@pytest.mark.parametrize('key,value',[('State','pending'),('SubnetIds',[])])
def test_scope(data,key,value):
    data[2]['TransitGatewayVpcAttachments'][0][key]=value
    r=run(data);assert r['first_request_stop']=='TGW_SCOPE' and r['session_status']=='UNKNOWN'

def test_tgw_wrong_target(data):
    data[2]['route_exports'][0]['Routes'][0]['TransitGatewayAttachments'][0]['TransitGatewayAttachmentId']='tgw-attach-11111111'
    assert run(data)['first_request_stop']=='TGW_ROUTE'

def test_dest_local_blackhole(data):
    data[1]['inventory']['RouteTables'][0]['Routes'][0]['State']='blackhole'
    assert run(data)['first_request_stop']=='DESTINATION_ATTACHMENT_LOCAL_ROUTE'

def test_source_attachment_ingress(data):
    a=data[0]['inventory']['NetworkAcls'][0]
    a['Entries']=[x for x in a['Entries'] if x['Egress'] or x['RuleNumber']!=100]
    r=run(data);assert r['first_request_stop']=='SOURCE_ATTACHMENT_NACL_INGRESS'

def test_same_subnet_no_destination_nacl(data):
    a=data[1]['inventory']['NetworkAcls'][0]
    a['Entries']=[x for x in a['Entries'] if x['Egress'] or x['RuleNumber']!=110]
    r=run(data);assert r['request_status']=='CONDITIONAL_CANDIDATE'
    assert row(r,'DESTINATION_WORKLOAD_NACL_INGRESS')['status']=='NOT_APPLICABLE'

def separate_dest(data):
    data[2]['TransitGatewayVpcAttachments'][1]['SubnetIds']=['subnet-aaaaaaaa']

def test_distinct_attachment(data):
    separate_dest(data);r=run(data)
    assert row(r,'DESTINATION_ATTACHMENT_NACL_EGRESS')['subnet_id']=='subnet-aaaaaaaa'
    assert row(r,'DESTINATION_ATTACHMENT_NACL_EGRESS')['status']=='ALLOW_CANDIDATE'
    assert row(r,'DESTINATION_WORKLOAD_NACL_INGRESS')['status']=='ALLOW_CANDIDATE'
    assert row(r,'SOURCE_ATTACHMENT_NACL_INGRESS','response')['subnet_id']=='subnet-aaaaaaaa'

def test_distinct_destination_workload_deny(data):
    separate_dest(data)
    a=data[1]['inventory']['NetworkAcls'][0];a['Entries']=[x for x in a['Entries'] if x['Egress'] or x['RuleNumber']!=110]
    assert run(data)['first_request_stop']=='DESTINATION_WORKLOAD_NACL_INGRESS'

def test_distinct_destination_attachment_deny(data):
    separate_dest(data)
    a=data[1]['inventory']['NetworkAcls'][0];a['Entries']=[x for x in a['Entries'] if not x['Egress'] or x['RuleNumber']!=100]
    assert run(data)['first_request_stop']=='DESTINATION_ATTACHMENT_NACL_EGRESS'

def test_reply_port(data):
    a=data[1]['inventory']['NetworkAcls'][0];next(x for x in a['Entries'] if x['RuleNumber']==110 and x['Egress'])['PortRange']={'From':443,'To':443}
    r=run(data);assert r['request_status']=='CONDITIONAL_CANDIDATE' and r['conditional_first_response_stop']=='SOURCE_WORKLOAD_NACL_EGRESS'


def reference_case(data):
    from backend.aws.tgw_evidence import trace_transit_gateway
    a,b,t=data
    t['TransitGateways'][0]['Options']={'SecurityGroupReferencingSupport':'enable'}
    for att,owner in zip(t['TransitGatewayVpcAttachments'],('111111111111','222222222222')):
        att['VpcOwnerId']=owner
        att['Options']['SecurityGroupReferencingSupport']='enable'
    g=b['inventory']['SecurityGroups'][0]
    g['IpPermissions']=[dict(IpProtocol='tcp',FromPort=443,ToPort=443,UserIdGroupPairs=[{'GroupId':'sg-12345678'}])]
    raw=[json.dumps(d).encode() for d in data]
    r=trace_transit_gateway(*raw,'10.0.1.10','10.1.2.10')
    zones=[]
    for side,inv in zip(('source','destination'),(a['inventory'],b['inventory'])):
        for s in inv['Subnets']:
            if s.get('AvailabilityZone'):
                zones.append(dict(side=side,subnet_id=s['SubnetId'],zone_name=s['AvailabilityZone'],zone_id='apne2-az1',zone_type='availability-zone'))
    rec=dict(side='destination',group_id='sg-aaaaaaaa',group_owner_id='222222222222',direction='ingress',rule_index=0,pair_index=0,referenced_group_id='sg-12345678',referenced_group_owner_id='111111111111',referenced_vpc_id='vpc-12345678',transit_gateway_id='tgw-abcdef12')
    return dict(format='cloudpath-tgw-sg-references-v1',**{k:r[k] for k in ('source_input_identity','destination_input_identity','tgw_input_identity')},region=t['region'],collected_at=t['collected_at'],subnet_zones=zones,records=[rec])


def ref_run(data,ev,dp=443,bind=False):
    from backend.aws.tgw_evidence import trace_transit_gateway
    raw=[json.dumps(d).encode() for d in data]
    if bind:
        r=trace_transit_gateway(*raw,'10.0.1.10','10.1.2.10')
        ev.update({k:r[k] for k in ('source_input_identity','destination_input_identity','tgw_input_identity')})
    return analyze_tgw_session(*raw,'10.0.1.10','10.1.2.10',50000,dp,sg_reference_raw=json.dumps(ev).encode())


def test_h1g2_reference(data):
    ev=reference_case(data);r=ref_run(data,ev);ing=row(r,'DESTINATION_SG_INGRESS')
    assert r['request_status']==r['response_status']=='CONDITIONAL_CANDIDATE'
    assert ing['reason']=='MATCHING_DIRECT_TGW_SG_REFERENCE' and ing['referenced_group_id']=='sg-12345678'
    assert r['session_status']=='UNKNOWN' and not r['live_observation']
    assert r['sg_reference_evidence']['matched_records']==1
    assert not any(x in json.dumps(r) for x in ('111111111111','222222222222'))
    assert row(r,'SOURCE_SG_EGRESS','response')['status']=='CONDITIONAL'


def test_h1g2_absent(data):
    reference_case(data);r=run(data);assert row(r,'DESTINATION_SG_INGRESS')['status']=='UNKNOWN'


@pytest.mark.parametrize('level',[0,1,2])
@pytest.mark.parametrize('option',[None,'disable'])
def test_h1g2_flags(data,level,option):
    ev=reference_case(data);objs=[data[2]['TransitGateways'][0],*data[2]['TransitGatewayVpcAttachments']]
    if option is None:objs[level]['Options'].pop('SecurityGroupReferencingSupport')
    else:objs[level]['Options']['SecurityGroupReferencingSupport']=option
    r=ref_run(data,ev,bind=True);assert row(r,'DESTINATION_SG_INGRESS')['status']=='UNKNOWN'
    assert r['sg_reference_evidence']['reason']=='TGW_SG_REFERENCING_NOT_CONFIRMED_ENABLED'


@pytest.mark.parametrize('key,value',[('source_input_identity','wrong'),('destination_input_identity','wrong'),('tgw_input_identity','wrong'),('region','us-east-1'),('collected_at','2026-11-25T11:05:01Z')])
def test_h1g2_binding(data,key,value):
    ev=reference_case(data);ev[key]=value;r=ref_run(data,ev)
    assert row(r,'DESTINATION_SG_INGRESS')['status']=='UNKNOWN'


@pytest.mark.parametrize('key,value',[('group_owner_id','333333333333'),('referenced_group_owner_id','333333333333'),('referenced_vpc_id','vpc-99999999'),('transit_gateway_id','tgw-99999999'),('pair_index',1),('rule_index',1),('referenced_group_id','sg-99999999'),('direction','egress')])
def test_h1g2_record(data,key,value):
    ev=reference_case(data);ev['records'][0][key]=value;r=ref_run(data,ev)
    assert row(r,'DESTINATION_SG_INGRESS')['status']=='UNKNOWN'


@pytest.mark.parametrize('key,value',[('zone_type','local-zone'),('zone_id','use1-az3'),('zone_name','ap-northeast-2z'),('zone_id','invalid')])
def test_h1g2_zone(data,key,value):
    ev=reference_case(data);ev['subnet_zones'][0][key]=value;r=ref_run(data,ev)
    assert row(r,'DESTINATION_SG_INGRESS')['status']=='UNKNOWN'


def test_h1g2_zone_missing(data):
    ev=reference_case(data);ev['subnet_zones']=[];r=ref_run(data,ev)
    assert row(r,'DESTINATION_SG_INGRESS')['status']=='UNKNOWN'


def test_h1g2_zone_mismatch(data):
    separate_dest(data);ev=reference_case(data)
    next(z for z in ev['subnet_zones'] if z['subnet_id']=='subnet-aaaaaaaa')['zone_id']='apne2-az2'
    r=ref_run(data,ev);assert row(r,'DESTINATION_SG_INGRESS')['status']=='UNKNOWN'


def test_h1g2_egress_not_supported(data):
    ev=reference_case(data);a=data[0]['inventory']['SecurityGroups'][0]
    a['IpPermissionsEgress']=[dict(IpProtocol='tcp',FromPort=443,ToPort=443,UserIdGroupPairs=[{'GroupId':'sg-aaaaaaaa'}])]
    ev['records'].append(dict(ev['records'][0],side='source',direction='egress',group_id='sg-12345678',group_owner_id='111111111111',referenced_group_id='sg-aaaaaaaa',referenced_group_owner_id='222222222222',referenced_vpc_id='vpc-aaaaaaaa'))
    r=ref_run(data,ev,bind=True);assert r['first_request_stop']=='SOURCE_SG_EGRESS';assert row(r,'SOURCE_SG_EGRESS')['status']=='UNKNOWN'
    assert row(r,'DESTINATION_SG_INGRESS')['evaluation_mode']=='INDEPENDENT_CHECK'


@pytest.mark.parametrize('change',['blackhole','wrong_attachment','middlebox','propagating'])
def test_h1g2_route(data,change):
    ev=reference_case(data)
    if change=='blackhole':data[2]['route_exports'][0]['Routes'][0].update(State='blackhole',TransitGatewayAttachments=[])
    elif change=='wrong_attachment':data[2]['route_exports'][0]['Routes'][0]['TransitGatewayAttachments'][0]['TransitGatewayAttachmentId']='tgw-attach-11111111'
    elif change=='middlebox':
        route=next(x for x in data[1]['inventory']['RouteTables'][0]['Routes'] if x.get('GatewayId')=='local');route.pop('GatewayId');route['NetworkInterfaceId']='eni-11111111'
    else:data[0]['inventory']['RouteTables'][0]['PropagatingVgws']=[{'GatewayId':'vgw-11111111'}]
    r=ref_run(data,ev,bind=True);assert row(r,'DESTINATION_SG_INGRESS')['status']=='UNKNOWN'


def test_h1g2_reply_block(data):
    ev=reference_case(data);data[2]['route_exports'][1]['Routes'][0].update(State='blackhole',TransitGatewayAttachments=[])
    r=ref_run(data,ev,bind=True);assert r['request_status']=='CONDITIONAL_CANDIDATE' and r['conditional_first_response_stop']=='TGW_ROUTE'
    assert r['session_status']=='UNKNOWN'


def test_h1g2_port_mismatch(data):
    ev=reference_case(data);r=ref_run(data,ev,dp=444);assert row(r,'DESTINATION_SG_INGRESS')['status']=='BLOCKED'


@pytest.mark.parametrize('part',['records','subnet_zones'])
def test_h1g2_duplicate(data,part):
    ev=reference_case(data);ev[part].append(ev[part][0]);
    with pytest.raises(ValueError):ref_run(data,ev)


def test_h1g2_no_owner(data):
    ev=reference_case(data);data[2]['TransitGatewayVpcAttachments'][1].pop('VpcOwnerId');r=ref_run(data,ev,bind=True)
    assert r['sg_reference_evidence']['reason']=='TGW_VPC_OWNER_UNCONFIRMED'
    assert row(r,'DESTINATION_SG_INGRESS')['status']=='UNKNOWN'
