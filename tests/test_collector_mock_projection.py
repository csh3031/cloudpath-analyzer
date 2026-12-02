import copy
import json
import pytest
from scripts.collector_plan import SCHEMA, OPERATIONS, PlanError
from scripts.collector_mock_projection import project_mock_page, MAX_BYTES

V = 'vpc-00000000'
CANARY = 'SYNTHETIC_SECRET_CANARY_NOT_REAL'
PLAN = dict(schema=SCHEMA, mode='MOCK_ONLY', account='000000000000', partition='aws',
            region='us-east-1', vpc_id=V, operations=list(OPERATIONS), max_attempts=20, expires_at=1100)
EXAMPLES = [
    ('describe-vpcs', 'Vpcs', {'VpcId':V,'CidrBlock':'10.0.0.0/16','State':'available'}),
    ('describe-subnets','Subnets',{'VpcId':V,'SubnetId':'subnet-00000000','AvailabilityZone':'us-east-1a','CidrBlock':'10.0.1.0/24'}),
    ('describe-route-tables','RouteTables',{'VpcId':V,'RouteTableId':'rtb-00000000','Associations':[{'Main':True}],'Routes':[{'GatewayId':'local','DestinationCidrBlock':'10.0.0.0/16','State':'active'}]}),
    ('describe-internet-gateways','InternetGateways',{'InternetGatewayId':'igw-00000000','Attachments':[{'VpcId':V,'State':'available'}]}),
    ('describe-nat-gateways','NatGateways',{'VpcId':V,'NatGatewayId':'nat-00000000','ConnectivityType':'private'}),
    ('describe-security-groups','SecurityGroups',{'VpcId':V,'GroupId':'sg-00000000','IpPermissions':[{'IpProtocol':'tcp','FromPort':443,'ToPort':443,'IpRanges':[{'CidrIp':'10.0.0.0/16'}]}]}),
    ('describe-network-acls','NetworkAcls',{'VpcId':V,'NetworkAclId':'acl-00000000','Entries':[{'RuleNumber':100,'Protocol':'6','RuleAction':'allow','Egress':False,'CidrBlock':'10.0.0.0/16','PortRange':{'From':443,'To':443}}]}),
    ('describe-instances','Reservations',{'Instances':[{'VpcId':V,'InstanceId':'i-00000000','State':{'Name':'running'},'PrivateIpAddress':'10.0.1.2','SecurityGroups':[{'GroupId':'sg-00000000'}]}]}),
    ('describe-network-interfaces','NetworkInterfaces',{'VpcId':V,'NetworkInterfaceId':'eni-00000000','Status':'in-use','PrivateIpAddresses':[{'PrivateIpAddress':'10.0.1.2'}],'RequesterManaged':False}),
]

def call(op, doc, plan=PLAN):
    return project_mock_page(plan, op, json.dumps(doc).encode())

@pytest.mark.parametrize('op,group,row',EXAMPLES)
def test_project_each_group(op,group,row):
    supplied=copy.deepcopy(row); supplied['Tags']=[{'Key':'credential','Value':CANARY}]; supplied['OwnerId']=CANARY; supplied['UserData']=CANARY
    result=call(op,{group:[supplied],'NextToken':CANARY,'ResponseMetadata':{'RequestId':CANARY}})
    assert result['private_projection']=={group:[row]}
    assert result['mock_audit']['continuation_present'] is True and result['mock_audit']['discarded_fields']==5
    assert CANARY not in json.dumps(result) and V not in json.dumps(result['mock_audit'])
    assert result['mock_audit']['actual_dispatch'] is False and result['mode']=='MOCK_ONLY'

@pytest.mark.parametrize('field,value', [('VpcId','vpc-11111111'),('VpcId',CANARY),('CidrBlock',CANARY),('CidrBlock','10.0.0.1/16'),('CidrBlock','10.0.0.0'),('State',CANARY),('State',True),('State',[CANARY])])
def test_reject_invalid_allowed_fields(field,value):
    row={'VpcId':V,'CidrBlock':'10.0.0.0/16','State':'available'};row[field]=value
    with pytest.raises(PlanError) as e:call('describe-vpcs',{'Vpcs':[row]})
    assert CANARY not in str(e.value)

@pytest.mark.parametrize('doc',[{},[],{'Vpcs':{}},{'Vpcs':[{}]},{'Vpcs':[[{'VpcId':V}]]},{'Vpcs':[{'VpcId':V}]*301},{'Vpcs':[{'VpcId':V}]*2},{'Vpcs':[],'Subnets':[]},{'Vpcs':[],'NextToken':None},{'Vpcs':[],'NextToken':''}])
def test_bad_envelopes(doc):
    with pytest.raises(PlanError):call('describe-vpcs',doc)

@pytest.mark.parametrize('raw',[b'',b' '* (MAX_BYTES+1),b'{"Vpcs":[],"Vpcs":[]}',b'{"Vpcs":[],"ignored":{"a":1,"a":2}}',b'{"Vpcs":[],"ignored":NaN}',b'\xff',b'{',b'['*3000+b']'*3000])
def test_bad_raw(raw):
    with pytest.raises(PlanError):project_mock_page(PLAN,'describe-vpcs',raw)


def test_nested_canaries_and_arn():
    row={'VpcId':V,'Routes':[{'CoreNetworkArn':CANARY,'Description':CANARY,'GatewayId':'local'}]}
    r=call('describe-route-tables',{'RouteTables':[row]})
    assert r['private_projection']['RouteTables'][0]['Routes']==[{'CoreNetworkArn':'REDACTED','GatewayId':'local'}]
    assert CANARY not in json.dumps(r)


def test_sg_nested_wrong_type():
    with pytest.raises(PlanError):call('describe-security-groups',{'SecurityGroups':[{'VpcId':V,'IpPermissions':[{'IpRanges':{'CidrIp':'10.0.0.0/16'}}]}]})


def test_nested_scope_missing():
    with pytest.raises(PlanError):call('describe-instances',{'Reservations':[{'Instances':[{'InstanceId':'i-00000000'}]}]})


def test_nested_scope_mismatch():
    with pytest.raises(PlanError):call('describe-internet-gateways',{'InternetGateways':[{'Attachments':[{'VpcId':V},{'VpcId':'vpc-11111111'}]}]})


def test_plan_operation_limit():
    p=dict(PLAN,operations=['describe-vpcs'])
    with pytest.raises(PlanError):call('describe-subnets',{'Subnets':[]},p)


def test_empty_not_complete():
    r=call('describe-vpcs',{'Vpcs':[]})
    assert r['mock_audit']['rows']==0 and 'complete' not in r['mock_audit']


def test_no_raw_object_alias():
    row={'VpcId':V,'State':'available'}; r=call('describe-vpcs',{'Vpcs':[row]});row['State']=CANARY
    assert r['private_projection']['Vpcs'][0]['State']=='available'


def test_bound_nodes():
    routes=[{'GatewayId':'local','DestinationCidrBlock':'10.0.0.0/16'}]*300
    with pytest.raises(PlanError,match='RESPONSE_NODE_LIMIT'):
        call('describe-route-tables',{'RouteTables':[{'VpcId':V,'Routes':routes}]*10})


def test_invalid_numeric_boolean():
    with pytest.raises(PlanError):call('describe-security-groups',{'SecurityGroups':[{'VpcId':V,'IpPermissions':[{'FromPort':True}]}]})


def test_private_values_not_shared_in_audit():
    r=call('describe-subnets',{'Subnets':[{'VpcId':V,'SubnetId':'subnet-00000000','CidrBlock':'10.0.0.0/16'}]})
    s=json.dumps(r['mock_audit']); assert not any(x in s for x in (V,'subnet-00000000','10.0.0.0/16','000000000000','us-east-1'))
