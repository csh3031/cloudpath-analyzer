"""Offline conversion of bounded local EC2 exports, no AWS client or credentials."""
import base64
import hashlib
import json
import re
from backend.iac.plan_adapter import _read
from backend.iac.upload_snapshot import validate_files, MAX_BYTES
from backend.aws.snapshot import FORMAT_V2, OPERATIONS, sanitize_inventory, load_aws_snapshot
from backend.aws.peering_evidence import _timestamp
from backend.aws.vpc_endpoint_evidence import FORMAT as ENDPOINT_FORMAT, _id

NOTICE = 'Local export only. Account, region, time and page coverage are user assertions, not Collector verification.'
GROUPS = {k for k, _ in OPERATIONS.values()}
IDS = dict(Vpcs='VpcId', Subnets='SubnetId', InternetGateways='InternetGatewayId',
           NetworkAcls='NetworkAclId', SecurityGroups='GroupId', RouteTables='RouteTableId',
           NetworkInterfaces='NetworkInterfaceId', NatGateways='NatGatewayId')

def require(ok):
    if not ok:
        raise ValueError('Invalid or incomplete offline EC2 export')

def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True, allow_nan=False).encode()

def entry(name, raw):
    return dict(name=name, content_base64=base64.b64encode(raw).decode('ascii'))

def rows(values):
    require(type(values) is list and all(type(v) is dict for v in values))
    return values

def stamp(value):
    require(type(value) is str and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)',value))
    _timestamp(value)

def normalize(files, scope, *, endpoint=False):
    """Caller declares a single export set. A final page alone cannot prove completeness."""
    try:
        return _normalize(files, scope, endpoint)
    except (KeyError, ValueError, TypeError, AttributeError, RecursionError, OverflowError, IndexError):
        raise ValueError('Check EC2 groups, page coverage, account, region, VPC and timestamps') from None

def _normalize(files, scope, endpoint):
    fields={'account','region','vpc','inventory_time','complete'}
    require(type(scope) is dict and set(scope)==fields | ({'endpoint_time'} if endpoint else set()))
    require(scope['complete'] is True)
    account,region,vpc=scope['account'],scope['region'],scope['vpc']
    require(re.fullmatch('[0-9]{12}',account) and _id(vpc,'vpc') and re.fullmatch('[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+',region))
    stamp(scope['inventory_time'])
    if endpoint: stamp(scope['endpoint_time'])
    required=GROUPS | ({'VpcEndpoints'} if endpoint else set())
    require(type(files) is list and len(files)==len(required))
    groups, hashes, names={}, {}, set()
    total=0
    for item in files:
        name,raw=validate_files([item],allow_plan=True)[0]
        total+=len(raw)
        require(total<=MAX_BYTES and name.endswith('.json') and name.casefold() not in names)
        names.add(name.casefold())
        doc=_read(raw)
        require(len(doc)==1)
        group,values=next(iter(doc.items()))
        require(group in required and group not in groups)
        groups[group]=rows(values)
        hashes[group]=hashlib.sha256(raw).hexdigest()
    require(set(groups)==required)
    extra=groups.pop('VpcEndpoints',[])
    require(len(groups['Vpcs'])==1 and groups['Vpcs'][0]['OwnerId']==account)
    for group,values in groups.items():
        seen=set()
        for obj in values:
            require(obj.get('OwnerId',account)==account)
            if group=='Reservations':
                require(obj['OwnerId']==account)
                for inst in rows(obj['Instances']):
                    require(inst['VpcId']==vpc and inst['InstanceId'] not in seen)
                    seen.add(inst['InstanceId'])
                continue
            key=obj[IDS[group]]
            require(key not in seen)
            seen.add(key)
            if group=='InternetGateways':
                require(len(rows(obj['Attachments']))==1 and obj['Attachments'][0]['VpcId']==vpc)
            else:
                require(obj['VpcId']==vpc)
            if group=='Subnets':
                require(obj['AvailabilityZone'].startswith(region) and not obj['AvailabilityZone'][len(region):len(region)+1].isdigit())
            if group=='RouteTables':
                for route in rows(obj['Routes']):
                    require(not any(k.endswith(('Id','Arn')) and k not in
                        {'DestinationPrefixListId','GatewayId','NatGatewayId','TransitGatewayId',
                         'VpcPeeringConnectionId','NetworkInterfaceId','InstanceId','InstanceOwnerId',
                         'EgressOnlyInternetGatewayId','LocalGatewayId','CarrierGatewayId','CoreNetworkArn','VpcEndpointId'}
                        for k in route))
    inv=encode(dict(format=FORMAT_V2,region=region,vpc_id=vpc,collected_at=scope['inventory_time'],
                    inventory=sanitize_inventory(groups,version=FORMAT_V2)))
    require(len(inv)<=MAX_BYTES)
    _,identity,_=load_aws_snapshot(inv)
    provenance=dict(source='LOCAL_UNAUTHENTICATED',scope=scope,raw_sha256=hashes,
                    inventory_identity=identity,notice=NOTICE)
    result={'inventory':entry('inventory.json',inv)}
    if endpoint:
        projected=[]
        for obj in extra:
            require(obj['OwnerId']==account and obj['VpcId']==vpc and
                    obj['ServiceName'].startswith('com.amazonaws.'+region+'.'))
            row={k:obj[k] for k in ('VpcEndpointId','VpcId','VpcEndpointType','State','ServiceName',
                 'IpAddressType','RouteTableIds','NetworkInterfaceIds','SubnetIds','PrivateDnsEnabled') if k in obj}
            for key,field in [('Groups','GroupId'),('DnsEntries','DnsName')]:
                row[key]=[{field:x[field]} for x in rows(obj.get(key,[]))]
            projected.append(row)
        payload=encode(dict(format=ENDPOINT_FORMAT,inventory_identity=identity,region=region,
                            collected_at=scope['endpoint_time'],complete=True,VpcEndpoints=projected))
        require(len(inv)+len(payload)<=MAX_BYTES)
        result['endpoints']=entry('endpoints.json',payload)
    return result,provenance
