"""Bound explicit private-NAT assumptions to two offline VPCs and a TGW export."""

from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network

from backend.aws.peering_evidence import TARGET_KEYS
from backend.aws.policy_evidence import _port
from backend.aws.route_evidence import select_link_vpc_route
from backend.iac.plan_adapter import _read


FORMAT = 'cloudpath-private-nat-tgw-hypothesis-v1'
ASSUMPTIONS = ('PRIVATE_NAT_SNAT_PORT_ASSUMED', 'PRIVATE_NAT_REPLY_STATE_ASSUMED')


def read_private_nat_hypothesis(raw, ports):
    if type(raw) is not bytes or not 0 < len(raw) <= 8192:
        raise ValueError('Invalid private NAT hypothesis size/type')
    doc = _read(raw)
    fields = {'format','source_input_identity','destination_input_identity','tgw_input_identity',
              'source_ip','destination_ip','source_port','destination_port',
              'nat_gateway_id','nat_private_ip','translated_source_port','assumptions'}
    strings = fields - {'source_port','destination_port','translated_source_port','assumptions'}
    if (set(doc)!=fields or doc['format']!=FORMAT
            or any(type(doc[k]) is not str or not 0 < len(doc[k]) <= 96 for k in strings)
            or not all(_port(doc[k]) for k in ('source_port','destination_port','translated_source_port'))
            or doc['translated_source_port'] < 1024
            or type(doc['assumptions']) is not dict or set(doc['assumptions']) != set(ASSUMPTIONS)
            or any(type(v) is not bool for v in doc['assumptions'].values())):
        raise ValueError('Invalid private NAT hypothesis fields')
    for name in ('source_ip','destination_ip','nat_private_ip'):
        if str(IPv4Address(doc[name])) != doc[name]:
            raise ValueError('Expected private NAT hypothesis IPv4 fields')
    matches = (doc['source_port'],doc['destination_port']) == ports
    return doc, sha256(raw).hexdigest(), matches


def bound_private_nat(submission, result, inventory, source):
    doc, digest, ports_match = submission
    summary = {'input_sha256':digest,'status':'UNKNOWN','live_observation':False}
    if not ports_match or any(doc[k]!=result[k] for k in (
            'source_input_identity','destination_input_identity','tgw_input_identity','source_ip','destination_ip')):
        return None, dict(summary,reason='PRIVATE_NAT_HYPOTHESIS_BINDING_MISMATCH')
    if not all(doc['assumptions'].values()):
        return None, dict(summary,reason='PRIVATE_NAT_HYPOTHESIS_ASSUMPTIONS_INCOMPLETE')
    candidate = _native_endpoint(inventory,source,doc['nat_gateway_id'],doc['nat_private_ip'])
    if candidate is None:
        return None, dict(summary,reason='PRIVATE_NAT_MAPPING_UNCONFIRMED')
    return candidate, dict(summary,status='CONDITIONAL_PRIVATE_NAT_MAPPING',reason='MATCHED_PRIVATE_NAT_CONFIGURATION',
                           nat_gateway_id=doc['nat_gateway_id'], translated_source_port=doc['translated_source_port'],
                           assumptions=list(ASSUMPTIONS))


def _native_endpoint(inventory, source, gateway_id, private):
    gateways = [n for n in inventory['NatGateways'] if n['NatGatewayId']==gateway_id]
    if len(gateways)!=1:
        return None
    nat = gateways[0]
    if nat.get('State') != 'available' or nat.get('ConnectivityType') != 'private':
        return None
    addresses = nat.get('NatGatewayAddresses',[])
    if len(addresses)!=1:
        return None
    address = addresses[0]
    if (address.get('PrivateIp')!=private or address.get('Status')!='succeeded'
            or address.get('IsPrimary') is not True or any(address.get(k) for k in ('PublicIp','AllocationId','AssociationId'))):
        return None
    eni_id = address.get('NetworkInterfaceId')
    owners = [e for e in inventory['NetworkInterfaces'] if e.get('PrivateIpAddress')==private
              or any(a.get('PrivateIpAddress')==private for a in e.get('PrivateIpAddresses',[]))]
    if len(owners)!=1 or not eni_id:
        return None
    eni = owners[0]
    ips = eni.get('PrivateIpAddresses',[])
    subnets = {s['SubnetId']:s for s in inventory['Subnets']}
    subnet = subnets.get(nat.get('SubnetId'))
    vpc = inventory['Vpcs'][0]
    if (eni['NetworkInterfaceId']!=eni_id or eni.get('SubnetId')!=nat.get('SubnetId')
            or eni.get('Status')!='in-use' or eni.get('InterfaceType')!='nat_gateway'
            or eni.get('RequesterManaged') is not True or eni.get('PrivateIpAddress')!=private
            or eni.get('Association') or len(ips)!=1 or ips[0].get('PrivateIpAddress')!=private
            or ips[0].get('Primary') is not True or ips[0].get('Association')
            or not subnet or subnet.get('State')!='available' or nat.get('VpcId')!=vpc['VpcId']
            or eni.get('VpcId')!=vpc['VpcId'] or subnet['SubnetId']==source['subnet_id']):
        return None
    network = IPv4Network(subnet['CidrBlock'])
    ip = IPv4Address(private)
    if (not network.subnet_of(IPv4Network(vpc['CidrBlock'])) or ip not in network
            or int(ip)-int(network.network_address)<4 or ip==network.broadcast_address
            or any(network.overlaps(IPv4Network(s['CidrBlock'])) for s in subnets.values() if s is not subnet)):
        return None
    return dict(vpc_id=vpc['VpcId'],subnet_id=subnet['SubnetId'],private_ip=private,eni_id=eni_id,
                security_group_ids=[])


def private_nat_route(inv, subnet, address, prefix_lists, key, resource):
    selected = select_link_vpc_route(inv, subnet, IPv4Address(address), prefix_lists=prefix_lists)
    table = next((t for t in inv['RouteTables'] if t['RouteTableId']==selected['route_table_id']), {})
    if table.get('PropagatingVgws'):
        return dict(selected,status='UNKNOWN',reason='ROUTE_PROPAGATION_NOT_IN_SCOPE')
    if selected['status'] == 'ACTIVE_ROUTE_CANDIDATE':
        row = selected['selected_route']
        if ([k for k in TARGET_KEYS if k in row]==[key] and row[key]==resource
                and (resource!='local' or row.get('DestinationCidrBlock')==inv['Vpcs'][0]['CidrBlock'])):
            return dict(selected,status='ALLOW_CANDIDATE')
        return dict(selected,status='UNKNOWN',reason='PRIVATE_NAT_ROUTE_TARGET_UNCONFIRMED')
    return selected
