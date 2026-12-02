"""Restricted synthetic EC2 page projection. No IO, credentials, API or dispatcher.

The private projection may contain infrastructure identifiers and addresses. It is
NOT a snapshot, shareable report, actual identity check or complete inventory.
Only the separate numeric/boolean audit is intended as mock test evidence.
"""
import ipaddress
import json
import re
from backend.aws.snapshot import OPERATIONS, SCHEMAS, _tree
from scripts.collector_plan import PlanError, validate_plan, _require

MAX_BYTES = 256 * 1024
MAX_ROWS = 300
MAX_PROJECTED_NODES = 8192
# Legacy schema expresses some AWS nested arrays as object paths. For this
# restricted mock profile make array positions explicit, not interchangeable.
ARRAY_FIELDS = frozenset(('IpRanges', 'Ipv6Ranges', 'UserIdGroupPairs',
                          'PrefixListIds', 'SecurityGroups', 'NetworkInterfaces'))
ID_PREFIXES = {
    'VpcId': 'vpc', 'SubnetId': 'subnet', 'RouteTableId': 'rtb',
    'RouteTableAssociationId': 'rtbassoc', 'NatGatewayId': 'nat',
    'TransitGatewayId': 'tgw', 'VpcPeeringConnectionId': 'pcx',
    'NetworkInterfaceId': 'eni', 'InstanceId': 'i',
    'EgressOnlyInternetGatewayId': 'eigw', 'LocalGatewayId': 'lgw',
    'CarrierGatewayId': 'cagw', 'VpcEndpointId': 'vpce',
    'InternetGatewayId': 'igw', 'GroupId': 'sg', 'NetworkAclId': 'acl',
    'NetworkAclAssociationId': 'aclassoc', 'PrefixListId': 'pl',
    'DestinationPrefixListId': 'pl',
}
STATES = frozenset(('available', 'pending', 'failed', 'deleted', 'deleting',
                    'associated', 'associating', 'disassociated', 'disassociating',
                    'attached', 'attaching', 'detached', 'detaching', 'active',
                    'blackhole', 'disassociated', 'disassociating', 'failing'))
ENUMS = {
    'State': STATES,
    'Name': frozenset(('pending', 'running', 'shutting-down', 'terminated', 'stopping', 'stopped')),
    'Status': frozenset(('available', 'associated', 'attaching', 'in-use', 'detaching')),
    'ConnectivityType': frozenset(('public', 'private')),
    'Origin': frozenset(('CreateRouteTable', 'CreateRoute', 'EnableVgwRoutePropagation')),
    'RuleAction': frozenset(('allow', 'deny')),
    # A conservative subset only, not a complete AWS interface type catalog.
    'InterfaceType': frozenset(('interface', 'nat_gateway', 'network_load_balancer',
                               'load_balancer', 'vpc_endpoint', 'lambda', 'trunk', 'branch')),
}


def _pairs(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise PlanError('DUPLICATE_RESPONSE_KEY')
        result[k] = v
    return result


def _bad_constant(_):
    raise PlanError('INVALID_RESPONSE_JSON')


def _parse(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, 'INVALID_RESPONSE_SIZE')
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs,
                          parse_constant=_bad_constant)
    except PlanError:
        raise
    except (ValueError, UnicodeError, RecursionError, OverflowError):
        pass
    raise PlanError('INVALID_RESPONSE_JSON')


def _resource_id(value, prefixes):
    return type(value) is str and len(value) <= 64 and re.fullmatch(
        r'(?:' + '|'.join(re.escape(x) for x in prefixes) + r')-(?:[0-9a-f]{8}|[0-9a-f]{17})', value) is not None


def _scalar(value, key, plan):
    if key == 'CoreNetworkArn':
        # The value is never copied, even if it is a structured object.
        return 'REDACTED'
    if key in ID_PREFIXES:
        _require(_resource_id(value, (ID_PREFIXES[key],)), 'INVALID_RESPONSE_VALUE')
        if key == 'VpcId':
            _require(value == plan['vpc_id'], 'RESPONSE_SCOPE_MISMATCH')
        return value
    if key == 'GatewayId':
        _require(type(value) is str and (value == 'local' or _resource_id(value, ('igw','vgw','vpce'))), 'INVALID_RESPONSE_VALUE')
        return value
    if key in ENUMS:
        _require(type(value) is str and value in ENUMS[key], 'INVALID_RESPONSE_VALUE')
        return value
    if key in ('Main', 'Egress', 'RequesterManaged'):
        _require(type(value) is bool, 'INVALID_RESPONSE_VALUE')
        return value
    if key in ('FromPort', 'ToPort', 'From', 'To', 'Type', 'Code', 'RuleNumber', 'DeviceIndex'):
        low = 0 if key in ('RuleNumber', 'DeviceIndex', 'From', 'To') else -1
        high = 255 if key in ('Type', 'Code') else 32767 if key == 'RuleNumber' else 65535
        _require(type(value) is int and low <= value <= high, 'INVALID_RESPONSE_VALUE')
        return value
    if key in ('IpProtocol', 'Protocol'):
        valid = type(value) is str and (value in ('tcp', 'udp', 'icmp', 'icmpv6', '-1') or
                  (re.fullmatch(r'[0-9]{1,3}', value) is not None and int(value) <= 255))
        _require(valid, 'INVALID_RESPONSE_VALUE')
        return value
    if key == 'AvailabilityZone':
        _require(type(value) is str and re.fullmatch(re.escape(plan['region']) + r'[a-z]', value) is not None,
                 'INVALID_RESPONSE_VALUE')
        return value
    if key in ('CidrBlock', 'DestinationCidrBlock', 'CidrIp', 'Ipv6CidrBlock',
               'DestinationIpv6CidrBlock', 'CidrIpv6', 'PrivateIpAddress'):
        _require(type(value) is str and len(value) <= 64 and '%' not in value, 'INVALID_RESPONSE_VALUE')
        try:
            if key == 'PrivateIpAddress':
                return str(ipaddress.IPv4Address(value))
            network = ipaddress.ip_network(value, strict=True)
            if network.version == (6 if 'Ipv6' in key else 4) and '/' in value:
                return str(network)
        except ValueError:
            pass
        raise PlanError('INVALID_RESPONSE_VALUE')
    # Fail closed if the inherited schema acquires a new field.
    raise PlanError('UNREVIEWED_RESPONSE_FIELD')


def _project(value, tree, key, plan, counts):
    counts['projected_nodes'] += 1
    _require(counts['projected_nodes'] <= MAX_PROJECTED_NODES, 'RESPONSE_NODE_LIMIT')
    if tree is None:
        return _scalar(value, key, plan)
    if type(tree) is list or key in ARRAY_FIELDS:
        _require(type(value) is list and len(value) <= MAX_ROWS, 'INVALID_RESPONSE_ARRAY')
        child = tree[0] if type(tree) is list else tree
        # A nested array element is an object, not another arbitrary array.
        return [_project(v, child, '', plan, counts) for v in value]
    _require(type(value) is dict, 'INVALID_RESPONSE_OBJECT')
    counts['discarded_fields'] += sum(k not in tree for k in value)
    return {k: _project(value[k], child, k, plan, counts) for k, child in tree.items() if k in value}


def project_mock_page(plan, operation, raw):
    """Return private typed projection and separate non-identifying mock counts.

    No receipt or actual identity is checked here; this is a pure fixture
    transformation, not approval. No raw token, error, body or digest is returned.
    Missing relationship fields remain missing; no completeness claim is made.
    """
    p = validate_plan(plan)
    _require(type(operation) is str and operation in p['operations'] and operation in OPERATIONS,
             'UNAPPROVED_RESPONSE_OPERATION')
    group = OPERATIONS[operation][0]
    doc = _parse(raw)
    _require(type(doc) is dict and group in doc, 'MISSING_RESPONSE_GROUP')
    # Reject other operation groups instead of joining mismatched responses.
    _require(not any(k != group and k in SCHEMAS for k in doc), 'UNEXPECTED_RESPONSE_GROUP')
    token_present = 'NextToken' in doc
    if token_present:
        _require(type(doc['NextToken']) is str and 0 < len(doc['NextToken']) <= 4096, 'INVALID_RESPONSE_TOKEN')
    counts = {'projected_nodes': 0, 'discarded_fields': sum(k != group for k in doc)}
    rows = _project(doc[group], [_tree(SCHEMAS[group])], '', p, counts)
    # Conservative scope witness for rows in each response. This does not prove
    # account identity or authorize collection. IGW requires a selected attachment.
    for row in rows:
        if group == 'Reservations':
            instances = row.get('Instances')
            _require(type(instances) is list and bool(instances) and all(i.get('VpcId') == p['vpc_id'] for i in instances), 'RESPONSE_SCOPE_MISSING')
        elif group == 'InternetGateways':
            attachments = row.get('Attachments')
            _require(type(attachments) is list and len(attachments) == 1 and attachments[0].get('VpcId') == p['vpc_id'], 'RESPONSE_SCOPE_MISSING')
        else:
            _require(row.get('VpcId') == p['vpc_id'], 'RESPONSE_SCOPE_MISSING')
    if group == 'Vpcs':
        _require(len(rows) <= 1, 'RESPONSE_SCOPE_MISMATCH')
    return {'schema': 'cloudpath-collector-mock-projection-v1', 'mode': 'MOCK_ONLY',
            'private_projection': {group: rows},
            'mock_audit': {'operation': operation, 'rows': len(rows), 'continuation_present': token_present,
                           **counts, 'actual_dispatch': False, 'security_measurements': 'NOT_PERFORMED'}}
