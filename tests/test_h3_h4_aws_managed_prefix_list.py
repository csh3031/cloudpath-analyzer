"""Pin the offline AWS-managed profile at existing policy and route entry points."""

from copy import deepcopy
from ipaddress import IPv4Address

import pytest

from backend.aws.policy_evidence import _sg
from backend.aws.prefix_list_evidence import FORMAT_V2, load_prefix_lists
from backend.aws.route_evidence import select_subnet_ipv4_route
from test_aws_direct_sg_reference import A, fixtures
from test_aws_forwarding_evidence import explicit
from test_aws_inventory import S, raw
from test_aws_policy_evidence import setup
from test_aws_prefix_list_evidence import ID, P, REGION, T, prefix_rule


@pytest.mark.parametrize('service', ['s3', 'dynamodb'])
@pytest.mark.parametrize(
    ('overrides', 'expected_policy', 'expected_route', 'expected_reason'),
    [
        ({}, 'ALLOW_CANDIDATE', 'BLOCKED', None),
        ({'entries': ['192.0.2.0/24']}, 'BLOCKED', 'ACTIVE_ROUTE_CANDIDATE', None),
        ({'owner_id': '000000000000'}, 'UNKNOWN', 'UNKNOWN', 'AWS_MANAGED_PREFIX_LIST_IDENTITY_UNCONFIRMED'),
        ({'name': 'com.amazonaws.us-east-1.s3'}, 'UNKNOWN', 'UNKNOWN', 'AWS_MANAGED_PREFIX_LIST_IDENTITY_UNCONFIRMED'),
        ({'entries_confirmed': False}, 'UNKNOWN', 'UNKNOWN', 'AWS_MANAGED_PREFIX_LIST_IDENTITY_UNCONFIRMED'),
        ({'complete': False}, 'UNKNOWN', 'UNKNOWN', 'PREFIX_LIST_ENTRIES_INCOMPLETE'),
        ({'entries': []}, 'UNKNOWN', 'UNKNOWN', 'PREFIX_LIST_ENTRIES_INCOMPLETE'),
    ],
)
def test_same_offline_list_drives_policy_and_route(service, overrides, expected_policy, expected_route, expected_reason):
    name = f'com.amazonaws.{REGION}.{service}'
    row = {
        'id': P, 'kind': 'AWS_MANAGED', 'address_family': 'IPv4', 'state': 'create-complete',
        'owner_id': 'AWS', 'name': name, 'entries_confirmed': True, 'complete': True,
        'entries': ['10.0.2.0/24'], **overrides,
    }
    document = {
        'format': FORMAT_V2, 'inventory_identity': ID, 'region': REGION,
        'collected_at': T, 'prefix_lists': [row],
    }
    lists, summary = load_prefix_lists(raw(document), ID, REGION, T)

    groups, source, destination = fixtures()
    groups[A]['IpPermissionsEgress'] = [prefix_rule()]
    policy = _sg(groups, source, destination, True, 443, direct_same_vpc=True, prefix_lists=lists)
    assert policy['status'] == expected_policy
    if expected_policy == 'ALLOW_CANDIDATE':
        assert policy['prefix_list_kind'] == 'AWS_MANAGED'
        assert policy['prefix_list_name'] == name
        assert policy['prefix_list_version'] is None

    snapshot = setup()
    explicit(snapshot, S)['Routes'].append({
        'DestinationPrefixListId': P, 'GatewayId': 'igw-12345678', 'State': 'blackhole', 'Origin': 'CreateRoute',
    })
    inventory = snapshot['inventory']
    before = deepcopy(inventory)
    route = select_subnet_ipv4_route(inventory, S, IPv4Address('10.0.2.10'), prefix_lists=lists)
    assert route['status'] == expected_route
    if expected_route == 'UNKNOWN':
        assert route['reason'] == 'PREFIX_LIST_ROUTE_EVIDENCE_UNRESOLVED'
    if expected_route == 'BLOCKED':
        assert route['reason'] == 'SELECTED_ROUTE_BLACKHOLE'
        assert route['matched_cidr'] == '10.0.2.0/24'

    record, = summary['lists']
    assert record['reason'] == expected_reason
    assert summary['live_observation'] is False
    assert inventory == before
