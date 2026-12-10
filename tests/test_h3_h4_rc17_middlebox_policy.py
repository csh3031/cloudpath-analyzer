"""Offline device policy diagnostics keep the original directional stop."""

from copy import deepcopy

import pytest

from backend.analyzer.path_contract import describe_path
from test_h3_h4_rc14_middlebox_continuation import evaluate, fixture


@pytest.mark.parametrize('reverse', [False, True])
@pytest.mark.parametrize('fault', ['allowed', 'sg_block', 'acl_block', 'missing_acl'])
def test_device_policy_checks_are_independent(reverse, fault):
    layer = 'destination' if reverse else 'source'
    data = fixture(reverse, reverse, layer)
    inventory = data[0]['inventory']
    acl = deepcopy(inventory['NetworkAcls'][0])
    acl.update(NetworkAclId='acl-eeeeeeee', Associations=[
        {'SubnetId': 'subnet-eeeeeeee', 'NetworkAclAssociationId': 'aclassoc-eeeeeeee'}])
    if fault != 'missing_acl':
        inventory['NetworkAcls'].append(acl)
    port = 50000 if reverse else 443
    rule = {'IpProtocol': 'tcp', 'FromPort': port, 'ToPort': port,
            'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}
    group = deepcopy(inventory['SecurityGroups'][0])
    group.update(GroupId='sg-eeeeeeee', IpPermissions=[] if fault == 'sg_block' else [rule],
                 IpPermissionsEgress=[rule])
    inventory['SecurityGroups'].append(group)
    inventory['NetworkInterfaces'][-1]['Groups'] = [{'GroupId': group['GroupId']}]
    inventory['Reservations'][0]['Instances'][-1]['SecurityGroups'] = [{'GroupId': group['GroupId']}]
    if fault == 'acl_block':
        acl['Entries'].insert(0, {'RuleNumber': 1, 'Protocol': '6', 'RuleAction': 'deny',
                                  'Egress': True, 'CidrBlock': '0.0.0.0/0',
                                  'PortRange': {'From': port, 'To': port}})
    direction = 'response' if reverse else 'request'
    result = evaluate(data)
    view = describe_path('tgw', result)[direction]
    route = next(r for r in view['checks'] if 'middlebox_continuation' in r)
    continuation = route['middlebox_continuation']
    policy = {r['stage']: r['status'] for r in continuation['policy_checks']}
    assert continuation['evaluation_mode'] == 'INDEPENDENT_CHECK'
    assert policy == {
        'MIDDLEBOX_SG_INGRESS': 'BLOCKED' if fault == 'sg_block' else 'ALLOW_CANDIDATE',
        'MIDDLEBOX_NACL_INGRESS': 'UNKNOWN' if fault == 'missing_acl' else 'ALLOW_CANDIDATE',
        'MIDDLEBOX_SG_EGRESS': 'ALLOW_CANDIDATE',
        'MIDDLEBOX_NACL_EGRESS': {'missing_acl': 'UNKNOWN', 'acl_block': 'BLOCKED'}.get(fault, 'ALLOW_CANDIDATE'),
    }
    assert route['status'] == 'UNKNOWN' and view['status'] == 'UNKNOWN'
    assert view['first_stop'] == route['stage']
