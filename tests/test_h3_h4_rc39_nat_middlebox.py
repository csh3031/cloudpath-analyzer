"""Offline conditional EC2 appliance and private NAT composition."""

from copy import deepcopy
from hashlib import sha256

import pytest

from backend.aws.tgw_session_evidence import analyze_tgw_session
from backend.iac.path_workspace import analyze_workspace
from test_h3_h4_private_nat_tgw import ATTACH_SUBNET, NAT_ID, NAT_IP, NAT_SUBNET, nat_inventory, sidecar
from test_h3_h4_rc14_middlebox_continuation import DESTINATION, SOURCE, encode
from test_h3_h4_rc32_middlebox_tuple import chain_evidence
from test_h3_h4_rc36_dual_translation import case_data, proof
from test_h3_h4_workspace import file_entry, input_body, workspace


NAT_PORT = 55001


def case(*, peering=False):
    data, claims, right = case_data(peering=peering)
    source = data[0]['inventory']
    nat_source = nat_inventory(chain=peering)[0]['inventory']
    data[0]['format'] = 'cloudpath-aws-inventory-v2'
    source['NatGateways'].extend(nat_source['NatGateways'])
    source['NetworkInterfaces'].append(nat_source['NetworkInterfaces'][-1])
    next(subnet for subnet in source['Subnets'] if subnet['SubnetId'] == NAT_SUBNET).update(
        AvailabilityZone='ap-northeast-2a')
    source['Subnets'].append(next(row for row in nat_source['Subnets'] if row['SubnetId'] == ATTACH_SUBNET))
    attachment = data[2]['TransitGatewayVpcAttachments'][0]
    attachment['SubnetIds'] = [ATTACH_SUBNET]
    common_routes = [{'DestinationCidrBlock': '10.0.0.0/16', 'GatewayId': 'local', 'State': 'active'}]
    nat_table = dict(
        RouteTableId='rtb-99999998', VpcId=source['Vpcs'][0]['VpcId'],
        Routes=[*common_routes, dict(DestinationCidrBlock='10.1.0.0/16', State='active',
                                    TransitGatewayId=attachment['TransitGatewayId'])],
        Associations=[dict(RouteTableAssociationId='rtbassoc-99999998', Main=False, SubnetId=NAT_SUBNET,
                           AssociationState={'State': 'associated'})],
    )
    source['RouteTables'].append(nat_table)
    last_device_table = source['RouteTables'][-2]
    last_device_table['Routes'].append(dict(DestinationCidrBlock=DESTINATION+'/32', State='active',
                                            NatGatewayId=NAT_ID))
    for inventory in (data[0]['inventory'], data[1]['inventory']):
        acl = inventory['NetworkAcls'][0]
        known = {row['SubnetId'] for acl_doc in inventory['NetworkAcls'] for row in acl_doc['Associations']}
        for number, subnet in enumerate(inventory['Subnets'], 1):
            if subnet['SubnetId'] not in known:
                acl['Associations'].append(dict(SubnetId=subnet['SubnetId'],
                                                NetworkAclAssociationId=f'aclassoc-{number + 65536:08x}'))
        for acl_doc in inventory['NetworkAcls']:
            acl_doc['Entries'] = [dict(RuleNumber=100, Protocol='6', RuleAction='allow', Egress=egress,
                                       CidrBlock='0.0.0.0/0', PortRange={'From': 1, 'To': 65535})
                                  for egress in (False, True)]
        for group in inventory['SecurityGroups']:
            group.update(IpPermissions=[{'IpProtocol': '-1', 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}],
                         IpPermissionsEgress=[{'IpProtocol': '-1', 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}])
    return data, claims, right


def evidence(data, claims, right, *, change=None):
    parts = tuple(map(encode, data))
    nat = sidecar(parts, port=NAT_PORT)
    if change:
        nat.update(change)
    nat_raw = encode(nat)
    device = proof(data, claims, right) if right else chain_evidence(data, claims)
    device['input_sha256']['private_nat'] = sha256(nat_raw).hexdigest()
    return parts, nat_raw, device


def result(parts, nat_raw, device):
    return analyze_tgw_session(*parts, SOURCE, DESTINATION, 50000, 443,
                               private_nat_raw=nat_raw, middlebox_raw=encode(device))


@pytest.mark.parametrize('peering, right_device', [(False, False), (False, True), (True, True)])
def test_conditional_wire_tuples_and_inverse_order(peering, right_device):
    data, claims, right = case(peering=peering)
    if not right_device:
        data[1]['inventory']['RouteTables'][0]['Routes'].pop()
    snapshot = deepcopy(data)
    report = result(*evidence(data, claims, right if right_device else None))
    combined = report['route']['middlebox_translation_chain']
    assert data == snapshot
    assert combined['status'] == 'CONDITIONAL_CANDIDATE'
    assert (combined['request_policy_status'], combined['response_policy_status']) == ('ALLOW_CANDIDATE',) * 2
    assert combined['evaluation_mode'] == 'INDEPENDENT_CHECK'
    assert report['session_status'] == 'UNKNOWN' and not combined['live_observation']
    assert 'translated_tuples' not in report
    request = combined['request_legs']
    response = combined['response_legs']
    nat_index = len(claims)
    assert [(leg['source_ip'], leg['source_port'], leg['destination_port']) for leg in request] == [
        (SOURCE, 50000, 443),
        *((row['source_ip'], row['source_port'], row['destination_port']) for row in claims),
        (NAT_IP, NAT_PORT, claims[-1]['destination_port']),
        *([(right['source_ip'], right['source_port'], right['destination_port'])] if right_device else []),
    ]
    assert [(leg['source_ip'], leg['source_port'], leg['destination_ip'], leg['destination_port'])
            for leg in response] == [(leg['destination_ip'], leg['destination_port'], leg['source_ip'], leg['source_port'])
                                     for leg in reversed(request)]
    assert request[nat_index]['destination_eni_id'] == request[nat_index+1]['source_eni_id']
    assert combined['translated_reply']['destination_attachment_subnet_id'] == ATTACH_SUBNET
    assert combined['private_nat_translation']['nat_gateway_id'] == NAT_ID
    assert {check['status'] for leg in request for check in leg['policy_checks']
            if check['reason'] == 'PRIVATE_NAT_SECURITY_GROUP_NOT_APPLICABLE'} == {'NOT_APPLICABLE'}


@pytest.mark.parametrize('failure, expected', [
    ('device_to_nat_wrong_target', 'UNKNOWN'),
    ('nat_to_tgw_blackhole', 'BLOCKED'),
    ('reverse_nat_to_device_blackhole', 'BLOCKED'),
])
def test_combined_path_requires_each_route(failure, expected):
    data, claims, right = case()
    nat_table = data[0]['inventory']['RouteTables'][-1]
    device_table = data[0]['inventory']['RouteTables'][-2]
    if failure == 'device_to_nat_wrong_target':
        device_table['Routes'].pop()
        target_key, index = 'request_legs', len(claims)
    elif failure == 'nat_to_tgw_blackhole':
        nat_table['Routes'][-1]['State'] = 'blackhole'
        target_key, index = 'request_legs', len(claims)+1
    else:
        nat_table['Routes'].append(dict(DestinationCidrBlock=claims[-1]['source_ip']+'/32',
                                       GatewayId='local', State='blackhole'))
        target_key, index = 'response_legs', 2
    combined = result(*evidence(data, claims, right))['route']['middlebox_translation_chain']
    assert combined['status'] == ('BLOCK_CANDIDATE' if expected == 'BLOCKED' else 'UNKNOWN')
    assert combined[target_key][index]['route_status'] == expected
    assert combined[target_key][index]['policy_checks'] == []


@pytest.mark.parametrize('device_port', [False, True])
def test_nat_nacl_uses_correct_peer_and_return_port(device_port):
    data, claims, right = case()
    acls = data[0]['inventory']['NetworkAcls']
    shared_acl = next(acl for acl in acls if NAT_SUBNET in {row['SubnetId'] for row in acl['Associations']})
    association = next(row for row in shared_acl['Associations'] if row['SubnetId'] == NAT_SUBNET)
    shared_acl['Associations'].remove(association)
    nat_acl = dict(deepcopy(shared_acl), NetworkAclId='acl-55556666', IsDefault=False, Associations=[association])
    acls.append(nat_acl)
    port = claims[-1]['source_port'] if device_port else NAT_PORT
    nat_acl['Entries'].insert(0, dict(RuleNumber=50, Protocol='6', RuleAction='deny', Egress=False,
                                      CidrBlock=DESTINATION+'/32', PortRange={'From': port, 'To': port}))
    combined = result(*evidence(data, claims, right))['route']['middlebox_translation_chain']
    assert combined['request_policy_status'] == 'ALLOW_CANDIDATE'
    if device_port:
        assert combined['response_policy_status'] == 'ALLOW_CANDIDATE'
        return
    assert combined['response_policy_status'] == 'BLOCK_CANDIDATE'
    denial, = [check for check in combined['response_legs'][1]['policy_checks']
               if check['status'] in ('BLOCKED', 'BLOCK_CANDIDATE')]
    assert denial['policy_destination_port'] == NAT_PORT
    assert denial['rule_number'] == 50


def test_combined_evidence_rejects_stale_or_changed_bindings():
    data, claims, right = case()
    parts, nat, device = evidence(data, claims, right)
    changed_nat = nat.replace(str(NAT_PORT).encode(), b'55002')
    combined = result(parts, changed_nat, device)['route']['middlebox_translation_chain']
    assert combined['reason'] == 'MIDDLEBOX_EVIDENCE_BINDING_MISMATCH'
    bad = evidence(data, claims, right, change={'source_port': 50001})
    report = result(*bad)
    assert report['route']['reason'] == 'PRIVATE_NAT_HYPOTHESIS_BINDING_MISMATCH'
    assert report['request_status'] == 'UNKNOWN'


def test_workspace_keeps_combined_result_and_input_identity(workspace):
    data, claims, right = case(peering=True)
    parts, nat, device = evidence(data, claims, right)
    fields = {role: file_entry(role+'.json', raw) for role, raw in zip(
        ('source_file', 'destination_file', 'tgw_file', 'private_nat', 'middlebox'),
        (*parts, nat, encode(device)), strict=True)}
    body = input_body(workspace, 'tgw', dict(source_ip=SOURCE, destination_ip=DESTINATION,
                                             source_port=50000, destination_port=443, protocol='tcp'), fields)
    answer = analyze_workspace(workspace, body)
    assert answer['result']['route']['middlebox_translation_chain']['status'] == 'CONDITIONAL_CANDIDATE'
    assert analyze_workspace(workspace, {**body, 'replay_evidence': answer['scenario']['evidence_sha256']}) == answer
    new = dict(fields, private_nat=file_entry('private_nat.json', nat.replace(str(NAT_PORT).encode(), b'55002')))
    with pytest.raises(ValueError, match='지문'):
        analyze_workspace(workspace, {**body, 'files': new, 'replay_evidence': answer['scenario']['evidence_sha256']})
