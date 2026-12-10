"""Prove the NAT-first and previously supported NAT-last paths using offline inventories."""

from copy import deepcopy

import pytest

from test_h3_h4_rc39_nat_middlebox import (
    ATTACH_SUBNET, DESTINATION, NAT_ID, NAT_IP, NAT_PORT, SOURCE, case, evidence, result,
)
from test_h3_h4_tgw_peering_chain import last_ingress_export, route


def nat_first(*, peering=False, destination_device=True):
    data, claims, right = case(peering=peering)
    source = data[0]['inventory']
    client, last_device, nat = source['RouteTables'][0], *source['RouteTables'][-2:]
    first_target = client['Routes'].pop()
    client['Routes'].append(dict(DestinationCidrBlock=DESTINATION+'/32', State='active', NatGatewayId=NAT_ID))
    nat['Routes'].append(first_target)
    last_device['Routes'].pop()
    if not destination_device:
        data[1]['inventory']['RouteTables'][0]['Routes'].pop()
        right = None
    return data, claims, right


@pytest.mark.parametrize('peering,right', [(False, False), (False, True), (True, True)])
def test_nat_first_composes_all_request_and_response_tuples(peering, right):
    data, claims, destination = nat_first(peering=peering, destination_device=right)
    original = deepcopy(data)
    report = result(*evidence(data, claims, destination))
    combined = report['route']['middlebox_translation_chain']
    assert combined['status'] == 'CONDITIONAL_CANDIDATE' and not combined['live_observation']
    assert report['session_status'] == 'UNKNOWN'
    assert data == original
    assert combined['private_nat_translation']['before_source_devices']
    assert combined['source_attachment_subnet_id'] == ATTACH_SUBNET
    request = combined['request_legs']
    reply = combined['response_legs']
    assert [(leg['source_ip'], leg['source_port'], leg['destination_port']) for leg in request] == [
        (SOURCE, 50000, 443), (NAT_IP, NAT_PORT, 443),
        *((item['source_ip'], item['source_port'], item['destination_port']) for item in claims),
        *([(destination['source_ip'], destination['source_port'], destination['destination_port'])] if right else []),
    ]
    assert [(leg['source_ip'], leg['source_port'], leg['destination_ip'], leg['destination_port']) for leg in reply] == [
        (leg['destination_ip'], leg['destination_port'], leg['source_ip'], leg['source_port']) for leg in reversed(request)]
    assert combined['translated_reply']['status'] == 'TGW_ROUTE_CANDIDATE'
    assert combined['request_policy_status'] == combined['response_policy_status'] == 'ALLOW_CANDIDATE'


@pytest.mark.parametrize('fault', ['nat_route', 'device_return', 'nat_return'])
def test_nat_first_reports_failed_leg_independently(fault):
    data, claims, right = nat_first()
    source = data[0]['inventory']
    nat = source['RouteTables'][-1]
    if fault == 'nat_route':
        nat['Routes'].pop()
        target_group, target_index = 'request_legs', None
    else:
        dest = NAT_IP if fault == 'device_return' else SOURCE
        table = source['RouteTables'][-3] if fault == 'device_return' else nat
        table['Routes'].append(dict(DestinationCidrBlock=dest+'/32', GatewayId='local', State='blackhole'))
        target_group, target_index = 'response_legs', -2 if fault == 'device_return' else -1
    out = result(*evidence(data, claims, right))['route']['middlebox_translation_chain']
    if target_index is None:
        assert out['status'] == 'UNKNOWN' and target_group not in out
    else:
        assert out['status'] == 'BLOCK_CANDIDATE'
        assert out[target_group][target_index]['route_status'] == 'BLOCKED'
        assert out[target_group][target_index]['policy_checks'] == []


def test_nat_first_refuses_unavailable_device_attachment_zone():
    data, claims, right = nat_first()
    inventory = data[0]['inventory']
    endpoint = next(eni for eni in inventory['NetworkInterfaces'] if eni['NetworkInterfaceId'] == claims[-1]['eni_id'])
    subnet = next(subnet for subnet in inventory['Subnets'] if subnet['SubnetId'] == endpoint['SubnetId'])
    subnet['AvailabilityZone'] = 'ap-northeast-2b'
    combined = result(*evidence(data, claims, right))['route']['middlebox_translation_chain']
    assert combined['status'] == 'UNKNOWN'
    assert combined['reason'] == 'SAME_AZ_ATTACHMENT_SUBNET_NOT_CONFIRMED'
    assert 'request_legs' not in combined


def test_nat_last_reports_existing_order_without_reordering():
    data, claims, right = case()
    combined = result(*evidence(data, claims, right))['route']['middlebox_translation_chain']
    assert combined['status'] == 'CONDITIONAL_CANDIDATE'
    assert not combined['private_nat_translation']['before_source_devices']
    assert combined['request_legs'][len(claims) + 1]['source_ip'] == NAT_IP


@pytest.mark.parametrize('blocked_target', ['nat', 'device'])
def test_nat_first_tgw_return_uses_last_device_ip(blocked_target):
    data, claims, right = nat_first(peering=True)
    export = last_ingress_export(data[2], reverse=True)
    address = NAT_IP if blocked_target == 'nat' else claims[-1]['source_ip']
    export['Routes'].append(route(address+'/32', None, state='blackhole'))
    combined = result(*evidence(data, claims, right))['route']['middlebox_translation_chain']
    assert combined['status'] == ('CONDITIONAL_CANDIDATE' if blocked_target == 'nat' else 'BLOCK_CANDIDATE')
    assert combined['response_legs'][1]['destination_ip'] == claims[-1]['source_ip']
    assert combined['translated_reply']['status'] == ('TGW_ROUTE_CANDIDATE' if blocked_target == 'nat' else 'BLOCKED')
