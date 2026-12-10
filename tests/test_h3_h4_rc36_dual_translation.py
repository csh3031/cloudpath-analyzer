"""Static translation on both VPC sides of an inventory-bound TGW route."""

from copy import deepcopy
from hashlib import sha256
import json

import pytest

from backend.iac.path_workspace import analyze_workspace
from test_h3_h4_rc14_middlebox_continuation import DESTINATION, SOURCE, encode, fixture
from test_h3_h4_rc32_middlebox_tuple import chain_evidence, evaluate, source_chain
from test_h3_h4_workspace import file_entry, input_body, workspace


def case_data(*, peering=False):
    data, claims = source_chain(peering=peering)
    right = json.loads(json.dumps(fixture(False, False, 'destination')[1]).replace('eeeeeeee', 'dddddddd'))
    data[1] = right
    inv = right['inventory']
    az = inv['Subnets'][0]['AvailabilityZone']
    inv['Subnets'][-1]['AvailabilityZone'] = az
    if peering:
        for table in inv['RouteTables']:
            for row in table['Routes']:
                if 'TransitGatewayId' in row:
                    row['TransitGatewayId'] = data[2]['TransitGatewayVpcAttachments'][1]['TransitGatewayId']
    right_claim = dict(eni_id='eni-dddddddd', source_ip='10.1.9.10',
                       source_port=53000, destination_port=10443)
    return data, claims, right_claim


def proof(data, claims, right):
    evidence = chain_evidence(data, claims)
    forward = dict(eni_id=right['eni_id'], source_dest_check=False,
                   os_forwarding=True, policy_allows_flow=True)
    evidence['checks'].extend((
        dict(forward, direction='request', layer='destination'),
        dict(forward, direction='response', layer='source'),
    ))
    return dict(evidence, format='cloudpath-middlebox-evidence-v7', destination_translation=right)


@pytest.mark.parametrize('peering', [False, True])
def test_two_vpc_request_and_inverse_response_use_per_leg_tuples(peering):
    data, claims, right = case_data(peering=peering)
    report = evaluate(data, proof(data, claims, right))
    assert report['status'] == 'CONDITIONAL_CANDIDATE' and not report['live_observation']
    request, response = report['request_legs'], report['response_legs']
    assert [(leg['source_ip'], leg['source_port'], leg['destination_ip'], leg['destination_port'])
            for leg in request] == [(SOURCE, 50000, DESTINATION, 443),
                                    *((row['source_ip'], row['source_port'], DESTINATION, row['destination_port'])
                                      for row in [*claims, right])]
    assert [(leg['source_ip'], leg['source_port'], leg['destination_ip'], leg['destination_port'])
            for leg in response] == [(leg['destination_ip'], leg['destination_port'],
                                      leg['source_ip'], leg['source_port']) for leg in reversed(request)]
    assert [row['eni_id'] for row in report['response_devices']] == [right['eni_id'], *(r['eni_id'] for r in reversed(claims))]
    assert any(check['stage'] == 'SOURCE_ATTACHMENT_NACL_INGRESS' for check in request[-2]['policy_checks'])
    assert any(check['stage'] == 'SOURCE_ATTACHMENT_NACL_INGRESS' for check in response[1]['policy_checks'])
    assert all(check['evaluation_mode'] == 'INDEPENDENT_CHECK' and check['policy_destination_port'] == leg['destination_port']
               for leg in request + response for check in leg['policy_checks'])


@pytest.mark.parametrize('kind', ['outbound_local', 'inbound_local', 'return_gateway'])
def test_each_destination_side_route_can_fail_independently(kind):
    data, claims, right = case_data()
    device_table = data[1]['inventory']['RouteTables'][-1]
    workload_table = data[1]['inventory']['RouteTables'][0]
    table, target = {
        'outbound_local': (device_table, DESTINATION),
        'inbound_local': (workload_table, right['source_ip']),
        'return_gateway': (device_table, claims[-1]['source_ip']),
    }[kind]
    table['Routes'].append(dict(DestinationCidrBlock=target+'/32', State='blackhole', GatewayId='local'))
    result = evaluate(data, proof(data, claims, right))
    assert result['status'] == 'BLOCK_CANDIDATE'
    blocked_leg = (result['request_legs'][-1] if kind == 'outbound_local'
                   else result['response_legs'][0 if kind == 'inbound_local' else 1])
    assert blocked_leg['route_status'] == 'BLOCKED' and not blocked_leg['policy_checks']
    assert result['request_legs'][0]['policy_checks']


@pytest.mark.parametrize('fault', ['stale', 'wrong_eni', 'wrong_az', 'wrong_side'])
def test_binding_and_attachment_require_explicit_matching_evidence(fault):
    data, claims, right = case_data()
    if fault == 'wrong_eni':
        right['eni_id'] = 'eni-00000009'
    if fault == 'wrong_az':
        data[1]['inventory']['Subnets'][-1]['AvailabilityZone'] = 'ap-northeast-2z'
    evidence = proof(data, claims, right)
    if fault == 'wrong_side':
        evidence['checks'][-1]['layer'] = 'destination'
        with pytest.raises(ValueError, match='검사만 제출'):
            evaluate(data, evidence)
        return
    if fault == 'stale':
        evidence['input_sha256']['destination_file'] = '0' * 64
    result = evaluate(data, evidence)
    assert result['status'] == 'UNKNOWN' and 'response_legs' not in result


def test_destination_policy_separates_translated_partner_from_prior_source():
    data, claims, right = case_data()
    right_inv = data[1]['inventory']
    assert right_inv['SecurityGroups']
    for group in right_inv['SecurityGroups']:
        group['IpPermissions'] = [dict(IpProtocol='tcp', FromPort=10443, ToPort=10443,
                                      IpRanges=[dict(CidrIp=right['source_ip']+'/32')])]
    evidence = proof(data, claims, right)
    result = evaluate(data, evidence)
    out, = [rule for rule in result['request_legs'][-1]['policy_checks']
            if rule['stage'] == 'DESTINATION_SG_INGRESS']
    assert out['status'] == 'ALLOW_CANDIDATE'
    missing = deepcopy(evidence)
    missing['checks'].pop()
    assert evaluate(data, missing)['status'] == 'UNKNOWN'


def test_workspace_keeps_base_result_and_replay_fingerprints(workspace):
    data, claims, right = case_data()
    roles = ('source_file', 'destination_file', 'tgw_file', 'middlebox')
    raw = {role: encode(doc) for role, doc in zip(roles, (*data, proof(data, claims, right)), strict=True)}
    fields = {role: file_entry(role+'.json', value) for role, value in raw.items()}
    params = dict(source_ip=SOURCE, destination_ip=DESTINATION, source_port=50000, destination_port=443, protocol='tcp')
    body = input_body(workspace, 'tgw', params, fields)
    result = analyze_workspace(workspace, body)
    assert result['view']['request']['first_stop'] == 'SOURCE_VPC_ROUTE'
    assert result['result']['route']['middlebox_translation_chain']['request_legs'][-1]['source_ip'] == right['source_ip']
    bindings = {role: sha256(value).hexdigest() for role, value in raw.items()}
    assert result['scenario']['evidence_sha256'] == bindings
    assert analyze_workspace(workspace, {**body, 'replay_evidence': bindings}) == result
