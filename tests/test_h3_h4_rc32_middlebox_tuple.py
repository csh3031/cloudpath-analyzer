"""Ordered source address and TCP port evidence through the TGW Workspace."""

from copy import deepcopy
import json
import subprocess

import pytest

from backend.aws.tgw_session_evidence import analyze_tgw_session
from backend.iac.path_workspace import TEXT_KO, analyze_workspace
from test_h3_h4_rc14_middlebox_continuation import DESTINATION, SOURCE, encode, submitted_evidence
from test_h3_h4_rc18_middlebox_chain import chain
from test_h3_h4_tgw_peering_chain import chain_fixture
from test_h3_h4_workspace import file_entry, input_body, workspace
from test_h3_h4_workspace_input_lifecycle import HARNESS, SCRIPT


def source_chain(count=2, *, peering=False):
    data, _, _ = chain(False, count)
    source = data[0]['inventory']
    device_enis = source['NetworkInterfaces'][-count:]
    device_subnets = {eni['SubnetId'] for eni in device_enis}
    az = next(sub['AvailabilityZone'] for sub in source['Subnets']
              if sub['SubnetId'] == source['NetworkInterfaces'][0]['SubnetId'])
    for subnet in source['Subnets']:
        if subnet['SubnetId'] in device_subnets:
            subnet['AvailabilityZone'] = az
    if peering:
        _, _, data[2] = chain_fixture()
        for wrapper, attachment in zip(data[:2], data[2]['TransitGatewayVpcAttachments'], strict=True):
            for table in wrapper['inventory']['RouteTables']:
                for route in table['Routes']:
                    if 'TransitGatewayId' in route:
                        route['TransitGatewayId'] = attachment['TransitGatewayId']
    claims = [dict(eni_id=eni['NetworkInterfaceId'], source_ip=eni['PrivateIpAddress'],
                   source_port=51000 + i * 1000, destination_port=8443 + i * 1000)
              for i, eni in enumerate(device_enis)]
    return data, claims


def chain_evidence(data, claims):
    base = submitted_evidence(data)
    valid = dict(source_dest_check=False, os_forwarding=True, policy_allows_flow=True)
    return dict(base, format='cloudpath-middlebox-evidence-v6', source_translations=claims,
                checks=[dict(direction=direction, layer=layer, eni_id=item['eni_id'], **valid)
                        for item in claims for direction, layer in (('request', 'source'), ('response', 'destination'))])


def evaluate(data, evidence):
    before = deepcopy((data, evidence))
    result = analyze_tgw_session(*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000, 443,
                                 middlebox_raw=encode(evidence))
    assert (data, evidence) == before
    assert (result['first_request_stop'], result['request_status']) == ('SOURCE_VPC_ROUTE', 'UNKNOWN')
    assert result['session_status'] == 'UNKNOWN' and result['live_observation'] is False
    return result['route']['middlebox_translation_chain']


@pytest.mark.parametrize('count, peering', [(1, False), (2, False), (4, False), (2, True)])
def test_selected_devices_build_request_and_reverse_packets(count, peering):
    data, claims = source_chain(count, peering=peering)
    summary = evaluate(data, chain_evidence(data, claims))
    assert summary['status'] == 'CONDITIONAL_CANDIDATE'
    assert summary['evaluation_mode'] == 'INDEPENDENT_CHECK' and not summary['live_observation']
    request, response = summary['request_legs'], summary['response_legs']
    assert [row['source_ip'] for row in request] == [SOURCE, *(row['source_ip'] for row in claims)]
    assert [row['destination_port'] for row in request] == [443, *(row['destination_port'] for row in claims)]
    assert [row['destination_ip'] for row in response] == [row['source_ip'] for row in reversed(request)]
    assert [row['destination_port'] for row in response] == [row['source_port'] for row in reversed(request)]
    assert [row['source_port'] for row in response] == [row['destination_port'] for row in reversed(request)]
    assert [row['eni_id'] for row in summary['response_devices']] == [row['eni_id'] for row in reversed(claims)]
    assert all(check['policy_destination_port'] == row['destination_port'] and
               check['evaluation_mode'] == 'INDEPENDENT_CHECK'
               for row in [*request, *response] for check in row['policy_checks'])
    if peering:
        assert len(summary['translated_reply']['gateway_hops']) == 3


@pytest.mark.parametrize('variant, expected', [('translated', 'ALLOW_CANDIDATE'),
                                             ('original_address', 'BLOCKED'), ('original_port', 'BLOCKED')])
def test_remote_policy_uses_only_the_correlated_wire_tuple(variant, expected):
    data, claims = source_chain()
    last = claims[-1]
    for group in data[1]['inventory']['SecurityGroups']:
        for label, port in [('IpPermissions', last['destination_port']), ('IpPermissionsEgress', last['source_port'])]:
            checked_port = port if variant != 'original_port' else (443 if label == 'IpPermissions' else 50000)
            group[label] = [dict(IpProtocol='tcp', FromPort=checked_port, ToPort=checked_port,
                                 IpRanges=[dict(CidrIp=(SOURCE if variant == 'original_address' else last['source_ip'])+'/32')])]
    result = evaluate(data, chain_evidence(data, claims))
    for leg, stage in ((result['request_legs'][-1], 'DESTINATION_SG_INGRESS'),
                       (result['response_legs'][0], 'SOURCE_SG_EGRESS')):
        check, = [row for row in leg['policy_checks'] if row['stage'] == stage]
        assert check['status'] == expected


@pytest.mark.parametrize('case', ['wrong_order', 'stale', 'unowned_address', 'missing_attachment_az'])
def test_binding_order_and_endpoint_ownership_are_required(case):
    data, claims = source_chain()
    if case == 'wrong_order':
        claims.reverse()
    if case == 'unowned_address':
        claims[-1]['source_ip'] = '10.0.10.20'
    if case == 'missing_attachment_az':
        data[0]['inventory']['Subnets'][-1]['AvailabilityZone'] = 'ap-northeast-2z'
    proof = chain_evidence(data, claims)
    if case == 'stale':
        proof['input_sha256']['source_file'] = '0' * 64
    result = evaluate(data, proof)
    assert result['status'] == 'UNKNOWN'
    assert 'response_legs' not in result and 'request_legs' not in result


@pytest.mark.parametrize('case, status, blocked_leg', [
    ('return_blackhole', 'BLOCK_CANDIDATE', 1), ('remote_return_blackhole', 'BLOCK_CANDIDATE', 0),
    ('forwarding_missing', 'UNKNOWN', None), ('forwarding_denied', 'BLOCK_CANDIDATE', None),
])
def test_each_return_route_and_forwarding_claim_can_fail_independently(case, status, blocked_leg):
    data, claims = source_chain()
    if case == 'return_blackhole':
        data[0]['inventory']['RouteTables'][-1]['Routes'].append(dict(
            DestinationCidrBlock=claims[0]['source_ip']+'/32', State='blackhole', GatewayId='local'))
    if case == 'remote_return_blackhole':
        data[1]['inventory']['RouteTables'][0]['Routes'].append(dict(
            DestinationCidrBlock=claims[-1]['source_ip']+'/32', State='blackhole', GatewayId='local'))
    proof = chain_evidence(data, claims)
    if case == 'forwarding_missing':
        proof['checks'].pop()
    if case == 'forwarding_denied':
        proof['checks'][-1]['os_forwarding'] = False
    result = evaluate(data, proof)
    assert result['status'] == status
    if blocked_leg is not None:
        blocked = result['response_legs'][blocked_leg]
        assert blocked['route_status'] == 'BLOCKED' and blocked['policy_checks'] == []
        assert result['response_legs'][-1]['policy_checks']
    else:
        assert result['response_devices'][0]['forwarding']['status'] == status
        assert result['response_devices'][1]['forwarding']['status'] == 'CONDITIONAL_CANDIDATE'


@pytest.mark.parametrize('case, status, route_status', [
    ('blackhole', 'BLOCK_CANDIDATE', 'BLOCKED'), ('wrong_gateway', 'UNKNOWN', 'UNKNOWN'),
])
def test_forward_gateway_requires_the_selected_target(case, status, route_status):
    data, claims = source_chain()
    terminal = data[0]['inventory']['RouteTables'][-1]['Routes']
    if case == 'blackhole':
        terminal.append(dict(DestinationCidrBlock=DESTINATION+'/32', State='blackhole', GatewayId='local'))
    else:
        next(row for row in terminal if 'TransitGatewayId' in row)['TransitGatewayId'] = 'tgw-11112222'
    result = evaluate(data, chain_evidence(data, claims))
    assert result['status'] == status
    assert result['request_legs'][-1]['route_status'] == route_status
    assert not result['request_legs'][-1]['policy_checks']


@pytest.mark.parametrize('field,value', [('eni_id', 'eni-eeeeeeee'), ('source_ip', SOURCE), ('source_port', True)])
def test_invalid_translation_rows_are_rejected(field, value):
    data, claims = source_chain()
    claims[-1][field] = value
    with pytest.raises(ValueError, match='고유 ENI'):
        evaluate(data, chain_evidence(data, claims))


def test_workspace_exposes_both_directions_and_preserves_stale_replay(workspace):
    data, claims = source_chain()
    evidence = chain_evidence(data, claims)
    roles = ('source_file', 'destination_file', 'tgw_file', 'middlebox')
    files = {role: file_entry(role+'.json', encode(doc))
             for role, doc in zip(roles, (*data, evidence), strict=True)}
    params = dict(source_ip=SOURCE, destination_ip=DESTINATION, source_port=50000, destination_port=443, protocol='tcp')
    body = input_body(workspace, 'tgw', params, files)
    result = analyze_workspace(workspace, body)
    assert result['view']['request']['first_stop'] == 'SOURCE_VPC_ROUTE'
    assert result['result']['route']['middlebox_translation_chain']['status'] == 'CONDITIONAL_CANDIDATE'
    bound = result['scenario']['evidence_sha256']
    assert analyze_workspace(workspace, {**body, 'replay_evidence': bound}) == result
    changed = {**files, 'middlebox': file_entry('middlebox.json', encode(evidence)+b' ')}
    with pytest.raises(ValueError, match='지문'):
        analyze_workspace(workspace, {**body, 'files': changed, 'replay_evidence': bound})
    javascript = f'''
setImmediate(() => {{
  context.labels={json.dumps(TEXT_KO)};
  showResult({json.dumps(result)});
  function lines(n){{return typeof n==='string'?[n]:[n.textContent,...n.children.flatMap(lines)];}}
  console.log(JSON.stringify(lines(get('result'))));
}});
'''
    observed = subprocess.run(['node', '-'], input=HARNESS+SCRIPT+javascript, capture_output=True, text=True,
                              check=True, timeout=10)
    texts = json.loads(observed.stdout)
    assert '중간장비 주소·포트 변환 · 독립 검사' in texts
    assert f"{claims[-1]['source_ip']}:52000 → {DESTINATION}:9443" in texts
    assert f"{DESTINATION}:9443 → {claims[-1]['source_ip']}:52000" in texts
