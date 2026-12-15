"""Policies use the candidate destination port on each side of inverse mapping."""

import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.tgw_session_evidence import analyze_tgw_session
from test_h3_h4_rc14_middlebox_continuation import (
    DESTINATION, SOURCE, encode, fixture, submitted_evidence,
)


@pytest.mark.parametrize('case', ['paired', 'asymmetric', 'blocked_successor', 'wrong_binding'])
def test_policy_port_for_workload_and_attachment(case):
    data = fixture(False, False, 'source')
    inventory = data[0]['inventory']
    if case != 'asymmetric':
        inventory['RouteTables'][0]['Routes'].append(
            dict(DestinationCidrBlock=SOURCE+'/32', State='active', NetworkInterfaceId='eni-eeeeeeee'))
    if case == 'blocked_successor':
        inventory['RouteTables'][-1]['Routes'].append(
            dict(DestinationCidrBlock=DESTINATION+'/32', State='blackhole', GatewayId='local'))
    rule = dict(IpProtocol='tcp', FromPort=8443, ToPort=8443, IpRanges=[{'CidrIp':'0.0.0.0/0'}])
    for group in data[1]['inventory']['SecurityGroups']:
        group['IpPermissions'] = [rule]
    evidence = submitted_evidence(data)
    evidence.update(format='cloudpath-middlebox-evidence-v2',
                    port_translation=dict(eni_id='eni-eeeeeeee', source_port=51000, destination_port=8443))
    if case == 'wrong_binding':
        evidence['flow']['source_port'] = 50001
    result = analyze_tgw_session(*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000, 443,
                                 middlebox_raw=encode(evidence))
    view = describe_path('tgw', result)
    request = {r['stage']: r for r in view['request']['checks']}
    response = {r['stage']: r for r in view['response']['checks']}
    assert view['request']['first_stop'] == 'SOURCE_VPC_ROUTE'
    for row in (request['DESTINATION_SG_INGRESS'], response['SOURCE_WORKLOAD_NACL_EGRESS']):
        assert row['evaluation_mode'] == 'INDEPENDENT_CHECK'
    if case == 'paired':
        row = request['DESTINATION_SG_INGRESS']
        assert (row['status'], row['policy_destination_port']) == ('ALLOW_CANDIDATE', 8443)
        assert response['SOURCE_WORKLOAD_NACL_EGRESS']['policy_destination_port'] == 51000
        hop = response['DESTINATION_ATTACHMENT_LOCAL_ROUTE']['middlebox_continuation']
        assert hop['port_translation']['egress_port'] == 50000
    else:
        assert request['DESTINATION_SG_INGRESS']['status'] == 'UNKNOWN'
        if case != 'blocked_successor':
            assert response['SOURCE_WORKLOAD_NACL_EGRESS']['status'] == 'UNKNOWN'
