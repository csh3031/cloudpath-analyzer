"""Ordered port translations can span both sides of a confirmed TGW."""
import json

import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.tgw_session_evidence import analyze_tgw_session
from test_h3_h4_rc14_middlebox_continuation import (
    DESTINATION, SOURCE, encode, fixture, submitted_evidence,
)


@pytest.mark.parametrize('case', ['paired', 'wrong_order', 'return_blackhole', 'wrong_gateway', 'missing_return'])
def test_cross_vpc_port_chain_requires_both_gateway_directions(case):
    data = fixture(False, False, 'source')
    destination = fixture(False, False, 'destination')[1]
    data[1] = json.loads(json.dumps(destination).replace('eeeeeeee', 'dddddddd'))
    source = data[0]['inventory']['RouteTables']
    target = data[1]['inventory']['RouteTables']
    source[0]['Routes'].append(dict(DestinationCidrBlock=SOURCE+'/32', State='active',
                                    NetworkInterfaceId='eni-eeeeeeee'))
    if case != 'missing_return':
        target[0]['Routes'].append(dict(DestinationCidrBlock=SOURCE+'/32', State='active',
                                        NetworkInterfaceId='eni-dddddddd'))
    if case == 'return_blackhole':
        target[-1]['Routes'].append(dict(DestinationCidrBlock=SOURCE+'/32', State='blackhole',
                                         GatewayId='local'))
    if case == 'wrong_gateway':
        next(r for r in source[-1]['Routes'] if 'TransitGatewayId' in r)['TransitGatewayId'] = 'tgw-11112222'
    evidence = submitted_evidence(data)
    evidence.update(format='cloudpath-middlebox-evidence-v3', port_translations=[
        dict(eni_id='eni-eeeeeeee', source_port=51000, destination_port=8443),
        dict(eni_id='eni-dddddddd', source_port=52000, destination_port=9443),
    ])
    if case == 'wrong_order':
        evidence['port_translations'].reverse()
    result = analyze_tgw_session(*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000, 443,
                                 middlebox_raw=encode(evidence))
    view = describe_path('tgw', result)
    assert view['request']['first_stop'] == 'SOURCE_VPC_ROUTE'
    for direction, expected in (
        ('request', [(443, 8443), (8443, 9443)]),
        ('response', [(52000, 51000), (51000, 50000)]),
    ):
        hops = [row['middlebox_continuation'] for row in view[direction]['checks']
                if 'middlebox_continuation' in row]
        if case == 'paired':
            assert [(h['port_translation']['ingress_port'], h['port_translation']['egress_port'])
                    for h in hops] == expected
            assert all(len(h['policy_checks']) == 4 for h in hops)
        else:
            assert all(h['port_translation']['status'] == 'UNKNOWN' and 'policy_checks' not in h
                       for h in hops)
