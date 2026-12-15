"""Independent routing for a submitted EC2 source IPv4 translation."""

import pytest

from backend.aws.tgw_session_evidence import analyze_tgw_session
from test_h3_h4_rc14_middlebox_continuation import (
    DESTINATION, SOURCE, encode, fixture, submitted_evidence,
)


@pytest.mark.parametrize('case', ['paired', 'before_blackhole', 'after_blackhole', 'wrong_ip', 'wrong_binding'])
def test_submitted_snat_checks_both_return_route_segments(case):
    data = fixture(False, False, 'source')
    translated = '10.0.9.10'
    source_routes = data[0]['inventory']['RouteTables']
    destination_routes = data[1]['inventory']['RouteTables']
    if case in ('before_blackhole', 'after_blackhole'):
        table, address = (destination_routes[0], translated) if case == 'before_blackhole' else (source_routes[-1], SOURCE)
        table['Routes'].append(dict(DestinationCidrBlock=address+'/32', State='blackhole', GatewayId='local'))
    evidence = submitted_evidence(data)
    evidence.update(format='cloudpath-middlebox-evidence-v5',
                    source_translation=dict(eni_id='eni-eeeeeeee',
                                            source_ip='10.0.9.11' if case == 'wrong_ip' else translated))
    if case == 'wrong_binding':
        evidence['flow']['source_port'] += 1
    result = analyze_tgw_session(*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000, 443,
                                 middlebox_raw=encode(evidence))
    assert result['first_request_stop'] == 'SOURCE_VPC_ROUTE'
    assert result['live_observation'] is False
    mapping = result['route']['middlebox_source_translation']
    assert mapping['evaluation_mode'] == 'INDEPENDENT_CHECK'
    if case == 'paired':
        assert mapping['status'] == 'CONDITIONAL_CANDIDATE'
        assert mapping['return_before_reverse']['status'] == 'TGW_ROUTE_CANDIDATE'
        assert mapping['return_after_reverse']['status'] == 'ALLOW_CANDIDATE'
    elif case.endswith('blackhole'):
        assert mapping['status'] == 'BLOCK_CANDIDATE'
        assert mapping['return_before_reverse' if case == 'before_blackhole' else
                       'return_after_reverse']['status'] == 'BLOCKED'
    else:
        assert mapping['status'] == 'UNKNOWN'
        assert 'return_before_reverse' not in mapping
