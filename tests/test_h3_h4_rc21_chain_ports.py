"""Port mapping evidence is carried only forward within a selected route chain."""
import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.tgw_session_evidence import analyze_tgw_session
from test_h3_h4_rc14_middlebox_continuation import (
    DESTINATION, SOURCE, encode, submitted_evidence,
)
from test_h3_h4_rc18_middlebox_chain import chain


@pytest.mark.parametrize('case', ['paired', 'unpaired', 'wrong_binding', 'second_device'])
def test_chain_uses_the_predecessor_port_only_after_translation(case):
    data, _, _ = chain(False, 3)
    inventory = data[0]['inventory']
    eni = 'eni-00000001' if case == 'second_device' else 'eni-eeeeeeee'
    if case != 'unpaired':
        inventory['RouteTables'][0]['Routes'].append(
            dict(DestinationCidrBlock=SOURCE+'/32', State='active', NetworkInterfaceId=eni))
    evidence = submitted_evidence(data)
    evidence.update(format='cloudpath-middlebox-evidence-v2',
                    port_translation=dict(eni_id=eni, source_port=51000, destination_port=8443))
    if case == 'wrong_binding':
        evidence['flow']['source_port'] = 50001
    result = analyze_tgw_session(*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000, 443,
                                 middlebox_raw=encode(evidence))
    leg = describe_path('tgw', result)['request']
    first = next(row['middlebox_continuation'] for row in leg['checks'] if row['stage'] == 'SOURCE_VPC_ROUTE')
    hops = first['subsequent_middleboxes']
    if case == 'second_device':
        assert 'port_translation' not in first
        assert hops[0]['port_translation']['ingress_port'] == 443
    for hop in hops[-1:] if case == 'second_device' else hops:
        mapping = hop['port_translation']
        if case in ('paired', 'second_device'):
            assert mapping == dict(status='CONDITIONAL_CANDIDATE',
                                   reason='MIDDLEBOX_UPSTREAM_PORT_TRANSLATION_ASSUMED',
                                   ingress_port=8443, egress_port=8443)
            assert len(hop['policy_checks']) == 4
        else:
            assert mapping['status'] == 'UNKNOWN'
            assert 'policy_checks' not in hop
    assert leg['first_stop'] == 'SOURCE_VPC_ROUTE' and leg['status'] == 'UNKNOWN'
