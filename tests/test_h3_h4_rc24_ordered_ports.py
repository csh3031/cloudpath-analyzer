"""Ordered, reversible TCP port mappings on one VPC route stage."""
import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.tgw_session_evidence import analyze_tgw_session
from test_h3_h4_rc14_middlebox_continuation import DESTINATION, SOURCE, encode, submitted_evidence
from test_h3_h4_rc18_middlebox_chain import chain


@pytest.mark.parametrize('case', ['paired', 'asymmetric', 'wrong_order', 'wrong_binding', 'duplicate'])
def test_ordered_mapping_requires_reverse_selected_device_order(case):
    data, terminal_table, _ = chain(False, 2)
    inventory = data[0]['inventory']
    first = 'eni-eeeeeeee'
    second = 'eni-00000001'
    inventory['RouteTables'][0]['Routes'].append(dict(
        DestinationCidrBlock=SOURCE+'/32', State='active',
        NetworkInterfaceId=first if case == 'asymmetric' else second))
    terminal_table['Routes'].append(dict(
        DestinationCidrBlock=SOURCE+'/32', State='active', NetworkInterfaceId=first))
    evidence = submitted_evidence(data)
    evidence.update(format='cloudpath-middlebox-evidence-v3', port_translations=[
        dict(eni_id=first, source_port=51000, destination_port=8443),
        dict(eni_id=first if case == 'duplicate' else second, source_port=52000, destination_port=9443),
    ])
    if case == 'wrong_order':
        evidence['port_translations'].reverse()
    if case == 'wrong_binding':
        evidence['flow']['source_port'] = 50001
    args = (*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000, 443)
    if case == 'duplicate':
        with pytest.raises(ValueError):
            analyze_tgw_session(*args, middlebox_raw=encode(evidence))
        return
    view = describe_path('tgw', analyze_tgw_session(*args, middlebox_raw=encode(evidence)))
    assert view['request']['first_stop'] == 'SOURCE_VPC_ROUTE'
    for direction, stage, expected in (
        ('request', 'SOURCE_VPC_ROUTE', [(443, 8443), (8443, 9443)]),
        ('response', 'DESTINATION_ATTACHMENT_LOCAL_ROUTE', [(52000, 51000), (51000, 50000)]),
    ):
        rows = {row['stage']: row for row in view[direction]['checks']}
        root = rows[stage]['middlebox_continuation']
        hops = [root, *root.get('subsequent_middleboxes', ())]
        if case == 'paired':
            assert [(h['port_translation']['ingress_port'], h['port_translation']['egress_port'])
                    for h in hops] == expected
            assert all(len(h['policy_checks']) == 4 for h in hops)
            if direction == 'response':
                assert rows['SOURCE_WORKLOAD_NACL_EGRESS']['policy_destination_port'] == 52000
        else:
            assert all(h['port_translation']['status'] == 'UNKNOWN' and 'policy_checks' not in h
                       for h in hops)
