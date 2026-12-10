"""A bound port mapping applies only to an independently paired TGW device."""
from copy import deepcopy

import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.tgw_session_evidence import analyze_tgw_session
from test_h3_h4_rc14_middlebox_continuation import (
    DESTINATION, SOURCE, encode, fixture, submitted_evidence,
)


@pytest.mark.parametrize('case', ['paired', 'unpaired', 'wrong_binding', 'invalid'])
def test_middlebox_port_translation_requires_a_bound_return_route(case):
    data = fixture(False, False, 'source')
    inventory = data[0]['inventory']
    if case != 'unpaired':
        table = inventory['RouteTables'][0]
        table['Routes'].append(dict(DestinationCidrBlock=SOURCE+'/32', State='active',
                                    NetworkInterfaceId='eni-eeeeeeee'))
    box = inventory['NetworkInterfaces'][-1]
    instance = inventory['Reservations'][0]['Instances'][-1]
    group = deepcopy(inventory['SecurityGroups'][0])
    group['GroupId'] = 'sg-eeeeeeee'
    rules = [dict(IpProtocol='tcp', FromPort=port, ToPort=port, IpRanges=[{'CidrIp':'0.0.0.0/0'}])
             for port in (443, 51000)]
    group.update(IpPermissions=rules, IpPermissionsEgress=[
        dict(rules[0], FromPort=8443, ToPort=8443),
        dict(rules[0], FromPort=50000, ToPort=50000),
    ])
    inventory['SecurityGroups'].append(group)
    box['Groups'] = instance['SecurityGroups'] = [{'GroupId': group['GroupId']}]
    evidence = submitted_evidence(data)
    evidence.update(format='cloudpath-middlebox-evidence-v2',
                    port_translation=dict(eni_id='eni-eeeeeeee', source_port=51000,
                                          destination_port=8443 if case != 'invalid' else True))
    if case == 'wrong_binding':
        evidence['flow']['source_port'] = 50001
    args = (*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000, 443)
    if case == 'invalid':
        with pytest.raises(ValueError):
            analyze_tgw_session(*args, middlebox_raw=encode(evidence))
        return
    before = deepcopy((data, evidence))
    view = describe_path('tgw', analyze_tgw_session(*args, middlebox_raw=encode(evidence)))
    directions = ('request',) if case == 'unpaired' else ('request', 'response')
    for direction in directions:
        leg = view[direction]
        row = next(r for r in leg['checks'] if 'middlebox_continuation' in r)
        hop = row['middlebox_continuation']
        mapping = hop['port_translation']
        assert hop['evaluation_mode'] == 'INDEPENDENT_CHECK'
        assert row['status'] == 'UNKNOWN'
        if case == 'paired':
            assert mapping['status'] == 'CONDITIONAL_CANDIDATE'
            assert (mapping['ingress_port'], mapping['egress_port']) == (
                (443, 8443) if direction == 'request' else (51000, 50000))
            checks = {c['stage']:c for c in hop['policy_checks']}
            for stage in ('MIDDLEBOX_SG_INGRESS', 'MIDDLEBOX_SG_EGRESS'):
                assert checks[stage]['status'] == 'ALLOW_CANDIDATE'
                assert checks[stage]['group_id'] == 'sg-eeeeeeee'
        else:
            assert mapping['status'] == 'UNKNOWN'
            assert mapping['reason'] == ('MIDDLEBOX_TRANSLATION_PATH_UNCONFIRMED' if case == 'unpaired'
                                         else 'MIDDLEBOX_EVIDENCE_BINDING_MISMATCH')
            assert 'policy_checks' not in hop
    assert (data, evidence) == before
