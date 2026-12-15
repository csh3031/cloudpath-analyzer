"""Submitted SG return assumptions stay separate from new-flow and ACL checks."""

import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.tgw_session_evidence import analyze_tgw_session
from test_h3_h4_rc14_middlebox_continuation import (
    DESTINATION, SOURCE, encode, fixture, submitted_evidence,
)


@pytest.mark.parametrize('case', ['asserted', 'not_asserted', 'request_blocked', 'wrong_binding', 'invalid'])
def test_tracked_return_requires_bound_mapping_and_request_policy(case):
    data = fixture(False, False, 'source')
    inv = data[0]['inventory']
    eni = 'eni-eeeeeeee'
    inv['RouteTables'][0]['Routes'].append(
        dict(DestinationCidrBlock=SOURCE+'/32', State='active', NetworkInterfaceId=eni))
    rule = dict(IpProtocol='tcp', FromPort=443, ToPort=443, IpRanges=[{'CidrIp':'0.0.0.0/0'}])
    group = dict(inv['SecurityGroups'][0], GroupId='sg-eeeeeeee',
                 IpPermissions=[] if case == 'request_blocked' else [rule],
                 IpPermissionsEgress=[dict(rule, FromPort=8443, ToPort=8443)])
    inv['SecurityGroups'].append(group)
    for row in (inv['NetworkInterfaces'][-1], inv['Reservations'][0]['Instances'][-1]):
        row['Groups' if 'NetworkInterfaceId' in row else 'SecurityGroups'] = [{'GroupId': group['GroupId']}]
    evidence = submitted_evidence(data)
    evidence.update(format='cloudpath-middlebox-evidence-v4',
                    port_translations=[dict(eni_id=eni, source_port=51000, destination_port=8443)],
                    return_tracking={eni: 'yes' if case == 'invalid' else case != 'not_asserted'})
    if case == 'wrong_binding':
        evidence['flow']['source_port'] += 1
    args = (*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000, 443)
    if case == 'invalid':
        with pytest.raises(ValueError):
            analyze_tgw_session(*args, middlebox_raw=encode(evidence))
        return
    result = describe_path('tgw', analyze_tgw_session(*args, middlebox_raw=encode(evidence)))
    assert result['request']['first_stop'] == 'SOURCE_VPC_ROUTE'
    hop = next(row['middlebox_continuation'] for row in result['response']['checks']
               if row['stage'] == 'DESTINATION_ATTACHMENT_LOCAL_ROUTE')
    assert hop['evaluation_mode'] == 'INDEPENDENT_CHECK'
    if case == 'wrong_binding':
        assert hop['port_translation']['status'] == 'UNKNOWN'
        assert 'tracked_return' not in hop
        return
    assert hop['tracked_return']['status'] == {
        'asserted':'CONDITIONAL_CANDIDATE', 'not_asserted':'NOT_APPLICABLE',
        'request_blocked':'UNKNOWN',
    }[case]
    checks = {check['stage']: check['status'] for check in hop['policy_checks']}
    assert checks['MIDDLEBOX_SG_INGRESS'] == checks['MIDDLEBOX_SG_EGRESS'] == 'BLOCKED'
    assert checks['MIDDLEBOX_NACL_INGRESS'] == checks['MIDDLEBOX_NACL_EGRESS'] == 'UNKNOWN'
