"""SNAT return policy checks distinguish wire and original tuples."""
import pytest

from backend.aws.tgw_session_evidence import analyze_tgw_session
from test_h3_h4_rc14_middlebox_continuation import (
    DESTINATION, SOURCE, encode, fixture, submitted_evidence,
)


@pytest.mark.parametrize('case', ['combined', 'address_only', 'blocked_before', 'blocked_after', 'invalid_port'])
def test_snat_segment_policy_uses_the_destination_tuple(case):
    data = fixture(False, False, 'source')
    address = '10.0.9.10'
    for group in data[1]['inventory']['SecurityGroups']:
        group['IpPermissionsEgress'] = [dict(
            IpProtocol='tcp', FromPort=51000, ToPort=51000, IpRanges=[{'CidrIp':address+'/32'}])]
    if case in ('blocked_before', 'blocked_after'):
        table, target = ((data[1]['inventory']['RouteTables'][0], address) if case == 'blocked_before'
                         else (data[0]['inventory']['RouteTables'][-1], SOURCE))
        table['Routes'].append(dict(DestinationCidrBlock=target+'/32', State='blackhole', GatewayId='local'))
    evidence = submitted_evidence(data)
    mapping = dict(eni_id='eni-eeeeeeee', source_ip=address)
    if case != 'address_only':
        mapping['source_port'] = True if case == 'invalid_port' else 51000
    evidence.update(format='cloudpath-middlebox-evidence-v5', source_translation=mapping)
    args = (*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000, 443)
    if case == 'invalid_port':
        with pytest.raises(ValueError):
            analyze_tgw_session(*args, middlebox_raw=encode(evidence))
        return
    result = analyze_tgw_session(*args, middlebox_raw=encode(evidence))
    assert result['first_request_stop'] == 'SOURCE_VPC_ROUTE'
    checks = result['route']['middlebox_source_translation']['return_policy_checks']
    assert all(row['evaluation_mode'] == 'INDEPENDENT_CHECK' for leg in checks.values() for row in leg)
    if case == 'blocked_before':
        assert not checks['before']
    else:
        assert {row['policy_destination_port'] for row in checks['before']} == {
            50000 if case == 'address_only' else 51000}
        assert checks['before'][0]['status'] == ('BLOCKED' if case == 'address_only' else 'ALLOW_CANDIDATE')
    if case == 'blocked_after':
        assert not checks['after']
    else:
        assert {row['policy_destination_port'] for row in checks['after']} == {50000}
