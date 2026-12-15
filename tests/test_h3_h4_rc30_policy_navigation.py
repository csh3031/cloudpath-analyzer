"""SNAT policy evidence and topology-to-Workspace identity stay distinct."""
import json

import pytest

from backend.aws.tgw_session_evidence import analyze_tgw_session
from test_h3_h4_rc14_middlebox_continuation import (
    DESTINATION, SOURCE, encode, fixture, submitted_evidence,
)
from test_h3_h4_workspace_input_lifecycle import run


@pytest.mark.parametrize('case', ['match', 'original_only', 'destination_blackhole'])
def test_request_snat_destination_rule_uses_translated_peer(case):
    data = fixture(False, False, 'source')
    translated = '10.0.9.10'
    dest = data[1]['inventory']
    for group in dest['SecurityGroups']:
        group['IpPermissions'] = [dict(
            IpProtocol='tcp', FromPort=443, ToPort=443,
            IpRanges=[{'CidrIp': (SOURCE if case == 'original_only' else translated)+'/32'}])]
    if case == 'destination_blackhole':
        dest['RouteTables'][0]['Routes'].append(dict(
            DestinationCidrBlock=DESTINATION+'/32', State='blackhole', GatewayId='local'))
    evidence = submitted_evidence(data)
    evidence.update(format='cloudpath-middlebox-evidence-v5', source_translation=dict(
        eni_id='eni-eeeeeeee', source_ip=translated, source_port=51000))
    result = analyze_tgw_session(*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000, 443,
                                 middlebox_raw=encode(evidence))
    assert result['first_request_stop'] == 'SOURCE_VPC_ROUTE'
    assert result['request_status'] == 'UNKNOWN' and result['live_observation'] is False
    checks = result['route']['middlebox_source_translation']['request_policy_checks']
    assert all(row['evaluation_mode'] == 'INDEPENDENT_CHECK' and row['policy_destination_port'] == 443
               for group in checks.values() for row in group)
    assert any(row['stage'] == 'DESTINATION_SG_INGRESS' for row in checks['before'])
    destination_sg = [row['status'] for row in checks['after'] if row['stage'] == 'DESTINATION_SG_INGRESS']
    assert destination_sg == {'match':['ALLOW_CANDIDATE'], 'original_only':['BLOCKED'],
                              'destination_blackhole':[]}[case]


@pytest.mark.parametrize('case', ['same', 'replacement', 'unexpected_fragment'])
def test_workspace_explains_the_topology_input_binding(case):
    identity = 'sha256-files-v1:'+('a'*64)
    other = 'sha256-files-v1:'+('b'*64)
    fragment = '#input=' + (other if case == 'replacement' else identity)
    if case == 'unexpected_fragment':
        fragment = '#input=unrelated'
    actual = run(f"""
globalThis.location={{hash:{json.dumps(fragment)}}};
context.labels={{}};
applyContext({{...context,input_identity:{json.dumps(identity)}}});
console.log(JSON.stringify(observed()));
""")
    assert actual['identity'] == identity
    assert ('구조도와 현재 분석 입력 지문 일치' in actual['status']) == (case == 'same')
    assert ('열었던 구조도와 현재 분석 입력이 다릅니다' in actual['status']) == (case == 'replacement')
    assert 'unrelated' not in actual['status']
