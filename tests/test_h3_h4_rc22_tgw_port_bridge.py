"""A downstream TGW appliance sees the translated port only with route evidence."""
import json

import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.tgw_session_evidence import analyze_tgw_session
from test_h3_h4_rc14_middlebox_continuation import (
    DESTINATION, SOURCE, encode, fixture, submitted_evidence,
)


@pytest.mark.parametrize('case', ['connected', 'wrong_gateway', 'blackhole', 'unpaired'])
def test_cross_tgw_appliance_policy_respects_successor_route(case):
    data = fixture(False, False, 'source')
    destination = fixture(False, False, 'destination')[1]
    data[1] = json.loads(json.dumps(destination).replace('eeeeeeee', 'dddddddd'))
    source = data[0]['inventory']
    if case != 'unpaired':
        source['RouteTables'][0]['Routes'].append(
            dict(DestinationCidrBlock=SOURCE+'/32', State='active', NetworkInterfaceId='eni-eeeeeeee'))
    if case == 'wrong_gateway':
        next(row for row in source['RouteTables'][-1]['Routes']
             if 'TransitGatewayId' in row)['TransitGatewayId'] = 'tgw-11112222'
    elif case == 'blackhole':
        source['RouteTables'][-1]['Routes'].append(
            dict(DestinationCidrBlock=DESTINATION+'/32', State='blackhole', GatewayId='local'))

    inv = data[1]['inventory']
    rule = dict(IpProtocol='tcp', FromPort=8443, ToPort=8443, IpRanges=[{'CidrIp':'0.0.0.0/0'}])
    group = dict(inv['SecurityGroups'][0], GroupId='sg-dddddddd', IpPermissions=[rule],
                 IpPermissionsEgress=[rule])
    inv['SecurityGroups'].append(group)
    inv['NetworkInterfaces'][-1]['Groups'] = [{'GroupId':group['GroupId']}]
    inv['Reservations'][0]['Instances'][-1]['SecurityGroups'] = [{'GroupId':group['GroupId']}]
    evidence = submitted_evidence(data)
    evidence.update(format='cloudpath-middlebox-evidence-v2',
                    port_translation=dict(eni_id='eni-eeeeeeee', source_port=50000, destination_port=8443))
    result = analyze_tgw_session(*(encode(doc) for doc in data), SOURCE, DESTINATION, 50000, 443,
                                 middlebox_raw=encode(evidence))
    request = describe_path('tgw', result)['request']
    row = next(row for row in request['checks'] if row['stage']=='DESTINATION_ATTACHMENT_LOCAL_ROUTE')
    hop = row['middlebox_continuation']
    assert hop['target_id']=='eni-dddddddd'
    assert hop['evaluation_mode']=='INDEPENDENT_CHECK'
    assert request['first_stop']=='SOURCE_VPC_ROUTE'
    if case=='connected':
        assert hop['port_translation']['ingress_port']==hop['port_translation']['egress_port']==8443
        assert [c['status'] for c in hop['policy_checks'] if '_SG_' in c['stage']]==['ALLOW_CANDIDATE']*2
    else:
        assert hop['port_translation']['status']=='UNKNOWN'
        assert 'policy_checks' not in hop
