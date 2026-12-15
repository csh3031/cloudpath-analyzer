"""Independent device checks continue across selected TGW successor routes."""
from copy import deepcopy

import pytest

from backend.analyzer.path_contract import describe_path
from test_h3_h4_rc14_middlebox_continuation import evaluate
from test_h3_h4_rc18_middlebox_chain import chain


@pytest.mark.parametrize('reverse', [False, True])
@pytest.mark.parametrize('case', ['allowed', 'sg_block', 'acl_block', 'missing_acl'])
def test_successor_policy_uses_directional_port_and_denial_stays_independent(reverse, case):
    data, _, _ = chain(reverse, 2)
    inv = data[int(reverse)]['inventory']
    port = 50000 if reverse else 443
    eni = inv['NetworkInterfaces'][-1]
    instance = inv['Reservations'][0]['Instances'][-1]
    rule = dict(IpProtocol='tcp', FromPort=port, ToPort=port, IpRanges=[{'CidrIp': '0.0.0.0/0'}])
    group = dict(deepcopy(inv['SecurityGroups'][0]), GroupId='sg-eeeeeeee',
                 IpPermissions=[] if case == 'sg_block' else [rule], IpPermissionsEgress=[rule])
    inv['SecurityGroups'].append(group)
    eni['Groups'] = instance['SecurityGroups'] = [{'GroupId': group['GroupId']}]
    if case != 'missing_acl':
        acl = dict(deepcopy(inv['NetworkAcls'][0]), NetworkAclId='acl-eeeeeeee',
                   Associations=[dict(SubnetId=eni['SubnetId'], NetworkAclAssociationId='aclassoc-eeeeeeee')])
        if case == 'acl_block':
            acl['Entries'].append(dict(RuleNumber=1, Protocol='6', RuleAction='deny', Egress=True,
                                       CidrBlock='0.0.0.0/0', PortRange={'From': port, 'To': port}))
        inv['NetworkAcls'].append(acl)
    result = describe_path('tgw', evaluate(data))['response' if reverse else 'request']
    row = next(r for r in result['checks'] if r['stage'] == 'SOURCE_VPC_ROUTE')
    hop = row['middlebox_continuation']['subsequent_middleboxes'][0]
    checks = {item['stage']: item for item in hop['policy_checks']}
    assert hop['evaluation_mode'] == 'INDEPENDENT_CHECK'
    assert hop['forwarding_status'] == 'NOT_EVALUATED'
    assert result['first_stop'] == row['stage'] and result['status'] == 'UNKNOWN'
    assert checks['MIDDLEBOX_SG_INGRESS']['status'] == ('BLOCKED' if case == 'sg_block' else 'ALLOW_CANDIDATE')
    assert checks['MIDDLEBOX_SG_EGRESS']['group_id'] == 'sg-eeeeeeee'
    assert checks['MIDDLEBOX_NACL_INGRESS']['status'] == ('UNKNOWN' if case == 'missing_acl' else 'ALLOW_CANDIDATE')
    assert checks['MIDDLEBOX_NACL_EGRESS']['status'] == {
        'missing_acl': 'UNKNOWN', 'acl_block': 'BLOCKED',
    }.get(case, 'ALLOW_CANDIDATE')
    if case == 'acl_block':
        assert checks['MIDDLEBOX_NACL_EGRESS']['rule_number'] == 1
