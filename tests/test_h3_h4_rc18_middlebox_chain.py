"""Bounded offline inspection of successive route targets."""
from copy import deepcopy

import pytest

from backend.analyzer.path_contract import describe_path
from test_h3_h4_rc14_middlebox_continuation import (
    DESTINATION, SOURCE, evaluate, fixture,
)


def chain(reverse, count):
    address = SOURCE if reverse else DESTINATION
    data = fixture(reverse, reverse, 'source')
    inv = data[int(reverse)]['inventory']
    predecessor = inv['RouteTables'][-1]
    first_eni = inv['NetworkInterfaces'][-1]
    first_instance = inv['Reservations'][0]['Instances'][-1]
    first_subnet = inv['Subnets'][-1]
    first_table = deepcopy(predecessor)
    for index in range(1, count):
        suffix = f'{index:08x}'
        eni, instance, subnet, table = (deepcopy(x) for x in (
            first_eni, first_instance, first_subnet, first_table))
        network = ('10.1' if reverse else '10.0') + f'.{9+index}'
        ip = network + '.10'
        eni.update(NetworkInterfaceId='eni-'+suffix, SubnetId='subnet-'+suffix,
                   PrivateIpAddress=ip, PrivateIpAddresses=[{'PrivateIpAddress': ip}],
                   Attachment={'InstanceId': 'i-'+suffix, 'DeviceIndex': 0})
        instance.update(InstanceId='i-'+suffix, SubnetId='subnet-'+suffix,
                        PrivateIpAddress=ip, NetworkInterfaces=[{'NetworkInterfaceId': 'eni-'+suffix}])
        subnet.update(SubnetId='subnet-'+suffix, CidrBlock=network+'.0/24')
        table['RouteTableId'] = 'rtb-'+suffix
        table['Associations'][0].update(SubnetId='subnet-'+suffix, RouteTableAssociationId='rtbassoc-'+suffix)
        inv['NetworkInterfaces'].append(eni)
        inv['Reservations'][0]['Instances'].append(instance)
        inv['Subnets'].append(subnet)
        inv['RouteTables'].append(table)
        predecessor['Routes'].append(dict(DestinationCidrBlock=address+'/32', State='active',
                                          NetworkInterfaceId='eni-'+suffix))
        predecessor = table
    return data, predecessor, address


@pytest.mark.parametrize('reverse', [False, True])
@pytest.mark.parametrize('case', ['blackhole', 'cycle', 'limit'])
def test_successive_middleboxes_preserve_original_stop(reverse, case):
    data, table, address = chain(reverse, 5 if case == 'limit' else 2)
    if case == 'blackhole':
        table['Routes'].append(dict(DestinationCidrBlock=address+'/32', State='blackhole', GatewayId='local'))
    if case == 'cycle':
        table['Routes'].append(dict(DestinationCidrBlock=address+'/32', State='active', InstanceId='i-eeeeeeee'))
    view = describe_path('tgw', evaluate(data))['response' if reverse else 'request']
    selected = next(r['middlebox_continuation'] for r in view['checks'] if r['stage'] == 'SOURCE_VPC_ROUTE')
    hops = selected['subsequent_middleboxes']
    assert len(hops) == (3 if case == 'limit' else 1)
    assert hops[0]['target_id'] == 'eni-00000001'
    assert all(h['evaluation_mode'] == 'INDEPENDENT_CHECK' and h['forwarding_status'] == 'NOT_EVALUATED'
               for h in hops)
    assert view['first_stop'] == 'SOURCE_VPC_ROUTE' and view['status'] == 'UNKNOWN'
    if case == 'blackhole':
        assert hops[-1]['next_route']['status'] == 'BLOCKED'
        assert 'chain_stop' not in selected
    else:
        assert selected['chain_stop'] == ('MIDDLEBOX_REPEATED_TARGET' if case == 'cycle' else 'MIDDLEBOX_HOP_LIMIT')
