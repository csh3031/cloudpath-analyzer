"""Offline evidence for VPCs with attachments to more than one TGW."""

from copy import deepcopy

import pytest

from backend.aws.tgw_evidence import trace_transit_gateway
from test_h3_h4_rc39_nat_middlebox import case as nat_case, evidence, result
from test_h3_h4_tgw_peering_chain import (
    CIDR_DESTINATION, CIDR_SOURCE, DESTINATION, SOURCE, chain_fixture, encode, evaluate,
    last_ingress_export, route,
)


ALTERNATE = 'tgw-eeeeeeef'


def add_attachment(doc, side, *, duplicate=False):
    original = doc['TransitGatewayVpcAttachments'][side]
    gateway = original['TransitGatewayId'] if duplicate else ALTERNATE
    alternate = dict(deepcopy(original), TransitGatewayId=gateway,
                     TransitGatewayAttachmentId=f'tgw-attach-abcdef{side+10:02x}')
    if not duplicate:
        table = f'tgw-rtb-abcdef{side+10:02x}'
        alternate['Association']['TransitGatewayRouteTableId'] = table
        doc['TransitGatewayRouteTables'].append(
            dict(TransitGatewayRouteTableId=table, TransitGatewayId=gateway, State='available'))
        doc['route_exports'].append(dict(TransitGatewayRouteTableId=table, complete=True,
                                         AdditionalRoutesAvailable=False, Routes=[]))
    doc['TransitGatewayVpcAttachments'].append(alternate)
    if not duplicate and not any(row['TransitGatewayId'] == gateway for row in doc['TransitGateways']):
        doc['TransitGateways'].append({'TransitGatewayId': gateway, 'State': 'available'})
    return original


def trace(data):
    return trace_transit_gateway(*(encode(doc) for doc in data), SOURCE, DESTINATION)


@pytest.mark.parametrize('sides', [(0,), (1,), (0, 1)])
def test_vpc_route_selects_the_same_bound_attachments(sides):
    data = chain_fixture()
    expected = evaluate(data)
    for side in sides:
        add_attachment(data[2], side)
    snapshot = deepcopy(data)
    actual = evaluate(data)
    assert data == snapshot and actual['live_observation'] is False
    for phase in ('request', 'response'):
        assert actual['route'][phase] == expected['route'][phase]
        assert actual[phase] == expected[phase]
    assert actual['request_status'] == expected['request_status'] == 'CONDITIONAL_CANDIDATE'


@pytest.mark.parametrize('case', ['duplicate', 'no_route', 'blackhole', 'wrong_gateway'])
def test_ambiguous_attachment_never_uses_unrelated_export(case):
    data = chain_fixture()
    add_attachment(data[2], 0, duplicate=case == 'duplicate')
    routes = data[0]['inventory']['RouteTables'][0]['Routes']
    chosen = next(row for row in routes if row.get('DestinationCidrBlock') == CIDR_DESTINATION)
    if case == 'no_route':
        routes.remove(chosen)
    elif case == 'blackhole':
        chosen['State'] = 'blackhole'
    elif case == 'wrong_gateway':
        chosen['TransitGatewayId'] = 'tgw-ffffffff'
    actual = trace(data)
    assert actual['status'] == 'UNKNOWN' and actual['reason'] == 'VPC_ATTACHMENT_MISSING_OR_AMBIGUOUS'
    assert actual['request'] is None and actual['response'] is None


def test_return_tgw_export_cannot_substitute_another_attachment():
    data = chain_fixture()
    add_attachment(data[2], 0)
    other = data[2]['TransitGatewayVpcAttachments'][-1]['TransitGatewayAttachmentId']
    last_ingress_export(data[2], reverse=True)['Routes'] = [route(CIDR_SOURCE, other)]
    report = evaluate(data)
    assert report['request_status'] == 'CONDITIONAL_CANDIDATE'
    assert report['response_status'] == 'UNKNOWN'
    assert report['route']['response']['tgw_target_confirmed'] is False
    assert report['route']['response']['tgw_route_reason'] == 'TGW_PEERING_TARGET_UNCONFIRMED'


def test_private_nat_uses_nat_subnet_to_disambiguate_the_source_gateway():
    data, claims, right = nat_case()
    expected = result(*evidence(data, claims, right))
    add_attachment(data[2], 0)
    actual = result(*evidence(data, claims, right))
    chain = actual['route']['middlebox_translation_chain']
    assert chain == expected['route']['middlebox_translation_chain']
    assert chain['status'] == 'CONDITIONAL_CANDIDATE'
