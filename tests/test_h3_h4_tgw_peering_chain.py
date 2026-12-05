from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

import pytest

from backend.aws.tgw_evidence import CHAIN_FORMAT, MAX_GATEWAYS, trace_transit_gateway
from backend.aws.tgw_session_evidence import analyze_tgw_session
from backend.iac.path_workspace import analyze_workspace
from test_h3_h4_workspace import file_entry, input_body, workspace


SAMPLES = Path(__file__).resolve().parents[1] / 'samples/aws/phase7_demo'
SOURCE, DESTINATION = '10.0.1.10', '10.1.2.10'
CIDR_SOURCE, CIDR_DESTINATION = '10.0.0.0/16', '10.1.0.0/16'


def encode(doc):
    return json.dumps(doc).encode()


def route(cidr, attachment, *, state='active', kind='static'):
    return dict(DestinationCidrBlock=cidr, State=state, Type=kind,
                TransitGatewayAttachments=[dict(TransitGatewayAttachmentId=attachment)] if attachment else [])


def chain_fixture(count=3):
    source, dest, old = (json.loads((SAMPLES / f'tgw_{name}.json').read_bytes())
                         for name in ('source_policy_candidate', 'destination_policy_candidate', 'evidence'))
    ids = [f'tgw-{idx:08x}' for idx in range(1, count+1)]
    tables, exports = [], []
    region = old['region']

    def association(gateway, routes):
        table = f'tgw-rtb-{len(tables)+1:08x}'
        tables.append(dict(TransitGatewayRouteTableId=table, TransitGatewayId=gateway, State='available'))
        exports.append(dict(TransitGatewayRouteTableId=table, complete=True, AdditionalRoutesAvailable=False,
                            Routes=routes))
        return dict(TransitGatewayRouteTableId=table, State='associated')

    att_a, att_b = old['TransitGatewayVpcAttachments']
    a, b = (att['TransitGatewayAttachmentId'] for att in (att_a, att_b))
    links = [f'tgw-attach-{idx:08x}' for idx in range(1, count)]
    for inventory, gateway in ((source, ids[0]), (dest, ids[-1])):
        for table in inventory['inventory']['RouteTables']:
            for row in table['Routes']:
                if 'TransitGatewayId' in row:
                    row['TransitGatewayId'] = gateway

    att_a.update(TransitGatewayId=ids[0], Association=association(ids[0], [route(CIDR_DESTINATION, links[0])]))
    att_b.update(TransitGatewayId=ids[-1], Association=association(ids[-1], [route(CIDR_SOURCE, links[-1])]))
    peers = []
    for i, link in enumerate(links):
        left, right = ids[i:i+2]
        peers.append(dict(TransitGatewayAttachmentId=link, State='available', Endpoints=[
            dict(TransitGatewayId=left, Region=region,
                 Association=association(left, [route(CIDR_SOURCE, links[i-1] if i else a)])),
            dict(TransitGatewayId=right, Region=region,
                 Association=association(right, [route(CIDR_DESTINATION, links[i+1] if i+1 < len(links) else b)])),
        ]))
    doc = dict(format=CHAIN_FORMAT, collected_at=old['collected_at'], region=region,
               TransitGateways=[dict(TransitGatewayId=g, State='available') for g in ids],
               TransitGatewayVpcAttachments=[att_a, att_b], TransitGatewayPeeringAttachments=peers,
               TransitGatewayRouteTables=tables, route_exports=exports)
    return source, dest, doc


def evaluate(fixtures):
    return analyze_tgw_session(*(encode(doc) for doc in fixtures), SOURCE, DESTINATION, 50000, 443)


def last_ingress_export(doc, *, reverse=False):
    links = doc['TransitGatewayPeeringAttachments']
    edge = links[0]['Endpoints'][0] if reverse else links[-1]['Endpoints'][1]
    ident = edge['Association']['TransitGatewayRouteTableId']
    return next(row for row in doc['route_exports'] if row['TransitGatewayRouteTableId'] == ident)


def hop_rows(result, direction):
    return [row for row in result[direction] if row['stage'].startswith('TGW_ROUTE_HOP_')]


@pytest.mark.parametrize('count', [2, 3, MAX_GATEWAYS])
def test_branch_routes_are_ordered_and_conditions_are_distinct(count):
    fixtures = chain_fixture(count)
    original = deepcopy(fixtures)
    result = evaluate(fixtures)
    forward, reverse = (hop_rows(result, phase) for phase in ('request', 'response'))
    assert len(forward) == len(reverse) == count
    assert [row['transit_gateway_id'] for row in forward] == [row['transit_gateway_id'] for row in reversed(reverse)]
    assert {row['evaluation_mode'] for row in forward} == {'PREDICTED_PATH'}
    assert {row['evaluation_mode'] for row in reverse} == {'CONDITIONAL_CHECK'}
    assert not {row['route_table_id'] for row in forward} & {row['route_table_id'] for row in reverse}
    assert result['request_status'] == result['response_status'] == 'CONDITIONAL_CANDIDATE'
    assert result['session_status'] == 'UNKNOWN' and result['live_observation'] is False
    assert result['tgw_input_identity'] == 'sha256-tgw-chain-v1:' + sha256(encode(fixtures[2])).hexdigest()
    assert fixtures == original


@pytest.mark.parametrize('reverse', [False, True])
def test_longest_prefix_blackhole_keeps_independent_diagnostics(reverse):
    fixtures = chain_fixture()
    export = last_ingress_export(fixtures[2], reverse=reverse)
    export['Routes'].append(route((SOURCE if reverse else DESTINATION)+'/32', None, state='blackhole'))
    result = evaluate(fixtures)
    direction = 'response' if reverse else 'request'
    stop = 'conditional_first_response_stop' if reverse else 'first_request_stop'
    assert result[stop] == 'TGW_ROUTE_HOP_3' and result[direction+'_status'] == 'BLOCKED'
    assert hop_rows(result,direction)[-1]['reason'] == 'TGW_SELECTED_BLACKHOLE'
    assert result[direction][-1]['evaluation_mode'] == 'INDEPENDENT_CHECK'
    local = next(row for row in result[direction] if row['stage'] == 'DESTINATION_ATTACHMENT_LOCAL_ROUTE')
    assert local['status'] == 'ALLOW_CANDIDATE' and local['evaluation_mode'] == 'INDEPENDENT_CHECK'
    if not reverse:
        assert result['response_status'] == 'NOT_EVALUATED'


@pytest.mark.parametrize(('fault', 'reason'), [
    ('propagated', 'TGW_PEERING_TARGET_UNCONFIRMED'),
    ('state', 'TGW_PEERING_TARGET_UNCONFIRMED'),
    ('region', 'TGW_PEERING_TARGET_UNCONFIRMED'),
    ('listed_gateway', 'TGW_PEERING_TARGET_UNCONFIRMED'),
    ('missing_association', 'TGW_ASSOCIATION_NOT_CONFIRMED'),
    ('foreign_table', 'TGW_TABLE_NOT_CONFIRMED'),
    ('partial_export', 'TGW_ROUTE_EXPORT_INCOMPLETE'),
    ('cycle', 'TGW_GATEWAY_CYCLE'),
    ('limit', 'TGW_GATEWAY_HOP_LIMIT'),
    ('wrong_endpoint', 'TGW_PEERING_TARGET_UNCONFIRMED'),
    ('tie', 'TGW_EQUAL_PREFIX_PRIORITY_UNSUPPORTED'),
])
def test_unsafe_gateways_remain_unknown(fault, reason):
    data = chain_fixture(MAX_GATEWAYS+1 if fault == 'limit' else 3)
    doc = data[2]
    first = doc['TransitGatewayPeeringAttachments'][0]
    remote = first['Endpoints'][1]
    transit = doc['route_exports'][3]
    if fault == 'propagated':
        doc['route_exports'][0]['Routes'][0]['Type'] = 'propagated'
    elif fault == 'state':
        first['State'] = 'pendingAcceptance'
    elif fault == 'region':
        remote['Region'] = 'us-east-1'
    elif fault == 'listed_gateway':
        doc['TransitGateways'][1]['State'] = 'pending'
    elif fault == 'missing_association':
        remote['Association'] = None
    elif fault == 'foreign_table':
        remote['Association'] = first['Endpoints'][0]['Association']
    elif fault == 'partial_export':
        transit['AdditionalRoutesAvailable'] = True
    elif fault == 'cycle':
        transit['Routes'] = [route(CIDR_DESTINATION, first['TransitGatewayAttachmentId'])]
    elif fault == 'wrong_endpoint':
        transit['Routes'] = [route(CIDR_DESTINATION,doc['TransitGatewayVpcAttachments'][1]['TransitGatewayAttachmentId'])]
    elif fault == 'tie':
        transit['Routes'].append(deepcopy(transit['Routes'][0]))
    result = evaluate(data)
    assert result['request_status'] == 'UNKNOWN' and result['response_status'] == 'NOT_EVALUATED'
    assert hop_rows(result,'request')[-1]['reason'] == reason
    assert result['session_status'] == 'UNKNOWN'


def test_static_order_and_legacy_schema():
    data = chain_fixture()
    record = data[2]['route_exports'][0]
    record['Routes'].append(route(CIDR_DESTINATION, 'tgw-attach-ffffffff', kind='propagated'))
    assert evaluate(data)['request_status'] == 'CONDITIONAL_CANDIDATE'
    record['Routes'].append(route(CIDR_DESTINATION, 'tgw-attach-eeeeeeee'))
    assert hop_rows(evaluate(data),'request')[0]['reason'] == 'TGW_EQUAL_PREFIX_PRIORITY_UNSUPPORTED'


def test_binding_duplicate_identity_is_rejected():
    data = chain_fixture()
    data[2]['TransitGatewayPeeringAttachments'][0]['TransitGatewayAttachmentId'] = data[2]['TransitGatewayVpcAttachments'][0]['TransitGatewayAttachmentId']
    with pytest.raises(ValueError, match='identities collide'):
        evaluate(data)


def test_workspace_preserves_gateway_trace_and_bundle_fingerprint(workspace):
    content = [encode(obj) for obj in chain_fixture()]
    roles = dict(zip(('source_file','destination_file','tgw_file'),content))
    values = dict(protocol='tcp',source_ip=SOURCE,destination_ip=DESTINATION,source_port=50000,destination_port=443)
    payload = input_body(workspace,'tgw',values,{role:file_entry(f'{role}.json',body) for role,body in roles.items()})
    checked = analyze_workspace(workspace,payload)
    assert checked['view']['response']['first_stop'] is None
    assert [r['stage'] for r in checked['view']['request']['checks'] if r['stage'].startswith('TGW_ROUTE')] == [
        'TGW_ROUTE_HOP_1','TGW_ROUTE_HOP_2','TGW_ROUTE_HOP_3']
    assert checked['scenario']['evidence_sha256']['tgw_file'] == sha256(content[-1]).hexdigest()
