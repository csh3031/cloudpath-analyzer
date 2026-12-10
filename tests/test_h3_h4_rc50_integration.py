"""Verify recovered topology actions and source-specific diagnostic evidence."""
import json
from pathlib import Path

import pytest

from test_h3_h4_rc35_source_session_comparison import (
    PATH_MAP, data_and_request, evaluate, fixture, make_body, request_data,
)
from test_h3_h4_rc44_upload_recovery import check_upload
from test_h3_h4_rc49_integration import script_slice
from test_h3_h4_topology_plan_layout import run_js
from test_iac_managed_service_segment import attr, data, run


@pytest.mark.parametrize('analysis_pending', [False, True])
def test_failed_commit_recalculates_live_controls(analysis_pending):
    result = check_upload('original_analysis_pending' if analysis_pending else 'original_analysis_finished')
    assert not result['locked'] and result['kept'] and result['navigations'] == []
    assert '기존 구성이 유지된 것을 확인' in result['status']
    assert result['oldControls'] == [analysis_pending, False]


def comparison_note(phase, request_candidate=None):
    js = script_slice('iac_comparison', 'const comparisonCandidates=', 'function renderSession(')
    argument = '' if request_candidate is None else ',' + json.dumps(request_candidate)
    return run_js(js + 'console.log(JSON.stringify(describeComparisonPhase(' +
                  json.dumps(phase) + argument + ')));')


@pytest.mark.parametrize(('fault', 'direction', 'code', 'number', 'label'), [
    ('sg', 'request', 'NO_MATCHING_SG_ALLOW', None, '허용하는 보안 그룹 규칙'),
    ('acl', 'response', 'MATCHING_ACL_RULE', 50, '규칙 50번'),
    ('missing_acl', 'request', 'ACL_ASSOCIATION_MISSING_OR_AMBIGUOUS', None, 'ACL 연결을 하나로'),
])
def test_inventory_comparison_reuses_the_active_stop_reason(fault, direction, code, number, label):
    inventory, session = data_and_request()
    cfg = inventory['inventory']
    if fault == 'sg':
        cfg['SecurityGroups'][0]['IpPermissionsEgress'] = []
    elif fault == 'acl':
        cfg['NetworkAcls'][1]['Entries'].insert(0, dict(
            RuleNumber=50, Protocol='6', RuleAction='deny', Egress=True,
            CidrBlock='10.0.0.0/16', PortRange=dict(From=49152, To=49152)))
    else:
        cfg['NetworkAcls'][0]['Associations'] = []
    row = evaluate(make_body(inventory, session))['sources']['inventory']
    phase = row[direction]
    evidence = phase['first_stop_evidence']
    assert (evidence['code'], evidence.get('rule_number')) == (code, number)
    assert label in comparison_note(phase)
    if direction == 'request':
        assert 'first_stop_evidence' not in row['response']
        note = comparison_note(row['response'], row['request']['candidate'])
        assert '미평가 · 요청 전달 후보 미확립' in note and '독립 검사' in note


def test_hcl_block_preserves_plan_and_inventory_and_explains_response_dependency():
    inventory, session = data_and_request()
    hcl = Path('samples/terraform/session_demo.tf').read_bytes()
    a = hcl.index(b'resource "aws_security_group" "a"')
    b = hcl.index(b'resource "aws_security_group" "b"', a)
    policy = hcl[a:b]
    changed = policy.replace(b'10.0.0.0/16', b'10.9.0.0/16')
    assert changed != policy
    hcl = hcl[:a] + changed + hcl[b:]
    report = evaluate(dict(request_data(plan=fixture(), inventory=inventory, hcl=hcl, mapping=PATH_MAP), session=session))
    hcl_view = report['sources']['hcl']
    assert hcl_view['request']['first_stop_evidence']['code'] == 'NO_MATCHING_SG_ALLOW'
    assert '별도 조건 검사' in comparison_note(hcl_view['response'], 'BLOCKED')
    assert '미평가' in comparison_note(hcl_view['response'], 'BLOCKED')
    for key in ('plan', 'inventory'):
        assert report['sources'][key]['request']['candidate'] == 'ALLOW_CANDIDATE'


@pytest.mark.parametrize(('denial', 'code', 'number', 'reason'), [
    ('implicit', 'ACL_DEFAULT_DENY', None, '기본 거부'),
    ('explicit', 'MATCHING_ACL_RULE', 110, '규칙 110번'),
])
def test_hypothetical_rds_names_acl_rule_without_copying_source_evidence(denial, code, number, reason):
    resources, request = data('RDS_DIRECT', ecs=True)
    attr(resources, 'aws_network_acl.b')['egress'] = [] if denial == 'implicit' else [
        dict(protocol='tcp', rule_no=110, action='deny', cidr_block='10.0.0.0/16',
             from_port=49152, to_port=49152),
    ]
    output = run(resources, request)
    assert output['first_blocker_step'] == 'RET02'
    stop = output['response_steps'][1]['stop_evidence']
    assert (stop['code'], stop.get('rule_number')) == (code, number)
    js = script_slice('iac_service', 'function segmentDiagnosis(', 'function renderBackends(')
    note = run_js(js + 'console.log(JSON.stringify(segmentDiagnosis(' + json.dumps(output) + ')));')
    assert '조건부 응답 최초 차단' in note and reason in note


@pytest.mark.parametrize('bad_target', [False, True])
def test_tgw_return_chooses_its_own_attested_peering_route(bad_target):
    from test_h3_h4_tgw_peering_chain import CIDR_SOURCE, chain_fixture, evaluate, route

    configuration = chain_fixture()
    doc = configuration[2]
    first, last = doc['TransitGatewayVpcAttachments']
    source = first['TransitGatewayId']
    destination = last['TransitGatewayId']
    direct = 'tgw-attach-eeeeee01'
    ingress = 'tgw-rtb-eeeeee01'
    final = 'tgw-rtb-eeeeee02'
    exports = doc['route_exports']
    return_table = last['Association']['TransitGatewayRouteTableId']
    next(table for table in exports if table['TransitGatewayRouteTableId'] == return_table)['Routes'] = [
        route(CIDR_SOURCE, direct),
    ]
    doc['TransitGatewayPeeringAttachments'].append(dict(
        TransitGatewayAttachmentId=direct, State='available',
        Endpoints=[
            dict(TransitGatewayId=gateway, Region=doc['region'], Association={
                'State': 'associated', 'TransitGatewayRouteTableId': table,
            }) for gateway, table in [(source, ingress), (destination, final)]
        ]))
    for gateway, table in [(source, ingress), (destination, final)]:
        doc['TransitGatewayRouteTables'].append(dict(
            TransitGatewayRouteTableId=table, TransitGatewayId=gateway, State='available'))
    target = 'tgw-attach-eeeeee03' if bad_target else first['TransitGatewayAttachmentId']
    for table, routes in [(ingress, [route(CIDR_SOURCE, target)]), (final, [])]:
        exports.append(dict(TransitGatewayRouteTableId=table, complete=True,
                            AdditionalRoutesAvailable=False, Routes=routes))
    report = evaluate(configuration)
    request = report['route']['request']['gateway_hops']
    reply = report['route']['response']['gateway_hops']
    assert len(request) == 3 and [row['transit_gateway_id'] for row in reply] == [destination, source]
    assert report['request_status'] == 'CONDITIONAL_CANDIDATE' and report['session_status'] == 'UNKNOWN'
    assert report['response_status'] == ('UNKNOWN' if bad_target else 'CONDITIONAL_CANDIDATE')
