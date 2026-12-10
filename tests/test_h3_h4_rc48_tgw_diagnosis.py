"""Display the actual TGW stop and retain conditional and independent semantics."""
import json
from pathlib import Path

import pytest

from backend.aws.tgw_web import analyze_tgw_upload
from test_aws_tgw_web import body
from test_h3_h4_tgw_peering_chain import (
    CIDR_SOURCE, chain_fixture, evaluate, last_ingress_export, route,
)
from test_h3_h4_rc46_tgw_attachment import add_attachment
from test_h3_h4_topology_plan_layout import run_js


HTML = Path('frontend/static/tgw_viewer.html').read_text(encoding='utf-8')
DIAGNOSIS = HTML[HTML.index('const labels='):HTML.index('function render(){')]


def notes(result):
    script = DIAGNOSIS + 'const result=' + json.dumps(result) + """
const before=JSON.stringify(result);
console.log(JSON.stringify([describeFirstStop(result,false), describeFirstStop(result,true),
                            before===JSON.stringify(result)]));
"""
    request, reply, unchanged = run_js(script)
    assert unchanged
    return request, reply


def test_tgw_web_preserves_block_and_unassessed_reply():
    result = analyze_tgw_upload(body(blocked=True), 'current')['result']
    request, reply = notes(result)
    assert '최초 차단' in request
    assert '최초' not in reply and '응답 경로는 미평가' in reply


def test_selected_reverse_hop_reports_blackhole_without_changing_request():
    data = chain_fixture()
    last_ingress_export(data[2], reverse=True)['Routes'] = [route(CIDR_SOURCE, None, state='blackhole')]
    result = evaluate(data)
    request, reply = notes(result)
    assert '최초' not in request
    assert '최초 차단 · TGW Route Table · 3번째' in reply and 'blackhole' in reply


def test_ambiguous_attachment_names_scope_stop():
    data = chain_fixture()
    add_attachment(data[2], 0, duplicate=True)
    result = evaluate(data)
    request, reply = notes(result)
    assert '최초 미확정 · TGW 경로의 지원 범위' in request
    assert 'TGW 부착을 하나로 확인할 수 없습니다' in request
    assert '응답 경로는 미평가' in reply


def test_first_stop_uses_reason_from_active_row_only():
    result = dict(request_status='UNKNOWN', first_request_stop='SOURCE_VPC_ROUTE',
                  request=[
                      dict(stage='SOURCE_VPC_ROUTE', evaluation_mode='INDEPENDENT_CHECK',
                           status='BLOCKED', reason='INDEPENDENT_REASON'),
                      dict(stage='SOURCE_VPC_ROUTE', evaluation_mode='PREDICTED_PATH',
                           status='UNKNOWN', reason='UNREGISTERED_REASON'),
                  ], response=[])
    request, _ = notes(result)
    assert '최초 미확정 · 출발 VPC Route Table' in request
    assert '원본 사유: UNREGISTERED_REASON' in request
    assert 'INDEPENDENT_REASON' not in request


@pytest.mark.parametrize('number,label', [(120, '규칙 120번이'), (None, 'ACL 규칙이')])
def test_acl_stop_includes_rule_number_if_present(number, label):
    stop = dict(stage='SOURCE_WORKLOAD_NACL_EGRESS', status='BLOCKED', reason='MATCHING_ACL_RULE',
                rule_number=number, evaluation_mode='PREDICTED_PATH')
    request, _ = notes(dict(request_status='BLOCKED', first_request_stop=stop['stage'],
                            request=[stop], response=[]))
    assert '최초 차단' in request and label in request
