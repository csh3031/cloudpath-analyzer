"""Verify conditional TGW attachment selection and diagnostics from actual offline evidence."""
import json
from pathlib import Path

import pytest

from backend.aws.peering_web import analyze_peering_upload
from backend.iac.inventory_session_comparison import _direction
from test_aws_peering_web import body
from test_h3_h4_rc39_nat_middlebox import evidence, result
from test_h3_h4_rc45_nat_order import nat_first
from test_h3_h4_rc46_tgw_attachment import add_attachment
from test_h3_h4_topology_plan_layout import run_js
from test_iac_managed_service_segment import attr, data, run


def script_slice(view, start, end):
    page = Path(f'frontend/static/{view}_viewer.html').read_text(encoding='utf-8')
    return page[page.index(start):page.index(end, page.index(start))]


@pytest.mark.parametrize('peering', [False, True])
def test_bound_nat_first_chain_can_select_an_attachment_with_extra_gateways(peering):
    configuration, claims, right = nat_first(peering=peering)
    expected = result(*evidence(configuration, claims, right))['route']['middlebox_translation_chain']
    add_attachment(configuration[2], 0)
    add_attachment(configuration[2], 1)
    actual = result(*evidence(configuration, claims, right))
    assert actual['route']['middlebox_translation_chain'] == expected
    assert expected['status'] == 'CONDITIONAL_CANDIDATE'
    assert actual['session_status'] == 'UNKNOWN' and not actual['live_observation']
    assert not actual['route']['request']['source_gateway_confirmed']


@pytest.mark.parametrize('fault', ['duplicate', 'binding'])
def test_nat_first_gateway_requires_unique_attachment_and_bound_claims(fault):
    configuration, claims, right = nat_first()
    add_attachment(configuration[2], 0, duplicate=fault == 'duplicate')
    parts, nat, device = evidence(configuration, claims, right)
    if fault == 'binding':
        device['input_sha256']['private_nat'] = '0' * 64
    out = result(parts, nat, device)
    assert out['route']['reason'] == 'VPC_ATTACHMENT_MISSING_OR_AMBIGUOUS'
    assert out['session_status'] == 'UNKNOWN'
    assert 'middlebox_translation_chain' not in out['route']


@pytest.mark.parametrize('blocked', [True, False])
def test_peering_diagnosis_preserves_independent_reply(blocked):
    report = analyze_peering_upload(body(blocked), 'current')['result']
    js = script_slice('peering', 'const peeringStages=', 'function render(){')
    request, response = run_js(js + 'const r=' + json.dumps(report) + ';' +
                               'console.log(JSON.stringify([peeringStopNote(r,false),peeringStopNote(r,true)]));')
    assert 'TCP 추적 상태 가정' in response
    if blocked:
        assert '최초 차단' in request and '응답 경로는 미평가' in response
        assert '독립 검사' in response and '최초 차단' not in response
    else:
        assert '최초 차단' not in request and '미평가' not in response


@pytest.mark.parametrize('mode,stop', [
    ('CONDITIONAL', None), ('INDEPENDENT_CHECK', None),
    ('PREDICTED_PATH', 'NACL_EGRESS'), ('CONDITIONAL_CHECK', 'NACL_EGRESS'),
])
def test_comparison_marks_only_active_first_stops(mode, stop):
    phase = _direction('BLOCKED' if stop else 'UNKNOWN', [['NACL_EGRESS', 'BLOCKED', mode]])
    assert phase['first_stop'] == stop
    js = script_slice('iac_comparison', 'const comparisonCandidates=', 'function renderSession(')
    note = run_js(js + 'const phase=' + json.dumps(phase) + ';' +
                  'console.log(JSON.stringify(describeComparisonPhase(phase)));')
    if stop:
        assert '최초 차단 송신 서브넷 ACL' in note
    else:
        assert '최초' not in note
        assert ('독립 검사' if mode == 'INDEPENDENT_CHECK' else '별도 조건 검사') in note


@pytest.mark.parametrize('direction', ['request', 'response'])
def test_managed_service_names_the_direction_and_stage(direction):
    rows, request = data('RDS_DIRECT', ecs=True)
    if direction == 'request':
        attr(rows, 'aws_security_group.a')['egress'] = []
    else:
        attr(rows, 'aws_network_acl.b')['egress'] = []
    output = run(rows, request)
    assert output['segment_prediction'] == 'BLOCKED'
    js = script_slice('iac_service', 'function segmentDiagnosis(', 'function renderBackends(')
    note = run_js(js + 'const output=' + json.dumps(output) + ';' +
                  'console.log(JSON.stringify(segmentDiagnosis(output)));')
    assert ('요청 최초 차단 송신 보안 그룹' if direction == 'request'
            else '조건부 응답 최초 차단 송신 서브넷 ACL') in note
    if direction == 'request':
        assert '조건부 응답 최초' not in note and '별도 조건 검사' in note


@pytest.mark.parametrize('case', ['current', 'new_identity', 'new_token', 'committing', 'context_rejected', 'old_local_context'])
def test_topology_publishes_only_for_current_configuration(case):
    js = script_slice('topology', 'async function withUploadDeadline(', "    $('upload-form').addEventListener")
    harness = """
const original={input_identity:'first',token:'original'};
let liveContext=original, uploadAttempt=null, stale=false, options;
function markStaleConfiguration(){liveContext=null;stale=true;}
async function fetch(path, args){
  options={path,cache:args.cache,signal:args.signal instanceof AbortSignal};
  return {ok:scenario!=='context_rejected',async json(){
    if(scenario==='committing')uploadAttempt={committing:true};
    if(scenario==='old_local_context')liveContext={input_identity:'different',token:'new'};
    return {input_identity:scenario==='new_identity'?'new':original.input_identity,
            token:scenario==='new_token'?'new':original.token};
  }};
}
(async()=>{
  let status;
  try {status=await canPublishLiveResult(original);}
  catch(error){status=error.message;}
  console.log(JSON.stringify({status,stale,options}));
})();
"""
    check = run_js(js + 'const scenario=' + json.dumps(case) + ';' + harness)
    assert check['options'] == {'path': '/api/context', 'cache': 'no-store', 'signal': True}
    if case == 'context_rejected':
        assert '분석을 다시 실행' in check['status'] and not check['stale']
    else:
        assert check['status'] is (case == 'current')
        assert check['stale'] is (case in ('new_identity', 'new_token'))
