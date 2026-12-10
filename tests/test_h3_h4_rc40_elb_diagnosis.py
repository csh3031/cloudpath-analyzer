"""Local ELB diagnosis reflects selected direction and keeps raw evidence."""
import json
from pathlib import Path

import pytest

from backend.aws.elb_web import analyze_elb_upload
from test_aws_elb_web import body
from test_h3_h4_topology_plan_layout import run_js


HTML = Path('frontend/static/elb_viewer.html').read_text(encoding='utf-8')
ELB = HTML[HTML.index('const legStages='):HTML.index("for(const id of ['target','leg','direction'])")]


def render(report, leg, reply):
    harness = """
const nodes=new Map();
function el(tag,text,cls){
  return {tag,textContent:text??'',className:cls??'',dataset:{},children:[],
          classList:{add(){}},append(...nodes){this.children.push(...nodes);},
          replaceChildren(...nodes){this.children=nodes;}};
}
const $=id=>{
  if(!nodes.has(id))nodes.set(id,el('div'));
  return nodes.get(id);
};
"""
    inputs = json.dumps({'result': report, 'leg': leg, 'direction': 'response' if reply else 'request'})
    commands = """
const current={result:inputs.result};
$('target').value='0';
$('leg').value=inputs.leg;
$('direction').value=inputs.direction;
const before=JSON.stringify(current.result);
renderFlow();
const rows=$('diagram').children;
console.log(JSON.stringify({
  status:$('path-note').textContent,
  arrows:rows.filter(row=>row.dataset.path).length,
  stages:rows.filter(row=>row.dataset.stage).map(row=>row.dataset.stage),
  raw:rows.flatMap(row=>row.children.filter(child=>child.tag==='details').map(detail=>detail.children[1].textContent)),
  unchanged:before===JSON.stringify(current.result)
}));
"""
    return run_js(harness + ELB + 'const inputs=' + inputs + ';' + commands)


@pytest.mark.parametrize('kind', ['alb', 'nlb'])
def test_actual_backend_shows_first_rule_issue(kind):
    report = analyze_elb_upload(body(kind), 'current')['result']
    flow = report['targets'][0]['backend']
    result = render(report, 'backend', False)
    assert '첫 차단 후보' in result['status']
    assert '보안 그룹' in result['status']
    assert [json.loads(row) for row in result['raw']] == flow['request']
    assert result['unchanged']


def test_request_block_suppresses_response_path_but_keeps_independent_rules():
    report = analyze_elb_upload(body(), 'current')['result']
    result = render(report, 'backend', True)
    assert '응답 연결선이 중단' in result['status']
    assert '응답 규칙은 독립 검사' in result['status']
    assert '첫 차단 후보' not in result['status']
    assert result['arrows'] == 0 and len(result['stages']) == 5
    assert result['unchanged']


def test_independent_later_block_does_not_replace_first_unknown():
    report = analyze_elb_upload(body(), 'current')['result']
    flow = report['targets'][0]['backend']
    flow['request'][0].update(status='UNKNOWN', reason='SG_RULE_UNRESOLVED')
    result = render(report, 'backend', False)
    assert '첫 미확정 · 출발지 보안 그룹 송신' in result['status']
    assert '첫 차단 후보' not in result['status']
    assert [json.loads(row) for row in result['raw']] == flow['request']


@pytest.mark.parametrize('reason, expected', [
    ('UNKNOWN_ZONE_SCOPE', '가용 영역'),
    ('UNREGISTERED_RULE', '등록되지 않은 근거 코드: UNREGISTERED_RULE'),
])
def test_unsupported_leg_reports_reason_without_inventing_inspection(reason, expected):
    report = {'targets': [{'backend': None, 'backend_status': reason}]}
    result = render(report, 'backend', False)
    assert expected in result['status']
    assert result['arrows'] == 0 and result['stages'] == [] and result['unchanged']
