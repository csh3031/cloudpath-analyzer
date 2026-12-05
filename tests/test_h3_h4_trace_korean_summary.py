"""Packet Trace uses shared Korean diagnostics without changing engine evidence."""

import json
from pathlib import Path
import subprocess

from test_aws_egress_web import app as egress_app, body as egress_body
from test_aws_forwarding_evidence import D, explicit
from test_aws_inventory import G, S
from test_aws_policy_evidence import setup
from test_aws_web_session import app as aws_app, body as aws_body
from test_plan_session import app as plan_app, fixture
from test_web_analysis import payload


HTML = Path('frontend/static/topology_viewer.html').read_text(encoding='utf-8')
SUMMARY = HTML[HTML.index('const traceStatusLabels='):HTML.index('function traceStepResources(')]
DOM_STUB = """
function make(tag,className,text){
  return {tag,className,textContent:text??'',children:[],setAttribute(){},
          append(...children){this.children.push(...children);}};
}
function nodes(node){return [node,...node.children.flatMap(nodes)];}
const node=renderTraceDiagnosticSummary(data);
console.log(JSON.stringify({
  labels:nodes(node).filter(n=>n.tag==='p').map(n=>n.textContent),
  evidence:nodes(node).filter(n=>n.tag==='pre').map(n=>JSON.parse(n.textContent)),
}));
"""


def summary(result):
    command = 'const data=' + json.dumps(result) + ';' + SUMMARY + DOM_STUB
    checked = subprocess.run(['node', '-e', command], check=True, capture_output=True, text=True, timeout=10)
    return json.loads(checked.stdout)


def test_plan_first_request_block_preserves_afterward_conditional_block_and_original_evidence():
    a = plan_app(fixture())
    result = a.analyze(payload(a, destination_port=5432, source_port=49153))
    displayed = summary(result)
    assert displayed['labels'] == [
        '예상 요청 · 차단 · 최초 중단 서브넷 ACL',
        '해당 방향의 첫 일치 규칙과 응답 포트 범위를 확인하세요.',
        '조건부 응답 · 미평가',
        '요청이 성립한다는 가정의 별도 응답 검사 · 차단',
        '독립·후속 조건부 검사에서 차단 2건 · 확인 위치는 아래 검사 목록에서 볼 수 있습니다.',
    ]
    stop = displayed['evidence'][0]
    assert stop['step']['id'] == result['first_blocker_step'] == 'REQ04'
    assert stop['finding'] == next(f for f in result['findings'] if f['id'] == result['first_blocker'])


def test_plan_response_block_and_unknown_scope_remain_distinct():
    a = plan_app(fixture())
    blocked = summary(a.analyze(payload(a, source_port=49153)))
    assert blocked['labels'][0] == '예상 요청 · 구성상 통과'
    assert blocked['labels'][1] == '조건부 응답 · 차단 · 최초 중단 서브넷 ACL'
    assert blocked['evidence'][0]['step']['id'] == 'RET02'
    unknown = summary(a.analyze(payload(a, complete_routing_config=False)))
    assert unknown['labels'][:3] == [
        '예상 요청 · 미확정',
        '지원 범위와 직접 IPv4 전달 경로·구성 완전성 가정을 확인하세요.',
        '조건부 응답 · 미평가',
    ]
    assert unknown['evidence'] == []


def test_inventory_does_not_promote_later_independent_block_when_request_is_unknown():
    d = setup()
    d['inventory']['SecurityGroups'][0]['IpPermissionsEgress'] = [
        dict(IpProtocol='tcp', FromPort=443, ToPort=443, UserIdGroupPairs=[{'GroupId': G}])
    ]
    explicit(d, S)['Routes'][0]['State'] = 'blackhole'
    a = aws_app(d)
    result = a.analyze_aws(aws_body(a))
    assert result['first_blocker'] is None
    displayed = summary(result)
    assert displayed['labels'][0] == '예상 요청 · 미확정 · 최초 중단 보안 그룹'
    assert displayed['labels'][2] == '조건부 응답 · 미평가'
    assert displayed['labels'][3].startswith('독립·후속 조건부 검사에서 차단')
    assert displayed['evidence'][0]['id'] == 'request:SOURCE_SG_EGRESS'


def test_inventory_points_to_conditional_return_stop_without_relabeling_request():
    d = setup()
    explicit(d, D)['Routes'][0]['State'] = 'blackhole'
    a = aws_app(d)
    result = a.analyze_aws(aws_body(a))
    displayed = summary(result)
    assert displayed['labels'][:2] == [
        '예상 요청 · 구성상 전달 가능', '조건부 응답 · 차단 · 최초 중단 라우팅',
    ]
    assert displayed['evidence'][0]['id'] == 'response:ROUTE_LOOKUP'
    assert result['predicted_connectivity'] == 'UNKNOWN'


def test_public_nat_uses_candidate_and_unverified_response_and_preserves_rule_reason():
    blocked_app = egress_app('public_nat_egress_v2.json')
    blocked = summary(blocked_app.analyze_aws_egress(egress_body(blocked_app)))
    assert blocked['labels'][0] == '예상 요청 · 차단 · 최초 중단 서브넷 ACL'
    assert blocked['labels'][2] == '조건부 응답 · 미확정 · 최초 중단 인터넷 응답'
    assert '이 응답 검사는 요청이 성립한다는 가정 아래 수행했습니다.' in blocked['labels']
    assert blocked['evidence'][0]['reason'] == 'MATCHING_ACL_RULE'
    assert blocked['evidence'][0]['rule_number'] == 32767
    candidate = egress_app()
    inferred = summary(candidate.analyze_aws_egress(egress_body(candidate)))
    assert inferred['labels'][0] == '예상 요청 · 조건부 전달 후보'
    assert inferred['labels'][1].startswith('조건부 응답 · 미확정')
