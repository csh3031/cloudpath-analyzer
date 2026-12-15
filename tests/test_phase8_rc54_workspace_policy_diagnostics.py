"""Verify the shared Workspace explanation against the offline analyzer result."""
import json
from pathlib import Path

import pytest

from backend.analyzer.path_contract import describe_path
from backend.aws.peering_web import analyze_peering_upload
from backend.iac.path_workspace import TEXT_KO
from test_aws_peering_web import body
from test_h3_h4_topology_plan_layout import run_js


def test_peering_projects_acl_identity_and_rule_without_changing_direction():
    result = analyze_peering_upload(body(blocked=True), 'current')['result']
    view = describe_path('peering', result)
    original = next(row for row in result['request'] if row['stage'] == result['first_request_stop'])
    first = next(row for row in view['request']['checks'] if row['stage'] == view['request']['first_stop'])
    assert first['acl_id'] == original['acl_id']
    assert first['rule_number'] == original['rule_number'] == 32767
    assert first['evaluation_mode'] == 'PREDICTED_PATH'
    assert any(row['evaluation_mode'] == 'INDEPENDENT_CHECK' and row['status'] == 'BLOCKED'
               for row in view['request']['checks'])
    assert view['response_conditional']


@pytest.mark.parametrize(('mode', 'reason', 'rule', 'wording'), [
    ('CONDITIONAL_CHECK', 'MATCHING_ACL_RULE', 50, '서브넷 ACL 규칙 50번이 일치했습니다.'),
    ('PREDICTED_PATH', 'ACL_DEFAULT_DENY', None, '일치하는 ACL 규칙이 없어 기본 거부가 적용됐습니다.'),
])
def test_workspace_explains_stop_and_displays_policy_identity(mode, reason, rule, wording):
    html = Path('frontend/static/path_workspace.html').read_text(encoding='utf-8')
    js = html[html.index('function checkTable'):html.index('function showResult')]
    row = dict(stage='SOURCE_NACL_EGRESS', status='BLOCKED', evaluation_mode=mode, reason=reason,
               acl_id='acl-example', subnet_id='subnet-example', rule_number=rule)
    stubs = """
function node(tag,text){return {tag,text,children:[],append(...children){this.children.push(...children);}};}
function badge(value){return node('span',value);}
function label(value){return value;}
function stage(value){return value;}
"""
    js = stubs + f'const context={{labels:{json.dumps(TEXT_KO)},resources:[]}};\n' + js
    js += 'const section=node("section");'
    js += f'checkTable(section,{{status:"BLOCKED",first_stop:"SOURCE_NACL_EGRESS",checks:[{json.dumps(row)}]}},"요청");'
    js += 'console.log(JSON.stringify(section));'
    rendered = run_js(js)
    assert rendered['children'][1]['text'] == f'최초 차단·미확정: SOURCE_NACL_EGRESS · {wording}'
    assert 'acl-example' in json.dumps(rendered, ensure_ascii=False)
