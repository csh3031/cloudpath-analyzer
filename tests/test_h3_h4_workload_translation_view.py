"""The Workloads viewer consumes the certified Service flow without guessing tuples."""

import json
from pathlib import Path
import subprocess

from test_h3_h4_eks_hairpin_evidence import evaluate, hairpin_inputs


HTML = Path('frontend/static/workload_viewer.html').read_text(encoding='utf-8')
FUNCTIONS = "\n".join((
    HTML[HTML.index('const stageLabels='):HTML.index('// END LOCAL_DIAGNOSTICS')],
    HTML[HTML.index('function legEndpoints('):HTML.index('function renderDiagnostics(')],
    HTML[HTML.index('function renderPath('):HTML.index("$('leg').onchange=renderPath")],
))
DOM = """
function el(tag,text,cls){
 return {tag,textContent:text??'',className:cls||'',children:[],dataset:{},
         append(...nodes){this.children.push(...nodes);},replaceChildren(){this.children=[];}};
}
function card(title,lines,status){const node=el('card',title,status);for(const text of lines.filter(Boolean))node.append(el('p',text));return node;}
function cls(){return '';}
const elements=new Map([['direction',{value:direction}],['leg',{value:'0'}]]);
function $(key){if(!elements.has(key))elements.set(key,el('div'));return elements.get(key);}
const branch=result.branches.find(item=>item.pod_name===pod);
const translation=serviceBranchEvidence(result,branch);
const legs=[{f:branch.backend_check,reason:branch.reason,translation}];
renderPath();
console.log(JSON.stringify({translation,diagnosis:$('path-diagnosis').children[0],diagram:$('diagram').children,
                            status:$('path-note').textContent}));
"""


def display(result, pod='app-1', direction='request'):
    model = f'const result={json.dumps(result)};const pod={json.dumps(pod)};const direction={json.dumps(direction)};'
    executed = subprocess.run(['node', '-e', FUNCTIONS + model + DOM], check=True,
                              capture_output=True, text=True, timeout=8)
    return json.loads(executed.stdout)


def lines(view):
    return [child['textContent'] for child in view['diagnosis']['children']]


def endpoints(view):
    return [item['textContent'] for item in view['diagram'] if item['className'].startswith('endpoint')]


def test_hairpin_request_shows_actual_asserted_source_and_keeps_node_local_checks_connected():
    result, _ = evaluate(hairpin_inputs())
    shown = display(result)
    assert shown['translation']['original'] == '10.0.1.70:50000 → 172.20.0.10:443'
    assert endpoints(shown) == ['10.0.1.10:51001', '10.0.1.70:443']
    assert '변환 후 요청 후보 10.0.1.10:51001 → 10.0.1.70:443' in lines(shown)
    assert sum(row['dataset'].get('path') == 'true' for row in shown['diagram']) == 4
    bypass = [row for row in shown['diagram'] if row['dataset'].get('status') == 'NOT_APPLICABLE']
    assert len(bypass) == 4 and all('independent' in row['className'] for row in bypass)


def test_hairpin_reply_has_separate_backend_and_restored_client_endpoints():
    result, _ = evaluate(hairpin_inputs())
    shown = display(result, direction='response')
    assert endpoints(shown) == ['10.0.1.70:443', '10.0.1.10:51001']
    assert 'Backend 응답 후보 10.0.1.70:443 → 10.0.1.10:51001' in lines(shown)
    assert '역변환 후 응답 후보 172.20.0.10:443 → 10.0.1.70:50000' in lines(shown)
    assert '역변환은 요청 전달 및 연결 추적이 성립한다는 가정을 사용합니다.' in lines(shown)
    assert result['session_status'] == 'UNKNOWN'


def test_plain_dnat_reply_keeps_client_port_and_excludes_hairpin_changes():
    result, _ = evaluate(hairpin_inputs())
    shown = display(result, pod='app-2', direction='response')
    assert shown['translation']['kind'] == 'Service DNAT 가정'
    assert shown['translation']['request'] == ['10.0.1.70:50000', '10.0.1.71:443']
    assert endpoints(shown) == ['10.0.1.71:443', '10.0.1.70:50000']
    assert '역변환 후 응답 후보 172.20.0.10:443 → 10.0.1.70:50000' in lines(shown)


def test_mismatched_binding_shows_only_the_configured_backend_without_guessing_paths():
    evidence = hairpin_inputs()
    evidence[4]['hairpin']['pod_uid'] = 'mismatch'
    result, _ = evaluate(evidence)
    shown = display(result)
    assert shown['translation']['request'] is None and shown['translation']['reply'] is None
    assert shown['translation']['restored'] is None
    assert shown['diagram'] == []
    assert '구성상 대상 관계 172.20.0.10:443 → 10.0.1.70:443' in lines(shown)
    assert '요청 변환 주소와 포트 미확정' in lines(shown)
    assert '연결 증거가 일치하지 않습니다' in shown['status']


def test_unconfirmed_policy_stops_path_without_removing_bound_tuple_or_independent_checks():
    result, _ = evaluate(hairpin_inputs(apply_policy=True))
    shown = display(result)
    assert shown['diagnosis']['textContent'].startswith('최초 미확정')
    assert sum(row['dataset'].get('path') == 'true' for row in shown['diagram']) == 1
    assert '어떤 주소·포트를 보는지 확인되지 않았습니다' in ' '.join(lines(shown))
    flags = {row['dataset'].get('mode') for row in shown['diagram']}
    assert 'INDEPENDENT_CHECK' in flags and 'CONDITIONAL_CHECK' in flags
    response = display(result, direction='response')
    assert response['diagnosis']['textContent'] == '응답 경로 미평가'
    assert not any(row['dataset'].get('path') for row in response['diagram'])
    assert '역변환 후 응답 후보 172.20.0.10:443 → 10.0.1.70:50000' in lines(response)
