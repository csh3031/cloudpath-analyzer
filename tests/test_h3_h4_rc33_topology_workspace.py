"""Input-bound navigation, saved layout, and the existing Workspace job API."""

import json
from pathlib import Path
import subprocess
from time import monotonic, sleep
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from backend.iac.path_workspace import workspace_context
from test_h3_h4_rc15_workspace_jobs import local_app
from test_h3_h4_topology_plan_layout import CODEC, run_js
from test_h3_h4_workspace import workspace
from test_h3_h4_workspace_input_lifecycle import HARNESS, SCRIPT
from test_web_analysis import payload


HTML = Path('frontend/static/topology_viewer.html').read_text(encoding='utf-8')
LINKS = HTML[HTML.index('function updateWorkspaceNodeActions()'):HTML.index('const layoutStatus=')]
IDENTITY = 'sha256-files-v1:' + 'a' * 64
RESOURCE = 'module.test.aws_instance.app["test&dev"]'


def workspace_script(context, fragment, action):
    setup = f'''
globalThis.location={{hash:{json.dumps(fragment)}}};
server={json.dumps({**context, 'token': 'synthetic-test-token'})};
document.createElement=()=>({{...element(),dataset:{{}}}});
'''
    script = HARNESS + setup + SCRIPT + 'setImmediate(()=>{' + action + '});'
    execution = subprocess.run(['node', '-'], input=script, text=True, capture_output=True, timeout=10)
    assert execution.returncode == 0, execution.stderr
    return json.loads(execution.stdout)


@pytest.mark.parametrize('case, expected', [
    ('source', 1), ('destination', 1), ('plan', 1), ('inventory', 1), ('multiple_addresses', None),
    ('stale', None), ('duplicate_resource', None), ('unknown_resource', None), ('restricted', None),
])
def test_navigation_uses_only_unambiguous_current_endpoints(workspace, case, expected):
    context = workspace_context(workspace)
    context.update(input_identity=IDENTITY, endpoints=[
        {'resource': 'aws_instance.other', 'ip': '10.0.0.10'},
        {'resource': RESOURCE, 'ip': '10.0.0.11'},
    ], analysis_restricted=case == 'restricted')
    if case == 'multiple_addresses':
        context['endpoints'].append({'resource': RESOURCE, 'ip': '10.0.0.12'})
    if case == 'plan':
        context['scope'] = 'plan'
    if case == 'inventory':
        context['scope'] = 'inventory'
        context['analysis_restricted'] = True
        context['modes'] = {'aws_direct': {**context['modes']['iac_direct']}}
    role = 'destination' if case == 'destination' else 'source'
    binding = dict(input='sha256-files-v1:'+'b'*64 if case == 'stale' else IDENTITY,
                   resource='unknown' if case == 'unknown_resource' else RESOURCE, role=role)
    fragment = '#' + urlencode(binding)
    if case == 'duplicate_resource':
        fragment += '&resource=other'
    actual = workspace_script(context, fragment, f'''
const spec=boundTopologySelection(context);
const field=get('params').children.find(row=>row.children[0].name==={json.dumps(role)});
console.log(JSON.stringify({{index:spec?.index??null,value:field?.children[0].value||'',
  mode:get('mode').value, posts, url:get('topology-return').href, status:get('context-status').textContent}}));
''')
    assert actual['index'] == expected and actual['posts'] == 0
    assert actual['value'] == (str(expected) if expected is not None else '')
    if case in ('source', 'destination', 'plan', 'inventory', 'multiple_addresses'):
        assert actual['mode'] == ('aws_direct' if case == 'inventory' else 'iac_direct')
        assert parse_qs(urlsplit(actual['url']).fragment) == {'input': [IDENTITY], 'resource': [RESOURCE]}
    else:
        assert actual['url'] == '/'
    if case == 'multiple_addresses':
        assert 'IPv4 후보가 여러 개' in actual['status']


def test_topology_links_are_input_bound_and_layout_round_trips():
    code = f'''
const id={json.dumps(RESOURCE)},identity={json.dumps(IDENTITY)};
const GRAPHS={{input_identity:identity,network_graph:{{nodes:[{{id}}]}},reference_graph:{{nodes:[{{id}}]}}}};
let selectedId=id,workspaceEndpoints=new Set([id]);
const actions={{children:[],replaceChildren(){{this.children=[];}},append(...items){{this.children.push(...items);}}}};
const document={{getElementById(){{return actions;}}}};
const make=(tag,klass,textContent)=>({{tag,klass,textContent}});
const location={{hash:''}};
'''
    observed = run_js(code + CODEC + 'const layoutKey=layoutStorageKey(identity);' + LINKS + '''
const offsets={network_graph:new Map([[id,{x:4,y:0}]]),reference_graph:new Map()};
const restored=decodeSavedLayout(encodeSavedLayout(GRAPHS,offsets,new Set()),GRAPHS);
updateWorkspaceNodeActions();
const links=actions.children.filter(item=>item.tag==='a').map(item=>item.href);
location.hash='#'+new URLSearchParams({input:identity,resource:id});
const selected=requestedTopologyResource();
location.hash+='&input='+identity;
const duplicate=requestedTopologyResource();
workspaceEndpoints.clear();updateWorkspaceNodeActions();
console.log(JSON.stringify({links,selected,duplicate,cleared:!actions.children.length,
  offset:restored.offsets.network_graph.get(id)}));
''')
    assert observed['offset'] == {'x': 4, 'y': 0}
    assert observed['selected'] == RESOURCE and observed['duplicate'] is None and observed['cleared']
    for url, role in zip(observed['links'], ('source', 'destination'), strict=True):
        assert urlsplit(url).path == '/'
        assert parse_qs(urlsplit(url).fragment) == {'view': ['packet-trace'], 'input': [IDENTITY], 'resource': [RESOURCE], 'role': [role]}


def test_workspace_job_result_opens_original_evidence_and_clears_after_replacement(workspace):
    params = payload(workspace, destination_port=5432)
    with local_app() as (post, base):
        body = {**base, 'params': {key: params[key] for key in base['params']}}
        status, job = post('start', body)
        assert status == 202
        deadline = monotonic() + 8
        while monotonic() < deadline:
            status, answer = post('status', job)
            if status != 202:
                break
            sleep(.02)
        assert status == 200 and answer['state'] == 'completed'
    result = answer['result']
    assert result['view']['request']['first_stop'] == 'REQ04'
    context = workspace_context(workspace)
    resource = context['endpoints'][0]['resource']
    fragment = '#' + urlencode(dict(input=context['input_identity'], resource=resource, role='source'))
    observed = workspace_script(context, fragment, f'''
let focused=false;
get('raw-summary').focus=()=>{{focused=true;}};
showResult({json.dumps(result)});
const original=get('result').children.find(child=>child.textContent==='원본 근거 보기');
original.click();
function links(node){{return typeof node==='string'?[]:[...(node.href?[node.href]:[]),...node.children.flatMap(links)];}}
const viewed={{opened:get('raw-panel').open,focused,raw:JSON.parse(get('raw').textContent),posts,
  url:get('topology-return').href, targets:links(get('result'))}};
applyContext({{...context,input_identity:'sha256-files-v1:'+'c'.repeat(64)}},'입력이 교체되었습니다.');
console.log(JSON.stringify({{viewed,cleared:get('raw-panel').hidden&&!get('raw').textContent&&!exported,
  href:get('topology-return').href}}));
''')
    assert observed['viewed']['opened'] and observed['viewed']['focused']
    assert observed['viewed']['raw'] == result['result']
    assert observed['viewed']['posts'] == 0
    assert parse_qs(urlsplit(observed['viewed']['url']).fragment)['resource'] == [resource]
    assert any(parse_qs(urlsplit(link).fragment)['resource'] == ['aws_subnet.b']
               for link in observed['viewed']['targets'])
    assert observed['cleared'] and observed['href'] == '/'
