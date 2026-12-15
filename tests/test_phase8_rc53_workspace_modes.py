"""Keep Workspace mode discovery aligned with the existing server contract."""
import base64
import json
from pathlib import Path

import pytest

from backend.iac.path_workspace import MODES, workspace_context
from scripts.serve_cloudpath import load_web_app
from test_aws_peering_web import entry
from test_h3_h4_topology_plan_layout import run_js
from test_plan_session import app, fixture


@pytest.mark.parametrize('source', ['hcl', 'plan', 'inventory'])
def test_workspace_groups_keep_available_mode_ids_labels_and_default(source):
    if source == 'hcl':
        file = Path('samples/terraform/session_demo.tf')
        analyzer = load_web_app([{
            'name': file.name, 'content_base64': base64.b64encode(file.read_bytes()).decode('ascii'),
        }])
    elif source == 'plan':
        analyzer = app(fixture())
    else:
        analyzer = load_web_app([entry('peering_source.json')])
    modes = workspace_context(analyzer)['modes']
    template = Path('frontend/static/path_workspace.html').read_text()
    body = template.split('const scenarioGroups=', 1)[1].split('function applyContext', 1)[0]
    javascript = """
const tracePanel=null;
const select={children:[],replaceChildren(...children){this.children=children;}};
function get(){return select;}
function node(){return {children:[],append(item){this.children.push(item);}};}
function entry(value,label){return {value,label};}
"""
    javascript += 'const scenarioGroups=' + body
    javascript += f'populateModes({json.dumps(modes,ensure_ascii=False)});'
    javascript += "console.log(JSON.stringify({first:select.value,groups:select.children}));"
    actual = run_js(javascript)
    assert actual['first'] == next(iter(modes))
    assert len(actual['groups']) == len({group['label'] for group in actual['groups']})
    flattened = [option for group in actual['groups'] for option in group['children']]
    assert len(flattened) == len(modes)
    assert {option['value']: option['label'] for option in flattened} == {
        key: MODES[key]['label'] for key in modes
    }
    labels = {option['value']: group['label'] for group in actual['groups'] for option in group['children']}
    assert labels['peering'] == labels['tgw'] == 'VPC 간 연결'
    assert labels['s3_policy'] == 'Endpoint·S3'
    assert '기타 분석' not in labels.values()
