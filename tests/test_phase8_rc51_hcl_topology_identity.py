"""Keep layout and trace matching aligned with HCL upload fingerprints."""
import base64
import json
from pathlib import Path

import pytest

from scripts.serve_cloudpath import load_web_app
from test_h3_h4_topology_plan_layout import CODEC, OVERLAY, run_js
from test_upload_snapshot import _zip_entry
from test_web_analysis import payload


@pytest.mark.parametrize('mode', ['project', 'variables'])
def test_hcl_upload_drives_layout_and_trace(mode):
    sample = Path('samples/terraform/session_demo.tf').read_bytes()
    if mode == 'project':
        files = [_zip_entry([
            ('main.tf', b'module "network" { source = "./modules/network" }'),
            ('modules/network/main.tf', sample),
        ])]
        app = load_web_app(files, root='.')
        assert app.identity.startswith('sha256-hcl-project-v1:')
    else:
        files = [
            {'name': name, 'content_base64': base64.b64encode(content).decode('ascii')}
            for name, content in [
                ('main.tf', sample.replace(b'private_ip = "10.0.1.10"', b'private_ip = var.source_ip')),
                ('variables.tf', b'variable "source_ip" { default = "10.0.1.10" }'),
            ]
        ]
        app = load_web_app(files)
        assert app.identity.startswith('sha256-hcl-root-v2:')
    report = app.analyze(payload(app))
    assert report['predicted_connectivity'] == 'REACHABLE'
    graph = json.loads(app.html.decode().split('id="graph-data">', 1)[1].split('</script>', 1)[0])
    assert graph['input_identity'] == app.identity
    script = f'const GRAPHS={json.dumps(graph)};const result={json.dumps(report)};'
    output = run_js(script + CODEC + OVERLAY + """
const source=result.scenario.source_resource;
const offsets={network_graph:new Map([[source,{x:4,y:0}]]),reference_graph:new Map()};
const saved=encodeSavedLayout(GRAPHS,offsets,new Set([result.scenario.source_subnet]));
const restored=decodeSavedLayout(saved,GRAPHS);
const other={...GRAPHS,input_identity:GRAPHS.input_identity.slice(0,-64)+'f'.repeat(64)};
let refused=false;
try{decodeSavedLayout(saved,other);}catch(_){refused=true;}
console.log(JSON.stringify({key:layoutStorageKey(GRAPHS.input_identity),overlay:overlayCompatibility(result),
  offset:restored.offsets.network_graph.get(source),fold:restored.collapsed.has(result.scenario.source_subnet),
  mismatch:!!overlayCompatibility({...result,input_identity:other.input_identity}),refused}));
""")
    assert output == {
        'key': 'cloudpath:layout:v1:' + app.identity, 'overlay': '', 'offset': {'x': 4, 'y': 0},
        'fold': True, 'mismatch': True, 'refused': True,
    }


@pytest.mark.parametrize('identity', ['sha256-hcl-project-v2:' + 'a' * 64, 'sha256-hcl-root-v2:' + 'a' * 63])
def test_layout_does_not_accept_an_unknown_or_malformed_hcl_identity(identity):
    output = run_js(CODEC + f'console.log(JSON.stringify(layoutStorageKey({json.dumps(identity)})));')
    assert output is None
