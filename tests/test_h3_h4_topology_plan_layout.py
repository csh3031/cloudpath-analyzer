"""Current Plan fingerprint, shared layout editing, and superseded web input."""
import json
from pathlib import Path
import subprocess

import pytest

from test_plan_session import app, fixture
from test_web_analysis import payload


HTML = Path('frontend/static/topology_viewer.html').read_text(encoding='utf-8')
CODEC = HTML[HTML.index('const LAYOUT_VERSION='):HTML.index('const layoutKey=')]
OVERLAY = HTML[HTML.index('function overlayCompatibility('):HTML.index('function clearOverlay(')]
EDIT = HTML[HTML.index('function commitPlacement('):HTML.index('function render() {', HTML.index('function commitPlacement('))]
RESTORE = HTML[HTML.index('function applyManualOffsets('):HTML.index('function rerouteAfterPlacement(')]
REFRESH = HTML[HTML.index('function markStaleConfiguration('):HTML.index("    $('upload-reload').addEventListener")]


def run_js(code):
    result = subprocess.run(['node', '-e', code], capture_output=True, check=True, text=True, timeout=10)
    return json.loads(result.stdout)


def test_plan_v2_uses_bound_layout_and_native_analysis_overlay():
    analyzer = app(fixture())
    result = analyzer.analyze(payload(analyzer))
    network = {result['scenario'][k] for k in ('source_resource', 'destination_resource', 'source_subnet')}
    for path in (result['forwarding'], result['session_trace']['response']['forwarding']):
        network.update(hop['resource'] for hop in path['hops'])
    graph = dict(input_identity=analyzer.identity,
                 network_graph={'nodes': [{'id': item} for item in sorted(network)]},
                 reference_graph={'nodes': [{'id': 'aws_instance.a'}]})
    code = f'const GRAPHS={json.dumps(graph)}; const result={json.dumps(result)};'
    action = """
const offsets={network_graph:new Map(), reference_graph:new Map([['aws_instance.a',{x:12,y:0}]])};
const saved=encodeSavedLayout(GRAPHS,offsets,new Set());
const restored=decodeSavedLayout(saved,GRAPHS);
let refused=false;
try{decodeSavedLayout(saved,{...GRAPHS,input_identity:'sha256-plan-v2:'+'b'.repeat(64)});}catch(_){refused=true;}
console.log(JSON.stringify({
  label:iacInputKind(GRAPHS.input_identity),
  layout:restored.offsets.reference_graph.get('aws_instance.a'),
  overlay:overlayCompatibility(result),
  wrongInputs:[
    refused,
    !!overlayCompatibility({...result,input_identity:'sha256-plan-v2:'+'b'.repeat(64)}),
    !!overlayCompatibility({...result,input_identity:result.input_identity.replace('-v2','-v1')}),
    !!overlayCompatibility({...result,session_trace:{...result.session_trace,scope_supported:false}}),
    !!overlayCompatibility({...result,forwarding:{hops:[{resource:'unmapped'}]}}),
  ],
}));
"""
    assert run_js(code + CODEC + OVERLAY + action) == {
        'label': 'PLAN', 'layout': {'x': 12, 'y': 0}, 'overlay': '',
        'wrongInputs': [True] * 5,
    }


def test_keyboard_edit_updates_only_the_selected_mode_and_reroutes_once():
    stubs = """
const ids={'node-drag-mode':{checked:true},'node-drag-status':{}};
const document={getElementById:id=>ids[id]};
const offsets=new Map(), manualOffsets={network_graph:offsets,reference_graph:new Map()};
let nodeDrag=null,mode='network_graph', reroutes=0, warnings=0;
const origin={x:20,y:20,w:10,h:10};let position=origin;
const callbacks={};
const node={dataset:{id:'instance'},addEventListener:(name,fn)=>callbacks[name]=fn};
function hideTraceTooltip(){}
function autoBox(){return origin;}
function domBox(){return position;}
function manualGeometry(){return {regions:[],obstacles:[],bounds:{}};}
function validManualPlacement(base,next){return next.x<=30&&next.x>=20;}
function placeNode(_,next){position=next;}
function rerouteAfterPlacement(){reroutes++;}
function reportLayout(){warnings++;}
"""
    actions = """
attachNodeDrag(node);
let stopped=0;
function key(key,flags={}){callbacks.keydown({key,...flags,preventDefault(){stopped++;}});}
key('ArrowLeft');                         // Crossing the region boundary is refused.
key('ArrowRight');                        // Increment a valid placement.
const accepted=offsets.get('instance');
key('ArrowRight',{shiftKey:true});        // Larger step crosses the same boundary.
const unchanged=offsets.get('instance');
key('ArrowRight',{altKey:true});          // Browser modifier bypasses placement.
ids['node-drag-mode'].checked=false;
key('ArrowRight');
ids['node-drag-mode'].checked=true;
key('ArrowLeft');                         // Returning to automatic placement clears its offset.
console.log(JSON.stringify({accepted,unchanged,position,stopped,reroutes,warnings,
                            offsets:offsets.size,reference:manualOffsets.reference_graph.size}));
"""
    assert run_js(stubs + EDIT + actions) == {
        'accepted': {'x': 4, 'y': 0}, 'unchanged': {'x': 4, 'y': 0},
        'position': {'x': 20, 'y': 20, 'w': 10, 'h': 10},
        'stopped': 4, 'reroutes': 2, 'warnings': 2, 'offsets': 0, 'reference': 0,
    }


def test_layout_restore_validates_all_final_positions_before_using_fallback():
    stubs = """
const autoPositions={b:20,a:50};
const nodes=Object.keys(autoPositions).map(id=>({dataset:{id},x:autoPositions[id]}));
const nodeLayer={querySelectorAll:()=>nodes};
const mode='network_graph';
const offsets=new Map([['b',{x:30,y:0}],['a',{x:30,y:0}]]);
const manualOffsets={network_graph:offsets};
let layoutRejected=0;
function autoBox(element){return {x:autoPositions[element.dataset.id],y:0};}
function placeNode(element,box){element.x=box.x;}
function manualGeometry(element){return {obstacles:nodes.filter(node=>node!==element)};}
function validManualPlacement(_,next,regions,obstacles){return next.x<=100&&obstacles.every(node=>Math.abs(node.x-next.x)>=20);}
"""
    actions = """
applyManualOffsets();
const coordinated=[...nodes.map(node=>node.x),layoutRejected];
offsets.set('a',{x:70,y:0});
applyManualOffsets();
const invalid=[...nodes.map(node=>node.x),layoutRejected];
console.log(JSON.stringify({coordinated,invalid}));
"""
    assert run_js(stubs + RESTORE + actions) == {
        'coordinated': [50, 80, 0], 'invalid': [20, 50, 2],
    }


@pytest.mark.parametrize('change', ['same', 'input', 'token'])
def test_reopening_checks_local_configuration_and_locks_only_superseded_view(change):
    stubs = """
const nodes=new Map();
const $=id=>{if(!nodes.has(id))nodes.set(id,{dataset:{},setAttribute(k,v){this[k]=v;}});return nodes.get(id);};
let liveContext={token:'original-session',input_identity:'original-input'},liveResult={},hidden=0,requests=0;
const document={addEventListener(){}};
const window={addEventListener(){}};
function hidePreviousConfiguration(){hidden++;}
async function fetch(path,request){
  if(path!=='/api/context'||request.cache!=='no-store')throw Error('Unexpected request');
  requests++;
  return {ok:true,json:async()=>context};
}
"""
    action = """
Promise.all([checkCurrentConfiguration(),checkCurrentConfiguration()]).then(()=>{
  console.log(JSON.stringify({requests,hidden,kept:!!liveContext&&!!liveResult,
    locked:['upload-run','live-run','live-save'].every(id=>$(id).disabled),
    status:$('upload-status').textContent||''}));
});
"""
    context = {'input_identity': 'new-input' if change == 'input' else 'original-input',
               'token': 'new-session' if change == 'token' else 'original-session'}
    result = run_js(stubs + 'const context=' + json.dumps(context) + ';' + REFRESH + action)
    assert result['requests'] == 1
    assert result['kept'] == (change == 'same')
    assert result['locked'] == (change != 'same')
    assert result['hidden'] == int(change != 'same')
    assert ('다시 불러오세요' in result['status']) == (change != 'same')
    assert context['token'] not in result['status']
