"""Layout persistence: identity-scoped and presentation-only."""
import json
import subprocess
from pathlib import Path

HTML=Path('frontend/static/topology_viewer.html').read_text()
JS=HTML[HTML.index('const LAYOUT_VERSION='):HTML.index('const layoutKey=')]
PRE='''const identity='sha256-aws-v1:'+ 'a'.repeat(64);
const g={input_identity:identity,network_graph:{nodes:[{id:'v',resource_type:'vpc'},{id:'s',resource_type:'subnet'},{id:'n',resource_type:'instance'}]},reference_graph:{nodes:[{id:'n',resource_type:'instance'}]}};
const offsets={network_graph:new Map([['n',{x:20,y:-15}]]),reference_graph:new Map([['n',{x:-12,y:14}]])};
const raw=encodeSavedLayout(g,offsets,new Set(['v','s']));
function rejects(fn){try{fn();return false;}catch(e){return true;}}
'''

def run(code):
    return json.loads(subprocess.check_output(['node','-e',JS+'\n'+PRE+'\n'+code],text=True,timeout=10))

def test_layout_roundtrip_both_views_and_nested_folds():
    assert run('const d=decodeSavedLayout(raw,g);console.log(JSON.stringify([Object.fromEntries(d.offsets.network_graph),Object.fromEntries(d.offsets.reference_graph),[...d.collapsed]]));')==[{'n':{'x':20,'y':-15}},{'n':{'x':-12,'y':14}},['v','s']]

def test_input_keys_and_missing_identity():
    assert run("console.log(JSON.stringify([layoutStorageKey(identity)!==layoutStorageKey('sha256-plan-v1:'+ 'a'.repeat(64)),layoutStorageKey(null),layoutStorageKey('bad'),rejects(()=>decodeSavedLayout(raw,{...g,input_identity:'sha256-aws-v1:'+'b'.repeat(64)}))]));")==[True,None,None,True]

def test_layout_schema_and_unknown_ids_rejected():
    assert run("console.log(JSON.stringify([d=>d.version=2,d=>d.collapsed.push('n'),d=>d.collapsed.push('v'),d=>d.offsets.network_graph.push(['bad',0,0]),d=>d.offsets.network_graph.push(['n',0,0])].map(change=>{const d=JSON.parse(raw);change(d);return rejects(()=>decodeSavedLayout(JSON.stringify(d),g));})));" )==[True]*5

def test_layout_nonfinite_fractional_and_excessive_coordinates_rejected():
    assert run("console.log(JSON.stringify([null,1.5,1000001,'2'].map(v=>{const d=JSON.parse(raw);d.offsets.network_graph[0][1]=v;return rejects(()=>decodeSavedLayout(JSON.stringify(d),g));})));" )==[True]*4

def test_layout_size_and_bad_json_rejected():
    assert run("console.log(JSON.stringify([rejects(()=>decodeSavedLayout('x'.repeat(LAYOUT_LIMIT+1),g)),rejects(()=>decodeSavedLayout('{bad',g))]));")==[True,True]

def test_storage_wiring_scoped_clear_and_revalidation():
    assert 'localStorage.setItem(layoutKey,encodeSavedLayout' in HTML
    assert 'localStorage.removeItem(layoutKey)' in HTML and 'localStorage.clear()' not in HTML
    assert 'const saved=decodeSavedLayout(raw,GRAPHS)' in HTML
    assert 'if(validManualPlacement(base,next,g.regions,g.obstacles,g.bounds))placeNode(element,next);else layoutRejected++;' in HTML
    assert 'restoreLayout(true);render()' in HTML


# G5e.2p1: S3 same-tab history restores only bounded presentation settings.
HISTORY_JS=HTML.split('// S3_VIEW_HISTORY_BEGIN\n',1)[1].split('// S3_VIEW_HISTORY_END',1)[0]
HISTORY_PRE="""const MIN_ZOOM=.2,MAX_ZOOM=2.25,LAYOUT_MODES=['network_graph','reference_graph'];
const a='sha256-aws-v2:'+'a'.repeat(64),b='sha256-aws-v2:'+'b'.repeat(64);
function layoutStorageKey(x){return /^sha256-aws-v2:[0-9a-f]{64}$/.test(x)?x:null;}
const v=s3ViewHistory(a,'network_graph',1.2,false,25,40);
const state={cloudpathS3View:v};
"""
def history_run(code):
    return json.loads(subprocess.check_output(['node','-e',HISTORY_PRE+HISTORY_JS+'\n'+code],text=True,timeout=10))


def test_s3_history_exact_view_state_roundtrip():
    assert history_run("console.log(JSON.stringify(readS3ViewHistory(state,a,'back_forward')))")==dict(version=1,identity='sha256-aws-v2:'+'a'*64,mode='network_graph',zoom=1.2,hover=False,left=25,top=40)


def test_s3_history_rejects_fresh_navigation_reload_and_changed_input():
    assert history_run("console.log(JSON.stringify([readS3ViewHistory(state,a,'navigate'),readS3ViewHistory(state,a,'reload'),readS3ViewHistory(state,b,'back_forward'),readS3ViewHistory(null,a,'back_forward')]))")==[None]*4


def test_s3_history_rejects_invalid_or_extra_fields():
    assert history_run("console.log(JSON.stringify([{zoom:0},{zoom:9},{zoom:NaN},{hover:'false'},{mode:'bad'},{left:-1},{top:1000001},{version:2},{token:'x'}].map(p=>readS3ViewHistory({cloudpathS3View:{...v,...p}},a,'back_forward'))))")==[None]*9


def test_s3_history_capture_restore_uses_actual_zoom_and_no_extra_storage():
    code="""let mode='network_graph',zoom=1.2,renderCount=0,writeCount=0;
const GRAPHS={input_identity:a},resourceHoverToggle={checked:false},viewport={scrollLeft:25,scrollTop:40};
const history={state:null,replaceState(s){this.state=s;writeCount++;}},performance={getEntriesByType(){return [{type:'back_forward'}];}};
function render(){renderCount++;}function setZoom(z){zoom=z;}
const event={button:0};captureS3View({...event,ctrlKey:true});captureS3View(event);
zoom=.4;resourceHoverToggle.checked=true;viewport.scrollLeft=0;viewport.scrollTop=0;restoreS3View();
console.log(JSON.stringify([zoom,resourceHoverToggle.checked,viewport.scrollLeft,viewport.scrollTop,writeCount,renderCount,Object.keys(history.state.cloudpathS3View).sort()]));"""
    assert history_run(code)==[1.2,False,25,40,1,0,['hover','identity','left','mode','top','version','zoom']]
    assert 'restoreS3View();' in HTML and "addEventListener('click',captureS3View)" in HTML
