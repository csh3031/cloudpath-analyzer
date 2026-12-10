"""Packet Trace exports recheck the active input and session at the time of save."""
import json
from pathlib import Path
import pytest

from test_h3_h4_topology_plan_layout import run_js

SOURCE=Path('frontend/static/topology_viewer.html').read_text()
GUARD=SOURCE[SOURCE.index('    async function canPublishLiveResult('):SOURCE.index("    $('upload-form').addEventListener('submit'")]
SAVE=SOURCE.split('// LIVE_SAVE_CONTEXT_BEGIN',1)[1].split('// LIVE_SAVE_CONTEXT_END',1)[0]


@pytest.mark.parametrize('case,expected', [
    ('valid',(1,1,False,False)), ('different_input',(1,0,True,True)), ('new_token',(1,0,True,True)),
    ('form_changed',(1,0,False,True)), ('busy_twice',(1,1,False,False)), ('offline',(1,0,False,False)),
])
def test_export_rechecks_context_and_ignores_old_results(case,expected):
    script=r"""
const nodes=new Map();
const $=key=>{
  if(!nodes.has(key))nodes.set(key,{disabled:false,textContent:'',addEventListener(){}});
  return nodes.get(key);
};
let liveContext={input_identity:'id1',token:'token1'},liveResult={input_identity:'id1'};
let uploadAttempt=null, downloads=0,calls=0,stale=false;
const el=()=>({click(){downloads++;}});
const isEgressResult=()=>false;
global.URL={createObjectURL(){return 'blob:test';},revokeObjectURL(){}};
const setTimeout=fn=>fn();
function markStaleConfiguration(){stale=true;liveContext=null;liveResult=null;$('live-save').disabled=true;}
function withUploadDeadline(_ms,fn){return fn(new AbortController().signal);}
async function fetch(){
  calls++;
  await Promise.resolve();
  if(caseName==='offline')throw Error('offline');
  if(caseName==='form_changed')liveResult=null;
  return {ok:true,json:async()=>({input_identity:caseName==='different_input'?'id2':'id1',
                                  token:caseName==='new_token'?'token2':'token1'})};
}
"""
    execute=r"""
(async()=>{
 const started=saveCurrentLiveResult();
 if(caseName==='busy_twice') await saveCurrentLiveResult();
 await started;
 console.log(JSON.stringify({evidence:[calls,downloads,stale,$('live-save').disabled],notice:$('live-result-notice').textContent}));
})().catch(err=>{console.error(err);process.exitCode=1;});
"""
    observed=run_js(f'const caseName={json.dumps(case)};'+script+GUARD+SAVE+execute)
    assert tuple(observed['evidence'])==expected
    assert ('다시 시도' in observed['notice']) == (case=='offline')
