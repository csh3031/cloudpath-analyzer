"""Exercise upload interruption through the actual viewer event handlers."""

import pytest

from test_h3_h4_rc38_h_review import TOPOLOGY, UPLOAD
from test_h3_h4_topology_plan_layout import run_js


LIVE_SCOPE = TOPOLOGY.split('    let liveBusy=false;', 1)[1].split("    $('live-scope').addEventListener", 1)[0]


def check_upload(case):
    harness = r"""
const nodes=new Map(), handlers=new Map(), calls=[], navigations=[];
const $=id=>{
  if(!nodes.has(id))nodes.set(id,{dataset:{},disabled:false,setAttribute(){},
    addEventListener:(type,fn)=>handlers.set(id+type,fn)});
  return nodes.get(id);
};
const document={body:{dataset:{}},addEventListener(){}},window={addEventListener(){}};
const location={replace:path=>navigations.push(path)};
const confirm=()=>true;
const original={input_identity:'original',token:'first-token',endpoints:[{},{}]};
let liveContext=original,liveResult={},hidden=false,failures=[];
let liveBusy=caseName==='original_analysis_finished'||caseName==='original_analysis_pending';
$('live-run').disabled=liveBusy;
$('upload-files').files=[{name:'main.tf',size:1,arrayBuffer:async()=>new Uint8Array([65]).buffer}];
function hidePreviousConfiguration(){hidden=true;}
function showUploadFailure(_files,message){failures.push(message);}
const schedule=globalThis.setTimeout;
const setTimeout=(action,ms)=>schedule(action,caseName==='start_timeout'&&ms===75000?0:ms);
const json=(status,data)=>({ok:status<400,status,json:async()=>data});
async function fetch(path,options){
  calls.push(path);
  if(path==='/api/context'){
    if(caseName==='offline')throw Error('offline');
    let current=original;
    if(caseName==='changed_input')current={input_identity:'new',token:'new-token'};
    if(caseName==='changed_token')current={...original,token:'new-token'};
    return json(200,current);
  }
  if(options.headers['X-CloudPath-Token']!=='first-token'||!(options.signal instanceof AbortSignal))
    throw Error('Missing request binding or deadline');
  switch(path.split('/').at(-1)){
    case 'start':
      if(caseName==='start_timeout')return new Promise((_,reject)=>{
        options.signal.addEventListener('abort',()=>reject(Error('aborted')),{once:true});
      });
      return json(202,{job_id:'job'});
    case 'status':return json(200,{state:'ready'});
    case 'commit':
      if(!$('live-run').disabled||!$('live-save').disabled)throw Error('Previous actions remained active');
      if(caseName==='original_analysis_finished'){liveBusy=false;syncLiveScope();}
      throw Error('response lost');
    case 'cancel':
      if(caseName==='offline')throw Error('offline');
      return json(caseName.startsWith('original')?200:403,{});
    default:throw Error('Unexpected request');
  }
}
"""
    action = r"""
(async()=>{
  await handlers.get('upload-formsubmit')({preventDefault(){}});
  await new Promise(resolve=>setImmediate(resolve));
  console.log(JSON.stringify({calls,navigations,hidden,kept:!!liveContext&&!!liveResult,
    locked:$('upload-run').disabled,oldControls:[$('live-run').disabled,$('live-save').disabled],
    status:$('upload-status').textContent,failures}));
})().catch(error=>{console.error(error);process.exitCode=1;});
"""
    return run_js(f'const caseName={case!r};' + harness + LIVE_SCOPE + UPLOAD + action)


@pytest.mark.parametrize('case', ['changed_input', 'changed_token', 'original', 'offline', 'start_timeout'])
def test_upload_interruption_reconciles_without_retrying_commit(case):
    result = check_upload(case)
    start = '/api/upload/start'
    if case == 'start_timeout':
        assert result['calls'] == [start, '/api/context']
        assert result['failures'] == ['구성 준비 응답의 대기 시간이 지났습니다.']
    else:
        assert result['calls'] == [start, '/api/upload/status', '/api/upload/commit',
                                   '/api/upload/cancel', '/api/context']
        assert result['failures'] == []
        if case == 'original':
            assert '기존 구성이 유지된 것을 확인' in result['status']
        elif case == 'offline':
            assert '적용 결과를 확인하지 못했습니다' in result['status']
        else:
            assert '현재 구조도를 다시 불러옵니다' in result['status']
    reload_needed = case in ('changed_input', 'changed_token')
    locked = reload_needed or case == 'offline'
    assert result['navigations'] == (['/'] if reload_needed else [])
    assert result['hidden'] == result['locked'] == locked
    assert result['kept'] is not locked
    assert result['oldControls'] == [locked, locked]
