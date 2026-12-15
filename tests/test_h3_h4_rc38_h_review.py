"""RC38 input replacement races, bounded compatibility path, and visible diagnosis."""

from pathlib import Path

import pytest

from backend.iac import workspace_jobs
from test_h3_h4_rc15_workspace_jobs import local_app
from test_h3_h4_topology_plan_layout import run_js


TOPOLOGY = Path('frontend/static/topology_viewer.html').read_text(encoding='utf-8')
UPLOAD = TOPOLOGY.split("// UPLOAD_ERROR_STATE_END", 1)[1].split('let inputRevision', 1)[0]
WORKSPACE = Path('frontend/static/path_workspace.html').read_text(encoding='utf-8')
CHECK_TABLE = WORKSPACE[WORKSPACE.index('function checkTable('):WORKSPACE.index('function showResult(')]


@pytest.mark.parametrize('reply,expected', [
    (200, {'locked': True, 'stale': False, 'failed': False, 'navigations': ['/'], 'kept': False}),
    (403, {'locked': True, 'stale': True, 'failed': False, 'navigations': [], 'kept': False}),
    (400, {'locked': False, 'stale': False, 'failed': True, 'navigations': [], 'kept': True}),
])
def test_configuration_replacement_cannot_reopen_obsolete_view(reply, expected):
    code = r"""
const nodes=new Map(), listeners=new Map(), navigations=[];
const $=id=>{
  if(!nodes.has(id))nodes.set(id,{dataset:{},setAttribute(){},addEventListener:(name,fn)=>listeners.set(id+name,fn)});
  return nodes.get(id);
};
const document={body:{dataset:{}},addEventListener(){}};
const window={addEventListener(){}};
const location={replace:path=>navigations.push(path)};
const confirm=()=>true;
let liveContext={input_identity:'prior',token:'prior-token'},liveResult={};
let deliverOldContext,finishUpload,stale=false,failed=false,reads=0;
$('upload-files').files=[{name:'main.tf',size:1,arrayBuffer:async()=>new Uint8Array([65]).buffer}];
function hidePreviousConfiguration(){stale=true;}
function showUploadFailure(){failed=true;}
function fetch(path,options){
  if(path==='/api/context'){
    reads++;
    if(reads===1)return new Promise(resolve=>deliverOldContext=resolve);
    return Promise.resolve({ok:true,json:async()=>({input_identity:'prior',token:'prior-token'})});
  }
  if(path==='/api/upload/status')return Promise.resolve({status:200,json:async()=>({state:'ready'})});
  if(path==='/api/upload/commit')return Promise.resolve({status:200});
  if(path!=='/api/upload/start'||options.headers['X-CloudPath-Token']!=='prior-token'||
     JSON.parse(options.body).input_identity!=='prior')throw Error('Wrong upload binding');
  return new Promise(resolve=>finishUpload=resolve);
}
"""
    actions = r"""
(async()=>{
  const oldCheck=checkCurrentConfiguration();
  const upload=listeners.get('upload-formsubmit')({preventDefault(){}});
  await new Promise(resolve=>setImmediate(resolve));
  if(!finishUpload)throw Error('Missing bound upload');
  deliverOldContext({ok:true,json:async()=>({input_identity:'other',token:'after-snapshot'})});
  await oldCheck;
  finishUpload({status:reply===200?202:reply,json:async()=>reply===200?{job_id:'example'}:{error:'Invalid document'}});
  await upload;
  await new Promise(resolve=>setImmediate(resolve));
  console.log(JSON.stringify({locked:$('upload-run').disabled,stale,failed,navigations,kept:!!liveContext}));
})().catch(error=>{console.error(error);process.exitCode=1;});
"""
    assert run_js(code + f'const reply={reply};' + UPLOAD + actions) == expected


def test_compatibility_workspace_returns_unwrapped_result_and_releases_slot():
    with local_app() as (post, body):
        status, result = post('', body)
        assert status == 200
        assert result['view']['connectivity_status'] == 'REACHABLE'
        assert result['scenario']['input_identity'] == body['input_identity']
        assert post('start', body)[0] == 202


def test_compatibility_workspace_respects_existing_job_slot():
    with local_app() as (post, body):
        status, ticket = post('start', body)
        assert status == 202
        assert post('', body)[0] == 409
        assert post('cancel', ticket) == (200, {'state': 'cancelled'})


def test_compatibility_workspace_expires_and_releases_slot(monkeypatch):
    monkeypatch.setattr(workspace_jobs, 'TIME_LIMIT', 0)
    with local_app() as (post, body):
        status, result = post('', body)
        assert status == 504
        assert '제한 시간' in result['error']
        assert post('start', body)[0] == 202


@pytest.mark.parametrize('kind,expected', [
    ('registered', '라우트 · 유효한 반환 라우트가 없습니다.'),
    ('unregistered', '라우트 · 등록되지 않은 근거 코드: UNREGISTERED'),
    ('independent', '라우트'),
])
def test_first_stop_shows_only_the_matching_path_cause(kind, expected):
    setup = r"""
function node(_tag,text){return {text,children:[],append(...children){this.children.push(...children);}};}
function badge(){return node('span');}
function label(value){return value;}
function stage(value){return value==='ROUTE_LOOKUP'?'라우트':value;}
const context={labels:{MISSING_RETURN:'유효한 반환 라우트가 없습니다.'}};
"""
    code = r"""
const view=node('div');
const independent={id:'INDEPENDENT',stage:'ROUTE_LOOKUP',status:'BLOCKED',evaluation_mode:'INDEPENDENT_CHECK',reason:'WRONG_PATH'};
const predicted={id:'RET01',stage:'ROUTE_LOOKUP',status:'UNKNOWN',evaluation_mode:'CONDITIONAL',
                 reason:kind==='registered'?'MISSING_RETURN':'UNREGISTERED'};
checkTable(view,{status:'UNKNOWN',first_stop:kind==='independent'?'ROUTE_LOOKUP':'RET01',
                 checks:kind==='independent'?[independent]:[independent,predicted]},'응답');
console.log(JSON.stringify(view.children[1].text));
"""
    prefix = f'const kind={kind!r};'
    assert run_js(setup + prefix + CHECK_TABLE + code) == '최초 차단·미확정: ' + expected
