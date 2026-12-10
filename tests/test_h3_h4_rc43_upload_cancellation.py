"""Upload preparation, explicit commit, and browser cancellation."""

import json
from time import monotonic, sleep

import pytest

from backend.iac import workspace_jobs
from test_h3_h4_rc38_h_review import UPLOAD
from test_h3_h4_rc42_upload_limits import configuration, loopback, workspace
from test_h3_h4_topology_plan_layout import run_js


def ready(post, job, token):
    deadline = monotonic() + 5
    while monotonic() < deadline:
        status, result = post('/api/upload/status', job, token)
        if status != 202:
            assert (status, result) == (200, {'state': 'ready'})
            return
        sleep(.02)
    pytest.fail('Upload did not become ready')


def begin(post, app):
    status, job = post('/api/upload/start', configuration(app), app.token)
    assert status == 202 and set(job) == {'job_id'}
    return job


def test_status_keeps_snapshot_until_authenticated_commit(workspace):
    with loopback(workspace) as (get, post):
        old = get('/')
        job = begin(post, workspace)
        ready(post, job, workspace.token)
        ready(post, job, workspace.token)
        assert get('/') == old and json.loads(get('/api/context')) == workspace.context()
        assert post('/api/upload/commit', job, 'wrong')[0] == 403
        status, result = post('/api/upload/commit', job, workspace.token)
        assert status == 200 and result == json.loads(get('/api/context'))
        assert result['token'] != workspace.token and result['input_identity'].encode() in get('/')
        assert post('/api/upload/commit', job, result['token'])[0] == 404


@pytest.mark.parametrize('wait_for_ready', [False, True])
def test_cancel_retires_ticket_without_committing(workspace, wait_for_ready):
    with loopback(workspace) as (get, post):
        old = get('/')
        job = begin(post, workspace)
        if wait_for_ready:
            ready(post, job, workspace.token)
        assert post('/api/upload/cancel', job, workspace.token) == (200, {'state': 'cancelled'})
        assert post('/api/upload/commit', job, workspace.token)[0] == 404
        assert get('/') == old and json.loads(get('/api/context')) == workspace.context()
        next_job = begin(post, workspace)
        assert next_job != job
        assert post('/api/upload/cancel', job, workspace.token)[0] == 404
        ready(post, next_job, workspace.token)


def test_malformed_ticket_and_conflicting_upload_keep_original(workspace):
    with loopback(workspace) as (get, post):
        job = begin(post, workspace)
        assert post('/api/upload/status', [], workspace.token)[0] == 400
        assert post('/api/upload/commit', {'job_id': 'wrong'}, workspace.token)[0] == 404
        assert post('/api/upload', configuration(workspace), workspace.token)[0] == 409
        assert json.loads(get('/api/context')) == workspace.context()
        assert post('/api/upload/cancel', job, workspace.token)[0] == 200


def test_expiry_prevents_later_commit(monkeypatch, workspace):
    monkeypatch.setattr(workspace_jobs, 'TIME_LIMIT', 0)
    with loopback(workspace) as (get, post):
        job = begin(post, workspace)
        assert post('/api/upload/commit', job, workspace.token)[0] == 404
        assert json.loads(get('/api/context')) == workspace.context()


@pytest.mark.parametrize('step', ['start', 'status'])
def test_browser_cancel_pending_response_never_commits(step):
    harness = r"""
const nodes=new Map(), handlers=new Map(), posts=[];
const $=id=>{
  if(!nodes.has(id))nodes.set(id,{dataset:{},addEventListener:(type,fn)=>handlers.set(id+type,fn)});
  return nodes.get(id);
};
const document={body:{dataset:{}},addEventListener(){}},window={addEventListener(){}};
const location={replace(){throw Error('Unexpected navigation');}};
const confirm=()=>true;
let liveContext={input_identity:'original',token:'token'},liveResult={};
const selected={name:'main.tf',size:1,arrayBuffer:async()=>new Uint8Array([65]).buffer};
$('upload-files').files=[selected];
let complete;
const replies={start:{status:202,json:async()=>({job_id:'example'})},
               status:{status:200,json:async()=>({state:'ready'})},cancel:{status:200}};
function fetch(path,request){
  const action=path.split('/').at(-1);
  posts.push(action);
  if(request.headers['X-CloudPath-Token']!=='token')throw Error('Wrong token');
  if(action===step)return new Promise(resolve=>complete=()=>resolve(replies[action]));
  return Promise.resolve(replies[action]);
}
function showUploadFailure(){throw Error('Unexpected failure');}
"""
    commands = r"""
(async()=>{
  const pending=handlers.get('upload-formsubmit')({preventDefault(){}});
  await new Promise(resolve=>setImmediate(resolve));
  if(!complete)throw Error('Missing pending response');
  handlers.get('upload-cancelclick')();
  complete();
  await pending;
  console.log(JSON.stringify({posts,text:$('upload-status').textContent,
                             unlocked:!$('upload-run').disabled,kept:!!liveContext&&!!liveResult}));
})().catch(error=>{console.error(error);process.exitCode=1;});
"""
    result = run_js(harness + f'const step={step!r};' + UPLOAD + commands)
    assert result == {'posts': ['start', 'cancel'] if step == 'start' else ['start', 'status', 'cancel'],
                      'text': '구성 준비 취소 · 기존 구성 유지', 'unlocked': True, 'kept': True}
