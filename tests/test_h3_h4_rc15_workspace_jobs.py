"""Local HTTP tests with a real spawned Workspace calculation."""

from contextlib import contextmanager
import json
from threading import Thread
from time import monotonic, sleep
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from backend.iac import workspace_jobs
from scripts.serve_cloudpath import create_server, load_web_app
from test_h3_h4_workspace import HCL, file_entry, input_body
from test_web_analysis import payload
from test_h3_h4_workspace_input_lifecycle import run


@contextmanager
def local_app():
    app = load_web_app([file_entry(HCL.name, HCL.read_bytes())])
    with create_server(app, 0) as server:
        thread = Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
        thread.start()
        base = f'http://127.0.0.1:{server.server_port}'

        def post(action, body, *, token=app.token, origin=base):
            path = '/api/upload' if action == 'upload' else '/api/path-workspace'
            if action not in ('', 'upload'):
                path += '/' + action
            request = Request(base + path, json.dumps(body).encode(),
                              {'Content-Type': 'application/json', 'Origin': origin,
                               'X-CloudPath-Token': token})
            try:
                response = urlopen(request, timeout=5)
            except HTTPError as error:
                response = error
            with response:
                return response.code, json.load(response)

        body = input_body(app, 'iac_direct', {k: v for k, v in payload(app).items() if k != 'input_identity'})
        try:
            yield post, body
        finally:
            server.shutdown()
            thread.join(timeout=5)


def test_completed_result_is_returned_once():
    with local_app() as (post, body):
        status, job = post('start', body)
        assert status == 202
        deadline = monotonic() + 8
        while monotonic() < deadline:
            status, result = post('status', job)
            if status != 202:
                break
            sleep(.02)
        assert status == 200 and result['state'] == 'completed'
        assert result['result']['view']['connectivity_status'] == 'REACHABLE'
        assert post('status', job)[0] == 404


def test_single_job_and_cancellation_release_slot():
    with local_app() as (post, body):
        status, job = post('start', body)
        assert status == 202
        assert post('start', body)[0] == 409
        assert post('cancel', {'job_id': 'different'})[0] == 404
        assert post('cancel', job) == (200, {'state': 'cancelled'})
        assert post('status', job)[0] == 404
        assert post('start', body)[0] == 202


@pytest.mark.parametrize('action', ['start', 'status', 'cancel'])
def test_job_methods_require_local_origin_and_token(action):
    with local_app() as (post, body):
        assert post(action, body, origin='https://example.invalid')[0] == 403
        assert post(action, body, token='wrong')[0] == 403


def test_input_replacement_discards_pending_calculation():
    with local_app() as (post, body):
        status, job = post('start', body)
        assert status == 202
        upload = dict(input_identity=body['input_identity'], files=[file_entry('next.tf', HCL.read_bytes() + b'\n# different source\n')])
        status, changed = post('upload', upload)
        assert status == 200
        assert post('status', job)[0] == 403
        assert post('status', job, token=changed['token'])[0] == 404
        assert post('start', body, token=changed['token'])[0] == 400


def test_expiry_releases_idle_job(monkeypatch):
    monkeypatch.setattr(workspace_jobs, 'TIME_LIMIT', .03)
    with local_app() as (post, body):
        status, job = post('start', body)
        assert status == 202
        sleep(.1)
        assert post('status', job)[0] == 404
        assert post('start', body)[0] == 202


def test_browser_cancels_job_after_start_response_arrives():
    result = run('''
context.server_jobs=true;
let deliver,called=[];
const originalFetch=fetch;
fetch=(path,opts)=>{
 if(opts.method==='POST'&&path.endsWith('/start')){called.push(path);return new Promise(resolve=>deliver=resolve);}
 if(opts.method==='POST'&&path.endsWith('/cancel')){called.push(path);return Promise.resolve(response(200,{state:'cancelled'}));}
 return originalFetch(path,opts);
};
const pending=get('scenario').submit(event('scenario'));
await pause();
get('cancel-analysis').click();
deliver(response(202,{job_id:'example'}));
await pending;
console.log(JSON.stringify({called,state:observed()}));
''')
    assert result['called'] == ['/api/path-workspace/start', '/api/path-workspace/cancel']
    assert result['state']['renders'] == 0
    assert '서버 계산을 종료' in result['state']['check']
