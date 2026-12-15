"""Loopback verification of bounded, atomic configuration replacement."""

from contextlib import contextmanager
import json
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from backend.iac import workspace_jobs
from scripts import serve_cloudpath
from test_h3_h4_workspace import HCL, file_entry, workspace
from test_web_analysis import payload


@contextmanager
def loopback(app):
    with serve_cloudpath.create_server(app, 0) as server:
        thread = Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
        thread.start()
        base = f'http://127.0.0.1:{server.server_port}'

        def get(path):
            with urlopen(base + path, timeout=5) as response:
                return response.read()

        def post(path, body, token):
            request = Request(base + path, json.dumps(body).encode(), {
                'Content-Type': 'application/json', 'Origin': base, 'X-CloudPath-Token': token,
            })
            try:
                response = urlopen(request, timeout=5)
            except HTTPError as error:
                response = error
            with response:
                return response.status, json.load(response)

        try:
            yield get, post
        finally:
            server.shutdown()
            thread.join(timeout=5)


def configuration(app):
    return {'input_identity': app.identity, 'files': [file_entry('next.tf', HCL.read_bytes())]}


@pytest.mark.parametrize('folder', [False, True])
def test_success_commits_matching_context_and_ready_view(workspace, folder):
    body = configuration(workspace)
    if folder:
        body['folder_files'] = [dict(body.pop('files')[0], name='env/next.tf')]
        body['root'] = 'env'
    with loopback(workspace) as (get, post):
        status, new = post('/api/upload', body, workspace.token)
        assert status == 200
        assert new == json.loads(get('/api/context'))
        assert new['token'] != workspace.token
        assert (new['input_identity'] != workspace.identity) == folder
        graph = json.loads(get('/').split(b'id="graph-data">', 1)[1].split(b'</script>', 1)[0])
        assert graph['input_identity'] == new['input_identity']
        request = payload(workspace, input_identity=new['input_identity'])
        assert post('/api/analyze', request, workspace.token)[0] == 403
        status, analysis = post('/api/analyze', request, new['token'])
        assert status == 200 and analysis['predicted_connectivity'] == 'REACHABLE'


def test_deadline_keeps_old_configuration_and_allows_retry(monkeypatch, workspace):
    with loopback(workspace) as (get, post):
        old_view = get('/')
        direct = payload(workspace)
        request = {'input_identity': workspace.identity, 'mode': 'iac_direct', 'files': {},
                   'params': {key: value for key, value in direct.items() if key != 'input_identity'}}
        status, job = post('/api/path-workspace/start', request, workspace.token)
        assert status == 202
        with monkeypatch.context() as settings:
            settings.setattr(workspace_jobs, 'TIME_LIMIT', 0)
            status, message = post('/api/upload', configuration(workspace), workspace.token)
        assert status == 504 and '기존 구성' in message['error']
        assert json.loads(get('/api/context')) == workspace.context() and get('/') == old_view
        assert post('/api/path-workspace/start', request, workspace.token)[0] == 409
        status, new = post('/api/upload', configuration(workspace), workspace.token)
        assert status == 200
        assert post('/api/path-workspace/status', job, new['token'])[0] == 404


def test_oversized_generated_result_does_not_replace_snapshot(monkeypatch, workspace):
    monkeypatch.setattr(serve_cloudpath, 'UPLOAD_RESULT_LIMIT', 4096)
    with loopback(workspace) as (get, post):
        old_view = get('/')
        status, message = post('/api/upload', configuration(workspace), workspace.token)
        assert status == 422 and '결과 한도' in message['error']
        assert json.loads(get('/api/context')) == workspace.context()
        assert get('/') == old_view
        assert post('/api/analyze', payload(workspace), workspace.token)[0] == 200


def test_parser_error_preserves_upload_diagnosis_and_session(workspace):
    with loopback(workspace) as (get, post):
        invalid = {'input_identity': workspace.identity, 'files': [file_entry('invalid.tf', b'resource {')]}
        status, message = post('/api/upload', invalid, workspace.token)
        assert status == 400 and message['error'] == 'HCL parsing failed in invalid.tf'
        assert json.loads(get('/api/context')) == workspace.context()
        assert post('/api/upload', configuration(workspace), workspace.token)[0] == 200
