"""Loopback checks for the common calculation limit on existing analysis APIs."""

from contextlib import contextmanager
import json
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from backend.aws.elb_web import analyze_elb_upload
from backend.iac import workspace_jobs
from scripts.serve_cloudpath import create_server
from test_aws_elb_web import body as elb_body
from test_h3_h4_workspace import workspace
from test_web_analysis import payload


@contextmanager
def loopback(app):
    with create_server(app, 0) as server:
        thread = Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
        thread.start()
        base = f'http://127.0.0.1:{server.server_port}'

        def post(path, body):
            request = Request(base+path, json.dumps(body).encode(), {
                'Content-Type': 'application/json', 'Origin': base, 'X-CloudPath-Token': app.token,
            })
            try:
                response = urlopen(request, timeout=5)
            except HTTPError as error:
                response = error
            with response:
                return response.status, json.load(response)

        try:
            yield post
        finally:
            server.shutdown()
            thread.join(timeout=5)


def input_for(app, path):
    if path == '/api/analyze':
        return payload(app)
    return {**elb_body(), 'input_identity': app.identity}


@pytest.mark.parametrize('path', ['/api/analyze', '/api/aws-elb'])
def test_sync_calculation_preserves_json_contract(workspace, path):
    body = input_for(workspace, path)
    expected = workspace.analyze(body) if path == '/api/analyze' else analyze_elb_upload(body, workspace.identity)
    with loopback(workspace) as post:
        assert post(path, body) == (200, json.loads(json.dumps(expected)))
        assert post(path, body) == (200, json.loads(json.dumps(expected)))


@pytest.mark.parametrize('path', ['/api/analyze', '/api/aws-elb'])
def test_sync_calculation_expiry_releases_worker(monkeypatch, workspace, path):
    body = input_for(workspace, path)
    with loopback(workspace) as post:
        with monkeypatch.context() as settings:
            settings.setattr(workspace_jobs, 'TIME_LIMIT', 0)
            assert post(path, body) == (504, {'error': '분석의 제한 시간이 지났습니다.'})
        assert post(path, body)[0] == 200


def test_shared_slot_and_existing_invalid_request_response(workspace):
    direct = payload(workspace)
    request = {
        'input_identity': workspace.identity, 'mode': 'iac_direct',
        'params': {key: value for key, value in direct.items() if key != 'input_identity'},
        'files': {},
    }
    with loopback(workspace) as post:
        status, job = post('/api/path-workspace/start', request)
        assert status == 202
        assert post('/api/analyze', direct)[0] == 409
        assert post('/api/path-workspace/cancel', job) == (200, {'state': 'cancelled'})
        assert post('/api/analyze', {**direct, 'input_identity': 'stale'}) == (
            400, {'error': 'Invalid request, input identity, endpoint, port or assumption'})
        assert post('/api/analyze', direct)[0] == 200
