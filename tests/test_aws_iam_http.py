import json
import threading
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import pytest
from scripts.serve_cloudpath import AnalysisApp, create_server
from backend.aws.iam_web import analyze_iam_upload
from backend.iac.upload_snapshot import MAX_BODY
from test_aws_iam_web import request, file, sample, raw


@pytest.fixture
def local():
    app = AnalysisApp([], 'current')
    before = app.context()
    with create_server(app, 0) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f'http://127.0.0.1:{server.server_port}'
        def post(data, **headers):
            h = {'Content-Type': 'application/json', 'Origin': base,
                 'X-CloudPath-Token': app.token} | headers
            body = data if isinstance(data, bytes) else json.dumps(data).encode()
            return urlopen(Request(base+'/api/aws-iam', data=body, headers=h), timeout=5)
        try:
            yield app, base, post
        finally:
            try:
                with urlopen(base+'/api/context', timeout=5) as f:
                    assert json.load(f) == before
            finally:
                server.shutdown()
                thread.join(timeout=3)


@pytest.mark.parametrize('layer', ['observed', 'planned', 'hypothetical'])
def test_inventory_parity(local, layer):
    app, _, post = local
    b = request(); b['files']['inventory'] = file(sample('iam_inventory_'+layer))
    with post(b) as f:
        assert json.load(f) == analyze_iam_upload(b, app.identity)
        assert f.headers['Cache-Control'] == 'no-store'


def test_overlay_parity(local):
    app, _, post = local
    b = request(); b['files']['overlay'] = file(sample('iam_overlay_detach'))
    with post(b) as f:
        result = json.load(f)
        assert result == analyze_iam_upload(b, app.identity)
        assert result['diff']['counts']['attachments']['REMOVED'] == 1
    with post(request()) as f:
        assert json.load(f)['after']['counts']['attachments'] == 1


@pytest.mark.parametrize('selector', [
    {'user_arn':'arn:aws:iam::123456789012:user/demo-user'},
    {'service':'EC2','workload_ref':'demo-instance'},
    {'service':'ECS','workload_ref':'demo-task'},
    {'service':'EKS','workload_ref':'demo-pod'}])
def test_relationship_parity(local, selector):
    app, _, post = local
    b = request(); b['files'] = {'inventory':file(sample('iam_relationship_inventory')), 'relationships':file(sample('iam_relationships_demo'))}; b['params']['selector'] = selector
    with post(b) as f:
        assert json.load(f) == analyze_iam_upload(b, app.identity)


def test_page(local):
    app, base, _ = local
    with urlopen(base+'/iam', timeout=5) as f:
        page = f.read()
        assert b'id="inventory"' in page and b'id="output" hidden' in page
        assert f.headers['Cache-Control'] == 'no-store'
        assert f.headers['X-Frame-Options'] == 'DENY'
        assert f.headers['X-Content-Type-Options'] == 'nosniff'
        assert "connect-src 'self'" in f.headers['Content-Security-Policy']
    assert b'id="packet-trace-tab"' in app.html
    with urlopen(base+'/', timeout=5) as workspace:
        assert b'href="/iam" target="_blank" rel="noopener"' in workspace.read()


@pytest.mark.parametrize('headers,code', [({'Origin':'http://example.org'},403),({'X-CloudPath-Token':'bad'},403),({'Host':'example.org'},403),({'Content-Type':'text/plain'},400),({'Origin':''},403),({'X-CloudPath-Token':''},403),({'Content-Length':str(MAX_BODY+1)},400)])
def test_protection(local,headers,code):
    with pytest.raises(HTTPError) as e:
        local[2](request(), **headers)
    assert e.value.code == code


@pytest.mark.parametrize('case',['stale','missing','invalid','path','extra','selector','wrong_schema','malformed','stale_overlay','stale_relation'])
def test_invalid(local,case):
    b = request()
    if case == 'stale': b['input_identity'] = 'old'
    elif case == 'missing': del b['files']['inventory']
    elif case == 'invalid': b['files']['inventory']['content_base64'] = '!'
    elif case == 'path': b['files']['inventory']['name'] = '../test.json'
    elif case == 'extra': b['files']['other'] = file(b'{}')
    elif case == 'selector': b['params']['selector'] = {'service':'ECS','workload_ref':'demo-task'}
    elif case == 'wrong_schema': b['files']['inventory'] = file(b'{}')
    elif case == 'malformed': b = b'{'
    elif case == 'stale_overlay':
        o = json.loads(sample('iam_overlay_detach')); o['base_identity'] = 'old'; b['files']['overlay'] = file(raw(o))
    elif case == 'stale_relation':
        b['files']['relationships'] = file(sample('iam_relationships_demo')); b['params']['selector'] = {'service':'ECS','workload_ref':'demo-task'}
    with pytest.raises(HTTPError) as e:
        local[2](b)
    assert e.value.code == 400
    assert 'IAM 입력 오류' in json.load(e.value)['error']


def test_unknown_diagnostics(local):
    b = request(); inventory = json.loads(sample('iam_inventory_observed')); inventory['policies'] = []; b['files']['inventory'] = file(raw(inventory))
    with local[2](b) as f:
        r = json.load(f); assert r['authorization_status'] == 'NOT_EVALUATED'
        assert any(x['severity']=='UNKNOWN' for x in r['diagnostics_ko']['after'])
