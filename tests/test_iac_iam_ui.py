"""Local route and security header contract; browser E2E remains separate."""
from pathlib import Path
import threading
from urllib.request import build_opener, ProxyHandler, Request
from urllib.error import HTTPError
import pytest
from scripts.serve_cloudpath import AnalysisApp, create_server
from test_session_analyzer import fixture

ROOT = Path(__file__).resolve().parents[1]

@pytest.fixture
def server_url():
    app = AnalysisApp(fixture(), 'context-id')
    with create_server(app, 0) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_port}', build_opener(ProxyHandler({})), app
        finally:
            server.shutdown()
            thread.join(timeout=3)

def test_iac_page_route(server_url):
    base, opener, app = server_url
    before = app.context()
    with opener.open(base+'/iac-iam') as response:
        assert response.status == 200
        assert b'href="/iam" target="_blank" rel="noopener"' in response.read()
        assert "connect-src 'self'" in response.headers['Content-Security-Policy']
        assert "default-src 'none'" in response.headers['Content-Security-Policy']
        assert "form-action 'none'" in response.headers['Content-Security-Policy']
    assert app.context() == before

def test_existing_iam_link(server_url):
    base, opener, _ = server_url
    with opener.open(base+'/iam') as response:
        page = response.read()
        assert b'href="/#view=packet-trace"' in page and b'href="/iac-iam"' not in page

def test_iac_page_rejects_foreign_host(server_url):
    base, opener, _ = server_url
    with pytest.raises(HTTPError) as exc:
        opener.open(Request(base+'/iac-iam', headers={'Host':'invalid.example'}))
    assert exc.value.code == 403
