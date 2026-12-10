"""Keep three main views and place service analysis inside Packet Trace."""
from html.parser import HTMLParser
from pathlib import Path
import threading
from urllib.request import urlopen

from scripts.serve_cloudpath import create_server
from test_plan_session import app, fixture


SPECIALTY_ROUTES = {
    '/peering', '/tgw', '/elb', '/workloads', '/rds', '/endpoints', '/s3',
    '/iac-services', '/iac-compare', '/iac-iam', '/iam',
}


class Navigation(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.areas = {}
        self.current = None
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == 'nav' and 'aria-label' in attributes:
            self.current = self.areas.setdefault(attributes['aria-label'], [])
        if self.current is not None and (tag in ('button', 'a') or 'aria-current' in attributes):
            self.current.append((tag, attributes))

    def handle_endtag(self, tag):
        if tag == 'nav':
            self.current = None


def read(name):
    return Path('frontend/static', name).read_text(encoding='utf-8')


def test_home_retains_three_view_controls_and_one_workspace_entry():
    nav = Navigation(read('topology_viewer.html')).areas['주 메뉴']
    assert len(nav) == 3
    assert [attrs.get('data-mode') for tag, attrs in nav if tag == 'button'] == [
        'network_graph', 'reference_graph', None]
    assert nav[2][1]['id'] == 'packet-trace-tab'


def test_workspace_links_to_every_specialty_and_each_core_view():
    areas = Navigation(read('path_workspace.html')).areas
    main = areas['주 메뉴']
    assert [attrs['href'] for tag, attrs in main if tag == 'a'] == [
        '/', '/#view=iac-reference', '/#view=packet-trace']
    assert set(areas) == {'주 메뉴'}


def test_specialty_addresses_remain_available():
    with create_server(app(fixture()), 0) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            for path in sorted(SPECIALTY_ROUTES | {'/workspace'}):
                with urlopen(f'http://127.0.0.1:{server.server_port}{path}', timeout=3) as response:
                    assert response.status == 200
                    assert response.headers.get_content_type() == 'text/html'
                    assert response.headers['X-Frame-Options'] == 'DENY'
                    assert 'frame-ancestors' in response.headers['Content-Security-Policy']
        finally:
            server.shutdown()
            worker.join(timeout=3)


def test_packet_trace_embeds_server_workspace_with_no_nested_upload():
    model = app(fixture())
    assert b'id="packet-trace-workspace"' not in model.html
    with create_server(model, 0) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with urlopen(f'http://127.0.0.1:{server.server_port}/', timeout=3) as response:
                html = response.read()
                assert response.headers['X-Frame-Options'] == 'DENY'
                assert "frame-ancestors 'none'" in response.headers['Content-Security-Policy']
            panel = html.split(b'id="packet-trace-workspace"', 1)[1]
            assert html.count(b'id="analysis-status"') == 1
            assert html.count(b'id="project-root"') == 1
            assert b'id="mode"' in panel and b'id="scenario"' in panel and b'id="raw-panel"' in panel
            assert b'id="upload"' not in panel
            assert b'workspace-link' not in html
            assert '서비스별 분석 화면'.encode() not in html
            assert b'data-tool="iam"' not in panel
            assert b'href="/iam" target="_blank" rel="noopener"' in panel
            for path in SPECIALTY_ROUTES - {'/iam'}:
                assert f'data-tool="{path[1:]}"'.encode() in panel
                assert f'href="{path}"'.encode() not in panel
            assert b'<!-- CLOUDPATH_PATH_ANALYSIS_SCRIPT -->' not in html
            assert b"document.getElementById('packet-trace-workspace'), GRAPHS.input_identity" in html
        finally:
            server.shutdown()
            worker.join(timeout=3)
