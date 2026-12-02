import base64
import copy
import json
import threading
from urllib.request import Request, urlopen, build_opener, ProxyHandler
from urllib.error import HTTPError
import pytest
from backend.iac.iam_planned_web import analyze_planned_iam_upload
from backend.iac.iam_policy_composition import compose_planned_iam_policies
from backend.iac.iam_coverage_summary import summarize_iam_coverage
from test_iac_iam_policy_composition import fixture, P, SEL
from test_iac_iam_policy_evaluation import REQUEST, DENY, ALLOW
from test_plan_adapter import raw


def payload(plan=None, selections=None, req=None):
    return {'input_identity': 'context-id',
            'plan_file': {'name': 'private-plan.json', 'content_base64': base64.b64encode(raw(fixture() if plan is None else plan)).decode()},
            'principal_address': P, 'selections': copy.deepcopy(SEL if selections is None else selections),
            'request_json': raw(REQUEST if req is None else req).decode()}


def evaluate(b):
    r = analyze_planned_iam_upload(b, 'context-id')
    assert r['authorization_status'] == 'UNKNOWN' and r['complete'] is False and r['live_observation'] is False
    assert r['inventory_registration'] == 'NOT_PERFORMED' and r['layer'] == 'PLANNED'
    assert all(v not in repr(r) for v in ('PRIVATE_OBJECT', 'example-bucket', '123456789012', 'private-plan.json', P, 'Statement'))
    return r


@pytest.mark.parametrize('plan,sel,expected', [(fixture(), SEL, 'SELECTED_GRANT_ALLOW_CANDIDATE'), (fixture(managed=DENY), SEL, 'EXPLICIT_DENY_CANDIDATE'), (fixture(managed=DENY), [SEL[0]], 'SELECTED_GRANT_ALLOW_CANDIDATE'), (fixture(boundary=DENY), SEL, 'EXPLICIT_DENY_CANDIDATE')])
def test_engine_parity(plan, sel, expected):
    b = payload(plan, sel); result = evaluate(b)
    original = compose_planned_iam_policies(raw(plan), P, sel, b['request_json'].encode(), check_selection_coverage=True)
    assert result['selected_grant_status'] == expected
    assert result['coverage'] == summarize_iam_coverage(original)
    assert result['plan_identity'] == original['input_identity'] and result['plan_identity'] != b['input_identity']
    assert result['request_identity'] == original['request_identity']
    assert result['identity_documents'] == original['identity_documents']


def test_omitted_deny_never_effective_allow():
    result = evaluate(payload(fixture(managed=DENY), [SEL[0]]))
    assert result['coverage']['sections']['direct_selection']['counts']['omitted_count'] == 1


def test_incomplete_plan():
    d = fixture(); d['complete'] = False
    r = evaluate(payload(d)); assert r['selected_grant_status'] == 'UNKNOWN'
    assert r['coverage']['sections']['direct_selection']['status'] == 'UNKNOWN'


@pytest.mark.parametrize('mutate', ['stale','extra','missing','bad_path','wrong_ext','bad_base64','empty','not_plan','bad_request','duplicate_request','oversized_request','wrong_request_type','bad_selection','client_result','bad_principal','nan_request'])
def test_invalid(mutate):
    b = payload()
    if mutate == 'stale': b['input_identity'] = 'old'
    elif mutate == 'extra': b['extra'] = 1
    elif mutate == 'missing': del b['request_json']
    elif mutate == 'bad_path': b['plan_file']['name'] = '../secret.json'
    elif mutate == 'wrong_ext': b['plan_file']['name'] = 'x.tf'
    elif mutate == 'bad_base64': b['plan_file']['content_base64'] = '?'
    elif mutate == 'empty': b['plan_file']['content_base64'] = ''
    elif mutate == 'not_plan': b['plan_file']['content_base64'] = base64.b64encode(b'{}').decode()
    elif mutate == 'bad_request': b['request_json'] = '{'
    elif mutate == 'duplicate_request': b['request_json'] = '{"action":1,"action":2}'
    elif mutate == 'oversized_request': b['request_json'] = 'x'*16385
    elif mutate == 'wrong_request_type': b['request_json'] = REQUEST
    elif mutate == 'bad_selection': b['selections'] = []
    elif mutate == 'client_result': b['coverage'] = {'status':'ALLOW'}
    elif mutate == 'bad_principal': b['principal_address'] = None
    elif mutate == 'nan_request': b['request_json'] = '{"action":NaN}'
    with pytest.raises(ValueError): analyze_planned_iam_upload(b, 'context-id')


def test_distinct_plan_and_request_identities():
    a = evaluate(payload()); b = evaluate(payload(fixture(managed=DENY)))
    c = payload(); c['request_json'] += ' '; c = evaluate(c)
    assert a['plan_identity'] != b['plan_identity'] and a['request_identity'] == b['request_identity']
    assert a['request_identity'] != c['request_identity'] and a['plan_identity'] == c['plan_identity']


def test_local_http_contract():
    from scripts.serve_cloudpath import AnalysisApp, create_server
    from test_session_analyzer import fixture as network_fixture
    app = AnalysisApp(network_fixture(), 'context-id')
    before = copy.deepcopy(app.context())
    opener = build_opener(ProxyHandler({}))
    with create_server(app, 0) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            base = f'http://127.0.0.1:{server.server_port}'
            url = base + '/api/iac-iam-plan'
            headers = {'Content-Type':'application/json','Origin':base,'X-CloudPath-Token':app.token}
            data = raw(payload())
            with opener.open(Request(url, data, headers), timeout=5) as response:
                assert response.status == 200 and response.headers['Cache-Control'] == 'no-store'
                assert json.load(response) == evaluate(payload())
            for body, h, code in [(data, {**headers,'Origin':'http://example.invalid'},403), (data,{**headers,'X-CloudPath-Token':'wrong'},403), (raw({**payload(),'input_identity':'stale'}),headers,400), (b'{"input_identity":"x","input_identity":"y"}',headers,400), (data,{**headers,'Content-Type':'text/plain'},400)]:
                with pytest.raises(HTTPError) as exc: opener.open(Request(url,body,h),timeout=5)
                assert exc.value.code == code
                assert 'PRIVATE_OBJECT' not in exc.value.read().decode()
            with opener.open(base+'/api/context',timeout=5) as response: assert json.load(response) == before
        finally:
            server.shutdown(); thread.join(timeout=5)
    assert app.context() == before
