import json, threading
from urllib.request import Request,urlopen
from urllib.error import HTTPError
import pytest
from scripts.serve_cloudpath import AnalysisApp,create_server
from test_aws_s3_web import body
from test_aws_s3_unified_evidence import args,g2_fixture
from backend.aws.s3_web import analyze_s3_upload

@pytest.fixture
def local():
    app=AnalysisApp([], 'current'); before=app.context()
    with create_server(app,0) as server:
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start();base=f'http://127.0.0.1:{server.server_port}'
        def post(data,**headers):
            h={'Content-Type':'application/json','Origin':base,'X-CloudPath-Token':app.token}|headers
            return urlopen(Request(base+'/api/aws-s3',data=json.dumps(data).encode(),headers=h),timeout=5)
        try:yield app,base,post
        finally:
            with urlopen(base+'/api/context',timeout=5) as f:assert json.load(f)==before
            server.shutdown();t.join(timeout=3)

@pytest.mark.parametrize('mode',['allow','network_blocked','missing_manifest'])
def test_parity(local,mode):
    app,base,post=local;a=args()
    if mode=='network_blocked':g2_fixture(a,mode)
    if mode=='missing_manifest':a['manifest']=None
    b=body(a)
    with post(b) as f:assert json.load(f)==analyze_s3_upload(b,app.identity)

def test_page(local):
    app,base,_=local
    with urlopen(base+'/s3') as f:
        assert b'id="export"' in f.read();assert f.headers['Cache-Control']=='no-store';assert 'connect-src' in f.headers['Content-Security-Policy']
    assert b'id="packet-trace-tab"' in app.html
    with urlopen(base+'/', timeout=5) as workspace:
        assert b'data-tool="s3"' in workspace.read()

@pytest.mark.parametrize('headers',[{'Origin':'http://example.org'},{'X-CloudPath-Token':'bad'},{'Host':'example.org'},{'Content-Type':'text/plain'}])
def test_protection(local,headers):
    with pytest.raises(HTTPError) as e:local[2](body(args()),**headers)
    assert e.value.code==(400 if 'Content-Type' in headers else 403)

@pytest.mark.parametrize('case',['stale','missing','invalid'])
def test_error(local,case):
    b=body(args())
    if case=='stale':b['input_identity']='old'
    elif case=='missing':del b['files']['authorization']
    else:b['files']['authorization']['content_base64']='!'
    with pytest.raises(HTTPError) as e:local[2](b)
    assert e.value.code==400 and 'S3' in json.load(e.value)['error']

def test_what_if_http(local):
    import base64
    from test_aws_s3_iam_what_if import fixture
    a,ov=fixture(); b=body(a); b['files']['what_if_overlay']=dict(name='overlay.json',content_base64=base64.b64encode(json.dumps(ov).encode()).decode())
    with local[2](b) as f:
        w=json.load(f)['result']['iam_what_if']; assert w['after']['status']=='EXPLICIT_DENY' and w['after_integrated_status']=='POLICY_DENY_CANDIDATE'
