import base64,copy
import pytest
from backend.aws.s3_web import analyze_s3_upload, NETWORK_FILES, explain, STATUS_KO
from backend.aws.s3_unified_evidence import analyze_s3_unified
from test_aws_s3_unified_evidence import args,g2_fixture
from test_aws_s3_unified_cross_account import cross_args
from test_aws_s3_unified_inventory import make

def body(a):
    a=a.copy(); n=a.pop('network',None) or {}; files={k:v for k,v in a.items() if v is not None}; params={}
    reverse={v:k for k,v in NETWORK_FILES.items()}
    for k,v in n.items():
        if k in reverse:
            if v is not None: files[reverse[k]]=v
        else: params[k]=v
    return dict(input_identity='current',params=params,files={k:dict(name=k+'.json',content_base64=base64.b64encode(v).decode()) for k,v in files.items()})

def check(a):
    b=body(a); before=copy.deepcopy(b); out=analyze_s3_upload(b,'current'); assert b==before
    assert out['result']==analyze_s3_unified(**a)
    assert out['result']['api_status']=='UNKNOWN' and not out['result']['live_observation']
    assert out['diagnostics_ko']['integrated']['code']==out['result']['integrated_status']
    return out

def test_allow(): assert check(args())['result']['integrated_status']=='CONDITIONAL_ACCESS_CANDIDATE'
def test_cross(): check(cross_args())
def test_inventory(): check(make()[0])
def test_missing_manifest():
    a=args();a['manifest']=None;assert check(a)['result']['integrated_status']=='UNKNOWN'
def test_no_network(): check(dict(authorization=args()['authorization']))
@pytest.mark.parametrize('mode',['network_blocked','both_blocked','endpoint_implicit'])
def test_block(mode):
    a=args();g2_fixture(a,mode);assert 'BLOCK' in check(a)['result']['integrated_status']
@pytest.mark.parametrize('case',['stale','extra','missing','base64','path','nonjson','port','source','unexpected','badjson','wrongrole'])
def test_invalid(case):
    b=body(args());f=b['files'];p=b['params']
    if case=='stale':b['input_identity']='old'
    elif case=='extra':b['extra']=True
    elif case=='missing':del f['authorization']
    elif case=='base64':f['authorization']['content_base64']='!'
    elif case=='path':f['authorization']['name']='../auth.json'
    elif case=='nonjson':f['authorization']['name']='auth.tf'
    elif case=='port':p['source_port']=True
    elif case=='source':p['source_kind']=[]
    elif case=='unexpected':f['random']=f['authorization']
    elif case=='badjson':f['authorization']['content_base64']='ew=='
    elif case=='wrongrole':f['authorization']=f['inventory']
    with pytest.raises(ValueError):analyze_s3_upload(b,'current')
def test_size(monkeypatch):
    monkeypatch.setattr('backend.aws.s3_web.MAX_BYTES',1)
    with pytest.raises(ValueError,match='Total'):analyze_s3_upload(body(args()),'current')
def test_fallback(): assert explain('FUTURE_CODE',STATUS_KO)=={'code':'FUTURE_CODE','text_ko':'한국어 설명 미등록: 원본 판정 코드와 증거를 확인하세요.'}

from test_aws_s3_unified_kms_acl import kms_case,acl_case
@pytest.mark.parametrize('cross',[False,True])
def test_kms(cross): check(kms_case(cross))
@pytest.mark.parametrize('cross',[False,True])
def test_acl(cross): check(acl_case(cross,cross))

@pytest.mark.parametrize('code,word',[
    ('CONDITIONAL_ACCESS_CANDIDATE','접근 가능'),
    ('CONDITIONAL_CANDIDATE','통신 가능'),
    ('NETWORK_PATH_BLOCKED_CANDIDATE','선택한 네트워크 경로에서 차단'),
    ('ENDPOINT_POLICY_BLOCK_CANDIDATE','Endpoint 정책에서 차단'),
    ('UNKNOWN','판단 불가 (UNKNOWN)'),
    ('ASSERTED_REQUEST_CORRELATED','일치 확인'),
])
def test_clear_prediction_labels(code,word):
    result=explain(code,STATUS_KO)
    assert result['code']==code and word in result['text_ko']
    assert not any(x in result['text_ko'] for x in ('실제 통신은','실제 접근 성공은','진위가 인증'))

def test_prediction_notice_separate_and_raw_preserved():
    out=check(args());d=out['diagnostics_ko'];r=out['result']
    assert '정적 예측' in d['notice'] and '실제 환경과 다를 수' in d['notice']
    assert r['authorization_status']==r['api_status']==r['runtime_identity_status']=='UNKNOWN'
    assert d['first_stop'] is None and d['unresolved']==[]
    assert '서비스가 응답할 경우' in d['response']['text_ko']
