import copy
import pytest
from backend.aws.s3_web_details import details
from test_aws_s3_web import check
from test_aws_s3_unified_evidence import args,g2_fixture
from test_aws_s3_unified_cross_account import cross_args
from test_aws_s3_unified_inventory import make
from test_aws_s3_unified_kms_acl import kms_case,acl_case

def rows(out):return {r['path']:r for s in out['diagnostics_ko']['details'] for r in s['rows']}

def test_normal_path_and_condition():
    out=check(args()); r=rows(out)
    assert r['components.network.network.request[0]']['code']=='ALLOW_CANDIDATE'
    assert r['components.network.network.response[0]']['code']=='CONDITIONAL'
    assert '서비스가' in r['components.network.network.response[0]']['reason_ko']
    assert r['components.authorization.layers.bucket']['code']=='NO_MATCHING_ALLOW'
    assert r['api_status']['code']=='UNKNOWN'
    assert r['grant_path']['code']=='IDENTITY'

def test_missing_manifest():
    a=args();a['manifest']=None;out=check(a);r=rows(out)
    assert out['result']['integrated_status']=='UNKNOWN'
    assert r['components.resource_grant']['code'] is None
    assert r['grant_path']['code'] is None

def test_no_network():
    r=rows(check(dict(authorization=args()['authorization'])))
    assert r['components.network.network.request']['code'] is None
    assert r['components.network.network.response']['code'] is None

@pytest.mark.parametrize('mode',['network_blocked','both_blocked','endpoint_implicit'])
def test_block(mode):
    a=args();g2_fixture(a,mode);out=check(a); assert 'BLOCK' in out['result']['integrated_status']
    raw=out['result']['components']['network']['network'];r=rows(out)
    for key in ('request','response'):
        for i,step in enumerate(raw[key]): assert r[f'components.network.network.{key}[{i}]']['code']==step['status']

def test_cross_scope():
    out=check(cross_args());r=rows(out)
    assert 'components.cross_account.layers.bucket' in r and 'components.authorization.layers.bucket' not in r

def test_inventory():
    out=check(make()[0]);r=rows(out);assert r['components.inventory_source_binding']['code']==out['result']['components']['inventory_source_binding']['status']

@pytest.mark.parametrize('factory',[lambda:kms_case(False),lambda:kms_case(True),lambda:acl_case(False,False),lambda:acl_case(True,True)])
def test_kms_acl(factory):
    out=check(factory()); r=rows(out);assert r['components.kms_composition']['code']==out['result']['components']['kms_composition']['status']

def test_fallback_and_no_mutation():
    out=check(args());raw=out['result'];raw['components']['network']['network']['request'][0]['status']='FUTURE_STATUS';before=copy.deepcopy(raw)
    d=details(raw); row=next(r for s in d for r in s['rows'] if r['path']=='components.network.network.request[0]');assert row['code']=='FUTURE_STATUS' and '미등록' in row['text_ko'];assert raw==before

def test_modes_not_reached():
    a=args();g2_fixture(a,'both_blocked');out=check(a)
    net=out['result']['components']['network']['network']; r=rows(out)
    for key in ('request','response'):
        for i,step in enumerate(net[key]): assert r[f'components.network.network.{key}[{i}]']['evaluation_mode']==step['evaluation_mode']
    assert any(x.get('evaluation_mode')=='INDEPENDENT_CHECK' for x in r.values())

def test_kms_layers_are_separate():
    out=check(kms_case(False));r=rows(out)
    for parent in ('kms','kms_composition'):
        for k,v in out['result']['components'][parent]['layers'].items(): assert r[f'components.{parent}.layers.{k}']['code']==v['status']
