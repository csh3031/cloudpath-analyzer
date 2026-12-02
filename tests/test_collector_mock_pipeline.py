import json
import pytest
from scripts.collector_plan import SCHEMA, PlanError, record_mock_approval, plan_digest
from scripts.collector_mock_pipeline import simulate_projected, MAX_FIXTURE_BYTES

A, B = 'describe-vpcs','describe-subnets'
V='vpc-00000000'
SECRET='SYNTHETIC_NOT_REAL_SECRET'

def page(group,rows,token=None,**kw):
    doc={group:rows,'ignored':SECRET}
    if token is not None:doc['NextToken']=token
    return dict(outcome='MORE' if token else 'DONE', elapsed_ms=1,cancelled=False,raw=json.dumps(doc).encode(),**{}) | kw

def v(**kw):return page('Vpcs',[{'VpcId':V}],**kw)
def sub(i='00000000',token=None,**kw):return page('Subnets',[{'VpcId':V,'SubnetId':'subnet-'+i,'Tags':[SECRET]}],token,**kw)
def run(fixtures=None, budget=4, expiry=1100, mutate=None):
    p=dict(schema=SCHEMA,mode='MOCK_ONLY',account='000000000000',partition='aws',region='us-east-1',vpc_id=V,operations=[A,B],max_attempts=budget,expires_at=expiry)
    r=record_mock_approval(p,plan_digest(p),1000)
    if mutate:mutate(p,r)
    return simulate_projected(p,r,dict(mode='MOCK_ONLY',account=p['account'],partition='aws',region='us-east-1'),1000,{A:[v()],B:[sub()]} if fixtures is None else fixtures)

def test_complete():
    r=run();assert r['mock_audit']['results']=={A:'MOCK_COMPLETE',B:'MOCK_COMPLETE'} and r['mock_audit']['stop'] is None
    assert r['private_projection']['Subnets']==[{'VpcId':V,'SubnetId':'subnet-00000000'}]

def test_two_pages():
    r=run({A:[v()],B:[sub(token=SECRET),sub('11111111')]});assert len(r['private_projection']['Subnets'])==2 and r['mock_audit']['attempts']==3
    assert SECRET not in json.dumps(r)

def test_audit_separation():
    r=run();s=json.dumps(r['mock_audit']);assert all(x not in s for x in (V,'subnet-00000000','000000000000','us-east-1',SECRET,'plan_sha256'))
    assert r['mock_audit']['actual_dispatch'] is False and r['mock_audit']['security_measurements']=='NOT_PERFORMED'

@pytest.mark.parametrize('pages,reason',[
 ([sub(token=SECRET),sub()], 'DUPLICATE_RESOURCE_ID'),
 ([sub(token=SECRET),sub('11111111',token=SECRET)],'REPEATED_CONTINUATION'),
 ([sub(token=SECRET,outcome='DONE')],'CONTINUATION_MISMATCH'),
 ([sub(outcome='MORE')],'CONTINUATION_MISMATCH'),
 ([sub(),sub('11111111')],'SURPLUS_PAGE'),
 ([sub(raw=b'{')],'INVALID_RESPONSE_JSON'),
 ([page('Subnets',[{'VpcId':V}])],'MISSING_RESOURCE_ID'),
 ([page('Subnets',[{'VpcId':'vpc-11111111','SubnetId':'subnet-00000000'}])],'RESPONSE_SCOPE_MISMATCH'),
 ([sub(raw=None)],'INVALID_RESPONSE_SIZE'),
 ([sub(token=SECRET)],'INCOMPLETE_FIXTURE'),
 ([sub(token=SECRET),sub('11111111',outcome='DENIED')],'DENIED'),
 ([sub(token=SECRET),sub('11111111',cancelled=True)],'CANCELLED_OR_INVALID'),
 ([sub(elapsed_ms=120001)],'MOCK_TIMEOUT'),
])
def test_failed_operation_discards_partial(pages,reason):
    r=run({A:[v()],B:pages});assert r['mock_audit']['stop']==reason
    assert r['mock_audit']['results']=={A:'MOCK_COMPLETE',B:'UNKNOWN'} and set(r['private_projection'])=={'Vpcs'}
    assert SECRET not in json.dumps(r)

def test_truncation():
    r=run({A:[v(raw=b'{')],B:[sub()]});assert r['mock_audit']['attempts']==1 and not r['private_projection']

def test_budget():
    r=run({A:[v()],B:[sub(token=SECRET),sub('11111111')]},budget=2);assert r['mock_audit']['stop']=='BUDGET_EXHAUSTED_OR_INVALID' and 'Subnets' not in r['private_projection']

def test_expiry():
    r=run({A:[v(elapsed_ms=1000)],B:[sub()]},expiry=1001);assert r['mock_audit']['stop']=='MOCK_EXPIRED' and not r['private_projection']

def test_changed_plan():
    with pytest.raises(PlanError,match='PLAN_CHANGED'):run(mutate=lambda p,r:p.update(vpc_id='vpc-11111111'))

@pytest.mark.parametrize('fixtures',[[],{A:[dict(v(),extra=SECRET)]},{A:[v(raw=SECRET)]},{A:[v()]*91},{A:[v(raw=b'x'*(256*1024))]*9}])
def test_bad_fixture(fixtures):
    with pytest.raises(PlanError) as e:run(fixtures)
    assert SECRET not in str(e.value)

def test_empty_rows_not_observed_inventory():
    r=run({A:[page('Vpcs',[])],B:[page('Subnets',[])]});assert r['private_projection']=={'Vpcs':[],'Subnets':[]} and r['mock_audit']['mode']=='MOCK_ONLY'
