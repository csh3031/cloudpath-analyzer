import copy
import pytest
from scripts import collector_adapter_contract as adapter, collector_plan as plan
from scripts import collector_offline_job as old, collector_approval_authority as authority
from scripts import collector_transport_contract as transport
from backend.aws.snapshot import OPERATIONS
from test_collector_session_contract import fixture, bind, uses
from test_collector_request_contract import page


def setup():
    f=fixture(list(plan.OPERATIONS)); s=adapter.scope_from_job(f)
    return f,s,adapter.review_scope(s)['scope_sha256']


@pytest.mark.parametrize('op',plan.OPERATIONS)
def test_descriptor(op):
    f,s,d=setup(); r=adapter.first_page_descriptor(s,d,op)
    assert r['method']==op.replace('-','_') and r['parameters']=={('Filter' if op == 'describe-nat-gateways' else 'Filters'):[{'Name':OPERATIONS[op][1],'Values':['vpc-12345678']}]}
    assert r['actual_dispatch'] is False and r['live_admission']=='DENIED'


def test_pre_scope_independent_of_future_data():
    f,s,d=setup(); r=adapter.review_result(s,d,f)
    before=copy.deepcopy(f); f['fixtures']['describe-subnets'][0]['raw']=b'{"Subnets":[]}'
    assert before!=f and adapter.review_scope(adapter.scope_from_job(f))['scope_sha256']==d
    r2=adapter.review_result(s,d,f)
    assert r2['result_sha256']!=r['result_sha256'] and r2['scope_sha256']==d
    assert r['authority_consumption']=='NOT_VERIFIED' and r['runtime_enforcement']=='NOT_VERIFIED'
    assert r['actual_dispatch'] is False and 'vpc-' not in str(r)
    assert d!=old.review(f)['job_sha256'] and d!=r['result_sha256']


def test_later_lease_does_not_change_scope():
    f,s,d=setup(); r=adapter.review_result(s,d,f)
    f['lease']['lease_id']='synthetic-beta'; uses(bind(f))
    assert adapter.review_scope(adapter.scope_from_job(f))['scope_sha256']==d
    assert adapter.review_result(s,d,f)['result_sha256']!=r['result_sha256']


def test_multipage():
    f,s,d=setup();op='describe-subnets'
    f['fixtures'][op]=[page(f,op,next_token='x',outcome='MORE'),page(f,op,token='x')]
    f['intents'][op].append(transport.expected_transport(f['plan'])); uses(f)
    assert adapter.review_result(s,d,f)['reviewed_attempts']==10


@pytest.mark.parametrize('kind',['extra','missing','live','receipt','policy','auth','transport','wrong_digest','bad_action','unknown_operation','unapproved_operation'])
def test_scope_rejection(kind):
    f,s,d=setup();s=copy.deepcopy(s);act='ISSUE';op='describe-vpcs'
    if kind=='extra':s['fixture']=f
    elif kind=='missing':del s['receipt']
    elif kind=='live':s['plan']['mode']='LIVE'
    elif kind=='receipt':s['receipt']['expires_at']+=1
    elif kind=='policy':s['policy']['Statement'][0]['Action'].append('ec2:RunInstances')
    elif kind=='auth':s['confirmed_digest']='0'*64
    elif kind=='transport':s['transport_confirmed_digest']='0'*64
    elif kind=='wrong_digest':d='0'*64
    elif kind=='bad_action':act='RUN'
    elif kind=='unknown_operation':op='run-instances'
    elif kind=='unapproved_operation':
        f=fixture();s=adapter.scope_from_job(f);d=adapter.review_scope(s)['scope_sha256']
    with pytest.raises(plan.PlanError):
        if kind in ('unknown_operation','unapproved_operation'):adapter.first_page_descriptor(s,d,op)
        else:adapter.approval_request(act,s,d)


@pytest.mark.parametrize('kind',['scope','cancel','wrong_token','wrong_vpc','tls','expired','incomplete'])
def test_result_rejection(kind):
    f,s,d=setup();s=copy.deepcopy(s);op='describe-subnets'
    if kind=='scope':f=fixture()
    elif kind=='cancel':f['fixtures'][op][0]['cancelled']=True
    elif kind=='wrong_token':f['fixtures'][op][0]['request']['continuation']='x'
    elif kind=='wrong_vpc':f['fixtures'][op][0]['request']['filters'][0]['values']=['vpc-87654321']
    elif kind=='tls':f['intents'][op][0]['verify_tls']=False
    elif kind=='expired':f['start']=1090;uses(f)
    elif kind=='incomplete':f['fixtures'][op]=[];f['intents'][op]=[];uses(f)
    with pytest.raises(plan.PlanError):adapter.review_result(s,d,f)


def test_broker_request_only():
    f,s,d=setup();before=copy.deepcopy(s)
    assert adapter.approval_request('ISSUE',s,d)==authority.request_bytes('ISSUE',d)
    assert adapter.approval_request('CONSUME',s,d)==authority.request_bytes('CONSUME',d)
    assert s==before
