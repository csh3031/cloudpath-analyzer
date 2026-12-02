import copy
import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from scripts.collector_plan import SCHEMA, PlanError, plan_digest, record_mock_approval
from scripts.collector_mock_admission import MockAdmission, verify_mock_audit

A, B = 'describe-vpcs', 'describe-subnets'
V = 'vpc-00000000'


def setup(budget=4, expiry=1100):
    plan = dict(schema=SCHEMA, mode='MOCK_ONLY', account='000000000000', partition='aws',
                region='us-east-1', vpc_id=V, operations=[A,B], max_attempts=budget, expires_at=expiry)
    receipt = record_mock_approval(plan, plan_digest(plan), 1000)
    identity = dict(mode='MOCK_ONLY', account=plan['account'], partition='aws', region=plan['region'])
    return plan, receipt, identity, 1000


def v(**kw):
    return dict(outcome='DONE', elapsed_ms=1, cancelled=False, raw=json.dumps({'Vpcs':[{'VpcId':V}]}).encode()) | kw


def s(token=None, ident='00000000', **kw):
    doc = {'Subnets':[{'VpcId':V,'SubnetId':'subnet-'+ident}]}
    if token is not None:
        doc['NextToken'] = token
    return dict(outcome='MORE' if token else 'DONE', elapsed_ms=1, cancelled=False, raw=json.dumps(doc).encode()) | kw


def good():
    return {A:[v()], B:[s()]}


def audit(ctx=None, fixtures=None):
    ctx = setup() if ctx is None else ctx
    return MockAdmission(*ctx).run(good() if fixtures is None else fixtures)['mock_audit']


def test_once():
    job = MockAdmission(*setup())
    assert job.status() == 'READY'
    assert job.run(good())['mock_audit']['attempts'] == 2
    assert job.status() == 'FINISHED'
    with pytest.raises(PlanError, match='MOCK_JOB_NOT_READY'):
        job.run(good())


def test_cancel():
    job = MockAdmission(*setup())
    job.cancel_before_start()
    assert job.status() == 'CANCELLED'
    with pytest.raises(PlanError, match='MOCK_JOB_NOT_READY'):
        job.run(good())


def test_failed_is_consumed():
    job = MockAdmission(*setup())
    with pytest.raises(PlanError):
        job.run({'unapproved':[]})
    assert job.status() == 'FAILED'
    with pytest.raises(PlanError, match='MOCK_JOB_NOT_READY'):
        job.run(good())


def test_cancel_twice():
    job = MockAdmission(*setup())
    job.cancel_before_start()
    with pytest.raises(PlanError, match='MOCK_JOB_NOT_READY'):
        job.cancel_before_start()


def test_input_snapshot():
    ctx = setup(); job = MockAdmission(*ctx)
    ctx[0]['operations'].clear(); ctx[1].clear(); ctx[2].clear()
    assert job.run(good())['mock_audit']['attempts'] == 2


def test_two_threads_one_run():
    job = MockAdmission(*setup())
    def run():
        try:
            job.run(good()); return 'OK'
        except PlanError as e:
            return str(e)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(run) for _ in range(2)]
        assert sorted(f.result() for f in futures) == ['MOCK_JOB_NOT_READY','OK']


@pytest.mark.parametrize('which,key,value',[(0,'mode','LIVE'),(0,'region','us-west-2'),
    (1,'plan_sha256','bad'),(2,'account','111111111111'),(2,'credential','SYNTHETIC'),(2,'mode','LIVE')])
def test_invalid_admission(which,key,value):
    ctx = setup(); ctx[which][key] = value
    with pytest.raises(PlanError):
        MockAdmission(*ctx)


@pytest.mark.parametrize('case,expected',[
    ('good',None), ('missing','INCOMPLETE_FIXTURE'), ('cancel','CANCELLED_OR_INVALID'),
    ('deny','DENIED'), ('error','ERROR'), ('timeout','MOCK_TIMEOUT'), ('expire','MOCK_EXPIRED'),
    ('projection','INVALID_RESPONSE_JSON'), ('duplicate','DUPLICATE_RESOURCE_ID'),
    ('repeat','REPEATED_CONTINUATION'), ('budget','BUDGET_EXHAUSTED_OR_INVALID'),
    ('ceiling','APPROVAL_EXPIRED_OR_INVALID'), ('surplus','SURPLUS_PAGE')])
def test_legitimate_traces(case,expected):
    ctx=setup(budget=2 if case=='budget' else 4)
    f=good()
    if case=='missing': f={A:[v()]}
    if case=='cancel': f[B]=[s(cancelled=True)]
    if case=='deny': f[B]=[s(outcome='DENIED')]
    if case=='error': f[B]=[s(outcome='ERROR')]
    if case=='timeout': f[B]=[s(elapsed_ms=120001)]
    if case=='expire': f[B]=[s(elapsed_ms=100000)]
    if case=='projection': f[B]=[s(raw=b'{')]
    if case=='duplicate': f[B]=[s('token'),s()]
    if case=='repeat': f[B]=[s('token'),s('token','11111111'),s(ident='22222222')]
    if case=='budget': f[B]=[s('token'),s(ident='11111111')]
    if case=='ceiling': f[A]=[v(elapsed_ms=99999)]
    if case=='surplus': f[B]=[s(),s(ident='11111111')]
    a=audit(ctx,f)
    assert a['stop']==expected
    assert verify_mock_audit(*ctx,a)['status']=='CONSISTENT_MOCK_AUDIT'


@pytest.mark.parametrize('mutation', ['live','extra','wrong_count','bool_count','over_budget','wrong_op',
    'wrong_index','reverse_time','too_late','wrong_result','missing_result','bad_stop','bad_more',
    'extra_event_key','negative_rows','unknown_outcome','false_measurement','no_terminal','forged_timeout','too_many_rows','too_many_nodes','wrong_elapsed_type'])
def test_mutations(mutation):
    ctx=setup(); a=copy.deepcopy(audit(ctx)); e=a['events'][1]
    if mutation=='live': a['actual_dispatch']=True
    if mutation=='extra': a['credential']='SYNTHETIC'
    if mutation=='wrong_count': a['attempts']=1
    if mutation=='bool_count': a['attempts']=True
    if mutation=='over_budget': a['events']*=3; a['attempts']=len(a['events'])
    if mutation=='wrong_op': e['operation']=A
    if mutation=='wrong_index': e['attempt']=1
    if mutation=='reverse_time': e['elapsed_ms']=0
    if mutation=='too_late': e['elapsed_ms']=100000
    if mutation=='wrong_result': a['results'][B]='UNKNOWN'
    if mutation=='missing_result': del a['results'][B]
    if mutation=='bad_stop': a['stop']='SYNTHETIC'
    if mutation=='bad_more': e['continuation_present']=True
    if mutation=='extra_event_key': e['token']='SYNTHETIC'
    if mutation=='negative_rows': e['rows']=-1
    if mutation=='too_many_rows': e['rows']=301
    if mutation=='too_many_nodes': e['projected_nodes']=8193
    if mutation=='wrong_elapsed_type': e['elapsed_ms']=True
    if mutation=='unknown_outcome': e['outcome']='ALLOW'
    if mutation=='false_measurement': a['security_measurements']='PASS'
    if mutation=='no_terminal': a['events'].pop(); a['attempts']=1; a['results'][B]='UNKNOWN'
    if mutation=='forged_timeout':
        a['events'][1]={k:e[k] for k in ('attempt','operation','elapsed_ms','outcome')}; a['events'][1]['outcome']='MOCK_TIMEOUT';a['results'][B]='UNKNOWN';a['stop']='MOCK_TIMEOUT'
    with pytest.raises(PlanError,match='MOCK_AUDIT_INCONSISTENT'):
        verify_mock_audit(*ctx,a)


def test_replay_limit_not_claimed():
    ctx=setup(); assert MockAdmission(*ctx).run(good()) == MockAdmission(*ctx).run(good())
