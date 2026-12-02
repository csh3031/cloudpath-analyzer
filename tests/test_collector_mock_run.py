import json
import pytest
from scripts.collector_plan import SCHEMA, PlanError, plan_digest, record_mock_approval
from scripts.collector_mock_run import simulate

A, B = 'describe-vpcs', 'describe-subnets'

def page(outcome='DONE', elapsed_ms=1, cancelled=False):
    return dict(outcome=outcome, elapsed_ms=elapsed_ms, cancelled=cancelled)


def run(fixtures=None, *, budget=3, expires=1100, start=1000, identity=None, mutate=None):
    p = dict(schema=SCHEMA, mode='MOCK_ONLY', account='000000000000', partition='aws',
             region='us-east-1', vpc_id='vpc-00000000', operations=[A,B], max_attempts=budget,
             expires_at=expires)
    r = record_mock_approval(p, plan_digest(p), 1000)
    if mutate: mutate(p,r)
    i = identity if identity is not None else dict(mode='MOCK_ONLY', account=p['account'], partition='aws', region='us-east-1')
    return simulate(p,r,i,start,{A:[page()],B:[page()]} if fixtures is None else fixtures)


def test_complete():
    r=run();assert r['attempts']==2 and r['results']=={A:'MOCK_COMPLETE', B:'MOCK_COMPLETE'} and r['stop'] is None
    assert r['actual_dispatch'] is False and r['security_measurements']=='NOT_PERFORMED'


def test_pages_count():
    r=run({A:[page('MORE'),page()],B:[page()]});assert r['attempts']==3 and [e['attempt'] for e in r['events']]==[1,2,3]


def test_budget():
    r=run({A:[page('MORE'),page()],B:[page()]},budget=2);assert r['attempts']==2 and r['stop']=='BUDGET_EXHAUSTED_OR_INVALID' and r['results'][B]=='UNKNOWN'


@pytest.mark.parametrize('outcome',['DENIED','ERROR'])
def test_failure(outcome):
    r=run({A:[page(outcome),page()],B:[page()]});assert r['attempts']==1 and r['stop']==outcome and set(r['results'].values())=={'UNKNOWN'}


@pytest.mark.parametrize('fixtures',[{}, {A:[]}, {A:[page('MORE')]}])
def test_missing(fixtures):
    r=run(fixtures);assert r['stop']=='INCOMPLETE_FIXTURE' and r['results'][A]=='UNKNOWN'


def test_cancel():
    r=run({A:[page('MORE'),page(cancelled=True)],B:[page()]});assert r['attempts']==1 and r['stop']=='CANCELLED_OR_INVALID'


def test_expiry_during_page():
    r=run({A:[page(elapsed_ms=1000)],B:[page()]},expires=1001);assert r['attempts']==1 and r['stop']=='MOCK_EXPIRED' and r['results'][A]=='UNKNOWN'


def test_timeout():
    r=run({A:[page(elapsed_ms=120001)],B:[page()]},expires=1200);assert r['attempts']==1 and r['stop']=='MOCK_TIMEOUT'


def test_expired_before_first():
    with pytest.raises(PlanError,match='APPROVAL_EXPIRED_OR_INVALID'):run(start=1100)


def test_changed_plan():
    with pytest.raises(PlanError,match='PLAN_CHANGED'):run(mutate=lambda p,r:p.update(vpc_id='vpc-11111111'))


def test_scope():
    with pytest.raises(PlanError,match='SCOPE_MISMATCH'):run(identity=dict(mode='MOCK_ONLY',account='111111111111',partition='aws',region='us-east-1'))


@pytest.mark.parametrize('fixtures',[[], {'secret-canary':[]}, {A:'secret-canary'}, {A:[page()]*4}, {A:[dict(page(),token='secret-canary')]}, {A:[page('secret-canary')]}, {A:[page(elapsed_ms=True)]}, {A:[page(elapsed_ms=-1)]}, {A:[page(cancelled=0)]}])
def test_bad_fixture(fixtures):
    with pytest.raises(PlanError) as exc:run(fixtures)
    assert 'secret-canary' not in str(exc.value)


def test_output_contains_no_scope_values():
    text=json.dumps(run());assert '000000000000' not in text and 'vpc-00000000' not in text


def test_preserve_completed_before_failure():
    r=run({A:[page()],B:[page('DENIED')]});assert r['results']=={A:'MOCK_COMPLETE',B:'UNKNOWN'}


def test_no_extra_attempts_after_done():
    r=run({A:[page(),page()],B:[page()]});assert r['attempts']==2
